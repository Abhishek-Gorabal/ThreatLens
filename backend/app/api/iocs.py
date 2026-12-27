from fastapi import APIRouter, HTTPException, Query, Depends
import asyncio
import logging
import math
import re
from typing import List, Optional, Dict, Any
from datetime import datetime
from pydantic import BaseModel, Field, field_validator
from pymongo.errors import DuplicateKeyError
from app.models.ioc import IOCItem, IOCType, ThreatSeverity, IOCFilter
from app.database import get_collection, build_id_filter, find_existing_ioc, get_ioc_canonical_lock
from app.services.normalization import (
    normalize_raw_indicator,
    defang_clean,
    canonicalize_ioc_value,
    merge_ioc_records,
    parse_timestamp_safe,
)
from app.services.enrichment import enrich_indicator
from app.services.risk_scorer import (
    calculate_risk_score,
    resolve_preserved_correlation_and_ml,
    recompute_ioc_risk_preserving_state,
)
from app.services.mitre_mapper import get_mitre_mapping_for_ioc
from app.services.cti.scheduler import cti_scheduler
from app.services.cti.registry import cti_registry
from app.api.auth import get_current_user, get_user_role, require_roles
from app.models.user import UserBase
from app.config import settings

router = APIRouter(prefix="/iocs", tags=["IOCs & Intelligence"])
logger = logging.getLogger("threatlens.iocs_api")

def _get_enrich_lock(ioc_value: str) -> asyncio.Lock:
    canon = canonicalize_ioc_value(ioc_value)
    return get_ioc_canonical_lock(canon or ioc_value)


def _is_enrichment_fresh(existing: Optional[Dict[str, Any]], ttl_seconds: int) -> bool:
    """Returns True only when existing IOC has non-empty enrichment updated within ttl_seconds."""
    if not existing:
        return False
    ref_ts = parse_timestamp_safe(existing.get("updated_at")) or parse_timestamp_safe(existing.get("created_at"))
    if ref_ts is None:
        return False
    age_seconds = (datetime.utcnow() - ref_ts).total_seconds()
    if age_seconds > ttl_seconds:
        return False

    enr = existing.get("enrichment") or {}
    sources = existing.get("sources") or ([existing.get("source")] if existing.get("source") else [])
    known_cti_sources = {"AbuseIPDB", "VirusTotal", "AlienVault OTX", "Feodo Tracker (abuse.ch)", "URLhaus (abuse.ch)"}
    has_cti_source = any(s in known_cti_sources for s in sources)
    has_enrichment_data = bool(
        enr.get("malware_families")
        or enr.get("country")
        or enr.get("asn")
        or enr.get("isp")
        or float(enr.get("reputation_score") or 0.0) > 0.0
        or enr.get("data_origin") == "live_api"
        or has_cti_source
    )
    return has_enrichment_data

_IOC_SUMMARY_PROJECTION = {
    "_id": 0,
    "ioc_type": 1,
    "severity": 1,
    "source": 1,
    "data_origin": 1,
    "is_simulated": 1,
}

@router.get("", response_model=List[IOCItem])
async def list_iocs(
    ioc_type: Optional[IOCType] = None,
    severity: Optional[ThreatSeverity] = None,
    source: Optional[str] = None,
    search: Optional[str] = None,
    is_simulated: Optional[bool] = None,
    limit: int = Query(50, ge=1, le=200),
    skip: int = Query(0, ge=0),
    current_user: UserBase = Depends(get_current_user),
):
    iocs_col = get_collection("iocs")

    # Auto-seed initial feed if empty (disabled for read-only viewer requests)
    if get_user_role(current_user) != "viewer":
        total = await iocs_col.count_documents({})
        if total == 0:
            await cti_scheduler.run_once(trigger_type="startup_seed")

    query: Dict[str, Any] = {}
    if ioc_type:
        query["ioc_type"] = ioc_type.value
    if severity:
        query["severity"] = severity.value
    if source:
        query["source"] = source
    if is_simulated is not None:
        query["is_simulated"] = is_simulated
    if search:
        clean_search = search.strip()
        if clean_search:
            escaped = re.escape(clean_search)
            regex_filter = {"$regex": escaped, "$options": "i"}
            query["$or"] = [
                {"value": regex_filter},
                {"tags": regex_filter}
            ]

    cursor = iocs_col.find(query).sort("updated_at", -1).skip(skip).limit(limit)
    docs = await cursor.to_list()
    return [IOCItem(**doc) for doc in docs]


@router.get("/lookup")
async def lookup_stored_ioc(
    value: str = Query(..., min_length=1),
    current_user: UserBase = Depends(get_current_user),
):
    """Retrieves stored IOC enrichment and latest correlation score for cross-module reuse.

    Distinguishes unavailable metrics (returned as null with metric_availability=False) from
    verified zero measurements (0.0 with metric_availability=True).
    """
    cleaned = defang_clean(value.strip())
    if not cleaned:
        raise HTTPException(status_code=400, detail="Indicator value cannot be empty")

    iocs_col = get_collection("iocs")
    doc = await find_existing_ioc(iocs_col, cleaned)
    if not doc:
        raise HTTPException(status_code=404, detail=f"Indicator '{cleaned}' not found in stored IOC database")

    ioc_item = IOCItem(**doc)

    raw_enr = doc.get("enrichment") if isinstance(doc.get("enrichment"), dict) else None
    rep_raw = raw_enr.get("reputation_score") if raw_enr is not None else None
    rep_available = rep_raw is not None
    reputation_score = float(rep_raw) if rep_available else None
    if not rep_available and ioc_item.enrichment is not None:
        ioc_item.enrichment.reputation_score = None

    raw_conf = doc.get("confidence")
    conf_available = raw_conf is not None
    confidence_val = float(raw_conf) if conf_available else None
    if not conf_available:
        ioc_item.confidence = None

    correlations_col = get_collection("correlations")
    corr_doc = await correlations_col.find_one({"ioc_value": ioc_item.value})
    if not corr_doc and ioc_item.canonical_value and ioc_item.canonical_value != ioc_item.value:
        corr_doc = await correlations_col.find_one({"ioc_value": ioc_item.canonical_value})
    corr_raw = corr_doc.get("correlation_strength") if isinstance(corr_doc, dict) else None
    corr_available = corr_raw is not None
    corr_strength = float(corr_raw) if corr_available else None

    raw_risk = doc.get("risk") if isinstance(doc.get("risk"), dict) else None
    ml_raw = raw_risk.get("ml_anomaly_score") if raw_risk is not None else None
    ml_eval_flag = raw_risk.get("ml_evaluated") if raw_risk is not None else None
    if ml_eval_flag is True:
        ml_available = ml_raw is not None
    elif ml_eval_flag is False:
        ml_available = False
    else:
        # Legacy compatibility: distinguish verified zero (with correlation) or non-zero ML from unanalyzed default 0.0
        ml_available = ml_raw is not None and (float(ml_raw) > 0.0 or corr_doc is not None)
    ml_score = float(ml_raw) if ml_available else None

    return {
        "ioc": ioc_item,
        "confidence": confidence_val,
        "reputation_score": reputation_score,
        "correlation_strength": corr_strength,
        "ml_anomaly_score": ml_score,
        "metric_availability": {
            "confidence": conf_available,
            "reputation": rep_available,
            "correlation": corr_available,
            "ml_anomaly": ml_available,
        },
    }

@router.get("/summary")
async def get_ioc_summary(current_user: UserBase = Depends(get_current_user)):
    iocs_col = get_collection("iocs")

    total = await iocs_col.count_documents({})
    if total == 0 and get_user_role(current_user) != "viewer":
        await cti_scheduler.run_once(trigger_type="startup_seed")
        total = await iocs_col.count_documents({})

    by_type = {}
    by_severity = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFORMATIONAL": 0}
    by_source = {}
    live_count = 0
    cached_count = 0
    historical_count = 0
    curated_count = 0
    manual_count = 0
    synthetic_count = 0

    async for doc in iocs_col.find({}, _IOC_SUMMARY_PROJECTION):
        t = doc.get("ioc_type", "unknown")
        by_type[t] = by_type.get(t, 0) + 1

        s = doc.get("severity", "MEDIUM")
        if s in by_severity:
            by_severity[s] += 1

        src = doc.get("source", "Unknown")
        by_source[src] = by_source.get(src, 0) + 1

        origin = doc.get("data_origin")
        is_sim = bool(doc.get("is_simulated", False))

        if is_sim or origin == "synthetic":
            synthetic_count += 1
        elif origin == "live_api":
            live_count += 1
        elif origin == "cached_feed":
            cached_count += 1
        elif origin == "curated_fallback":
            curated_count += 1
        elif src in ["Analyst Manual Submission", "Analyst On-Demand", "Live Persistence Test"]:
            manual_count += 1
        elif origin is None and src in ["AlienVault OTX", "AbuseIPDB", "VirusTotal"]:
            # Historical records collected via live REST API before data_origin field introduction
            historical_count += 1
        else:
            curated_count += 1

    real_total = live_count + cached_count + historical_count + curated_count + manual_count
    return {
        "total_iocs": total,
        "by_type": by_type,
        "by_severity": by_severity,
        "by_source": by_source,
        "simulated_count": synthetic_count,
        "real_count": real_total,
        "real_percentage": round((real_total / total * 100.0) if total > 0 else 0.0, 1),
        "origin_breakdown": {
            "live_api": live_count,
            "cached_feed": cached_count,
            "historical_live_api": historical_count,
            "curated_fallback": curated_count,
            "manual_analyst": manual_count,
            "synthetic": synthetic_count
        },
        "cti_service_status": {
            "AlienVault_OTX": "connected" if cti_registry.otx.is_configured() else "unconfigured_fallback",
            "AbuseIPDB": "connected" if cti_registry.abuseipdb.is_configured() else "unconfigured_fallback",
            "VirusTotal": "connected" if cti_registry.virustotal.is_configured() else "unconfigured_fallback",
            "Feodo_Tracker": "connected" if cti_registry.feodotracker.is_configured() else "unconfigured_fallback",
            "URLhaus": "connected" if cti_registry.urlhaus.is_configured() else "unconfigured_fallback"
        },
        "provider_health": cti_registry.get_provider_health(),
        "is_collecting": getattr(cti_scheduler, "is_collecting", False)
    }

class IOCEnrichRequest(BaseModel):
    value: str = Field(..., min_length=1)
    ioc_type: Optional[str] = None
    source: str = Field("Analyst Manual Submission", min_length=1)
    confidence: Optional[float] = Field(None, ge=0.0, le=100.0)
    is_simulated: bool = False
    data_origin: Optional[str] = None
    correlation_strength: Optional[float] = Field(None, ge=0.0, le=100.0)
    ml_anomaly_score: Optional[float] = Field(None, ge=0.0, le=100.0)
    force_refresh: bool = False

    @field_validator("confidence", "correlation_strength", "ml_anomaly_score")
    @classmethod
    def validate_finite_number(cls, v: Optional[float]) -> Optional[float]:
        if v is not None and not math.isfinite(v):
            raise ValueError("Numeric values must be finite.")
        return v


@router.post("/enrich", response_model=IOCItem, dependencies=[Depends(require_roles(["admin", "analyst"]))])
async def on_demand_enrich_ioc(payload: IOCEnrichRequest):
    if isinstance(payload, dict):
        payload = IOCEnrichRequest(**payload)
    raw_value = payload.value.strip()
    if not raw_value:
        raise HTTPException(status_code=400, detail="Missing 'value' field in payload")

    try:
        cleaned = defang_clean(raw_value)
        normalized = normalize_raw_indicator({
            "value": cleaned,
            "ioc_type": payload.ioc_type,
            "source": payload.source,
            "confidence": payload.confidence,
            "is_simulated": payload.is_simulated,
            "data_origin": payload.data_origin or "curated_fallback"
        })
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Invalid indicator format: {str(e)}")

    iocs_col = get_collection("iocs")
    correlations_col = get_collection("correlations")
    canon = normalized.canonical_value or canonicalize_ioc_value(normalized.value, normalized.ioc_type)
    async with get_ioc_canonical_lock(canon):
        existing = await find_existing_ioc(iocs_col, normalized.value, normalized.ioc_type)

        if existing and not payload.force_refresh and _is_enrichment_fresh(existing, settings.ENRICHMENT_CACHE_TTL_SECONDS):
            cached = IOCItem(**existing)
            cached.canonical_value = cached.canonical_value or canon
            preserved_corr, preserved_ml = await resolve_preserved_correlation_and_ml(
                ioc_item=cached,
                existing_doc=existing,
                correlations_col=correlations_col,
                requested_corr=payload.correlation_strength,
                requested_ml=payload.ml_anomaly_score,
            )
            expected_k = round(
                0.7 * max(0.0, min(100.0, preserved_corr or 0.0))
                + 0.3 * max(0.0, min(100.0, preserved_ml or 0.0)),
                2,
            )
            cached_k_stale = (
                cached.risk is not None
                and abs(float(cached.risk.correlation_factor) - expected_k) > 0.05
            )
            if cached.risk and payload.correlation_strength is None and payload.ml_anomaly_score is None and not cached_k_stale:
                return cached

            if not cached.mitre_mappings:
                cached.mitre_mappings = get_mitre_mapping_for_ioc(cached)

            risk = calculate_risk_score(
                ioc_item=cached,
                correlation_strength=preserved_corr,
                ml_anomaly_score=preserved_ml,
            )
            cached.risk = risk
            cached.severity = risk.severity_label

            update_payload = cached.model_dump(by_alias=True)
            update_payload.pop("_id", None)
            if existing.get("_id"):
                await iocs_col.update_one(
                    {"_id": build_id_filter(existing["_id"])},
                    {"$set": update_payload},
                    upsert=False,
                )
            else:
                await iocs_col.update_one({"canonical_value": canon}, {"$set": update_payload}, upsert=True)
            return cached

        # Query live providers with failure isolation; never overwrite valid existing state on unexpected error
        try:
            enriched = await enrich_indicator(normalized, force=True)
        except Exception as exc:
            logger.error(f"Unexpected enrichment failure for {normalized.value}: {exc}")
            if existing:
                return IOCItem(**existing)
            raise HTTPException(status_code=502, detail="External enrichment provider failure")

        # Deterministically merge with existing record if present (preserves _id, value, created_at, tags, provenance, etc.)
        prev_rep = (
            (existing.get("enrichment") or {}).get("reputation_score")
            if isinstance(existing, dict)
            else None
        )
        if existing:
            enriched = merge_ioc_records(enriched, existing)
        enriched.canonical_value = enriched.canonical_value or canon

        enriched.mitre_mappings = get_mitre_mapping_for_ioc(enriched)

        risk = await recompute_ioc_risk_preserving_state(
            ioc_item=enriched,
            existing_doc=existing,
            correlations_col=correlations_col,
            requested_corr=payload.correlation_strength,
            requested_ml=payload.ml_anomaly_score,
            previous_reputation=prev_rep,
        )
        enriched.risk = risk
        enriched.severity = risk.severity_label
        enriched.updated_at = datetime.utcnow()

        # Never include '_id' in the update $set payload (preserves existing IDs and prevents immutable field errors)
        update_payload = enriched.model_dump(by_alias=True)
        update_payload.pop("_id", None)

        # Save to database (retry safely if concurrent insert raced on unique canonical/value index)
        result = None
        if existing and existing.get("_id"):
            result = await iocs_col.update_one(
                {"_id": build_id_filter(existing["_id"])},
                {"$set": update_payload},
                upsert=False,
            )
        else:
            try:
                result = await iocs_col.update_one(
                    {"canonical_value": canon},
                    {"$set": update_payload},
                    upsert=True,
                )
            except DuplicateKeyError:
                raced_existing = await find_existing_ioc(iocs_col, enriched.value, enriched.ioc_type)
                if raced_existing:
                    raced_prev_rep = (raced_existing.get("enrichment") or {}).get("reputation_score")
                    enriched.risk = None
                    enriched = merge_ioc_records(enriched, raced_existing)
                    enriched.canonical_value = enriched.canonical_value or canon
                    enriched.mitre_mappings = get_mitre_mapping_for_ioc(enriched)
                    raced_risk = await recompute_ioc_risk_preserving_state(
                        ioc_item=enriched,
                        existing_doc=raced_existing,
                        correlations_col=correlations_col,
                        requested_corr=payload.correlation_strength,
                        requested_ml=payload.ml_anomaly_score,
                        previous_reputation=raced_prev_rep,
                    )
                    enriched.risk = raced_risk
                    enriched.severity = raced_risk.severity_label
                    enriched.updated_at = datetime.utcnow()
                    update_payload = enriched.model_dump(by_alias=True)
                    update_payload.pop("_id", None)
                    target_filter = (
                        {"_id": build_id_filter(raced_existing["_id"])}
                        if raced_existing.get("_id")
                        else {"value": enriched.value}
                    )
                    result = await iocs_col.update_one(
                        target_filter,
                        {"$set": update_payload},
                        upsert=False,
                    )
                    existing = raced_existing
                else:
                    raise

        if existing and existing.get("_id"):
            enriched.id = str(existing["_id"])
        elif result and getattr(result, "upserted_id", None):
            enriched.id = str(result.upserted_id)
        else:
            saved = await find_existing_ioc(iocs_col, enriched.value, enriched.ioc_type)
            if saved and saved.get("_id"):
                enriched.id = str(saved["_id"])

        try:
            from app.services.correlation_engine import correlation_engine
            correlation_engine.fast_matcher.invalidate()
        except Exception:
            pass

        return enriched

@router.post("/sync", dependencies=[Depends(require_roles(["admin", "analyst"]))])
async def sync_feeds():
    return await cti_scheduler.sync_bulk_feeds(limit=50)


@router.get("/sync/history")
async def get_sync_history(limit: int = Query(20, ge=1, le=100)):
    return await cti_scheduler.get_collection_history(limit=limit)
