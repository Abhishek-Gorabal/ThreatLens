import asyncio
import logging
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Dict, Any, Optional

from pymongo.errors import DuplicateKeyError
from app.config import settings
from app.models.ioc import DataOrigin, ThreatSeverity, IOCItem
from app.services.cti.registry import cti_registry
from app.database import (
    get_collection,
    build_id_filter,
    expand_id_candidates,
    find_existing_ioc,
    get_ioc_canonical_lock,
    prepare_mongo_insert_doc,
)
from app.services.normalization import (
    normalize_raw_indicator,
    canonicalize_ioc_value,
    parse_timestamp_safe,
    _merge_unique_strings,
    ORIGIN_PRECEDENCE,
    GENERIC_THREAT_CATEGORIES,
    merge_ioc_records,
)
from app.services.enrichment import enrich_indicator
from app.services.risk_scorer import (
    calculate_risk_score,
    resolve_preserved_correlation_and_ml,
    recompute_ioc_risk_preserving_state,
    SOURCE_RELIABILITY_MAP,
)
from app.services.mitre_mapper import get_mitre_mapping_for_ioc

logger = logging.getLogger("threatlens.cti.scheduler")

COLLECTION_HISTORY_COLLECTION = "cti_collection_history"
COLLECTION_HISTORY_MAX_ENTRIES = 100

_BEARER_RE = re.compile(r"(?i)\b(bearer)\s+([^\s&,;'\"}\]]+)")
_SECRET_KV_RE = re.compile(
    r"(?i)\b(api[_-]?key|apikey|auth[_-]?key|x-otx-api-key|x-apikey|authorization|token|secret|password)\b"
    r"(\s*[:=]\s*|\s+)([^\s&,;'\"}\]]+)"
)
_URL_QUERY_SECRET_RE = re.compile(r"([?&][^=&\s]+=)([^&\s]+)")


def sanitize_error_message(err: Any, max_len: int = 240) -> str:
    """Strips credentials, auth headers, and query values from error strings before logging/persisting."""
    text = str(err or "").strip()
    if not text:
        return "Unknown error"
    # Scrub any active literal API keys registered in memory
    for col in (
        cti_registry.otx,
        cti_registry.abuseipdb,
        cti_registry.virustotal,
        cti_registry.urlhaus,
    ):
        key_val = getattr(col, "api_key", None)
        if isinstance(key_val, str) and len(key_val.strip()) >= 6:
            text = text.replace(key_val.strip(), "[REDACTED]")
    text = _BEARER_RE.sub(r"\1 [REDACTED]", text)
    text = _SECRET_KV_RE.sub(r"\1\2[REDACTED]", text)
    text = _URL_QUERY_SECRET_RE.sub(r"\1[REDACTED]", text)
    text = re.sub(r"\s+", " ", text)
    if len(text) > max_len:
        text = text[: max_len - 3] + "..."
    return text


class _PersistenceWriteError(Exception):
    """Internal wrapper distinguishing database persistence failures from indicator processing failures."""


@dataclass
class ProviderCollectionOutcome:
    provider_name: str
    eligible: bool = True
    attempted: bool = False
    reachability_checked: bool = False
    reachable: Optional[bool] = None
    fetch_status: str = "not_attempted"  # not_attempted | succeeded | empty | unreachable | failed
    status: str = "skipped"  # skipped | success | partial_success | failed | unreachable
    received_count: int = 0
    inserted_count: int = 0
    updated_count: int = 0
    skipped_duplicates: int = 0
    processing_failed_count: int = 0
    persistence_failed_count: int = 0
    origin_counts: Dict[str, int] = field(default_factory=dict)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "provider_name": self.provider_name,
            "eligible": self.eligible,
            "attempted": self.attempted,
            "reachability_checked": self.reachability_checked,
            "reachable": self.reachable,
            "fetch_status": self.fetch_status,
            "status": self.status,
            "received_count": self.received_count,
            "inserted_count": self.inserted_count,
            "updated_count": self.updated_count,
            "skipped_duplicates": self.skipped_duplicates,
            "processing_failed_count": self.processing_failed_count,
            "persistence_failed_count": self.persistence_failed_count,
            "origin_counts": dict(self.origin_counts),
            "error": self.error,
        }


@dataclass
class CollectionRunResult:
    run_id: str
    trigger_type: str
    bulk_only: bool
    started_at: str
    completed_at: str
    status: str  # success | partial_success | failed | no_eligible_providers
    eligible_providers: List[str] = field(default_factory=list)
    attempted_providers: List[str] = field(default_factory=list)
    queried_providers: List[str] = field(default_factory=list)
    successful_providers: List[str] = field(default_factory=list)
    failed_providers: List[str] = field(default_factory=list)
    unreachable_providers: List[str] = field(default_factory=list)
    received_count: int = 0
    inserted_count: int = 0
    updated_count: int = 0
    skipped_duplicates: int = 0
    processing_failed_count: int = 0
    persistence_failed_count: int = 0
    provider_outcomes: List[ProviderCollectionOutcome] = field(default_factory=list)
    error: Optional[str] = None

    @property
    def failed_count(self) -> int:
        return self.processing_failed_count + self.persistence_failed_count

    @property
    def indicators_updated(self) -> int:
        return self.inserted_count + self.updated_count

    def to_history_dict(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "trigger_type": self.trigger_type,
            "bulk_only": self.bulk_only,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "status": self.status,
            "eligible_providers": list(self.eligible_providers),
            "attempted_providers": list(self.attempted_providers),
            "queried_providers": list(self.queried_providers),
            "successful_providers": list(self.successful_providers),
            "failed_providers": list(self.failed_providers),
            "unreachable_providers": list(self.unreachable_providers),
            "received_count": self.received_count,
            "inserted_count": self.inserted_count,
            "updated_count": self.updated_count,
            "skipped_duplicates": self.skipped_duplicates,
            "processing_failed_count": self.processing_failed_count,
            "persistence_failed_count": self.persistence_failed_count,
            "failed_count": self.failed_count,
            "indicators_updated": self.indicators_updated,
            "provider_outcomes": [p.to_dict() for p in self.provider_outcomes],
            "error": self.error,
        }


def is_ioc_unchanged(norm: IOCItem, existing: Dict[str, Any]) -> bool:
    """Returns True if an incoming normalized IOC provides no new information compared to existing."""
    # 1. Sources check
    existing_sources = existing.get("sources")
    if not existing_sources:
        existing_sources = [existing.get("source")] if existing.get("source") else []
    existing_sources_lower = {s.lower() for s in existing_sources}
    incoming_sources = norm.sources or ([norm.source] if norm.source else [])
    if any(s.lower() not in existing_sources_lower for s in incoming_sources):
        return False

    # 2. Provenance upgrade check: live_api (3) > curated_fallback (2) > synthetic (1)
    existing_origin = existing.get("data_origin")
    existing_origin_str = existing_origin.value if hasattr(existing_origin, "value") else str(existing_origin or "")
    incoming_origin_str = norm.data_origin.value if hasattr(norm.data_origin, "value") else str(norm.data_origin or "")
    existing_rank = ORIGIN_PRECEDENCE.get(existing_origin_str, 0)
    incoming_rank = ORIGIN_PRECEDENCE.get(incoming_origin_str, 0)
    if incoming_rank > existing_rank:
        return False

    # 3. Confidence increase check (safe against None / missing)
    existing_conf_raw = existing.get("confidence")
    if norm.confidence is not None and (
        existing_conf_raw is None or float(norm.confidence) > float(existing_conf_raw)
    ):
        return False

    existing_enr = existing.get("enrichment") or {}

    # 4. Observation recency & first seen checks
    existing_lr = parse_timestamp_safe(existing_enr.get("last_reported"))
    incoming_lr = norm.enrichment.last_reported
    if incoming_lr is not None and (existing_lr is None or incoming_lr > existing_lr):
        return False

    existing_fs = parse_timestamp_safe(existing_enr.get("first_seen"))
    incoming_fs = norm.enrichment.first_seen
    if incoming_fs is not None and (existing_fs is None or incoming_fs < existing_fs):
        return False

    # 5. Tags and malware families checks
    existing_tags = {t.lower() for t in (existing.get("tags") or [])}
    if any(t.lower() not in existing_tags for t in norm.tags):
        return False

    existing_malware = {m.lower() for m in (existing_enr.get("malware_families") or [])}
    if any(m.lower() not in existing_malware for m in norm.enrichment.malware_families):
        return False

    # 6. Meaningful threat category upgrade check
    existing_cat = str(existing_enr.get("threat_category") or "").strip()
    incoming_cat = str(norm.enrichment.threat_category or "").strip()
    if incoming_cat.lower() not in GENERIC_THREAT_CATEGORIES:
        if existing_cat.lower() in GENERIC_THREAT_CATEGORIES or incoming_cat.lower() != existing_cat.lower():
            return False

    # 7. Reputation score increase check (safe against None / missing)
    existing_rep_raw = existing_enr.get("reputation_score")
    incoming_rep_raw = norm.enrichment.reputation_score
    if incoming_rep_raw is not None and (
        existing_rep_raw is None or float(incoming_rep_raw) > float(existing_rep_raw)
    ):
        return False

    # 8. Total reports increase check
    existing_reports = int(existing_enr.get("total_reports") or 0)
    incoming_reports = int(norm.enrichment.total_reports or 0)
    if incoming_reports > existing_reports:
        return False

    # 9. Enrichment network metadata checks
    for attr in ("country", "asn", "isp"):
        inc_val = getattr(norm.enrichment, attr, None)
        ext_val = existing_enr.get(attr)
        if inc_val and not ext_val:
            return False

    return True


async def _process_and_merge_indicator_detailed(
    raw: Dict[str, Any],
    iocs_col: Any = None,
    enrich_external: bool = True,
) -> str:
    """Normalizes, deduplicates, merges, enriches, and persists an indicator.

    Returns one of: 'inserted', 'updated', or 'skipped'.
    Raises _PersistenceWriteError when a database write fails so callers can
    distinguish persistence failures from indicator processing/validation errors.
    """
    if iocs_col is None:
        iocs_col = get_collection("iocs")

    norm = normalize_raw_indicator(raw)
    canon = norm.canonical_value or canonicalize_ioc_value(norm.value, norm.ioc_type)

    async with get_ioc_canonical_lock(canon):
        existing = await find_existing_ioc(iocs_col, norm.value, norm.ioc_type)
        prev_rep = (
            (existing.get("enrichment") or {}).get("reputation_score")
            if isinstance(existing, dict)
            else None
        )

        if existing:
            if is_ioc_unchanged(norm, existing):
                logger.debug(f"Skipping unchanged indicator duplicate: {norm.value}")
                return "skipped"

            norm = merge_ioc_records(norm, existing)

        # Enrich externally only when explicitly enabled (disabled during bulk_only feed sync)
        enriched = await enrich_indicator(norm) if enrich_external else norm
        if existing:
            enriched = merge_ioc_records(enriched, existing)
        enriched.canonical_value = enriched.canonical_value or canon
        mitre_refs = get_mitre_mapping_for_ioc(enriched)
        enriched.mitre_mappings = mitre_refs

        correlations_col = get_collection("correlations")
        risk_breakdown = await recompute_ioc_risk_preserving_state(
            ioc_item=enriched,
            existing_doc=existing,
            correlations_col=correlations_col,
            previous_reputation=prev_rep,
        )
        enriched.risk = risk_breakdown
        enriched.severity = risk_breakdown.severity_label
        enriched.updated_at = datetime.utcnow()

        # Never include '_id' in an update $set payload (prevents MongoDB immutable field errors
        # and prevents overwriting existing IDs in JSON storage fallback)
        update_payload = enriched.model_dump(by_alias=True)
        update_payload.pop("_id", None)

        outcome = "updated" if existing else "inserted"
        if existing and existing.get("_id"):
            try:
                await iocs_col.update_one(
                    {"_id": build_id_filter(existing["_id"])},
                    {"$set": update_payload},
                    upsert=False,
                )
            except Exception as db_err:
                raise _PersistenceWriteError(sanitize_error_message(db_err)) from db_err
        else:
            try:
                await iocs_col.update_one(
                    {"canonical_value": canon},
                    {"$set": update_payload},
                    upsert=True,
                )
            except DuplicateKeyError as dup_err:
                raced_existing = await find_existing_ioc(iocs_col, enriched.value, enriched.ioc_type)
                if not raced_existing:
                    raise _PersistenceWriteError(sanitize_error_message(dup_err)) from dup_err
                raced_prev_rep = (raced_existing.get("enrichment") or {}).get("reputation_score")
                enriched.risk = None
                enriched = merge_ioc_records(enriched, raced_existing)
                enriched.canonical_value = enriched.canonical_value or canon
                enriched.mitre_mappings = get_mitre_mapping_for_ioc(enriched)
                raced_risk = await recompute_ioc_risk_preserving_state(
                    ioc_item=enriched,
                    existing_doc=raced_existing,
                    correlations_col=correlations_col,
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
                try:
                    await iocs_col.update_one(
                        target_filter,
                        {"$set": update_payload},
                        upsert=False,
                    )
                except Exception as db_err:
                    raise _PersistenceWriteError(sanitize_error_message(db_err)) from db_err
                outcome = "updated"
            except Exception as db_err:
                raise _PersistenceWriteError(sanitize_error_message(db_err)) from db_err

        try:
            from app.services.correlation_engine import correlation_engine
            correlation_engine.fast_matcher.invalidate()
        except Exception:
            pass
        return outcome


async def process_and_merge_indicator(
    raw: Dict[str, Any],
    iocs_col: Any = None,
    enrich_external: bool = True,
) -> bool:
    """Normalizes, deduplicates, merges, enriches, and persists an indicator.

    Returns True if the indicator was inserted or updated in the database.
    Returns False if the indicator was an unchanged duplicate (0 writes performed).
    """
    try:
        outcome = await _process_and_merge_indicator_detailed(
            raw=raw,
            iocs_col=iocs_col,
            enrich_external=enrich_external,
        )
    except _PersistenceWriteError as wrapped:
        if wrapped.__cause__ is not None:
            raise wrapped.__cause__
        raise
    return outcome in ("inserted", "updated")


class _StopAwaitable:
    def __init__(self, task: Optional[asyncio.Task], timeout: float):
        self._task = task
        self._timeout = timeout

    def __await__(self):
        async def _wait():
            if self._task and not self._task.done():
                try:
                    await asyncio.wait_for(asyncio.shield(self._task), timeout=self._timeout)
                except (asyncio.CancelledError, asyncio.TimeoutError):
                    pass
                except Exception as e:
                    logger.warning(f"Error during scheduler task cancellation: {e}")
        return _wait().__await__()


class CTIScheduler:
    def __init__(self):
        self.otx = cti_registry.otx
        self.abuseipdb = cti_registry.abuseipdb
        self.virustotal = cti_registry.virustotal
        self.feodotracker = cti_registry.feodotracker
        self.urlhaus = cti_registry.urlhaus
        self.is_running = False
        self.is_collecting = False
        self._task: Optional[asyncio.Task] = None
        self._lock = asyncio.Lock()
        self._history_lock = asyncio.Lock()
        self.cycle_count = 0
        self.last_run_result: Optional[CollectionRunResult] = None

    @property
    def lock(self) -> asyncio.Lock:
        return self._lock

    async def _persist_collection_history(self, result: CollectionRunResult) -> bool:
        """Persists bounded collection run history in the active database abstraction."""
        try:
            async with self._history_lock:
                history_col = get_collection(COLLECTION_HISTORY_COLLECTION)
                entry = prepare_mongo_insert_doc(result.to_history_dict())
                await history_col.insert_one(entry)

                # Prune oldest records beyond bounded history limit
                docs = await history_col.find({}, {"_id": 1, "started_at": 1}).sort("started_at", -1).to_list(None)
                if len(docs) > COLLECTION_HISTORY_MAX_ENTRIES:
                    stale_ids = [d["_id"] for d in docs[COLLECTION_HISTORY_MAX_ENTRIES:] if d.get("_id") is not None]
                    if stale_ids:
                        await history_col.delete_many({"_id": {"$in": expand_id_candidates(stale_ids)}})
                return True
        except Exception as hist_err:
            logger.warning(f"Failed to persist CTI collection history: {sanitize_error_message(hist_err)}")
            return False

    async def get_collection_history(self, limit: int = 20) -> List[Dict[str, Any]]:
        """Reads bounded durable collection history newest-first from the active database."""
        safe_limit = max(1, min(100, int(limit)))
        history_col = get_collection(COLLECTION_HISTORY_COLLECTION)
        docs = await history_col.find().sort("started_at", -1).limit(safe_limit).to_list(safe_limit)
        cleaned: List[Dict[str, Any]] = []
        for d in docs:
            item = dict(d)
            if "_id" in item:
                item["_id"] = str(item["_id"])
            cleaned.append(item)
        return cleaned

    async def run_once(
        self,
        limit: int = 25,
        bypass_lock: bool = False,
        bulk_only: bool = False,
        trigger_type: Optional[str] = None,
    ) -> int:
        """Run single collection cycle across CTI feeds.

        Preserves existing integer return contract (indicators inserted + updated).
        """
        resolved_trigger = trigger_type or ("scheduled_bulk" if bulk_only else "manual_full")
        if bypass_lock:
            result = await self._run_once_internal_detailed(
                limit=limit,
                bulk_only=bulk_only,
                trigger_type=resolved_trigger,
            )
        else:
            async with self._lock:
                result = await self._run_once_internal_detailed(
                    limit=limit,
                    bulk_only=bulk_only,
                    trigger_type=resolved_trigger,
                )
        return result.indicators_updated

    async def sync_bulk_feeds(self, limit: int = 50, bypass_lock: bool = False) -> Dict[str, Any]:
        """Performs provider-aware bulk feed synchronization with truthful outcome reporting."""
        if bypass_lock:
            result = await self._run_once_internal_detailed(
                limit=limit,
                bulk_only=True,
                trigger_type="manual_bulk",
            )
        else:
            async with self._lock:
                result = await self._run_once_internal_detailed(
                    limit=limit,
                    bulk_only=True,
                    trigger_type="manual_bulk",
                )

        restricted = []
        if not getattr(self.urlhaus, "is_configured", lambda: False)():
            restricted.append("URLhaus (abuse.ch)")

        return {
            "status": result.status,
            "run_id": result.run_id,
            "trigger_type": result.trigger_type,
            "started_at": result.started_at,
            "completed_at": result.completed_at,
            "indicators_updated": result.indicators_updated,
            "timestamp": result.completed_at,
            "feed_providers_queried": list(result.queried_providers),
            "eligible_providers": list(result.eligible_providers),
            "attempted_providers": list(result.attempted_providers),
            "successful_providers": list(result.successful_providers),
            "failed_providers": list(result.failed_providers),
            "unreachable_providers": list(result.unreachable_providers),
            "received_count": result.received_count,
            "inserted_count": result.inserted_count,
            "updated_count": result.updated_count,
            "skipped_duplicates": result.skipped_duplicates,
            "processing_failed_count": result.processing_failed_count,
            "persistence_failed_count": result.persistence_failed_count,
            "failed_count": result.failed_count,
            "provider_outcomes": [p.to_dict() for p in result.provider_outcomes],
            "on_demand_providers": ["AbuseIPDB", "VirusTotal", "AlienVault OTX"],
            "restricted_providers": restricted,
            "provider_health": cti_registry.get_provider_health(),
            "error": result.error,
        }

    async def _run_once_internal(self, limit: int = 25, bulk_only: bool = False) -> int:
        result = await self._run_once_internal_detailed(
            limit=limit,
            bulk_only=bulk_only,
            trigger_type="scheduled_bulk" if bulk_only else "manual_full",
        )
        return result.indicators_updated

    async def _run_once_internal_detailed(
        self,
        limit: int = 25,
        bulk_only: bool = False,
        trigger_type: str = "manual_full",
    ) -> CollectionRunResult:
        started_at = datetime.utcnow().isoformat() + "Z"
        run_id = uuid.uuid4().hex
        logger.info(f"Executing CTI intelligence collection cycle (run_id={run_id[:8]}, bulk_only={bulk_only}, trigger={trigger_type})...")

        self.is_collecting = True
        provider_outcomes: List[ProviderCollectionOutcome] = []
        eligible_names: List[str] = []
        attempted_names: List[str] = []
        queried_names: List[str] = []
        successful_names: List[str] = []
        failed_names: List[str] = []
        unreachable_names: List[str] = []

        total_received = 0
        total_inserted = 0
        total_updated = 0
        total_skipped = 0
        total_proc_failed = 0
        total_persist_failed = 0
        run_error: Optional[str] = None

        try:
            iocs_col = get_collection("iocs")
            all_collectors = [self.otx, self.abuseipdb, self.virustotal, self.feodotracker, self.urlhaus]
            collectors = (
                [c for c in all_collectors if getattr(c, "supports_bulk_feed", False) is True]
                if bulk_only
                else all_collectors
            )

            for col in collectors:
                prov_name = getattr(col, "name", col.__class__.__name__)
                outcome = ProviderCollectionOutcome(provider_name=prov_name, eligible=True, attempted=True)
                eligible_names.append(prov_name)
                attempted_names.append(prov_name)
                provider_outcomes.append(outcome)

                # Reachability pre-check for bulk collectors
                if bulk_only and hasattr(col, "check_reachability"):
                    outcome.reachability_checked = True
                    try:
                        reachable = await col.check_reachability(timeout=4.0)
                    except Exception as reach_err:
                        sanitized = sanitize_error_message(reach_err)
                        logger.warning(f"[{prov_name}] Reachability probe failed: {sanitized}")
                        if hasattr(col, "record_network_error"):
                            col.record_network_error(type(reach_err).__name__)
                        outcome.reachable = False
                        outcome.fetch_status = "unreachable"
                        outcome.status = "unreachable"
                        outcome.error = f"Reachability probe failed: {sanitized}"
                        unreachable_names.append(prov_name)
                        failed_names.append(prov_name)
                        continue

                    if not reachable:
                        logger.warning(f"[{prov_name}] Live feed endpoint unreachable; skipping bulk sync.")
                        if hasattr(col, "record_network_error"):
                            col.record_network_error("Unreachable")
                        outcome.reachable = False
                        outcome.fetch_status = "unreachable"
                        outcome.status = "unreachable"
                        outcome.error = "Live feed endpoint unreachable"
                        unreachable_names.append(prov_name)
                        failed_names.append(prov_name)
                        continue
                    outcome.reachable = True

                # Actual upstream fetch
                queried_names.append(prov_name)
                try:
                    raw_indicators = await col.fetch_indicators(limit=limit)
                except Exception as fetch_err:
                    sanitized = sanitize_error_message(fetch_err)
                    logger.error(f"Error during ingestion from {prov_name}: {sanitized}")
                    outcome.fetch_status = "failed"
                    outcome.status = "failed"
                    outcome.error = sanitized
                    failed_names.append(prov_name)
                    continue

                if raw_indicators is None:
                    raw_indicators = []
                elif not isinstance(raw_indicators, list):
                    logger.error(f"Error during ingestion from {prov_name}: unexpected non-list response ({type(raw_indicators).__name__})")
                    outcome.fetch_status = "failed"
                    outcome.status = "failed"
                    outcome.error = f"Unexpected non-list collector response ({type(raw_indicators).__name__})"
                    failed_names.append(prov_name)
                    continue
                outcome.received_count = len(raw_indicators)
                total_received += len(raw_indicators)

                if len(raw_indicators) == 0:
                    outcome.fetch_status = "empty"
                    outcome.status = "success"
                    successful_names.append(prov_name)
                    continue

                outcome.fetch_status = "succeeded"
                ind_errors: List[str] = []
                for raw in raw_indicators:
                    try:
                        ind_outcome = await _process_and_merge_indicator_detailed(
                            raw,
                            iocs_col,
                            enrich_external=(not bulk_only),
                        )
                        origin_val = raw.get("data_origin") if isinstance(raw, dict) else None
                        if hasattr(origin_val, "value"):
                            origin_val = origin_val.value
                        origin_key = str(origin_val or "unknown")
                        outcome.origin_counts[origin_key] = outcome.origin_counts.get(origin_key, 0) + 1

                        if ind_outcome == "inserted":
                            outcome.inserted_count += 1
                            total_inserted += 1
                        elif ind_outcome == "updated":
                            outcome.updated_count += 1
                            total_updated += 1
                        else:
                            outcome.skipped_duplicates += 1
                            total_skipped += 1
                    except _PersistenceWriteError as persist_err:
                        outcome.persistence_failed_count += 1
                        total_persist_failed += 1
                        raw_val = raw.get("value") or raw.get("indicator") or "unknown" if isinstance(raw, dict) else "unknown"
                        safe_val = sanitize_error_message(raw_val)
                        err_msg = f"Persistence failed for '{safe_val}': {sanitize_error_message(persist_err)}"
                        logger.error(f"[{prov_name}] {err_msg}")
                        if len(ind_errors) < 3:
                            ind_errors.append(err_msg)
                    except Exception as ind_err:
                        outcome.processing_failed_count += 1
                        total_proc_failed += 1
                        raw_val = raw.get("value") or raw.get("indicator") or "unknown" if isinstance(raw, dict) else "unknown"
                        safe_val = sanitize_error_message(raw_val)
                        err_msg = sanitize_error_message(ind_err)
                        logger.warning(
                            f"Skipping malformed or failing indicator '{safe_val}' from {prov_name}: {err_msg}"
                        )
                        if len(ind_errors) < 3:
                            ind_errors.append(f"Processing failed for '{safe_val}': {err_msg}")

                prov_failed = outcome.processing_failed_count + outcome.persistence_failed_count
                prov_ok = outcome.inserted_count + outcome.updated_count + outcome.skipped_duplicates
                if prov_failed == 0:
                    outcome.status = "success"
                    successful_names.append(prov_name)
                elif prov_ok > 0:
                    outcome.status = "partial_success"
                    outcome.error = "; ".join(ind_errors) if ind_errors else f"{prov_failed} indicator(s) failed"
                else:
                    outcome.status = "failed"
                    outcome.error = "; ".join(ind_errors) if ind_errors else f"All {prov_failed} indicator(s) failed"
                    failed_names.append(prov_name)

            # Determine overall run status accurately
            if not eligible_names:
                overall_status = "no_eligible_providers"
            else:
                ok_count = sum(1 for p in provider_outcomes if p.status == "success")
                partial_count = sum(1 for p in provider_outcomes if p.status == "partial_success")
                fail_count = sum(1 for p in provider_outcomes if p.status in ("failed", "unreachable"))
                if fail_count == 0 and partial_count == 0:
                    overall_status = "success"
                elif ok_count == 0 and partial_count == 0:
                    overall_status = "failed"
                else:
                    overall_status = "partial_success"

            self.cycle_count += 1
            total_changed = total_inserted + total_updated
            if total_changed > 0:
                try:
                    from app.services.correlation_engine import correlation_engine
                    correlation_engine.fast_matcher.invalidate()
                except Exception:
                    pass

            completed_at = datetime.utcnow().isoformat() + "Z"
            result = CollectionRunResult(
                run_id=run_id,
                trigger_type=trigger_type,
                bulk_only=bulk_only,
                started_at=started_at,
                completed_at=completed_at,
                status=overall_status,
                eligible_providers=eligible_names,
                attempted_providers=attempted_names,
                queried_providers=queried_names,
                successful_providers=successful_names,
                failed_providers=failed_names,
                unreachable_providers=unreachable_names,
                received_count=total_received,
                inserted_count=total_inserted,
                updated_count=total_updated,
                skipped_duplicates=total_skipped,
                processing_failed_count=total_proc_failed,
                persistence_failed_count=total_persist_failed,
                provider_outcomes=provider_outcomes,
                error=run_error,
            )
            self.last_run_result = result
            await self._persist_collection_history(result)
            logger.info(
                f"CTI Ingestion cycle #{self.cycle_count} ({overall_status}) completed: "
                f"received={total_received}, inserted={total_inserted}, updated={total_updated}, "
                f"skipped={total_skipped}, proc_failed={total_proc_failed}, persist_failed={total_persist_failed}."
            )
            return result
        finally:
            self.is_collecting = False

    async def start(self, interval_seconds: int = 3600):
        if self.is_running:
            logger.warning("CTIScheduler is already running. Ignoring duplicate start call.")
            return
        self.is_running = True
        try:
            self._task = asyncio.current_task()
        except RuntimeError:
            pass
        logger.info(f"CTI Scheduled worker started. Interval: {interval_seconds}s")
        try:
            if settings.OFFLINE_DEMO_MODE:
                logger.info(
                    "OFFLINE_DEMO_MODE=True: skipping automatic startup and periodic external CTI ingestion."
                )
                while self.is_running:
                    try:
                        await asyncio.sleep(interval_seconds)
                    except asyncio.CancelledError:
                        break
                return

            # 1. Run initial collection cycle inside try/except CancelledError (bulk only)
            await self.run_once(bulk_only=True)
            # 2. Main periodic loop
            while self.is_running:
                try:
                    await asyncio.sleep(interval_seconds)
                    if not self.is_running:
                        break
                    if not settings.OFFLINE_DEMO_MODE:
                        await self.run_once(bulk_only=True)
                except asyncio.CancelledError:
                    break
                except Exception as e:
                    logger.error(f"Scheduler loop encountered error: {e}")
        except asyncio.CancelledError:
            logger.info("CTIScheduler received cancellation request.")
        finally:
            self.is_running = False

    def stop(self, timeout: float = 5.0) -> _StopAwaitable:
        self.is_running = False
        task = self._task
        if task and not task.done():
            task.cancel()
        self._task = None
        return _StopAwaitable(task, timeout)


cti_scheduler = CTIScheduler()
