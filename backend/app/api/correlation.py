from fastapi import APIRouter, HTTPException, Query, Depends
from typing import List, Optional
from app.models.correlation import CorrelationResult
from app.models.user import UserBase
from app.database import get_collection, prepare_mongo_insert_doc, expand_id_candidates
from app.services.correlation_engine import correlation_engine
from app.services.telemetry_generator import generate_telemetry_batch
from app.api.auth import get_current_user, get_user_role, require_roles

router = APIRouter(prefix="/correlation", tags=["Correlation Engine"])


async def resolve_incident_provenance(incident: CorrelationResult, telemetry_col) -> CorrelationResult:
    """Derives actual evidence provenance from underlying matched telemetry records."""
    matched_ids = incident.matched_telemetry_ids or []
    if not matched_ids:
        if incident.is_simulated:
            incident.provenance = "SIMULATED BASELINE"
            incident.evidence_origins = ["synthetic_sample"]
        else:
            incident.provenance = "PROVENANCE UNKNOWN"
            incident.evidence_origins = []
        return incident

    unique_matched_ids = list({str(mid) for mid in matched_ids})
    id_candidates = expand_id_candidates(unique_matched_ids)
    cursor = telemetry_col.find({"_id": {"$in": id_candidates}})
    telem_docs = await cursor.to_list(len(unique_matched_ids))

    if not telem_docs or len(telem_docs) < len(unique_matched_ids):
        incident.provenance = "PROVENANCE UNKNOWN"
        incident.evidence_origins = []
        return incident

    origins = set()
    for t in telem_docs:
        orig = t.get("data_origin")
        is_sim = t.get("is_simulated", False)
        if is_sim or orig == "synthetic_sample" or orig is None:
            origins.add("synthetic_sample")
        elif orig == "live_capture":
            origins.add("live_capture")
        elif orig == "imported_file":
            origins.add("imported_file")
        else:
            origins.add("unknown")

    incident.evidence_origins = sorted(list(origins))
    known_origins = [o for o in incident.evidence_origins if o != "unknown"]

    if len(known_origins) > 1:
        incident.provenance = "MIXED EVIDENCE"
    elif "live_capture" in known_origins:
        incident.provenance = "LIVE EVIDENCE"
    elif "imported_file" in known_origins:
        incident.provenance = "IMPORTED EVIDENCE"
    elif "synthetic_sample" in known_origins:
        incident.provenance = "SIMULATED BASELINE"
    else:
        incident.provenance = "PROVENANCE UNKNOWN"

    return incident


def _derive_severity_tier(score: float) -> str:
    if score >= 80.0:
        return "CRITICAL"
    if score >= 60.0:
        return "HIGH"
    if score >= 40.0:
        return "MEDIUM"
    if score >= 20.0:
        return "LOW"
    return "INFORMATIONAL"


async def _align_incident_with_authoritative_ioc_risk(incident: CorrelationResult, iocs_col) -> CorrelationResult:
    """Keeps API response risk_score and severity consistent with the linked IOC's authoritative risk record."""
    ioc_doc = await iocs_col.find_one({"value": incident.ioc_value})
    if ioc_doc and isinstance(ioc_doc.get("risk"), dict) and ioc_doc["risk"].get("final_score") is not None:
        ioc_risk = ioc_doc["risk"]
        ioc_k = float(ioc_risk.get("correlation_factor") or 0.0)
        # Only override stale incident risk from IOC if IOC reflects correlated risk; otherwise fill missing severity
        if ioc_k > 0.0 or incident.correlation_strength == 0.0:
            incident.risk_score = float(ioc_risk["final_score"])
            raw_lbl = ioc_risk.get("severity_label") or ioc_doc.get("severity") or _derive_severity_tier(incident.risk_score)
            incident.severity = raw_lbl.value if hasattr(raw_lbl, "value") else str(raw_lbl)
        elif not incident.severity:
            incident.severity = _derive_severity_tier(incident.risk_score)
    elif not incident.severity:
        incident.severity = _derive_severity_tier(incident.risk_score)
    return incident


@router.get("/events", response_model=List[CorrelationResult])
async def list_correlated_events(
    limit: int = Query(50, ge=1, le=100),
    current_user: UserBase = Depends(get_current_user),
):
    correlations_col = get_collection("correlations")
    if get_user_role(current_user) != "viewer":
        count = await correlations_col.count_documents({})
        if count == 0:
            # Auto-bootstrap telemetry and run initial correlation
            telemetry_col = get_collection("telemetry")
            t_count = await telemetry_col.count_documents({})
            if t_count == 0:
                iocs_col = get_collection("iocs")
                ioc_docs = await iocs_col.find().to_list(10)
                logs = generate_telemetry_batch(count=60, include_ioc_matches=True, target_iocs=ioc_docs)
                await telemetry_col.insert_many([prepare_mongo_insert_doc(l.model_dump(by_alias=True)) for l in logs])
            await correlation_engine.run_global_correlation()

    cursor = correlations_col.find().limit(limit)
    docs = await cursor.to_list()
    results = [CorrelationResult(**doc) for doc in docs]
    telemetry_col = get_collection("telemetry")
    iocs_col = get_collection("iocs")
    for r in results:
        await resolve_incident_provenance(r, telemetry_col)
        await _align_incident_with_authoritative_ioc_risk(r, iocs_col)
    return results

@router.post("/analyze", response_model=List[CorrelationResult], dependencies=[Depends(require_roles(["admin", "analyst"]))])
async def trigger_correlation_analysis():
    results = await correlation_engine.run_global_correlation()
    telemetry_col = get_collection("telemetry")
    iocs_col = get_collection("iocs")
    for r in results:
        await resolve_incident_provenance(r, telemetry_col)
        await _align_incident_with_authoritative_ioc_risk(r, iocs_col)
    return results

@router.get("/{incident_id}", response_model=CorrelationResult)
async def get_correlation_by_id(incident_id: str):
    correlations_col = get_collection("correlations")
    doc = await correlations_col.find_one({"incident_id": incident_id})
    if not doc:
        # Fallback query by ioc_value
        doc = await correlations_col.find_one({"ioc_value": incident_id})
    if not doc:
        raise HTTPException(status_code=404, detail="Correlation incident not found")
    res = CorrelationResult(**doc)
    telemetry_col = get_collection("telemetry")
    iocs_col = get_collection("iocs")
    await resolve_incident_provenance(res, telemetry_col)
    await _align_incident_with_authoritative_ioc_risk(res, iocs_col)
    return res
