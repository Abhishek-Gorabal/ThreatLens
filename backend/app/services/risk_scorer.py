import math
from datetime import datetime
from typing import List, Dict, Any, Optional, Tuple
from app.models.ioc import IOCItem, ThreatSeverity, RiskBreakdown
from app.config import settings

SEVERITY_WEIGHT_MAP = {
    ThreatSeverity.CRITICAL: 1.0,
    ThreatSeverity.HIGH: 0.80,
    ThreatSeverity.MEDIUM: 0.50,
    ThreatSeverity.LOW: 0.25,
    ThreatSeverity.INFORMATIONAL: 0.10
}

SOURCE_RELIABILITY_MAP = {
    "VirusTotal": 0.95,
    "AbuseIPDB": 0.90,
    "AlienVault OTX": 0.85,
    "Feodo Tracker (abuse.ch)": 0.95,
    "URLhaus (abuse.ch)": 0.92,
    "Simulated CTI Feed": 0.75,
    "Local Observation": 0.80,
    "Unverified / Unknown Submission": 0.40,
    "Analyst Manual Submission": 0.50
}

async def resolve_preserved_correlation_and_ml(
    ioc_item: IOCItem,
    existing_doc: Optional[Dict[str, Any]] = None,
    correlations_col: Any = None,
    requested_corr: Optional[float] = None,
    requested_ml: Optional[float] = None,
) -> Tuple[Optional[float], Optional[float]]:
    """Resolves authoritative correlation_strength and ml_anomaly_score without inventing missing evaluations."""
    corr_doc: Optional[Dict[str, Any]] = None
    if correlations_col is not None:
        corr_doc = await correlations_col.find_one({"ioc_value": ioc_item.value})
        if not corr_doc and ioc_item.canonical_value and ioc_item.canonical_value != ioc_item.value:
            corr_doc = await correlations_col.find_one({"ioc_value": ioc_item.canonical_value})
        if not corr_doc and existing_doc and existing_doc.get("_id"):
            corr_doc = await correlations_col.find_one({"ioc_id": str(existing_doc["_id"])})

    existing_risk = (
        existing_doc.get("risk")
        if isinstance(existing_doc, dict) and isinstance(existing_doc.get("risk"), dict)
        else None
    )

    if requested_ml is not None:
        resolved_ml: Optional[float] = float(requested_ml)
    elif existing_risk is not None:
        ml_raw = existing_risk.get("ml_anomaly_score")
        ml_eval = existing_risk.get("ml_evaluated")
        if ml_eval is True and ml_raw is not None:
            resolved_ml = float(ml_raw)
        elif ml_eval is False:
            resolved_ml = None
        elif ml_raw is not None and (float(ml_raw) > 0.0 or corr_doc is not None):
            # Legacy compatibility: trust non-zero ML or zero ML paired with a correlation record
            resolved_ml = float(ml_raw)
        else:
            resolved_ml = None
    else:
        resolved_ml = None

    if requested_corr is not None:
        resolved_corr: Optional[float] = float(requested_corr)
    elif isinstance(corr_doc, dict) and corr_doc.get("correlation_strength") is not None:
        resolved_corr = float(corr_doc["correlation_strength"])
    elif existing_risk is not None and float(existing_risk.get("correlation_factor") or 0.0) > 0.0:
        ml_part = 0.3 * max(0.0, min(100.0, resolved_ml)) if resolved_ml is not None else 0.0
        inferred_corr = (float(existing_risk["correlation_factor"]) - ml_part) / 0.7
        resolved_corr = round(max(0.0, min(100.0, inferred_corr)), 2)
    else:
        resolved_corr = None

    return resolved_corr, resolved_ml


async def recompute_ioc_risk_preserving_state(
    ioc_item: IOCItem,
    existing_doc: Optional[Dict[str, Any]] = None,
    correlations_col: Any = None,
    requested_corr: Optional[float] = None,
    requested_ml: Optional[float] = None,
    previous_reputation: Optional[float] = None,
) -> RiskBreakdown:
    """Resolves preserved correlation/ML metrics and computes IOC risk idempotently."""
    preserved_corr, preserved_ml = await resolve_preserved_correlation_and_ml(
        ioc_item=ioc_item,
        existing_doc=existing_doc,
        correlations_col=correlations_col,
        requested_corr=requested_corr,
        requested_ml=requested_ml,
    )
    return calculate_risk_score(
        ioc_item=ioc_item,
        correlation_strength=preserved_corr,
        ml_anomaly_score=preserved_ml,
        previous_reputation=previous_reputation,
    )


def calculate_risk_score(
    ioc_item: IOCItem,
    correlation_strength: Optional[float] = None,
    ml_anomaly_score: Optional[float] = None,
    custom_weights: Optional[Dict[str, float]] = None,
    previous_reputation: Optional[float] = None,
    recency_unavailable: bool = False,
) -> RiskBreakdown:
    """
    Computes explainable weighted risk score strictly according to the VTU approved synopsis:
    Risk = 100 * (w_s*Severity + w_c*Confidence + w_r*Reliability + w_t*Recency + w_k*Correlation)
    """
    w = custom_weights or {
        "severity": settings.WEIGHT_SEVERITY,
        "confidence": settings.WEIGHT_CONFIDENCE,
        "reliability": settings.WEIGHT_RELIABILITY,
        "recency": settings.WEIGHT_RECENCY,
        "correlation": settings.WEIGHT_CORRELATION,
    }

    # Normalize weights so sum is 1.0
    total_w = sum(w.values()) or 1.0
    w_s = w["severity"] / total_w
    w_c = w["confidence"] / total_w
    w_r = w["reliability"] / total_w
    w_t = w["recency"] / total_w
    w_k = w["correlation"] / total_w

    # 1. Normalized Severity factor S in [0, 1]
    # Use raw_severity when present. If raw_severity is None on an already-scored legacy record (risk exists),
    # never treat computed composite ioc_item.severity as fresh raw feed evidence.
    rep_available = ioc_item.enrichment.reputation_score is not None
    rep_val = float(ioc_item.enrichment.reputation_score) if rep_available else 0.0
    rep_factor = min(1.0, max(0.0, rep_val / 100.0))
    if ioc_item.raw_severity is not None:
        input_severity_label = ioc_item.raw_severity.value
        raw_sev = SEVERITY_WEIGHT_MAP.get(ioc_item.raw_severity, 0.5)
        S = 0.6 * raw_sev + 0.4 * rep_factor
    elif ioc_item.risk is not None:
        # Legacy already-scored record with no raw_severity: preserve prior base_severity
        # (adjusted only for verified reputation delta if provided) without guessing raw_severity.
        base_s = min(1.0, max(0.0, float(ioc_item.risk.base_severity) / 100.0))
        if previous_reputation is not None:
            prev_rep_factor = min(1.0, max(0.0, float(previous_reputation) / 100.0))
            base_s = min(1.0, max(0.0, base_s + 0.4 * (rep_factor - prev_rep_factor)))
        S = base_s
        input_severity_label = None
    else:
        input_severity_label = ioc_item.severity.value
        raw_sev = SEVERITY_WEIGHT_MAP.get(ioc_item.severity, 0.5)
        S = 0.6 * raw_sev + 0.4 * rep_factor

    # 2. Confidence factor C in [0, 1]
    conf_val = float(ioc_item.confidence) if ioc_item.confidence is not None else 0.0
    C = min(1.0, max(0.0, conf_val / 100.0))

    # 3. Source Reliability factor R in [0, 1]
    R = SOURCE_RELIABILITY_MAP.get(ioc_item.source, 0.80)

    # 4. Temporal Recency factor T in [0, 1]
    # Exponential decay: T = e^(-lambda * delta_days)
    if recency_unavailable:
        delta_days = None
        T = 0.0
    else:
        delta_days = 0.0
        ref_time = ioc_item.enrichment.last_reported or ioc_item.created_at or datetime.utcnow()
        if ref_time and ref_time.tzinfo is not None:
            from datetime import timezone
            ref_time = ref_time.astimezone(timezone.utc).replace(tzinfo=None)
        delta_seconds = max(0.0, (datetime.utcnow() - ref_time).total_seconds())
        delta_days = delta_seconds / 86400.0
        lambda_decay = 0.05  # half-life ~ 14 days
        T = math.exp(-lambda_decay * delta_days)

    # 5. Correlation factor K in [0, 1]
    # Blends network correlation strength with ML anomaly boost
    eff_corr = float(correlation_strength) if correlation_strength is not None else 0.0
    ml_is_evaluated = ml_anomaly_score is not None
    eff_ml = max(0.0, min(100.0, float(ml_anomaly_score))) if ml_is_evaluated else 0.0
    norm_corr = min(1.0, max(0.0, eff_corr / 100.0))
    norm_ml = min(1.0, max(0.0, eff_ml / 100.0))
    K = 0.7 * norm_corr + 0.3 * norm_ml

    # Final Combined Weighted Score (0 to 100)
    final_score = 100.0 * (
        (w_s * S) +
        (w_c * C) +
        (w_r * R) +
        (w_t * T) +
        (w_k * K)
    )
    final_score = max(0.0, min(100.0, final_score))

    # Determine qualitative severity label
    if final_score >= 80.0:
        label = ThreatSeverity.CRITICAL
    elif final_score >= 60.0:
        label = ThreatSeverity.HIGH
    elif final_score >= 40.0:
        label = ThreatSeverity.MEDIUM
    elif final_score >= 20.0:
        label = ThreatSeverity.LOW
    else:
        label = ThreatSeverity.INFORMATIONAL

    # Detailed Explainability Insights
    conf_explain = f"{float(ioc_item.confidence):.1f}%" if ioc_item.confidence is not None else "Unavailable (0.0% fallback)"
    corr_explain = f"{eff_corr:.1f}%" if correlation_strength is not None else "Unavailable (0.0%)"
    ml_explain = f"{eff_ml:.1f}%" if ml_is_evaluated else "Unavailable (unevaluated)"
    rep_explain = f"{rep_val:.1f}% reputation." if rep_available else "reputation Unavailable (0.0% fallback)."
    sev_explain = (
        f"{input_severity_label} tier & {rep_explain}"
        if input_severity_label is not None
        else f"Legacy severity component preserved (composite tier excluded) & {rep_explain}"
    )
    recency_explain = (
        f"{delta_days:.1f} days elapsed since first/last sighting."
        if delta_days is not None
        else "Observation timestamp unavailable (0.0% fallback)."
    )
    explanations = [
        f"Base Severity Component: {S * 100.0:.1f}/100 (Weight: {w_s:.2f}) - {sev_explain}",
        f"Source Confidence: {C * 100.0:.1f}/100 (Weight: {w_c:.2f}) - Feed reported confidence {conf_explain}.",
        f"Source Reliability: {R * 100.0:.1f}/100 (Weight: {w_r:.2f}) - Collector reputation index for {ioc_item.source}.",
        f"Temporal Recency Decay: {T * 100.0:.1f}/100 (Weight: {w_t:.2f}) - {recency_explain}",
        f"Local Correlation Strength: {K * 100.0:.1f}/100 (Weight: {w_k:.2f}) - Local network telemetry matches ({corr_explain}) and ML anomaly boost ({ml_explain})."
    ]

    if K > 0.4:
        explanations.append(
            f"HIGH OPERATIONAL IMPACT: Correlated against active internal endpoints, elevating priority to {label.value}."
        )

    return RiskBreakdown(
        base_severity=round(S * 100.0, 2),
        confidence=round(C * 100.0, 2),
        source_reliability=round(R * 100.0, 2),
        recency_factor=round(T * 100.0, 2),
        correlation_factor=round(K * 100.0, 2),
        ml_anomaly_score=round(eff_ml, 2) if ml_is_evaluated else None,
        ml_evaluated=ml_is_evaluated,
        final_score=round(final_score, 2),
        severity_label=label,
        explanation=explanations
    )
