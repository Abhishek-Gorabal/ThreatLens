from fastapi import APIRouter, HTTPException
import math
from datetime import datetime
from typing import Dict, Any, Optional, Union
from pydantic import BaseModel, Field, field_validator
from app.models.ioc import RiskBreakdown, ThreatSeverity, IOCItem
from app.services.risk_scorer import calculate_risk_score
from app.config import settings

router = APIRouter(prefix="/scoring", tags=["Risk Scoring"])

_WEIGHT_KEYS = ("severity", "confidence", "reliability", "recency", "correlation")


class RiskCalculateRequest(BaseModel):
    value: str = Field("194.26.29.112", min_length=1)
    ioc_type: Optional[str] = None
    source: str = Field("AlienVault OTX", min_length=1)
    confidence: Optional[float] = Field(None, ge=0.0, le=100.0)
    severity: Optional[str] = "HIGH"
    raw_severity: Optional[str] = None
    legacy_base_severity: Optional[float] = Field(None, ge=0.0, le=100.0)
    previous_reputation: Optional[float] = Field(None, ge=0.0, le=100.0)
    reputation_score: Optional[float] = Field(None, ge=0.0, le=100.0)
    threat_category: str = "Suspicious Activity"
    correlation_strength: Optional[float] = Field(None, ge=0.0, le=100.0)
    ml_anomaly_score: Optional[float] = Field(None, ge=0.0, le=100.0)
    last_reported: Optional[Union[datetime, str, int, float]] = None
    created_at: Optional[Union[datetime, str, int, float]] = None
    use_stored_timestamps: bool = True
    weights: Optional[Dict[str, float]] = None

    @field_validator(
        "confidence",
        "reputation_score",
        "correlation_strength",
        "ml_anomaly_score",
        "legacy_base_severity",
        "previous_reputation",
    )
    @classmethod
    def validate_finite_metric(cls, v: Optional[float]) -> Optional[float]:
        if v is None:
            return None
        if not math.isfinite(v):
            raise ValueError("Metric values must be finite numbers.")
        return v

    @field_validator("severity", "raw_severity")
    @classmethod
    def validate_severity_label(cls, v: Optional[str], info) -> Optional[str]:
        if v is None:
            return "HIGH" if info.field_name == "severity" else None
        cleaned = v.strip().upper()
        if not cleaned:
            return "HIGH" if info.field_name == "severity" else None
        valid = {item.value for item in ThreatSeverity}
        if cleaned not in valid:
            raise ValueError(f"Severity must be one of {sorted(valid)}.")
        return cleaned

    @field_validator("last_reported", "created_at")
    @classmethod
    def validate_timestamp_field(cls, v: Any) -> Optional[datetime]:
        if v is None or (isinstance(v, str) and not v.strip()):
            return None
        from app.services.normalization import parse_timestamp_safe
        parsed = parse_timestamp_safe(v, cap_future=True)
        if parsed is None:
            raise ValueError("Timestamp must be a valid ISO-8601 date or Unix epoch.")
        return parsed

    @field_validator("weights")
    @classmethod
    def validate_weights(cls, v: Optional[Dict[str, float]]) -> Optional[Dict[str, float]]:
        if v is None:
            return None
        missing = [k for k in _WEIGHT_KEYS if k not in v]
        if missing:
            raise ValueError(f"Missing required weight keys: {', '.join(missing)}.")
        cleaned: Dict[str, float] = {}
        for k in _WEIGHT_KEYS:
            val = v[k]
            if not math.isfinite(val) or val < 0.0:
                raise ValueError(f"Weight '{k}' must be a finite non-negative number.")
            cleaned[k] = float(val)
        if sum(cleaned.values()) <= 0.0:
            raise ValueError("Custom weights must sum to a positive value.")
        return cleaned


@router.get("/weights")
async def get_current_weights():
    return {
        "severity": settings.WEIGHT_SEVERITY,
        "confidence": settings.WEIGHT_CONFIDENCE,
        "reliability": settings.WEIGHT_RELIABILITY,
        "recency": settings.WEIGHT_RECENCY,
        "correlation": settings.WEIGHT_CORRELATION,
        "formula": "Risk = 100 * (w_s*Severity + w_c*Confidence + w_r*Reliability + w_t*Recency + w_k*Correlation)"
    }

@router.post("/calculate", response_model=RiskBreakdown)
async def evaluate_risk_scoring(payload: RiskCalculateRequest):
    from app.services.normalization import normalize_raw_indicator, parse_timestamp_safe
    from app.database import get_collection, find_existing_ioc

    raw_ioc = {
        "value": payload.value,
        "ioc_type": payload.ioc_type,
        "source": payload.source,
        "confidence": payload.confidence,
        "severity": payload.severity or "HIGH",
        "raw_severity": payload.raw_severity,
        "reputation_score": payload.reputation_score,
        "threat_category": payload.threat_category,
    }
    try:
        ioc_item = normalize_raw_indicator(raw_ioc)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Invalid indicator format: {str(e)}")

    # Preserve unavailable metrics as None rather than silent normalization defaults (70/50)
    ioc_item.confidence = float(payload.confidence) if payload.confidence is not None else None
    ioc_item.enrichment.reputation_score = float(payload.reputation_score) if payload.reputation_score is not None else None

    if payload.raw_severity is not None:
        ioc_item.raw_severity = ThreatSeverity(payload.raw_severity)
    elif payload.legacy_base_severity is not None:
        ioc_item.raw_severity = None
        ioc_item.risk = RiskBreakdown(base_severity=float(payload.legacy_base_severity))

    resolved_last_reported = payload.last_reported
    resolved_created_at = payload.created_at
    if resolved_last_reported is None and resolved_created_at is None and payload.use_stored_timestamps:
        try:
            iocs_col = get_collection("iocs")
            existing = await find_existing_ioc(iocs_col, ioc_item.value, ioc_item.ioc_type)
            if isinstance(existing, dict):
                enr = existing.get("enrichment") if isinstance(existing.get("enrichment"), dict) else {}
                resolved_last_reported = parse_timestamp_safe(enr.get("last_reported"))
                resolved_created_at = parse_timestamp_safe(existing.get("created_at"))
        except Exception:
            pass

    ioc_item.enrichment.last_reported = resolved_last_reported
    if resolved_created_at is not None:
        ioc_item.created_at = resolved_created_at
    recency_unavailable = resolved_last_reported is None and resolved_created_at is None

    result = calculate_risk_score(
        ioc_item=ioc_item,
        correlation_strength=payload.correlation_strength,
        ml_anomaly_score=payload.ml_anomaly_score,
        custom_weights=payload.weights,
        previous_reputation=payload.previous_reputation if ioc_item.raw_severity is None else None,
        recency_unavailable=recency_unavailable,
    )
    return result
