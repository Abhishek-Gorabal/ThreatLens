from pydantic import BaseModel, Field, ConfigDict, BeforeValidator
from typing import Annotated, List, Optional, Dict, Any
from datetime import datetime
from enum import Enum
from app.database import coerce_object_id_str

PyObjectIdStr = Annotated[Optional[str], BeforeValidator(coerce_object_id_str)]

class IOCType(str, Enum):
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"

class ThreatSeverity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"

class CTISource(str, Enum):
    OTX = "AlienVault OTX"
    ABUSEIPDB = "AbuseIPDB"
    VIRUSTOTAL = "VirusTotal"
    FEODO_TRACKER = "Feodo Tracker (abuse.ch)"
    URLHAUS = "URLhaus (abuse.ch)"
    SIMULATED_FEED = "Simulated CTI Feed"
    LOCAL_OBSERVATION = "Local Observation"

class DataOrigin(str, Enum):
    LIVE_API = "live_api"
    CACHED_FEED = "cached_feed"
    CURATED_FALLBACK = "curated_fallback"
    SYNTHETIC = "synthetic"

class MitreReference(BaseModel):
    tactic: str
    tactic_id: str
    technique: str
    technique_id: str
    description: Optional[str] = None

class RiskBreakdown(BaseModel):
    base_severity: float = Field(0.0, description="Severity score 0-100")
    confidence: float = Field(0.0, description="Confidence factor 0-100")
    source_reliability: float = Field(0.0, description="Source reliability factor 0-100")
    recency_factor: float = Field(0.0, description="Decay based on sighting recency 0-100")
    correlation_factor: float = Field(0.0, description="Local network observation weight 0-100")
    ml_anomaly_score: Optional[float] = Field(None, description="Anomaly boost from ML detector 0-100 (None when unevaluated)")
    ml_evaluated: Optional[bool] = Field(None, description="True when ML anomaly evaluation actually produced ml_anomaly_score")
    final_score: float = Field(0.0, description="Combined weighted score 0-100")
    severity_label: ThreatSeverity = ThreatSeverity.LOW
    explanation: List[str] = Field(default_factory=list)

class IOCEnrichment(BaseModel):
    reputation_score: Optional[float] = Field(0.0, description="Reputation score 0-100")
    threat_category: str = Field("Unknown", description="e.g., C2, Phishing, Ransomware, Scanner")
    malware_families: List[str] = Field(default_factory=list)
    country: Optional[str] = None
    asn: Optional[str] = None
    isp: Optional[str] = None
    total_reports: int = 0
    last_reported: Optional[datetime] = None
    first_seen: Optional[datetime] = None
    is_simulated: bool = False
    data_origin: DataOrigin = DataOrigin.CURATED_FALLBACK

class IOCItem(BaseModel):
    id: PyObjectIdStr = Field(None, alias="_id")
    ioc_type: IOCType
    value: str
    canonical_value: Optional[str] = None
    source: str
    sources: List[str] = Field(default_factory=list)
    confidence: Optional[float] = Field(50.0, ge=0, le=100)
    raw_severity: Optional[ThreatSeverity] = Field(None, description="Original feed-reported severity tier used as immutable input for S")
    severity: ThreatSeverity = ThreatSeverity.MEDIUM
    enrichment: IOCEnrichment = Field(default_factory=IOCEnrichment)
    mitre_mappings: List[MitreReference] = Field(default_factory=list)
    risk: Optional[RiskBreakdown] = None
    tags: List[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)
    is_simulated: bool = False
    data_origin: DataOrigin = DataOrigin.CURATED_FALLBACK

    model_config = ConfigDict(populate_by_name=True)

class IOCFilter(BaseModel):
    ioc_type: Optional[IOCType] = None
    severity: Optional[ThreatSeverity] = None
    source: Optional[str] = None
    min_risk: Optional[float] = None
    search: Optional[str] = None
    is_simulated: Optional[bool] = None
    limit: int = 50
    skip: int = 0
