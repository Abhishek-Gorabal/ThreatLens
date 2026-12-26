from pydantic import BaseModel, Field, ConfigDict, BeforeValidator
from typing import Annotated, List, Dict, Any, Optional
from datetime import datetime
from app.database import coerce_object_id_str

PyObjectIdStr = Annotated[Optional[str], BeforeValidator(coerce_object_id_str)]

class CorrelatedNode(BaseModel):
    id: str
    label: str
    node_type: str  # ioc, host, log, mitre_technique
    severity: str = "MEDIUM"
    details: Dict[str, Any] = Field(default_factory=dict)

class CorrelatedLink(BaseModel):
    source: str
    target: str
    relationship: str  # observed_in, communicates_with, maps_to, triggers
    weight: float = 1.0

class CorrelationResult(BaseModel):
    id: PyObjectIdStr = Field(None, alias="_id")
    incident_id: str
    title: str
    ioc_id: str
    ioc_value: str
    ioc_type: str
    observed_time_window_start: datetime
    observed_time_window_end: datetime
    matched_events_count: int
    matched_telemetry_ids: List[str] = Field(default_factory=list)
    affected_hosts: List[str] = Field(default_factory=list)
    correlation_strength: float = Field(0.0, description="Correlation strength 0-100")
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    explanation: str
    risk_score: float
    severity: Optional[str] = Field(None, description="Authoritative severity classification synchronized with IOC risk.severity_label")
    nodes: List[CorrelatedNode] = Field(default_factory=list)
    links: List[CorrelatedLink] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=datetime.utcnow)
    is_simulated: bool = False
    evidence_origins: List[str] = Field(default_factory=list)
    provenance: Optional[str] = Field(None, description="Derived evidence provenance: LIVE EVIDENCE, IMPORTED EVIDENCE, SIMULATED BASELINE, MIXED EVIDENCE, PROVENANCE UNKNOWN")

    model_config = ConfigDict(populate_by_name=True)
