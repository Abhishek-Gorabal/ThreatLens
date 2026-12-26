from pydantic import BaseModel, Field, ConfigDict, field_validator, BeforeValidator
from typing import Annotated, Optional, Dict, Any, List
from datetime import datetime
from enum import Enum
import ipaddress
import re
from app.database import coerce_object_id_str

PyObjectIdStr = Annotated[Optional[str], BeforeValidator(coerce_object_id_str)]

def _clean_defang(val: Optional[str]) -> Optional[str]:
    if not val:
        return val
    cleaned = str(val).strip()
    cleaned = re.sub(r"\[\.\]", ".", cleaned)
    cleaned = re.sub(r"\(\.\)", ".", cleaned)
    cleaned = re.sub(r"^hxxp", "http", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^meht", "them", cleaned, flags=re.IGNORECASE)
    return cleaned

class TelemetryDataOrigin(str, Enum):
    LIVE_CAPTURE = "live_capture"
    IMPORTED_FILE = "imported_file"
    SYNTHETIC_SAMPLE = "synthetic_sample"

class TelemetrySourceType(str, Enum):
    FIREWALL = "firewall"
    ZEEK_CONN = "zeek_conn"
    ZEEK_DNS = "zeek_dns"
    ZEEK_HTTP = "zeek_http"
    SYSLOG = "syslog"
    ENDPOINT_EDR = "endpoint_edr"
    SIMULATED_LOG = "simulated_log"
    SURICATA = "suricata"

class TelemetryLog(BaseModel):
    id: PyObjectIdStr = Field(None, alias="_id")
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    source_type: TelemetrySourceType
    src_ip: str
    dst_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str = "TCP"
    action: str = "ALLOW"  # ALLOW, BLOCK, ALERT
    domain: Optional[str] = None
    url: Optional[str] = None
    file_hash: Optional[str] = None
    host_name: Optional[str] = "internal-workstation-01"
    process_name: Optional[str] = None
    bytes_sent: int = 0
    bytes_received: int = 0
    is_simulated: bool = False
    data_origin: TelemetryDataOrigin = TelemetryDataOrigin.IMPORTED_FILE
    raw_message: Optional[str] = None

    # Ingestion & Reconciler Tracking
    event_hash: Optional[str] = None
    sensor_id: Optional[str] = None
    source_event_id: Optional[str] = None
    correlation_status: str = "pending"  # pending, processed, correlation_failed
    correlation_attempts: int = 0
    correlation_error: Optional[str] = None
    claimed_by: Optional[str] = None
    claimed_until: Optional[datetime] = None
    lease_token: Optional[str] = None

    model_config = ConfigDict(populate_by_name=True)

class TelemetryIngestEvent(BaseModel):
    timestamp: Optional[datetime] = None
    source_type: TelemetrySourceType = TelemetrySourceType.FIREWALL
    src_ip: str
    dst_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str = "TCP"
    action: str = "ALLOW"
    domain: Optional[str] = None
    url: Optional[str] = None
    file_hash: Optional[str] = None
    host_name: Optional[str] = None
    process_name: Optional[str] = None
    bytes_sent: int = 0
    bytes_received: int = 0
    raw_message: Optional[str] = None
    sensor_id: Optional[str] = None
    source_event_id: Optional[str] = None
    data_origin: Optional[TelemetryDataOrigin] = None
    allow_duplicates: bool = False

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def validate_ip_address(cls, v: str) -> str:
        if not v or not str(v).strip():
            raise ValueError("IP address cannot be empty.")
        cleaned = _clean_defang(str(v).strip())
        try:
            ipaddress.ip_address(cleaned)
            return cleaned
        except ValueError:
            raise ValueError(f"Invalid IPv4/IPv6 address: '{v}'")

    @field_validator("src_port", "dst_port")
    @classmethod
    def validate_port_range(cls, v: Optional[int]) -> Optional[int]:
        if v is not None and not (1 <= int(v) <= 65535):
            raise ValueError(f"Port number {v} out of valid range (1-65535)")
        return v

    @field_validator("domain", "url")
    @classmethod
    def defang_url_and_domain(cls, v: Optional[str]) -> Optional[str]:
        if not v:
            return v
        return _clean_defang(str(v).strip())

    @field_validator("action")
    @classmethod
    def normalize_action(cls, v: str) -> str:
        return (v or "ALLOW").strip().upper()

    model_config = ConfigDict(populate_by_name=True)

class TelemetryBatchIngestRequest(BaseModel):
    events: List[Dict[str, Any]] = Field(..., description="List of raw telemetry log items (max 500)")
    allow_duplicates: bool = False

class TelemetryItemResult(BaseModel):
    index: int = 0
    status: str  # ingested, duplicate, error
    event_hash: Optional[str] = None
    matched: bool = False
    matched_iocs: List[str] = Field(default_factory=list)
    correlation_status: str = "pending"  # processed, correlated, retrying, skipped
    incident_ids: List[str] = Field(default_factory=list)
    detail: Optional[str] = None
    error: Optional[str] = None
    field: Optional[str] = None

class TelemetryBatchIngestResponse(BaseModel):
    status: str = "success"  # success, partial_success, rejected
    total_submitted: int = 0
    total_received: int = 0
    accepted: int = 0
    accepted_count: int = 0
    duplicates_skipped: int = 0
    errors_count: int = 0
    rejected_count: int = 0
    matched_count: int = 0
    correlated_incident_ids: List[str] = Field(default_factory=list)
    results: List[TelemetryItemResult] = Field(default_factory=list)
    partial_success: bool = False

class AlertEvent(BaseModel):
    id: Optional[str] = Field(None, alias="_id")
    title: str
    severity: str
    source: str
    ioc_value: str
    ioc_type: str
    matched_logs_count: int = 0
    correlated_hosts: List[str] = Field(default_factory=list)
    risk_score: float = 0.0
    created_at: datetime = Field(default_factory=datetime.utcnow)
    status: str = "ACTIVE"  # ACTIVE, INVESTIGATING, RESOLVED, FALSE_POSITIVE
    is_simulated: bool = False

    model_config = ConfigDict(populate_by_name=True)
