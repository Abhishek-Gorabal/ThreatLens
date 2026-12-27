import re
import ipaddress
import hashlib
from urllib.parse import urlsplit, urlunsplit
from typing import Dict, Any, Optional, Union, List
from datetime import datetime, timezone
from app.models.ioc import IOCItem, IOCType, ThreatSeverity, IOCEnrichment, DataOrigin, RiskBreakdown
from app.models.alert import TelemetryLog, TelemetryIngestEvent, TelemetrySourceType, TelemetryDataOrigin
from app.services.risk_scorer import SOURCE_RELIABILITY_MAP

IP_REGEX = re.compile(r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$")
DOMAIN_REGEX = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")
MD5_REGEX = re.compile(r"^[a-fA-F0-9]{32}$")
SHA1_REGEX = re.compile(r"^[a-fA-F0-9]{40}$")
SHA256_REGEX = re.compile(r"^[a-fA-F0-9]{64}$")

MAX_IOC_LENGTH = 2048

# Provenance quality ranking: live_api (4) > cached_feed (3) > curated_fallback (2) > synthetic (1)
ORIGIN_PRECEDENCE: Dict[str, int] = {
    DataOrigin.LIVE_API.value: 4,
    DataOrigin.CACHED_FEED.value: 3,
    DataOrigin.CURATED_FALLBACK.value: 2,
    DataOrigin.SYNTHETIC.value: 1,
}

GENERIC_THREAT_CATEGORIES = {
    "",
    "unknown",
    "unspecified activity",
    "unverified indicator",
    "generic",
    "other",
    "threat",
    "malicious",
}

SEVERITY_RANK: Dict[str, int] = {
    ThreatSeverity.INFORMATIONAL.value: 1,
    ThreatSeverity.LOW.value: 2,
    ThreatSeverity.MEDIUM.value: 3,
    ThreatSeverity.HIGH.value: 4,
    ThreatSeverity.CRITICAL.value: 5,
}

GENERIC_MANUAL_SOURCES = {
    "Unverified / Unknown Submission",
    "Analyst Manual Submission",
    "Analyst On-Demand",
}


def _parse_optional_severity(val: Any) -> Optional[ThreatSeverity]:
    if val is None:
        return None
    raw_str = val.value if hasattr(val, "value") else str(val)
    cleaned = raw_str.strip().upper()
    if not cleaned:
        return None
    try:
        return ThreatSeverity(cleaned)
    except ValueError:
        return None


def max_severity_tier(a: Optional[ThreatSeverity], b: Optional[ThreatSeverity]) -> Optional[ThreatSeverity]:
    if a is None:
        return b
    if b is None:
        return a
    return a if SEVERITY_RANK.get(a.value, 0) >= SEVERITY_RANK.get(b.value, 0) else b

def _merge_unique_strings(list_a: List[str], list_b: List[str]) -> List[str]:
    """Deduplicates strings case-insensitively while preserving insertion order."""
    seen = set()
    result = []
    for item in list_a + list_b:
        s = str(item).strip()
        if s and s.lower() not in seen:
            seen.add(s.lower())
            result.append(s)
    return result

def defang_clean(val: str) -> str:
    """Removes standard cybersecurity defanging brackets e.g. 1[.]1[.]1[.]1 or hxxp://"""
    if not val:
        return ""
    cleaned = val.strip()
    cleaned = re.sub(r"\[\.\]", ".", cleaned)
    cleaned = re.sub(r"\(\.\)", ".", cleaned)
    cleaned = re.sub(r"^hxxp", "http", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^meht", "them", cleaned, flags=re.IGNORECASE)
    return cleaned


def canonicalize_ioc_value(value: Any, ioc_type: Optional[Union[IOCType, str]] = None) -> str:
    """Computes a type-aware canonical identity key without corrupting case-sensitive URL paths.

    - IP (IPv4/IPv6): canonical RFC 5952 representation via ipaddress.ip_address.
    - DOMAIN: lowercased hostname (trailing dot stripped).
    - MD5/SHA1/SHA256: lowercased hexadecimal digest.
    - URL: lowercases scheme and host (canonicalizing bracketed IPv6 hosts) and strips default
      ports (:80 for http, :443 for https), while strictly preserving path/query/fragment case.
    """
    cleaned = defang_clean(str(value or "").strip())
    if not cleaned:
        return ""

    resolved_type: Optional[IOCType] = None
    if ioc_type is not None:
        try:
            resolved_type = ioc_type if isinstance(ioc_type, IOCType) else IOCType(str(ioc_type).lower())
        except ValueError:
            resolved_type = None
    if resolved_type is None:
        try:
            resolved_type = detect_ioc_type(cleaned)
        except ValueError:
            return cleaned

    if resolved_type == IOCType.IP:
        try:
            return str(ipaddress.ip_address(cleaned))
        except ValueError:
            return cleaned.lower()

    if resolved_type == IOCType.DOMAIN:
        return cleaned.rstrip(".").lower()

    if resolved_type in (IOCType.MD5, IOCType.SHA1, IOCType.SHA256):
        return cleaned.lower()

    if resolved_type == IOCType.URL:
        try:
            parts = urlsplit(cleaned)
            scheme = parts.scheme.lower()
            hostname = parts.hostname or ""
            if hostname:
                try:
                    ip_obj = ipaddress.ip_address(hostname)
                    host_fmt = f"[{ip_obj}]" if ip_obj.version == 6 else str(ip_obj)
                except ValueError:
                    host_fmt = hostname.rstrip(".").lower()
            else:
                host_fmt = ""

            port = parts.port
            if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
                port = None

            auth_prefix = ""
            if parts.username is not None:
                auth_prefix = parts.username
                if parts.password is not None:
                    auth_prefix += f":{parts.password}"
                auth_prefix += "@"

            netloc = f"{auth_prefix}{host_fmt}"
            if port is not None:
                netloc = f"{netloc}:{port}"

            return urlunsplit((scheme, netloc, parts.path, parts.query, parts.fragment))
        except Exception:
            return cleaned

    return cleaned

def detect_ioc_type(val: str) -> IOCType:
    """Automatically detects the standard IOC type of an arbitrary value, enforcing RFC validation."""
    if not val or not str(val).strip():
        raise ValueError("Indicator value cannot be empty.")
    if len(str(val)) > MAX_IOC_LENGTH:
        raise ValueError(f"Indicator exceeds maximum allowed length of {MAX_IOC_LENGTH} characters.")
    cleaned = defang_clean(str(val).strip())
    if not cleaned:
        raise ValueError("Indicator value cannot be empty.")

    # 1. IP Validation (IPv4 and IPv6 via standard library)
    try:
        ipaddress.ip_address(cleaned)
        return IOCType.IP
    except ValueError:
        pass

    # 2. Cryptographic Hash Validation
    if SHA256_REGEX.match(cleaned):
        return IOCType.SHA256
    if SHA1_REGEX.match(cleaned):
        return IOCType.SHA1
    if MD5_REGEX.match(cleaned):
        return IOCType.MD5

    # 3. URL Validation
    if cleaned.lower().startswith(("http://", "https://")):
        scheme, _, rest = cleaned.partition("://")
        authority = rest.split("/")[0].split("?")[0].split("#")[0].strip()
        if not authority:
            raise ValueError(f"Malformed URL structure: '{val}' lacks a valid host.")

        # Handle RFC 3986 bracketed IPv6 host e.g. [2001:db8::1] or [2001:db8::1]:8080
        if authority.startswith("["):
            if "]" not in authority:
                raise ValueError(f"Malformed URL structure: '{val}' has unclosed IPv6 bracket.")
            ipv6_str = authority[1:authority.index("]")]
            port_part = authority[authority.index("]") + 1:]
            if port_part and not port_part.startswith(":"):
                raise ValueError(f"Malformed URL structure: '{val}' has invalid characters after IPv6 bracket.")
            if port_part.startswith(":"):
                port_digits = port_part[1:]
                if not port_digits.isdigit() or not (1 <= int(port_digits) <= 65535):
                    raise ValueError(f"Malformed URL structure: '{val}' has invalid port number.")
            try:
                ip_obj = ipaddress.ip_address(ipv6_str)
                if ip_obj.version != 6:
                    raise ValueError(f"Malformed URL structure: '{val}' bracketed host is not IPv6.")
                return IOCType.URL
            except ValueError as e:
                raise ValueError(f"Malformed URL structure: '{val}' contains invalid bracketed IPv6 address: {e}")
        else:
            # IPv4 or Domain host, with optional :port
            if ":" in authority:
                parts = authority.split(":")
                if len(parts) != 2:
                    raise ValueError(f"Malformed URL structure: '{val}' has invalid authority format.")
                host_part, port_digits = parts
                if not port_digits.isdigit() or not (1 <= int(port_digits) <= 65535):
                    raise ValueError(f"Malformed URL structure: '{val}' has invalid port number.")
            else:
                host_part = authority

            if not host_part:
                raise ValueError(f"Malformed URL structure: '{val}' lacks a valid host.")

            # Validate host as standard IPv4 address
            try:
                ipaddress.ip_address(host_part)
                return IOCType.URL
            except ValueError:
                pass

            # Validate host as standard FQDN domain
            if DOMAIN_REGEX.match(host_part):
                return IOCType.URL

            raise ValueError(f"Malformed URL structure: '{val}' lacks a valid host or IP address.")

    # 4. Domain Validation
    if DOMAIN_REGEX.match(cleaned):
        return IOCType.DOMAIN

    # 5. Strict Rejection: Never silently coerce invalid inputs into IP or DOMAIN
    raise ValueError(
        f"Invalid or unrecognized indicator format: '{val}'. "
        f"Must be a valid IPv4, IPv6, FQDN domain, HTTP/HTTPS URL, or cryptographic hash (MD5, SHA1, SHA256)."
    )

def parse_timestamp_safe(ts: Any, cap_future: bool = True) -> Optional[datetime]:
    """Safely parses string, numeric epoch, or datetime object into a timezone-naive UTC datetime.

    Handles ISO-8601 with timezone offsets, Z markers (case-insensitive), Unix epochs (seconds/milliseconds,
    numeric or string-encoded), and standard date formats. Normalizes to UTC first, then caps future
    timestamps at the current UTC time if cap_future is True. Returns None if invalid, unparseable, or missing.
    """
    if ts is None:
        return None

    dt: Optional[datetime] = None

    if isinstance(ts, datetime):
        if ts.tzinfo is not None:
            dt = ts.astimezone(timezone.utc).replace(tzinfo=None)
        else:
            dt = ts
    elif isinstance(ts, (int, float)):
        try:
            if ts < 0:
                return None
            val = float(ts)
            if val > 1e11:  # Milliseconds epoch (e.g. 1700000000000)
                val = val / 1000.0
            dt = datetime.fromtimestamp(val, tz=timezone.utc).replace(tzinfo=None)
        except Exception:
            return None
    elif isinstance(ts, str):
        cleaned = ts.strip()
        if not cleaned:
            return None

        # 1. Numeric Unix epoch string check (seconds or milliseconds)
        try:
            val = float(cleaned)
            if val < 0:
                return None
            if val > 1e11:  # Milliseconds epoch (e.g. 1700000000000)
                val = val / 1000.0
            dt = datetime.fromtimestamp(val, tz=timezone.utc).replace(tzinfo=None)
        except ValueError:
            pass

        # 2. ISO format handling with timezone / Z / z normalization
        if dt is None:
            try:
                iso_str = re.sub(r"[zZ]$", "+00:00", cleaned)
                parsed = datetime.fromisoformat(iso_str)
                if parsed.tzinfo is not None:
                    dt = parsed.astimezone(timezone.utc).replace(tzinfo=None)
                else:
                    dt = parsed
            except Exception:
                pass

        # 3. Standard datetime format strings
        if dt is None:
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
                try:
                    dt = datetime.strptime(cleaned, fmt)
                    break
                except Exception:
                    continue

    if dt is not None and cap_future:
        now_utc = datetime.utcnow()
        if dt > now_utc:
            dt = now_utc

    return dt


def normalize_raw_indicator(raw: Dict[str, Any]) -> IOCItem:
    """Normalizes raw input from various threat feeds into unified ThreatLens IOCItem, enforcing strict validation."""
    raw_val = str(raw.get("value") or raw.get("indicator") or "").strip()
    if not raw_val:
        raise ValueError("Indicator value cannot be empty.")
    if len(raw_val) > MAX_IOC_LENGTH:
        raise ValueError(f"Indicator exceeds maximum allowed length of {MAX_IOC_LENGTH} characters.")
    clean_val = defang_clean(raw_val)

    # Centralized validation: always validate actual indicator value
    detected_type = detect_ioc_type(clean_val)

    # If caller specified an ioc_type, enforce strict compatibility
    ioc_type_str = raw.get("ioc_type") or raw.get("type")
    if ioc_type_str:
        try:
            declared_type = IOCType(str(ioc_type_str).lower())
        except ValueError:
            raise ValueError(f"Unsupported declared IOC type: '{ioc_type_str}'.")

        if declared_type != detected_type:
            raise ValueError(
                f"Declared IOC type '{declared_type.value}' does not match detected type '{detected_type.value}' for value '{clean_val}'."
            )
        ioc_type = declared_type
    else:
        ioc_type = detected_type

    raw_sources = raw.get("sources")
    if raw_sources and isinstance(raw_sources, list):
        sources = [str(s).strip() for s in raw_sources if str(s).strip()]
    elif raw.get("source"):
        sources = [str(raw.get("source")).strip()]
    else:
        sources = []

    has_explicit_source = bool(raw.get("source") or raw.get("sources"))
    if raw.get("source"):
        source = str(raw["source"]).strip()
    elif sources:
        source = sources[0]
    else:
        source = "Unverified / Unknown Submission"

    # Avoid fabricating artificial 70/50 metrics for manual/on-demand or zero-pulse OTX records
    is_zero_pulse = ("pulse_count" in raw and int(raw.get("pulse_count") or 0) == 0)
    is_manual_submission = source in ("Analyst Manual Submission", "Analyst On-Demand")

    if raw.get("confidence") is not None:
        confidence: Optional[float] = float(raw["confidence"])
    elif ("confidence" in raw and raw["confidence"] is None) or is_zero_pulse or is_manual_submission:
        confidence = None
    elif has_explicit_source:
        confidence = 70.0
    else:
        confidence = 15.0  # Unverified low confidence

    if raw.get("severity") is not None:
        severity_str = str(raw["severity"]).upper()
        try:
            severity = ThreatSeverity(severity_str)
        except ValueError:
            severity = ThreatSeverity.INFORMATIONAL
    elif has_explicit_source:
        severity = ThreatSeverity.MEDIUM
    else:
        severity = ThreatSeverity.INFORMATIONAL

    explicit_raw_sev = _parse_optional_severity(raw.get("raw_severity"))
    if explicit_raw_sev is not None:
        raw_severity: Optional[ThreatSeverity] = explicit_raw_sev
    elif (raw.get("severity") is not None and not is_zero_pulse) or (
        has_explicit_source and source not in GENERIC_MANUAL_SOURCES and not is_zero_pulse
    ):
        raw_severity = severity
    else:
        raw_severity = None

    if raw.get("reputation_score") is not None:
        reputation_score: Optional[float] = float(raw["reputation_score"])
    elif ("reputation_score" in raw and raw["reputation_score"] is None) or is_zero_pulse or is_manual_submission:
        reputation_score = None
    elif has_explicit_source:
        reputation_score = 50.0
    else:
        reputation_score = 0.0

    threat_category = raw.get("threat_category", "Unspecified Activity" if has_explicit_source else "Unverified Indicator")

    is_simulated = bool(raw.get("is_simulated", False))

    # Resolve 3-way data origin
    raw_origin = raw.get("data_origin")
    if raw_origin:
        try:
            data_origin = DataOrigin(raw_origin)
        except ValueError:
            data_origin = DataOrigin.SYNTHETIC if is_simulated else DataOrigin.CURATED_FALLBACK
    elif is_simulated:
        data_origin = DataOrigin.SYNTHETIC
    else:
        data_origin = DataOrigin.CURATED_FALLBACK

    tags = raw.get("tags") or []
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",")]

    raw_last_reported = raw.get("last_reported") or raw.get("lastReportedAt") or raw.get("last_analysis_date")
    parsed_last_reported = parse_timestamp_safe(raw_last_reported)

    raw_first_seen = raw.get("first_seen") or raw.get("first_submission_date")
    parsed_first_seen = parse_timestamp_safe(raw_first_seen)

    raw_created_at = raw.get("created_at") or raw.get("created")
    parsed_created_at = parse_timestamp_safe(raw_created_at)

    enrichment = IOCEnrichment(
        reputation_score=reputation_score,
        threat_category=threat_category,
        malware_families=raw.get("malware_families") or [],
        country=raw.get("country"),
        asn=raw.get("asn"),
        isp=raw.get("isp"),
        total_reports=int(raw.get("total_reports", 0 if not has_explicit_source else 1)),
        last_reported=parsed_last_reported,
        first_seen=parsed_first_seen,
        is_simulated=is_simulated,
        data_origin=data_origin
    )

    now_utc = datetime.utcnow()
    # Preserve historical observation timestamp if provided; otherwise fallback to now_utc for manual submissions
    item_created_at = parsed_created_at or parsed_last_reported or now_utc
    canonical_val = canonicalize_ioc_value(clean_val, ioc_type)

    return IOCItem(
        ioc_type=ioc_type,
        value=clean_val,
        canonical_value=canonical_val,
        source=source,
        sources=sources,
        confidence=confidence,
        raw_severity=raw_severity,
        severity=severity,
        enrichment=enrichment,
        tags=tags,
        is_simulated=is_simulated,
        data_origin=data_origin,
        created_at=item_created_at,
        updated_at=now_utc
    )


def compute_telemetry_fingerprint(
    event: Any,
    source_type: Optional[str] = None,
    sensor_id: Optional[str] = None,
    source_event_id: Optional[str] = None
) -> str:
    """Computes a deterministic SHA256 fingerprint for a telemetry event.

    If source_event_id is provided, uses namespaced format:
      f"{source_type}:{sensor_id or 'default'}:{source_event_id}"
    Otherwise falls back to high-cardinality tuple:
      (source_type, src_ip, src_port, dst_ip, dst_port, protocol, timestamp_iso, action, domain, url, file_hash, raw_message)
    """
    s_type = source_type or getattr(event, "source_type", "firewall")
    if hasattr(s_type, "value"):
        s_type = s_type.value
    s_id = sensor_id if sensor_id is not None else getattr(event, "sensor_id", None)
    e_id = source_event_id if source_event_id is not None else getattr(event, "source_event_id", None)

    if e_id:
        key = f"{s_type}:{s_id or 'default'}:{e_id}"
        return hashlib.sha256(f"namespaced:{key}".encode("utf-8")).hexdigest()

    # Fallback to high-cardinality deterministic tuple
    ts = getattr(event, "timestamp", None)
    ts_str = ts.isoformat() if isinstance(ts, datetime) else str(ts or "")
    src_ip = getattr(event, "src_ip", "") or ""
    src_port = str(getattr(event, "src_port", "") or "")
    dst_ip = getattr(event, "dst_ip", "") or ""
    dst_port = str(getattr(event, "dst_port", "") or "")
    protocol = str(getattr(event, "protocol", "") or "").upper()
    action = str(getattr(event, "action", "") or "").upper()
    domain = str(getattr(event, "domain", "") or "").lower()
    url = str(getattr(event, "url", "") or "")
    file_hash = str(getattr(event, "file_hash", "") or "").lower()
    raw_msg = str(getattr(event, "raw_message", "") or "")

    tuple_str = f"fingerprint:{s_type}|{src_ip}|{src_port}|{dst_ip}|{dst_port}|{protocol}|{ts_str}|{action}|{domain}|{url}|{file_hash}|{raw_msg}"
    return hashlib.sha256(tuple_str.encode("utf-8")).hexdigest()


def normalize_telemetry_event(raw: Any) -> TelemetryLog:
    """Normalizes raw input or TelemetryIngestEvent into a unified TelemetryLog with computed fingerprint."""
    if isinstance(raw, TelemetryIngestEvent):
        validated = raw
    elif isinstance(raw, dict):
        validated = TelemetryIngestEvent.model_validate(raw)
    else:
        raise ValueError(f"Expected dict or TelemetryIngestEvent, got {type(raw).__name__}")

    ts = validated.timestamp or datetime.utcnow()
    # Normalize to naive UTC datetime explicitly in UTC
    if ts.tzinfo is not None:
        ts = ts.astimezone(timezone.utc).replace(tzinfo=None)

    fingerprint = compute_telemetry_fingerprint(
        event=validated,
        source_type=validated.source_type.value if hasattr(validated.source_type, "value") else str(validated.source_type),
        sensor_id=validated.sensor_id,
        source_event_id=validated.source_event_id
    )

    origin = validated.data_origin or TelemetryDataOrigin.IMPORTED_FILE
    is_sim = (origin == TelemetryDataOrigin.SYNTHETIC_SAMPLE)

    return TelemetryLog(
        timestamp=ts,
        source_type=validated.source_type,
        src_ip=validated.src_ip,
        dst_ip=validated.dst_ip,
        src_port=validated.src_port,
        dst_port=validated.dst_port,
        protocol=validated.protocol.upper() if validated.protocol else "TCP",
        action=validated.action.upper() if validated.action else "ALLOW",
        domain=validated.domain,
        url=validated.url,
        file_hash=validated.file_hash.lower() if validated.file_hash else None,
        host_name=validated.host_name or "internal-workstation-01",
        process_name=validated.process_name,
        bytes_sent=validated.bytes_sent,
        bytes_received=validated.bytes_received,
        is_simulated=is_sim,
        data_origin=origin,
        raw_message=validated.raw_message,
        event_hash=fingerprint,
        sensor_id=validated.sensor_id,
        source_event_id=validated.source_event_id,
        correlation_status="pending",
        correlation_attempts=0,
        correlation_error=None,
        claimed_by=None,
        claimed_until=None,
        lease_token=None
    )


def merge_ioc_records(incoming: IOCItem, existing: Optional[Dict[str, Any]]) -> IOCItem:
    """Merges an incoming IOC item with an existing persisted database document.

    Preserves:
    - Primary ID (_id) and original creation timestamp (created_at)
    - Multi-source attributions, prioritizing highest reliability provider
    - Provenance rank (live_api > curated_fallback > synthetic)
    - Highest confidence score
    - Observation recency (latest last_reported, earliest first_seen)
    - Deduplicated tags and malware families
    - Specific threat categories against generic overrides
    - Highest reputation score and report counts
    - Existing network metadata (country, asn, isp)
    """
    if not existing:
        return incoming

    # 1. Preserve original ID, original value, canonical_value, and created_at
    if existing.get("_id"):
        incoming.id = str(existing["_id"])
    if existing.get("value"):
        incoming.value = str(existing["value"])
    incoming.canonical_value = existing.get("canonical_value") or canonicalize_ioc_value(
        incoming.value, existing.get("ioc_type") or incoming.ioc_type
    )
    orig_created = parse_timestamp_safe(existing.get("created_at"))
    if orig_created:
        incoming.created_at = orig_created

    # 2. Multi-source attribution
    existing_sources = existing.get("sources")
    if not existing_sources:
        existing_sources = [existing.get("source")] if existing.get("source") else []
    incoming_sources = incoming.sources or ([incoming.source] if incoming.source else [])
    merged_sources = _merge_unique_strings(existing_sources, incoming_sources)
    incoming.sources = merged_sources
    if merged_sources:
        incoming.source = max(merged_sources, key=lambda s: (SOURCE_RELIABILITY_MAP.get(s, 0.50), s))

    # 3. Provenance precedence: live_api > curated_fallback > synthetic
    existing_origin = existing.get("data_origin")
    existing_origin_str = existing_origin.value if hasattr(existing_origin, "value") else str(existing_origin or "")
    incoming_origin_str = incoming.data_origin.value if hasattr(incoming.data_origin, "value") else str(incoming.data_origin or "")
    existing_rank = ORIGIN_PRECEDENCE.get(existing_origin_str, 0)
    incoming_rank = ORIGIN_PRECEDENCE.get(incoming_origin_str, 0)

    selected_origin_str = existing_origin_str if existing_rank > incoming_rank else incoming_origin_str
    try:
        selected_origin = DataOrigin(selected_origin_str)
    except ValueError:
        selected_origin = DataOrigin.CURATED_FALLBACK

    incoming.data_origin = selected_origin
    if incoming.enrichment:
        incoming.enrichment.data_origin = selected_origin
    is_sim = (selected_origin == DataOrigin.SYNTHETIC)
    incoming.is_simulated = is_sim
    if incoming.enrichment:
        incoming.enrichment.is_simulated = is_sim

    # 4. Highest confidence (safe against None / missing without fabricating 0 when both are None)
    existing_conf_raw = existing.get("confidence")
    incoming_conf_raw = incoming.confidence
    if existing_conf_raw is not None or incoming_conf_raw is not None:
        existing_conf = float(existing_conf_raw) if existing_conf_raw is not None else 0.0
        incoming_conf = float(incoming_conf_raw) if incoming_conf_raw is not None else 0.0
        incoming.confidence = max(existing_conf, incoming_conf)
    else:
        incoming.confidence = None

    # 4b. Preserve raw feed severity separately from composite severity (never fabricate for legacy records)
    existing_raw_sev = _parse_optional_severity(existing.get("raw_severity"))
    incoming_raw_sev = _parse_optional_severity(incoming.raw_severity)
    if existing_raw_sev is not None and incoming_raw_sev is not None:
        incoming.raw_severity = max_severity_tier(existing_raw_sev, incoming_raw_sev)
    elif existing_raw_sev is not None:
        incoming.raw_severity = existing_raw_sev
    elif incoming_raw_sev is not None:
        incoming.raw_severity = incoming_raw_sev
    else:
        incoming.raw_severity = None

    existing_comp_sev = _parse_optional_severity(existing.get("severity"))
    if existing_comp_sev is not None and (
        incoming.source in GENERIC_MANUAL_SOURCES or incoming_raw_sev is None
    ):
        incoming.severity = existing_comp_sev

    # 5. Observation recency & first seen
    existing_enr = existing.get("enrichment") or {}
    if incoming.enrichment:
        existing_lr = parse_timestamp_safe(existing_enr.get("last_reported"))
        incoming_lr = incoming.enrichment.last_reported
        if existing_lr and incoming_lr:
            incoming.enrichment.last_reported = max(existing_lr, incoming_lr)
        elif existing_lr:
            incoming.enrichment.last_reported = existing_lr

        existing_fs = parse_timestamp_safe(existing_enr.get("first_seen"))
        incoming_fs = incoming.enrichment.first_seen
        if existing_fs and incoming_fs:
            incoming.enrichment.first_seen = min(existing_fs, incoming_fs)
        elif existing_fs:
            incoming.enrichment.first_seen = existing_fs

        # 6. Deterministic tag and malware family merge
        incoming.enrichment.malware_families = _merge_unique_strings(
            existing_enr.get("malware_families") or [],
            incoming.enrichment.malware_families or []
        )

        # 7. Threat category upgrade (never overwrite specific with generic/missing)
        existing_cat = str(existing_enr.get("threat_category") or "").strip()
        incoming_cat = str(incoming.enrichment.threat_category or "").strip()
        if existing_cat.lower() not in GENERIC_THREAT_CATEGORIES and incoming_cat.lower() in GENERIC_THREAT_CATEGORIES:
            incoming.enrichment.threat_category = existing_cat
        elif incoming_cat.lower() not in GENERIC_THREAT_CATEGORIES:
            incoming.enrichment.threat_category = incoming_cat
        elif existing_cat:
            incoming.enrichment.threat_category = existing_cat

        # 8. Reputation score & total reports preservation (safe against None / missing)
        existing_rep_raw = existing_enr.get("reputation_score")
        incoming_rep_raw = incoming.enrichment.reputation_score
        if existing_rep_raw is not None or incoming_rep_raw is not None:
            existing_rep = float(existing_rep_raw) if existing_rep_raw is not None else 0.0
            incoming_rep = float(incoming_rep_raw) if incoming_rep_raw is not None else 0.0
            incoming.enrichment.reputation_score = max(existing_rep, incoming_rep)
        else:
            incoming.enrichment.reputation_score = None
        existing_reports = int(existing_enr.get("total_reports") or 0)
        incoming.enrichment.total_reports = max(existing_reports, int(incoming.enrichment.total_reports or 0))

        # 9. Preserve network metadata fields from existing if missing in incoming
        if not incoming.enrichment.country and existing_enr.get("country"):
            incoming.enrichment.country = existing_enr.get("country")
        if not incoming.enrichment.asn and existing_enr.get("asn"):
            incoming.enrichment.asn = existing_enr.get("asn")
        if not incoming.enrichment.isp and existing_enr.get("isp"):
            incoming.enrichment.isp = existing_enr.get("isp")

    incoming.tags = _merge_unique_strings(existing.get("tags") or [], incoming.tags or [])
    if incoming.risk is None and isinstance(existing.get("risk"), dict):
        try:
            incoming.risk = RiskBreakdown(**existing["risk"])
        except Exception:
            pass
    return incoming
