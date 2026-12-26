import json
import logging
import ipaddress
import re
from typing import Optional, Dict, Any, Generator, Tuple
from datetime import datetime, timezone
from app.models.alert import (
    TelemetryLog,
    TelemetrySourceType,
    TelemetryDataOrigin,
    _clean_defang
)
from app.services.normalization import compute_telemetry_fingerprint

logger = logging.getLogger("threatlens.suricata_parser")

SUPPORTED_EVENT_TYPES = {"alert", "dns", "http", "tls", "flow"}


def _parse_suricata_timestamp(ts_raw: Optional[str]) -> datetime:
    """Safely parses Suricata EVE RFC 3339 / ISO 8601 timestamps to naive UTC datetime."""
    if not ts_raw:
        return datetime.utcnow()
    try:
        # Handle +0000 or -0000 formatting
        cleaned_ts = ts_raw.strip()
        if re.search(r"[+-]\d{4}$", cleaned_ts):
            # e.g., 2026-11-20T08:15:30.123456+0000 -> +00:00
            cleaned_ts = cleaned_ts[:-2] + ":" + cleaned_ts[-2:]
        dt = datetime.fromisoformat(cleaned_ts.replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except Exception:
        return datetime.utcnow()


def parse_eve_event(
    event_dict: Dict[str, Any],
    origin: TelemetryDataOrigin = TelemetryDataOrigin.IMPORTED_FILE
) -> Optional[TelemetryLog]:
    """
    Parses a single Suricata EVE JSON dictionary into a normalized TelemetryLog.
    Returns None if the event type is unsupported or essential network metadata is missing.
    """
    if not isinstance(event_dict, dict):
        return None

    event_type = str(event_dict.get("event_type", "")).strip().lower()
    if event_type not in SUPPORTED_EVENT_TYPES:
        return None

    raw_src_ip = event_dict.get("src_ip")
    raw_dst_ip = event_dict.get("dest_ip")

    if not raw_src_ip or not raw_dst_ip:
        # Flow/Alert records require IP endpoints
        return None

    # Validate IP addresses strictly
    try:
        clean_src = _clean_defang(str(raw_src_ip).strip())
        clean_dst = _clean_defang(str(raw_dst_ip).strip())
        ipaddress.ip_address(clean_src)
        ipaddress.ip_address(clean_dst)
    except Exception as e:
        logger.debug(f"Skipping Suricata event with invalid IP: {raw_src_ip} -> {raw_dst_ip} ({e})")
        return None

    # Parse ports safely
    src_port = None
    dst_port = None
    try:
        if event_dict.get("src_port") is not None:
            sp = int(event_dict["src_port"])
            if 1 <= sp <= 65535:
                src_port = sp
        if event_dict.get("dest_port") is not None:
            dp = int(event_dict["dest_port"])
            if 1 <= dp <= 65535:
                dst_port = dp
    except (ValueError, TypeError):
        pass

    protocol = str(event_dict.get("proto", "TCP")).strip().upper()
    ts = _parse_suricata_timestamp(event_dict.get("timestamp"))
    host_name = event_dict.get("host") or "suricata-sensor-01"
    flow_id = str(event_dict.get("flow_id", ""))

    domain = None
    url = None
    file_hash = None
    action = "ALLOW"
    bytes_sent = 0
    bytes_received = 0
    raw_msg_parts = [f"SURICATA_{event_type.upper()}"]

    if event_type == "alert":
        alert_info = event_dict.get("alert") or {}
        sig = alert_info.get("signature", "Unknown Alert")
        sig_id = alert_info.get("signature_id", 0)
        cat = alert_info.get("category", "Generic Detection")
        alert_action = str(alert_info.get("action", "allowed")).strip().lower()

        if alert_action in ("blocked", "drop", "rejected"):
            action = "BLOCK"
        else:
            action = "ALERT"

        raw_msg_parts.append(f"[{sig_id}] '{sig}' (Category: {cat})")

    elif event_type == "dns":
        dns_info = event_dict.get("dns") or {}
        rrname = dns_info.get("rrname")
        if rrname:
            domain = _clean_defang(str(rrname).strip().rstrip("."))
        action = "ALLOW"
        raw_msg_parts.append(f"Query '{domain}' ({dns_info.get('rrtype', 'A')})")

    elif event_type == "http":
        http_info = event_dict.get("http") or {}
        hostname = http_info.get("hostname")
        if hostname:
            domain = _clean_defang(str(hostname).strip().rstrip("."))
        url_raw = http_info.get("url")
        if url_raw:
            url = _clean_defang(str(url_raw).strip())
        method = http_info.get("http_method", "GET")
        status = http_info.get("status", 200)
        bytes_sent = int(http_info.get("length", 0) or 0)
        action = "ALLOW"
        raw_msg_parts.append(f"{method} {url or domain} [HTTP {status}]")

    elif event_type == "tls":
        tls_info = event_dict.get("tls") or {}
        sni = tls_info.get("sni") or tls_info.get("subject")
        if sni:
            domain = _clean_defang(str(sni).strip().rstrip("."))
            if domain and domain.startswith("CN="):
                domain = domain.replace("CN=", "")
        action = "ALLOW"
        raw_msg_parts.append(f"SNI='{domain}' Version={tls_info.get('version', 'TLS')}")

    elif event_type == "flow":
        flow_info = event_dict.get("flow") or {}
        bytes_sent = int(flow_info.get("bytes_toserver", 0) or 0)
        bytes_received = int(flow_info.get("bytes_toclient", 0) or 0)
        action = "ALLOW"
        raw_msg_parts.append(f"State={flow_info.get('state', 'closed')} Age={flow_info.get('age', 0)}s")

    # Compute deduplication fingerprint
    class _MockEvent:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    mock_event = _MockEvent(
        src_ip=clean_src,
        dst_ip=clean_dst,
        dst_port=dst_port,
        timestamp=ts,
        protocol=protocol,
        action=action,
        domain=domain,
        url=url,
        file_hash=file_hash
    )

    fingerprint = compute_telemetry_fingerprint(
        event=mock_event,
        source_type=TelemetrySourceType.SURICATA.value,
        sensor_id=host_name,
        source_event_id=flow_id or None
    )

    is_sim = (origin == TelemetryDataOrigin.SYNTHETIC_SAMPLE)

    return TelemetryLog(
        timestamp=ts,
        source_type=TelemetrySourceType.SURICATA,
        src_ip=clean_src,
        dst_ip=clean_dst,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        action=action,
        domain=domain,
        url=url,
        file_hash=file_hash,
        host_name=host_name,
        process_name="suricata",
        bytes_sent=bytes_sent,
        bytes_received=bytes_received,
        is_simulated=is_sim,
        data_origin=origin,
        raw_message=" ".join(raw_msg_parts),
        event_hash=fingerprint,
        sensor_id=host_name,
        source_event_id=flow_id or None,
        correlation_status="pending",
        correlation_attempts=0,
        correlation_error=None
    )


def stream_suricata_eve_lines(
    lines_iterable,
    origin: TelemetryDataOrigin = TelemetryDataOrigin.IMPORTED_FILE
) -> Generator[Tuple[int, Optional[TelemetryLog], Optional[str]], None, None]:
    """
    Line-by-line generator that yields (line_number, parsed_log, error_message).
    Ensures O(1) memory consumption without buffering files into memory.
    """
    for line_idx, raw_line in enumerate(lines_iterable, 1):
        line = raw_line.strip() if isinstance(raw_line, str) else ""
        if not line:
            continue
        try:
            event_dict = json.loads(line)
        except json.JSONDecodeError as err:
            yield (line_idx, None, f"JSON decode error: {err}")
            continue

        try:
            log = parse_eve_event(event_dict, origin=origin)
            if log is not None:
                yield (line_idx, log, None)
            else:
                event_type = event_dict.get("event_type", "unknown")
                yield (line_idx, None, f"Skipped unsupported or incomplete event_type '{event_type}'")
        except Exception as e:
            yield (line_idx, None, f"Parse error: {e}")
