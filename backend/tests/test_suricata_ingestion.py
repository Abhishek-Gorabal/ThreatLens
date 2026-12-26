import pytest
import os
import json
from datetime import datetime

from app.models.alert import TelemetryLog, TelemetrySourceType, TelemetryDataOrigin
from app.services.suricata_parser import (
    parse_eve_event,
    stream_suricata_eve_lines,
    _parse_suricata_timestamp
)
from app.database import get_collection
from app.services.correlation_engine import correlation_engine


def test_parse_suricata_timestamp():
    ts1 = _parse_suricata_timestamp("2026-11-20T08:15:30.123456+0000")
    assert isinstance(ts1, datetime)
    assert ts1.year == 2026
    assert ts1.hour == 8

    ts_fallback = _parse_suricata_timestamp("invalid-date-string")
    assert isinstance(ts_fallback, datetime)


def test_parse_eve_alert_event():
    raw_alert = {
        "timestamp": "2026-11-20T08:15:00.123456+0000",
        "flow_id": 123456789,
        "event_type": "alert",
        "src_ip": "194.26.29.112",
        "src_port": 54321,
        "dest_ip": "10.0.1.15",
        "dest_port": 22,
        "proto": "TCP",
        "alert": {
            "action": "allowed",
            "gid": 1,
            "signature_id": 2010935,
            "signature": "ET SCAN Potential SSH Brute-Force",
            "category": "Attempted Administrator Privilege Gain"
        },
        "host": "suricata-sensor-01"
    }

    log = parse_eve_event(raw_alert, origin=TelemetryDataOrigin.SYNTHETIC_SAMPLE)
    assert log is not None
    assert log.source_type == TelemetrySourceType.SURICATA
    assert log.src_ip == "194.26.29.112"
    assert log.dst_ip == "10.0.1.15"
    assert log.dst_port == 22
    assert log.protocol == "TCP"
    assert log.action == "ALERT"
    assert "ET SCAN Potential SSH Brute-Force" in log.raw_message
    assert log.data_origin == TelemetryDataOrigin.SYNTHETIC_SAMPLE
    assert log.is_simulated is True


def test_parse_eve_dns_event():
    raw_dns = {
        "timestamp": "2026-11-20T08:16:15.000000+0000",
        "event_type": "dns",
        "src_ip": "10.0.1.22",
        "dest_ip": "10.0.1.1",
        "dest_port": 53,
        "proto": "UDP",
        "dns": {
            "type": "query",
            "rrname": "evil-c2-beacon.darknet-routing.com.",
            "rrtype": "A"
        }
    }
    log = parse_eve_event(raw_dns, origin=TelemetryDataOrigin.IMPORTED_FILE)
    assert log is not None
    assert log.domain == "evil-c2-beacon.darknet-routing.com"
    assert log.action == "ALLOW"
    assert log.data_origin == TelemetryDataOrigin.IMPORTED_FILE
    assert log.is_simulated is False


def test_parse_eve_http_event():
    raw_http = {
        "timestamp": "2026-11-20T08:16:45.000000+0000",
        "event_type": "http",
        "src_ip": "10.0.1.45",
        "dest_ip": "185.220.101.5",
        "dest_port": 80,
        "proto": "TCP",
        "http": {
            "hostname": "malicious-update-server.cc",
            "url": "http://malicious-update-server.cc/payload.bin",
            "http_method": "GET",
            "status": 200,
            "length": 65536
        }
    }
    log = parse_eve_event(raw_http)
    assert log is not None
    assert log.domain == "malicious-update-server.cc"
    assert log.url == "http://malicious-update-server.cc/payload.bin"
    assert log.bytes_sent == 65536


def test_parse_eve_tls_event():
    raw_tls = {
        "timestamp": "2026-11-20T08:17:40.000000+0000",
        "event_type": "tls",
        "src_ip": "10.0.1.15",
        "dest_ip": "185.220.101.5",
        "dest_port": 443,
        "proto": "TCP",
        "tls": {
            "sni": "evil-c2-beacon.darknet-routing.com",
            "version": "TLS 1.3"
        }
    }
    log = parse_eve_event(raw_tls)
    assert log is not None
    assert log.domain == "evil-c2-beacon.darknet-routing.com"


def test_parse_eve_flow_event():
    raw_flow = {
        "timestamp": "2026-11-20T08:18:00.000000+0000",
        "event_type": "flow",
        "src_ip": "10.0.1.50",
        "dest_ip": "8.8.8.8",
        "src_port": 49152,
        "dest_port": 53,
        "proto": "UDP",
        "flow": {
            "bytes_toserver": 128,
            "bytes_toclient": 512,
            "state": "closed",
            "age": 2
        }
    }
    log = parse_eve_event(raw_flow, origin=TelemetryDataOrigin.IMPORTED_FILE)
    assert log is not None
    assert log.source_type == TelemetrySourceType.SURICATA
    assert log.src_ip == "10.0.1.50"
    assert log.dst_ip == "8.8.8.8"
    assert log.dst_port == 53
    assert log.protocol == "UDP"
    assert log.bytes_sent == 128
    assert log.bytes_received == 512
    assert log.data_origin == TelemetryDataOrigin.IMPORTED_FILE
    assert log.is_simulated is False


@pytest.mark.asyncio
async def test_suricata_raw_lines_provenance_and_no_match():
    """Tests importing inline raw lines: verifies imported_file provenance and benign no-match handling."""
    from app.api.telemetry import import_suricata_eve_json, SuricataImportRequest

    raw_eve_dns = json.dumps({
        "timestamp": "2026-11-20T08:20:00.000000+0000",
        "event_type": "dns",
        "src_ip": "10.0.1.75",
        "dest_ip": "1.1.1.1",
        "src_port": 53000,
        "dest_port": 53,
        "proto": "UDP",
        "dns": {"type": "query", "rrname": "safe-corporate-internal.net", "rrtype": "A"}
    })

    req = SuricataImportRequest(raw_lines=raw_eve_dns)
    resp = await import_suricata_eve_json(req)

    assert resp.status == "success"
    # Must be imported_file provenance
    assert resp.data_origin == "imported_file"
    assert resp.valid_events_parsed == 1
    assert resp.ingested_count == 1
    assert resp.duplicates_skipped == 0
    # No match against CTI
    assert resp.matched_iocs_count == 0
    assert len(resp.correlated_incident_ids) == 0

    # Verify persisted telemetry has imported_file origin
    telem_col = get_collection("telemetry")
    saved = await telem_col.find_one({"domain": "safe-corporate-internal.net"})
    assert saved is not None
    assert saved["data_origin"] == "imported_file"
    assert saved["is_simulated"] is False


def test_parse_unsupported_and_invalid_events():
    # Unsupported event type (stats)
    stats_event = {"event_type": "stats", "stats": {"uptime": 100}}
    assert parse_eve_event(stats_event) is None

    # Missing IP
    missing_ip = {"event_type": "alert", "src_ip": "1.2.3.4"}
    assert parse_eve_event(missing_ip) is None

    # Invalid IP address
    invalid_ip = {
        "event_type": "alert",
        "src_ip": "999.999.999.999",
        "dest_ip": "10.0.1.1"
    }
    assert parse_eve_event(invalid_ip) is None


def test_stream_suricata_sample_file():
    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    sample_file = os.path.join(base_dir, "data", "samples", "suricata_sample_eve.json")
    assert os.path.exists(sample_file), f"Sample file not found at {sample_file}"

    with open(sample_file, "r", encoding="utf-8") as f:
        events = list(stream_suricata_eve_lines(f, origin=TelemetryDataOrigin.SYNTHETIC_SAMPLE))

    assert len(events) >= 12
    valid_logs = [log for _, log, err in events if log is not None]
    errors = [err for _, log, err in events if err is not None]

    # Exactly 10 valid events (9 unique + 1 duplicate at end)
    assert len(valid_logs) == 10
    # Exactly 3 error/skipped events (stats, invalid IP, malformed JSON)
    assert len(errors) == 3


@pytest.mark.asyncio
async def test_suricata_import_endpoint_full_pipeline():
    """Integration test: Ingest sample EVE JSON via API, verify deduplication, correlation, and risk calculation."""
    from app.api.telemetry import import_suricata_eve_json, SuricataImportRequest

    # Seed test IOCs in isolated test database
    iocs_col = get_collection("iocs")
    test_iocs = [
        {
            "id": "ioc-ssh-01",
            "value": "194.26.29.112",
            "ioc_type": "ip",
            "source": "AbuseIPDB",
            "confidence": 95.0,
            "severity": "CRITICAL",
            "data_origin": "curated_fallback",
            "tags": ["bruteforce", "ssh"],
            "enrichment": {"threat_category": "SSH Brute-Force", "reputation_score": 90.0, "malware_families": []},
            "mitre_mappings": [],
            "created_at": datetime.utcnow()
        },
        {
            "id": "ioc-c2-01",
            "value": "evil-c2-beacon.darknet-routing.com",
            "ioc_type": "domain",
            "source": "AlienVault OTX",
            "confidence": 90.0,
            "severity": "HIGH",
            "data_origin": "curated_fallback",
            "tags": ["c2", "beacon"],
            "enrichment": {"threat_category": "Command and Control", "reputation_score": 85.0, "malware_families": []},
            "mitre_mappings": [],
            "created_at": datetime.utcnow()
        }
    ]
    await iocs_col.insert_many(test_iocs)
    await correlation_engine.fast_matcher.refresh(force=True)

    # 1. First import: processes sample file
    req = SuricataImportRequest(use_sample=True)
    resp = await import_suricata_eve_json(req)

    assert resp.status in ("success", "partial_success")
    assert resp.data_origin == "synthetic_sample"
    assert resp.valid_events_parsed == 10
    # 9 unique events ingested, 1 duplicate skipped
    assert resp.ingested_count == 9
    assert resp.duplicates_skipped == 1
    assert resp.matched_iocs_count >= 2
    assert "194.26.29.112" in resp.matched_iocs
    assert "evil-c2-beacon.darknet-routing.com" in resp.matched_iocs
    assert len(resp.correlated_incident_ids) >= 1

    # Verify persisted telemetry
    telem_col = get_collection("telemetry")
    telem_count = await telem_col.count_documents()
    assert telem_count == 9

    # Verify persisted correlations
    corr_col = get_collection("correlations")
    corr_docs = await corr_col.find().to_list()
    assert len(corr_docs) >= 1

    # Verify approved 5-factor risk scoring formula on correlation incident and IOC
    incident = corr_docs[0]
    assert incident["risk_score"] > 0.0

    # Verify risk breakdown on the matched IOC
    matched_ioc_doc = await iocs_col.find_one({"value": incident["ioc_value"]})
    assert matched_ioc_doc is not None
    breakdown = matched_ioc_doc["risk"]
    assert "base_severity" in breakdown
    assert "confidence" in breakdown
    assert "source_reliability" in breakdown
    assert "recency_factor" in breakdown
    assert "correlation_factor" in breakdown

    # 2. Second import: all 10 events should be detected as duplicates
    resp2 = await import_suricata_eve_json(req)
    assert resp2.ingested_count == 0
    assert resp2.duplicates_skipped == 10  # All already exist in collection
