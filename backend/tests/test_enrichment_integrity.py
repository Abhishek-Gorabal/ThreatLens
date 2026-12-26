import pytest
import asyncio
from datetime import datetime, timezone, timedelta
from unittest.mock import patch, AsyncMock
from bson import ObjectId

from app.models.ioc import IOCItem, IOCType, ThreatSeverity, DataOrigin, IOCEnrichment
from app.models.alert import TelemetryIngestEvent, TelemetrySourceType
from app.services.normalization import (
    parse_timestamp_safe,
    normalize_telemetry_event,
    normalize_raw_indicator,
    merge_ioc_records,
    _merge_unique_strings,
    GENERIC_THREAT_CATEGORIES,
)
from app.services.enrichment import enrich_indicator
from app.api.iocs import on_demand_enrich_ioc
from app.database import get_collection


@pytest.mark.asyncio
async def test_parse_timestamp_safe_epoch_strings_and_lowercase_z():
    """Verifies that parse_timestamp_safe parses string/numeric epoch and case-insensitive Z."""
    # 1. String epoch seconds
    dt_sec_str = parse_timestamp_safe("1700000000")
    assert dt_sec_str == datetime(2023, 11, 14, 22, 13, 20)

    # 2. String epoch milliseconds
    dt_ms_str = parse_timestamp_safe("1700000000000")
    assert dt_ms_str == datetime(2023, 11, 14, 22, 13, 20)

    # 3. Numeric epoch int and float
    assert parse_timestamp_safe(1700000000) == datetime(2023, 11, 14, 22, 13, 20)
    assert parse_timestamp_safe(1700000000000) == datetime(2023, 11, 14, 22, 13, 20)
    assert parse_timestamp_safe(1700000000.0) == datetime(2023, 11, 14, 22, 13, 20)

    # 4. Lowercase 'z' suffix
    dt_lower_z = parse_timestamp_safe("2024-05-01T10:00:00z")
    assert dt_lower_z == datetime(2024, 5, 1, 10, 0, 0)
    assert dt_lower_z.tzinfo is None

    # 5. Uppercase 'Z' suffix
    dt_upper_z = parse_timestamp_safe("2024-05-01T10:00:00Z")
    assert dt_upper_z == datetime(2024, 5, 1, 10, 0, 0)
    assert dt_upper_z.tzinfo is None

    # 6. Timezone offset normalization to UTC
    dt_offset = parse_timestamp_safe("2024-05-01T15:30:00+05:30")
    assert dt_offset == datetime(2024, 5, 1, 10, 0, 0)
    assert dt_offset.tzinfo is None

    # 7. Future-timestamp clamping
    far_future = "2099-01-01T00:00:00Z"
    clamped = parse_timestamp_safe(far_future, cap_future=True)
    assert clamped is not None
    assert clamped <= datetime.utcnow()

    unclamped = parse_timestamp_safe(far_future, cap_future=False)
    assert unclamped == datetime(2099, 1, 1, 0, 0, 0)


def test_utc_normalization_in_telemetry_event():
    """Verifies that normalize_telemetry_event normalizes timezone-aware timestamps explicitly to UTC."""
    # +05:30 (India Standard Time)
    tz_ist = timezone(timedelta(hours=5, minutes=30))
    ts_ist = datetime(2026, 11, 19, 14, 30, 0, tzinfo=tz_ist)
    event_ist = TelemetryIngestEvent(
        timestamp=ts_ist,
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="192.168.1.100",
        dst_ip="10.0.0.1",
        action="BLOCK"
    )
    log_ist = normalize_telemetry_event(event_ist)
    assert log_ist.timestamp.tzinfo is None
    # 14:30 - 05:30 = 09:00 UTC
    assert log_ist.timestamp == datetime(2026, 11, 19, 9, 0, 0)

    # -08:00 (Pacific Standard Time)
    tz_pst = timezone(timedelta(hours=-8))
    ts_pst = datetime(2026, 11, 19, 1, 0, 0, tzinfo=tz_pst)
    event_pst = TelemetryIngestEvent(
        timestamp=ts_pst,
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="192.168.1.100",
        dst_ip="10.0.0.1",
        action="BLOCK"
    )
    log_pst = normalize_telemetry_event(event_pst)
    assert log_pst.timestamp.tzinfo is None
    # 01:00 - (-08:00) = 09:00 UTC
    assert log_pst.timestamp == datetime(2026, 11, 19, 9, 0, 0)


@pytest.mark.asyncio
async def test_enrich_indicator_provider_failure_isolation():
    """Verifies that enrich_indicator isolates provider exceptions and continues querying remaining providers."""
    ioc = normalize_raw_indicator({
        "value": "198.51.100.99",
        "ioc_type": "ip",
        "source": "Unverified Test",
        "confidence": 30.0
    })

    # AbuseIPDB raises an exception (simulating network timeout or connection reset)
    mock_abuse = AsyncMock(side_effect=RuntimeError("AbuseIPDB connection reset by peer"))
    # VirusTotal succeeds and returns live data
    mock_vt = AsyncMock(return_value={
        "value": "198.51.100.99",
        "ioc_type": "ip",
        "source": "VirusTotal",
        "reputation_score": 85.0,
        "malware_families": ["QakBot"],
        "tags": ["trojan", "banking"],
        "country": "DE",
        "data_origin": "live_api"
    })
    # OTX succeeds and returns threat category
    mock_otx = AsyncMock(return_value={
        "value": "198.51.100.99",
        "threat_category": "Banking Trojan Infrastructure",
        "data_origin": "live_api",
        "tags": ["c2"]
    })

    with patch("app.services.enrichment.abuse_collector.query_indicator", mock_abuse), \
         patch("app.services.enrichment.vt_collector.query_indicator", mock_vt), \
         patch("app.services.enrichment.otx_collector.query_indicator", mock_otx):

        enriched = await enrich_indicator(ioc, force=True)

        # Must not crash; AbuseIPDB failure isolated
        assert enriched.enrichment.country == "DE"
        assert "QakBot" in enriched.enrichment.malware_families
        assert "trojan" in enriched.tags
        assert "c2" in enriched.tags
        assert enriched.enrichment.threat_category == "Banking Trojan Infrastructure"
        assert enriched.data_origin == DataOrigin.LIVE_API
        assert enriched.is_simulated is False


@pytest.mark.asyncio
async def test_enrich_indicator_all_providers_fail_no_false_live_claim():
    """Verifies that when all providers fail, data_origin is not upgraded to live_api."""
    ioc = normalize_raw_indicator({
        "value": "203.0.113.50",
        "ioc_type": "ip",
        "source": "Curated Emergency Feed",
        "confidence": 60.0,
        "data_origin": "curated_fallback"
    })

    mock_abuse = AsyncMock(side_effect=Exception("AbuseIPDB down"))
    mock_vt = AsyncMock(side_effect=Exception("VT quota exceeded"))
    mock_otx = AsyncMock(side_effect=Exception("OTX timed out"))

    with patch("app.services.enrichment.abuse_collector.query_indicator", mock_abuse), \
         patch("app.services.enrichment.vt_collector.query_indicator", mock_vt), \
         patch("app.services.enrichment.otx_collector.query_indicator", mock_otx):

        enriched = await enrich_indicator(ioc, force=True)

        # Must not crash and must not claim live_api
        assert enriched.data_origin == DataOrigin.CURATED_FALLBACK
        assert "live_api" != enriched.data_origin.value
        assert "AbuseIPDB" not in enriched.sources
        assert "VirusTotal" not in enriched.sources


@pytest.mark.asyncio
async def test_on_demand_enrich_preserves_existing_id_and_created_at():
    """Verifies that on-demand enrichment preserves original document ID, created_at, tags, and merges data."""
    iocs_col = get_collection("iocs")

    # Clean test indicator if present
    test_val = "198.51.100.123"
    await iocs_col.delete_many({"value": test_val})

    fixed_created_at = datetime(2024, 1, 15, 8, 30, 0)
    existing_doc = {
        "_id": "custom-stable-uuid-9999",
        "value": test_val,
        "ioc_type": "ip",
        "source": "AlienVault OTX",
        "sources": ["AlienVault OTX"],
        "confidence": 88.0,
        "severity": "HIGH",
        "tags": ["apt28", "russian-nexus"],
        "is_simulated": False,
        "data_origin": "live_api",
        "created_at": fixed_created_at.isoformat(),
        "updated_at": fixed_created_at.isoformat(),
        "enrichment": {
            "reputation_score": 75.0,
            "threat_category": "Targeted Espionage",
            "malware_families": ["FancyBear"],
            "country": "RU",
            "total_reports": 5,
            "data_origin": "live_api"
        }
    }
    await iocs_col.insert_one(existing_doc)

    # Analyst triggers on-demand enrichment
    mock_abuse = AsyncMock(return_value={
        "value": test_val,
        "reputation_score": 90.0,
        "tags": ["brute-force"],
        "malware_families": ["X-Agent"],
        "country": "RU",
        "data_origin": "live_api"
    })

    with patch("app.services.enrichment.abuse_collector.query_indicator", mock_abuse), \
         patch("app.services.enrichment.vt_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.otx_collector.query_indicator", AsyncMock(return_value=None)):

        payload = {
            "value": test_val,
            "source": "Analyst Manual Submission",
            "confidence": 50.0  # Lower than existing 88.0
        }
        res = await on_demand_enrich_ioc(payload)

        # 1. Returned model checks
        assert str(res.id) == "custom-stable-uuid-9999"
        assert res.created_at == fixed_created_at
        assert res.confidence == 88.0  # Preserved highest confidence
        assert res.data_origin == DataOrigin.LIVE_API  # Preserved live_api
        assert "apt28" in res.tags
        assert "brute-force" in res.tags
        assert "FancyBear" in res.enrichment.malware_families
        assert "X-Agent" in res.enrichment.malware_families
        assert res.enrichment.threat_category == "Targeted Espionage"

        # 2. Database persistence verification
        db_doc = await iocs_col.find_one({"value": test_val})
        assert db_doc is not None
        assert str(db_doc["_id"]) == "custom-stable-uuid-9999"
        parsed_db_created = parse_timestamp_safe(db_doc["created_at"])
        assert parsed_db_created == fixed_created_at
        assert db_doc["confidence"] == 88.0
        assert "apt28" in db_doc["tags"]
        assert "brute-force" in db_doc["tags"]
        assert "FancyBear" in db_doc["enrichment"]["malware_families"]
        assert "X-Agent" in db_doc["enrichment"]["malware_families"]

    # Cleanup
    await iocs_col.delete_many({"value": test_val})


@pytest.mark.asyncio
async def test_on_demand_enrich_new_indicator_populates_id():
    """Verifies that on-demand enrichment for a new indicator assigns a unique ID and persists properly."""
    iocs_col = get_collection("iocs")
    test_val = "198.51.100.222"
    await iocs_col.delete_many({"value": test_val})

    payload = {
        "value": test_val,
        "source": "Analyst Manual Submission"
    }

    with patch("app.services.enrichment.abuse_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.vt_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.otx_collector.query_indicator", AsyncMock(return_value=None)):

        res = await on_demand_enrich_ioc(payload)
        assert res.id is not None
        assert len(str(res.id)) > 0

        db_doc = await iocs_col.find_one({"value": test_val})
        assert db_doc is not None
        assert str(db_doc["_id"]) == str(res.id)

    # Cleanup
    await iocs_col.delete_many({"value": test_val})


def test_merge_ioc_records_threat_category_specific_vs_generic():
    """Verifies that merge_ioc_records protects specific threat categories against generic overwrites."""
    existing = {
        "_id": "id-123",
        "value": "evil.example.com",
        "enrichment": {
            "threat_category": "Ransomware C2"
        }
    }

    # Incoming has a generic category
    incoming = normalize_raw_indicator({
        "value": "evil.example.com",
        "threat_category": "unspecified activity"
    })

    merged = merge_ioc_records(incoming, existing)
    assert merged.enrichment.threat_category == "Ransomware C2"

    # Incoming has a specific category upgrading generic
    existing_generic = {
        "_id": "id-123",
        "value": "evil.example.com",
        "enrichment": {
            "threat_category": "unknown"
        }
    }
    incoming_specific = normalize_raw_indicator({
        "value": "evil.example.com",
        "threat_category": "Cobalt Strike Beacon"
    })
    merged_upgraded = merge_ioc_records(incoming_specific, existing_generic)
    assert merged_upgraded.enrichment.threat_category == "Cobalt Strike Beacon"
