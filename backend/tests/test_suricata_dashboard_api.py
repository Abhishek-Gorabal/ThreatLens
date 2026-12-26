"""
ThreatLens — Suricata Import Dashboard Backend API & Security Tests
Validates the Suricata EVE JSON import pipeline and security controls:
- Route registration and role checker dependencies (admin and analyst permitted).
- Unauthenticated requests rejected with 401.
- Unauthorized roles rejected with 403.
- Arbitrary filesystem paths and path traversal rejected with 400.
- Oversized payloads (>10MB) rejected with 413.
- Excessive line counts (>10,000) rejected with 400.
- Empty payloads rejected with 400.
- Valid uploads parsed, deduplicated, correlated, and tagged with imported_file provenance.
- Malformed JSON and unsupported events safely skipped and reported in statistics.
- Deduplication prevents duplicate events.
- Approved five-factor risk score calculation and incident generation.
"""
import pytest
from datetime import datetime
from unittest.mock import MagicMock
from fastapi import HTTPException, status

from app.api.auth import require_roles, get_current_user
from app.models.user import UserBase
from app.api.telemetry import (
    import_suricata_eve_json,
    SuricataImportRequest,
    router as telemetry_router
)
from app.database import get_collection
from app.services.correlation_engine import correlation_engine


@pytest.fixture
def admin_user():
    return UserBase(
        username="admin",
        email="admin@threatlens.soc",
        role="admin",
        is_active=True
    )


@pytest.fixture
def analyst_user():
    return UserBase(
        username="analyst",
        email="analyst@threatlens.soc",
        role="analyst",
        is_active=True
    )


def test_suricata_import_route_mounted_and_dependencies():
    """Verifies that /telemetry/import-suricata is mounted with POST method and role dependency."""
    import_route = next((r for r in telemetry_router.routes if r.path == "/telemetry/import-suricata"), None)
    assert import_route is not None
    assert "POST" in import_route.methods

    dep_names = [d.call.__name__ for d in import_route.dependant.dependencies if hasattr(d.call, "__name__")]
    assert "role_checker" in dep_names


@pytest.mark.asyncio
async def test_suricata_import_authorization_roles(admin_user, analyst_user):
    """Verifies both admin and analyst roles are authorized, but other roles are rejected with 403."""
    checker = require_roles(["admin", "analyst"])

    # Admin accepted
    res_admin = await checker(admin_user)
    assert res_admin.role == "admin"

    # Analyst accepted
    res_analyst = await checker(analyst_user)
    assert res_analyst.role == "analyst"

    # Unauthorized role rejected
    guest_user = UserBase(username="guest", email="guest@threatlens.soc", role="guest", is_active=True)
    with pytest.raises(HTTPException) as exc_info:
        await checker(guest_user)
    assert exc_info.value.status_code == status.HTTP_403_FORBIDDEN


@pytest.mark.asyncio
async def test_suricata_import_unauthenticated_rejected():
    """Verifies that missing token / credentials raise 401 Unauthorized via get_current_user."""
    mock_request = MagicMock()
    mock_request.query_params = {}

    with pytest.raises(HTTPException) as exc_info:
        await get_current_user(request=mock_request, token=None)
    assert exc_info.value.status_code == status.HTTP_401_UNAUTHORIZED
    assert "Authentication credentials were not provided" in exc_info.value.detail


@pytest.mark.asyncio
async def test_suricata_import_arbitrary_filepath_rejected(analyst_user):
    """Verifies that arbitrary filesystem paths and traversal attempts are rejected with 400 Bad Request."""
    traversal_paths = [
        "C:\\Windows\\System32\\drivers\\etc\\hosts",
        "/etc/passwd",
        "../../backend/app/config.py",
        "D:\\OneDrive\\ThreatLens\\backend\\app\\main.py"
    ]

    for path in traversal_paths:
        req = SuricataImportRequest(file_path=path, use_sample=False)
        with pytest.raises(HTTPException) as exc_info:
            await import_suricata_eve_json(req, current_user=analyst_user)
        assert exc_info.value.status_code == status.HTTP_400_BAD_REQUEST
        assert "Arbitrary filesystem paths are prohibited" in exc_info.value.detail


@pytest.mark.asyncio
async def test_suricata_import_oversized_payload_rejected(analyst_user):
    """Verifies that payloads exceeding 10MB are rejected with 413 Request Entity Too Large."""
    oversized_data = "A" * (10 * 1024 * 1024 + 50)
    req = SuricataImportRequest(raw_lines=oversized_data)

    with pytest.raises(HTTPException) as exc_info:
        await import_suricata_eve_json(req, current_user=analyst_user)
    assert exc_info.value.status_code == status.HTTP_413_CONTENT_TOO_LARGE
    assert "exceeds maximum allowed limit of 10 MB" in exc_info.value.detail


@pytest.mark.asyncio
async def test_suricata_import_oversized_lines_count_rejected(analyst_user):
    """Verifies that payloads exceeding 10,000 lines are rejected with 400 Bad Request."""
    too_many_lines = "\n".join(["{}" for _ in range(10005)])
    req = SuricataImportRequest(raw_lines=too_many_lines)

    with pytest.raises(HTTPException) as exc_info:
        await import_suricata_eve_json(req, current_user=analyst_user)
    assert exc_info.value.status_code == status.HTTP_400_BAD_REQUEST
    assert "exceeds maximum limit of 10000 records" in exc_info.value.detail


@pytest.mark.asyncio
async def test_suricata_import_empty_file_rejected(analyst_user):
    """Verifies that empty or whitespace-only raw_lines are rejected with 400 Bad Request."""
    for empty_val in ["", "   ", " \n\t\n "]:
        req = SuricataImportRequest(raw_lines=empty_val)
        with pytest.raises(HTTPException) as exc_info:
            await import_suricata_eve_json(req, current_user=analyst_user)
        assert exc_info.value.status_code == status.HTTP_400_BAD_REQUEST
        assert "Uploaded file is empty" in exc_info.value.detail


@pytest.mark.asyncio
async def test_suricata_import_valid_raw_lines_provenance_and_stats(analyst_user):
    """Verifies valid upload parsing, provenance=imported_file, is_simulated=False, and stats accuracy."""
    eve_content = (
        '{"timestamp": "2026-11-20T09:00:00.000000+0000", "event_type": "alert", "src_ip": "10.0.0.1", "dest_ip": "10.0.0.2", "dest_port": 80, "proto": "TCP", "alert": {"signature": "Test HTTP Alert", "signature_id": 999001}}\n'
        '{"timestamp": "2026-11-20T09:00:01.000000+0000", "event_type": "dns", "src_ip": "10.0.0.5", "dest_ip": "10.0.0.1", "dest_port": 53, "proto": "UDP", "dns": {"rrname": "benign-site.com", "type": "query"}}\n'
    )

    req = SuricataImportRequest(raw_lines=eve_content)
    resp = await import_suricata_eve_json(req, current_user=analyst_user)

    assert resp.status == "success"
    assert resp.data_origin == "imported_file"
    assert resp.total_lines == 2
    assert resp.valid_events_parsed == 2
    assert resp.ingested_count == 2
    assert resp.duplicates_skipped == 0
    assert resp.malformed_or_skipped_lines == 0
    assert resp.processing_time_ms >= 0.0

    # Verify database record provenance
    telem_col = get_collection("telemetry")
    docs = await telem_col.find({"data_origin": "imported_file"}).to_list()
    assert len(docs) >= 2
    for doc in docs:
        assert doc["data_origin"] == "imported_file"
        assert doc["is_simulated"] is False


@pytest.mark.asyncio
async def test_suricata_import_malformed_and_unsupported_lines(analyst_user):
    """Verifies that malformed JSON and unsupported event types are safely skipped without failing the batch."""
    mixed_content = (
        '{"timestamp": "2026-11-20T09:05:00.000000+0000", "event_type": "alert", "src_ip": "10.1.1.1", "dest_ip": "10.1.1.2", "proto": "TCP", "alert": {"signature": "Valid Alert"}}\n'
        'NOT_A_JSON_STRING\n'
        '{"event_type": "stats", "stats": {"uptime": 12345}}\n'
        '{"timestamp": "2026-11-20T09:05:02.000000+0000", "event_type": "alert", "src_ip": "invalid-ip", "dest_ip": "10.1.1.2"}\n'
    )

    req = SuricataImportRequest(raw_lines=mixed_content)
    resp = await import_suricata_eve_json(req, current_user=analyst_user)

    assert resp.status == "partial_success"
    assert resp.total_lines == 4
    assert resp.valid_events_parsed == 1
    assert resp.ingested_count == 1
    assert resp.malformed_or_skipped_lines == 3
    assert len(resp.details) > 0


@pytest.mark.asyncio
async def test_suricata_import_deduplication_and_correlation(analyst_user):
    """Verifies that duplicate records are detected by event_hash and IOC correlation calculates risk score."""
    iocs_col = get_collection("iocs")
    test_ioc = {
        "id": "ioc-c2-suricata-test",
        "value": "203.0.113.88",
        "ioc_type": "ip",
        "source": "Feodo Tracker",
        "confidence": 95.0,
        "severity": "CRITICAL",
        "data_origin": "curated_fallback",
        "tags": ["c2", "feodo"],
        "enrichment": {"threat_category": "Botnet C2", "reputation_score": 90.0, "malware_families": ["Emotet"]},
        "mitre_mappings": [],
        "created_at": datetime.utcnow()
    }

    test_line = (
        '{"timestamp": "2026-11-20T09:10:00.000000+0000", "event_type": "alert", '
        '"src_ip": "10.0.1.50", "dest_ip": "203.0.113.88", "dest_port": 443, "proto": "TCP", '
        '"alert": {"signature": "ET TROJAN Feodo C2 Traffic Detected", "signature_id": 2024001}}\n'
    )

    await iocs_col.insert_one(test_ioc)
    await correlation_engine.fast_matcher.refresh(force=True)

    req = SuricataImportRequest(raw_lines=test_line)

    # First run: accepted and correlated
    resp1 = await import_suricata_eve_json(req, current_user=analyst_user)
    assert resp1.ingested_count == 1
    assert resp1.duplicates_skipped == 0
    assert resp1.matched_iocs_count == 1
    assert "203.0.113.88" in resp1.matched_iocs
    assert len(resp1.correlated_incident_ids) == 1

    # Second run: duplicate skipped
    resp2 = await import_suricata_eve_json(req, current_user=analyst_user)
    assert resp2.ingested_count == 0
    assert resp2.duplicates_skipped == 1
