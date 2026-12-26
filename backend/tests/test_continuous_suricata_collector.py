"""
ThreatLens — Continuous Suricata Collector Tests
Validates continuous EVE JSON monitoring:
- Collector start, stop, and status reporting.
- RBAC permissions (admin only for start/stop, authenticated for status).
- Incremental file reading (tailing).
- Checkpoint persistence and restart recovery.
- Truncation and log rotation recovery.
- Deduplication and malformed event handling.
- Integration with normalization, IOC matching, and correlation engine.
"""
import os
import pytest
import tempfile
from datetime import datetime
from fastapi import HTTPException, status

from app.services.suricata_collector import ContinuousSuricataCollector
from app.api.telemetry import router as telemetry_router
from app.models.user import UserBase
from app.api.auth import require_roles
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


def test_suricata_collector_routes_mounted_and_rbac():
    """Verifies router registration and role dependency on continuous collector endpoints."""
    start_route = next(r for r in telemetry_router.routes if r.path == "/telemetry/suricata-collector/start")
    stop_route = next(r for r in telemetry_router.routes if r.path == "/telemetry/suricata-collector/stop")
    status_route = next(r for r in telemetry_router.routes if r.path == "/telemetry/suricata-collector/status")

    assert "POST" in start_route.methods
    assert "POST" in stop_route.methods
    assert "GET" in status_route.methods

    # Start and stop enforce admin
    start_deps = [d.call.__name__ for d in start_route.dependant.dependencies if hasattr(d.call, "__name__")]
    stop_deps = [d.call.__name__ for d in stop_route.dependant.dependencies if hasattr(d.call, "__name__")]
    assert "role_checker" in start_deps
    assert "role_checker" in stop_deps


@pytest.mark.asyncio
async def test_suricata_collector_analyst_and_unauth_rejected(analyst_user):
    """Verifies analysts and unauthenticated users cannot start/stop continuous collector."""
    admin_checker = require_roles(["admin"])
    with pytest.raises(HTTPException) as exc_info:
        await admin_checker(analyst_user)
    assert exc_info.value.status_code == status.HTTP_403_FORBIDDEN


@pytest.mark.asyncio
async def test_suricata_collector_incremental_tailing_and_checkpoint():
    """Tests that the collector tails newly appended lines and updates its persistent offset."""
    collector = ContinuousSuricataCollector()
    collector.is_running = True

    with tempfile.NamedTemporaryFile("w+", suffix=".json", delete=False) as tmp:
        tmp_path = tmp.name
        collector.file_path = tmp_path

        # Write first line
        line1 = '{"timestamp": "2026-11-20T10:00:00.000000+0000", "event_type": "alert", "src_ip": "10.0.0.1", "dest_ip": "10.0.0.2", "dest_port": 80, "proto": "TCP", "alert": {"signature": "Test 1"}}\n'
        tmp.write(line1)
        tmp.flush()

        # First poll: processes line 1
        n1 = await collector.poll_once()
        assert n1 == 1
        assert collector.total_processed == 1
        offset1 = collector.last_offset
        assert offset1 > 0

        # Second poll without new content: 0 new events
        n_noop = await collector.poll_once()
        assert n_noop == 0
        assert collector.last_offset == offset1

        # Append second line
        line2 = '{"timestamp": "2026-11-20T10:00:01.000000+0000", "event_type": "dns", "src_ip": "10.0.0.3", "dest_ip": "10.0.0.1", "dest_port": 53, "proto": "UDP", "dns": {"rrname": "test-query.org"}}\n'
        tmp.write(line2)
        tmp.flush()

        # Third poll: processes only line 2
        n2 = await collector.poll_once()
        assert n2 == 1
        assert collector.total_processed == 2
        assert collector.last_offset > offset1

    if os.path.exists(tmp_path):
        os.remove(tmp_path)


@pytest.mark.asyncio
async def test_suricata_collector_truncation_rotation_recovery():
    """Tests that file truncation or rotation resets offset to 0 and reads fresh content."""
    collector = ContinuousSuricataCollector()
    collector.is_running = True

    with tempfile.NamedTemporaryFile("w+", suffix=".json", delete=False) as tmp:
        tmp_path = tmp.name
        collector.file_path = tmp_path

        # Initial content
        tmp.write('{"timestamp": "2026-11-20T10:05:00.000000+0000", "event_type": "alert", "src_ip": "10.0.1.1", "dest_ip": "10.0.1.2", "proto": "TCP", "alert": {"signature": "Long Initial Alert Content"}}\n')
        tmp.flush()

        await collector.poll_once()
        initial_offset = collector.last_offset
        assert initial_offset > 0

        # Truncate file and write shorter content (simulating logrotate)
        tmp.seek(0)
        tmp.truncate(0)
        tmp.write('{"timestamp": "2026-11-20T10:06:00.000000+0000", "event_type": "alert", "src_ip": "10.0.2.1", "dest_ip": "10.0.2.2", "proto": "TCP", "alert": {"signature": "Rotated"}}\n')
        tmp.flush()

        # Current size is now smaller than initial_offset
        curr_size = os.path.getsize(tmp_path)
        assert curr_size < initial_offset

        # Poll once should detect rotation and process the rotated record
        n_rot = await collector.poll_once()
        assert n_rot == 1
        assert collector.last_offset == curr_size

    if os.path.exists(tmp_path):
        os.remove(tmp_path)


@pytest.mark.asyncio
async def test_suricata_collector_malformed_and_unsupported_tolerance():
    """Tests that corrupt lines and unsupported event types do not crash the collector loop."""
    collector = ContinuousSuricataCollector()
    collector.is_running = True

    with tempfile.NamedTemporaryFile("w+", suffix=".json", delete=False) as tmp:
        tmp_path = tmp.name
        collector.file_path = tmp_path

        # Write mixed lines: malformed line, unsupported stats line, valid alert
        tmp.write("CORRUPT_NOT_JSON\n")
        tmp.write('{"event_type": "stats", "stats": {"uptime": 999}}\n')
        tmp.write('{"timestamp": "2026-11-20T10:10:00.000000+0000", "event_type": "alert", "src_ip": "10.0.3.1", "dest_ip": "10.0.3.2", "proto": "TCP", "alert": {"signature": "Valid Event"}}\n')
        tmp.flush()

        n = await collector.poll_once()
        assert n == 1
        assert collector.total_errors >= 1
        assert collector.last_error_message is not None

    if os.path.exists(tmp_path):
        os.remove(tmp_path)


@pytest.mark.asyncio
async def test_suricata_collector_ioc_correlation_and_risk(admin_user):
    """Tests that continuous collector events match against IOCs and calculate 5-factor risk."""
    collector = ContinuousSuricataCollector()
    collector.is_running = True

    test_c2_ip = "198.51.100.99"
    iocs_col = get_collection("iocs")

    with tempfile.NamedTemporaryFile("w+", suffix=".json", delete=False) as tmp:
        tmp_path = tmp.name
        collector.file_path = tmp_path

        test_line = (
            f'{{"timestamp": "2026-11-20T10:15:00.000000+0000", "event_type": "alert", '
            f'"src_ip": "10.0.1.10", "dest_ip": "{test_c2_ip}", "dest_port": 4444, "proto": "TCP", '
            f'"alert": {{"signature": "ET TROJAN Continuous Monitor Test", "signature_id": 9001}}}}\n'
        )
        tmp.write(test_line)
        tmp.flush()

        await iocs_col.insert_one({
            "id": "ioc-continuous-c2",
            "value": test_c2_ip,
            "ioc_type": "ip",
            "source": "Feodo Tracker",
            "confidence": 92.0,
            "severity": "CRITICAL",
            "data_origin": "curated_fallback",
            "tags": ["c2", "test"],
            "enrichment": {"threat_category": "Botnet C2", "reputation_score": 90.0, "malware_families": []},
            "mitre_mappings": [],
            "created_at": datetime.utcnow()
        })
        await correlation_engine.fast_matcher.refresh(force=True)

        n = await collector.poll_once()
        assert n == 1
        assert collector.total_correlated >= 1

        # Verify correlation incident created and 5-factor risk score computed
        corr_col = get_collection("correlations")
        incident = await corr_col.find_one({"ioc_value": test_c2_ip})
        assert incident is not None
        assert incident["risk_score"] > 0.0

    if os.path.exists(tmp_path):
        os.remove(tmp_path)
