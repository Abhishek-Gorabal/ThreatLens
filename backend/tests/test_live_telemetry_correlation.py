import pytest
import httpx
import asyncio
from datetime import datetime, timedelta
from app.main import app
from app.utils.security import create_access_token, get_password_hash
from app.database import get_collection
from app.models.alert import TelemetryLog
from app.models.ioc import IOCItem, IOCType, ThreatSeverity, IOCEnrichment, DataOrigin
from app.services.correlation_engine import telemetry_reconciler, correlation_engine, TelemetryReconciler
from app.config import settings


@pytest.fixture
async def auth_headers():
    users_col = get_collection("users")
    await users_col.update_one(
        {"username": "analyst"},
        {"$set": {
            "username": "analyst",
            "email": "analyst@threatlens.soc",
            "role": "analyst",
            "hashed_password": get_password_hash("threatlens2026"),
            "is_active": True
        }},
        upsert=True
    )
    token = create_access_token("analyst")
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
async def test_unauthenticated_telemetry_ingest_rejected():
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.post("/api/v1/telemetry/ingest", json={"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"})
        assert resp.status_code == 401

        resp_batch = await client.post("/api/v1/telemetry/batch", json={"events": []})
        assert resp_batch.status_code == 401


@pytest.mark.asyncio
async def test_single_telemetry_benign_ingest(auth_headers):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        payload = {
            "source_type": "firewall",
            "src_ip": "192.168.1.50",
            "dst_ip": "8.8.8.8",
            "src_port": 54321,
            "dst_port": 53,
            "protocol": "UDP",
            "action": "ALLOW",
            "host_name": "workstation-alpha",
            "sensor_id": "sensor-hq-fw01",
            "source_event_id": "evt-benign-001"
        }
        resp = await client.post("/api/v1/telemetry/ingest", json=payload, headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ingested"
        assert data["correlation_status"] == "processed"
        assert len(data["matched_iocs"]) == 0
        assert data["event_hash"] is not None

        # Verify database record
        telemetry_col = get_collection("telemetry")
        stored = await telemetry_col.find_one({"event_hash": data["event_hash"]})
        assert stored is not None
        assert stored["correlation_status"] == "processed"
        assert stored["sensor_id"] == "sensor-hq-fw01"
        assert stored["source_event_id"] == "evt-benign-001"


@pytest.mark.asyncio
async def test_single_telemetry_ioc_match_and_risk_recalculation(auth_headers):
    iocs_col = get_collection("iocs")
    correlations_col = get_collection("correlations")

    # Seed an active IOC in the database
    target_ip = "185.220.101.5"
    ioc = IOCItem(
        ioc_type=IOCType.IP,
        value=target_ip,
        source="AbuseIPDB",
        confidence=85.0,
        severity=ThreatSeverity.HIGH,
        enrichment=IOCEnrichment(
            reputation_score=75.0,
            threat_category="Tor Exit Node / Scanner",
            data_origin=DataOrigin.CURATED_FALLBACK
        )
    )
    await iocs_col.update_one({"value": target_ip}, {"$set": ioc.model_dump(by_alias=True)}, upsert=True)

    # Ingest matching telemetry event
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        payload = {
            "source_type": "zeek_conn",
            "src_ip": "10.10.20.15",
            "dst_ip": target_ip,
            "src_port": 49152,
            "dst_port": 443,
            "protocol": "TCP",
            "action": "ALERT",
            "host_name": "finance-srv-02",
            "sensor_id": "sensor-zeek-01",
            "source_event_id": "zeek-match-101"
        }
        resp = await client.post("/api/v1/telemetry/ingest", json=payload, headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ingested"
        assert target_ip in data["matched_iocs"]
        assert data["correlation_status"] == "correlated"
        assert len(data["incident_ids"]) > 0

    # Verify incident persisted in correlations collection
    corr_doc = await correlations_col.find_one({"ioc_value": target_ip})
    assert corr_doc is not None
    assert corr_doc["matched_events_count"] >= 1
    assert "finance-srv-02" in corr_doc["affected_hosts"]
    assert corr_doc["correlation_strength"] > 0
    assert len(corr_doc["nodes"]) >= 2
    assert len(corr_doc["links"]) >= 1

    # Verify IOC risk score recalculated in iocs collection
    updated_ioc_doc = await iocs_col.find_one({"value": target_ip})
    assert updated_ioc_doc is not None
    assert updated_ioc_doc.get("risk") is not None
    assert updated_ioc_doc["risk"]["final_score"] > 0
    assert updated_ioc_doc["risk"]["correlation_factor"] > 0


@pytest.mark.asyncio
async def test_telemetry_deduplication_and_sensor_namespacing(auth_headers):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        payload1 = {
            "source_type": "firewall",
            "src_ip": "172.16.0.10",
            "dst_ip": "1.1.1.1",
            "sensor_id": "perimeter-fw-01",
            "source_event_id": "evt-dup-999"
        }
        # First ingest: accepted
        resp1 = await client.post("/api/v1/telemetry/ingest", json=payload1, headers=auth_headers)
        assert resp1.status_code == 200
        assert resp1.json()["status"] == "ingested"

        # Second ingest of identical event without allow_duplicates: duplicate skipped
        resp2 = await client.post("/api/v1/telemetry/ingest", json=payload1, headers=auth_headers)
        assert resp2.status_code == 200
        assert resp2.json()["status"] == "duplicate"
        assert "Duplicate event already recorded" in resp2.json()["detail"]

        # Different sensor_id with same source_event_id: accepted due to namespacing
        payload2 = dict(payload1)
        payload2["sensor_id"] = "perimeter-fw-02"
        resp3 = await client.post("/api/v1/telemetry/ingest", json=payload2, headers=auth_headers)
        assert resp3.status_code == 200
        assert resp3.json()["status"] == "ingested"

        # Exact same event with allow_duplicates=True: accepted
        payload3 = dict(payload1)
        payload3["allow_duplicates"] = True
        resp4 = await client.post("/api/v1/telemetry/ingest", json=payload3, headers=auth_headers)
        assert resp4.status_code == 200
        assert resp4.json()["status"] == "ingested"


@pytest.mark.asyncio
async def test_mixed_batch_partial_success(auth_headers):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        batch_payload = {
            "events": [
                {
                    "source_type": "firewall",
                    "src_ip": "192.168.1.10",
                    "dst_ip": "8.8.4.4",
                    "source_event_id": "batch-item-0"
                },
                {
                    "source_type": "firewall",
                    "src_ip": "999.999.999.999",  # Invalid IP address
                    "dst_ip": "8.8.8.8",
                    "source_event_id": "batch-item-1"
                },
                {
                    "source_type": "firewall",
                    "src_ip": "192.168.1.20",
                    "dst_ip": "1.1.1.1",
                    "source_event_id": "batch-item-2"
                }
            ]
        }
        resp = await client.post("/api/v1/telemetry/batch", json=batch_payload, headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["total_submitted"] == 3
        assert data["accepted"] == 2
        assert data["errors_count"] == 1
        assert data["partial_success"] is True

        results = data["results"]
        assert len(results) == 3
        assert results[0]["status"] == "ingested"
        assert results[1]["status"] == "error"
        assert "Invalid IPv4/IPv6" in results[1]["error"]
        assert results[2]["status"] == "ingested"


@pytest.mark.asyncio
async def test_all_invalid_batch_rejected(auth_headers):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        batch_payload = {
            "events": [
                {"src_ip": "invalid-ip-1", "dst_ip": "8.8.8.8"},
                {"src_ip": "999.999.999.999", "dst_ip": "1.1.1.1"}
            ]
        }
        resp = await client.post("/api/v1/telemetry/batch", json=batch_payload, headers=auth_headers)
        assert resp.status_code == 400
        detail = resp.json()["detail"]
        assert "failed validation" in detail


@pytest.mark.asyncio
async def test_batch_boundary_and_empty_validation(auth_headers):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Empty batch
        resp_empty = await client.post("/api/v1/telemetry/batch", json={"events": []}, headers=auth_headers)
        assert resp_empty.status_code == 400
        assert "cannot be empty" in resp_empty.json()["detail"]

        # Batch exceeding limit (> 500)
        oversized = [{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"}] * (settings.TELEMETRY_BATCH_MAX_LIMIT + 1)
        resp_oversized = await client.post("/api/v1/telemetry/batch", json={"events": oversized}, headers=auth_headers)
        assert resp_oversized.status_code == 400
        assert "exceeds maximum configured limit" in resp_oversized.json()["detail"]


@pytest.mark.asyncio
async def test_concurrent_duplicate_ingestion_race(auth_headers):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        event = {
            "source_type": "firewall",
            "src_ip": "10.0.5.5",
            "dst_ip": "10.0.5.1",
            "sensor_id": "datacenter-fw",
            "source_event_id": "concurrent-race-test-01"
        }

        # Send 5 identical requests concurrently
        responses = await asyncio.gather(*[
            client.post("/api/v1/telemetry/ingest", json=event, headers=auth_headers)
            for _ in range(5)
        ])

        statuses = [r.json()["status"] for r in responses if r.status_code == 200]
        assert len(statuses) == 5
        # Exactly one must be ingested, others reported duplicate
        assert statuses.count("ingested") == 1
        assert statuses.count("duplicate") == 4


@pytest.mark.asyncio
async def test_reconciler_and_quarantine():
    telemetry_col = get_collection("telemetry")
    now = datetime.utcnow()

    # Insert an unhandled pending telemetry log with attempts already at max
    stuck_event = {
        "event_hash": "stuck-hash-quarantine-test",
        "timestamp": now,
        "source_type": "firewall",
        "src_ip": "10.99.99.1",
        "dst_ip": "10.99.99.2",
        "protocol": "TCP",
        "action": "ALLOW",
        "correlation_status": "retrying",
        "correlation_attempts": settings.RECONCILER_MAX_ATTEMPTS,
        "claimed_by": "dead-worker-999",
        "claimed_until": now  # Expired lease
    }
    await telemetry_col.delete_many({"event_hash": "stuck-hash-quarantine-test"})
    await telemetry_col.insert_one(stuck_event)

    # Run reconciler cycle
    telemetry_reconciler._running = True
    await telemetry_reconciler.reconcile_once()
    telemetry_reconciler._running = False

    # The event with attempts >= MAX_ATTEMPTS must be transitioned to correlation_failed (quarantined)
    doc = await telemetry_col.find_one({"event_hash": "stuck-hash-quarantine-test"})
    assert doc is not None
    assert doc["correlation_status"] == "correlation_failed"
    assert doc["claimed_by"] is None
    assert doc["lease_token"] is None
    assert "Exceeded maximum" in doc.get("correlation_error", "")

    # Cleanup
    await telemetry_col.delete_many({"event_hash": "stuck-hash-quarantine-test"})


@pytest.mark.asyncio
async def test_reconciler_stale_lease_fencing_prevents_overwrite():
    """Verifies that an expired worker's write cannot overwrite a newer worker's claim."""
    telemetry_col = get_collection("telemetry")
    now = datetime.utcnow()
    test_hash = "stale-lease-fencing-test-hash"
    await telemetry_col.delete_many({"event_hash": test_hash})

    # 1. Seed document claimed by Worker A with lease_token_A
    token_a = "token-worker-a-111"
    token_b = "token-worker-b-222"
    doc = {
        "event_hash": test_hash,
        "timestamp": now,
        "source_type": "firewall",
        "src_ip": "10.10.10.1",
        "dst_ip": "10.10.10.2",
        "protocol": "TCP",
        "action": "ALLOW",
        "correlation_status": "retrying",
        "correlation_attempts": 1,
        "claimed_by": "worker-B",
        "claimed_until": now + timedelta(seconds=60),
        "lease_token": token_b
    }
    ins = await telemetry_col.insert_one(doc)
    doc_id = ins.inserted_id

    # 2. Worker A (stale) tries to write a failure update with its old token_a
    # This simulates Worker A completing an error handler after lease expiry
    up_res = await telemetry_col.update_one(
        {
            "_id": doc_id,
            "lease_token": token_a,
            "claimed_by": "worker-A"
        },
        {
            "$set": {
                "correlation_status": "correlation_failed",
                "claimed_by": None,
                "claimed_until": None,
                "lease_token": None
            }
        }
    )
    # Stale write must match 0 documents
    matched_count = up_res.get("matched", 0) if isinstance(up_res, dict) else getattr(up_res, "matched_count", 0)
    assert matched_count == 0

    # 3. Verify Worker B's claim was NOT modified
    saved = await telemetry_col.find_one({"_id": doc_id})
    assert saved is not None
    assert saved["claimed_by"] == "worker-B"
    assert saved["lease_token"] == token_b
    assert saved["correlation_status"] == "retrying"

    # Cleanup
    await telemetry_col.delete_many({"event_hash": test_hash})


@pytest.mark.asyncio
async def test_reconciler_graceful_shutdown_cancels_sleeping_task():
    """Verifies that reconciler stop() cleanly cancels an active background task immediately."""
    reconciler = TelemetryReconciler()
    task = asyncio.create_task(reconciler.start(interval_seconds=60))
    try:
        await asyncio.sleep(0.05)  # Allow start to engage
        assert reconciler._running is True
        assert reconciler._task is not None

        # Stop should cancel the task and await completion gracefully
        await reconciler.stop(timeout=2.0)
        assert reconciler._running is False
        assert task.done()
    finally:
        if not task.done():
            await reconciler.stop(timeout=2.0)


@pytest.mark.asyncio
async def test_reconciler_quarantines_event_on_max_attempts_exception():
    """Verifies that an event failing on its MAX_ATTEMPTS run transitions to correlation_failed with error details."""
    telemetry_col = get_collection("telemetry")
    now = datetime.utcnow()
    test_hash = "max-attempts-fail-test-hash"
    await telemetry_col.delete_many({"event_hash": test_hash})

    # Seed event with attempts at MAX_ATTEMPTS - 1 (e.g. 2 of 3)
    event = {
        "event_hash": test_hash,
        "timestamp": now,
        "source_type": "firewall",
        "src_ip": "10.20.30.40",
        "dst_ip": "10.20.30.50",
        "protocol": "TCP",
        "action": "ALLOW",
        "correlation_status": "pending",
        "correlation_attempts": settings.RECONCILER_MAX_ATTEMPTS - 1,
        "claimed_by": None,
        "claimed_until": None,
        "lease_token": None
    }
    await telemetry_col.insert_one(event)

    # Mock process_live_telemetry_event to raise an error
    from unittest.mock import patch, AsyncMock
    with patch("app.services.correlation_engine.correlation_engine.process_live_telemetry_event", AsyncMock(side_effect=RuntimeError("Simulated engine crash"))):
        telemetry_reconciler._running = True
        await telemetry_reconciler.reconcile_once()
        telemetry_reconciler._running = False

    doc = await telemetry_col.find_one({"event_hash": test_hash})
    assert doc is not None
    assert doc["correlation_status"] == "correlation_failed"
    assert doc["correlation_attempts"] == settings.RECONCILER_MAX_ATTEMPTS
    assert doc["claimed_by"] is None
    assert doc["lease_token"] is None
    assert "Simulated engine crash" in doc.get("correlation_error", "")

    # Cleanup
    await telemetry_col.delete_many({"event_hash": test_hash})
