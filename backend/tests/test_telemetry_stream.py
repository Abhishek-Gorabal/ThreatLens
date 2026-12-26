import pytest
import asyncio
import json
import httpx
from datetime import datetime
from app.main import app
from app.utils.security import create_access_token, get_password_hash
from app.database import get_collection
from app.services.telemetry_broadcaster import telemetry_broadcaster
from app.services.correlation_engine import telemetry_reconciler, correlation_engine
from app.models.alert import TelemetryLog


@pytest.fixture
async def setup_analyst_user():
    users_col = get_collection("users")
    await users_col.update_one(
        {"username": "analyst"},
        {"$set": {
            "username": "analyst",
            "email": "analyst@threatlens.soc",
            "role": "analyst",
            "hashed_password": get_password_hash("threatlens2026"),
            "is_active": True,
            "token_version": 1
        }},
        upsert=True
    )
    token = create_access_token("analyst")
    return token


@pytest.mark.asyncio
async def test_stream_unauthenticated():
    """Unauthenticated request to SSE stream without header or query token returns 401."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get("/api/v1/telemetry/stream")
        assert resp.status_code == 401
        assert "credentials were not provided" in resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_stream_authenticated_bearer_header(setup_analyst_user):
    """Authenticated connection via Authorization: Bearer receives initial connected event."""
    token = setup_analyst_user
    headers = {"Authorization": f"Bearer {token}"}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        async with client.stream("GET", "/api/v1/telemetry/stream?limit=1", headers=headers) as resp:
            assert resp.status_code == 200
            assert "text/event-stream" in resp.headers.get("content-type", "")

            found_connected = False
            async for line in resp.aiter_lines():
                if line.startswith("event: connected"):
                    found_connected = True
                if line.startswith("data:") and found_connected:
                    payload = json.loads(line.replace("data:", "").strip())
                    assert payload["status"] == "connected"
                    assert payload["user"] == "analyst"
                    break
            assert found_connected


@pytest.mark.asyncio
async def test_stream_rejects_query_jwt_and_accepts_single_use_ticket(setup_analyst_user):
    """SSE stream rejects full JWT in ?token= and authenticates via single-use opaque ?ticket=."""
    token = setup_analyst_user
    headers = {"Authorization": f"Bearer {token}"}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # 1. Legacy ?token=<jwt> query param MUST be rejected
        r_jwt_q = await client.get(f"/api/v1/telemetry/stream?token={token}&limit=1")
        assert r_jwt_q.status_code == 401

        # 2. Unauthenticated ticket request fails
        r_no_auth = await client.post("/api/v1/auth/stream-ticket")
        assert r_no_auth.status_code == 401

        # 3. Authenticated ticket issuance succeeds
        r_ticket = await client.post("/api/v1/auth/stream-ticket", headers=headers)
        assert r_ticket.status_code == 200
        ticket_data = r_ticket.json()
        ticket = ticket_data["ticket"]
        assert isinstance(ticket, str) and len(ticket) >= 20
        assert ticket != token
        assert ticket_data["expires_in"] == 30

        # 4. Valid ticket connects once
        async with client.stream("GET", f"/api/v1/telemetry/stream?ticket={ticket}&limit=1") as resp:
            assert resp.status_code == 200
            assert "text/event-stream" in resp.headers.get("content-type", "")

            found_connected = False
            async for line in resp.aiter_lines():
                if line.startswith("event: connected"):
                    found_connected = True
                if line.startswith("data:") and found_connected:
                    payload = json.loads(line.replace("data:", "").strip())
                    assert payload["status"] == "connected"
                    assert payload["user"] == "analyst"
                    break
            assert found_connected

        # 5. Replaying the same single-use ticket MUST fail with 401
        r_replay = await client.get(f"/api/v1/telemetry/stream?ticket={ticket}&limit=1")
        assert r_replay.status_code == 401

        # 6. Unknown ticket MUST fail with 401
        r_bad = await client.get("/api/v1/telemetry/stream?ticket=nonexistent-ticket&limit=1")
        assert r_bad.status_code == 401


@pytest.mark.asyncio
async def test_stream_ticket_expiry_and_session_revocation(setup_analyst_user, monkeypatch):
    """Expired tickets and tickets issued before logout are rejected."""
    import app.api.auth as auth_mod

    token = setup_analyst_user
    headers = {"Authorization": f"Bearer {token}"}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # 1. Test expired ticket
        fake_clock = [1000.0]
        monkeypatch.setattr(auth_mod.time, "monotonic", lambda: fake_clock[0])

        r_t1 = await client.post("/api/v1/auth/stream-ticket", headers=headers)
        assert r_t1.status_code == 200
        expired_ticket = r_t1.json()["ticket"]

        fake_clock[0] = 1031.0  # past 30s TTL
        r_exp = await client.get(f"/api/v1/telemetry/stream?ticket={expired_ticket}&limit=1")
        assert r_exp.status_code == 401

        # 2. Test ticket invalidated when user logs out (token_version incremented)
        r_t2 = await client.post("/api/v1/auth/stream-ticket", headers=headers)
        assert r_t2.status_code == 200
        revoked_ticket = r_t2.json()["ticket"]

        r_logout = await client.post("/api/v1/auth/logout", headers=headers)
        assert r_logout.status_code == 200

        r_revoked = await client.get(f"/api/v1/telemetry/stream?ticket={revoked_ticket}&limit=1")
        assert r_revoked.status_code == 401


@pytest.mark.asyncio
async def test_stream_receives_single_telemetry_ingestion(setup_analyst_user):
    """Ingesting single telemetry log broadcasts live event with metadata to subscribers."""
    token = setup_analyst_user
    headers = {"Authorization": f"Bearer {token}"}
    queue = await telemetry_broadcaster.subscribe()

    try:
        # Seed an IOC in database to verify threat matching
        iocs_col = get_collection("iocs")
        await iocs_col.update_one(
            {"value": "198.51.100.77"},
            {"$set": {
                "value": "198.51.100.77",
                "ioc_type": "ip",
                "threat_type": "C2 Server",
                "severity": "CRITICAL",
                "confidence": 95.0,
                "source": "AbuseIPDB",
                "risk": {"final_score": 88.0, "severity_label": "CRITICAL"}
            }},
            upsert=True
        )

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            ingest_payload = {
                "source_type": "firewall",
                "src_ip": "10.0.0.45",
                "dst_ip": "198.51.100.77",
                "dst_port": 443,
                "protocol": "TCP",
                "action": "ALLOW",
                "host_name": "SRV-FINANCE-01",
                "bytes_sent": 8940,
                "allow_duplicates": True
            }
            resp = await client.post("/api/v1/telemetry/ingest", json=ingest_payload, headers=headers)
            assert resp.status_code == 200
            data = resp.json()
            assert data["status"] == "ingested"
            assert "198.51.100.77" in data["matched_iocs"]

        # Wait for broadcast message in queue
        msg = await asyncio.wait_for(queue.get(), timeout=2.0)
        assert msg["type"] == "telemetry_ingested"
        assert msg["is_threat"] is True
        assert "198.51.100.77" in msg["matched_iocs"]
        assert msg["action"] == "ALLOW"
    finally:
        await telemetry_broadcaster.unsubscribe(queue)


@pytest.mark.asyncio
async def test_stream_benign_telemetry_does_not_flag_threat(setup_analyst_user):
    """Benign telemetry without IOC match produces is_threat=False and no false threat alerts."""
    token = setup_analyst_user
    headers = {"Authorization": f"Bearer {token}"}
    queue = await telemetry_broadcaster.subscribe()

    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            benign_payload = {
                "source_type": "firewall",
                "src_ip": "10.0.0.12",
                "dst_ip": "10.0.0.1",
                "dst_port": 53,
                "protocol": "UDP",
                "action": "ALLOW",
                "host_name": "INTERNAL-DNS-RESOLVER",
                "bytes_sent": 128,
                "allow_duplicates": True
            }
            resp = await client.post("/api/v1/telemetry/ingest", json=benign_payload, headers=headers)
            assert resp.status_code == 200
            data = resp.json()
            assert data["status"] == "ingested"
            assert len(data["matched_iocs"]) == 0

        msg = await asyncio.wait_for(queue.get(), timeout=2.0)
        assert msg["type"] == "telemetry_ingested"
        assert msg["is_threat"] is False
        assert len(msg["matched_iocs"]) == 0
    finally:
        await telemetry_broadcaster.unsubscribe(queue)


@pytest.mark.asyncio
async def test_stream_receives_batch_telemetry_ingestion(setup_analyst_user):
    """Batch ingestion broadcasts batch summary event to active subscribers."""
    token = setup_analyst_user
    headers = {"Authorization": f"Bearer {token}"}
    queue = await telemetry_broadcaster.subscribe()

    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            batch_payload = {
                "events": [
                    {
                        "source_type": "firewall",
                        "src_ip": f"10.0.1.{i}",
                        "dst_ip": "8.8.8.8",
                        "dst_port": 53,
                        "protocol": "UDP",
                        "action": "ALLOW",
                        "host_name": f"HOST-{i}"
                    }
                    for i in range(5)
                ],
                "allow_duplicates": True
            }
            resp = await client.post("/api/v1/telemetry/batch", json=batch_payload, headers=headers)
            assert resp.status_code == 200
            data = resp.json()
            assert data["accepted_count"] == 5

        msg = await asyncio.wait_for(queue.get(), timeout=2.0)
        assert msg["type"] == "telemetry_batch_ingested"
        assert msg["accepted_count"] == 5
    finally:
        await telemetry_broadcaster.unsubscribe(queue)


@pytest.mark.asyncio
async def test_multiple_stream_subscribers_fan_out():
    """Multiple concurrent subscribers all receive broadcast events."""
    q1 = await telemetry_broadcaster.subscribe()
    q2 = await telemetry_broadcaster.subscribe()

    try:
        assert telemetry_broadcaster.active_subscribers_count >= 2
        test_payload = {"type": "fanout_test", "uuid": "test-uuid-999"}
        await telemetry_broadcaster.broadcast(test_payload)

        msg1 = await asyncio.wait_for(q1.get(), timeout=2.0)
        msg2 = await asyncio.wait_for(q2.get(), timeout=2.0)

        assert msg1["type"] == "fanout_test"
        assert msg2["type"] == "fanout_test"
        assert msg1["uuid"] == "test-uuid-999"
        assert msg2["uuid"] == "test-uuid-999"
    finally:
        await telemetry_broadcaster.unsubscribe(q1)
        await telemetry_broadcaster.unsubscribe(q2)


@pytest.mark.asyncio
async def test_subscriber_queue_slow_consumer_protection():
    """Queue drops oldest items without raising exception when consumer lags beyond maxsize."""
    q = await telemetry_broadcaster.subscribe()
    try:
        # Broadcast 150 events (queue capacity is 100)
        for i in range(150):
            await telemetry_broadcaster.broadcast({"type": "flood_test", "seq": i})

        assert q.qsize() <= 100
        # Consumer should read the most recent messages (oldest were dropped)
        item = await q.get()
        assert item["seq"] > 0
    finally:
        await telemetry_broadcaster.unsubscribe(q)


@pytest.mark.asyncio
async def test_duplicate_telemetry_no_duplicate_broadcast(setup_analyst_user):
    """Duplicate event submission does not trigger a second broadcast event."""
    token = setup_analyst_user
    headers = {"Authorization": f"Bearer {token}"}
    queue = await telemetry_broadcaster.subscribe()

    try:
        unique_ts = datetime.utcnow().isoformat()
        payload = {
            "source_type": "firewall",
            "src_ip": "10.0.0.88",
            "dst_ip": "1.1.1.1",
            "dst_port": 53,
            "protocol": "UDP",
            "action": "ALLOW",
            "host_name": "DEDUP-HOST",
            "allow_duplicates": False
        }

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            resp1 = await client.post("/api/v1/telemetry/ingest", json=payload, headers=headers)
            assert resp1.status_code == 200
            assert resp1.json()["status"] == "ingested"

            # Consume the first broadcast
            msg1 = await asyncio.wait_for(queue.get(), timeout=2.0)
            assert msg1["type"] == "telemetry_ingested"

            # Submit exact same event again
            resp2 = await client.post("/api/v1/telemetry/ingest", json=payload, headers=headers)
            assert resp2.status_code == 200
            assert resp2.json()["status"] == "duplicate"

            # Verify no new message was pushed to the queue
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(queue.get(), timeout=0.5)
    finally:
        await telemetry_broadcaster.unsubscribe(queue)


@pytest.mark.asyncio
async def test_stream_serializes_live_sensor_payload_with_datetime_and_enums():
    """
    Verifies that a live-sensor-style payload containing datetime and Enum fields
    can pass through the actual SSE serialization path without raising TypeError,
    keeping the stream connected and delivering an 'event: telemetry' payload.
    """
    from app.api.telemetry import stream_telemetry_events
    from app.models.user import UserBase
    from app.models.alert import TelemetryLog, TelemetrySourceType, TelemetryDataOrigin
    from datetime import timezone

    mock_user = UserBase(username="analyst_test", role="analyst", email="test@soc.local", is_active=True)

    # 1. Start the SSE generator directly with limit=2 (1 connected handshake + 1 telemetry event)
    response = await stream_telemetry_events(None, limit=2, current_user=mock_user)
    body_gen = response.body_iterator

    # 2. First event is always the initial handshake
    handshake = await anext(body_gen)
    assert handshake.startswith("event: connected\n")
    assert '"status": "connected"' in handshake

    # 3. Create a live-sensor log model and dump with mode="json" (the primary fix)
    log = TelemetryLog(
        source_type=TelemetrySourceType.ENDPOINT_EDR,
        src_ip="192.168.1.105",
        dst_ip="198.51.100.24",
        src_port=54321,
        dst_port=443,
        protocol="TCP",
        action="ALLOW",
        host_name="dell-precision-5530",
        process_name="chrome.exe",
        raw_message="Live test",
        is_simulated=False,
        data_origin=TelemetryDataOrigin.LIVE_CAPTURE,
        timestamp=datetime.now(timezone.utc)
    )
    json_payload = log.model_dump(mode="json", by_alias=True)
    await telemetry_broadcaster.broadcast(json_payload)

    # 4. Stream must yield 'event: telemetry' and remain open without TypeError
    telem_event = await anext(body_gen)
    assert telem_event.startswith("event: telemetry\n")
    data_line = [line for line in telem_event.split("\n") if line.startswith("data:")][0]
    parsed = json.loads(data_line.replace("data:", "").strip())
    assert parsed["src_ip"] == "192.168.1.105"
    assert parsed["dst_ip"] == "198.51.100.24"
    assert parsed["source_type"] == "endpoint_edr"
    assert parsed["data_origin"] == "live_capture"
    assert isinstance(parsed["timestamp"], str)
    await body_gen.aclose()

    # 5. Also verify defensive hardening: a payload containing raw datetime and Enum objects
    # serializes cleanly through json.dumps(msg, default=str) without crashing the stream
    response2 = await stream_telemetry_events(None, limit=2, current_user=mock_user)
    body_gen2 = response2.body_iterator
    await anext(body_gen2)  # consume handshake

    raw_payload_with_objects = {
        "timestamp": datetime.now(timezone.utc),
        "source_type": TelemetrySourceType.ENDPOINT_EDR,
        "data_origin": TelemetryDataOrigin.LIVE_CAPTURE,
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2"
    }
    await telemetry_broadcaster.broadcast(raw_payload_with_objects)

    telem_event2 = await anext(body_gen2)
    assert telem_event2.startswith("event: telemetry\n")
    data_line2 = [line for line in telem_event2.split("\n") if line.startswith("data:")][0]
    parsed2 = json.loads(data_line2.replace("data:", "").strip())
    assert parsed2["src_ip"] == "10.0.0.1"
    assert parsed2["dst_ip"] == "10.0.0.2"
    await body_gen2.aclose()


@pytest.mark.asyncio
async def test_stream_ticket_concurrent_redemption_single_use_and_rate_limit(setup_analyst_user):
    """Concurrent redemption of one ticket succeeds at most once; per-user active ticket cap returns 429."""
    import app.api.auth as auth_mod

    token = setup_analyst_user
    headers = {"Authorization": f"Bearer {token}"}

    async with auth_mod._stream_tickets_lock:
        auth_mod._stream_tickets.clear()

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_t = await client.post("/api/v1/auth/stream-ticket", headers=headers)
        assert r_t.status_code == 200
        ticket = r_t.json()["ticket"]

        async def redeem_once():
            async with client.stream("GET", f"/api/v1/telemetry/stream?ticket={ticket}&limit=1") as resp:
                return resp.status_code

        statuses = await asyncio.gather(*[redeem_once() for _ in range(5)])
        assert statuses.count(200) == 1
        assert statuses.count(401) == 4

        # Verify per-user active ticket limit (MAX_ACTIVE_STREAM_TICKETS_PER_USER)
        for _ in range(auth_mod.MAX_ACTIVE_STREAM_TICKETS_PER_USER):
            r_ok = await client.post("/api/v1/auth/stream-ticket", headers=headers)
            assert r_ok.status_code == 200

        r_limit = await client.post("/api/v1/auth/stream-ticket", headers=headers)
        assert r_limit.status_code == 429

    async with auth_mod._stream_tickets_lock:
        auth_mod._stream_tickets.clear()
