"""
ThreatLens — Focused SSE Telemetry Serialization Unit Tests
Verifies that:
1. LiveNetworkSensor broadcast payload (mode="json", by_alias=True) containing datetime
   and Enum fields serializes cleanly in stream_telemetry_events without raising TypeError.
2. The SSE stream remains connected and yields 'event: connected' followed by 'event: telemetry'.
3. The defensive serialization fallback in json.dumps(msg, default=str) correctly serializes
   raw un-modeled datetime and Enum objects without terminating the stream.
"""
import pytest
import asyncio
import json
from datetime import datetime, timezone

from app.api.telemetry import stream_telemetry_events
from app.models.user import UserBase
from app.models.alert import TelemetryLog, TelemetrySourceType, TelemetryDataOrigin
from app.services.telemetry_broadcaster import telemetry_broadcaster


@pytest.mark.asyncio
async def test_sse_live_sensor_serialization_path():
    """
    Verifies that a live-sensor-style payload containing datetime and Enum fields
    passes through stream_telemetry_events generator and yields valid JSON.
    """
    mock_user = UserBase(
        username="analyst_test",
        role="analyst",
        email="test@soc.local",
        is_active=True
    )

    # Reset broadcaster lock for current loop
    telemetry_broadcaster._lock = asyncio.Lock()
    telemetry_broadcaster._subscribers.clear()

    # 1. Start the SSE generator directly with limit=2 (handshake + 1 telemetry event)
    response = await stream_telemetry_events(None, limit=2, current_user=mock_user)
    body_gen = response.body_iterator

    try:
        # 2. First event must be the initial connected handshake
        handshake = await anext(body_gen)
        assert handshake.startswith("event: connected\n")
        assert '"status": "connected"' in handshake

        # 3. Build live-sensor model and serialize with mode="json" (the primary fix)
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
            raw_message="Live test connection",
            is_simulated=False,
            data_origin=TelemetryDataOrigin.LIVE_CAPTURE,
            timestamp=datetime.now(timezone.utc)
        )
        json_payload = log.model_dump(mode="json", by_alias=True)

        # Broadcast through the shared singleton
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
        assert parsed["action"] == "ALLOW"
    finally:
        await body_gen.aclose()
        telemetry_broadcaster._subscribers.clear()


@pytest.mark.asyncio
async def test_sse_defensive_hardening_raw_objects():
    """
    Verifies that if any broadcaster passes raw un-modeled datetime/Enum objects,
    json.dumps(msg, default=str) serializes them cleanly without crashing the stream generator.
    """
    mock_user = UserBase(
        username="analyst_test",
        role="analyst",
        email="test@soc.local",
        is_active=True
    )

    telemetry_broadcaster._lock = asyncio.Lock()
    telemetry_broadcaster._subscribers.clear()

    response = await stream_telemetry_events(None, limit=2, current_user=mock_user)
    body_gen = response.body_iterator

    try:
        # Consume initial connected handshake
        handshake = await anext(body_gen)
        assert handshake.startswith("event: connected\n")

        # Broadcast raw un-modeled dictionary containing native datetime and Enum objects
        raw_payload = {
            "timestamp": datetime.now(timezone.utc),
            "source_type": TelemetrySourceType.ENDPOINT_EDR,
            "data_origin": TelemetryDataOrigin.LIVE_CAPTURE,
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "action": "BLOCK"
        }
        await telemetry_broadcaster.broadcast(raw_payload)

        # Stream must serialize via default=str without raising TypeError
        telem_event = await anext(body_gen)
        assert telem_event.startswith("event: telemetry\n")
        data_line = [line for line in telem_event.split("\n") if line.startswith("data:")][0]
        parsed = json.loads(data_line.replace("data:", "").strip())

        assert parsed["src_ip"] == "10.0.0.1"
        assert parsed["dst_ip"] == "10.0.0.2"
        assert "TelemetrySourceType.ENDPOINT_EDR" in parsed["source_type"] or parsed["source_type"] == "endpoint_edr"
    finally:
        await body_gen.aclose()
        telemetry_broadcaster._subscribers.clear()
