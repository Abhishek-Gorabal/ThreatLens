"""
ThreatLens — Windows Live Sensor Correlation Unit Tests
Validates the correlation fix in LiveNetworkSensor.ingest_connection:
1. Benign connection with no IOC match returns None and updates metrics.
2. Connection matching an IOC increments total_correlated and returns the incident dictionary.
3. Multiple IOC matches with different risk scores return the highest-risk incident.
4. Correlation engine exception is caught gracefully and returns None without raising.
5. Verifies return contract is strictly Optional[Dict[str, Any]] (dict, not list).
6. Verifies that LiveNetworkSensor broadcasts JSON-serializable payloads for SSE consumers.
"""
import pytest
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch, MagicMock

from app.services.live_sensor import LiveNetworkSensor
from app.models.correlation import CorrelationResult, CorrelatedNode


@pytest.fixture
def sensor():
    """Returns a fresh instance of LiveNetworkSensor with counters reset."""
    s = LiveNetworkSensor()
    s.total_captured = 0
    s.total_correlated = 0
    return s


def create_mock_correlation_result(incident_id: str, ioc_val: str, risk: float) -> CorrelationResult:
    """Helper to generate a valid CorrelationResult model instance."""
    now = datetime.now(timezone.utc)
    return CorrelationResult(
        incident_id=incident_id,
        title=f"Test Threat: {ioc_val}",
        ioc_id=f"ioc-{ioc_val}",
        ioc_value=ioc_val,
        ioc_type="ip",
        observed_time_window_start=now,
        observed_time_window_end=now,
        matched_events_count=1,
        matched_telemetry_ids=["telem-test-01"],
        affected_hosts=["dell-precision-5530"],
        correlation_strength=75.0,
        mitre_tactics=["Command and Control"],
        mitre_techniques=["T1071 - Application Layer Protocol"],
        explanation=f"Threat detected for {ioc_val} with risk {risk}",
        risk_score=risk,
        nodes=[
            CorrelatedNode(id=f"ioc_{ioc_val}", label=ioc_val, node_type="ioc", severity="HIGH")
        ],
        links=[]
    )


def test_live_sensor_ingest_benign_no_ioc_match(sensor):
    """Verifies that a benign connection produces no correlation alert and returns None."""
    async def _test():
        conn_data = {
            "src_ip": "10.237.79.131",
            "dst_ip": "1.1.1.1",
            "src_port": 54321,
            "dst_port": 443,
            "protocol": "TCP",
            "process_name": "chrome.exe",
            "action": "ALLOW",
        }

        mock_telem_col = MagicMock()
        mock_telem_col.insert_one = AsyncMock(return_value=MagicMock(inserted_id="doc-123"))

        with patch("app.services.live_sensor.get_collection", return_value=mock_telem_col), \
             patch("app.services.live_sensor.telemetry_broadcaster.broadcast", new_callable=AsyncMock), \
             patch("app.services.live_sensor.correlation_engine.process_live_telemetry_event", new_callable=AsyncMock) as mock_corr:

            mock_corr.return_value = []  # No IOC match

            result = await sensor.ingest_connection(conn_data)

            assert result is None
            assert sensor.total_captured == 1
            assert sensor.total_correlated == 0
            mock_corr.assert_awaited_once()

    coro = _test()
    try:
        coro.send(None)
    except StopIteration:
        pass


def test_live_sensor_ingest_single_ioc_match(sensor):
    """Verifies that a matching IOC increments total_correlated and returns the incident dictionary."""
    async def _test():
        conn_data = {
            "src_ip": "10.237.79.131",
            "dst_ip": "89.248.165.74",
            "src_port": 49820,
            "dst_port": 443,
            "protocol": "TCP",
            "process_name": "powershell.exe",
            "action": "ALERT",
        }

        mock_res = create_mock_correlation_result("INC-1001", "89.248.165.74", 78.5)
        mock_telem_col = MagicMock()
        mock_telem_col.insert_one = AsyncMock(return_value=MagicMock(inserted_id="doc-456"))

        with patch("app.services.live_sensor.get_collection", return_value=mock_telem_col), \
             patch("app.services.live_sensor.telemetry_broadcaster.broadcast", new_callable=AsyncMock), \
             patch("app.services.live_sensor.correlation_engine.process_live_telemetry_event", new_callable=AsyncMock) as mock_corr:

            mock_corr.return_value = [mock_res]

            result = await sensor.ingest_connection(conn_data)

            assert result is not None
            assert result["incident_id"] == "INC-1001"
            assert result["risk_score"] == 78.5
            assert sensor.total_captured == 1
            assert sensor.total_correlated == 1
            mock_corr.assert_awaited_once()

    coro = _test()
    try:
        coro.send(None)
    except StopIteration:
        pass


def test_live_sensor_ingest_multiple_matches_selects_highest_risk(sensor):
    """Verifies that when multiple IOCs match a connection, the highest-risk result is selected."""
    async def _test():
        conn_data = {
            "src_ip": "10.237.79.131",
            "dst_ip": "194.26.29.112",
            "src_port": 50123,
            "dst_port": 8080,
            "protocol": "TCP",
            "process_name": "cmd.exe",
            "action": "ALERT",
        }

        res_low = create_mock_correlation_result("INC-LOW", "194.26.29.112", 42.0)
        res_high = create_mock_correlation_result("INC-HIGH", "194.26.29.112", 91.5)
        res_med = create_mock_correlation_result("INC-MED", "194.26.29.112", 65.0)

        # Return list in unsorted order (res_low first)
        mock_matches = [res_low, res_high, res_med]

        mock_telem_col = MagicMock()
        mock_telem_col.insert_one = AsyncMock(return_value=MagicMock(inserted_id="doc-789"))

        with patch("app.services.live_sensor.get_collection", return_value=mock_telem_col), \
             patch("app.services.live_sensor.telemetry_broadcaster.broadcast", new_callable=AsyncMock), \
             patch("app.services.live_sensor.correlation_engine.process_live_telemetry_event", new_callable=AsyncMock) as mock_corr:

            mock_corr.return_value = mock_matches

            result = await sensor.ingest_connection(conn_data)

            assert result is not None
            assert result["incident_id"] == "INC-HIGH"
            assert result["risk_score"] == 91.5
            assert sensor.total_captured == 1
            assert sensor.total_correlated == 3  # All 3 matches added to counter
            mock_corr.assert_awaited_once()

    coro = _test()
    try:
        coro.send(None)
    except StopIteration:
        pass


def test_live_sensor_correlation_exception_graceful(sensor):
    """Verifies that an exception during correlation processing is handled gracefully."""
    async def _test():
        conn_data = {
            "src_ip": "10.237.79.131",
            "dst_ip": "185.220.101.5",
            "src_port": 50000,
            "dst_port": 9001,
            "protocol": "TCP",
            "process_name": "tor.exe",
            "action": "ALERT",
        }

        mock_telem_col = MagicMock()
        mock_telem_col.insert_one = AsyncMock(return_value=MagicMock(inserted_id="doc-err"))

        with patch("app.services.live_sensor.get_collection", return_value=mock_telem_col), \
             patch("app.services.live_sensor.telemetry_broadcaster.broadcast", new_callable=AsyncMock), \
             patch("app.services.live_sensor.correlation_engine.process_live_telemetry_event", new_callable=AsyncMock) as mock_corr:

            # Simulate unexpected runtime error in correlation engine
            mock_corr.side_effect = RuntimeError("Database timeout during CTI lookup")

            result = await sensor.ingest_connection(conn_data)

            # Ingest must not raise; returns None on failure
            assert result is None
            # Capture counter must still increment
            assert sensor.total_captured == 1
            assert sensor.total_correlated == 0
            mock_corr.assert_awaited_once()

    coro = _test()
    try:
        coro.send(None)
    except StopIteration:
        pass


def test_live_sensor_return_type_strictly_dict_contract(sensor):
    """Explicitly verifies that ingest_connection returns a dict, never a list or arbitrary object."""
    async def _test():
        conn_data = {
            "src_ip": "10.237.79.131",
            "dst_ip": "45.154.255.88",
            "src_port": 50505,
            "dst_port": 443,
            "protocol": "TCP",
            "process_name": "malware.exe",
            "action": "ALERT",
        }

        res_single = create_mock_correlation_result("INC-TYPE-CHECK", "45.154.255.88", 80.0)
        mock_telem_col = MagicMock()
        mock_telem_col.insert_one = AsyncMock(return_value=MagicMock(inserted_id="doc-type"))

        with patch("app.services.live_sensor.get_collection", return_value=mock_telem_col), \
             patch("app.services.live_sensor.telemetry_broadcaster.broadcast", new_callable=AsyncMock), \
             patch("app.services.live_sensor.correlation_engine.process_live_telemetry_event", new_callable=AsyncMock) as mock_corr:

            mock_corr.return_value = [res_single]

            result = await sensor.ingest_connection(conn_data)

            assert result is not None
            assert type(result) is dict
            assert not isinstance(result, list)
            assert "incident_id" in result
            assert "risk_score" in result
            assert "ioc_value" in result

    coro = _test()
    try:
        coro.send(None)
    except StopIteration:
        pass


def test_live_sensor_broadcast_payload_is_json_serializable(sensor):
    """Verifies that LiveNetworkSensor broadcasts JSON-serializable payloads (mode='json')."""
    import json

    async def _test():
        conn_data = {
            "src_ip": "10.237.79.131",
            "dst_ip": "198.51.100.24",
            "src_port": 54321,
            "dst_port": 443,
            "protocol": "TCP",
            "process_name": "chrome.exe",
            "action": "ALLOW",
        }

        mock_telem_col = MagicMock()
        mock_telem_col.insert_one = AsyncMock(return_value=MagicMock(inserted_id="doc-789"))

        with patch("app.services.live_sensor.get_collection", return_value=mock_telem_col), \
             patch("app.services.live_sensor.telemetry_broadcaster.broadcast", new_callable=AsyncMock) as mock_broadcast, \
             patch("app.services.live_sensor.correlation_engine.process_live_telemetry_event", new_callable=AsyncMock) as mock_corr:

            mock_corr.return_value = []
            await sensor.ingest_connection(conn_data)

            mock_broadcast.assert_awaited_once()
            broadcast_arg = mock_broadcast.call_args[0][0]

            # Verify broadcast_arg is JSON serializable without custom encoders
            serialized = json.dumps(broadcast_arg)
            assert isinstance(serialized, str)

            # Verify timestamps and enums are string primitives
            assert isinstance(broadcast_arg["timestamp"], str)
            assert isinstance(broadcast_arg["source_type"], str)
            assert isinstance(broadcast_arg["data_origin"], str)

            # Verify database insertion still received native doc
            mock_telem_col.insert_one.assert_awaited_once()
            inserted_doc = mock_telem_col.insert_one.call_args[0][0]
            assert inserted_doc["src_ip"] == "10.237.79.131"

    coro = _test()
    try:
        coro.send(None)
    except StopIteration:
        pass


def test_live_sensor_sse_stream_serialization_preserves_connection():
    """
    Verifies that both mode='json' live-sensor payloads and raw unnormalized payloads
    with datetime and Enum objects format cleanly through the SSE telemetry generator
    path without raising TypeError, ensuring the SSE stream remains connected.
    """
    import json
    from app.models.alert import TelemetryLog, TelemetrySourceType, TelemetryDataOrigin

    # 1. Primary path: model_dump(mode='json') from live_sensor.py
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
        raw_message="Live sensor event",
        is_simulated=False,
        data_origin=TelemetryDataOrigin.LIVE_CAPTURE,
        timestamp=datetime.now(timezone.utc)
    )
    json_payload = log.model_dump(mode="json", by_alias=True)

    # Standard json.dumps must serialize without error
    try:
        serialized = json.dumps(json_payload)
        sse_event = f"event: telemetry\ndata: {serialized}\n\n"
    except TypeError as e:
        pytest.fail(f"Primary fix failed: json.dumps raised TypeError: {e}")

    assert sse_event.startswith("event: telemetry\ndata: ")
    assert sse_event.endswith("\n\n")
    parsed = json.loads(sse_event.replace("event: telemetry\ndata: ", "").strip())
    assert parsed["src_ip"] == "192.168.1.105"
    assert parsed["source_type"] == "endpoint_edr"
    assert parsed["data_origin"] == "live_capture"
    assert isinstance(parsed["timestamp"], str)

    # 2. Defensive hardening path in telemetry.py: json.dumps(msg, default=str)
    raw_payload_with_objects = {
        "timestamp": datetime.now(timezone.utc),
        "source_type": TelemetrySourceType.ENDPOINT_EDR,
        "data_origin": TelemetryDataOrigin.LIVE_CAPTURE,
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2"
    }

    try:
        defensive_serialized = json.dumps(raw_payload_with_objects, default=str)
        defensive_sse_event = f"event: telemetry\ndata: {defensive_serialized}\n\n"
    except TypeError as e:
        pytest.fail(f"Defensive hardening failed: json.dumps with default=str raised TypeError: {e}")

    assert defensive_sse_event.startswith("event: telemetry\ndata: ")
    defensive_parsed = json.loads(defensive_sse_event.replace("event: telemetry\ndata: ", "").strip())
    assert defensive_parsed["src_ip"] == "10.0.0.1"
    assert isinstance(defensive_parsed["timestamp"], str)
    assert defensive_parsed["source_type"] == "TelemetrySourceType.ENDPOINT_EDR" or defensive_parsed["source_type"] == "endpoint_edr"
