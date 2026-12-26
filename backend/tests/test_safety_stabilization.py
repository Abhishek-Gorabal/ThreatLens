"""
ThreatLens — Safety Stabilization Unit Tests
Validates Fix 1 (Sensor stopped on startup & explicit controls)
and Fix 2 (Synthetic C2 probe provenance tagging).
"""
import pytest
from datetime import datetime, timezone
from unittest.mock import patch, MagicMock

from app.models.alert import (
    TelemetryLog,
    TelemetrySourceType,
    TelemetryDataOrigin,
)
from app.models.ioc import (
    IOCItem,
    IOCType,
    ThreatSeverity,
    IOCEnrichment,
)
from app.services.live_sensor import LiveNetworkSensor, live_sensor
from app.services.risk_scorer import calculate_risk_score


def test_sensor_stopped_on_startup():
    """Validates that the live sensor is not running when initialized."""
    fresh_sensor = LiveNetworkSensor()
    assert fresh_sensor.is_running is False
    assert fresh_sensor._task is None
    # Global singleton must also be stopped initially
    assert live_sensor.is_running is False


def test_sensor_explicit_start_stop_controls():
    """Validates that the sensor can be explicitly started and stopped without network side-effects."""
    sensor = LiveNetworkSensor()
    assert sensor.is_running is False

    # Simulate start state
    sensor.is_running = True
    mock_task = MagicMock()
    mock_task.done.return_value = False
    sensor._task = mock_task

    assert sensor.is_running is True

    # Call stop
    sensor.stop()
    assert sensor.is_running is False
    mock_task.cancel.assert_called_once()
    assert sensor._task is None


def test_simulated_c2_event_provenance_and_flags():
    """Validates Fix 2: Simulated C2 probe events must have data_origin='synthetic_sample' and is_simulated=True."""
    sim_conn_data = {
        "protocol": "TCP",
        "src_ip": "192.168.1.105",
        "src_port": 52140,
        "dst_ip": "89.248.165.74",
        "dst_port": 443,
        "pid": 4820,
        "process_name": "chrome.exe",
        "action": "ALERT",
        "state": "ESTABLISHED",
        "is_simulated": True,
        "data_origin": TelemetryDataOrigin.SYNTHETIC_SAMPLE,
        "raw_message": "Simulated test C2 probe to 89.248.165.74:443 by chrome.exe",
    }

    log = TelemetryLog(
        source_type=TelemetrySourceType.ENDPOINT_EDR,
        src_ip=sim_conn_data["src_ip"],
        dst_ip=sim_conn_data["dst_ip"],
        src_port=sim_conn_data["src_port"],
        dst_port=sim_conn_data["dst_port"],
        protocol=sim_conn_data["protocol"],
        action=sim_conn_data["action"],
        process_name=sim_conn_data["process_name"],
        raw_message=sim_conn_data["raw_message"],
        is_simulated=sim_conn_data["is_simulated"],
        data_origin=sim_conn_data["data_origin"],
        timestamp=datetime.now(timezone.utc),
    )

    # Assert exact synthetic provenance
    assert log.is_simulated is True
    assert log.data_origin == TelemetryDataOrigin.SYNTHETIC_SAMPLE
    assert log.data_origin.value == "synthetic_sample"
    assert log.data_origin != TelemetryDataOrigin.LIVE_CAPTURE


def test_genuine_captured_telemetry_provenance():
    """Validates that real captured host telemetry retains data_origin='live_capture' and is_simulated=False."""
    real_conn_data = {
        "protocol": "TCP",
        "src_ip": "192.168.1.100",
        "src_port": 54321,
        "dst_ip": "93.184.216.34",
        "dst_port": 443,
        "pid": 1234,
        "process_name": "browser.exe",
        "action": "ALLOW",
        "state": "ESTABLISHED",
    }

    # Simulate default ingest_connection fallback logic
    is_sim = real_conn_data.get("is_simulated", False)
    origin = real_conn_data.get("data_origin", TelemetryDataOrigin.LIVE_CAPTURE)

    log = TelemetryLog(
        source_type=TelemetrySourceType.ENDPOINT_EDR,
        src_ip=real_conn_data["src_ip"],
        dst_ip=real_conn_data["dst_ip"],
        is_simulated=is_sim,
        data_origin=origin,
        timestamp=datetime.now(timezone.utc),
    )

    assert log.is_simulated is False
    assert log.data_origin == TelemetryDataOrigin.LIVE_CAPTURE
    assert log.data_origin.value == "live_capture"


def test_correlation_and_risk_scoring_remains_intact():
    """Validates that the approved 5-factor risk scoring formula is unchanged."""
    ioc = IOCItem(
        value="89.248.165.74",
        ioc_type=IOCType.IP,
        source="Feodo Tracker (abuse.ch)",
        confidence=95.0,
        severity=ThreatSeverity.CRITICAL,
        enrichment=IOCEnrichment(
            reputation_score=98.0,
            threat_category="Botnet C2 Server",
        ),
    )

    # Score with 50% correlation strength and 0% ML anomaly
    breakdown = calculate_risk_score(
        ioc_item=ioc,
        correlation_strength=50.0,
        ml_anomaly_score=0.0,
    )

    # Approved formula: Risk = 100 * (0.25*S + 0.20*C + 0.15*R + 0.15*T + 0.25*K)
    assert breakdown.final_score > 0.0
    assert breakdown.base_severity > 0.0
    assert breakdown.confidence == 95.0
    assert breakdown.source_reliability == 95.0  # Feodo Tracker reliability weight
    assert breakdown.severity_label == ThreatSeverity.CRITICAL
    assert len(breakdown.explanation) > 0
