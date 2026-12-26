import pytest
from datetime import datetime, timezone, timedelta
from app.services.normalization import normalize_raw_indicator
from app.services.correlation_engine import CorrelationEngine
from app.models.alert import TelemetryLog, TelemetrySourceType

@pytest.mark.asyncio
async def test_correlate_ioc_with_telemetry():
    engine = CorrelationEngine()
    ioc = normalize_raw_indicator({
        "value": "194.26.29.112",
        "ioc_type": "ip",
        "source": "AbuseIPDB",
        "confidence": 95.0
    })

    telemetry = [
        TelemetryLog(
            timestamp=datetime.utcnow(),
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.1.15",
            dst_ip="194.26.29.112",
            dst_port=22,
            action="ALERT",
            host_name="workstation-sec-01"
        ),
        TelemetryLog(
            timestamp=datetime.utcnow(),
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.1.22",
            dst_ip="194.26.29.112",
            dst_port=22,
            action="ALERT",
            host_name="workstation-sec-02"
        ),
        TelemetryLog(
            timestamp=datetime.utcnow(),
            source_type=TelemetrySourceType.ZEEK_CONN,
            src_ip="10.0.1.15",
            dst_ip="8.8.8.8",
            dst_port=53,
            action="ALLOW"
        )
    ]

    result = await engine.correlate_ioc_with_telemetry(ioc, telemetry_logs=telemetry)
    assert result is not None
    assert result.matched_events_count == 2
    assert len(result.affected_hosts) == 2
    assert "workstation-sec-01" in result.affected_hosts
    assert "workstation-sec-02" in result.affected_hosts
    assert result.correlation_strength > 50.0
    assert len(result.nodes) > 0
    assert len(result.links) > 0


@pytest.mark.asyncio
async def test_correlate_ioc_normalizes_aware_timestamps_to_utc():
    engine = CorrelationEngine()
    ioc = normalize_raw_indicator({
        "value": "194.26.29.112",
        "ioc_type": "ip",
        "source": "AbuseIPDB",
        "confidence": 95.0,
    })

    ist = timezone(timedelta(hours=5, minutes=30))
    telemetry = [
        TelemetryLog(
            timestamp=datetime(2026, 11, 18, 7, 48, 32, tzinfo=ist),
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.1.15",
            dst_ip="194.26.29.112",
            dst_port=22,
            action="ALERT",
            host_name="workstation-sec-01",
        ),
        TelemetryLog(
            timestamp=datetime(2026, 11, 18, 10, 47, 7, tzinfo=ist),
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.1.22",
            dst_ip="194.26.29.112",
            dst_port=22,
            action="ALERT",
            host_name="workstation-sec-02",
        ),
    ]

    result = await engine.correlate_ioc_with_telemetry(ioc, telemetry_logs=telemetry)
    assert result is not None
    assert "between 2026-11-18 02:18 and 2026-11-18 05:17 UTC" in result.explanation
    assert result.observed_time_window_start == datetime(2026, 11, 18, 2, 18, 32)
    assert result.observed_time_window_end == datetime(2026, 11, 18, 5, 17, 7)
