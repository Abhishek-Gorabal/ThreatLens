import pytest
from datetime import datetime, timedelta, timezone
from app.services.ml_detector import MLPatternDetector
from app.services.normalization import normalize_raw_indicator
from app.models.alert import TelemetryLog, TelemetrySourceType

def test_ml_telemetry_anomaly_detection():
    detector = MLPatternDetector()
    abnormal_log = TelemetryLog(
        timestamp=datetime.utcnow(),
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="10.0.1.45",
        dst_ip="194.26.29.112",
        dst_port=4444,  # High risk port
        bytes_sent=85000,  # High outbound data exfiltration
        bytes_received=500,
        action="BLOCK"
    )

    anomalies = detector.detect_telemetry_anomalies([abnormal_log])
    assert len(anomalies) >= 1
    assert anomalies[0]["anomaly_score"] >= 50.0

def test_ml_threat_pattern_evaluation():
    detector = MLPatternDetector()
    ioc = normalize_raw_indicator({
        "value": "194.26.29.112",
        "ioc_type": "ip",
        "source": "AbuseIPDB",
        "confidence": 95.0,
        "threat_category": "Ransomware C2"
    })
    ioc.enrichment.malware_families = ["LockBit 3.0"]
    ioc.enrichment.reputation_score = 92.0

    score, insights = detector.evaluate_threat_pattern(
        ioc=ioc,
        correlated_events_count=5,
        affected_hosts_count=3
    )
    assert score >= 50.0
    assert len(insights) >= 2


def test_ml_telemetry_anomaly_detection_fallback_mode(monkeypatch):
    """Verifies batch anomaly detection works when model loading fails into fallback mode."""
    import joblib

    def _raise_dll_block(*args, **kwargs):
        raise OSError("Simulated DLL block: _argkmin_classmode")

    monkeypatch.setattr(joblib, "load", _raise_dll_block)
    monkeypatch.setattr(MLPatternDetector, "train_reproducible_models", _raise_dll_block)

    detector = MLPatternDetector()
    assert detector.is_trained is False

    abnormal_log = TelemetryLog(
        timestamp=datetime.utcnow(),
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="10.0.1.45",
        dst_ip="194.26.29.112",
        dst_port=4444,
        bytes_sent=85000,
        bytes_received=500,
        action="BLOCK"
    )
    benign_log = TelemetryLog(
        timestamp=datetime.utcnow(),
        source_type=TelemetrySourceType.ZEEK_HTTP,
        src_ip="10.0.1.22",
        dst_ip="142.250.190.46",
        dst_port=443,
        bytes_sent=1200,
        bytes_received=25000,
        action="ALLOW",
        domain="google.com"
    )

    anomalies = detector.detect_telemetry_anomalies([abnormal_log, benign_log])
    assert len(anomalies) == 1
    assert anomalies[0]["dst_ip"] == "194.26.29.112"
    assert anomalies[0]["anomaly_score"] >= 50.0


def test_ml_fallback_batch_vs_isolated_auth_and_scan(monkeypatch):
    """Verifies isolated auth/scan events stay UNCONFIRMED_ANOMALY while batch repetition promotes them."""
    import joblib

    def _raise_dll_block(*args, **kwargs):
        raise OSError("Simulated DLL block: _argkmin_classmode")

    monkeypatch.setattr(joblib, "load", _raise_dll_block)
    monkeypatch.setattr(MLPatternDetector, "train_reproducible_models", _raise_dll_block)

    detector = MLPatternDetector()
    assert detector.is_trained is False

    # 1. Isolated single auth-port BLOCK -> UNCONFIRMED_ANOMALY
    single_auth = TelemetryLog(
        timestamp=datetime.utcnow(),
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="10.0.1.25",
        dst_ip="194.26.29.112",
        dst_port=22,
        bytes_sent=650,
        bytes_received=320,
        action="BLOCK"
    )
    single_auth_res = detector.detect_telemetry_anomalies([single_auth])
    assert len(single_auth_res) == 1
    assert single_auth_res[0]["category"] == "UNCONFIRMED_ANOMALY"

    # 2. Repeated auth-port BLOCK attempts (>= 3 distinct events) -> BRUTE_FORCE
    repeated_auth = [
        TelemetryLog(
            timestamp=datetime.utcnow(),
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.1.25",
            dst_ip="194.26.29.112",
            dst_port=22,
            bytes_sent=650,
            bytes_received=320,
            action="BLOCK",
            event_hash=f"auth-{i}"
        )
        for i in range(3)
    ]
    repeated_auth_res = detector.detect_telemetry_anomalies(repeated_auth)
    assert len(repeated_auth_res) == 3
    assert all(item["category"] == "BRUTE_FORCE" for item in repeated_auth_res)

    # 3. Single isolated external probe -> UNCONFIRMED_ANOMALY
    single_probe = TelemetryLog(
        timestamp=datetime.utcnow(),
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="10.0.1.25",
        dst_ip="185.220.101.5",
        dst_port=8080,
        bytes_sent=60,
        bytes_received=0,
        action="ALERT"
    )
    single_probe_res = detector.detect_telemetry_anomalies([single_probe])
    assert len(single_probe_res) == 1
    assert single_probe_res[0]["category"] == "UNCONFIRMED_ANOMALY"

    # 4. Aggregated multi-port scan probes (>= 3 distinct destination ports) -> PORT_SCAN
    scan_batch = [
        TelemetryLog(
            timestamp=datetime.utcnow(),
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.1.25",
            dst_ip="185.220.101.5",
            dst_port=p,
            bytes_sent=60,
            bytes_received=0,
            action="ALERT"
        )
        for p in (21, 8080, 8443)
    ]
    scan_batch_res = detector.detect_telemetry_anomalies(scan_batch)
    assert len(scan_batch_res) == 3
    assert all(item["category"] == "PORT_SCAN" for item in scan_batch_res)


def _forced_fallback_detector(monkeypatch) -> MLPatternDetector:
    import joblib

    def _raise_dll_block(*args, **kwargs):
        raise OSError("Simulated DLL block: _argkmin_classmode")

    monkeypatch.setattr(joblib, "load", _raise_dll_block)
    monkeypatch.setattr(MLPatternDetector, "train_reproducible_models", _raise_dll_block)
    detector = MLPatternDetector()
    assert detector.is_trained is False
    return detector


def test_ml_fallback_time_window_for_brute_force_and_port_scan(monkeypatch):
    """Verifies events within 300s window promote while spaced events outside window stay UNCONFIRMED_ANOMALY."""
    detector = _forced_fallback_detector(monkeypatch)
    base = datetime(2026, 12, 1, 10, 0, 0)

    # 1. Three auth events inside 300s window (0s, +90s, +180s) -> BRUTE_FORCE
    in_window_auth = [
        TelemetryLog(
            timestamp=base + timedelta(seconds=offset),
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.1.25",
            dst_ip="194.26.29.112",
            dst_port=22,
            bytes_sent=650,
            bytes_received=320,
            action="BLOCK",
            event_hash=f"in-win-{offset}"
        )
        for offset in (0, 90, 180)
    ]
    in_auth_res = detector.detect_telemetry_anomalies(in_window_auth)
    assert len(in_auth_res) == 3
    assert all(item["category"] == "BRUTE_FORCE" for item in in_auth_res)

    # 2. Three auth events outside 300s window (0m, +6m, +12m) -> stay UNCONFIRMED_ANOMALY
    out_window_auth = [
        TelemetryLog(
            timestamp=base + timedelta(minutes=offset),
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.1.25",
            dst_ip="194.26.29.112",
            dst_port=22,
            bytes_sent=650,
            bytes_received=320,
            action="BLOCK",
            event_hash=f"out-win-{offset}"
        )
        for offset in (0, 6, 12)
    ]
    out_auth_res = detector.detect_telemetry_anomalies(out_window_auth)
    assert len(out_auth_res) == 3
    assert all(item["category"] == "UNCONFIRMED_ANOMALY" for item in out_auth_res)

    # 3. Three distinct scan ports inside 300s window (0s, +60s, +120s) -> PORT_SCAN
    in_window_scan = [
        TelemetryLog(
            timestamp=base + timedelta(seconds=idx * 60),
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.1.25",
            dst_ip="185.220.101.5",
            dst_port=port,
            bytes_sent=60,
            bytes_received=0,
            action="ALERT"
        )
        for idx, port in enumerate((21, 8080, 8443))
    ]
    in_scan_res = detector.detect_telemetry_anomalies(in_window_scan)
    assert len(in_scan_res) == 3
    assert all(item["category"] == "PORT_SCAN" for item in in_scan_res)

    # 4. Three distinct scan ports outside 300s window (0m, +6m, +12m) -> stay UNCONFIRMED_ANOMALY
    out_window_scan = [
        TelemetryLog(
            timestamp=base + timedelta(minutes=idx * 6),
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.1.25",
            dst_ip="185.220.101.5",
            dst_port=port,
            bytes_sent=60,
            bytes_received=0,
            action="ALERT"
        )
        for idx, port in enumerate((21, 8080, 8443))
    ]
    out_scan_res = detector.detect_telemetry_anomalies(out_window_scan)
    assert len(out_scan_res) == 3
    assert all(item["category"] == "UNCONFIRMED_ANOMALY" for item in out_scan_res)


def test_ml_fallback_duplicate_protection_with_and_without_hash(monkeypatch):
    """Verifies identical copies cannot inflate brute-force counts even when event_hash is missing."""
    detector = _forced_fallback_detector(monkeypatch)
    base = datetime(2026, 12, 1, 11, 0, 0)

    # 1. Four identical copies sharing the same event_hash -> count is 1, stays UNCONFIRMED_ANOMALY
    dup_hashed = [
        TelemetryLog(
            timestamp=base + timedelta(seconds=i),
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.1.25",
            dst_ip="194.26.29.112",
            dst_port=22,
            bytes_sent=650,
            bytes_received=320,
            action="BLOCK",
            event_hash="same-hash-001"
        )
        for i in range(4)
    ]
    dup_hashed_res = detector.detect_telemetry_anomalies(dup_hashed)
    assert len(dup_hashed_res) == 4
    assert all(item["category"] == "UNCONFIRMED_ANOMALY" for item in dup_hashed_res)

    # 2. Four identical copies with missing event_hash (None) -> count is 1, stays UNCONFIRMED_ANOMALY
    dup_unhashed = [
        TelemetryLog(
            timestamp=base,
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.1.25",
            dst_ip="194.26.29.112",
            dst_port=22,
            src_port=51000,
            bytes_sent=650,
            bytes_received=320,
            action="BLOCK",
            event_hash=None
        )
        for _ in range(4)
    ]
    dup_unhashed_res = detector.detect_telemetry_anomalies(dup_unhashed)
    assert len(dup_unhashed_res) == 4
    assert all(item["category"] == "UNCONFIRMED_ANOMALY" for item in dup_unhashed_res)

    # 3. Three genuinely distinct events with missing event_hash (distinct timestamps / src_ports) -> BRUTE_FORCE
    distinct_unhashed = [
        TelemetryLog(
            timestamp=base + timedelta(seconds=i * 10),
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.1.25",
            dst_ip="194.26.29.112",
            dst_port=22,
            src_port=51000 + i,
            bytes_sent=650,
            bytes_received=320,
            action="BLOCK",
            event_hash=None
        )
        for i in range(3)
    ]
    distinct_res = detector.detect_telemetry_anomalies(distinct_unhashed)
    assert len(distinct_res) == 3
    assert all(item["category"] == "BRUTE_FORCE" for item in distinct_res)


def test_ml_fallback_confirmed_c2_and_exfil_excluded_from_batch_counts(monkeypatch):
    """Verifies DATA_EXFILTRATION and C2_BEACON events do not inflate brute-force or scan thresholds."""
    detector = _forced_fallback_detector(monkeypatch)
    base = datetime(2026, 12, 1, 12, 0, 0)

    # Two DATA_EXFILTRATION events on port 22 + one small BLOCK on port 22 -> small event must stay UNCONFIRMED_ANOMALY
    mixed_exfil_auth = [
        TelemetryLog(
            timestamp=base + timedelta(seconds=10),
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.1.45",
            dst_ip="194.26.29.112",
            dst_port=22,
            bytes_sent=120000,
            bytes_received=200,
            action="BLOCK",
            event_hash="exfil-22-1"
        ),
        TelemetryLog(
            timestamp=base + timedelta(seconds=20),
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.1.45",
            dst_ip="194.26.29.112",
            dst_port=22,
            bytes_sent=130000,
            bytes_received=200,
            action="BLOCK",
            event_hash="exfil-22-2"
        ),
        TelemetryLog(
            timestamp=base + timedelta(seconds=30),
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.1.45",
            dst_ip="194.26.29.112",
            dst_port=22,
            bytes_sent=650,
            bytes_received=300,
            action="BLOCK",
            event_hash="small-22-1"
        ),
    ]
    res_exfil_mix = detector.detect_telemetry_anomalies(mixed_exfil_auth)
    assert [r["category"] for r in res_exfil_mix] == [
        "DATA_EXFILTRATION",
        "DATA_EXFILTRATION",
        "UNCONFIRMED_ANOMALY",
    ]

    # One C2_BEACON probe on port 4444 + two probes on 8080/8443 -> only 2 eligible scan ports, stay UNCONFIRMED_ANOMALY
    mixed_c2_scan = [
        TelemetryLog(
            timestamp=base + timedelta(seconds=10),
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.1.45",
            dst_ip="185.220.101.5",
            dst_port=4444,
            bytes_sent=60,
            bytes_received=0,
            action="ALERT",
            domain="evil-c2-beacon.darknet-routing.com"
        ),
        TelemetryLog(
            timestamp=base + timedelta(seconds=20),
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.1.45",
            dst_ip="185.220.101.5",
            dst_port=8080,
            bytes_sent=60,
            bytes_received=0,
            action="ALERT"
        ),
        TelemetryLog(
            timestamp=base + timedelta(seconds=30),
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.1.45",
            dst_ip="185.220.101.5",
            dst_port=8443,
            bytes_sent=60,
            bytes_received=0,
            action="ALERT"
        ),
    ]
    res_c2_mix = detector.detect_telemetry_anomalies(mixed_c2_scan)
    assert [r["category"] for r in res_c2_mix] == [
        "C2_BEACON",
        "UNCONFIRMED_ANOMALY",
        "UNCONFIRMED_ANOMALY",
    ]


def test_ml_fallback_missing_timestamp_and_timezone_normalization(monkeypatch):
    """Verifies missing timestamps do not crash or promote, and mixed naive/aware UTC timestamps correlate accurately."""
    detector = _forced_fallback_detector(monkeypatch)

    # 1. Missing timestamps (via model_construct) must not crash and must stay UNCONFIRMED_ANOMALY
    missing_ts_logs = [
        TelemetryLog.model_construct(
            id=None,
            timestamp=None,
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.1.25",
            dst_ip="194.26.29.112",
            dst_port=22,
            protocol="TCP",
            action="BLOCK",
            bytes_sent=650,
            bytes_received=320,
            event_hash=f"no-ts-{i}"
        )
        for i in range(3)
    ]
    missing_ts_res = detector.detect_telemetry_anomalies(missing_ts_logs)
    assert len(missing_ts_res) == 3
    assert all(item["timestamp"] is None for item in missing_ts_res)
    assert all(item["category"] == "UNCONFIRMED_ANOMALY" for item in missing_ts_res)

    # 2. Mixed naive UTC, aware UTC (+00:00), and aware +05:30 referring to instants 60s apart -> BRUTE_FORCE
    ist = timezone(timedelta(hours=5, minutes=30))
    t_naive_utc = datetime(2026, 12, 1, 10, 0, 0)
    t_aware_utc = datetime(2026, 12, 1, 10, 1, 0, tzinfo=timezone.utc)
    t_aware_ist = datetime(2026, 12, 1, 15, 32, 0, tzinfo=ist)  # 10:02:00 UTC

    mixed_tz_logs = [
        TelemetryLog(
            timestamp=ts,
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.1.25",
            dst_ip="194.26.29.112",
            dst_port=22,
            bytes_sent=650,
            bytes_received=320,
            action="BLOCK",
            event_hash=f"tz-{idx}"
        )
        for idx, ts in enumerate((t_naive_utc, t_aware_utc, t_aware_ist))
    ]
    mixed_tz_res = detector.detect_telemetry_anomalies(mixed_tz_logs)
    assert len(mixed_tz_res) == 3
    assert all(item["category"] == "BRUTE_FORCE" for item in mixed_tz_res)


def test_def12_exact_300s_inclusive_vs_301s_excluded_window_boundary():
    """Exact 300s delta is included in the batch window; 301s delta falls outside."""
    detector = MLPatternDetector()
    detector.is_trained = False

    base = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
    inclusive_logs = [
        TelemetryLog(
            timestamp=base + timedelta(seconds=offset),
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.2.50",
            dst_ip="194.26.29.112",
            dst_port=22,
            bytes_sent=640,
            bytes_received=320,
            action="BLOCK",
            event_hash=f"win-inc-{offset}",
        )
        for offset in (0, 150, 300)
    ]
    res_inclusive = detector.detect_telemetry_anomalies(inclusive_logs)
    assert len(res_inclusive) == 3
    assert all(item["category"] == "BRUTE_FORCE" for item in res_inclusive)

    # Window span of 301s with 3 events (0s, 301s, 602s -> never 3 within any 300s window) stays UNCONFIRMED_ANOMALY
    excluded_logs = [
        TelemetryLog(
            timestamp=base + timedelta(seconds=offset),
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.2.51",
            dst_ip="194.26.29.112",
            dst_port=22,
            bytes_sent=640,
            bytes_received=320,
            action="BLOCK",
            event_hash=f"win-exc-{offset}",
        )
        for offset in (0, 301, 602)
    ]
    res_excluded = detector.detect_telemetry_anomalies(excluded_logs)
    assert len(res_excluded) == 3
    assert all(item["category"] == "UNCONFIRMED_ANOMALY" for item in res_excluded)


def test_p7_evaluate_threat_pattern_none_reputation_safe():
    """evaluate_threat_pattern handles None reputation_score safely without TypeError."""
    detector = MLPatternDetector()
    ioc = normalize_raw_indicator({"value": "194.26.29.112", "source": "AbuseIPDB", "confidence": 80.0})
    ioc.enrichment.reputation_score = None
    ioc.enrichment.malware_families = []

    score, insights = detector.evaluate_threat_pattern(ioc, correlated_events_count=2, affected_hosts_count=1)
    assert score == 25.0
    assert any("persistent beaconing" in ins.lower() for ins in insights)
