"""
ThreatLens — AI-Assisted Threat Detection Engine Tests
Validates the evidence-grounded machine learning pipeline:
- Meaningful feature extraction from actual telemetry (Shannon entropy, byte ratios, port flags).
- Multi-class threat classification across CIC-IDS/UNSW-NB15 attack types.
- Unsupervised anomaly detection via Isolation Forest.
- Visibility of uncertain predictions (UNCONFIRMED_ANOMALY).
- Human-readable explainable feature evidence.
- Safe handling of missing/sparse features and inference failure fallbacks.
- Preservation of the approved academic 5-factor risk formula.
"""
import pytest
from datetime import datetime
from app.models.alert import TelemetryLog, TelemetrySourceType, TelemetryDataOrigin
from app.models.ioc import IOCItem, ThreatSeverity
from app.services.ml_detector import (
    MLPatternDetector,
    ml_detector,
    _calculate_shannon_entropy,
    _is_external_ip,
    FEATURE_NAMES,
    THREAT_CLASSES
)
from app.services.risk_scorer import calculate_risk_score


def test_shannon_entropy_calculation():
    """Verifies that Shannon entropy correctly scores DGA and benign domains."""
    # Empty string -> 0.0
    assert _calculate_shannon_entropy("") == 0.0
    # Single character -> 0.0
    assert _calculate_shannon_entropy("aaaaa") == 0.0
    # Normal domain
    normal_entropy = _calculate_shannon_entropy("google.com")
    assert 2.0 <= normal_entropy <= 3.2
    # High entropy DGA / C2 beacon domain
    dga_entropy = _calculate_shannon_entropy("evil-c2-beacon.darknet-routing.com")
    assert dga_entropy >= 3.5


def test_external_ip_resolution():
    """Verifies non-RFC1918 public IP detection."""
    assert _is_external_ip("10.0.1.5") == 0.0
    assert _is_external_ip("192.168.1.100") == 0.0
    assert _is_external_ip("172.16.0.1") == 0.0
    assert _is_external_ip("127.0.0.1") == 0.0
    assert _is_external_ip("198.51.100.1") == 1.0
    assert _is_external_ip("185.220.101.5") == 1.0


def test_ai_model_metadata():
    """Verifies that model metadata is loaded, versioned, and includes evaluation metrics."""
    meta = ml_detector.get_model_metadata()
    assert meta["status"] in ("active", "fallback")
    assert meta["version"] == "2.0.0-evidence-based"
    assert len(meta["features"]) == 15
    assert "C2_BEACON" in meta["classes"]
    assert "DATA_EXFILTRATION" in meta["classes"]
    assert "PORT_SCAN" in meta["classes"]
    assert "BRUTE_FORCE" in meta["classes"]
    assert "BENIGN" in meta["classes"]

    metrics = meta.get("metrics", {})
    if metrics:
        assert "macro_f1" in metrics
        assert metrics["macro_f1"] >= 0.85
        assert "benign_fpr" in metrics
        assert metrics["benign_fpr"] <= 0.05


def test_ai_feature_extraction():
    """Verifies that 15-dimensional numerical feature vectors are correctly formed."""
    log = TelemetryLog(
        source_type=TelemetrySourceType.SURICATA,
        src_ip="10.0.1.20",
        dst_ip="185.220.101.5",
        src_port=52341,
        dst_port=4444,
        protocol="TCP",
        action="ALERT",
        bytes_sent=120000,
        bytes_received=500,
        domain="evil-c2-beacon.darknet-routing.com"
    )

    vec = ml_detector.extract_features(log)
    assert vec.shape == (1, 15)
    # Check outbound byte ratio
    ratio = vec[0, 3]
    assert ratio > 0.95
    # Check port 4444 marked as high risk
    assert vec[0, 7] == 1.0
    # Check domain entropy > 3.5
    assert vec[0, 12] >= 3.5
    # Check external dst
    assert vec[0, 14] == 1.0


def test_ai_detects_data_exfiltration():
    """Verifies detection of asymmetric high-volume outbound data transfer."""
    exfil_log = TelemetryLog(
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="10.0.1.45",
        dst_ip="185.220.101.5",
        dst_port=443,
        protocol="TCP",
        action="ALERT",
        bytes_sent=850000,
        bytes_received=1200,
        domain="cloud-exfil-drop.cc"
    )

    result = ml_detector.evaluate_event(exfil_log)
    assert result["is_suspicious"] is True
    assert result["category"] in ("DATA_EXFILTRATION", "UNCONFIRMED_ANOMALY")
    assert result["confidence"] >= 60.0
    assert any("outbound volume" in r.lower() or "ratio" in r.lower() for r in result["evidence"])


def test_ai_detects_c2_beaconing():
    """Verifies detection of C2 beaconing on non-standard ports with high-entropy domains."""
    c2_log = TelemetryLog(
        source_type=TelemetrySourceType.SURICATA,
        src_ip="10.0.1.15",
        dst_ip="194.26.29.112",
        dst_port=4444,
        protocol="TCP",
        action="ALERT",
        bytes_sent=450,
        bytes_received=300,
        domain="evil-c2-beacon.darknet-routing.com"
    )

    result = ml_detector.evaluate_event(c2_log)
    assert result["is_suspicious"] is True
    assert result["category"] in ("C2_BEACON", "UNCONFIRMED_ANOMALY")
    assert result["confidence"] >= 60.0
    assert any("port 4444" in r.lower() or "c2" in r.lower() or "entropy" in r.lower() for r in result["evidence"])


def test_ai_benign_traffic_not_flagged():
    """Verifies standard benign web traffic is classified as BENIGN with is_suspicious=False."""
    benign_log = TelemetryLog(
        source_type=TelemetrySourceType.ZEEK_HTTP,
        src_ip="10.0.1.22",
        dst_ip="142.250.190.46",
        dst_port=443,
        protocol="TCP",
        action="ALLOW",
        bytes_sent=1200,
        bytes_received=25000,
        domain="google.com"
    )

    result = ml_detector.evaluate_event(benign_log)
    assert result["category"] == "BENIGN"
    assert result["is_suspicious"] is False


def test_ai_safe_fallback_on_sparse_or_corrupt_features():
    """Verifies that missing or None fields do not cause unhandled exceptions."""
    minimal_log = TelemetryLog(
        source_type=TelemetrySourceType.SURICATA,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2"
    )
    # Should not raise exception
    res = ml_detector.evaluate_event(minimal_log)
    assert "category" in res
    assert "confidence" in res
    assert "evidence" in res


def test_preservation_of_approved_five_factor_risk_formula():
    """
    Verifies that the approved risk formula remains strictly:
    Risk = 100 * (0.25*S + 0.20*C + 0.15*R + 0.15*T + 0.25*K)
    and that AI anomaly score feeds cleanly into K without altering formula weights.
    """
    ioc = IOCItem(
        value="198.51.100.77",
        ioc_type="ip",
        source="AbuseIPDB",
        confidence=90.0,
        severity=ThreatSeverity.CRITICAL,
        data_origin="curated_fallback",
        created_at=datetime.utcnow()
    )

    # 1. Evaluate with 0 ML anomaly
    breakdown_base = calculate_risk_score(ioc, correlation_strength=80.0, ml_anomaly_score=0.0)
    # 2. Evaluate with 90 ML anomaly
    breakdown_ai = calculate_risk_score(ioc, correlation_strength=80.0, ml_anomaly_score=90.0)

    # Risk must be strictly computed and higher when AI detects an anomaly
    assert breakdown_ai.final_score > breakdown_base.final_score

    # Confirm weights in settings sum to 1.0 and match synopsis requirements
    from app.config import settings
    assert settings.WEIGHT_SEVERITY == 0.25
    assert settings.WEIGHT_CONFIDENCE == 0.20
    assert settings.WEIGHT_RELIABILITY == 0.15
    assert settings.WEIGHT_RECENCY == 0.15
    assert settings.WEIGHT_CORRELATION == 0.25
    total_w = (
        settings.WEIGHT_SEVERITY +
        settings.WEIGHT_CONFIDENCE +
        settings.WEIGHT_RELIABILITY +
        settings.WEIGHT_RECENCY +
        settings.WEIGHT_CORRELATION
    )
    assert round(total_w, 4) == 1.0
    assert breakdown_ai.ml_anomaly_score == 90.0


def _build_forced_fallback_detector(monkeypatch) -> MLPatternDetector:
    """Creates an MLPatternDetector deterministically forced into fallback mode."""
    import joblib

    def _raise_dll_block(*args, **kwargs):
        raise OSError("Simulated DLL block: _argkmin_classmode")

    monkeypatch.setattr(joblib, "load", _raise_dll_block)
    monkeypatch.setattr(MLPatternDetector, "train_reproducible_models", _raise_dll_block)
    detector = MLPatternDetector()
    assert detector.is_trained is False
    assert detector.rf_model is None
    assert detector.iforest_model is None
    assert detector.get_model_metadata()["status"] == "fallback"
    return detector


def test_fallback_mode_c2_confirmed_vs_unconfirmed(monkeypatch):
    """Verifies C2 confirmation requires >= 3 corroborating signals; weak C2 signs yield UNCONFIRMED_ANOMALY."""
    detector = _build_forced_fallback_detector(monkeypatch)

    # Strong C2: high-risk port + external IP + ALERT + high-entropy domain -> C2_BEACON
    confirmed_c2 = TelemetryLog(
        source_type=TelemetrySourceType.SURICATA,
        src_ip="10.0.1.15",
        dst_ip="194.26.29.112",
        dst_port=4444,
        protocol="TCP",
        action="ALERT",
        bytes_sent=450,
        bytes_received=300,
        domain="evil-c2-beacon.darknet-routing.com"
    )
    confirmed_res = detector.evaluate_event(confirmed_c2)
    assert confirmed_res["is_suspicious"] is True
    assert confirmed_res["category"] == "C2_BEACON"
    assert confirmed_res["confidence"] >= 60.0
    assert confirmed_res["anomaly_score"] >= 50.0
    assert any("port 4444" in r.lower() or "entropy" in r.lower() for r in confirmed_res["evidence"])

    # High-risk port + external IP alone (ALLOW, no domain) -> UNCONFIRMED_ANOMALY (not confirmed C2)
    port_and_ext_only = TelemetryLog(
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="10.0.1.15",
        dst_ip="194.26.29.112",
        dst_port=4444,
        protocol="TCP",
        action="ALLOW",
        bytes_sent=450,
        bytes_received=300
    )
    res_port_ext = detector.evaluate_event(port_and_ext_only)
    assert res_port_ext["category"] == "UNCONFIRMED_ANOMALY"
    assert res_port_ext["is_suspicious"] is True

    # High-risk port alone on internal host (ALLOW) -> UNCONFIRMED_ANOMALY
    port_only_internal = TelemetryLog(
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="10.0.1.30",
        dst_ip="10.0.1.50",
        dst_port=4444,
        protocol="TCP",
        action="ALLOW",
        bytes_sent=300,
        bytes_received=400
    )
    res_port_int = detector.evaluate_event(port_only_internal)
    assert res_port_int["category"] == "UNCONFIRMED_ANOMALY"
    assert res_port_int["is_suspicious"] is True

    # High-entropy domain + external IP on standard web port with ALLOW -> UNCONFIRMED_ANOMALY
    entropy_and_ext_only = TelemetryLog(
        source_type=TelemetrySourceType.ZEEK_DNS,
        src_ip="10.0.1.20",
        dst_ip="198.51.100.45",
        dst_port=443,
        protocol="TCP",
        action="ALLOW",
        bytes_sent=400,
        bytes_received=600,
        domain="evil-c2-beacon.darknet-routing.com"
    )
    res_entropy = detector.evaluate_event(entropy_and_ext_only)
    assert res_entropy["category"] == "UNCONFIRMED_ANOMALY"
    assert res_entropy["is_suspicious"] is True

    # External destination alone on normal port with normal traffic -> BENIGN
    external_only_benign = TelemetryLog(
        source_type=TelemetrySourceType.ZEEK_HTTP,
        src_ip="10.0.1.22",
        dst_ip="142.250.190.46",
        dst_port=443,
        protocol="TCP",
        action="ALLOW",
        bytes_sent=1200,
        bytes_received=25000,
        domain="google.com"
    )
    res_ext_benign = detector.evaluate_event(external_only_benign)
    assert res_ext_benign["category"] == "BENIGN"
    assert res_ext_benign["is_suspicious"] is False


def test_fallback_mode_exfiltration_external_vs_internal_and_weak(monkeypatch):
    """Verifies exfiltration requires supporting evidence and separates external vs internal ALLOW transfers."""
    detector = _build_forced_fallback_detector(monkeypatch)

    # External destination + ALERT + asymmetric outbound -> confirmed DATA_EXFILTRATION
    exfil_ext = TelemetryLog(
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="10.0.1.45",
        dst_ip="185.220.101.5",
        dst_port=443,
        protocol="TCP",
        action="ALERT",
        bytes_sent=850000,
        bytes_received=1200,
        domain="cloud-exfil-drop.cc"
    )
    ext_res = detector.evaluate_event(exfil_ext)
    assert ext_res["is_suspicious"] is True
    assert ext_res["category"] == "DATA_EXFILTRATION"
    assert ext_res["confidence"] >= 60.0
    assert ext_res["anomaly_score"] >= 50.0
    assert any("outbound volume" in r.lower() or "ratio" in r.lower() for r in ext_res["evidence"])

    # Internal destination + ALLOW + asymmetric outbound (volume pattern alone) -> UNCONFIRMED_ANOMALY
    exfil_internal_allow = TelemetryLog(
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="10.0.1.45",
        dst_ip="10.0.2.80",
        dst_port=443,
        protocol="TCP",
        action="ALLOW",
        bytes_sent=250000,
        bytes_received=500
    )
    int_res = detector.evaluate_event(exfil_internal_allow)
    assert int_res["category"] == "UNCONFIRMED_ANOMALY"
    assert int_res["is_suspicious"] is True

    # Balanced volume (not asymmetric > 0.90) to external host with ALLOW -> BENIGN
    weak_volume = TelemetryLog(
        source_type=TelemetrySourceType.ZEEK_HTTP,
        src_ip="10.0.1.45",
        dst_ip="198.51.100.12",
        dst_port=443,
        protocol="TCP",
        action="ALLOW",
        bytes_sent=55000,
        bytes_received=55000,
        domain="google.com"
    )
    weak_res = detector.evaluate_event(weak_volume)
    assert weak_res["category"] == "BENIGN"
    assert weak_res["is_suspicious"] is False


def test_fallback_mode_isolated_auth_and_probe_are_unconfirmed(monkeypatch):
    """Verifies isolated single-event auth BLOCK and single probe flow are UNCONFIRMED_ANOMALY, not confirmed attacks."""
    detector = _build_forced_fallback_detector(monkeypatch)

    # Single isolated auth-port BLOCK -> UNCONFIRMED_ANOMALY (not confirmed BRUTE_FORCE)
    isolated_auth = TelemetryLog(
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="10.0.1.25",
        dst_ip="194.26.29.112",
        dst_port=22,
        protocol="TCP",
        action="BLOCK",
        bytes_sent=650,
        bytes_received=320
    )
    auth_res = detector.evaluate_event(isolated_auth)
    assert auth_res["is_suspicious"] is True
    assert auth_res["category"] == "UNCONFIRMED_ANOMALY"

    # Single isolated external probe flow -> UNCONFIRMED_ANOMALY (not confirmed PORT_SCAN)
    isolated_probe = TelemetryLog(
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="10.0.1.25",
        dst_ip="185.220.101.5",
        dst_port=8080,
        protocol="TCP",
        action="ALERT",
        bytes_sent=60,
        bytes_received=0
    )
    probe_res = detector.evaluate_event(isolated_probe)
    assert probe_res["is_suspicious"] is True
    assert probe_res["category"] == "UNCONFIRMED_ANOMALY"


def test_fallback_mode_preserves_benign_and_sparse_evidence(monkeypatch):
    """Verifies benign traffic stays benign and sparse/insufficient signals are not over-classified."""
    detector = _build_forced_fallback_detector(monkeypatch)

    benign_log = TelemetryLog(
        source_type=TelemetrySourceType.ZEEK_HTTP,
        src_ip="10.0.1.22",
        dst_ip="142.250.190.46",
        dst_port=443,
        protocol="TCP",
        action="ALLOW",
        bytes_sent=1200,
        bytes_received=25000,
        domain="google.com"
    )
    benign_res = detector.evaluate_event(benign_log)
    assert benign_res["category"] == "BENIGN"
    assert benign_res["is_suspicious"] is False
    assert benign_res["anomaly_score"] < 50.0

    # Sparse minimal telemetry must not be flagged as a threat
    sparse_log = TelemetryLog(
        source_type=TelemetrySourceType.SURICATA,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2"
    )
    sparse_res = detector.evaluate_event(sparse_log)
    assert sparse_res["category"] == "BENIGN"
    assert sparse_res["is_suspicious"] is False

    # Isolated firewall BLOCK on standard port without anomalous traffic must not be confirmed malicious
    weak_block_log = TelemetryLog(
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="10.0.1.30",
        dst_ip="10.0.1.50",
        dst_port=443,
        protocol="TCP",
        action="BLOCK",
        bytes_sent=0,
        bytes_received=0
    )
    weak_res = detector.evaluate_event(weak_block_log)
    assert weak_res["category"] == "BENIGN"
    assert weak_res["is_suspicious"] is False


def test_fallback_mode_skips_extract_features(monkeypatch):
    """Verifies fallback evaluate_event does not unnecessarily allocate feature vectors."""
    detector = _build_forced_fallback_detector(monkeypatch)

    def _fail_if_called(*args, **kwargs):
        raise AssertionError("extract_features should not be called in fallback mode")

    monkeypatch.setattr(detector, "extract_features", _fail_if_called)

    sample = TelemetryLog(
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="10.0.1.45",
        dst_ip="185.220.101.5",
        dst_port=443,
        protocol="TCP",
        action="ALERT",
        bytes_sent=850000,
        bytes_received=1200,
        domain="cloud-exfil-drop.cc"
    )
    res = detector.evaluate_event(sample)
    assert res["category"] == "DATA_EXFILTRATION"
