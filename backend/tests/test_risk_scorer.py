import pytest
from app.services.normalization import normalize_raw_indicator
from app.services.risk_scorer import calculate_risk_score
from app.models.ioc import ThreatSeverity

def test_risk_scoring_critical_threat():
    ioc = normalize_raw_indicator({
        "value": "evil-c2.com",
        "ioc_type": "domain",
        "source": "VirusTotal",
        "confidence": 95.0,
        "severity": "CRITICAL",
        "reputation_score": 90.0,
        "threat_category": "Command and Control"
    })

    # Correlated with active endpoints
    risk = calculate_risk_score(ioc, correlation_strength=85.0, ml_anomaly_score=70.0)
    assert risk.final_score >= 70.0
    assert risk.severity_label in [ThreatSeverity.CRITICAL, ThreatSeverity.HIGH]
    assert len(risk.explanation) >= 5

def test_risk_scoring_low_threat():
    ioc = normalize_raw_indicator({
        "value": "old-scanner.net",
        "ioc_type": "domain",
        "source": "Simulated CTI Feed",
        "confidence": 30.0,
        "severity": "LOW",
        "reputation_score": 20.0,
        "threat_category": "Historical Scan"
    })

    # Zero local correlation
    risk = calculate_risk_score(ioc, correlation_strength=0.0, ml_anomaly_score=0.0)
    assert risk.final_score < 45.0
    assert risk.severity_label in [ThreatSeverity.LOW, ThreatSeverity.MEDIUM, ThreatSeverity.INFORMATIONAL]

def test_unknown_ioc_risk_score_floor():
    # Indicator submitted ad-hoc without external corroboration
    ioc = normalize_raw_indicator({
        "value": "198.51.100.25",
        "ioc_type": "ip"
    })
    assert ioc.confidence == 15.0
    assert ioc.severity == ThreatSeverity.INFORMATIONAL
    assert ioc.enrichment.reputation_score == 0.0

    # Evaluated with zero local telemetry and zero ML anomaly
    risk = calculate_risk_score(ioc, correlation_strength=0.0, ml_anomaly_score=0.0)
    # Must mathematically remain strictly below 35.0 (LOW or INFORMATIONAL tier)
    assert risk.final_score < 35.0
    assert risk.severity_label in [ThreatSeverity.LOW, ThreatSeverity.INFORMATIONAL]
