import asyncio
from datetime import datetime
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from app.database import get_collection
from app.main import app
from app.models.alert import TelemetryLog, TelemetrySourceType
from app.services.correlation_engine import correlation_engine
from app.services.cti.scheduler import process_and_merge_indicator
from app.services.normalization import normalize_raw_indicator
from app.services.risk_scorer import calculate_risk_score
from app.utils.security import create_access_token, get_password_hash


@pytest.fixture
async def analyst_headers():
    users_col = get_collection("users")
    await users_col.update_one(
        {"username": "analyst_p0"},
        {
            "$set": {
                "username": "analyst_p0",
                "email": "analyst_p0@threatlens.soc",
                "role": "analyst",
                "hashed_password": get_password_hash("ThreatLensP0Test!1"),
                "is_active": True,
                "token_version": 1,
            }
        },
        upsert=True,
    )
    token = create_access_token("analyst_p0", token_version=1)
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
async def test_p0a_feed_sync_preserves_correlation_and_ml_state():
    """Previously correlated & ML-evaluated IOC keeps K and ML boost after feed sync refresh."""
    iocs_col = get_collection("iocs")
    corr_col = get_collection("correlations")
    now = datetime.utcnow()

    ioc = normalize_raw_indicator({
        "value": "194.26.29.112",
        "ioc_type": "ip",
        "source": "AbuseIPDB",
        "confidence": 85.0,
        "severity": "HIGH",
        "reputation_score": 80.0,
        "last_reported": now.isoformat() + "Z",
    })
    initial_risk = calculate_risk_score(ioc, correlation_strength=80.0, ml_anomaly_score=70.0)
    ioc.risk = initial_risk
    ioc.severity = initial_risk.severity_label
    doc = ioc.model_dump(by_alias=True)
    doc["_id"] = "p0a-corr-ioc"
    await iocs_col.insert_one(doc)

    await corr_col.insert_one({
        "_id": "p0a-corr-doc",
        "incident_id": "INC-P0A-1",
        "title": "Correlated SSH Brute Force",
        "ioc_id": "p0a-corr-ioc",
        "ioc_value": "194.26.29.112",
        "ioc_type": "ip",
        "observed_time_window_start": now,
        "observed_time_window_end": now,
        "matched_events_count": 5,
        "affected_hosts": ["ws-1", "ws-2"],
        "correlation_strength": 80.0,
        "explanation": "matched",
        "risk_score": initial_risk.final_score,
    })

    # Feed sync brings new tag / slightly higher confidence (should NOT wipe K=77.0 or ML=70.0)
    persisted = await process_and_merge_indicator(
        {
            "value": "194.26.29.112",
            "ioc_type": "ip",
            "source": "Feodo Tracker (abuse.ch)",
            "confidence": 92.0,
            "severity": "HIGH",
            "reputation_score": 90.0,
            "tags": ["feodo", "c2"],
            "data_origin": "live_api",
            "last_reported": now.isoformat() + "Z",
        },
        iocs_col=iocs_col,
        enrich_external=False,
    )
    assert persisted is True

    updated = await iocs_col.find_one({"_id": "p0a-corr-ioc"})
    assert updated["risk"]["correlation_factor"] == pytest.approx(0.7 * 80.0 + 0.3 * 70.0, abs=0.02)
    assert updated["risk"]["ml_anomaly_score"] == pytest.approx(70.0, abs=0.01)
    assert updated["risk"]["ml_evaluated"] is True
    assert updated["risk"]["final_score"] >= 80.0


@pytest.mark.asyncio
async def test_p0a_manual_enrichment_preserves_correlation_and_handles_unexpected_failure(analyst_headers):
    """Manual enrichment (cached, force_refresh, and failure) never erases valid correlation/ML state."""
    iocs_col = get_collection("iocs")
    corr_col = get_collection("correlations")
    now = datetime.utcnow()

    ioc = normalize_raw_indicator({
        "value": "45.154.255.88",
        "ioc_type": "ip",
        "source": "AbuseIPDB",
        "confidence": 90.0,
        "severity": "HIGH",
        "reputation_score": 90.0,
        "last_reported": now.isoformat() + "Z",
    })
    risk = calculate_risk_score(ioc, correlation_strength=90.0, ml_anomaly_score=65.0)
    ioc.risk = risk
    ioc.severity = risk.severity_label
    doc = ioc.model_dump(by_alias=True)
    doc["_id"] = "p0a-enrich-ioc"
    await iocs_col.insert_one(doc)

    await corr_col.insert_one({
        "_id": "p0a-enrich-corr",
        "incident_id": "INC-P0A-2",
        "title": "Correlated Probe",
        "ioc_id": "p0a-enrich-ioc",
        "ioc_value": "45.154.255.88",
        "ioc_type": "ip",
        "observed_time_window_start": now,
        "observed_time_window_end": now,
        "matched_events_count": 6,
        "affected_hosts": ["api-gw"],
        "correlation_strength": 90.0,
        "explanation": "matched",
        "risk_score": risk.final_score,
    })

    expected_k = round(0.7 * 90.0 + 0.3 * 65.0, 2)

    with patch("app.services.enrichment.abuse_collector.query_indicator", AsyncMock(return_value={
        "value": "45.154.255.88",
        "source": "AbuseIPDB",
        "reputation_score": 95.0,
        "tags": ["refreshed-tag"],
        "data_origin": "live_api",
    })), \
         patch("app.services.enrichment.vt_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.otx_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.feodotracker.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.urlhaus.query_indicator", AsyncMock(return_value=None)):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            # 1. Force refresh with mocked provider must preserve correlation & ML
            r1 = await client.post(
                "/api/v1/iocs/enrich",
                json={"value": "45.154.255.88", "ioc_type": "ip", "force_refresh": True},
                headers=analyst_headers,
            )
            assert r1.status_code == 200
            d1 = r1.json()
            assert d1["risk"]["correlation_factor"] == pytest.approx(expected_k, abs=0.02)
            assert d1["risk"]["ml_anomaly_score"] == pytest.approx(65.0, abs=0.01)

    # 2. Unexpected crash in enrich_indicator leaves prior state intact without erroring or wiping K
    with patch("app.api.iocs.enrich_indicator", AsyncMock(side_effect=RuntimeError("unexpected pipeline crash"))):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            r2 = await client.post(
                "/api/v1/iocs/enrich",
                json={"value": "45.154.255.88", "ioc_type": "ip", "force_refresh": True},
                headers=analyst_headers,
            )
            assert r2.status_code == 200
            d2 = r2.json()
            assert d2["risk"]["correlation_factor"] == pytest.approx(expected_k, abs=0.02)
            assert d2["risk"]["ml_anomaly_score"] == pytest.approx(65.0, abs=0.01)


@pytest.mark.asyncio
async def test_p0a_no_correlation_and_no_ml_evaluation_never_fabricated(analyst_headers):
    """IOC ingested/enriched without correlation or ML does NOT fabricate ml_anomaly_score=0.0."""
    iocs_col = get_collection("iocs")
    await process_and_merge_indicator(
        {
            "value": "uncorrelated.example.org",
            "ioc_type": "domain",
            "source": "AlienVault OTX",
            "confidence": 75.0,
            "severity": "MEDIUM",
            "reputation_score": 60.0,
        },
        iocs_col=iocs_col,
        enrich_external=False,
    )

    doc = await iocs_col.find_one({"value": "uncorrelated.example.org"})
    assert doc["risk"]["correlation_factor"] == 0.0
    assert doc["risk"]["ml_anomaly_score"] is None
    assert doc["risk"]["ml_evaluated"] is False

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r = await client.get("/api/v1/iocs/lookup?value=uncorrelated.example.org", headers=analyst_headers)
        assert r.status_code == 200
        body = r.json()
        assert body["correlation_strength"] is None
        assert body["ml_anomaly_score"] is None
        assert body["metric_availability"]["correlation"] is False
        assert body["metric_availability"]["ml_anomaly"] is False


@pytest.mark.asyncio
async def test_p0a_concurrent_feed_sync_and_manual_enrichment_preserve_risk(analyst_headers):
    """Concurrent feed sync and on-demand enrichment serialize cleanly and keep correlation & ML state."""
    iocs_col = get_collection("iocs")
    corr_col = get_collection("correlations")
    now = datetime.utcnow()

    ioc = normalize_raw_indicator({
        "value": "203.0.113.44",
        "ioc_type": "ip",
        "source": "AbuseIPDB",
        "confidence": 85.0,
        "severity": "HIGH",
        "reputation_score": 82.0,
        "last_reported": now.isoformat() + "Z",
    })
    risk = calculate_risk_score(ioc, correlation_strength=75.0, ml_anomaly_score=50.0)
    ioc.risk = risk
    ioc.severity = risk.severity_label
    doc = ioc.model_dump(by_alias=True)
    doc["_id"] = "p0a-concurrent-ioc"
    await iocs_col.insert_one(doc)
    await corr_col.insert_one({
        "_id": "p0a-concurrent-corr",
        "incident_id": "INC-P0A-CONC",
        "title": "Concurrent Correlation",
        "ioc_id": "p0a-concurrent-ioc",
        "ioc_value": "203.0.113.44",
        "ioc_type": "ip",
        "observed_time_window_start": now,
        "observed_time_window_end": now,
        "matched_events_count": 3,
        "affected_hosts": ["host-1"],
        "correlation_strength": 75.0,
        "explanation": "matched",
        "risk_score": risk.final_score,
    })

    expected_k = round(0.7 * 75.0 + 0.3 * 50.0, 2)

    with patch("app.services.enrichment.abuse_collector.query_indicator", AsyncMock(return_value={
        "value": "203.0.113.44",
        "source": "AbuseIPDB",
        "reputation_score": 88.0,
        "data_origin": "live_api",
    })), \
         patch("app.services.enrichment.vt_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.otx_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.feodotracker.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.urlhaus.query_indicator", AsyncMock(return_value=None)):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            res_sync, res_enrich = await asyncio.gather(
                process_and_merge_indicator(
                    {
                        "value": "203.0.113.44",
                        "ioc_type": "ip",
                        "source": "Feodo Tracker (abuse.ch)",
                        "tags": ["concurrent-feed"],
                        "last_reported": now.isoformat() + "Z",
                    },
                    iocs_col=iocs_col,
                    enrich_external=False,
                ),
                client.post(
                    "/api/v1/iocs/enrich",
                    json={"value": "203.0.113.44", "ioc_type": "ip", "force_refresh": True},
                    headers=analyst_headers,
                ),
            )

    assert res_enrich.status_code == 200
    assert await iocs_col.count_documents({"value": "203.0.113.44"}) == 1
    saved = await iocs_col.find_one({"value": "203.0.113.44"})
    assert str(saved["_id"]) == "p0a-concurrent-ioc"
    assert saved["risk"]["correlation_factor"] == pytest.approx(expected_k, abs=0.02)
    assert saved["risk"]["ml_anomaly_score"] == pytest.approx(50.0, abs=0.01)


@pytest.mark.asyncio
async def test_p0b_repeated_scoring_is_idempotent_with_fixed_evidence():
    """Repeated scoring with identical evidence never drifts when composite severity differs from raw feed severity."""
    from datetime import timedelta

    fixed_ts = datetime.utcnow() - timedelta(hours=1)
    ioc = normalize_raw_indicator({
        "value": "89.248.165.74",
        "ioc_type": "ip",
        "source": "Feodo Tracker (abuse.ch)",
        "confidence": 95.0,
        "severity": "CRITICAL",
        "reputation_score": 98.0,
        "last_reported": fixed_ts.isoformat() + "Z",
    })
    assert ioc.raw_severity.value == "CRITICAL"

    first = calculate_risk_score(ioc, correlation_strength=0.0, ml_anomaly_score=0.0)
    # Composite output is HIGH (< 80), even though raw feed severity was CRITICAL
    assert first.severity_label.value == "HIGH"
    ioc.severity = first.severity_label
    ioc.risk = first

    second = calculate_risk_score(ioc, correlation_strength=0.0, ml_anomaly_score=0.0)
    third = calculate_risk_score(ioc, correlation_strength=0.0, ml_anomaly_score=0.0)

    assert second.base_severity == first.base_severity == pytest.approx(99.2, abs=0.01)
    assert third.base_severity == first.base_severity
    assert abs(second.final_score - first.final_score) <= 0.01
    assert abs(third.final_score - second.final_score) <= 0.01
    assert ioc.raw_severity.value == "CRITICAL"


@pytest.mark.asyncio
async def test_p0b_composite_classifications_cannot_feed_back_into_S(analyst_headers):
    """HIGH/CRITICAL/MEDIUM composite classifications never overwrite or contaminate S on subsequent enrichments."""
    iocs_col = get_collection("iocs")
    fixed_ts = datetime.utcnow()

    for feed_sev, expected_s in [
        ("CRITICAL", 84.0),
        ("HIGH", 72.0),
        ("MEDIUM", 54.0),
        ("LOW", 39.0),
        ("INFORMATIONAL", 30.0),
    ]:
        ioc = normalize_raw_indicator({
            "value": f"feed-{feed_sev.lower()}.example.org",
            "ioc_type": "domain",
            "source": "AlienVault OTX",
            "confidence": 80.0,
            "severity": feed_sev,
            "reputation_score": 60.0,
            "last_reported": fixed_ts.isoformat() + "Z",
        })
        risk1 = calculate_risk_score(ioc, correlation_strength=90.0, ml_anomaly_score=80.0)
        assert risk1.base_severity == pytest.approx(expected_s, abs=0.01)

        # Flip composite severity deliberately to every tier and verify raw_severity controls S
        for comp_tier in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"):
            from app.models.ioc import ThreatSeverity
            ioc.severity = ThreatSeverity(comp_tier)
            risk_again = calculate_risk_score(ioc, correlation_strength=90.0, ml_anomaly_score=80.0)
            assert risk_again.base_severity == pytest.approx(expected_s, abs=0.01)

    # End-to-end persist & force-refresh via /iocs/enrich preserves CRITICAL raw_severity despite HIGH composite
    await process_and_merge_indicator(
        {
            "value": "50.16.16.211",
            "ioc_type": "ip",
            "source": "Feodo Tracker (abuse.ch)",
            "confidence": 95.0,
            "severity": "CRITICAL",
            "reputation_score": 98.0,
            "last_reported": fixed_ts.isoformat() + "Z",
        },
        iocs_col=iocs_col,
        enrich_external=False,
    )
    before = await iocs_col.find_one({"value": "50.16.16.211"})
    assert before["raw_severity"] == "CRITICAL"
    assert before["severity"] == "HIGH"
    assert before["risk"]["base_severity"] == pytest.approx(99.2, abs=0.01)

    with patch("app.services.enrichment.abuse_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.vt_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.otx_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.feodotracker.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.urlhaus.query_indicator", AsyncMock(return_value=None)):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            res = await client.post(
                "/api/v1/iocs/enrich",
                json={"value": "50.16.16.211", "ioc_type": "ip", "force_refresh": True},
                headers=analyst_headers,
            )
            assert res.status_code == 200
            after = res.json()
            assert after["raw_severity"] == "CRITICAL"
            assert after["risk"]["base_severity"] == pytest.approx(99.2, abs=0.01)
            assert abs(after["risk"]["final_score"] - before["risk"]["final_score"]) <= 0.02


@pytest.mark.asyncio
async def test_p0b_legacy_records_without_raw_severity_are_safe_and_unfabricated(analyst_headers):
    """Legacy records lacking raw_severity load cleanly and never get a guessed raw_severity written."""
    iocs_col = get_collection("iocs")
    now = datetime.utcnow()
    await iocs_col.insert_one({
        "_id": "legacy-no-raw-sev",
        "value": "legacy-indicator.example.net",
        "canonical_value": "legacy-indicator.example.net",
        "ioc_type": "domain",
        "source": "AlienVault OTX",
        "confidence": 82.0,
        "severity": "HIGH",
        "enrichment": {"reputation_score": 76.0, "threat_category": "Malware"},
        "risk": {
            "base_severity": 78.4,
            "confidence": 82.0,
            "source_reliability": 85.0,
            "recency_factor": 100.0,
            "correlation_factor": 0.0,
            "ml_anomaly_score": 0.0,
            "final_score": 63.75,
            "severity_label": "HIGH",
            "explanation": ["legacy record"],
        },
        "data_origin": "live_api",
        "is_simulated": False,
        "created_at": now,
        "updated_at": now,
    })

    with patch("app.services.enrichment.abuse_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.vt_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.otx_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.feodotracker.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.urlhaus.query_indicator", AsyncMock(return_value=None)):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            r_lookup = await client.get("/api/v1/iocs/lookup?value=legacy-indicator.example.net", headers=analyst_headers)
            assert r_lookup.status_code == 200
            lk = r_lookup.json()
            assert lk["ioc"]["raw_severity"] is None
            assert lk["ioc"]["severity"] == "HIGH"

            r_enrich = await client.post(
                "/api/v1/iocs/enrich",
                json={"value": "legacy-indicator.example.net", "ioc_type": "domain", "force_refresh": True},
                headers=analyst_headers,
            )
            assert r_enrich.status_code == 200
            enr = r_enrich.json()
            # Providers returned no new feed severity, so raw_severity remains None (never guessed)
            assert enr["raw_severity"] is None
            assert enr["severity"] == "HIGH"
            assert enr["risk"]["base_severity"] == pytest.approx(78.4, abs=0.01)


@pytest.mark.asyncio
async def test_p0c_correlation_event_and_global_sync_keep_ioc_and_correlation_identical(analyst_headers):
    """Both live correlation and global correlation update IOC risk & severity atomically with correlation risk_score."""
    iocs_col = get_collection("iocs")
    corr_col = get_collection("correlations")
    telem_col = get_collection("telemetry")
    now = datetime.utcnow()

    ioc = normalize_raw_indicator({
        "value": "198.51.100.123",
        "ioc_type": "ip",
        "source": "AbuseIPDB",
        "confidence": 90.0,
        "severity": "HIGH",
        "reputation_score": 85.0,
        "last_reported": now.isoformat() + "Z",
    })
    base_risk = calculate_risk_score(ioc, correlation_strength=None, ml_anomaly_score=None)
    ioc.risk = base_risk
    ioc.severity = base_risk.severity_label
    doc = ioc.model_dump(by_alias=True)
    doc["_id"] = "p0c-sync-ioc"
    await iocs_col.insert_one(doc)
    correlation_engine.fast_matcher.invalidate()
    assert doc["severity"] == "HIGH"

    # 1. Live telemetry event elevates score into CRITICAL range
    log1 = TelemetryLog(
        id="p0c-log-1",
        timestamp=now,
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="10.1.0.5",
        dst_ip="198.51.100.123",
        dst_port=22,
        action="ALERT",
        host_name="db-server-01",
    )
    live_results = await correlation_engine.process_live_telemetry_event(log1)
    assert len(live_results) == 1
    res_live = live_results[0]

    ioc_after_live = await iocs_col.find_one({"_id": "p0c-sync-ioc"})
    corr_after_live = await corr_col.find_one({"ioc_value": "198.51.100.123"})
    assert ioc_after_live["risk"]["final_score"] > base_risk.final_score
    assert corr_after_live["risk_score"] == pytest.approx(ioc_after_live["risk"]["final_score"], abs=0.001)
    assert corr_after_live["severity"] == ioc_after_live["severity"] == ioc_after_live["risk"]["severity_label"]
    assert res_live.risk_score == pytest.approx(ioc_after_live["risk"]["final_score"], abs=0.001)
    assert res_live.severity == ioc_after_live["severity"]

    # 2. Insert telemetry batch and verify run_global_correlation keeps IOC & correlation in lockstep
    await telem_col.insert_many([
        {
            "_id": "p0c-log-1",
            "timestamp": now,
            "source_type": "firewall",
            "src_ip": "10.1.0.5",
            "dst_ip": "198.51.100.123",
            "dst_port": 22,
            "action": "ALERT",
            "host_name": "db-server-01",
            "is_simulated": False,
            "data_origin": "imported_file",
        },
        {
            "_id": "p0c-log-2",
            "timestamp": now,
            "source_type": "firewall",
            "src_ip": "10.1.0.6",
            "dst_ip": "198.51.100.123",
            "dst_port": 22,
            "action": "ALERT",
            "host_name": "app-server-02",
            "is_simulated": False,
            "data_origin": "imported_file",
        },
    ])
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_analyze = await client.post("/api/v1/correlation/analyze", headers=analyst_headers)
        assert r_analyze.status_code == 200
        analyzed = r_analyze.json()
        assert len(analyzed) == 1

        r_events = await client.get("/api/v1/correlation/events", headers=analyst_headers)
        assert r_events.status_code == 200
        events = r_events.json()
        assert len(events) == 1

    ioc_after_global = await iocs_col.find_one({"_id": "p0c-sync-ioc"})
    corr_after_global = await corr_col.find_one({"ioc_value": "198.51.100.123"})
    assert corr_after_global["risk_score"] == pytest.approx(ioc_after_global["risk"]["final_score"], abs=0.001)
    assert events[0]["risk_score"] == pytest.approx(ioc_after_global["risk"]["final_score"], abs=0.001)
    assert events[0]["severity"] == ioc_after_global["severity"] == ioc_after_global["risk"]["severity_label"] == "CRITICAL"


@pytest.mark.asyncio
async def test_p0c_atomic_persistence_failure_rolls_back_both_ioc_and_correlation():
    """A persistence failure mid-transaction leaves BOTH iocs and correlations unchanged on disk and in memory."""
    iocs_col = get_collection("iocs")
    corr_col = get_collection("correlations")
    now = datetime.utcnow()

    ioc = normalize_raw_indicator({
        "value": "198.51.100.222",
        "ioc_type": "ip",
        "source": "AbuseIPDB",
        "confidence": 80.0,
        "severity": "MEDIUM",
        "reputation_score": 60.0,
        "last_reported": now.isoformat() + "Z",
    })
    orig_risk = calculate_risk_score(ioc, correlation_strength=None, ml_anomaly_score=None)
    ioc.risk = orig_risk
    ioc.severity = orig_risk.severity_label
    doc = ioc.model_dump(by_alias=True)
    doc["_id"] = "p0c-rollback-ioc"
    await iocs_col.insert_one(doc)
    correlation_engine.fast_matcher.invalidate()

    log = TelemetryLog(
        id="p0c-rb-log",
        timestamp=now,
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="10.0.0.99",
        dst_ip="198.51.100.222",
        action="ALERT",
        host_name="rb-host-1",
    )

    with patch.object(corr_col, "_set_meta_state", side_effect=RuntimeError("simulated sqlite disk fault")):
        with pytest.raises(RuntimeError, match="simulated sqlite disk fault"):
            await correlation_engine.process_live_telemetry_event(log)

    # Neither SQLite, JSON mirror, nor memory should have updated IOC risk or created a partial correlation
    saved_ioc = await iocs_col.find_one({"_id": "p0c-rollback-ioc"})
    assert saved_ioc["risk"]["final_score"] == pytest.approx(orig_risk.final_score, abs=0.001)
    assert saved_ioc["severity"] == orig_risk.severity_label.value
    assert await corr_col.count_documents({"ioc_value": "198.51.100.222"}) == 0


@pytest.mark.asyncio
async def test_p0c_concurrent_correlation_updates_prevent_duplicates_and_stale_overwrites():
    """Concurrent live telemetry events create only 1 correlation record with monotonically merged telemetry & synced risk."""
    iocs_col = get_collection("iocs")
    corr_col = get_collection("correlations")
    now = datetime.utcnow()

    ioc = normalize_raw_indicator({
        "value": "203.0.113.88",
        "ioc_type": "ip",
        "source": "AbuseIPDB",
        "confidence": 85.0,
        "severity": "HIGH",
        "reputation_score": 80.0,
        "last_reported": now.isoformat() + "Z",
    })
    ioc.risk = calculate_risk_score(ioc, correlation_strength=None, ml_anomaly_score=None)
    ioc.severity = ioc.risk.severity_label
    doc = ioc.model_dump(by_alias=True)
    doc["_id"] = "p0c-conc-ioc"
    await iocs_col.insert_one(doc)
    correlation_engine.fast_matcher.invalidate()

    logs = [
        TelemetryLog(
            id=f"p0c-conc-log-{i}",
            timestamp=now,
            source_type=TelemetrySourceType.FIREWALL,
            src_ip=f"10.0.2.{i + 1}",
            dst_ip="203.0.113.88",
            action="ALERT",
            host_name=f"ws-conc-{i + 1}",
        )
        for i in range(4)
    ]

    await asyncio.gather(*(correlation_engine.process_live_telemetry_event(lg) for lg in logs))

    assert await corr_col.count_documents({"ioc_value": "203.0.113.88"}) == 1
    corr_doc = await corr_col.find_one({"ioc_value": "203.0.113.88"})
    ioc_doc = await iocs_col.find_one({"_id": "p0c-conc-ioc"})

    assert corr_doc["matched_events_count"] == 4
    assert len(corr_doc["affected_hosts"]) == 4
    assert corr_doc["risk_score"] == pytest.approx(ioc_doc["risk"]["final_score"], abs=0.001)
    assert corr_doc["severity"] == ioc_doc["severity"] == ioc_doc["risk"]["severity_label"]


@pytest.mark.asyncio
async def test_p0b_legacy_raw_severity_none_never_feeds_back_from_composite_severity(analyst_headers):
    """Legacy raw_severity=None records never reuse overwritten composite severity as fresh raw evidence."""
    iocs_col = get_collection("iocs")
    now = datetime.utcnow()

    # 1. Legacy record whose stored base_severity was 99.2 (historical CRITICAL) while severity was overwritten to MEDIUM
    await iocs_col.insert_one({
        "_id": "legacy-drift-1",
        "value": "162.243.103.246",
        "canonical_value": "162.243.103.246",
        "ioc_type": "ip",
        "source": "Feodo Tracker (abuse.ch)",
        "confidence": 85.0,
        "severity": "MEDIUM",
        "enrichment": {"reputation_score": 98.0, "threat_category": "Botnet C2", "last_reported": now},
        "risk": {
            "base_severity": 99.2,
            "confidence": 85.0,
            "source_reliability": 95.0,
            "recency_factor": 100.0,
            "correlation_factor": 0.0,
            "ml_anomaly_score": 0.0,
            "final_score": 71.05,
            "severity_label": "HIGH",
            "explanation": ["legacy drift"],
        },
        "data_origin": "live_api",
        "is_simulated": False,
        "created_at": now,
        "updated_at": now,
    })
    correlation_engine.fast_matcher.invalidate()

    # Correlating elevates composite severity -> CRITICAL while raw_severity stays None; S must NOT change from MEDIUM or CRITICAL
    log = TelemetryLog(
        id="leg-drift-log-1",
        timestamp=now,
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="10.0.5.1",
        dst_ip="162.243.103.246",
        action="ALERT",
        host_name="leg-host-1",
    )
    res1 = await correlation_engine.process_live_telemetry_event(log)
    assert len(res1) == 1
    after_corr1 = await iocs_col.find_one({"_id": "legacy-drift-1"})
    assert after_corr1.get("raw_severity") is None
    assert after_corr1["risk"]["base_severity"] == pytest.approx(99.2, abs=0.01)
    assert after_corr1["severity"] == after_corr1["risk"]["severity_label"] == "CRITICAL"

    # Second scoring / enrichment with no new feed severity must keep base_severity == 99.2 and raw_severity == None
    with patch("app.services.enrichment.abuse_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.vt_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.otx_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.feodotracker.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.urlhaus.query_indicator", AsyncMock(return_value=None)):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            r = await client.post(
                "/api/v1/iocs/enrich",
                json={"value": "162.243.103.246", "ioc_type": "ip", "force_refresh": True},
                headers=analyst_headers,
            )
            assert r.status_code == 200
            body = r.json()
            assert body["raw_severity"] is None
            assert body["risk"]["base_severity"] == pytest.approx(99.2, abs=0.01)

    # Also verify directly that flipping composite severity across all 5 tiers on a scored legacy IOC never alters S
    from app.models.ioc import IOCItem, ThreatSeverity
    legacy_item = IOCItem(**after_corr1)
    assert legacy_item.raw_severity is None
    for tier in ThreatSeverity:
        legacy_item.severity = tier
        r_check = calculate_risk_score(legacy_item, correlation_strength=60.0, ml_anomaly_score=40.0)
        assert r_check.base_severity == pytest.approx(99.2, abs=0.01)


@pytest.mark.asyncio
async def test_p0_duplicate_key_recovery_preserves_correlation_ml_and_recalculates_risk(analyst_headers):
    """DuplicateKeyError race recovery in both scheduler and /iocs/enrich preserves correlation/ML and recalculates risk."""
    from pymongo.errors import DuplicateKeyError

    iocs_col = get_collection("iocs")
    corr_col = get_collection("correlations")
    now = datetime.utcnow()

    # 1. Seed target IOC + correlation for scheduler DuplicateKeyError recovery
    ioc1 = normalize_raw_indicator({
        "value": "raced-sched.example.org",
        "ioc_type": "domain",
        "source": "AbuseIPDB",
        "confidence": 85.0,
        "severity": "HIGH",
        "reputation_score": 80.0,
        "last_reported": now.isoformat() + "Z",
    })
    r1 = calculate_risk_score(ioc1, correlation_strength=80.0, ml_anomaly_score=70.0)
    ioc1.risk = r1
    ioc1.severity = r1.severity_label
    d1 = ioc1.model_dump(by_alias=True)
    d1["_id"] = "dup-sched-id"
    await iocs_col.insert_one(d1)
    await corr_col.insert_one({
        "_id": "dup-sched-corr",
        "incident_id": "INC-DUP-1",
        "title": "Raced Sched Corr",
        "ioc_id": "dup-sched-id",
        "ioc_value": "raced-sched.example.org",
        "ioc_type": "domain",
        "observed_time_window_start": now,
        "observed_time_window_end": now,
        "matched_events_count": 4,
        "affected_hosts": ["ws-1"],
        "correlation_strength": 80.0,
        "explanation": "matched",
        "risk_score": r1.final_score,
    })

    orig_sched_update = iocs_col.update_one
    sched_race_done = {"v": False}

    async def scripted_sched_update(query, update, upsert=False):
        if upsert and query.get("canonical_value") == "raced-sched.example.org" and not sched_race_done["v"]:
            sched_race_done["v"] = True
            raise DuplicateKeyError("simulated scheduler upsert race")
        return await orig_sched_update(query, update, upsert=upsert)

    with patch("app.services.cti.scheduler.find_existing_ioc", AsyncMock(side_effect=[None, await iocs_col.find_one({"_id": "dup-sched-id"})])), \
         patch.object(iocs_col, "update_one", side_effect=scripted_sched_update):
        persisted = await process_and_merge_indicator(
            {
                "value": "RACED-SCHED.EXAMPLE.ORG",
                "ioc_type": "domain",
                "source": "AlienVault OTX",
                "confidence": 90.0,
                "severity": "HIGH",
                "tags": ["raced-sync"],
                "last_reported": now.isoformat() + "Z",
            },
            iocs_col=iocs_col,
            enrich_external=False,
        )
    assert persisted is True
    assert sched_race_done["v"] is True
    saved_sched = await iocs_col.find_one({"_id": "dup-sched-id"})
    assert saved_sched["risk"]["correlation_factor"] == pytest.approx(0.7 * 80.0 + 0.3 * 70.0, abs=0.02)
    assert saved_sched["risk"]["ml_anomaly_score"] == pytest.approx(70.0, abs=0.01)
    assert saved_sched["confidence"] == 90.0

    # 2. Seed target IOC + correlation for /iocs/enrich DuplicateKeyError recovery
    ioc2 = normalize_raw_indicator({
        "value": "raced-enrich.example.org",
        "ioc_type": "domain",
        "source": "VirusTotal",
        "confidence": 88.0,
        "severity": "HIGH",
        "reputation_score": 85.0,
        "last_reported": now.isoformat() + "Z",
    })
    r2 = calculate_risk_score(ioc2, correlation_strength=90.0, ml_anomaly_score=60.0)
    ioc2.risk = r2
    ioc2.severity = r2.severity_label
    d2 = ioc2.model_dump(by_alias=True)
    d2["_id"] = "dup-enrich-id"
    await iocs_col.insert_one(d2)
    await corr_col.insert_one({
        "_id": "dup-enrich-corr",
        "incident_id": "INC-DUP-2",
        "title": "Raced Enrich Corr",
        "ioc_id": "dup-enrich-id",
        "ioc_value": "raced-enrich.example.org",
        "ioc_type": "domain",
        "observed_time_window_start": now,
        "observed_time_window_end": now,
        "matched_events_count": 5,
        "affected_hosts": ["ws-2"],
        "correlation_strength": 90.0,
        "explanation": "matched",
        "risk_score": r2.final_score,
    })

    orig_api_update = iocs_col.update_one
    api_race_done = {"v": False}

    async def scripted_api_update(query, update, upsert=False):
        if upsert and query.get("canonical_value") == "raced-enrich.example.org" and not api_race_done["v"]:
            api_race_done["v"] = True
            raise DuplicateKeyError("simulated enrich upsert race")
        return await orig_api_update(query, update, upsert=upsert)

    with patch("app.api.iocs.find_existing_ioc", AsyncMock(side_effect=[None, await iocs_col.find_one({"_id": "dup-enrich-id"}), await iocs_col.find_one({"_id": "dup-enrich-id"})])), \
         patch.object(iocs_col, "update_one", side_effect=scripted_api_update), \
         patch("app.services.enrichment.abuse_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.vt_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.otx_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.feodotracker.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.urlhaus.query_indicator", AsyncMock(return_value=None)):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            resp = await client.post(
                "/api/v1/iocs/enrich",
                json={"value": "RACED-ENRICH.EXAMPLE.ORG", "ioc_type": "domain", "force_refresh": True},
                headers=analyst_headers,
            )
            assert resp.status_code == 200
            body = resp.json()
            assert api_race_done["v"] is True
            assert body["_id"] == "dup-enrich-id"
            assert body["risk"]["correlation_factor"] == pytest.approx(0.7 * 90.0 + 0.3 * 60.0, abs=0.02)
            assert body["risk"]["ml_anomaly_score"] == pytest.approx(60.0, abs=0.01)


@pytest.mark.asyncio
async def test_p0a_cache_hit_within_24h_heals_stale_correlation_risk_without_external_calls(analyst_headers):
    """Within 24h TTL without force_refresh, stale cached K heals from correlations without calling external providers."""
    iocs_col = get_collection("iocs")
    corr_col = get_collection("correlations")
    now = datetime.utcnow()

    ioc = normalize_raw_indicator({
        "value": "cache-heal.example.org",
        "ioc_type": "domain",
        "source": "VirusTotal",
        "confidence": 90.0,
        "severity": "HIGH",
        "reputation_score": 88.0,
        "last_reported": now.isoformat() + "Z",
    })
    stale_risk = calculate_risk_score(ioc, correlation_strength=0.0, ml_anomaly_score=40.0)
    ioc.risk = stale_risk
    ioc.severity = stale_risk.severity_label
    doc = ioc.model_dump(by_alias=True)
    doc["_id"] = "cache-heal-ioc"
    doc["data_origin"] = "live_api"
    await iocs_col.insert_one(doc)

    # Correlations collection has newer correlation_strength=85.0 than cached IOC K
    await corr_col.insert_one({
        "_id": "cache-heal-corr",
        "incident_id": "INC-CACHE-HEAL",
        "title": "Newer Correlation",
        "ioc_id": "cache-heal-ioc",
        "ioc_value": "cache-heal.example.org",
        "ioc_type": "domain",
        "observed_time_window_start": now,
        "observed_time_window_end": now,
        "matched_events_count": 6,
        "affected_hosts": ["ws-cache-1"],
        "correlation_strength": 85.0,
        "explanation": "matched",
        "risk_score": 85.0,
    })

    mock_vt = AsyncMock(side_effect=AssertionError("External CTI should not be called on 24h cache hit"))
    with patch("app.services.enrichment.vt_collector.query_indicator", mock_vt), \
         patch("app.services.enrichment.abuse_collector.query_indicator", mock_vt), \
         patch("app.services.enrichment.otx_collector.query_indicator", mock_vt):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            resp = await client.post(
                "/api/v1/iocs/enrich",
                json={"value": "cache-heal.example.org", "ioc_type": "domain", "force_refresh": False},
                headers=analyst_headers,
            )
            assert resp.status_code == 200
            healed = resp.json()
            assert healed["risk"]["correlation_factor"] == pytest.approx(0.7 * 85.0 + 0.3 * 40.0, abs=0.02)
            assert healed["risk"]["ml_anomaly_score"] == pytest.approx(40.0, abs=0.01)
            assert healed["risk"]["final_score"] > stale_risk.final_score


@pytest.mark.asyncio
async def test_p0a_none_vs_verified_zero_metrics_end_to_end(analyst_headers):
    """Explicit 0.0 ML/correlation stays verified (True), while omitted metrics stay None/unavailable (False)."""
    with patch("app.services.enrichment.abuse_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.vt_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.otx_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.feodotracker.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.urlhaus.query_indicator", AsyncMock(return_value=None)):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            # 1. Explicit verified zero ML score -> stored as 0.0, ml_evaluated=True, lookup available=True
            r_zero = await client.post(
                "/api/v1/iocs/enrich",
                json={
                    "value": "verified-zero-ml.example.org",
                    "ioc_type": "domain",
                    "ml_anomaly_score": 0.0,
                },
                headers=analyst_headers,
            )
            assert r_zero.status_code == 200
            z_body = r_zero.json()
            assert z_body["risk"]["ml_anomaly_score"] == 0.0
            assert z_body["risk"]["ml_evaluated"] is True

            lk_zero = await client.get("/api/v1/iocs/lookup?value=verified-zero-ml.example.org", headers=analyst_headers)
            assert lk_zero.status_code == 200
            assert lk_zero.json()["ml_anomaly_score"] == 0.0
            assert lk_zero.json()["metric_availability"]["ml_anomaly"] is True

            # 2. Omitted ML & correlation -> stored as None, ml_evaluated=False, lookup available=False
            r_none = await client.post(
                "/api/v1/iocs/enrich",
                json={"value": "unevaluated-ml.example.org", "ioc_type": "domain"},
                headers=analyst_headers,
            )
            assert r_none.status_code == 200
            n_body = r_none.json()
            assert n_body["risk"]["ml_anomaly_score"] is None
            assert n_body["risk"]["ml_evaluated"] is False

            lk_none = await client.get("/api/v1/iocs/lookup?value=unevaluated-ml.example.org", headers=analyst_headers)
            assert lk_none.status_code == 200
            assert lk_none.json()["ml_anomaly_score"] is None
            assert lk_none.json()["metric_availability"]["ml_anomaly"] is False
            assert lk_none.json()["metric_availability"]["correlation"] is False


@pytest.mark.asyncio
async def test_p0c_feed_sync_invalidates_fast_matcher_and_mixed_concurrent_correlation_sync():
    """Feed sync invalidates IOCFastMatcher immediately, and mixed feed sync + live + global correlation stay synchronized."""
    iocs_col = get_collection("iocs")
    corr_col = get_collection("correlations")
    telem_col = get_collection("telemetry")
    now = datetime.utcnow()

    # Prime fast_matcher cache cleanly on an empty DB
    correlation_engine.fast_matcher.invalidate()
    await correlation_engine.fast_matcher.refresh()
    assert len(correlation_engine.fast_matcher.ip_index) == 0

    # Feed sync inserts a new IOC directly -> must invalidate fast_matcher immediately
    added = await process_and_merge_indicator(
        {
            "value": "198.51.100.240",
            "ioc_type": "ip",
            "source": "Feodo Tracker (abuse.ch)",
            "confidence": 90.0,
            "severity": "CRITICAL",
            "reputation_score": 92.0,
            "last_reported": now.isoformat() + "Z",
        },
        iocs_col=iocs_col,
        enrich_external=False,
    )
    assert added is True
    assert correlation_engine.fast_matcher._last_refresh is None

    # Seed telemetry + run concurrent live correlation, feed sync refresh, and global correlation
    await telem_col.insert_one({
        "_id": "mixed-tel-1",
        "timestamp": now,
        "source_type": "firewall",
        "src_ip": "10.0.9.10",
        "dst_ip": "198.51.100.240",
        "action": "ALERT",
        "host_name": "mixed-ws-1",
        "is_simulated": False,
        "data_origin": "imported_file",
    })
    live_log = TelemetryLog(
        id="mixed-tel-2",
        timestamp=now,
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="10.0.9.11",
        dst_ip="198.51.100.240",
        action="ALERT",
        host_name="mixed-ws-2",
    )

    await asyncio.gather(
        correlation_engine.process_live_telemetry_event(live_log),
        process_and_merge_indicator(
            {
                "value": "198.51.100.240",
                "ioc_type": "ip",
                "source": "AbuseIPDB",
                "tags": ["mixed-sync"],
                "confidence": 94.0,
                "last_reported": now.isoformat() + "Z",
            },
            iocs_col=iocs_col,
            enrich_external=False,
        ),
        correlation_engine.run_global_correlation(),
    )

    assert await corr_col.count_documents({"ioc_value": "198.51.100.240"}) == 1
    ioc_final = await iocs_col.find_one({"value": "198.51.100.240"})
    corr_final = await corr_col.find_one({"ioc_value": "198.51.100.240"})
    assert ioc_final["raw_severity"] == "CRITICAL"
    assert corr_final["risk_score"] == pytest.approx(ioc_final["risk"]["final_score"], abs=0.001)
    assert corr_final["severity"] == ioc_final["severity"] == ioc_final["risk"]["severity_label"]
    assert corr_final["matched_events_count"] >= 1
