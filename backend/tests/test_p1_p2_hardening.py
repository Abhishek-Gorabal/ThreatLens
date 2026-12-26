from datetime import datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from app.database import get_collection
from app.main import app
from app.services.cti.otx_service import OTXService
from app.services.normalization import normalize_raw_indicator
from app.services.risk_scorer import calculate_risk_score
from app.utils.security import create_access_token, get_password_hash


@pytest.fixture
async def p1_analyst_headers():
    users_col = get_collection("users")
    await users_col.update_one(
        {"username": "analyst_p1p2"},
        {
            "$set": {
                "username": "analyst_p1p2",
                "email": "analyst_p1p2@threatlens.soc",
                "role": "analyst",
                "hashed_password": get_password_hash("ThreatLensP1P2!1"),
                "is_active": True,
                "token_version": 1,
            }
        },
        upsert=True,
    )
    token = create_access_token("analyst_p1p2", token_version=1)
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
async def test_p1_scoring_missing_metrics_vs_verified_zero_and_no_silent_t100(p1_analyst_headers):
    """scoring.calculate distinguishes unavailable metrics vs verified 0 and never assumes T=100 without timestamps."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # 1. Unavailable metrics and no timestamp -> no fabricated 80/75/0-ML or T=100
        resp_missing = await client.post(
            "/api/v1/scoring/calculate",
            json={
                "value": "missing-telemetry.example.org",
                "ioc_type": "domain",
                "source": "Analyst On-Demand",
                "severity": "MEDIUM",
                "confidence": None,
                "reputation_score": None,
                "correlation_strength": None,
                "ml_anomaly_score": None,
                "use_stored_timestamps": False,
            },
            headers=p1_analyst_headers,
        )
        assert resp_missing.status_code == 200
        m = resp_missing.json()
        assert m["recency_factor"] == 0.0
        assert m["ml_anomaly_score"] is None
        assert m["ml_evaluated"] is False
        assert m["confidence"] == 0.0
        assert m["correlation_factor"] == 0.0
        joined_missing = " | ".join(m["explanation"])
        assert "Observation timestamp unavailable" in joined_missing
        assert "Feed reported confidence Unavailable" in joined_missing
        assert "reputation Unavailable" in joined_missing
        assert "Local network telemetry matches (Unavailable" in joined_missing
        assert "ML anomaly boost (Unavailable" in joined_missing

        # Exact approved formula check for missing metrics:
        # S = 0.6*0.50 + 0.4*0.0 = 0.30, C = 0.0, R = 0.80, T = 0.0, K = 0.0
        # Risk = 100 * (0.25*0.30 + 0 + 0.15*0.80 + 0 + 0) = 7.5 + 12.0 = 19.5
        assert m["final_score"] == pytest.approx(19.5, abs=0.02)

        # 2. Verified zeros with explicit recent timestamp -> T near 100 and ml_evaluated=True
        now = datetime.utcnow()
        resp_zero = await client.post(
            "/api/v1/scoring/calculate",
            json={
                "value": "verified-zero.example.org",
                "ioc_type": "domain",
                "source": "Analyst On-Demand",
                "severity": "MEDIUM",
                "confidence": 0.0,
                "reputation_score": 0.0,
                "correlation_strength": 0.0,
                "ml_anomaly_score": 0.0,
                "last_reported": now.isoformat() + "Z",
                "use_stored_timestamps": False,
            },
            headers=p1_analyst_headers,
        )
        assert resp_zero.status_code == 200
        z = resp_zero.json()
        assert z["recency_factor"] >= 99.0
        assert z["ml_anomaly_score"] == 0.0
        assert z["ml_evaluated"] is True
        joined_zero = " | ".join(z["explanation"])
        assert "Feed reported confidence 0.0%." in joined_zero
        assert "0.0% reputation." in joined_zero
        assert "Local network telemetry matches (0.0%) and ML anomaly boost (0.0%)." in joined_zero
        assert "days elapsed since first/last sighting" in joined_zero

        # 3. Historical timestamp (28 days old) decays T instead of assuming T=100
        old_ts = (now - timedelta(days=28)).isoformat() + "Z"
        resp_old = await client.post(
            "/api/v1/scoring/calculate",
            json={
                "value": "aged-indicator.example.org",
                "ioc_type": "domain",
                "source": "VirusTotal",
                "severity": "HIGH",
                "confidence": 85.0,
                "reputation_score": 70.0,
                "correlation_strength": 60.0,
                "ml_anomaly_score": 40.0,
                "last_reported": old_ts,
                "use_stored_timestamps": False,
            },
            headers=p1_analyst_headers,
        )
        assert resp_old.status_code == 200
        old_res = resp_old.json()
        assert old_res["recency_factor"] == pytest.approx(24.66, abs=0.5)
        expected_k = 0.7 * 0.60 + 0.3 * 0.40
        expected_s = 0.6 * 0.80 + 0.4 * 0.70
        expected_score = 100.0 * (
            0.25 * expected_s
            + 0.20 * 0.85
            + 0.15 * 0.95
            + 0.15 * (old_res["recency_factor"] / 100.0)
            + 0.25 * expected_k
        )
        assert old_res["final_score"] == pytest.approx(expected_score, abs=0.05)

        # 4. Stored IOC timestamps automatically preserved when omitted and use_stored_timestamps=True
        iocs_col = get_collection("iocs")
        stored_ts = datetime.utcnow() - timedelta(days=40)
        await iocs_col.insert_one({
            "_id": "stored-ts-ioc",
            "value": "stored-age.example.org",
            "canonical_value": "stored-age.example.org",
            "ioc_type": "domain",
            "source": "AlienVault OTX",
            "confidence": 80.0,
            "severity": "HIGH",
            "enrichment": {"reputation_score": 75.0, "last_reported": stored_ts},
            "created_at": stored_ts,
            "updated_at": datetime.utcnow(),
        })
        resp_stored = await client.post(
            "/api/v1/scoring/calculate",
            json={
                "value": "stored-age.example.org",
                "ioc_type": "domain",
                "source": "AlienVault OTX",
                "severity": "HIGH",
                "confidence": 80.0,
                "reputation_score": 75.0,
            },
            headers=p1_analyst_headers,
        )
        assert resp_stored.status_code == 200
        assert resp_stored.json()["recency_factor"] == pytest.approx(13.53, abs=0.5)

        # 5. Invalid timestamp rejected cleanly with 422
        resp_bad_ts = await client.post(
            "/api/v1/scoring/calculate",
            json={"value": "194.26.29.112", "last_reported": "not-a-timestamp"},
            headers=p1_analyst_headers,
        )
        assert resp_bad_ts.status_code == 422


@pytest.mark.asyncio
async def test_p2_otx_zero_pulses_never_fabricates_70_50_and_preserves_verified_values(p1_analyst_headers):
    """OTX returning 0 pulses never produces artificial confidence=70 or reputation=50, while preserving verified state."""
    otx = OTXService(api_key="mock_otx_zero_pulse_key")
    mock_zero_resp = MagicMock()
    mock_zero_resp.status_code = 200
    mock_zero_resp.json.return_value = {
        "pulse_info": {"count": 0, "pulses": []},
        "country_code": None,
    }

    with patch("httpx.AsyncClient.get", return_value=mock_zero_resp):
        q_res = await otx.query_indicator("clean-domain.example.org", "domain")
        assert q_res is not None
        assert q_res["confidence"] is None
        assert q_res["reputation_score"] is None
        assert q_res["severity"] is None
        assert q_res["malware_families"] == []
        assert q_res["tags"] == []
        assert q_res["pulse_count"] == 0
        assert q_res["threat_category"] == "Unspecified Activity"

    # End-to-end /iocs/enrich when OTX returns 0 pulses and other providers return None
    with patch("app.services.enrichment.abuse_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.vt_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.otx_collector.query_indicator", AsyncMock(return_value=q_res)), \
         patch("app.services.cti.registry.cti_registry.feodotracker.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.urlhaus.query_indicator", AsyncMock(return_value=None)):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            r_new = await client.post(
                "/api/v1/iocs/enrich",
                json={"value": "clean-domain.example.org", "ioc_type": "domain", "source": "Analyst On-Demand"},
                headers=p1_analyst_headers,
            )
            assert r_new.status_code == 200
            body_new = r_new.json()
            assert body_new["confidence"] is None
            assert body_new["enrichment"]["reputation_score"] is None

            r_lookup = await client.get("/api/v1/iocs/lookup?value=clean-domain.example.org", headers=p1_analyst_headers)
            assert r_lookup.status_code == 200
            lk = r_lookup.json()
            assert lk["confidence"] is None
            assert lk["reputation_score"] is None
            assert lk["metric_availability"]["confidence"] is False
            assert lk["metric_availability"]["reputation"] is False

            # Now test existing verified IOC keeps verified confidence/reputation across zero-pulse OTX refresh
            iocs_col = get_collection("iocs")
            now = datetime.utcnow()
            await iocs_col.insert_one({
                "_id": "verified-keep-ioc",
                "value": "verified-existing.example.org",
                "canonical_value": "verified-existing.example.org",
                "ioc_type": "domain",
                "source": "VirusTotal",
                "sources": ["VirusTotal"],
                "confidence": 88.0,
                "raw_severity": "HIGH",
                "severity": "HIGH",
                "enrichment": {
                    "reputation_score": 84.0,
                    "threat_category": "Malware C2",
                    "malware_families": ["CobaltStrike"],
                    "data_origin": "live_api",
                    "last_reported": now,
                },
                "data_origin": "live_api",
                "is_simulated": False,
                "created_at": now,
                "updated_at": now,
            })

            r_existing = await client.post(
                "/api/v1/iocs/enrich",
                json={
                    "value": "verified-existing.example.org",
                    "ioc_type": "domain",
                    "source": "Analyst On-Demand",
                    "force_refresh": True,
                },
                headers=p1_analyst_headers,
            )
            assert r_existing.status_code == 200
            body_ex = r_existing.json()
            assert body_ex["confidence"] == 88.0
            assert body_ex["enrichment"]["reputation_score"] == 84.0
            assert body_ex["enrichment"]["threat_category"] == "Malware C2"


def test_p2_risk_explanation_rounding_consistent():
    """Confidence, reputation, correlation, and ML percentages in explanations are consistently rounded to 1 decimal."""
    now = datetime.utcnow()
    ioc = normalize_raw_indicator({
        "value": "198.51.100.77",
        "ioc_type": "ip",
        "source": "VirusTotal",
        "confidence": 66.6666667,
        "severity": "HIGH",
        "reputation_score": 33.3333333,
        "last_reported": now.isoformat() + "Z",
    })
    risk = calculate_risk_score(ioc, correlation_strength=12.3456, ml_anomaly_score=45.6789)
    joined = " | ".join(risk.explanation)
    assert "66.7%" in joined
    assert "66.6666667%" not in joined
    assert "33.3% reputation." in joined
    assert "12.3%" in joined
    assert "45.7%" in joined


@pytest.mark.asyncio
async def test_p4_database_mirror_dirty_recovery_and_storage_health(p1_analyst_headers):
    """Failed JSON mirror writes mark collection dirty while preserving SQLite commit, and recover cleanly on sync/close."""
    from app.database import db_manager, ResilientCollection

    col = ResilientCollection("mirror_recovery_test")
    with patch("app.database.os.replace", side_effect=PermissionError("simulated transient lock")):
        await col.insert_one({"_id": "m-1", "value": "198.51.100.88"})

    assert col._mirror_dirty is True
    assert col._last_mirror_error is not None

    # Register in manager and confirm storage health surfaces dirty state
    db_manager._collections["mirror_recovery_test"] = col
    try:
        health_dirty = db_manager.get_storage_health()
        assert health_dirty["sqlite_json_jointly_atomic"] is False
        assert "mirror_recovery_test" in health_dirty["mirror_dirty_collections"]

        # Subsequent sync recovers cleanly
        assert col.sync_json_mirror() is True
        assert col._mirror_dirty is False
        assert col._last_mirror_error is None
        health_clean = db_manager.get_storage_health()
        assert "mirror_recovery_test" not in health_clean["mirror_dirty_collections"]
    finally:
        db_manager._collections.pop("mirror_recovery_test", None)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get("/api/v1/settings/status", headers=p1_analyst_headers)
        assert resp.status_code == 200
        body = resp.json()
        assert "storage_health" in body
        assert body["storage_health"]["sqlite_json_jointly_atomic"] is False
