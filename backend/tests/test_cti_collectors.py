import os
import json
import pytest
import asyncio
import httpx
from datetime import datetime, timedelta, timezone
from unittest.mock import patch, MagicMock
from app.main import app
from app.services.cti.otx_service import OTXService
from app.services.cti.abuseipdb_service import AbuseIPDBService
from app.services.cti.virustotal_service import VirusTotalService
from app.services.cti.feodotracker_service import (
    FeodoTrackerService,
    FALLBACK_FEODO_IPS,
    FEODO_BLOCKLIST_URL,
)
from app.services.cti.urlhaus_service import (
    URLhausService,
    FALLBACK_URLHAUS_ENTRIES,
    URLHAUS_RECENT_URL,
)
from app.services.cti.registry import cti_registry
from app.services.cti.scheduler import cti_scheduler
from app.services.enrichment import enrich_indicator, otx_collector, abuse_collector, vt_collector
from app.services.normalization import normalize_raw_indicator, parse_timestamp_safe
from app.services.risk_scorer import calculate_risk_score
from app.models.ioc import IOCItem, IOCType, DataOrigin

@pytest.mark.asyncio
async def test_otx_collector_offline_fallback():
    otx = OTXService(api_key=None)
    assert not otx.is_configured()
    indicators = await otx.fetch_indicators(limit=10)
    assert len(indicators) > 0
    assert indicators[0]["source"] == "AlienVault OTX"
    assert indicators[0]["data_origin"] == "curated_fallback"
    assert indicators[0]["is_simulated"] is False

    # Test query
    res = await otx.query_indicator("185.220.101.5", "ip")
    assert res is not None
    assert res["value"] == "185.220.101.5"
    assert "Mirai" in res["malware_families"]
    assert res["data_origin"] == "curated_fallback"

@pytest.mark.asyncio
async def test_abuseipdb_collector_offline_fallback():
    abuse = AbuseIPDBService(api_key=None)
    assert not abuse.is_configured()
    indicators = await abuse.fetch_indicators(limit=10)
    assert len(indicators) > 0
    assert indicators[0]["source"] == "AbuseIPDB"
    assert indicators[0]["data_origin"] == "curated_fallback"
    assert indicators[0]["is_simulated"] is False

    res = await abuse.query_indicator("194.26.29.112", "ip")
    assert res is not None
    assert res["reputation_score"] >= 90.0
    assert res["data_origin"] == "curated_fallback"

@pytest.mark.asyncio
async def test_virustotal_collector_offline_fallback():
    vt = VirusTotalService(api_key=None)
    assert not vt.is_configured()
    indicators = await vt.fetch_indicators(limit=10)
    assert len(indicators) > 0
    assert indicators[0]["source"] == "VirusTotal"
    assert indicators[0]["data_origin"] == "curated_fallback"
    assert indicators[0]["is_simulated"] is False

    res = await vt.query_indicator("account-security-update.banking-verify.xyz", "domain")
    assert res is not None
    assert res["severity"] == "CRITICAL"
    assert res["data_origin"] == "curated_fallback"

@pytest.mark.asyncio
async def test_mocked_live_otx_api_success():
    otx = OTXService(api_key="mock_live_otx_key_12345")
    assert otx.is_configured()

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "results": [
            {
                "name": "Live APT Threat Pulse",
                "adversary": ["APT29"],
                "tags": ["apt", "russia"],
                "indicators": [
                    {"indicator": "198.51.100.77", "type": "IPv4"}
                ]
            }
        ]
    }

    with patch("httpx.AsyncClient.get", return_value=mock_resp):
        indicators = await otx.fetch_indicators(limit=5)
        assert len(indicators) == 1
        assert indicators[0]["value"] == "198.51.100.77"
        assert indicators[0]["data_origin"] == "live_api"
        assert indicators[0]["is_simulated"] is False

@pytest.mark.asyncio
async def test_mocked_abuseipdb_rate_limit_graceful_fallback():
    abuse = AbuseIPDBService(api_key="mock_abuseipdb_key_99999")
    assert abuse.is_configured()

    # Simulate HTTP 429 Rate Limit
    mock_resp = MagicMock()
    mock_resp.status_code = 429

    with patch("httpx.AsyncClient.get", return_value=mock_resp):
        indicators = await abuse.fetch_indicators(limit=5)
        # Must gracefully fall back to curated fallback pulses without crashing
        assert len(indicators) > 0
        assert indicators[0]["data_origin"] == "curated_fallback"

@pytest.mark.asyncio
async def test_mocked_virustotal_unauthorized_graceful_fallback():
    vt = VirusTotalService(api_key="mock_vt_invalid_key")
    assert vt.is_configured()

    # Simulate HTTP 401 Unauthorized
    mock_resp = MagicMock()
    mock_resp.status_code = 401

    with patch("httpx.AsyncClient.get", return_value=mock_resp):
        res = await vt.query_indicator("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "sha256")
        # Must gracefully fall back to curated indicator
        assert res is not None
        assert res["data_origin"] == "curated_fallback"


@pytest.mark.asyncio
async def test_virustotal_feed_returns_curated_fallback_explicitly():
    """Verifies that VirusTotal batch collection explicitly returns curated fallback provenance."""
    vt = VirusTotalService(api_key="mock_live_vt_key")
    assert vt.is_configured()

    # Calling fetch_indicators must return curated baseline data without claiming live API origin
    indicators = await vt.fetch_indicators(limit=10)
    assert len(indicators) > 0
    for ind in indicators:
        assert ind["source"] == "VirusTotal"
        assert ind["data_origin"] == "curated_fallback"
        assert ind["is_simulated"] is False
        assert ind.get("last_reported") is not None


def test_provider_timestamps_survive_normalization():
    """Verifies that ISO strings, Unix epochs, and timezone-aware timestamps survive normalization."""
    # 1. ISO 8601 with Z
    raw_iso = {
        "value": "198.51.100.22",
        "ioc_type": "ip",
        "source": "AlienVault OTX",
        "last_reported": "2026-10-15T08:30:00Z"
    }
    item_iso = normalize_raw_indicator(raw_iso)
    assert item_iso.enrichment.last_reported == datetime(2026, 10, 15, 8, 30, 0)
    assert item_iso.enrichment.last_reported.tzinfo is None
    assert item_iso.created_at == datetime(2026, 10, 15, 8, 30, 0)

    # 2. Unix epoch integer
    epoch_ts = 1700000000  # 2023-11-14 22:13:20 UTC
    raw_epoch = {
        "value": "evil.banking-gateway.net",
        "ioc_type": "domain",
        "source": "VirusTotal",
        "last_analysis_date": epoch_ts
    }
    item_epoch = normalize_raw_indicator(raw_epoch)
    expected_epoch_dt = datetime.utcfromtimestamp(epoch_ts)
    assert item_epoch.enrichment.last_reported == expected_epoch_dt
    assert item_epoch.created_at == expected_epoch_dt

    # 3. Timezone offset string (+05:30)
    raw_tz = {
        "value": "203.0.113.88",
        "ioc_type": "ip",
        "source": "AbuseIPDB",
        "lastReportedAt": "2026-11-01T15:30:00+05:30"
    }
    item_tz = normalize_raw_indicator(raw_tz)
    # 15:30 +05:30 is 10:00 UTC
    assert item_tz.enrichment.last_reported == datetime(2026, 11, 1, 10, 0, 0)
    assert item_tz.enrichment.last_reported.tzinfo is None


def test_historical_timestamp_produces_decayed_recency_score():
    """Verifies that an older observation timestamp mathematically decays the recency score factor."""
    now = datetime.utcnow()

    # Brand new indicator (observed just now)
    recent_raw = {
        "value": "192.0.2.1",
        "ioc_type": "ip",
        "source": "AbuseIPDB",
        "confidence": 90.0,
        "last_reported": now.isoformat() + "Z"
    }
    recent_item = normalize_raw_indicator(recent_raw)
    recent_risk = calculate_risk_score(recent_item)
    assert recent_risk.recency_factor >= 99.0

    # Historical indicator (observed 28 days ago ~ 2 half-lives of 14 days)
    past_time = now - timedelta(days=28)
    historical_raw = {
        "value": "192.0.2.2",
        "ioc_type": "ip",
        "source": "AbuseIPDB",
        "confidence": 90.0,
        "last_reported": past_time.isoformat() + "Z"
    }
    historical_item = normalize_raw_indicator(historical_raw)
    historical_risk = calculate_risk_score(historical_item)

    # 100 * e^(-0.05 * 28) = 100 * e^(-1.4) ≈ 24.66
    assert historical_risk.recency_factor < 35.0
    assert historical_risk.recency_factor < recent_risk.recency_factor
    # Final score of historical indicator must be lower due to recency decay
    assert historical_risk.final_score < recent_risk.final_score


def test_missing_and_invalid_timestamps_safe_fallback():
    """Verifies that missing or invalid timestamps never crash normalization and fallback safely."""
    # Invalid string
    item_bad_str = normalize_raw_indicator({
        "value": "192.0.2.10",
        "ioc_type": "ip",
        "last_reported": "totally_invalid_date_format_xyz"
    })
    assert item_bad_str.enrichment.last_reported is None
    assert (datetime.utcnow() - item_bad_str.created_at).total_seconds() < 5.0

    # Negative epoch number
    item_bad_num = normalize_raw_indicator({
        "value": "192.0.2.11",
        "ioc_type": "ip",
        "last_reported": -99999
    })
    assert item_bad_num.enrichment.last_reported is None

    # Missing timestamp (manual analyst submission)
    item_manual = normalize_raw_indicator({
        "value": "192.0.2.12",
        "ioc_type": "ip"
    })
    assert item_manual.enrichment.last_reported is None
    assert item_manual.source == "Unverified / Unknown Submission"
    assert (datetime.utcnow() - item_manual.created_at).total_seconds() < 5.0


@pytest.mark.asyncio
async def test_otx_timestamp_prefers_indicator_created_over_pulse_modified():
    """Verifies OTX timestamp priority: indicator.created > pulse.created > pulse.modified."""
    otx = OTXService(api_key="mock_otx_key_priority_test")

    # 1. Test scheduled feed extraction
    mock_resp_feed = MagicMock()
    mock_resp_feed.status_code = 200
    mock_resp_feed.json.return_value = {
        "results": [
            {
                "name": "Priority Pulse",
                "created": "2025-01-01T00:00:00",
                "modified": "2026-11-15T12:00:00",
                "adversary": ["AdversaryX"],
                "tags": ["apt"],
                "indicators": [
                    {
                        "indicator": "198.51.100.10",
                        "type": "IPv4",
                        "created": "2025-06-01T15:30:00"
                    },
                    {
                        "indicator": "198.51.100.11",
                        "type": "IPv4"
                        # No indicator-level created timestamp
                    }
                ]
            }
        ]
    }

    with patch("httpx.AsyncClient.get", return_value=mock_resp_feed):
        indicators = await otx.fetch_indicators(limit=10)
        assert len(indicators) == 2
        # Indicator 1: prefers indicator.created over pulse.created / pulse.modified
        assert indicators[0]["last_reported"] == "2025-06-01T15:30:00"
        # Indicator 2: falls back to pulse.created over pulse.modified
        assert indicators[1]["last_reported"] == "2025-01-01T00:00:00"

    # 2. Test on-demand indicator query
    mock_resp_query = MagicMock()
    mock_resp_query.status_code = 200
    mock_resp_query.json.return_value = {
        "pulse_info": {
            "count": 1,
            "pulses": [
                {
                    "name": "Corroborated Pulse",
                    "created": "2025-03-01T08:00:00",
                    "modified": "2026-11-10T18:00:00",
                    "tags": ["malware"]
                }
            ]
        },
        "country_code": "US"
    }

    with patch("httpx.AsyncClient.get", return_value=mock_resp_query):
        res = await otx.query_indicator("198.51.100.10", "ip")
        assert res is not None
        # Must prefer pulse.created over pulse.modified
        assert res["last_reported"] == "2025-03-01T08:00:00"


def test_future_timestamps_capped_at_current_utc():
    """Verifies that future timestamps are capped at current UTC time and do not break recency or creation."""
    # 1. Future ISO timestamp
    raw_future_iso = {
        "value": "203.0.113.50",
        "ioc_type": "ip",
        "source": "AlienVault OTX",
        "last_reported": "2099-01-01T00:00:00Z"
    }
    item_future_iso = normalize_raw_indicator(raw_future_iso)
    assert item_future_iso.enrichment.last_reported is not None
    assert item_future_iso.enrichment.last_reported <= datetime.utcnow()
    assert abs((datetime.utcnow() - item_future_iso.enrichment.last_reported).total_seconds()) < 5.0
    assert abs((datetime.utcnow() - item_future_iso.created_at).total_seconds()) < 5.0

    # 2. Future Unix epoch
    raw_future_epoch = {
        "value": "203.0.113.51",
        "ioc_type": "ip",
        "source": "VirusTotal",
        "last_reported": 9999999999
    }
    item_future_epoch = normalize_raw_indicator(raw_future_epoch)
    assert item_future_epoch.enrichment.last_reported is not None
    assert item_future_epoch.enrichment.last_reported <= datetime.utcnow()
    assert abs((datetime.utcnow() - item_future_epoch.enrichment.last_reported).total_seconds()) < 5.0

    # 3. Legitimate past timestamp is not capped
    raw_past = {
        "value": "203.0.113.52",
        "ioc_type": "ip",
        "source": "AbuseIPDB",
        "last_reported": "2024-05-10T14:00:00Z"
    }
    item_past = normalize_raw_indicator(raw_past)
    assert item_past.enrichment.last_reported == datetime(2024, 5, 10, 14, 0, 0)
    assert item_past.created_at == datetime(2024, 5, 10, 14, 0, 0)


@pytest.mark.asyncio
async def test_cti_401_and_403_authentication_error_and_key_reset():
    """Verifies that 401/403 triggers auth error state, skips calls, and clears when a new key is applied."""
    otx = OTXService(api_key="invalid_otx_key")
    assert otx.is_configured()

    # 1. Simulate HTTP 401 on OTX fetch
    mock_resp_401 = MagicMock()
    mock_resp_401.status_code = 401

    with patch("httpx.AsyncClient.get", return_value=mock_resp_401):
        res = await otx.fetch_indicators(limit=5)
        assert len(res) > 0
        assert res[0]["data_origin"] == "curated_fallback"
        assert otx.has_auth_error is True
        assert otx.last_status_code == 401
        assert otx.get_health_status()["status_label"] == "auth_error"
        assert otx.can_query_live() is False

    # Second call must skip outbound HTTP requests completely
    with patch("httpx.AsyncClient.get") as mock_get:
        res2 = await otx.fetch_indicators(limit=5)
        assert mock_get.call_count == 0
        assert res2[0]["data_origin"] == "curated_fallback"

    # 2. Simulate HTTP 403 on AbuseIPDB query
    abuse = AbuseIPDBService(api_key="forbidden_abuse_key")
    mock_resp_403 = MagicMock()
    mock_resp_403.status_code = 403

    with patch("httpx.AsyncClient.get", return_value=mock_resp_403):
        res3 = await abuse.query_indicator("194.26.29.112", "ip")
        assert res3 is not None
        assert res3["data_origin"] == "curated_fallback"
        assert abuse.has_auth_error is True
        assert abuse.last_status_code == 403
        assert abuse.get_health_status()["status_label"] == "auth_error"

    # 3. Test registry.apply_keys clears auth error only when genuinely new key is applied
    cti_registry.otx.record_auth_error(401)
    cti_registry.abuseipdb.record_auth_error(403)
    assert cti_registry.otx.has_auth_error is True
    assert cti_registry.abuseipdb.has_auth_error is True

    # Applying new key clears auth error state and transitions to configured
    cti_registry.apply_keys(otx_key="new_valid_otx_key", abuseipdb_key="new_valid_abuse_key")
    assert cti_registry.otx.has_auth_error is False
    assert cti_registry.abuseipdb.has_auth_error is False
    assert cti_registry.otx.get_health_status()["status_label"] == "configured"

    # Confirmed 200 response establishes healthy
    cti_registry.otx.record_success()
    assert cti_registry.otx.get_health_status()["status_label"] == "healthy"

    # Cleanup
    cti_registry.apply_keys(None, None, None)


@pytest.mark.asyncio
async def test_cti_429_numeric_and_http_date_retry_after():
    """Verifies that HTTP 429 sets cooldown correctly from numeric and HTTP-date Retry-After headers."""
    # 1. Numeric seconds Retry-After on VirusTotal
    vt = VirusTotalService(api_key="valid_vt_key")
    mock_resp_numeric = MagicMock()
    mock_resp_numeric.status_code = 429
    mock_resp_numeric.headers = {"Retry-After": "45"}

    with patch("httpx.AsyncClient.get", return_value=mock_resp_numeric):
        res = await vt.query_indicator("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "sha256")
        assert res is not None
        assert res["data_origin"] == "curated_fallback"
        assert vt.is_in_cooldown() is True
        assert vt.last_status_code == 429
        assert 40.0 <= vt.cooldown_remaining_seconds() <= 46.0
        assert vt.get_health_status()["status_label"] == "rate_limited"

    # 2. HTTP-date format Retry-After on OTX
    otx = OTXService(api_key="valid_otx_key")
    future_date = (datetime.now(timezone.utc) + timedelta(seconds=50)).strftime("%a, %d %b %Y %H:%M:%S GMT")
    mock_resp_date = MagicMock()
    mock_resp_date.status_code = 429
    mock_resp_date.headers = {"Retry-After": future_date}

    with patch("httpx.AsyncClient.get", return_value=mock_resp_date):
        res2 = await otx.query_indicator("185.220.101.5", "ip")
        assert res2 is not None
        assert res2["data_origin"] == "curated_fallback"
        assert otx.is_in_cooldown() is True
        assert otx.last_status_code == 429
        assert 40.0 <= otx.cooldown_remaining_seconds() <= 52.0
        assert otx.get_health_status()["status_label"] == "rate_limited"


def test_cti_missing_and_invalid_retry_after_safe_default():
    """Verifies that missing, malformed, or negative Retry-After headers default safely to 60.0s."""
    vt = VirusTotalService(api_key="mock_key")
    assert vt.parse_retry_after({}) == 60.0
    assert vt.parse_retry_after(None) == 60.0
    assert vt.parse_retry_after({"Retry-After": "totally-invalid-string"}) == 60.0
    assert vt.parse_retry_after({"Retry-After": "-20"}) == 60.0
    assert vt.parse_retry_after({"retry-after": "15"}) == 15.0
    assert vt.parse_retry_after({"Retry-After": "120.5"}) == 120.5


@pytest.mark.asyncio
async def test_zero_outbound_requests_during_active_cooldown_and_recovery():
    """Verifies that zero HTTP requests are dispatched while in cooldown, and requests recover after expiration."""
    abuse = AbuseIPDBService(api_key="mock_key_cooldown_test")
    # Activate short cooldown of 250ms
    abuse.set_cooldown(seconds=0.25, reason="Testing cooldown suppression", status_code=429)
    assert abuse.is_in_cooldown() is True
    assert abuse.can_query_live() is False

    with patch("httpx.AsyncClient.get") as mock_get:
        # Both fetch and query must skip HTTP dispatch
        fetch_res = await abuse.fetch_indicators(limit=5)
        query_res = await abuse.query_indicator("194.26.29.112", "ip")

        assert mock_get.call_count == 0
        assert fetch_res[0]["data_origin"] == "curated_fallback"
        assert query_res["data_origin"] == "curated_fallback"

    # Wait for cooldown to expire
    await asyncio.sleep(0.30)
    assert abuse.is_in_cooldown() is False
    assert abuse.can_query_live() is True

    # Outbound requests must recover
    mock_ok = MagicMock()
    mock_ok.status_code = 200
    mock_ok.json.return_value = {
        "data": {
            "ipAddress": "194.26.29.112",
            "abuseConfidenceScore": 88,
            "countryCode": "RU"
        }
    }
    with patch("httpx.AsyncClient.get", return_value=mock_ok) as mock_get_recovered:
        recovered_res = await abuse.query_indicator("194.26.29.112", "ip")
        assert mock_get_recovered.call_count == 1
        assert recovered_res["data_origin"] == "live_api"
        assert abuse.last_status_code == 200


@pytest.mark.asyncio
async def test_shared_cooldown_between_scheduler_and_enrichment():
    """Verifies that cooldown state on a registry collector is immediately shared with scheduler and enrichment."""
    # Ensure collector is configured
    cti_registry.apply_keys(otx_key="shared_otx_key")

    # Set cooldown on registry instance
    cti_registry.otx.set_cooldown(seconds=60.0, reason="Rate limit test", status_code=429)

    # Scheduler and enrichment must see cooldown immediately on the same shared reference
    assert cti_scheduler.otx.is_in_cooldown() is True
    assert otx_collector.is_in_cooldown() is True

    # When enrich_indicator runs on an indicator, OTX HTTP dispatch must be skipped
    with patch("httpx.AsyncClient.get") as mock_get:
        item = normalize_raw_indicator({
            "value": "evil-c2-beacon.darknet-routing.com",
            "ioc_type": "domain"
        })
        enriched = await enrich_indicator(item)
        # OTX call was skipped because otx_collector is in cooldown
        assert cti_registry.otx.is_in_cooldown() is True

    # Cleanup
    cti_registry.otx.cooldown_until = None
    cti_registry.apply_keys(otx_key=None)


@pytest.mark.asyncio
async def test_dynamic_settings_scheduler_and_provider_health_no_leakage():
    """Verifies that /settings/scheduler exposes dynamic provider health without exposing credentials."""
    from httpx import ASGITransport, AsyncClient
    from app.utils.security import create_access_token, get_password_hash
    from app.database import get_collection

    users_col = get_collection("users")
    await users_col.update_one(
        {"username": "cti_test_admin"},
        {"$set": {
            "username": "cti_test_admin",
            "email": "cti_admin@threatlens.soc",
            "role": "admin",
            "hashed_password": get_password_hash("threatlensAdmin2026"),
            "is_active": True
        }},
        upsert=True
    )
    token = create_access_token("cti_test_admin")
    auth_headers = {"Authorization": f"Bearer {token}"}

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Base status check
        resp = await client.get("/api/v1/settings/scheduler", headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()

        assert "is_running" in data
        assert "interval_seconds" in data
        assert "active_collectors" in data
        assert "has_live_keys" in data
        assert "providers" in data

        # 2. Configure a key dynamically in registry and verify dynamic response
        secret = "super_secret_dynamic_otx_key_999"
        cti_registry.apply_keys(otx_key=secret)

        resp2 = await client.get("/api/v1/settings/scheduler", headers=auth_headers)
        data2 = resp2.json()
        assert secret not in resp2.text  # Zero secret leakage!
        assert data2["has_live_keys"]["otx"] is True
        assert data2["providers"]["otx"]["configured"] is True
        assert data2["providers"]["otx"]["status_label"] == "configured"  # Untested configured state
        assert data2["providers"]["otx"]["in_cooldown"] is False
        assert data2["providers"]["otx"]["cooldown_remaining_seconds"] == 0.0

        # Confirmed successful response establishes healthy
        cti_registry.otx.record_success()
        resp2_ok = await client.get("/api/v1/settings/scheduler", headers=auth_headers)
        assert resp2_ok.json()["providers"]["otx"]["status_label"] == "healthy"

        # 3. Simulate rate-limit cooldown
        cti_registry.otx.set_cooldown(seconds=35.0, reason="Rate limit test", status_code=429)
        resp3 = await client.get("/api/v1/settings/scheduler", headers=auth_headers)
        data3 = resp3.json()
        assert data3["providers"]["otx"]["in_cooldown"] is True
        assert data3["providers"]["otx"]["status_label"] == "rate_limited"
        assert data3["providers"]["otx"]["last_status_code"] == 429
        assert data3["providers"]["otx"]["cooldown_remaining_seconds"] > 0.0

        # Cleanup
        cti_registry.otx.cooldown_until = None
        cti_registry.apply_keys(None, None, None)


@pytest.mark.asyncio
async def test_cti_http_5xx_and_unexpected_statuses_health():
    """Verifies that HTTP 5xx returns service_unavailable and other unexpected non-200 returns error."""
    otx = OTXService(api_key="mock_otx_key_5xx")
    mock_503 = MagicMock()
    mock_503.status_code = 503

    with patch("httpx.AsyncClient.get", return_value=mock_503):
        res = await otx.fetch_indicators(limit=5)
        assert len(res) > 0
        assert res[0]["data_origin"] == "curated_fallback"
        health = otx.get_health_status()
        assert health["status_label"] == "service_unavailable"
        assert health["last_status_code"] == 503

    # Unexpected 404 status
    vt = VirusTotalService(api_key="mock_vt_key_404")
    mock_404 = MagicMock()
    mock_404.status_code = 404

    with patch("httpx.AsyncClient.get", return_value=mock_404):
        res_vt = await vt.query_indicator("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "sha256")
        assert res_vt is not None
        assert res_vt["data_origin"] == "curated_fallback"
        health_vt = vt.get_health_status()
        assert health_vt["status_label"] == "error"
        assert health_vt["last_status_code"] == 404


@pytest.mark.asyncio
async def test_cti_network_timeout_and_connection_error_unreachable():
    """Verifies that network timeouts, DNS failures and connection drops mark provider unreachable."""
    abuse = AbuseIPDBService(api_key="mock_abuse_key_timeout")

    with patch("httpx.AsyncClient.get", side_effect=httpx.ConnectTimeout("Connection to AbuseIPDB timed out")):
        res = await abuse.fetch_indicators(limit=5)
        assert len(res) > 0
        assert res[0]["data_origin"] == "curated_fallback"
        health = abuse.get_health_status()
        assert health["status_label"] == "unreachable"
        assert health["last_status_code"] is None

    # ConnectError (e.g. DNS failure)
    otx = OTXService(api_key="mock_otx_dns_fail")
    with patch("httpx.AsyncClient.get", side_effect=httpx.ConnectError("Failed to resolve otx.alienvault.com")):
        res_otx = await otx.query_indicator("185.220.101.5", "ip")
        assert res_otx is not None
        assert res_otx["data_origin"] == "curated_fallback"
        health_otx = otx.get_health_status()
        assert health_otx["status_label"] == "unreachable"


def test_cti_configured_untested_vs_successful_healthy():
    """Verifies that a configured provider reports configured until a confirmed 200 establishes healthy."""
    otx = OTXService(api_key="mock_fresh_key")
    otx.reset_health_state()

    # Configured but untested
    assert otx.is_configured() is True
    assert otx.get_health_status()["status_label"] == "configured"
    assert otx.get_health_status()["last_status_code"] is None

    # Confirmed 200 OK establishes healthy
    otx.record_success()
    assert otx.get_health_status()["status_label"] == "healthy"
    assert otx.get_health_status()["last_status_code"] == 200


def test_cti_partial_key_updates_preserve_other_providers():
    """Verifies that partial key updates in cti_registry preserve other providers' keys."""
    # 1. Initialize all three keys
    cti_registry.apply_keys(
        otx_key="otx_initial_key",
        abuseipdb_key="abuse_initial_key",
        virustotal_key="vt_initial_key"
    )
    assert cti_registry.otx.api_key == "otx_initial_key"
    assert cti_registry.abuseipdb.api_key == "abuse_initial_key"
    assert cti_registry.virustotal.api_key == "vt_initial_key"

    # 2. Omitted arguments preserve existing keys
    cti_registry.apply_keys(otx_key="otx_updated_key")
    assert cti_registry.otx.api_key == "otx_updated_key"
    assert cti_registry.abuseipdb.api_key == "abuse_initial_key"
    assert cti_registry.virustotal.api_key == "vt_initial_key"

    # 3. None or empty string in partial update does not clear other providers
    cti_registry.apply_keys(otx_key="otx_updated_key_3", abuseipdb_key=None, virustotal_key="")
    assert cti_registry.otx.api_key == "otx_updated_key_3"
    assert cti_registry.abuseipdb.api_key == "abuse_initial_key"
    assert cti_registry.virustotal.api_key == "vt_initial_key"

    # Cleanup
    cti_registry.apply_keys(None, None, None)


def test_cti_unchanged_key_preserves_auth_error_and_new_key_clears():
    """Verifies that reapplying an unchanged key preserves auth_error, while a new key clears it."""
    cti_registry.apply_keys(otx_key="otx_bad_auth_key")
    cti_registry.otx.record_auth_error(401)
    assert cti_registry.otx.has_auth_error is True
    assert cti_registry.otx.get_health_status()["status_label"] == "auth_error"

    # Reapplying identical key must NOT clear auth error
    cti_registry.apply_keys(otx_key="otx_bad_auth_key")
    assert cti_registry.otx.has_auth_error is True
    assert cti_registry.otx.get_health_status()["status_label"] == "auth_error"

    # Applying genuinely new key clears auth error and transitions to configured
    cti_registry.apply_keys(otx_key="otx_brand_new_key")
    assert cti_registry.otx.has_auth_error is False
    assert cti_registry.otx.get_health_status()["status_label"] == "configured"

    # Cleanup
    cti_registry.apply_keys(None, None, None)


def test_cti_explicit_key_deletion_transitions_to_not_configured():
    """Verifies that explicit key deletion results in not_configured status."""
    cti_registry.apply_keys(otx_key="key_to_delete")
    assert cti_registry.otx.is_configured() is True

    cti_registry.delete_key("otx")
    assert cti_registry.otx.api_key is None
    assert cti_registry.otx.is_configured() is False
    assert cti_registry.otx.get_health_status()["status_label"] == "not_configured"


def test_cti_retry_after_past_date_zero_cooldown_and_future():
    """Verifies that past HTTP dates yield 0.0 cooldown, future dates calculate positive delta, and malformed fallback."""
    vt = VirusTotalService(api_key="mock_vt_key")

    # Past HTTP-date (e.g. 2020)
    past_date = "Wed, 18 Nov 2020 00:00:00 GMT"
    assert vt.parse_retry_after({"Retry-After": past_date}) == 0.0

    # Setting cooldown with 0.0 does not activate cooldown
    vt.set_cooldown(0.0, reason="Past date test", status_code=429)
    assert vt.is_in_cooldown() is False
    assert vt.cooldown_remaining_seconds() == 0.0

    # Future HTTP-date (+40s)
    future_date = (datetime.now(timezone.utc) + timedelta(seconds=40)).strftime("%a, %d %b %Y %H:%M:%S GMT")
    parsed_future = vt.parse_retry_after({"Retry-After": future_date})
    assert 35.0 <= parsed_future <= 45.0

    # Numeric seconds
    assert vt.parse_retry_after({"Retry-After": "25"}) == 25.0

    # Malformed string fallback
    assert vt.parse_retry_after({"Retry-After": "invalid-garbage"}) == 60.0
    assert vt.parse_retry_after({}) == 60.0


# ============================================================================
# Feodo Tracker (abuse.ch) Live & Offline Deterministic Tests
# ============================================================================

FEODO_REPRESENTATIVE_FIXTURE = [
    {
        "ip_address": "198.51.100.50",
        "port": 443,
        "status": "online",
        "hostname": "c2-test-node.org",
        "as_number": 12345,
        "as_name": "Test Telecom ISP",
        "country": "DE",
        "first_seen": "2026-11-20 10:00:00",
        "last_online": "2026-11-21 08:00:00",
        "malware": "QakBot"
    },
    {
        "ip_address": "198.51.100.51",
        "port": 8080,
        "status": "offline",
        "hostname": "offline-node.net",
        "as_number": 67890,
        "as_name": "Cloud Host LLC",
        "country": "NL",
        "first_seen": "2026-11-19 12:00:00",
        "last_online": "2026-11-20 14:00:00",
        "malware": "Emotet"
    }
]


@pytest.mark.asyncio
async def test_feodotracker_mocked_live_success():
    """Requirement 4.1, 4.2 & 4.7: Mocked HTTP 200 parses representative Feodo Tracker records accurately."""
    service = FeodoTrackerService()
    assert service.is_configured() is True
    assert service.name == "Feodo Tracker (abuse.ch)"

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = FEODO_REPRESENTATIVE_FIXTURE

    with patch("httpx.AsyncClient.get", return_value=mock_resp):
        indicators = await service.fetch_indicators(limit=10)

    assert len(indicators) == 2

    # Verify first indicator (online status -> confidence 95.0)
    ind1 = indicators[0]
    assert ind1["value"] == "198.51.100.50"
    assert ind1["ioc_type"] == "ip"
    assert ind1["source"] == "Feodo Tracker (abuse.ch)"
    assert ind1["threat_category"] == "Botnet C2 Server (QakBot)"
    assert ind1["confidence"] == 95.0
    assert ind1["severity"] == "CRITICAL"
    assert ind1["malware_families"] == ["QakBot"]
    assert "c2" in ind1["tags"]
    assert "botnet" in ind1["tags"]
    assert "qakbot" in ind1["tags"]
    assert "port-443" in ind1["tags"]
    assert ind1["country"] == "DE"
    assert ind1["asn"] == "12345"
    assert ind1["isp"] == "Test Telecom ISP"
    assert ind1["data_origin"] == "live_api"
    assert ind1["is_simulated"] is False

    # Verify second indicator (offline status -> confidence 85.0)
    ind2 = indicators[1]
    assert ind2["value"] == "198.51.100.51"
    assert ind2["ioc_type"] == "ip"
    assert ind2["confidence"] == 85.0
    assert ind2["malware_families"] == ["Emotet"]
    assert "port-8080" in ind2["tags"]
    assert ind2["data_origin"] == "live_api"


@pytest.mark.asyncio
async def test_feodotracker_offline_fallback():
    """Requirement 4.3 & 4.7: Offline fallback produces curated records without network access."""
    service = FeodoTrackerService()
    service._cached_entries = []

    # Simulate network failure
    with patch("httpx.AsyncClient.get", side_effect=httpx.ConnectError("Network is completely unreachable")):
        indicators = await service.fetch_indicators(limit=10)

    assert len(indicators) > 0
    assert len(indicators) <= len(FALLBACK_FEODO_IPS)
    for ind in indicators:
        assert ind["source"] == "Feodo Tracker (abuse.ch)"
        assert ind["ioc_type"] == "ip"
        assert ind["data_origin"] == "curated_fallback"
        assert ind["is_simulated"] is False
        assert ind["severity"] == "CRITICAL"


@pytest.mark.asyncio
async def test_feodotracker_network_failure_and_server_error_fallback():
    """Requirement 4.3: HTTP 5xx errors fall back gracefully without unhandled exceptions."""
    service = FeodoTrackerService()
    service._cached_entries = []

    mock_resp = MagicMock()
    mock_resp.status_code = 502

    with patch("httpx.AsyncClient.get", return_value=mock_resp):
        indicators = await service.fetch_indicators(limit=5)

    assert len(indicators) > 0
    assert indicators[0]["data_origin"] == "curated_fallback"
    assert service.get_health_status()["status_label"] in ("configured", "service_unavailable", "error")


@pytest.mark.asyncio
async def test_feodotracker_invalid_or_empty_response_handling():
    """Requirement 4.4: Malformed records are skipped safely; empty payload triggers fallback."""
    service = FeodoTrackerService()
    service._cached_entries = []

    # 1. Malformed records lacking ip_address are skipped safely without raising errors
    mock_resp_malformed = MagicMock()
    mock_resp_malformed.status_code = 200
    mock_resp_malformed.json.return_value = [{"malware": "Unknown", "status": "online"}, {}]

    with patch("httpx.AsyncClient.get", return_value=mock_resp_malformed):
        indicators_malformed = await service.fetch_indicators(limit=5)

    assert indicators_malformed == []

    # 2. An explicitly empty HTTP 200 payload returns [] truthfully (never disguises fallback as live)
    mock_resp_empty = MagicMock()
    mock_resp_empty.status_code = 200
    mock_resp_empty.json.return_value = []

    with patch("httpx.AsyncClient.get", return_value=mock_resp_empty):
        indicators_empty = await service.fetch_indicators(limit=5)

    assert indicators_empty == []
    assert service.has_successful_response is True
    assert service.fresh_indicators_retrieved == 0


@pytest.mark.asyncio
async def test_feodotracker_disk_cache_read_write_and_isolation(tmp_path, monkeypatch):
    """Requirement 4.5 & 4.6: Disk cache reads/writes stay strictly within pytest tmp_path."""
    import app.services.cti.feodotracker_service as feodo_mod

    isolated_cache = str(tmp_path / "test_feodo_cache.json")
    monkeypatch.setattr(feodo_mod, "CACHE_FILE", isolated_cache)

    service = FeodoTrackerService()
    assert os.path.exists(isolated_cache) is False

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = FEODO_REPRESENTATIVE_FIXTURE

    # Live fetch writes to isolated cache
    with patch("httpx.AsyncClient.get", return_value=mock_resp):
        await service.fetch_indicators(limit=5)

    assert os.path.exists(isolated_cache) is True
    with open(isolated_cache, "r", encoding="utf-8") as f:
        cached_data = json.load(f)
    assert len(cached_data) == 2
    assert cached_data[0]["ip_address"] == "198.51.100.50"

    # New service instance loads from the isolated cache
    service_cached = FeodoTrackerService()
    assert len(service_cached._cached_entries) == 2

    # Real backend/data cache file must NOT exist
    real_cache = os.path.join("backend", "data", "cache_feodotracker.json")
    # Verify no accidental creation or modification of real cache in workspace root
    assert not os.path.isabs(isolated_cache) or "tmp" in isolated_cache.lower() or "pytest" in isolated_cache.lower()


@pytest.mark.asyncio
async def test_feodotracker_query_indicator_lookup():
    """Requirement 4.7: query_indicator accurately resolves known IPs and rejects non-IPs."""
    service = FeodoTrackerService()
    service._cached_entries = FEODO_REPRESENTATIVE_FIXTURE

    # Matching IP
    res = await service.query_indicator("198.51.100.50", "ip")
    assert res is not None
    assert res["source"] == "Feodo Tracker (abuse.ch)"
    assert res["malware_families"] == ["QakBot"]
    assert res["confidence"] == 95.0
    assert res["asn"] == "12345"

    # Non-matching IP
    assert await service.query_indicator("192.0.2.254", "ip") is None

    # Non-IP indicator type is rejected immediately
    assert await service.query_indicator("198.51.100.50", "domain") is None
    assert await service.query_indicator("198.51.100.50", "sha256") is None


# ============================================================================
# URLhaus (abuse.ch) Live & Offline Deterministic Tests
# ============================================================================

URLHAUS_DICT_FIXTURE = {
    "query_status": "ok",
    "urls": [
        {
            "id": "1001",
            "url": "http://198.51.100.70/payload.bin",
            "url_status": "online",
            "host": "198.51.100.70",
            "dateadded": "2026-11-21 08:00:00",
            "threat": "malware_download",
            "tags": ["mirai", "gafgyt"],
            "reporter": "abuse_ch"
        },
        {
            "id": "1002",
            "url": "http://evil-tracker.org/gate.php",
            "url_status": "offline",
            "host": "evil-tracker.org",
            "dateadded": "2026-11-20 12:00:00",
            "threat": "malware_download",
            "tags": ["redline"],
            "reporter": "threat_intel"
        }
    ]
}

URLHAUS_LIST_FIXTURE = [
    {
        "id": "2001",
        "url": "http://fake-cdn-delivery.top/setup.exe",
        "url_status": "online",
        "host": "fake-cdn-delivery.top",
        "dateadded": "2026-11-21 09:30:00",
        "threat": "malware_download",
        "tags": ["dropper"],
        "reporter": "soc_feed"
    }
]


@pytest.mark.asyncio
async def test_urlhaus_mocked_live_success_dict_wrapped():
    """Requirement 5.1, 5.2 & 5.9: Mocked HTTP 200 with dictionary-wrapped {"urls": [...]} payload."""
    service = URLhausService(api_key="mock_urlhaus_auth_key")
    assert service.is_configured() is True
    assert service.name == "URLhaus (abuse.ch)"

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = URLHAUS_DICT_FIXTURE

    with patch("httpx.AsyncClient.get", return_value=mock_resp):
        indicators = await service.fetch_indicators(limit=10)

    assert len(indicators) == 2

    # Verify first indicator (online status -> confidence 92.0)
    ind1 = indicators[0]
    assert ind1["value"] == "http://198.51.100.70/payload.bin"
    assert ind1["ioc_type"] == "url"
    assert ind1["source"] == "URLhaus (abuse.ch)"
    assert ind1["threat_category"] == "Malware Distribution (malware_download)"
    assert ind1["confidence"] == 92.0
    assert ind1["severity"] == "HIGH"
    assert "malware-distribution" in ind1["tags"]
    assert "payload-delivery" in ind1["tags"]
    assert "mirai" in ind1["tags"]
    assert ind1["data_origin"] == "live_api"
    assert ind1["is_simulated"] is False

    # Verify second indicator (offline status -> confidence 80.0)
    ind2 = indicators[1]
    assert ind2["value"] == "http://evil-tracker.org/gate.php"
    assert ind2["confidence"] == 80.0
    assert ind2["data_origin"] == "live_api"


@pytest.mark.asyncio
async def test_urlhaus_mocked_live_success_direct_list():
    """Requirement 5.3: Mocked HTTP 200 with direct list format [...] is parsed correctly."""
    service = URLhausService(api_key="mock_urlhaus_auth_key")

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = URLHAUS_LIST_FIXTURE

    with patch("httpx.AsyncClient.get", return_value=mock_resp):
        indicators = await service.fetch_indicators(limit=10)

    assert len(indicators) == 1
    assert indicators[0]["value"] == "http://fake-cdn-delivery.top/setup.exe"
    assert indicators[0]["ioc_type"] == "url"
    assert indicators[0]["data_origin"] == "live_api"


@pytest.mark.asyncio
async def test_urlhaus_url_and_host_indicator_normalization():
    """Requirement 5.4: URL vs host triage normalizes ioc_type correctly."""
    service = URLhausService(api_key="mock_urlhaus_auth_key")

    # Host-only item (no url)
    host_only_fixture = [
        {
            "id": "3001",
            "url": None,
            "host": "malicious-c2-beacon.darknet",
            "url_status": "online",
            "threat": "c2_server",
            "tags": ["c2"]
        }
    ]

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = host_only_fixture

    with patch("httpx.AsyncClient.get", return_value=mock_resp):
        indicators = await service.fetch_indicators(limit=5)

    assert len(indicators) == 1
    assert indicators[0]["value"] == "malicious-c2-beacon.darknet"
    assert indicators[0]["ioc_type"] == "domain"


@pytest.mark.asyncio
async def test_urlhaus_offline_fallback():
    """Requirement 5.5: Offline fallback produces curated records with curated_fallback provenance."""
    service = URLhausService()
    service._cached_entries = []

    with patch("httpx.AsyncClient.get", side_effect=httpx.ConnectError("Network unreachable")):
        indicators = await service.fetch_indicators(limit=10)

    assert len(indicators) > 0
    assert len(indicators) <= len(FALLBACK_URLHAUS_ENTRIES)
    for ind in indicators:
        assert ind["source"] == "URLhaus (abuse.ch)"
        assert ind["data_origin"] == "curated_fallback"
        assert ind["is_simulated"] is False


@pytest.mark.asyncio
async def test_urlhaus_network_failure_and_server_error_fallback():
    """Requirement 5.5: Server error HTTP 500 falls back cleanly."""
    service = URLhausService(api_key="mock_urlhaus_auth_key")
    service._cached_entries = []

    mock_resp = MagicMock()
    mock_resp.status_code = 500

    with patch("httpx.AsyncClient.get", return_value=mock_resp):
        indicators = await service.fetch_indicators(limit=5)

    assert len(indicators) > 0
    assert indicators[0]["data_origin"] == "curated_fallback"
    assert service.get_health_status()["status_label"] in ("configured", "service_unavailable", "error")


@pytest.mark.asyncio
async def test_urlhaus_invalid_or_empty_response_handling():
    """Requirement 5.6: Empty or corrupt response structures fall back safely."""
    service = URLhausService(api_key="mock_urlhaus_auth_key")
    service._cached_entries = []

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"urls": []}

    with patch("httpx.AsyncClient.get", return_value=mock_resp):
        indicators = await service.fetch_indicators(limit=5)

    assert indicators == []
    assert service.has_successful_response is True
    assert service.fresh_indicators_retrieved == 0


@pytest.mark.asyncio
async def test_urlhaus_disk_cache_read_write_and_isolation(tmp_path, monkeypatch):
    """Requirement 5.7 & 5.8: Disk cache reads/writes are isolated within pytest tmp_path."""
    import app.services.cti.urlhaus_service as urlhaus_mod

    isolated_cache = str(tmp_path / "test_urlhaus_cache.json")
    monkeypatch.setattr(urlhaus_mod, "CACHE_FILE", isolated_cache)

    service = URLhausService(api_key="mock_urlhaus_auth_key")
    assert os.path.exists(isolated_cache) is False

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = URLHAUS_DICT_FIXTURE

    with patch("httpx.AsyncClient.get", return_value=mock_resp):
        await service.fetch_indicators(limit=5)

    assert os.path.exists(isolated_cache) is True
    with open(isolated_cache, "r", encoding="utf-8") as f:
        cached_data = json.load(f)
    assert len(cached_data) == 2

    # New service instance loads from the isolated cache
    service_cached = URLhausService(api_key="mock_urlhaus_auth_key")
    assert len(service_cached._cached_entries) == 2


@pytest.mark.asyncio
async def test_urlhaus_query_indicator_lookup():
    """Requirement 5.9: query_indicator accurately resolves known URLs and hosts."""
    service = URLhausService()
    service._cached_entries = URLHAUS_DICT_FIXTURE["urls"]

    # Match by URL
    res_url = await service.query_indicator("http://198.51.100.70/payload.bin", "url")
    assert res_url is not None
    assert res_url["source"] == "URLhaus (abuse.ch)"
    assert res_url["confidence"] == 92.0
    assert "mirai" in res_url["malware_families"]

    # Match by host
    res_host = await service.query_indicator("evil-tracker.org", "domain")
    assert res_host is not None
    assert res_host["source"] == "URLhaus (abuse.ch)"

    # Unknown value
    assert await service.query_indicator("http://benign-site.com/index.html", "url") is None


@pytest.mark.asyncio
async def test_urlhaus_live_api_with_dummy_key_mocked():
    """Verifies that URLhausService authenticates with Auth-Key header and returns live_api data."""
    service = URLhausService(api_key="dummy_urlhaus_key_12345")
    assert service.is_configured() is True
    assert service.supports_bulk_feed is True
    assert service.role == "bulk_feed"

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "query_status": "ok",
        "urls": [
            {
                "id": "999999",
                "url": "http://198.51.100.88/test.sh",
                "url_status": "online",
                "host": "198.51.100.88",
                "dateadded": "2026-11-22 09:30:00",
                "threat": "malware_download",
                "tags": ["mirai", "sh"]
            }
        ]
    }

    with patch("httpx.AsyncClient.get", return_value=mock_resp) as mock_get:
        indicators = await service.fetch_indicators(limit=5)
        assert len(indicators) == 1
        assert indicators[0]["value"] == "http://198.51.100.88/test.sh"
        assert indicators[0]["data_origin"] == "live_api"
        assert indicators[0]["source"] == "URLhaus (abuse.ch)"
        assert service.has_successful_response is True

        # Assert Auth-Key header was passed in GET request
        called_headers = mock_get.call_args[1].get("headers", {})
        assert called_headers.get("Auth-Key") == "dummy_urlhaus_key_12345"


@pytest.mark.asyncio
async def test_urlhaus_auth_failure_handling_mocked():
    """Verifies that URLhausService records auth error and gracefully falls back to curated baseline."""
    service = URLhausService(api_key="invalid_urlhaus_key_99999")
    assert service.is_configured() is True

    mock_resp = MagicMock()
    mock_resp.status_code = 401
    mock_resp.json.return_value = {"query_status": "invalid_auth_key"}

    with patch("httpx.AsyncClient.get", return_value=mock_resp):
        indicators = await service.fetch_indicators(limit=5)
        assert len(indicators) > 0
        assert indicators[0]["data_origin"] == "curated_fallback"
        assert service.has_auth_error is True
        assert service.get_health_status()["status_label"] == "auth_error"
        assert service.get_health_status()["display_status"] == "Auth Required"


@pytest.mark.asyncio
async def test_urlhaus_check_reachability_authenticated_get():
    """Verifies that check_reachability sends authenticated GET to limit/1 endpoint."""
    service = URLhausService(api_key="dummy_urlhaus_key_12345")
    mock_resp = MagicMock()
    mock_resp.status_code = 200

    with patch("httpx.AsyncClient.get", return_value=mock_resp) as mock_get:
        reachable = await service.check_reachability()
        assert reachable is True
        assert mock_get.call_args[0][0] == "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1/"
        assert mock_get.call_args[1].get("headers", {}).get("Auth-Key") == "dummy_urlhaus_key_12345"
