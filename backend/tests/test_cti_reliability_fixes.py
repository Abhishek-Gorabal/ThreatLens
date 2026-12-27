"""
Deterministic mocked tests for all 11 CTI reliability fixes across:
- scheduler outcomes, reachability exception handling, secret sanitization, durable history
- DataOrigin cache provenance separation (live_api > cached_feed > curated_fallback > synthetic)
- empty HTTP 200 handling across OTX, AbuseIPDB, Feodo Tracker, URLhaus
- OTX IPv6, SHA-1, URL encoding, string adversary parsing
- AbuseIPDB usageType/malware_families separation, clean-IP severity, canonical IPv6 fallback
- VirusTotal URL (base64url) & SHA-1 lookup, bounded reputation score, clean malware_families
- URLhaus SHA-1 handling, cache vs fallback origin, enrichment live_api upgrade
- Feodo cache vs fallback origin & cache_only lookup metadata
- Vault get_configured_status() fallback consistency across all 4 keyed providers
- GET /api/v1/iocs/sync/history endpoint
"""

import base64
from datetime import datetime
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from app.api.auth import get_current_user
from app.config import settings
from app.database import ResilientCollection, get_collection
from app.main import app
from app.models.ioc import DataOrigin
from app.services.cti.abuseipdb_service import AbuseIPDBService
from app.services.cti.feodotracker_service import FeodoTrackerService
from app.services.cti.otx_service import OTXService
from app.services.cti.registry import cti_registry
from app.services.cti.scheduler import (
    COLLECTION_HISTORY_COLLECTION,
    COLLECTION_HISTORY_MAX_ENTRIES,
    CTIScheduler,
    sanitize_error_message,
)
from app.services.cti.urlhaus_service import URLhausService
from app.services.cti.vault import CTIVaultService
from app.services.cti.virustotal_service import VirusTotalService
from app.services.enrichment import enrich_indicator
from app.services.normalization import ORIGIN_PRECEDENCE, normalize_raw_indicator


# ---------------------------------------------------------------------------
# 1. Provenance hierarchy & error sanitization
# ---------------------------------------------------------------------------

def test_origin_precedence_includes_cached_feed():
    assert ORIGIN_PRECEDENCE[DataOrigin.LIVE_API.value] > ORIGIN_PRECEDENCE[DataOrigin.CACHED_FEED.value]
    assert ORIGIN_PRECEDENCE[DataOrigin.CACHED_FEED.value] > ORIGIN_PRECEDENCE[DataOrigin.CURATED_FALLBACK.value]
    assert ORIGIN_PRECEDENCE[DataOrigin.CURATED_FALLBACK.value] > ORIGIN_PRECEDENCE[DataOrigin.SYNTHETIC.value]


def test_sanitize_error_message_scrubs_secrets():
    with patch.object(cti_registry.otx, "api_key", "supersecret_otx_123456"):
        raw = (
            "Request failed for https://example.com/api?key=abc123&token=xyz789 "
            "Authorization: Bearer myjwttoken123 api_key=leakme supersecret_otx_123456"
        )
        cleaned = sanitize_error_message(raw)
        assert "abc123" not in cleaned
        assert "xyz789" not in cleaned
        assert "myjwttoken123" not in cleaned
        assert "leakme" not in cleaned
        assert "supersecret_otx_123456" not in cleaned
        assert "[REDACTED]" in cleaned


# ---------------------------------------------------------------------------
# 2. Scheduler outcomes, reachability exceptions, persistence failure, history
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_scheduler_reachability_exception_marks_unreachable_and_skips_fetch():
    scheduler = CTIScheduler()
    mock_feodo = MagicMock()
    mock_feodo.name = "Feodo Tracker (abuse.ch)"
    mock_feodo.supports_bulk_feed = True
    mock_feodo.check_reachability = AsyncMock(side_effect=httpx.ConnectTimeout("probe timed out"))
    mock_feodo.fetch_indicators = AsyncMock()
    mock_feodo.record_network_error = MagicMock()

    mock_urlhaus = MagicMock(supports_bulk_feed=False, is_configured=MagicMock(return_value=False))
    mock_otx = MagicMock(supports_bulk_feed=False)
    mock_abuse = MagicMock(supports_bulk_feed=False)
    mock_vt = MagicMock(supports_bulk_feed=False)

    with patch.object(scheduler, "feodotracker", mock_feodo), \
         patch.object(scheduler, "urlhaus", mock_urlhaus), \
         patch.object(scheduler, "otx", mock_otx), \
         patch.object(scheduler, "abuseipdb", mock_abuse), \
         patch.object(scheduler, "virustotal", mock_vt):
        res = await scheduler.sync_bulk_feeds(limit=10, bypass_lock=True)

    mock_feodo.fetch_indicators.assert_not_called()
    mock_feodo.record_network_error.assert_called_once_with("ConnectTimeout")
    assert res["status"] == "failed"
    assert res["unreachable_providers"] == ["Feodo Tracker (abuse.ch)"]
    assert res["failed_providers"] == ["Feodo Tracker (abuse.ch)"]
    assert res["feed_providers_queried"] == []
    assert res["successful_providers"] == []


@pytest.mark.asyncio
async def test_scheduler_partial_success_and_no_eligible_providers():
    scheduler = CTIScheduler()
    mock_feodo = MagicMock()
    mock_feodo.name = "Feodo Tracker (abuse.ch)"
    mock_feodo.supports_bulk_feed = True
    mock_feodo.check_reachability = AsyncMock(return_value=True)
    mock_feodo.fetch_indicators = AsyncMock(return_value=[
        {"value": "198.51.100.1", "source": "Feodo Tracker (abuse.ch)", "confidence": 95.0, "data_origin": "live_api"},
        {"value": "not-valid-ioc!!!", "source": "Feodo Tracker (abuse.ch)"},
    ])

    mock_urlhaus = MagicMock()
    mock_urlhaus.name = "URLhaus (abuse.ch)"
    mock_urlhaus.supports_bulk_feed = True
    mock_urlhaus.is_configured = MagicMock(return_value=True)
    mock_urlhaus.check_reachability = AsyncMock(return_value=True)
    mock_urlhaus.fetch_indicators = AsyncMock(side_effect=RuntimeError("API exploded api_key=secret999"))

    with patch.object(scheduler, "feodotracker", mock_feodo), \
         patch.object(scheduler, "urlhaus", mock_urlhaus), \
         patch.object(scheduler, "otx", MagicMock(supports_bulk_feed=False)), \
         patch.object(scheduler, "abuseipdb", MagicMock(supports_bulk_feed=False)), \
         patch.object(scheduler, "virustotal", MagicMock(supports_bulk_feed=False)):
        res = await scheduler.sync_bulk_feeds(limit=10, bypass_lock=True)

    assert res["status"] == "partial_success"
    assert res["received_count"] == 2
    assert res["inserted_count"] == 1
    assert res["processing_failed_count"] == 1
    assert res["failed_providers"] == ["URLhaus (abuse.ch)"]
    urlhaus_out = next(p for p in res["provider_outcomes"] if p["provider_name"] == "URLhaus (abuse.ch)")
    assert "secret999" not in (urlhaus_out["error"] or "")

    # No eligible bulk providers
    with patch.object(scheduler, "feodotracker", MagicMock(supports_bulk_feed=False)), \
         patch.object(scheduler, "urlhaus", MagicMock(supports_bulk_feed=False, is_configured=MagicMock(return_value=False))), \
         patch.object(scheduler, "otx", MagicMock(supports_bulk_feed=False)), \
         patch.object(scheduler, "abuseipdb", MagicMock(supports_bulk_feed=False)), \
         patch.object(scheduler, "virustotal", MagicMock(supports_bulk_feed=False)):
        empty_res = await scheduler.sync_bulk_feeds(limit=10, bypass_lock=True)

    assert empty_res["status"] == "no_eligible_providers"
    assert empty_res["eligible_providers"] == []


@pytest.mark.asyncio
async def test_scheduler_distinguishes_persistence_failure_and_empty_feed_and_duplicates():
    iocs_col = get_collection("iocs")
    scheduler = CTIScheduler()

    # 1. Empty live feed reports success with fetch_status="empty"
    mock_empty = MagicMock()
    mock_empty.name = "Feodo Tracker (abuse.ch)"
    mock_empty.supports_bulk_feed = True
    mock_empty.check_reachability = AsyncMock(return_value=True)
    mock_empty.fetch_indicators = AsyncMock(return_value=[])
    with patch.object(scheduler, "feodotracker", mock_empty), \
         patch.object(scheduler, "urlhaus", MagicMock(supports_bulk_feed=False, is_configured=MagicMock(return_value=False))), \
         patch.object(scheduler, "otx", MagicMock(supports_bulk_feed=False)), \
         patch.object(scheduler, "abuseipdb", MagicMock(supports_bulk_feed=False)), \
         patch.object(scheduler, "virustotal", MagicMock(supports_bulk_feed=False)):
        empty_feed_res = await scheduler.sync_bulk_feeds(limit=10, bypass_lock=True)
    assert empty_feed_res["status"] == "success"
    assert empty_feed_res["received_count"] == 0
    assert empty_feed_res["provider_outcomes"][0]["fetch_status"] == "empty"

    # 2. Insert + duplicate skip + persistence failure tracked separately
    item_ok = {"value": "198.51.100.10", "source": "Feodo Tracker (abuse.ch)", "confidence": 95.0, "last_reported": "2026-12-01T00:00:00Z"}
    item_fail = {"value": "198.51.100.11", "source": "Feodo Tracker (abuse.ch)", "confidence": 95.0, "last_reported": "2026-12-01T00:00:00Z"}

    mock_feodo = MagicMock()
    mock_feodo.name = "Feodo Tracker (abuse.ch)"
    mock_feodo.supports_bulk_feed = True
    mock_feodo.check_reachability = AsyncMock(return_value=True)
    mock_feodo.fetch_indicators = AsyncMock(return_value=[item_ok, item_ok, item_fail])

    real_update_one = iocs_col.update_one

    async def fail_on_11(query, update, upsert=False):
        if "198.51.100.11" in str(query) or "198.51.100.11" in str(update):
            raise RuntimeError("simulated DB write failure")
        return await real_update_one(query, update, upsert=upsert)

    with patch.object(iocs_col, "update_one", side_effect=fail_on_11), \
         patch.object(scheduler, "feodotracker", mock_feodo), \
         patch.object(scheduler, "urlhaus", MagicMock(supports_bulk_feed=False, is_configured=MagicMock(return_value=False))), \
         patch.object(scheduler, "otx", MagicMock(supports_bulk_feed=False)), \
         patch.object(scheduler, "abuseipdb", MagicMock(supports_bulk_feed=False)), \
         patch.object(scheduler, "virustotal", MagicMock(supports_bulk_feed=False)):
        res = await scheduler.sync_bulk_feeds(limit=10, bypass_lock=True)

    assert res["status"] == "partial_success"
    assert res["received_count"] == 3
    assert res["inserted_count"] == 1
    assert res["skipped_duplicates"] == 1
    assert res["persistence_failed_count"] == 1
    assert res["processing_failed_count"] == 0


@pytest.mark.asyncio
async def test_collection_history_persists_across_scheduler_and_db_reload_and_api():
    scheduler = CTIScheduler()
    mock_feodo = MagicMock()
    mock_feodo.name = "Feodo Tracker (abuse.ch)"
    mock_feodo.supports_bulk_feed = True
    mock_feodo.check_reachability = AsyncMock(return_value=True)
    mock_feodo.fetch_indicators = AsyncMock(return_value=[
        {"value": "198.51.100.42", "source": "Feodo Tracker (abuse.ch)", "confidence": 95.0, "data_origin": "live_api"}
    ])

    with patch.object(scheduler, "feodotracker", mock_feodo), \
         patch.object(scheduler, "urlhaus", MagicMock(supports_bulk_feed=False, is_configured=MagicMock(return_value=False))), \
         patch.object(scheduler, "otx", MagicMock(supports_bulk_feed=False)), \
         patch.object(scheduler, "abuseipdb", MagicMock(supports_bulk_feed=False)), \
         patch.object(scheduler, "virustotal", MagicMock(supports_bulk_feed=False)):
        res = await scheduler.sync_bulk_feeds(limit=10, bypass_lock=True)

    # New scheduler instance + reloaded SQLite collection sees durable history
    new_scheduler = CTIScheduler()
    history = await new_scheduler.get_collection_history(limit=10)
    assert len(history) == 1
    assert history[0]["run_id"] == res["run_id"]
    assert history[0]["status"] == "success"
    assert history[0]["inserted_count"] == 1

    reloaded = ResilientCollection(COLLECTION_HISTORY_COLLECTION)
    assert len(reloaded.data) == 1
    assert reloaded.data[0]["run_id"] == res["run_id"]

    # Bounded history pruning check
    hist_col = get_collection(COLLECTION_HISTORY_COLLECTION)
    await hist_col.insert_many([
        {"_id": f"old-{i}", "run_id": f"old-{i}", "started_at": f"2025-01-01T00:{i // 60:02d}:{i % 60:02d}Z", "status": "success"}
        for i in range(COLLECTION_HISTORY_MAX_ENTRIES + 10)
    ])
    with patch.object(scheduler, "feodotracker", mock_feodo), \
         patch.object(scheduler, "urlhaus", MagicMock(supports_bulk_feed=False, is_configured=MagicMock(return_value=False))), \
         patch.object(scheduler, "otx", MagicMock(supports_bulk_feed=False)), \
         patch.object(scheduler, "abuseipdb", MagicMock(supports_bulk_feed=False)), \
         patch.object(scheduler, "virustotal", MagicMock(supports_bulk_feed=False)):
        await scheduler.sync_bulk_feeds(limit=10, bypass_lock=True)
    assert await hist_col.count_documents({}) == COLLECTION_HISTORY_MAX_ENTRIES

    # API endpoint returns newest-first history
    app.dependency_overrides[get_current_user] = lambda: {"username": "viewer", "role": "viewer", "token_version": 1}
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            resp = await client.get("/api/v1/iocs/sync/history?limit=5")
            assert resp.status_code == 200
            body = resp.json()
            assert len(body) == 5
    finally:
        app.dependency_overrides.pop(get_current_user, None)


# ---------------------------------------------------------------------------
# 3. Provider-specific fixes (OTX, AbuseIPDB, VirusTotal, URLhaus, Feodo)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_otx_ipv6_sha1_url_encoding_string_adversary_and_empty_200():
    service = OTXService(api_key="mock_otx_key")

    # 1. String adversary parsed as list; empty 200 does not return curated fallback
    mock_pulse = MagicMock(status_code=200)
    mock_pulse.json.return_value = {
        "results": [{
            "name": "APT Campaign",
            "adversary": "APT28",
            "tags": ["espionage"],
            "created": "2026-12-01T00:00:00Z",
            "indicators": [{"indicator": "da39a3ee5e6b4b0d3255bfef95601890afd80709", "type": "FileHash-SHA1"}],
        }]
    }
    with patch("httpx.AsyncClient.get", return_value=mock_pulse):
        items = await service.fetch_indicators(limit=5)
    assert len(items) == 1
    assert items[0]["ioc_type"] == "sha1"
    assert items[0]["malware_families"] == ["APT28"]

    mock_empty = MagicMock(status_code=200)
    mock_empty.json.return_value = {"results": []}
    with patch("httpx.AsyncClient.get", return_value=mock_empty):
        empty = await service.fetch_indicators(limit=5)
    assert empty == []

    # 2. IPv6, SHA-1, and URL-encoded URL query_indicator paths
    called_urls = []
    mock_hit = MagicMock(status_code=200)
    mock_hit.json.return_value = {"pulse_info": {"count": 0, "pulses": []}}

    async def capture_get(url, headers=None, **kwargs):
        called_urls.append(url)
        return mock_hit

    with patch("httpx.AsyncClient.get", side_effect=capture_get):
        await service.query_indicator("2001:db8::1", "ip")
        await service.query_indicator("da39a3ee5e6b4b0d3255bfef95601890afd80709", "sha1")
        await service.query_indicator("https://evil.example/a?b=1", "url")

    assert "/indicators/IPv6/" in called_urls[0]
    assert "/indicators/file/" in called_urls[1]
    assert "https%3A%2F%2Fevil.example%2Fa%3Fb%3D1" in called_urls[2]
    # Zero-pulse miss must not inflate fresh_indicators_retrieved
    assert service.fresh_indicators_retrieved == 0


@pytest.mark.asyncio
async def test_abuseipdb_usage_type_clean_severity_and_empty_200():
    service = AbuseIPDBService(api_key="mock_abuse_key")

    mock_empty = MagicMock(status_code=200)
    mock_empty.json.return_value = {"data": []}
    with patch("httpx.AsyncClient.get", return_value=mock_empty):
        assert await service.fetch_indicators(limit=5) == []

    mock_clean = MagicMock(status_code=200)
    mock_clean.json.return_value = {
        "data": {
            "abuseConfidenceScore": 0,
            "usageType": "Data Center/Web Hosting/Transit",
            "countryCode": "US",
            "isp": "Example Host",
        }
    }
    with patch("httpx.AsyncClient.get", return_value=mock_clean):
        res = await service.query_indicator("192.0.2.5", "ip")

    assert res["severity"] == "INFORMATIONAL"
    assert res["malware_families"] == []
    assert "usage:Data Center/Web Hosting/Transit" in res["tags"]
    assert res["isp"] == "Example Host"


@pytest.mark.asyncio
async def test_virustotal_url_sha1_and_bounded_reputation():
    service = VirusTotalService(api_key="mock_vt_key")
    target_url = "https://evil.example/drop?x=1"
    expected_url_id = base64.urlsafe_b64encode(target_url.encode("utf-8")).decode("ascii").rstrip("=")
    sha1_val = "da39a3ee5e6b4b0d3255bfef95601890afd80709"

    called_urls = []
    mock_resp = MagicMock(status_code=200)
    mock_resp.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": 45, "harmless": 20},
                "tags": ["phishing"],
                "meaningful_name": None,
            }
        }
    }

    async def capture_get(url, headers=None, **kwargs):
        called_urls.append(url)
        return mock_resp

    with patch("httpx.AsyncClient.get", side_effect=capture_get):
        res_url = await service.query_indicator(target_url, "url")
        res_sha1 = await service.query_indicator(sha1_val, "sha1")

    assert called_urls[0].endswith(f"/urls/{expected_url_id}")
    assert called_urls[1].endswith(f"/files/{sha1_val}")
    assert res_url["reputation_score"] == 100.0  # bounded (45 * 5 = 225 -> 100.0)
    assert res_sha1["malware_families"] == []  # None meaningful_name not stuffed in


@pytest.mark.asyncio
async def test_urlhaus_sha1_cache_origin_and_enrichment_live_upgrade():
    service = URLhausService(api_key="mock_uh_key")

    # SHA-1 must not hit /v1/payload/ as md5_hash
    with patch("httpx.AsyncClient.post") as mock_post:
        assert await service.query_indicator("da39a3ee5e6b4b0d3255bfef95601890afd80709", "sha1") is None
        mock_post.assert_not_called()

    # Cache hit returns cached_feed (not curated_fallback)
    service._cached_entries = [{"url": "http://198.51.100.9/a.bin", "host": "198.51.100.9", "tags": ["mirai"], "url_status": "online"}]
    with patch("httpx.AsyncClient.get", side_effect=httpx.ConnectError("offline")):
        cached_list = await service.fetch_indicators(limit=5)
    assert cached_list[0]["data_origin"] == "cached_feed"

    # check_reachability records network error on exception
    with patch("httpx.AsyncClient.get", side_effect=httpx.ConnectError("down")):
        assert await service.check_reachability() is False
    assert service.has_network_error is True

    # Live URLhaus lookup upgrades enrichment data_origin to live_api
    ioc = normalize_raw_indicator({"value": "http://198.51.100.9/a.bin", "source": "Local Observation", "data_origin": "curated_fallback"})
    with patch.object(cti_registry.virustotal, "query_indicator", AsyncMock(return_value=None)), \
         patch.object(cti_registry.otx, "query_indicator", AsyncMock(return_value=None)), \
         patch.object(cti_registry.urlhaus, "query_indicator", AsyncMock(return_value={
             "source": "URLhaus (abuse.ch)",
             "reputation_score": 90.0,
             "confidence": 92.0,
             "malware_families": ["mirai"],
             "tags": ["mirai"],
             "data_origin": "live_api",
         })):
        enriched = await enrich_indicator(ioc, force=True)
    assert enriched.data_origin == DataOrigin.LIVE_API


@pytest.mark.asyncio
async def test_feodo_cache_vs_fallback_origin_and_cache_only_lookup():
    service = FeodoTrackerService()
    service._cached_entries = [{"ip_address": "198.51.100.50", "malware": "QakBot", "status": "online", "port": 443}]

    with patch("httpx.AsyncClient.get", side_effect=httpx.ConnectError("offline")):
        cached_items = await service.fetch_indicators(limit=5)
    assert cached_items[0]["data_origin"] == "cached_feed"

    hit = await service.query_indicator("198.51.100.50", "ip")
    assert hit is not None
    assert hit["data_origin"] == "cached_feed"
    assert hit["lookup_mode"] == "cache_only"


@pytest.mark.asyncio
async def test_vault_status_consistent_settings_fallback(tmp_path):
    with patch.object(settings, "THREATLENS_VAULT_DIR", str(tmp_path)):
        vault = CTIVaultService()
        # Write an empty vault file first, then simulate env-provided keys in settings
        await vault.update_keys({}, admin_user="admin")
        with patch.object(settings, "OTX_API_KEY", "env_otx_secret_value"), \
             patch.object(settings, "ABUSEIPDB_API_KEY", "env_abuse_secret_value"), \
             patch.object(settings, "VIRUSTOTAL_API_KEY", "env_vt_secret_value"), \
             patch.object(settings, "URLHAUS_AUTH_KEY", "env_uh_secret_value"):
            status = await vault.get_configured_status()

    assert status["is_vault_persistent"] is True
    for k in ("AlienVault_OTX", "AbuseIPDB", "VirusTotal", "URLhaus"):
        assert status[k] not in (None, "", "Not Configured", "Not Set")
        assert "secret_value" not in status[k]


@pytest.mark.asyncio
async def test_scheduler_status_includes_feodo_and_last_collection_run():
    scheduler = CTIScheduler()
    mock_feodo = MagicMock()
    mock_feodo.name = "Feodo Tracker (abuse.ch)"
    mock_feodo.supports_bulk_feed = True
    mock_feodo.check_reachability = AsyncMock(return_value=True)
    mock_feodo.fetch_indicators = AsyncMock(return_value=[])

    with patch.object(scheduler, "feodotracker", mock_feodo), \
         patch.object(scheduler, "urlhaus", MagicMock(supports_bulk_feed=False, is_configured=MagicMock(return_value=False))), \
         patch.object(scheduler, "otx", MagicMock(supports_bulk_feed=False)), \
         patch.object(scheduler, "abuseipdb", MagicMock(supports_bulk_feed=False)), \
         patch.object(scheduler, "virustotal", MagicMock(supports_bulk_feed=False)):
        run_res = await scheduler.sync_bulk_feeds(limit=5, bypass_lock=True)

    app.dependency_overrides[get_current_user] = lambda: {"username": "viewer", "role": "viewer", "token_version": 1}
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            resp = await client.get("/api/v1/settings/scheduler")
    finally:
        app.dependency_overrides.pop(get_current_user, None)
    assert resp.status_code == 200
    body = resp.json()
    assert "Feodo Tracker (abuse.ch)" in body["bulk_providers"]
    assert "Feodo Tracker (abuse.ch)" in body["active_collectors"]
    assert body["offline_demo_mode"] == settings.OFFLINE_DEMO_MODE
    assert body["last_collection_run"] is not None
    assert body["last_collection_run"]["run_id"] == run_res["run_id"]


@pytest.mark.asyncio
async def test_manual_enrich_does_not_fabricate_live_origin_without_live_response():
    app.dependency_overrides[get_current_user] = lambda: {"username": "analyst", "role": "analyst", "token_version": 1}
    try:
        with patch.object(cti_registry.virustotal, "query_indicator", AsyncMock(return_value=None)), \
             patch.object(cti_registry.otx, "query_indicator", AsyncMock(return_value=None)), \
             patch.object(cti_registry.abuseipdb, "query_indicator", AsyncMock(return_value=None)), \
             patch.object(cti_registry.feodotracker, "query_indicator", AsyncMock(return_value=None)):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
                resp = await client.post(
                    "/api/v1/iocs/enrich",
                    json={"value": "203.0.113.77", "ioc_type": "ip", "source": "AlienVault OTX"},
                )
        assert resp.status_code == 200
        body = resp.json()
        assert body["data_origin"] == "curated_fallback"
        assert body["data_origin"] != "live_api"
    finally:
        app.dependency_overrides.pop(get_current_user, None)


@pytest.mark.asyncio
async def test_otx_and_abuseipdb_skip_malformed_entries_and_bound_confidence():
    otx = OTXService(api_key="mock_otx_key")
    mock_otx_resp = MagicMock(status_code=200)
    mock_otx_resp.json.return_value = {
        "results": [
            "not-a-dict-pulse",
            {
                "name": "Mixed Pulse",
                "adversary": "APT29",
                "tags": ["c2"],
                "created": "2026-12-01T00:00:00Z",
                "indicators": [
                    "not-a-dict-ind",
                    {"indicator": "   ", "type": "IPv4"},
                    {"indicator": "198.51.100.20", "type": "IPv4"},
                ],
            },
        ]
    }
    with patch("httpx.AsyncClient.get", return_value=mock_otx_resp):
        otx_items = await otx.fetch_indicators(limit=5)
    assert len(otx_items) == 1
    assert otx_items[0]["value"] == "198.51.100.20"

    abuse = AbuseIPDBService(api_key="mock_abuse_key")
    mock_abuse_resp = MagicMock(status_code=200)
    mock_abuse_resp.json.return_value = {
        "data": [
            "bad-entry",
            {"ipAddress": "   ", "abuseConfidenceScore": 90},
            {"ipAddress": "198.51.100.21", "abuseConfidenceScore": 150, "countryCode": "US"},
            {"ipAddress": "198.51.100.22", "abuseConfidenceScore": 10, "countryCode": "US"},
        ]
    }
    with patch("httpx.AsyncClient.get", return_value=mock_abuse_resp):
        abuse_items = await abuse.fetch_indicators(limit=5)
    assert len(abuse_items) == 2
    assert abuse_items[0]["confidence"] == 100.0
    assert abuse_items[0]["severity"] == "HIGH"
    assert abuse_items[0]["malware_families"] == []
    assert abuse_items[1]["confidence"] == 10.0
    assert abuse_items[1]["severity"] == "LOW"


@pytest.mark.asyncio
async def test_scheduler_sanitizes_malformed_url_values_and_urlhaus_logs(caplog):
    scheduler = CTIScheduler()
    secret_url = "not-a-valid-scheme://bad host/?token=super_secret_url_tok&key=leak123"
    mock_feodo = MagicMock()
    mock_feodo.name = "Feodo Tracker (abuse.ch)"
    mock_feodo.supports_bulk_feed = True
    mock_feodo.check_reachability = AsyncMock(return_value=True)
    mock_feodo.fetch_indicators = AsyncMock(return_value=[
        {"value": secret_url, "source": "Feodo Tracker (abuse.ch)", "data_origin": "live_api"},
    ])

    with caplog.at_level("WARNING"), \
         patch.object(scheduler, "feodotracker", mock_feodo), \
         patch.object(scheduler, "urlhaus", MagicMock(supports_bulk_feed=False, is_configured=MagicMock(return_value=False))), \
         patch.object(scheduler, "otx", MagicMock(supports_bulk_feed=False)), \
         patch.object(scheduler, "abuseipdb", MagicMock(supports_bulk_feed=False)), \
         patch.object(scheduler, "virustotal", MagicMock(supports_bulk_feed=False)):
        res = await scheduler.sync_bulk_feeds(limit=5, bypass_lock=True)

    err_text = res["provider_outcomes"][0]["error"] or ""
    assert "super_secret_url_tok" not in err_text
    assert "leak123" not in err_text
    assert "[REDACTED]" in err_text
    assert "super_secret_url_tok" not in caplog.text
    assert "leak123" not in caplog.text

    history = await scheduler.get_collection_history(limit=1)
    assert "super_secret_url_tok" not in str(history[0])
    assert "leak123" not in str(history[0])

    # URLhaus on-demand query failure must not log raw URL query secrets or exception payloads
    caplog.clear()
    uh = URLhausService(api_key="mock_uh_key")
    with caplog.at_level("WARNING"), \
         patch("httpx.AsyncClient.post", side_effect=httpx.ConnectError("failed https://x.test/p?auth=urlhaus_secret_tok")):
        assert await uh.query_indicator("https://x.test/p?auth=urlhaus_secret_tok", "url") is None
    assert "urlhaus_secret_tok" not in caplog.text
    assert "ConnectError" in caplog.text


@pytest.mark.asyncio
async def test_scheduler_origin_counts_exclude_rejected_and_persistence_failed_indicators():
    iocs_col = get_collection("iocs")
    scheduler = CTIScheduler()
    mock_feodo = MagicMock()
    mock_feodo.name = "Feodo Tracker (abuse.ch)"
    mock_feodo.supports_bulk_feed = True
    mock_feodo.check_reachability = AsyncMock(return_value=True)
    mock_feodo.fetch_indicators = AsyncMock(return_value=[
        {"value": "198.51.100.70", "source": "Feodo Tracker (abuse.ch)", "confidence": 95.0, "data_origin": "live_api"},
        {"value": "bad-indicator!!!", "source": "Feodo Tracker (abuse.ch)", "data_origin": "live_api"},
        {"value": "198.51.100.71", "source": "Feodo Tracker (abuse.ch)", "confidence": 95.0, "data_origin": "cached_feed"},
    ])

    real_update_one = iocs_col.update_one

    async def fail_on_71(query, update, upsert=False):
        if "198.51.100.71" in str(query) or "198.51.100.71" in str(update):
            raise RuntimeError("simulated DB write failure")
        return await real_update_one(query, update, upsert=upsert)

    with patch.object(iocs_col, "update_one", side_effect=fail_on_71), \
         patch.object(scheduler, "feodotracker", mock_feodo), \
         patch.object(scheduler, "urlhaus", MagicMock(supports_bulk_feed=False, is_configured=MagicMock(return_value=False))), \
         patch.object(scheduler, "otx", MagicMock(supports_bulk_feed=False)), \
         patch.object(scheduler, "abuseipdb", MagicMock(supports_bulk_feed=False)), \
         patch.object(scheduler, "virustotal", MagicMock(supports_bulk_feed=False)):
        res = await scheduler.sync_bulk_feeds(limit=10, bypass_lock=True)

    outcome = res["provider_outcomes"][0]
    assert outcome["received_count"] == 3
    assert outcome["inserted_count"] == 1
    assert outcome["processing_failed_count"] == 1
    assert outcome["persistence_failed_count"] == 1
    assert outcome["origin_counts"] == {"live_api": 1}


@pytest.mark.asyncio
async def test_zero_hit_on_demand_lookups_preserve_previous_fresh_indicator_count():
    # OTX zero-pulse lookup preserves prior fresh_indicators_retrieved=12
    otx = OTXService(api_key="mock_otx_key")
    otx.record_success(12)
    mock_otx = MagicMock(status_code=200)
    mock_otx.json.return_value = {"pulse_info": {"count": 0, "pulses": []}}
    with patch("httpx.AsyncClient.get", return_value=mock_otx):
        await otx.query_indicator("192.0.2.10", "ip")
    assert otx.fresh_indicators_retrieved == 12
    assert otx.has_successful_response is True
    assert otx.last_status_code == 200

    # AbuseIPDB score=0 lookup preserves prior fresh_indicators_retrieved=12
    abuse = AbuseIPDBService(api_key="mock_abuse_key")
    abuse.record_success(12)
    mock_abuse = MagicMock(status_code=200)
    mock_abuse.json.return_value = {"data": {"abuseConfidenceScore": 0, "countryCode": "US"}}
    with patch("httpx.AsyncClient.get", return_value=mock_abuse):
        await abuse.query_indicator("192.0.2.10", "ip")
    assert abuse.fresh_indicators_retrieved == 12
    assert abuse.has_successful_response is True
    assert abuse.last_status_code == 200

    # VirusTotal malicious=0 lookup preserves prior fresh_indicators_retrieved=12
    vt = VirusTotalService(api_key="mock_vt_key")
    vt.record_success(12)
    mock_vt = MagicMock(status_code=200)
    mock_vt.json.return_value = {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 10}}}}
    with patch("httpx.AsyncClient.get", return_value=mock_vt):
        await vt.query_indicator("192.0.2.10", "ip")
    assert vt.fresh_indicators_retrieved == 12
    assert vt.has_successful_response is True
    assert vt.last_status_code == 200


# ---------------------------------------------------------------------------
# 4. Second-pass audit regression tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_otx_validates_unexpected_json_and_malformed_nested_fields():
    otx = OTXService(api_key="mock_otx_key")

    # Non-dict JSON and non-list results fall back without falsely marking healthy
    for bad_payload in (["unexpected"], {"results": "not-a-list"}):
        mock_bad = MagicMock(status_code=200)
        mock_bad.json.return_value = bad_payload
        with patch("httpx.AsyncClient.get", return_value=mock_bad):
            res = await otx.fetch_indicators(limit=5)
        assert res and res[0]["data_origin"] == "curated_fallback"
        assert otx.has_successful_response is False

    # Malformed nested fields skipped cleanly
    mock_mixed = MagicMock(status_code=200)
    mock_mixed.json.return_value = {
        "results": [
            {"name": 123, "tags": "not-a-list", "indicators": "not-a-list"},
            {
                "name": None,
                "tags": ["ok-tag", 42, None, "  "],
                "indicators": [
                    {"indicator": 999, "type": "IPv4"},
                    {"indicator": "198.51.100.30", "type": "IPv4"},
                ],
            },
        ]
    }
    with patch("httpx.AsyncClient.get", return_value=mock_mixed):
        items = await otx.fetch_indicators(limit=5)
    assert len(items) == 1
    assert items[0]["value"] == "198.51.100.30"
    assert items[0]["threat_category"] == "General Threat"
    assert items[0]["tags"] == ["ok-tag"]
    assert otx.fresh_indicators_retrieved == 1

    # On-demand query handles malformed pulse_info, non-numeric count, and uppercase ioc_type
    mock_q_bad = MagicMock(status_code=200)
    mock_q_bad.json.return_value = {"pulse_info": {"count": "not-a-num", "pulses": ["bad", {"name": "Real Pulse", "tags": ["t1", None]}]}}
    with patch("httpx.AsyncClient.get", return_value=mock_q_bad):
        q_res = await otx.query_indicator("  198.51.100.31  ", "IP")
    assert q_res is not None
    assert q_res["pulse_count"] == 1
    assert q_res["tags"] == ["t1"]

    mock_q_nondict = MagicMock(status_code=200)
    mock_q_nondict.json.return_value = ["not-a-dict"]
    with patch("httpx.AsyncClient.get", return_value=mock_q_nondict):
        assert await otx.query_indicator("198.51.100.32", "ip") is None


@pytest.mark.asyncio
async def test_abuseipdb_validates_payload_scores_ips_and_counts_only_valid_records():
    abuse = AbuseIPDBService(api_key="mock_abuse_key")

    mock_bad_shape = MagicMock(status_code=200)
    mock_bad_shape.json.return_value = {"data": "not-a-list"}
    with patch("httpx.AsyncClient.get", return_value=mock_bad_shape):
        fb = await abuse.fetch_indicators(limit=5)
    assert fb and fb[0]["data_origin"] == "curated_fallback"
    assert abuse.has_successful_response is False

    mock_mixed = MagicMock(status_code=200)
    mock_mixed.json.return_value = {
        "data": [
            "not-a-dict",
            {"ipAddress": "not-an-ip", "abuseConfidenceScore": 90},
            {"ipAddress": "198.51.100.40", "abuseConfidenceScore": "invalid"},
            {"ipAddress": "198.51.100.41", "abuseConfidenceScore": float("nan")},
            {"ipAddress": "198.51.100.42", "abuseConfidenceScore": True},
            {"ipAddress": "2001:0db8::0001", "abuseConfidenceScore": 250},
        ]
    }
    with patch("httpx.AsyncClient.get", return_value=mock_mixed):
        items = await abuse.fetch_indicators(limit=10)
    assert len(items) == 4
    assert abuse.fresh_indicators_retrieved == 4
    assert items[0]["confidence"] == 80.0
    assert items[1]["confidence"] == 80.0
    assert items[2]["confidence"] == 80.0
    assert items[3]["value"] == "2001:db8::1"
    assert items[3]["confidence"] == 100.0

    mock_check_bad = MagicMock(status_code=200)
    mock_check_bad.json.return_value = {"data": {"abuseConfidenceScore": "nan-score"}}
    with patch("httpx.AsyncClient.get", return_value=mock_check_bad):
        chk = await abuse.query_indicator("198.51.100.40", "IP")
    assert chk is not None
    assert chk["confidence"] == 0.0
    assert chk["severity"] == "INFORMATIONAL"

    mock_check_nondict = MagicMock(status_code=200)
    mock_check_nondict.json.return_value = {"data": ["unexpected"]}
    with patch("httpx.AsyncClient.get", return_value=mock_check_nondict):
        assert await abuse.query_indicator("198.51.100.40", "ip") is None


@pytest.mark.asyncio
async def test_virustotal_validates_nested_structures_stats_and_encodes_paths():
    vt = VirusTotalService(api_key="mock_vt_key")

    mock_bad_nested = MagicMock(status_code=200)
    mock_bad_nested.json.return_value = {"data": ["not-a-dict"]}
    with patch("httpx.AsyncClient.get", return_value=mock_bad_nested):
        assert await vt.query_indicator("198.51.100.50", "ip") is None

    called_urls = []
    mock_bad_stats = MagicMock(status_code=200)
    mock_bad_stats.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": "bad", "suspicious": True, "harmless": -5, "undetected": 10},
                "tags": ["valid-tag", 123, None],
            }
        }
    }

    async def capture_get(url, headers=None, **kwargs):
        called_urls.append(url)
        return mock_bad_stats

    target_url = "https://example.test/a/b?c=1"
    expected_b64 = base64.urlsafe_b64encode(target_url.encode("utf-8")).decode("ascii").rstrip("=")
    with patch("httpx.AsyncClient.get", side_effect=capture_get):
        res_domain = await vt.query_indicator("bad domain.example/x", "DOMAIN")
        res_url = await vt.query_indicator(target_url, "URL")

    assert res_domain is not None
    assert res_domain["reputation_score"] == 0.0
    assert res_domain["severity"] == "INFORMATIONAL"
    assert res_domain["tags"] == ["valid-tag"]
    assert "bad%20domain.example%2Fx" in called_urls[0]
    assert called_urls[1].endswith(f"/urls/{expected_b64}")
    assert res_url["ioc_type"] == "url"


@pytest.mark.asyncio
async def test_urlhaus_validates_entries_hex_hashes_health_counts_and_normalized_matching():
    uh = URLhausService(api_key="mock_uh_key")

    mock_feed = MagicMock(status_code=200)
    mock_feed.json.return_value = {
        "urls": [
            "bad-entry",
            {"url": 12345, "host": None},
            {"url": "HTTP://Evil.Example/PathCase.bin", "host": "Evil.Example", "tags": ["Mirai", 99, None], "url_status": "online"},
        ]
    }
    with patch("httpx.AsyncClient.get", return_value=mock_feed), \
         patch.object(uh, "_save_cache"):
        items = await uh.fetch_indicators(limit=10)
    assert len(items) == 1
    assert uh.fresh_indicators_retrieved == 1
    assert items[0]["ioc_type"] == "url"
    assert items[0]["tags"] == ["malware-distribution", "payload-delivery", "mirai"]

    # Reject non-hex hash and mismatched hash lengths without hitting POST
    with patch("httpx.AsyncClient.post") as mock_post:
        assert await uh.query_indicator("z" * 32, "md5") is None
        assert await uh.query_indicator("a" * 64, "md5") is None
        assert await uh.query_indicator("a" * 32, "sha256") is None
        mock_post.assert_not_called()

    # Valid uppercase hex MD5 is lowercased before POST
    posted_data = []
    mock_post_resp = MagicMock(status_code=200)
    mock_post_resp.json.return_value = {"query_status": "ok", "tags": ["TrickBot", None], "threat": "malware_download"}

    async def capture_post(url, headers=None, data=None, **kwargs):
        posted_data.append(data)
        return mock_post_resp

    with patch("httpx.AsyncClient.post", side_effect=capture_post):
        md5_hit = await uh.query_indicator("A" * 32, "md5")
    assert md5_hit is not None
    assert posted_data[0] == {"md5_hash": "a" * 32}

    # Cache matching normalizes scheme/host case while preserving path case
    uh._cached_entries = [{"url": "HTTP://Evil.Example/PathCase.bin", "host": "Evil.Example", "tags": ["Mirai"]}]
    with patch("httpx.AsyncClient.post", side_effect=httpx.ConnectError("offline")):
        assert await uh.query_indicator("http://evil.example/PathCase.bin", "url") is not None
        assert await uh.query_indicator("http://evil.example/pathcase.bin", "url") is None
        assert await uh.query_indicator("evil.example", "domain") is not None


@pytest.mark.asyncio
async def test_feodotracker_sanitizes_logs_normalizes_ips_and_counts_valid_records(caplog):
    feodo = FeodoTrackerService()

    # Raw exception payloads must not appear in logs
    with caplog.at_level("WARNING"), \
         patch("httpx.AsyncClient.head", side_effect=httpx.ConnectError("secret-token-xyz")):
        assert await feodo.check_reachability() is False
    assert "secret-token-xyz" not in caplog.text
    assert "ConnectError" in caplog.text

    caplog.clear()
    with caplog.at_level("WARNING"), \
         patch("httpx.AsyncClient.get", side_effect=httpx.ConnectError("secret-fetch-abc")):
        await feodo.fetch_indicators(limit=5)
    assert "secret-fetch-abc" not in caplog.text
    assert "ConnectError" in caplog.text

    # Only valid IPs count toward fresh_indicators_retrieved
    mock_feed = MagicMock(status_code=200)
    mock_feed.json.return_value = [
        "bad",
        {"ip_address": "not-an-ip", "malware": "QakBot"},
        {"ip_address": "2001:0db8::0001", "malware": "Emotet", "status": "online"},
        {"ip_address": " 198.51.100.88 ", "malware": "Dridex", "status": "online"},
    ]
    with patch("httpx.AsyncClient.get", return_value=mock_feed), \
         patch.object(feodo, "_save_cache"):
        items = await feodo.fetch_indicators(limit=1)
    assert len(items) == 1
    assert items[0]["value"] == "2001:db8::1"
    assert feodo.fresh_indicators_retrieved == 2

    # Normalized IPv6 and padded IPv4 matching
    feodo._cached_entries = [
        {"ip_address": "2001:0db8::0001", "malware": "Emotet"},
        {"ip_address": "198.51.100.88", "malware": "Dridex"},
    ]
    hit6 = await feodo.query_indicator("  2001:db8::1  ", "IP")
    hit4 = await feodo.query_indicator(" 198.51.100.88 ", "ip")
    assert hit6 is not None and hit6["data_origin"] == "cached_feed"
    assert hit4 is not None and hit4["data_origin"] == "cached_feed"


@pytest.mark.asyncio
async def test_scheduler_resets_is_collecting_and_settings_tolerates_history_read_error():
    scheduler = CTIScheduler()

    # is_collecting must reset even when get_collection("iocs") raises
    with patch("app.services.cti.scheduler.get_collection", side_effect=RuntimeError("db init failed")):
        with pytest.raises(RuntimeError, match="db init failed"):
            await scheduler._run_once_internal_detailed(limit=5, bulk_only=True)
    assert scheduler.is_collecting is False

    # Non-list collector return is reported as failed rather than crashing
    mock_bad_col = MagicMock()
    mock_bad_col.name = "Feodo Tracker (abuse.ch)"
    mock_bad_col.supports_bulk_feed = True
    mock_bad_col.check_reachability = AsyncMock(return_value=True)
    mock_bad_col.fetch_indicators = AsyncMock(return_value={"unexpected": "dict"})
    with patch.object(scheduler, "feodotracker", mock_bad_col), \
         patch.object(scheduler, "urlhaus", MagicMock(supports_bulk_feed=False, is_configured=MagicMock(return_value=False))), \
         patch.object(scheduler, "otx", MagicMock(supports_bulk_feed=False)), \
         patch.object(scheduler, "abuseipdb", MagicMock(supports_bulk_feed=False)), \
         patch.object(scheduler, "virustotal", MagicMock(supports_bulk_feed=False)):
        res = await scheduler.sync_bulk_feeds(limit=5, bypass_lock=True)
    assert res["status"] == "failed"
    assert "non-list" in (res["provider_outcomes"][0]["error"] or "")

    # Settings scheduler endpoint tolerates collection history read failures
    app.dependency_overrides[get_current_user] = lambda: {"username": "viewer", "role": "viewer", "token_version": 1}
    try:
        with patch("app.api.settings.cti_scheduler.get_collection_history", AsyncMock(side_effect=RuntimeError("history read error"))):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
                resp = await client.get("/api/v1/settings/scheduler")
        assert resp.status_code == 200
        assert resp.json()["last_collection_run"] is None
    finally:
        app.dependency_overrides.pop(get_current_user, None)
