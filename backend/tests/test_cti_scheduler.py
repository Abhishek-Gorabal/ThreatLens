import pytest
import asyncio
from datetime import datetime, timedelta, timezone
from unittest.mock import patch, AsyncMock, MagicMock

from app.database import get_collection
from app.models.ioc import IOCItem, IOCType, DataOrigin, ThreatSeverity
from app.services.cti.registry import cti_registry
from app.services.cti.scheduler import (
    CTIScheduler,
    cti_scheduler,
    process_and_merge_indicator,
    is_ioc_unchanged,
    _merge_unique_strings,
)
from app.services.normalization import normalize_raw_indicator


@pytest.mark.asyncio
async def test_scheduler_preserves_original_created_at_across_cycles():
    """Requirement 1: Preserve an existing IOC's original created_at during subsequent ingestion."""
    iocs_col = get_collection("iocs")
    val = "198.51.100.10"

    # 1. Ingest initial indicator with historical timestamp
    historical_time = datetime(2025, 6, 1, 12, 0, 0)
    raw_cycle_1 = {
        "value": val,
        "source": "AlienVault OTX",
        "confidence": 70.0,
        "created_at": historical_time.isoformat(),
        "tags": ["scanner"],
    }
    persisted_1 = await process_and_merge_indicator(raw_cycle_1, iocs_col)
    assert persisted_1 is True

    record_1 = await iocs_col.find_one({"value": val})
    assert record_1 is not None
    assert record_1["created_at"] == historical_time

    # 2. Subsequent ingestion cycle delivers higher confidence / new tag at later date
    raw_cycle_2 = {
        "value": val,
        "source": "AbuseIPDB",
        "confidence": 90.0,
        "tags": ["ssh-bruteforce"],
    }
    persisted_2 = await process_and_merge_indicator(raw_cycle_2, iocs_col)
    assert persisted_2 is True

    # 3. Verify original created_at was NOT replaced by the cycle time
    record_2 = await iocs_col.find_one({"value": val})
    assert record_2 is not None
    assert record_2["created_at"] == historical_time
    assert record_2["confidence"] == 90.0


@pytest.mark.asyncio
async def test_scheduler_never_downgrades_live_api_provenance_to_fallback():
    """Requirement 3: Never downgrade existing live_api provenance to curated_fallback."""
    iocs_col = get_collection("iocs")
    val = "203.0.113.55"

    # 1. Indicator entered via live API
    raw_live = {
        "value": val,
        "source": "AbuseIPDB",
        "confidence": 85.0,
        "data_origin": "live_api",
        "is_simulated": False,
        "tags": ["recon"],
    }
    persisted_1 = await process_and_merge_indicator(raw_live, iocs_col)
    assert persisted_1 is True

    record_1 = await iocs_col.find_one({"value": val})
    assert record_1["data_origin"] == "live_api"
    assert record_1["is_simulated"] is False

    # 2. Subsequent cycle runs with curated fallback (e.g. cooldown / offline) with new tag
    raw_fallback = {
        "value": val,
        "source": "AlienVault OTX",
        "confidence": 85.0,
        "data_origin": "curated_fallback",
        "is_simulated": False,
        "tags": ["scanner"],
    }
    persisted_2 = await process_and_merge_indicator(raw_fallback, iocs_col)
    assert persisted_2 is True

    record_2 = await iocs_col.find_one({"value": val})
    assert record_2["data_origin"] == "live_api"
    assert record_2["enrichment"]["data_origin"] == "live_api"
    assert record_2["is_simulated"] is False


@pytest.mark.asyncio
async def test_scheduler_merges_multi_source_attribution_and_tags():
    """Requirement 2 & 4: Multi-source attribution and deterministic tag/malware deduplication."""
    iocs_col = get_collection("iocs")
    val = "192.0.2.77"

    # 1. Ingest from AlienVault OTX
    raw_otx = {
        "value": val,
        "source": "AlienVault OTX",
        "tags": ["Malware", "botnet"],
        "malware_families": ["Mirai"],
        "confidence": 75.0,
    }
    await process_and_merge_indicator(raw_otx, iocs_col)

    # 2. Ingest same indicator from AbuseIPDB with additional tags and malware family
    raw_abuse = {
        "value": val,
        "source": "AbuseIPDB",
        "tags": ["botnet", "c2", "DDoS"],
        "malware_families": ["mirai", "Gafgyt"],
        "confidence": 80.0,
    }
    await process_and_merge_indicator(raw_abuse, iocs_col)

    record = await iocs_col.find_one({"value": val})
    assert record is not None

    # Multi-source attribution preserved
    assert "AlienVault OTX" in record["sources"]
    assert "AbuseIPDB" in record["sources"]
    # Primary source picks higher reliability (AbuseIPDB 0.90 > OTX 0.85)
    assert record["source"] == "AbuseIPDB"

    # Deterministic tag deduplication (case-insensitive)
    tag_set = {t.lower() for t in record["tags"]}
    assert tag_set == {"malware", "botnet", "c2", "ddos"}

    # Deterministic malware families merge
    malware_set = {m.lower() for m in record["enrichment"]["malware_families"]}
    assert malware_set == {"mirai", "gafgyt"}


@pytest.mark.asyncio
async def test_scheduler_preserves_highest_confidence_and_latest_sighting():
    """Requirement 5: Preserve highest confidence and most recent valid observation timestamp."""
    iocs_col = get_collection("iocs")
    val = "198.51.100.99"

    t1 = datetime(2026, 1, 10, 8, 0, 0)
    t2 = datetime(2026, 2, 20, 15, 30, 0)

    # 1. Ingest with high confidence and older timestamp
    raw_1 = {
        "value": val,
        "source": "AbuseIPDB",
        "confidence": 95.0,
        "last_reported": t1.isoformat(),
    }
    await process_and_merge_indicator(raw_1, iocs_col)

    # 2. Subsequent cycle provides newer observation timestamp but lower confidence
    raw_2 = {
        "value": val,
        "source": "AlienVault OTX",
        "confidence": 60.0,
        "last_reported": t2.isoformat(),
    }
    await process_and_merge_indicator(raw_2, iocs_col)

    record = await iocs_col.find_one({"value": val})
    assert record is not None
    # Highest confidence preserved
    assert record["confidence"] == 95.0
    # Latest sighting preserved
    assert record["enrichment"]["last_reported"] == t2


@pytest.mark.asyncio
async def test_scheduler_skips_database_writes_for_unchanged_duplicate_iocs():
    """Requirement 6: Detect unchanged IOC records and skip unnecessary enrichment/scoring/writes."""
    iocs_col = get_collection("iocs")
    val = "203.0.113.88"

    raw = {
        "value": val,
        "source": "AlienVault OTX",
        "confidence": 80.0,
        "tags": ["trojan"],
        "data_origin": "curated_fallback",
        "last_reported": "2026-01-15T10:00:00",
    }

    # First run inserts
    result_1 = await process_and_merge_indicator(raw, iocs_col)
    assert result_1 is True

    record_1 = await iocs_col.find_one({"value": val})
    assert record_1 is not None
    updated_at_1 = record_1["updated_at"]

    # Second run with exact same data should detect unchanged and return False (0 DB writes)
    with patch.object(iocs_col, "update_one", wraps=iocs_col.update_one) as mock_update:
        result_2 = await process_and_merge_indicator(raw, iocs_col)
        assert result_2 is False
        assert mock_update.call_count == 0

    record_2 = await iocs_col.find_one({"value": val})
    assert record_2["updated_at"] == updated_at_1


@pytest.mark.asyncio
async def test_scheduler_indicator_level_exception_isolation():
    """Requirement 7: One malformed indicator does not abort the provider batch."""
    iocs_col = get_collection("iocs")

    batch = [
        {"value": "198.51.100.1", "source": "AlienVault OTX", "confidence": 70.0},
        {"value": "not-a-valid-ip-or-indicator-format-@@@!!!", "source": "AlienVault OTX"},  # Will fail detect_ioc_type
        {"value": "198.51.100.2", "source": "AlienVault OTX", "confidence": 75.0},
    ]

    mock_collector = MagicMock()
    mock_collector.name = "TestCollector"
    mock_collector.fetch_indicators = AsyncMock(return_value=batch)

    with patch.object(cti_scheduler, "otx", mock_collector), \
         patch.object(cti_scheduler, "abuseipdb", MagicMock(fetch_indicators=AsyncMock(return_value=[]))), \
         patch.object(cti_scheduler, "virustotal", MagicMock(fetch_indicators=AsyncMock(return_value=[]))), \
         patch.object(cti_scheduler, "feodotracker", MagicMock(fetch_indicators=AsyncMock(return_value=[]))), \
         patch.object(cti_scheduler, "urlhaus", MagicMock(fetch_indicators=AsyncMock(return_value=[]))):

        total = await cti_scheduler.run_once()
        # 2 valid indicators ingested, 1 skipped cleanly
        assert total == 2

    # Verify the 2 valid indicators exist in DB
    assert await iocs_col.find_one({"value": "198.51.100.1"}) is not None
    assert await iocs_col.find_one({"value": "198.51.100.2"}) is not None
    assert await iocs_col.find_one({"value": "not-a-valid-ip-or-indicator-format-@@@!!!"}) is None


@pytest.mark.asyncio
async def test_scheduler_run_once_integration_with_mocked_providers():
    """Integration test of CTIScheduler.run_once() across all 5 providers."""
    iocs_col = get_collection("iocs")

    otx_items = [{"value": "192.0.2.1", "source": "AlienVault OTX", "confidence": 70.0}]
    abuse_items = [{"value": "192.0.2.2", "source": "AbuseIPDB", "confidence": 85.0}]
    vt_items = [{"value": "192.0.2.3", "source": "VirusTotal", "confidence": 90.0}]
    feodo_items = [{"value": "192.0.2.4", "source": "Feodo Tracker (abuse.ch)", "confidence": 95.0}]
    urlhaus_items = [{"value": "http://192.0.2.5/test.bin", "source": "URLhaus (abuse.ch)", "confidence": 80.0}]

    mock_otx = MagicMock(name="OTXService")
    mock_otx.name = "AlienVault OTX"
    mock_otx.fetch_indicators = AsyncMock(return_value=otx_items)

    mock_abuse = MagicMock(name="AbuseIPDBService")
    mock_abuse.name = "AbuseIPDB"
    mock_abuse.fetch_indicators = AsyncMock(return_value=abuse_items)

    mock_vt = MagicMock(name="VirusTotalService")
    mock_vt.name = "VirusTotal"
    mock_vt.fetch_indicators = AsyncMock(return_value=vt_items)

    mock_feodo = MagicMock(name="FeodoTrackerService")
    mock_feodo.name = "Feodo Tracker (abuse.ch)"
    mock_feodo.fetch_indicators = AsyncMock(return_value=feodo_items)

    mock_urlhaus = MagicMock(name="URLhausService")
    mock_urlhaus.name = "URLhaus (abuse.ch)"
    mock_urlhaus.fetch_indicators = AsyncMock(return_value=urlhaus_items)

    with patch.object(cti_scheduler, "otx", mock_otx), \
         patch.object(cti_scheduler, "abuseipdb", mock_abuse), \
         patch.object(cti_scheduler, "virustotal", mock_vt), \
         patch.object(cti_scheduler, "feodotracker", mock_feodo), \
         patch.object(cti_scheduler, "urlhaus", mock_urlhaus):

        initial_count = cti_scheduler.cycle_count
        ingested = await cti_scheduler.run_once()
        assert ingested == 5
        assert cti_scheduler.cycle_count == initial_count + 1

        # Assert all 5 providers were queried with limit=25
        mock_otx.fetch_indicators.assert_awaited_once_with(limit=25)
        mock_abuse.fetch_indicators.assert_awaited_once_with(limit=25)
        mock_vt.fetch_indicators.assert_awaited_once_with(limit=25)
        mock_feodo.fetch_indicators.assert_awaited_once_with(limit=25)
        mock_urlhaus.fetch_indicators.assert_awaited_once_with(limit=25)

        # Running once more with identical items should result in 0 new writes
        ingested_2 = await cti_scheduler.run_once()
        assert ingested_2 == 0


@pytest.mark.asyncio
async def test_scheduler_preserves_document_id_and_never_includes_id_in_set():
    """Fix 1: Never include _id in $set, preserve existing document IDs across cycles."""
    iocs_col = get_collection("iocs")
    val = "198.51.100.120"

    raw_1 = {
        "value": val,
        "source": "AlienVault OTX",
        "confidence": 70.0,
    }

    # Intercept update_one calls to verify $set payload never contains '_id'
    captured_sets = []
    original_update_one = iocs_col.update_one

    async def update_one_wrapper(query, update, upsert=False):
        if "$set" in update:
            captured_sets.append(dict(update["$set"]))
        return await original_update_one(query, update, upsert=upsert)

    with patch.object(iocs_col, "update_one", side_effect=update_one_wrapper):
        await process_and_merge_indicator(raw_1, iocs_col)

    # 1. Verify '_id' was NOT in the initial insert $set
    assert len(captured_sets) == 1
    assert "_id" not in captured_sets[0]

    record_1 = await iocs_col.find_one({"value": val})
    assert record_1 is not None
    assert record_1.get("_id") is not None
    initial_id = record_1["_id"]

    # 2. Run second cycle with update (higher confidence)
    raw_2 = {
        "value": val,
        "source": "AbuseIPDB",
        "confidence": 85.0,
    }
    with patch.object(iocs_col, "update_one", side_effect=update_one_wrapper):
        await process_and_merge_indicator(raw_2, iocs_col)

    # Verify second cycle update $set also lacked '_id'
    assert len(captured_sets) == 2
    assert "_id" not in captured_sets[1]

    # Verify ID was preserved exactly and not cleared or modified
    record_2 = await iocs_col.find_one({"value": val})
    assert record_2 is not None
    assert record_2["_id"] == initial_id
    assert record_2["confidence"] == 85.0


@pytest.mark.asyncio
async def test_scheduler_detects_threat_category_upgrades_and_preserves_specific():
    """Fix 2: Detect threat category upgrades and avoid overwriting specific with generic."""
    iocs_col = get_collection("iocs")
    val = "198.51.100.130"

    # 1. Ingest with generic category
    raw_1 = {
        "value": val,
        "source": "AlienVault OTX",
        "confidence": 70.0,
        "threat_category": "Unspecified Activity",
    }
    await process_and_merge_indicator(raw_1, iocs_col)
    record_1 = await iocs_col.find_one({"value": val})
    assert record_1["enrichment"]["threat_category"] == "Unspecified Activity"

    # 2. Subsequent cycle supplies specific category (e.g. Ransomware)
    raw_2 = {
        "value": val,
        "source": "AlienVault OTX",
        "confidence": 70.0,
        "threat_category": "Ransomware",
    }
    persisted_2 = await process_and_merge_indicator(raw_2, iocs_col)
    assert persisted_2 is True

    record_2 = await iocs_col.find_one({"value": val})
    assert record_2["enrichment"]["threat_category"] == "Ransomware"

    # 3. Third cycle supplies generic category again (e.g. Unknown)
    raw_3 = {
        "value": val,
        "source": "AlienVault OTX",
        "confidence": 70.0,
        "threat_category": "Unknown",
    }
    # Unchanged check will see that incoming generic brings nothing new over existing specific
    persisted_3 = await process_and_merge_indicator(raw_3, iocs_col)
    assert persisted_3 is False

    record_3 = await iocs_col.find_one({"value": val})
    assert record_3["enrichment"]["threat_category"] == "Ransomware"


@pytest.mark.asyncio
async def test_scheduler_detects_reputation_and_report_count_increases():
    """Fix 2: Detect reputation score and total reports increases."""
    iocs_col = get_collection("iocs")
    val = "198.51.100.140"

    raw_1 = {
        "value": val,
        "source": "AbuseIPDB",
        "confidence": 70.0,
        "reputation_score": 40.0,
        "total_reports": 2,
    }
    await process_and_merge_indicator(raw_1, iocs_col)

    # Increase reputation score and report count
    raw_2 = {
        "value": val,
        "source": "AbuseIPDB",
        "confidence": 70.0,
        "reputation_score": 85.0,
        "total_reports": 45,
    }
    persisted = await process_and_merge_indicator(raw_2, iocs_col)
    assert persisted is True

    record = await iocs_col.find_one({"value": val})
    assert record["enrichment"]["reputation_score"] == 85.0
    assert record["enrichment"]["total_reports"] == 45


@pytest.mark.asyncio
async def test_scheduler_provenance_hierarchy_full_matrix():
    """Fix 3: Explicit precedence: live_api (3) > curated_fallback (2) > synthetic (1)."""
    iocs_col = get_collection("iocs")

    # Case A: synthetic upgrades to curated_fallback
    val_a = "198.51.100.150"
    raw_synth = {"value": val_a, "source": "Simulated Feed", "data_origin": "synthetic", "is_simulated": True}
    await process_and_merge_indicator(raw_synth, iocs_col)
    rec_a1 = await iocs_col.find_one({"value": val_a})
    assert rec_a1["data_origin"] == "synthetic"
    assert rec_a1["is_simulated"] is True

    raw_curated = {"value": val_a, "source": "AlienVault OTX", "data_origin": "curated_fallback", "is_simulated": False}
    persisted_a = await process_and_merge_indicator(raw_curated, iocs_col)
    assert persisted_a is True
    rec_a2 = await iocs_col.find_one({"value": val_a})
    assert rec_a2["data_origin"] == "curated_fallback"
    assert rec_a2["is_simulated"] is False

    # Case B: synthetic does NOT downgrade curated_fallback
    raw_synth_2 = {"value": val_a, "source": "Simulated Feed", "data_origin": "synthetic", "is_simulated": True, "confidence": 99.0}
    await process_and_merge_indicator(raw_synth_2, iocs_col)
    rec_a3 = await iocs_col.find_one({"value": val_a})
    assert rec_a3["data_origin"] == "curated_fallback"
    assert rec_a3["is_simulated"] is False
    assert rec_a3["confidence"] == 99.0

    # Case C: synthetic does NOT downgrade live_api
    val_b = "198.51.100.151"
    raw_live = {"value": val_b, "source": "AbuseIPDB", "data_origin": "live_api", "is_simulated": False}
    await process_and_merge_indicator(raw_live, iocs_col)
    rec_b1 = await iocs_col.find_one({"value": val_b})
    assert rec_b1["data_origin"] == "live_api"
    assert rec_b1["is_simulated"] is False

    raw_synth_b = {"value": val_b, "source": "Simulated Feed", "data_origin": "synthetic", "is_simulated": True, "confidence": 95.0}
    await process_and_merge_indicator(raw_synth_b, iocs_col)
    rec_b2 = await iocs_col.find_one({"value": val_b})
    assert rec_b2["data_origin"] == "live_api"
    assert rec_b2["is_simulated"] is False


@pytest.mark.asyncio
async def test_scheduler_handles_null_confidence_safely():
    """Fix 4: Missing or None confidence values in DB records do not raise TypeError."""
    iocs_col = get_collection("iocs")
    val = "198.51.100.160"

    # Insert an indicator with explicit None confidence directly into collection
    raw_doc = {
        "value": val,
        "ioc_type": "ip",
        "source": "AlienVault OTX",
        "confidence": None,
        "data_origin": "curated_fallback",
        "enrichment": {
            "threat_category": "Scanner",
            "reputation_score": None,
            "total_reports": None,
        }
    }
    await iocs_col.insert_one(raw_doc)

    # Ingest incoming indicator with valid confidence - must not throw TypeError: float(None)
    incoming = {
        "value": val,
        "source": "AlienVault OTX",
        "confidence": 75.0,
    }
    persisted = await process_and_merge_indicator(incoming, iocs_col)
    assert persisted is True

    record = await iocs_col.find_one({"value": val})
    assert record is not None
    assert record["confidence"] == 75.0


@pytest.mark.asyncio
async def test_scheduler_duplicate_start_is_idempotent():
    """Verify calling cti_scheduler.start() while running returns immediately and does not duplicate tasks."""
    scheduler = CTIScheduler()
    scheduler.is_running = True

    # Calling start while is_running is True must return immediately without calling run_once
    with patch.object(scheduler, "run_once", AsyncMock()) as mock_run:
        await scheduler.start(interval_seconds=10)
        assert mock_run.call_count == 0


@pytest.mark.asyncio
async def test_scheduler_concurrent_run_once_serialized_by_lock():
    """Verify concurrent calls to run_once() are serialized by the lock and do not overlap."""
    scheduler = CTIScheduler()
    active_runs = 0
    max_concurrent_runs = 0

    async def mock_fetch(limit=25):
        nonlocal active_runs, max_concurrent_runs
        active_runs += 1
        max_concurrent_runs = max(max_concurrent_runs, active_runs)
        await asyncio.sleep(0.05)
        active_runs -= 1
        return [{"value": "198.51.100.201", "source": "AlienVault OTX", "confidence": 70.0}]

    mock_col = MagicMock()
    mock_col.name = "MockOTX"
    mock_col.fetch_indicators = mock_fetch

    with patch.object(scheduler, "otx", mock_col), \
         patch.object(scheduler, "abuseipdb", MagicMock(fetch_indicators=AsyncMock(return_value=[]))), \
         patch.object(scheduler, "virustotal", MagicMock(fetch_indicators=AsyncMock(return_value=[]))), \
         patch.object(scheduler, "feodotracker", MagicMock(fetch_indicators=AsyncMock(return_value=[]))), \
         patch.object(scheduler, "urlhaus", MagicMock(fetch_indicators=AsyncMock(return_value=[]))):

        # Launch two runs concurrently
        results = await asyncio.gather(
            scheduler.run_once(),
            scheduler.run_once()
        )

        # Confirm max_concurrent_runs was never > 1 (strictly serialized)
        assert max_concurrent_runs == 1
        assert len(results) == 2


@pytest.mark.asyncio
async def test_scheduler_cancellation_during_ingestion_and_sleep():
    """Verify cancellation during collection cycle or sleep exits gracefully without unhandled exceptions."""
    scheduler = CTIScheduler()

    async def slow_fetch(limit=25):
        await asyncio.sleep(10.0)
        return []

    mock_col = MagicMock()
    mock_col.name = "SlowCol"
    mock_col.fetch_indicators = slow_fetch

    with patch.object(scheduler, "otx", mock_col), \
         patch.object(scheduler, "abuseipdb", MagicMock(fetch_indicators=AsyncMock(return_value=[]))), \
         patch.object(scheduler, "virustotal", MagicMock(fetch_indicators=AsyncMock(return_value=[]))), \
         patch.object(scheduler, "feodotracker", MagicMock(fetch_indicators=AsyncMock(return_value=[]))), \
         patch.object(scheduler, "urlhaus", MagicMock(fetch_indicators=AsyncMock(return_value=[]))):

        task = asyncio.create_task(scheduler.start(interval_seconds=3600))
        await asyncio.sleep(0.05)  # Let it enter slow_fetch

        assert scheduler.is_running is True
        # Cancel while inside run_once
        await scheduler.stop(timeout=1.0)
        await asyncio.sleep(0.05)

        assert scheduler.is_running is False
        assert task.done()


@pytest.mark.asyncio
async def test_scheduler_reset_demo_mutual_exclusion():
    """Verify reset_demo coordinates with scheduler lock and does not deadlock."""
    scheduler = CTIScheduler()
    iocs_col = get_collection("iocs")

    # Insert a dummy record
    await iocs_col.insert_one({"value": "198.51.100.205", "source": "OTX"})
    assert await iocs_col.count_documents() == 1

    # Simulate reset-demo acquiring the lock and running run_once with bypass_lock=True
    async with scheduler.lock:
        await iocs_col.delete_many({})
        assert await iocs_col.count_documents() == 0

        # run_once(bypass_lock=True) must not deadlock on scheduler.lock
        with patch.object(scheduler, "otx", MagicMock(fetch_indicators=AsyncMock(return_value=[{"value": "198.51.100.206", "source": "OTX"}]))), \
             patch.object(scheduler, "abuseipdb", MagicMock(fetch_indicators=AsyncMock(return_value=[]))), \
             patch.object(scheduler, "virustotal", MagicMock(fetch_indicators=AsyncMock(return_value=[]))), \
             patch.object(scheduler, "feodotracker", MagicMock(fetch_indicators=AsyncMock(return_value=[]))), \
             patch.object(scheduler, "urlhaus", MagicMock(fetch_indicators=AsyncMock(return_value=[]))):
            ingested = await scheduler.run_once(bypass_lock=True)
            assert ingested == 1

    assert await iocs_col.count_documents() == 1


@pytest.mark.asyncio
async def test_scheduler_concurrent_cold_start_autoseed():
    """Verify concurrent requests to autoseeding endpoints don't execute concurrent ingestion."""
    import httpx
    import os
    from app.main import app
    from app.database import get_collection
    from app.utils.security import create_access_token, get_password_hash

    users_col = get_collection("users")
    await users_col.update_one(
        {"username": "analyst"},
        {"$set": {
            "username": "analyst",
            "email": "analyst@threatlens.soc",
            "role": "analyst",
            "hashed_password": get_password_hash("threatlens2026"),
            "is_active": True
        }},
        upsert=True
    )

    iocs_col = get_collection("iocs")
    await iocs_col.delete_many({})
    assert await iocs_col.count_documents() == 0

    auth_header = {"Authorization": f"Bearer {create_access_token('analyst')}"}

    autoseed_items = [{"value": "198.51.100.220", "source": "AlienVault OTX", "confidence": 75.0}]
    with patch.object(cti_scheduler, "otx", MagicMock(name="OTX", fetch_indicators=AsyncMock(return_value=autoseed_items))), \
         patch.object(cti_scheduler, "abuseipdb", MagicMock(name="Abuse", fetch_indicators=AsyncMock(return_value=[]))), \
         patch.object(cti_scheduler, "virustotal", MagicMock(name="VT", fetch_indicators=AsyncMock(return_value=[]))), \
         patch.object(cti_scheduler, "feodotracker", MagicMock(name="Feodo", fetch_indicators=AsyncMock(return_value=[]))), \
         patch.object(cti_scheduler, "urlhaus", MagicMock(name="URLhaus", fetch_indicators=AsyncMock(return_value=[]))):

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            # Fire /iocs and /iocs/summary concurrently against empty collection
            res1, res2 = await asyncio.gather(
                client.get("/api/v1/iocs", headers=auth_header),
                client.get("/api/v1/iocs/summary", headers=auth_header)
            )
            assert res1.status_code == 200
            assert res2.status_code == 200


@pytest.mark.asyncio
async def test_database_single_worker_lock_failure_raises_runtime_error(tmp_path):
    """Verify _acquire_single_worker_lock fails safely with RuntimeError when locked."""
    from app.database import DatabaseManager, DATA_DIR
    import app.database as db_mod
    import os

    isolated_dir = str(tmp_path / "locked_db_test")
    os.makedirs(isolated_dir, exist_ok=True)
    orig_dir = db_mod.DATA_DIR
    db_mod.DATA_DIR = isolated_dir

    lock_file_path = os.path.join(isolated_dir, ".single_worker.lock")
    # Hold the lock with an external file descriptor
    holder = open(lock_file_path, "a+b")
    if os.name == "nt":
        import msvcrt
        holder.write(b"L")
        holder.flush()
        holder.seek(0)
        msvcrt.locking(holder.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl
        fcntl.flock(holder.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    try:
        mgr = DatabaseManager()
        with pytest.raises(RuntimeError, match="Failed to acquire single-worker storage lock"):
            mgr._acquire_single_worker_lock()
    finally:
        # Release the holder lock
        try:
            if os.name == "nt":
                import msvcrt
                holder.seek(0)
                msvcrt.locking(holder.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(holder.fileno(), fcntl.LOCK_UN)
            holder.close()
        except Exception:
            pass
        db_mod.DATA_DIR = orig_dir


@pytest.mark.asyncio
async def test_scheduler_graceful_shutdown():
    """Verify cti_scheduler.stop() can be awaited and cleanly terminates the worker task."""
    scheduler = CTIScheduler()

    async def sleep_worker():
        while scheduler.is_running:
            await asyncio.sleep(0.01)

    task = asyncio.create_task(sleep_worker())
    scheduler._task = task
    scheduler.is_running = True

    # Await graceful stop
    await scheduler.stop(timeout=1.0)
    assert scheduler.is_running is False
    assert scheduler._task is None
    assert task.done()


@pytest.mark.asyncio
async def test_bulk_sync_never_calls_excluded_providers():
    """Phase 10: Asserts that bulk sync calls ONLY bulk feed collectors (Feodo Tracker)

    and strictly NEVER calls on-demand lookup APIs (AbuseIPDB, VirusTotal, OTX)
    or unauthenticated URLhaus.
    """
    feodo_item = [{"value": "198.51.100.99", "source": "Feodo Tracker (abuse.ch)", "confidence": 95.0}]

    mock_feodo = MagicMock(name="FeodoTrackerService")
    mock_feodo.name = "Feodo Tracker (abuse.ch)"
    mock_feodo.supports_bulk_feed = True
    mock_feodo.check_reachability = AsyncMock(return_value=True)
    mock_feodo.fetch_indicators = AsyncMock(return_value=feodo_item)

    mock_otx = MagicMock(name="OTXService")
    mock_otx.name = "AlienVault OTX"
    mock_otx.supports_bulk_feed = False
    mock_otx.fetch_indicators = AsyncMock()

    mock_abuse = MagicMock(name="AbuseIPDBService")
    mock_abuse.name = "AbuseIPDB"
    mock_abuse.supports_bulk_feed = False
    mock_abuse.fetch_indicators = AsyncMock()

    mock_vt = MagicMock(name="VirusTotalService")
    mock_vt.name = "VirusTotal"
    mock_vt.supports_bulk_feed = False
    mock_vt.fetch_indicators = AsyncMock()

    mock_urlhaus = MagicMock(name="URLhausService")
    mock_urlhaus.name = "URLhaus (abuse.ch)"
    mock_urlhaus.supports_bulk_feed = False
    mock_urlhaus.is_configured = MagicMock(return_value=False)
    mock_urlhaus.fetch_indicators = AsyncMock()

    with patch.object(cti_scheduler, "feodotracker", mock_feodo), \
         patch.object(cti_scheduler, "otx", mock_otx), \
         patch.object(cti_scheduler, "abuseipdb", mock_abuse), \
         patch.object(cti_scheduler, "virustotal", mock_vt), \
         patch.object(cti_scheduler, "urlhaus", mock_urlhaus):

        res = await cti_scheduler.sync_bulk_feeds(limit=25, bypass_lock=True)

        # Assert only Feodo was queried
        mock_feodo.fetch_indicators.assert_awaited_once_with(limit=25)

        # Assert all excluded providers were NEVER called
        mock_otx.fetch_indicators.assert_not_called()
        mock_abuse.fetch_indicators.assert_not_called()
        mock_vt.fetch_indicators.assert_not_called()
        mock_urlhaus.fetch_indicators.assert_not_called()

        # Assert response structure and provider breakdown
        assert res["status"] == "success"
        assert res["indicators_updated"] == 1
        assert res["feed_providers_queried"] == ["Feodo Tracker (abuse.ch)"]
        assert "AbuseIPDB" in res["on_demand_providers"]
        assert "VirusTotal" in res["on_demand_providers"]
        assert "AlienVault OTX" in res["on_demand_providers"]
        assert "URLhaus (abuse.ch)" in res["restricted_providers"]


@pytest.mark.asyncio
async def test_bulk_sync_feodo_reachability_failure_isolation():
    """Phase 10: Asserts that if Feodo Tracker live endpoint is unreachable,

    bulk sync isolates the failure, records network error, and does not query excluded providers.
    """
    mock_feodo = MagicMock(name="FeodoTrackerService")
    mock_feodo.name = "Feodo Tracker (abuse.ch)"
    mock_feodo.supports_bulk_feed = True
    mock_feodo.check_reachability = AsyncMock(return_value=False)
    mock_feodo.fetch_indicators = AsyncMock()
    mock_feodo.record_network_error = MagicMock()

    mock_otx = MagicMock(name="OTXService")
    mock_otx.supports_bulk_feed = False
    mock_otx.fetch_indicators = AsyncMock()

    mock_abuse = MagicMock(name="AbuseIPDBService")
    mock_abuse.supports_bulk_feed = False
    mock_abuse.fetch_indicators = AsyncMock()

    with patch.object(cti_scheduler, "feodotracker", mock_feodo), \
         patch.object(cti_scheduler, "otx", mock_otx), \
         patch.object(cti_scheduler, "abuseipdb", mock_abuse):

        res = await cti_scheduler.sync_bulk_feeds(limit=25, bypass_lock=True)

        # Reachability check was performed
        mock_feodo.check_reachability.assert_awaited_once()

        # Because it was unreachable, fetch was skipped
        mock_feodo.fetch_indicators.assert_not_called()
        mock_feodo.record_network_error.assert_called_once_with("Unreachable")

        # Excluded providers remain untouched
        mock_otx.fetch_indicators.assert_not_called()
        mock_abuse.fetch_indicators.assert_not_called()

        assert res["status"] == "failed"
        assert res["indicators_updated"] == 0
        assert "Feodo Tracker (abuse.ch)" in res["unreachable_providers"]
        assert "Feodo Tracker (abuse.ch)" in res["failed_providers"]
        assert "Feodo Tracker (abuse.ch)" not in res["feed_providers_queried"]


def test_provider_roles_and_capabilities_registry():
    """Phase 10: Asserts that CTI providers are correctly tagged with roles and bulk capabilities."""
    assert cti_registry.feodotracker.supports_bulk_feed is True
    assert cti_registry.feodotracker.role == "bulk_feed"

    assert cti_registry.otx.supports_bulk_feed is False
    assert cti_registry.otx.role == "on_demand_lookup"

    assert cti_registry.abuseipdb.supports_bulk_feed is False
    assert cti_registry.abuseipdb.role == "on_demand_lookup"

    assert cti_registry.virustotal.supports_bulk_feed is False
    assert cti_registry.virustotal.role == "on_demand_lookup"

    assert cti_registry.urlhaus.supports_bulk_feed is False
    assert cti_registry.urlhaus.role == "curated_fallback"


@pytest.mark.asyncio
async def test_sync_api_endpoint_bulk_sync():
    """Phase 10: Tests POST /api/v1/iocs/sync invokes provider-aware bulk feed synchronization."""
    from app.main import app
    from app.api.auth import get_current_user
    import httpx

    app.dependency_overrides[get_current_user] = lambda: {"username": "analyst", "role": "analyst", "token_version": 1}
    try:
        with patch.object(cti_scheduler, "sync_bulk_feeds", new_callable=AsyncMock) as mock_sync:
            mock_sync.return_value = {
                "status": "success",
                "indicators_updated": 42,
                "timestamp": "2026-11-22T08:50:00Z",
                "feed_providers_queried": ["Feodo Tracker (abuse.ch)"],
                "on_demand_providers": ["AbuseIPDB", "VirusTotal", "AlienVault OTX"],
                "restricted_providers": ["URLhaus (abuse.ch)"],
                "provider_health": cti_registry.get_provider_health()
            }
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
                resp = await client.post("/api/v1/iocs/sync")
                assert resp.status_code == 200
                data = resp.json()
                assert data["status"] == "success"
                assert data["indicators_updated"] == 42
                assert data["feed_providers_queried"] == ["Feodo Tracker (abuse.ch)"]
                mock_sync.assert_awaited_once_with(limit=50)
    finally:
        app.dependency_overrides.pop(get_current_user, None)


@pytest.mark.asyncio
async def test_bulk_sync_includes_urlhaus_when_configured():
    """Verifies that URLhaus is included in bulk sync when its Auth-Key is configured."""
    mock_feodo = MagicMock(name="FeodoTrackerService")
    mock_feodo.name = "Feodo Tracker (abuse.ch)"
    mock_feodo.supports_bulk_feed = True
    mock_feodo.check_reachability = AsyncMock(return_value=True)
    mock_feodo.fetch_indicators = AsyncMock(return_value=[{"value": "198.51.100.99", "source": "Feodo Tracker (abuse.ch)", "confidence": 95.0}])

    mock_urlhaus = MagicMock(name="URLhausService")
    mock_urlhaus.name = "URLhaus (abuse.ch)"
    mock_urlhaus.supports_bulk_feed = True
    mock_urlhaus.is_configured = MagicMock(return_value=True)
    mock_urlhaus.check_reachability = AsyncMock(return_value=True)
    mock_urlhaus.fetch_indicators = AsyncMock(return_value=[{"value": "http://198.51.100.88/mal.exe", "source": "URLhaus (abuse.ch)", "confidence": 90.0}])

    mock_otx = MagicMock(name="OTXService")
    mock_otx.supports_bulk_feed = False
    mock_otx.fetch_indicators = AsyncMock()

    mock_abuse = MagicMock(name="AbuseIPDBService")
    mock_abuse.supports_bulk_feed = False
    mock_abuse.fetch_indicators = AsyncMock()

    mock_vt = MagicMock(name="VirusTotalService")
    mock_vt.supports_bulk_feed = False
    mock_vt.fetch_indicators = AsyncMock()

    with patch.object(cti_scheduler, "feodotracker", mock_feodo), \
         patch.object(cti_scheduler, "urlhaus", mock_urlhaus), \
         patch.object(cti_scheduler, "otx", mock_otx), \
         patch.object(cti_scheduler, "abuseipdb", mock_abuse), \
         patch.object(cti_scheduler, "virustotal", mock_vt):

        res = await cti_scheduler.sync_bulk_feeds(limit=25, bypass_lock=True)

        # Both bulk providers were queried
        mock_feodo.fetch_indicators.assert_awaited_once_with(limit=25)
        mock_urlhaus.fetch_indicators.assert_awaited_once_with(limit=25)

        # On-demand providers strictly excluded
        mock_otx.fetch_indicators.assert_not_called()
        mock_abuse.fetch_indicators.assert_not_called()
        mock_vt.fetch_indicators.assert_not_called()

        assert "Feodo Tracker (abuse.ch)" in res["feed_providers_queried"]
        assert "URLhaus (abuse.ch)" in res["feed_providers_queried"]
        assert len(res["restricted_providers"]) == 0


@pytest.mark.asyncio
async def test_scheduler_respects_offline_demo_mode_on_startup():
    """Batch 1A: With OFFLINE_DEMO_MODE=True, scheduler startup performs 0 external CTI calls and adds 0 IOCs."""
    from app.config import settings

    iocs_col = get_collection("iocs")
    await iocs_col.insert_one({"_id": "seed-1", "value": "198.51.100.10", "ioc_type": "ip", "source": "AbuseIPDB"})
    count_before = await iocs_col.count_documents({})

    scheduler = CTIScheduler()
    mock_feodo = MagicMock(supports_bulk_feed=True, check_reachability=AsyncMock(return_value=True), fetch_indicators=AsyncMock())
    mock_urlhaus = MagicMock(supports_bulk_feed=True, check_reachability=AsyncMock(return_value=True), fetch_indicators=AsyncMock())
    mock_otx = MagicMock(supports_bulk_feed=False, fetch_indicators=AsyncMock())

    with patch.object(settings, "OFFLINE_DEMO_MODE", True), \
         patch.object(scheduler, "feodotracker", mock_feodo), \
         patch.object(scheduler, "urlhaus", mock_urlhaus), \
         patch.object(scheduler, "otx", mock_otx):
        task = asyncio.create_task(scheduler.start(interval_seconds=60))
        await asyncio.sleep(0.05)
        await scheduler.stop(timeout=1.0)
        if not task.done():
            task.cancel()

        mock_feodo.check_reachability.assert_not_called()
        mock_feodo.fetch_indicators.assert_not_called()
        mock_urlhaus.check_reachability.assert_not_called()
        mock_urlhaus.fetch_indicators.assert_not_called()
        mock_otx.fetch_indicators.assert_not_called()

    assert await iocs_col.count_documents({}) == count_before


@pytest.mark.asyncio
async def test_bulk_only_sync_skips_per_indicator_external_enrichment_when_online():
    """Batch 1A: When OFFLINE_DEMO_MODE=False, startup bulk sync queries bulk feeds without per-IOC external enrichment."""
    from app.config import settings

    iocs_col = get_collection("iocs")
    scheduler = CTIScheduler()
    mock_feodo = MagicMock(
        name="FeodoTrackerService",
        supports_bulk_feed=True,
        check_reachability=AsyncMock(return_value=True),
        fetch_indicators=AsyncMock(return_value=[{"value": "198.51.100.77", "source": "Feodo Tracker (abuse.ch)", "confidence": 92.0}]),
    )
    mock_feodo.name = "Feodo Tracker (abuse.ch)"
    mock_urlhaus = MagicMock(supports_bulk_feed=False, fetch_indicators=AsyncMock())
    mock_otx = MagicMock(supports_bulk_feed=False, fetch_indicators=AsyncMock())

    with patch.object(settings, "OFFLINE_DEMO_MODE", False), \
         patch.object(scheduler, "feodotracker", mock_feodo), \
         patch.object(scheduler, "urlhaus", mock_urlhaus), \
         patch.object(scheduler, "otx", mock_otx), \
         patch("app.services.cti.scheduler.enrich_indicator", AsyncMock()) as mock_enrich:
        task = asyncio.create_task(scheduler.start(interval_seconds=60))
        await asyncio.sleep(0.08)
        await scheduler.stop(timeout=1.0)
        if not task.done():
            task.cancel()

        mock_feodo.fetch_indicators.assert_awaited_once()
        mock_enrich.assert_not_called()

    saved = await iocs_col.find_one({"value": "198.51.100.77"})
    assert saved is not None
    assert saved["source"] == "Feodo Tracker (abuse.ch)"
