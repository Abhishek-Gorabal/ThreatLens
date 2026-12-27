"""
Phase 4 tests for narrowed JSON mirror batching in global correlation.
Verifies:
1. Batch flush count: exactly 1 _save_json_mirror call per modified collection.
2. Zero matches: 0 mirror flushes.
3. Mid-batch SQLite failure: failed IOC rolls back atomically while prior committed IOCs flush to JSON.
4. Permanent mirror failure & recovery: SQLite authoritative, _mirror_dirty/_last_mirror_error/storage_health accurate,
   no dangling .tmp files, sync_json_mirror() recovers cleanly.
5. Concurrent requests: run_global_correlation() + process_live_telemetry_event() stay consistent with valid JSON.
6. Immediate single-event persistence: process_live_telemetry_event() still flushes JSON mirror immediately.
7. Non-ResilientCollection / MongoDB-style fallback compatibility with flush_mirror=False.
"""

import asyncio
import json
import os
from datetime import datetime, timedelta
from unittest.mock import patch

import pytest

import app.database as database
from app.database import (
    ResilientCollection,
    db_manager,
    get_collection,
    persist_ioc_and_correlation_atomically,
)
from app.models.alert import TelemetryLog, TelemetrySourceType
from app.services.correlation_engine import CorrelationEngine
from app.services.normalization import normalize_raw_indicator
from app.services.risk_scorer import calculate_risk_score


def _make_ip_ioc_doc(ioc_id: str, ip: str, now: datetime) -> dict:
    ioc = normalize_raw_indicator({
        "value": ip,
        "ioc_type": "ip",
        "source": "AbuseIPDB",
        "confidence": 85.0,
        "severity": "HIGH",
        "reputation_score": 80.0,
        "last_reported": now.isoformat() + "Z",
    })
    orig_risk = calculate_risk_score(ioc, correlation_strength=None, ml_anomaly_score=None)
    ioc.risk = orig_risk
    ioc.severity = orig_risk.severity_label
    doc = ioc.model_dump(by_alias=True)
    doc["_id"] = ioc_id
    return doc


@pytest.mark.asyncio
async def test_batch_flush_count_and_exact_mirror_sync(monkeypatch):
    """20 matched IOCs trigger exactly 1 mirror write for iocs and 1 for correlations."""
    iocs_col = get_collection("iocs")
    tel_col = get_collection("telemetry")
    corr_col = get_collection("correlations")
    now = datetime.utcnow()

    ioc_docs = [_make_ip_ioc_doc(f"p4-ioc-{i:02d}", f"198.51.100.{i + 1}", now) for i in range(20)]
    await iocs_col.insert_many(ioc_docs)

    tel_docs = [
        {
            "_id": f"p4-tel-{i:02d}",
            "timestamp": now - timedelta(seconds=i),
            "source_type": "firewall",
            "src_ip": f"10.0.0.{i + 1}",
            "dst_ip": f"198.51.100.{i + 1}",
            "action": "ALERT",
            "host_name": f"ws-{i:02d}",
            "is_simulated": False,
            "data_origin": "imported_file",
        }
        for i in range(20)
    ]
    await tel_col.insert_many(tel_docs)

    flush_counts = {"iocs": 0, "correlations": 0}
    orig_save = ResilientCollection._save_json_mirror

    def counting_save(self):
        flush_counts[self.name] = flush_counts.get(self.name, 0) + 1
        return orig_save(self)

    monkeypatch.setattr(ResilientCollection, "_save_json_mirror", counting_save)

    engine = CorrelationEngine()
    results = await engine.run_global_correlation()

    assert len(results) == 20
    assert flush_counts["iocs"] == 1
    assert flush_counts["correlations"] == 1
    assert iocs_col._mirror_dirty is False
    assert corr_col._mirror_dirty is False

    # JSON mirrors match SQLite-loaded state row-for-row
    iocs_json = json.loads(open(iocs_col.file_path, "r", encoding="utf-8").read())
    corr_json = json.loads(open(corr_col.file_path, "r", encoding="utf-8").read())
    assert len(iocs_json) == 20
    assert len(corr_json) == 20
    reloaded_corr = ResilientCollection("correlations")
    assert {d["ioc_value"] for d in corr_json} == {d["ioc_value"] for d in reloaded_corr.data}
    assert all(d.get("risk", {}).get("correlation_factor", 0.0) > 0.0 for d in iocs_json)


@pytest.mark.asyncio
async def test_zero_matches_perform_zero_mirror_flushes(monkeypatch):
    """When no IOC matches telemetry, neither collection flushes a JSON mirror."""
    iocs_col = get_collection("iocs")
    tel_col = get_collection("telemetry")
    corr_col = get_collection("correlations")
    now = datetime.utcnow()

    await iocs_col.insert_one(_make_ip_ioc_doc("p4-nomatch-ioc", "203.0.113.10", now))
    await tel_col.insert_one({
        "_id": "p4-nomatch-tel",
        "timestamp": now,
        "source_type": "firewall",
        "src_ip": "10.1.1.1",
        "dst_ip": "8.8.8.8",
        "action": "ALLOW",
        "host_name": "ws-clean",
    })

    flush_calls = []
    orig_save = ResilientCollection._save_json_mirror

    def spy_save(self):
        flush_calls.append(self.name)
        return orig_save(self)

    monkeypatch.setattr(ResilientCollection, "_save_json_mirror", spy_save)

    engine = CorrelationEngine()
    results = await engine.run_global_correlation()

    assert results == []
    assert flush_calls == []
    assert await corr_col.count_documents({}) == 0


@pytest.mark.asyncio
async def test_mid_batch_sqlite_failure_rolls_back_failed_ioc_and_flushes_prior_commits():
    """Failure on IOC #2 rolls back IOC #2 atomically while IOC #1 (committed) is flushed to JSON in finally."""
    iocs_col = get_collection("iocs")
    tel_col = get_collection("telemetry")
    corr_col = get_collection("correlations")
    now = datetime.utcnow()

    docs = [
        _make_ip_ioc_doc("p4-mb-1", "198.51.100.101", now),
        _make_ip_ioc_doc("p4-mb-2", "198.51.100.102", now),
        _make_ip_ioc_doc("p4-mb-3", "198.51.100.103", now),
    ]
    orig_scores = {d["_id"]: d["risk"]["final_score"] for d in docs}
    await iocs_col.insert_many(docs)

    await tel_col.insert_many([
        {
            "_id": f"p4-mb-t-{i}",
            "timestamp": now - timedelta(seconds=i),
            "source_type": "firewall",
            "src_ip": f"10.2.0.{i + 1}",
            "dst_ip": f"198.51.100.{101 + i}",
            "action": "ALERT",
            "host_name": f"ws-mb-{i}",
        }
        for i in range(3)
    ])

    orig_set_meta = corr_col._set_meta_state
    calls = {"count": 0}

    def fail_on_second(conn, state):
        calls["count"] += 1
        if calls["count"] == 2:
            raise RuntimeError("simulated mid-batch sqlite failure")
        return orig_set_meta(conn, state)

    engine = CorrelationEngine()
    with patch.object(corr_col, "_set_meta_state", side_effect=fail_on_second):
        with pytest.raises(RuntimeError, match="simulated mid-batch sqlite failure"):
            await engine.run_global_correlation()

    # IOC #1 was committed before failure and flushed to JSON in finally
    assert iocs_col._mirror_dirty is False
    assert corr_col._mirror_dirty is False
    corr_json = json.loads(open(corr_col.file_path, "r", encoding="utf-8").read())
    iocs_json = json.loads(open(iocs_col.file_path, "r", encoding="utf-8").read())
    iocs_json_by_id = {d["_id"]: d for d in iocs_json}

    assert [d["ioc_value"] for d in corr_json] == ["198.51.100.101"]
    assert iocs_json_by_id["p4-mb-1"]["risk"]["correlation_factor"] > 0.0

    # IOC #2 rolled back in SQLite, memory, and JSON
    assert iocs_json_by_id["p4-mb-2"]["risk"]["final_score"] == pytest.approx(orig_scores["p4-mb-2"], abs=0.001)
    assert await corr_col.count_documents({"ioc_value": "198.51.100.102"}) == 0
    saved_ioc_2 = await iocs_col.find_one({"_id": "p4-mb-2"})
    assert saved_ioc_2["risk"]["final_score"] == pytest.approx(orig_scores["p4-mb-2"], abs=0.001)

    # Restarting from SQLite confirms exact same state
    reloaded_corr = ResilientCollection("correlations")
    assert [d["ioc_value"] for d in reloaded_corr.data] == ["198.51.100.101"]


@pytest.mark.asyncio
async def test_permanent_mirror_failure_preserves_sqlite_and_recovers(monkeypatch):
    """Permanent WinError 5 during deferred flush leaves SQLite authoritative, marks dirty, and recovers on sync."""
    monkeypatch.setattr(database.time, "sleep", lambda _: None)
    iocs_col = get_collection("iocs")
    tel_col = get_collection("telemetry")
    corr_col = get_collection("correlations")
    now = datetime.utcnow()

    await iocs_col.insert_many([
        _make_ip_ioc_doc("p4-mf-1", "198.51.100.210", now),
        _make_ip_ioc_doc("p4-mf-2", "198.51.100.211", now),
    ])
    await tel_col.insert_many([
        {
            "_id": "p4-mf-t1",
            "timestamp": now,
            "source_type": "firewall",
            "src_ip": "10.3.0.1",
            "dst_ip": "198.51.100.210",
            "action": "ALERT",
            "host_name": "ws-mf-1",
        },
        {
            "_id": "p4-mf-t2",
            "timestamp": now,
            "source_type": "firewall",
            "src_ip": "10.3.0.2",
            "dst_ip": "198.51.100.211",
            "action": "ALERT",
            "host_name": "ws-mf-2",
        },
    ])

    def permanent_access_denied(src, dst):
        err = PermissionError(13, "Access is denied permanently")
        err.winerror = 5
        raise err

    engine = CorrelationEngine()
    with patch("app.database.os.replace", side_effect=permanent_access_denied):
        results = await engine.run_global_correlation()

    assert len(results) == 2
    assert iocs_col._mirror_dirty is True
    assert corr_col._mirror_dirty is True
    assert iocs_col._last_mirror_error is not None
    assert corr_col._last_mirror_error is not None

    health = db_manager.get_storage_health()
    assert "iocs" in health["mirror_dirty_collections"]
    assert "correlations" in health["mirror_dirty_collections"]
    assert "iocs" in health["mirror_errors"]
    assert "correlations" in health["mirror_errors"]

    # No dangling .tmp files
    assert not [f for f in os.listdir(database.DATA_DIR) if f.endswith(".tmp")]

    # SQLite holds both committed correlations authoritatively
    reloaded_corr = ResilientCollection("correlations")
    assert len(reloaded_corr.data) == 2

    # Subsequent sync_json_mirror() recovers both collections cleanly
    assert iocs_col.sync_json_mirror() is True
    assert corr_col.sync_json_mirror() is True
    assert iocs_col._mirror_dirty is False
    assert corr_col._mirror_dirty is False
    assert iocs_col._last_mirror_error is None
    assert corr_col._last_mirror_error is None
    assert json.loads(open(corr_col.file_path, "r", encoding="utf-8").read())


@pytest.mark.asyncio
async def test_concurrent_global_correlation_and_live_event_consistency():
    """Concurrent batched global correlation and live single-event correlation stay consistent with clean JSON."""
    iocs_col = get_collection("iocs")
    tel_col = get_collection("telemetry")
    corr_col = get_collection("correlations")
    now = datetime.utcnow()

    await iocs_col.insert_many([
        _make_ip_ioc_doc(f"p4-cc-{i}", f"198.51.100.{150 + i}", now) for i in range(10)
    ])
    await tel_col.insert_many([
        {
            "_id": f"p4-cc-t-{i}",
            "timestamp": now - timedelta(seconds=i),
            "source_type": "firewall",
            "src_ip": f"10.4.0.{i + 1}",
            "dst_ip": f"198.51.100.{150 + i}",
            "action": "ALERT",
            "host_name": f"ws-cc-{i}",
        }
        for i in range(10)
    ])

    live_log = TelemetryLog(
        id="p4-cc-live",
        timestamp=now,
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="10.4.9.9",
        dst_ip="198.51.100.150",
        action="ALERT",
        host_name="ws-cc-live",
    )

    engine = CorrelationEngine()
    engine.fast_matcher.invalidate()
    await asyncio.gather(
        engine.run_global_correlation(),
        engine.process_live_telemetry_event(live_log),
    )

    assert await corr_col.count_documents({}) == 10
    assert await corr_col.count_documents({"ioc_value": "198.51.100.150"}) == 1
    assert iocs_col._mirror_dirty is False
    assert corr_col._mirror_dirty is False

    # JSON mirrors parse cleanly and IOC/correlation risk match for the overlapping IOC
    iocs_json = json.loads(open(iocs_col.file_path, "r", encoding="utf-8").read())
    corr_json = json.loads(open(corr_col.file_path, "r", encoding="utf-8").read())
    assert len(iocs_json) == 10
    assert len(corr_json) == 10
    overlap_ioc = next(d for d in iocs_json if d["value"] == "198.51.100.150")
    overlap_corr = next(d for d in corr_json if d["ioc_value"] == "198.51.100.150")
    assert overlap_corr["risk_score"] == pytest.approx(overlap_ioc["risk"]["final_score"], abs=0.001)


@pytest.mark.asyncio
async def test_single_event_flushes_mirror_immediately(monkeypatch):
    """process_live_telemetry_event() keeps default flush_mirror=True immediate mirror persistence."""
    iocs_col = get_collection("iocs")
    corr_col = get_collection("correlations")
    now = datetime.utcnow()

    await iocs_col.insert_one(_make_ip_ioc_doc("p4-live-1", "198.51.100.250", now))

    flush_calls = []
    orig_save = ResilientCollection._save_json_mirror

    def spy_save(self):
        flush_calls.append(self.name)
        return orig_save(self)

    monkeypatch.setattr(ResilientCollection, "_save_json_mirror", spy_save)

    engine = CorrelationEngine()
    engine.fast_matcher.invalidate()
    log = TelemetryLog(
        id="p4-live-t1",
        timestamp=now,
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="10.5.0.1",
        dst_ip="198.51.100.250",
        action="ALERT",
        host_name="ws-live-1",
    )
    results = await engine.process_live_telemetry_event(log)

    assert len(results) == 1
    assert flush_calls == ["iocs", "correlations"]
    assert iocs_col._mirror_dirty is False
    assert corr_col._mirror_dirty is False


@pytest.mark.asyncio
async def test_non_resilient_fallback_ignores_flush_mirror_and_rolls_back():
    """MongoDB / mocked-collection fallback branch ignores flush_mirror and preserves rollback compensation."""
    class MockCol:
        def __init__(self, docs, fail_update=False):
            self.docs = {d["_id"]: dict(d) for d in docs}
            self.fail_update = fail_update

        async def find_one(self, query):
            for d in self.docs.values():
                if all(d.get(k) == v for k, v in query.items()):
                    return dict(d)
            return None

        async def update_one(self, query, update, upsert=False):
            if self.fail_update:
                raise RuntimeError("mock mongo write failure")
            doc = await self.find_one(query)
            if doc:
                target = self.docs[doc["_id"]]
                target.update(update.get("$set", {}))
                return {"matched": 1, "modified": 1}
            if upsert:
                new_doc = dict(query)
                new_doc.update(update.get("$set", {}))
                new_doc.setdefault("_id", "new-id")
                self.docs[new_doc["_id"]] = new_doc
                return {"matched": 0, "upserted": new_doc["_id"]}
            return {"matched": 0, "modified": 0}

    mock_iocs = MockCol([{"_id": "m1", "value": "198.51.100.5", "severity": "MEDIUM"}])
    mock_corr = MockCol([], fail_update=True)

    with pytest.raises(RuntimeError, match="mock mongo write failure"):
        await persist_ioc_and_correlation_atomically(
            iocs_col=mock_iocs,
            ioc_filter={"_id": "m1"},
            ioc_set={"severity": "CRITICAL"},
            corr_col=mock_corr,
            corr_filter={"ioc_value": "198.51.100.5"},
            corr_set={"risk_score": 90.0},
            flush_mirror=False,
        )

    # Compensation rollback restored original severity
    assert mock_iocs.docs["m1"]["severity"] == "MEDIUM"
