"""
Deterministic test-only regression test for the suspected Phase 4 JSON mirror
dirty-flag race in ResilientCollection + persist_ioc_and_correlation_atomically().

Interleaving tested (zero arbitrary sleeps; synchronized strictly via threading.Event):
1. Seed initial IOC + correlation ("corr-1") and ensure clean JSON mirror.
2. Thread A enters corr_col._save_json_mirror(), acquires _mirror_lock, snapshots
   corr_col.data (only "corr-1"), and pauses at os.replace() via Event.
3. Thread B calls persist_ioc_and_correlation_atomically(..., flush_mirror=False),
   upserts a new correlation ("corr-2") into SQLite + corr_col.data, and sets
   corr_col._mirror_dirty = True WITHOUT acquiring _mirror_lock.
4. Thread A resumes os.replace() (writes stale snapshot with only "corr-1") and
   sets corr_col._mirror_dirty = False.
5. Invariant asserted: either correlations.json already contains "corr-2", OR
   corr_col._mirror_dirty is True so sync_json_mirror() will flush it.

NOTE: Do NOT modify production code in this investigation. A failure here
reproduces the lost-dirty-flag race deterministically.
"""

import asyncio
import json
import os
import threading
from datetime import datetime

import pytest

import app.database as database
from app.database import ResilientCollection, get_collection, persist_ioc_and_correlation_atomically


def test_deferred_dirty_flag_race_with_save_json_mirror(monkeypatch):
    """Regression test: concurrent _save_json_mirror() must not clear dirty flag for a newer deferred commit."""
    iocs_col = get_collection("iocs")
    corr_col = get_collection("correlations")
    now = datetime.utcnow()

    # Seed two IOCs and one initial correlation ("corr-1") flushed cleanly to JSON.
    asyncio.run(iocs_col.insert_many([
        {"_id": "race-ioc-1", "value": "198.51.100.1", "ioc_type": "ip", "severity": "MEDIUM"},
        {"_id": "race-ioc-2", "value": "198.51.100.2", "ioc_type": "ip", "severity": "MEDIUM"},
    ]))
    asyncio.run(corr_col.insert_one({
        "_id": "corr-1",
        "ioc_value": "198.51.100.1",
        "risk_score": 50.0,
        "updated_at": now,
    }))
    assert corr_col._mirror_dirty is False
    assert {d["ioc_value"] for d in json.loads(open(corr_col.file_path, encoding="utf-8").read())} == {
        "198.51.100.1"
    }

    thread_a_snapshotted = threading.Event()
    release_thread_a = threading.Event()
    thread_b_done = threading.Event()
    errors = []

    real_replace = os.replace
    target_corr_json = corr_col.file_path

    def controlled_replace(src, dst):
        # Pause ONLY Thread A's correlations.json replace right after it has taken its snapshot.
        if os.path.abspath(dst) == os.path.abspath(target_corr_json) and threading.current_thread().name == "thread-a-mirror":
            thread_a_snapshotted.set()
            assert release_thread_a.wait(timeout=5.0), "Timed out waiting for Thread B to commit"
        return real_replace(src, dst)

    monkeypatch.setattr(database.os, "replace", controlled_replace)

    def run_thread_a():
        try:
            # Simulates a concurrent mirror writer that already holds _mirror_lock and snapshotted v1.
            ok = corr_col._save_json_mirror()
            assert ok is True
        except BaseException as exc:
            errors.append(("thread-a", exc))

    def run_thread_b():
        try:
            assert thread_a_snapshotted.wait(timeout=5.0), "Timed out waiting for Thread A snapshot"
            # Separate event loop in Thread B invokes the real Phase 4 deferred-mirror path.
            asyncio.run(
                persist_ioc_and_correlation_atomically(
                    iocs_col=iocs_col,
                    ioc_filter={"_id": "race-ioc-2"},
                    ioc_set={"severity": "CRITICAL", "updated_at": now},
                    corr_col=corr_col,
                    corr_filter={"ioc_value": "198.51.100.2"},
                    corr_set={"_id": "corr-2", "ioc_value": "198.51.100.2", "risk_score": 92.0},
                    flush_mirror=False,
                )
            )
            thread_b_done.set()
        except BaseException as exc:
            errors.append(("thread-b", exc))
        finally:
            release_thread_a.set()

    t_a = threading.Thread(target=run_thread_a, name="thread-a-mirror")
    t_b = threading.Thread(target=run_thread_b, name="thread-b-deferred-commit")

    t_a.start()
    t_b.start()
    t_a.join(timeout=10.0)
    t_b.join(timeout=10.0)

    assert not t_a.is_alive(), "Thread A deadlocked or timed out"
    assert not t_b.is_alive(), "Thread B deadlocked or timed out"
    assert not errors, f"Unexpected thread errors: {errors}"
    assert thread_b_done.is_set(), "Thread B did not finish committing corr-2"

    # Confirm SQLite and in-memory state both committed corr-2.
    reloaded = ResilientCollection("correlations")
    sqlite_values = {d["ioc_value"] for d in reloaded.data}
    memory_values = {d["ioc_value"] for d in corr_col.data}
    assert sqlite_values == {"198.51.100.1", "198.51.100.2"}
    assert memory_values == {"198.51.100.1", "198.51.100.2"}

    # Capture JSON state AND dirty flag right after Thread A completed its stale mirror write.
    json_values_before_sync = {d["ioc_value"] for d in json.loads(open(corr_col.file_path, encoding="utf-8").read())}
    dirty_after_race = corr_col._mirror_dirty

    # Attempt recovery via the standard Phase 4 finally flush helper.
    corr_col.sync_json_mirror()
    json_values_after_sync = {d["ioc_value"] for d in json.loads(open(corr_col.file_path, encoding="utf-8").read())}

    # Correctness invariant: JSON must NOT be silently stale with _mirror_dirty == False.
    assert ("198.51.100.2" in json_values_before_sync) or (dirty_after_race is True), (
        "RACE REPRODUCED: stale JSON mirror with false-clean dirty flag! "
        f"sqlite_values={sorted(sqlite_values)}, "
        f"memory_values={sorted(memory_values)}, "
        f"json_before_sync={sorted(json_values_before_sync)}, "
        f"_mirror_dirty={dirty_after_race}, "
        f"json_after_sync_json_mirror={sorted(json_values_after_sync)}"
    )
    assert json_values_after_sync == {"198.51.100.1", "198.51.100.2"}
