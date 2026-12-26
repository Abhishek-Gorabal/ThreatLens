import pytest
import os
import shutil
import tempfile
from datetime import datetime
from pymongo.errors import DuplicateKeyError, WriteError
from app.database import ResilientCollection
from app.models.ioc import IOCItem, IOCType, DataOrigin, ThreatSeverity, CTISource
from app.models.alert import TelemetryLog, TelemetrySourceType
from app.services.correlation_engine import CorrelationEngine


@pytest.fixture
def temp_resilient_collection():
    """Provides a fresh isolated ResilientCollection backed by a temporary directory."""
    temp_dir = tempfile.mkdtemp()
    original_data_dir = None
    try:
        import app.database
        original_data_dir = app.database.DATA_DIR
        app.database.DATA_DIR = temp_dir
        col = ResilientCollection("test_col")
        yield col
    finally:
        if original_data_dir:
            app.database.DATA_DIR = original_data_dir
        shutil.rmtree(temp_dir, ignore_errors=True)


@pytest.mark.asyncio
async def test_insert_one_generates_id_when_missing_or_none(temp_resilient_collection):
    """Fix A: Missing, None, or empty _id values must be assigned unique IDs, valid IDs preserved."""
    col = temp_resilient_collection

    # 1. Missing _id
    res1 = await col.insert_one({"name": "doc_no_id"})
    assert res1.inserted_id is not None
    assert isinstance(res1.inserted_id, str) and len(res1.inserted_id) > 0

    # 2. None _id
    res2 = await col.insert_one({"_id": None, "name": "doc_none_id"})
    assert res2.inserted_id is not None
    assert isinstance(res2.inserted_id, str) and len(res2.inserted_id) > 0

    # 3. Empty string _id
    res3 = await col.insert_one({"_id": "   ", "name": "doc_empty_id"})
    assert res3.inserted_id is not None
    assert isinstance(res3.inserted_id, str) and len(res3.inserted_id) > 0

    # 4. Explicit valid _id
    res4 = await col.insert_one({"_id": "custom-fixed-id-42", "name": "doc_explicit_id"})
    assert res4.inserted_id == "custom-fixed-id-42"

    # All generated IDs must be distinct
    all_ids = [res1.inserted_id, res2.inserted_id, res3.inserted_id, res4.inserted_id]
    assert len(set(all_ids)) == 4


@pytest.mark.asyncio
async def test_insert_many_batch_id_uniqueness(temp_resilient_collection):
    """Fix A: insert_many batch inserts must generate distinct IDs for all documents."""
    col = temp_resilient_collection

    batch = [
        {"item": 1},
        {"_id": None, "item": 2},
        {"_id": "", "item": 3},
        {"item": 4},
        {"_id": "custom-batch-5", "item": 5}
    ]

    res = await col.insert_many(batch)
    assert len(res.inserted_ids) == 5
    assert len(set(res.inserted_ids)) == 5
    assert res.inserted_ids[4] == "custom-batch-5"

    # Verify disk persistence recovery maintains distinct IDs
    recovered_col = ResilientCollection("test_col")
    all_stored = await recovered_col.find().to_list(10)
    assert len(all_stored) == 5
    stored_ids = [d["_id"] for d in all_stored]
    assert len(set(stored_ids)) == 5


@pytest.mark.asyncio
async def test_collision_avoidance_after_deletions(temp_resilient_collection):
    """Fix A: Deleting documents must never cause subsequent auto-generated IDs to collide."""
    col = temp_resilient_collection

    # Insert 3 records
    r1 = await col.insert_one({"name": "doc1"})
    r2 = await col.insert_one({"name": "doc2"})
    r3 = await col.insert_one({"name": "doc3"})

    id1, id2, id3 = r1.inserted_id, r2.inserted_id, r3.inserted_id
    assert len(set([id1, id2, id3])) == 3

    # Delete the middle record
    del_res = await col.delete_many({"name": "doc2"})
    assert del_res.deleted_count == 1
    assert await col.count_documents() == 2

    # Insert 2 new records
    r4 = await col.insert_one({"name": "doc4"})
    r5 = await col.insert_one({"name": "doc5"})

    remaining = await col.find().to_list(10)
    assert len(remaining) == 4
    remaining_ids = [d["_id"] for d in remaining]

    # Must contain exactly 4 unique IDs, with no collisions
    assert len(set(remaining_ids)) == 4
    assert id1 in remaining_ids
    assert id3 in remaining_ids
    assert r4.inserted_id in remaining_ids
    assert r5.inserted_id in remaining_ids
    assert id2 not in remaining_ids


@pytest.mark.asyncio
async def test_upsert_id_behavior_new_and_existing(temp_resilient_collection):
    """Fix A & C: Upserts must assign an ID to new docs and never overwrite existing _id with None."""
    col = temp_resilient_collection

    # 1. Upsert a new record
    up1 = await col.update_one(
        {"key": "record_alpha"},
        {"$set": {"val": 100, "_id": None}},  # Simulating Pydantic dump with _id: None
        upsert=True
    )
    assert up1["matched"] == 0
    assert up1["upserted"] is not None
    orig_id = up1["upserted"]

    doc1 = await col.find_one({"key": "record_alpha"})
    assert doc1["_id"] == orig_id
    assert doc1["val"] == 100

    # 2. Update existing record with $set containing _id: None
    up2 = await col.update_one(
        {"key": "record_alpha"},
        {"$set": {"val": 200, "_id": None}},
        upsert=True
    )
    assert up2["matched"] == 1

    doc2 = await col.find_one({"key": "record_alpha"})
    assert doc2["_id"] == orig_id  # Existing ID must be strictly preserved!
    assert doc2["val"] == 200


@pytest.mark.asyncio
async def test_multiple_null_or_omitted_event_hashes_allowed(temp_resilient_collection):
    """Fix B: Unique index on event_hash with partialFilterExpression must allow multiple null/absent hashes."""
    col = temp_resilient_collection

    await col.create_index(
        "event_hash",
        unique=True,
        partialFilterExpression={"event_hash": {"$type": "string"}}
    )

    # Insert individual docs with None and missing event_hash
    d1 = await col.insert_one({"event_hash": None, "msg": "event 1"})
    d2 = await col.insert_one({"event_hash": None, "msg": "event 2"})
    d3 = await col.insert_one({"msg": "event 3 without field"})

    assert d1.inserted_id is not None
    assert d2.inserted_id is not None
    assert d3.inserted_id is not None
    assert await col.count_documents() == 3

    # Batch insert with multiple None event_hashes
    batch_res = await col.insert_many([
        {"event_hash": None, "msg": "batch 1"},
        {"event_hash": None, "msg": "batch 2"},
        {"msg": "batch 3"}
    ])
    assert len(batch_res.inserted_ids) == 3
    assert await col.count_documents() == 6


@pytest.mark.asyncio
async def test_duplicate_string_event_hashes_rejected(temp_resilient_collection):
    """Fix B: Unique index on event_hash must reject duplicate non-null string hashes."""
    col = temp_resilient_collection

    await col.create_index(
        "event_hash",
        unique=True,
        partialFilterExpression={"event_hash": {"$type": "string"}}
    )

    # First insert with valid string hash succeeds
    await col.insert_one({"event_hash": "hash_alpha_123", "msg": "first"})

    # Second insert with exact same hash must raise DuplicateKeyError
    with pytest.raises(DuplicateKeyError) as exc_info:
        await col.insert_one({"event_hash": "hash_alpha_123", "msg": "duplicate"})
    assert "event_hash" in str(exc_info.value)

    # Batch insert containing duplicate must also raise DuplicateKeyError
    with pytest.raises(DuplicateKeyError):
        await col.insert_many([
            {"event_hash": "hash_beta_456", "msg": "ok"},
            {"event_hash": "hash_beta_456", "msg": "dup in batch"}
        ])


@pytest.mark.asyncio
async def test_correlation_updates_never_include_id_in_set_and_preserve_id(temp_resilient_collection):
    """Fix C: Live and global correlation updates must never include _id in $set and preserve existing IDs."""
    temp_dir = tempfile.mkdtemp()
    orig_data_dir = None
    try:
        import app.database
        orig_data_dir = app.database.DATA_DIR
        app.database.DATA_DIR = temp_dir

        engine = CorrelationEngine()
        correlations_col = app.database.get_collection("correlations")
        telemetry_col = app.database.get_collection("telemetry")
        iocs_col = app.database.get_collection("iocs")

        ioc = IOCItem(
            value="198.51.100.77",
            ioc_type=IOCType.IP,
            source=CTISource.OTX.value,
            data_origin=DataOrigin.LIVE_API,
            confidence=85.0,
            severity=ThreatSeverity.HIGH
        )
        await iocs_col.insert_one(ioc.model_dump(by_alias=True))

        log1 = TelemetryLog(
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.0.5",
            dst_ip="198.51.100.77",
            event_hash="telemetry_hash_001"
        )
        await telemetry_col.insert_one(log1.model_dump(by_alias=True))

        # Track update_one calls on correlations collection
        original_update_one = correlations_col.update_one
        captured_sets = []

        async def spy_update_one(query, update, upsert=False):
            if "$set" in update:
                captured_sets.append(dict(update["$set"]))
            return await original_update_one(query, update, upsert=upsert)

        correlations_col.update_one = spy_update_one

        # First correlation event
        results1 = await engine.process_live_telemetry_event(log1)
        assert len(results1) > 0
        corr1 = results1[0]
        assert corr1.id is not None

        # Verify $set never contained '_id'
        assert len(captured_sets) == 1
        assert "_id" not in captured_sets[0]

        # Verify stored correlation document in DB has valid ID
        stored1 = await correlations_col.find_one({"ioc_value": ioc.value})
        assert stored1 is not None
        assert stored1["_id"] == corr1.id

        # Second correlation event for same IOC
        log2 = TelemetryLog(
            source_type=TelemetrySourceType.FIREWALL,
            src_ip="10.0.0.6",
            dst_ip="198.51.100.77",
            event_hash="telemetry_hash_002"
        )
        await telemetry_col.insert_one(log2.model_dump(by_alias=True))

        results2 = await engine.process_live_telemetry_event(log2)
        assert len(results2) > 0
        corr2 = results2[0]

        # Verify second update also never included '_id' in $set
        assert len(captured_sets) == 2
        assert "_id" not in captured_sets[1]

        # Verify existing document ID was preserved
        stored2 = await correlations_col.find_one({"ioc_value": ioc.value})
        assert stored2["_id"] == stored1["_id"]
        assert corr2.id == stored1["_id"]

        # Run global correlation and verify $set also excludes '_id' and preserves document ID
        global_results = await engine.run_global_correlation()
        assert len(global_results) > 0
        assert len(captured_sets) == 3
        assert "_id" not in captured_sets[2]

        stored3 = await correlations_col.find_one({"ioc_value": ioc.value})
        assert stored3["_id"] == stored1["_id"]

    finally:
        if orig_data_dir:
            import app.database
            app.database.DATA_DIR = orig_data_dir
        shutil.rmtree(temp_dir, ignore_errors=True)


@pytest.mark.asyncio
async def test_insert_one_rejects_explicit_duplicate_id(temp_resilient_collection):
    """Enforce _id uniqueness: Reject duplicate explicit IDs in insert_one."""
    col = temp_resilient_collection

    res1 = await col.insert_one({"_id": "unique-doc-1", "val": "first"})
    assert res1.inserted_id == "unique-doc-1"

    with pytest.raises(DuplicateKeyError) as exc_info:
        await col.insert_one({"_id": "unique-doc-1", "val": "second"})
    assert "index: _id_" in str(exc_info.value)
    assert await col.count_documents() == 1


@pytest.mark.asyncio
async def test_insert_many_rejects_duplicate_id_against_existing_and_in_batch(temp_resilient_collection):
    """Enforce _id uniqueness: Reject duplicate explicit IDs in insert_many (against DB and intra-batch)."""
    col = temp_resilient_collection

    # 1. Reject duplicate against pre-existing document in collection
    await col.insert_one({"_id": "pre-existing-id", "val": "initial"})

    with pytest.raises(DuplicateKeyError) as exc_info1:
        await col.insert_many([
            {"_id": "clean-id-1", "val": "ok"},
            {"_id": "pre-existing-id", "val": "collision"}
        ])
    assert "index: _id_" in str(exc_info1.value)
    # Entire batch must be pre-checked and rejected (atomic failure)
    assert await col.count_documents() == 1

    # 2. Reject duplicate explicit IDs within the same batch
    with pytest.raises(DuplicateKeyError) as exc_info2:
        await col.insert_many([
            {"_id": "intra-batch-dup", "val": "first"},
            {"_id": "clean-id-2", "val": "second"},
            {"_id": "intra-batch-dup", "val": "duplicate"}
        ])
    assert "index: _id_" in str(exc_info2.value)
    assert await col.count_documents() == 1


@pytest.mark.asyncio
async def test_id_immutability_rejects_mutation_in_update_one(temp_resilient_collection):
    """Enforce _id immutability: Never allow $set to change _id on an existing document."""
    col = temp_resilient_collection

    await col.insert_one({"_id": "original-id-100", "status": "draft", "count": 1})

    # 1. Attempting to change _id to a different value must raise WriteError
    with pytest.raises(WriteError) as exc_info:
        await col.update_one(
            {"_id": "original-id-100"},
            {"$set": {"_id": "mutated-id-200", "status": "published"}}
        )
    assert "immutable field '_id'" in str(exc_info.value)

    # Document must remain unchanged
    doc = await col.find_one({"_id": "original-id-100"})
    assert doc is not None
    assert doc["_id"] == "original-id-100"
    assert doc["status"] == "draft"

    # 2. Passing the SAME _id in $set is allowed (idempotent no-op on _id)
    up_same = await col.update_one(
        {"_id": "original-id-100"},
        {"$set": {"_id": "original-id-100", "status": "updated-status"}}
    )
    assert up_same["matched"] == 1
    doc_after = await col.find_one({"_id": "original-id-100"})
    assert doc_after["_id"] == "original-id-100"
    assert doc_after["status"] == "updated-status"


@pytest.mark.asyncio
async def test_id_immutability_rejects_mutation_in_find_one_and_update(temp_resilient_collection):
    """Enforce _id immutability: Never allow $set to change _id in find_one_and_update."""
    col = temp_resilient_collection

    await col.insert_one({"_id": "foau-id-1", "level": "admin"})

    with pytest.raises(WriteError) as exc_info:
        await col.find_one_and_update(
            {"_id": "foau-id-1"},
            {"$set": {"_id": "foau-id-hacked", "level": "superadmin"}}
        )
    assert "immutable field '_id'" in str(exc_info.value)

    doc = await col.find_one({"_id": "foau-id-1"})
    assert doc["_id"] == "foau-id-1"
    assert doc["level"] == "admin"


@pytest.mark.asyncio
async def test_upsert_rejects_duplicate_explicit_id(temp_resilient_collection):
    """Enforce _id uniqueness on upsert: New document with explicit existing ID must be rejected."""
    col = temp_resilient_collection

    await col.insert_one({"_id": "existing-doc-id", "owner": "alice"})

    # Upsert with an existing _id for a new query key must raise DuplicateKeyError
    with pytest.raises(DuplicateKeyError) as exc_info:
        await col.update_one(
            {"owner": "bob"},
            {"$set": {"_id": "existing-doc-id", "owner": "bob"}},
            upsert=True
        )
    assert "index: _id_" in str(exc_info.value)
    assert await col.count_documents() == 1


@pytest.mark.asyncio
async def test_normal_unique_index_allows_at_most_one_null(temp_resilient_collection):
    """Match MongoDB semantics: Standard unique index indexes null and allows at most one null/missing value."""
    col = temp_resilient_collection

    await col.create_index("username", unique=True)

    # 1. Distinct non-null values succeed
    await col.insert_one({"username": "user1"})
    await col.insert_one({"username": "user2"})

    # 2. Duplicate non-null values fail
    with pytest.raises(DuplicateKeyError):
        await col.insert_one({"username": "user1"})

    # 3. First null value succeeds
    await col.insert_one({"username": None, "note": "first null"})

    # 4. Second null value fails (MongoDB allows at most one null on standard unique index)
    with pytest.raises(DuplicateKeyError) as exc_null:
        await col.insert_one({"username": None, "note": "second null"})
    assert "username" in str(exc_null.value)

    # 5. Missing field also evaluates to null and fails
    with pytest.raises(DuplicateKeyError):
        await col.insert_one({"note": "missing field evaluates to null"})


@pytest.mark.asyncio
async def test_sparse_unique_index_allows_multiple_missing_but_single_null(temp_resilient_collection):
    """Match MongoDB semantics: Sparse unique index omits missing fields, but indexes explicit nulls."""
    col = temp_resilient_collection

    await col.create_index("employee_code", unique=True, sparse=True)

    # 1. Multiple documents without the field at all are permitted (sparse)
    d1 = await col.insert_one({"name": "Contractor 1"})
    d2 = await col.insert_one({"name": "Contractor 2"})
    assert d1.inserted_id != d2.inserted_id

    # 2. Unique values succeed
    await col.insert_one({"employee_code": "EMP-001"})
    with pytest.raises(DuplicateKeyError):
        await col.insert_one({"employee_code": "EMP-001"})

    # 3. First explicit null succeeds
    await col.insert_one({"employee_code": None, "name": "Intern 1"})

    # 4. Second explicit null fails (in MongoDB, explicit null is an existing field, so sparse index indexes it)
    with pytest.raises(DuplicateKeyError):
        await col.insert_one({"employee_code": None, "name": "Intern 2"})


@pytest.mark.asyncio
async def test_update_one_rejects_duplicate_secondary_unique_index_value(temp_resilient_collection):
    """Enforce secondary unique index: update_one rejects duplicate values and leaves document unchanged."""
    col = temp_resilient_collection

    await col.create_index("email", unique=True)

    d1 = await col.insert_one({"email": "alice@test.com", "name": "Alice"})
    d2 = await col.insert_one({"email": "bob@test.com", "name": "Bob"})

    # 1. Updating doc2 to collide with doc1's email must raise DuplicateKeyError
    with pytest.raises(DuplicateKeyError) as exc_info:
        await col.update_one(
            {"_id": d2.inserted_id},
            {"$set": {"email": "alice@test.com", "name": "Hacked Bob"}}
        )
    assert "email" in str(exc_info.value)

    # 2. Failed update leaves original document and collection unchanged
    doc2_after = await col.find_one({"_id": d2.inserted_id})
    assert doc2_after["email"] == "bob@test.com"
    assert doc2_after["name"] == "Bob"

    # 3. Updating doc2 without changing its unique field (or re-setting identical value) succeeds
    up_ok = await col.update_one(
        {"_id": d2.inserted_id},
        {"$set": {"email": "bob@test.com", "name": "Bob Updated"}}
    )
    assert up_ok["matched"] == 1
    doc2_updated = await col.find_one({"_id": d2.inserted_id})
    assert doc2_updated["name"] == "Bob Updated"


@pytest.mark.asyncio
async def test_update_one_upsert_rejects_duplicate_secondary_unique_index_value(temp_resilient_collection):
    """Enforce secondary unique index: update_one upsert rejects duplicate secondary index values."""
    col = temp_resilient_collection

    await col.create_index("event_hash", unique=True)

    await col.insert_one({"event_hash": "existing_hash_1", "status": "active"})
    assert await col.count_documents() == 1

    # Upsert with query for non-existing doc but with duplicate event_hash
    with pytest.raises(DuplicateKeyError) as exc_info:
        await col.update_one(
            {"tag": "new_unseen_tag"},
            {"$set": {"event_hash": "existing_hash_1", "tag": "new_unseen_tag"}},
            upsert=True
        )
    assert "event_hash" in str(exc_info.value)

    # Collection remains unchanged
    assert await col.count_documents() == 1


@pytest.mark.asyncio
async def test_find_one_and_update_rejects_duplicate_secondary_unique_index_value(temp_resilient_collection):
    """Enforce secondary unique index: find_one_and_update rejects duplicate values and leaves document unchanged."""
    col = temp_resilient_collection

    await col.create_index("api_key", unique=True)

    d1 = await col.insert_one({"api_key": "key_alpha", "app": "App 1"})
    d2 = await col.insert_one({"api_key": "key_beta", "app": "App 2"})

    # Colliding update must fail
    with pytest.raises(DuplicateKeyError) as exc_info:
        await col.find_one_and_update(
            {"_id": d2.inserted_id},
            {"$set": {"api_key": "key_alpha", "app": "App 2 Tampered"}}
        )
    assert "api_key" in str(exc_info.value)

    # Document must remain unchanged
    doc2 = await col.find_one({"_id": d2.inserted_id})
    assert doc2["api_key"] == "key_beta"
    assert doc2["app"] == "App 2"


@pytest.mark.asyncio
async def test_insert_many_atomic_failure_on_secondary_unique_index(temp_resilient_collection):
    """Atomic batch insertion: Secondary unique-index collision must leave collection completely unchanged."""
    col = temp_resilient_collection

    await col.create_index("device_id", unique=True)

    # Attempting to insert a batch containing duplicate device_ids
    with pytest.raises(DuplicateKeyError) as exc_info:
        await col.insert_many([
            {"device_id": "dev-001", "name": "Device 1"},
            {"device_id": "dev-002", "name": "Device 2"},
            {"device_id": "dev-001", "name": "Device 1 Duplicate"}
        ])
    assert "device_id" in str(exc_info.value)

    # Collection must remain completely empty (atomic rollback / zero partial inserts)
    assert await col.count_documents() == 0


@pytest.mark.asyncio
async def test_compound_index_explicitly_rejected(temp_resilient_collection):
    """Compound index handling: Multi-field compound indexes are explicitly rejected with clear error."""
    col = temp_resilient_collection

    # 1. Multi-field compound index definition must be rejected
    with pytest.raises(ValueError) as exc_info:
        await col.create_index(
            [("sensor_id", 1), ("source_event_id", 1)],
            unique=True
        )
    assert "Compound indexes are not currently supported" in str(exc_info.value)

    # 2. Single-field list definition is accepted
    idx_name = await col.create_index([("sensor_id", 1)], unique=True)
    assert idx_name == "sensor_id_1"


# ============================================================================
# Regression Tests: count_documents() compatibility and DatabaseManager lifecycle
# ============================================================================

@pytest.mark.asyncio
async def test_resilient_collection_count_documents_variations(temp_resilient_collection):
    """Verifies ResilientCollection.count_documents with no filter, empty dict, and filtered queries."""
    col = temp_resilient_collection
    await col.insert_many([
        {"_id": "doc1", "category": "web", "status": "active"},
        {"_id": "doc2", "category": "web", "status": "inactive"},
        {"_id": "doc3", "category": "endpoint", "status": "active"}
    ])

    # 1. No filter (default query=None)
    assert await col.count_documents() == 3

    # 2. Explicit empty filter ({})
    assert await col.count_documents({}) == 3

    # 3. Filtered query
    assert await col.count_documents({"category": "web"}) == 2
    assert await col.count_documents({"status": "active"}) == 2
    assert await col.count_documents({"category": "web", "status": "active"}) == 1
    assert await col.count_documents({"category": "nonexistent"}) == 0


@pytest.mark.asyncio
async def test_motor_collection_receives_explicit_empty_filter():
    """Verifies that Motor collections raise TypeError when called without arguments,
    but succeed when called with an explicit empty dictionary {}.
    """
    class MockMotorCollection:
        def __init__(self):
            self.calls = []

        async def count_documents(self, filter, *args, **kwargs):
            # Enforce PyMongo / Motor's mandatory positional filter parameter
            self.calls.append(filter)
            return 42

    mock_col = MockMotorCollection()

    # Calling with no arguments raises TypeError matching Motor
    with pytest.raises(TypeError) as exc_info:
        await mock_col.count_documents()
    assert "missing 1 required positional argument" in str(exc_info.value)

    # Calling with explicit empty filter {} succeeds
    count = await mock_col.count_documents({})
    assert count == 42
    assert mock_col.calls == [{}]


@pytest.mark.asyncio
async def test_database_manager_client_lifecycle_and_shutdown():
    """Verifies that DatabaseManager manages the Motor client lifecycle safely:
    - Motor client stored as instance attribute.
    - Synchronous close() called on shutdown.
    - Client, db, and connection flags reset.
    - Repeated close() calls are safe (idempotent).
    """
    from app.database import DatabaseManager

    mgr = DatabaseManager()
    assert mgr.client is None
    assert mgr.is_connected is False
    assert mgr.is_mongo is False

    # Mock a Motor client
    class MockClient:
        def __init__(self):
            self.closed = False
        def close(self):
            self.closed = True
        def __getitem__(self, name):
            return f"mock_db_{name}"

    mock_client = MockClient()
    mgr.client = mock_client
    mgr.db = mock_client["test_db"]
    mgr.is_connected = True
    mgr.is_mongo = True

    # 1. Close shuts down the client
    await mgr.close()
    assert mock_client.closed is True
    assert mgr.client is None
    assert mgr.db is None
    assert mgr.is_connected is False
    assert mgr.is_mongo is False

    # 2. Repeated close() is safe (idempotent, no error)
    await mgr.close()
    assert mgr.client is None
    assert mgr.is_connected is False


@pytest.mark.asyncio
async def test_database_manager_connect_fallback_cleans_client():
    """Verifies that failed connect() resets client and engages fallback cleanly."""
    from unittest.mock import patch
    from app.database import DatabaseManager
    from app.config import settings

    mgr = DatabaseManager()

    # Simulate connection failure
    class FailingClient:
        def __init__(self, *args, **kwargs):
            self.closed = False
        class admin:
            @staticmethod
            async def command(cmd):
                raise ConnectionError("Simulated MongoDB network failure")
        def close(self):
            self.closed = True

    with patch("motor.motor_asyncio.AsyncIOMotorClient", FailingClient):
        with patch.object(settings, "MONGODB_URL", "mongodb://localhost:27017"):
            with patch.object(mgr, "_acquire_single_worker_lock", lambda: None):
                with patch.object(mgr, "_release_single_worker_lock", lambda: None):
                    await mgr.connect()
                    # Client must be cleaned up, fallback engaged
                    assert mgr.client is None
                    assert mgr.db is None
                    assert mgr.is_connected is True
                    assert mgr.is_mongo is False
                    await mgr.close()


@pytest.mark.asyncio
async def test_p6_incremental_sqlite_persistence_and_restart_recovery():
    import sqlite3
    from app.database import ResilientCollection

    col = ResilientCollection("p6_incremental_test")
    await col.insert_many([
        {"_id": "inc-1", "value": "198.51.100.1", "confidence": 70.0},
        {"_id": "inc-2", "value": "198.51.100.2", "confidence": 80.0},
        {"_id": "inc-3", "value": "198.51.100.3", "confidence": 90.0},
    ])
    await col.update_one({"_id": "inc-2"}, {"$set": {"confidence": 95.0}})
    del_res = await col.delete_many({"_id": "inc-1"})
    assert del_res.deleted_count == 1

    # Verify SQLite WAL state directly without full-rewrite discrepancy
    conn = sqlite3.connect(col.db_path)
    try:
        rows = conn.execute("SELECT _id FROM p6_incremental_test ORDER BY _id").fetchall()
        assert [r[0] for r in rows] == ["inc-2", "inc-3"]
    finally:
        conn.close()

    # Restart recovery
    del col
    reloaded = ResilientCollection("p6_incremental_test")
    assert await reloaded.count_documents({}) == 2
    assert await reloaded.find_one({"_id": "inc-1"}) is None
    doc2 = await reloaded.find_one({"_id": "inc-2"})
    assert doc2["confidence"] == 95.0


@pytest.mark.asyncio
async def test_p6_sqlite_write_failure_raises_and_rolls_back_memory(temp_resilient_collection):
    """P6: Failed SQLite writes must propagate errors and never leave diverged in-memory mutations."""
    import sqlite3
    from unittest.mock import patch

    col = temp_resilient_collection
    await col.create_index("value", unique=True)
    await col.insert_one({"_id": "seed-1", "value": "198.51.100.1", "confidence": 50.0})
    assert await col.count_documents({}) == 1

    def broken_conn():
        raise sqlite3.OperationalError("simulated read-only sqlite database")

    with patch.object(col, "_get_sqlite_conn", side_effect=broken_conn):
        # 1. Failed insert_one raises and keeps count=1 & index clean
        with pytest.raises(sqlite3.OperationalError, match="read-only sqlite"):
            await col.insert_one({"_id": "seed-2", "value": "198.51.100.2", "confidence": 75.0})
        assert await col.count_documents({}) == 1
        assert await col.find_one({"_id": "seed-2"}) is None

        # 2. Failed insert_many raises and inserts 0 items
        with pytest.raises(sqlite3.OperationalError):
            await col.insert_many([
                {"_id": "batch-1", "value": "198.51.100.3"},
                {"_id": "batch-2", "value": "198.51.100.4"},
            ])
        assert await col.count_documents({}) == 1

        # 3. Failed update_one keeps original field value in memory
        with pytest.raises(sqlite3.OperationalError):
            await col.update_one({"_id": "seed-1"}, {"$set": {"confidence": 99.0}})
        doc = await col.find_one({"_id": "seed-1"})
        assert doc["confidence"] == 50.0

        # 4. Failed find_one_and_update keeps original field value in memory
        with pytest.raises(sqlite3.OperationalError):
            await col.find_one_and_update({"_id": "seed-1"}, {"$set": {"confidence": 88.0}}, return_document=True)
        doc_after = await col.find_one({"_id": "seed-1"})
        assert doc_after["confidence"] == 50.0

        # 5. Failed delete_many keeps existing document in memory
        with pytest.raises(sqlite3.OperationalError):
            await col.delete_many({"_id": "seed-1"})
        assert await col.count_documents({}) == 1

    # Verify previously rolled-back value can now be inserted cleanly (no stale unique index entry)
    res_ok = await col.insert_one({"_id": "seed-2", "value": "198.51.100.2", "confidence": 75.0})
    assert res_ok.inserted_id == "seed-2"
    assert await col.count_documents({}) == 2


@pytest.mark.asyncio
async def test_p6_sqlite_mid_transaction_rollback_and_empty_db_restart_no_json_resurrection(tmp_path, monkeypatch):
    """P6: SQLite batch errors roll back atomically; empty cleared SQLite never resurrects stale JSON."""
    import sqlite3
    import json
    import app.database as database

    monkeypatch.setattr(database, "DATA_DIR", str(tmp_path))

    # 1. First-time JSON -> SQLite initialization compatibility
    legacy_json = tmp_path / "legacy_first_init.json"
    legacy_json.write_text(
        json.dumps([
            {"_id": "leg-1", "value": "192.0.2.10", "source": "AbuseIPDB"},
            {"_id": "leg-2", "value": "192.0.2.11", "source": "URLhaus (abuse.ch)"},
        ]),
        encoding="utf-8",
    )
    col = database.ResilientCollection("legacy_first_init")
    assert await col.count_documents({}) == 2

    # 2. Mid-transaction rollback: fail executemany on SQLite insert_many and verify 0 partial rows
    orig_conn_fn = col._get_sqlite_conn

    class FailingBatchConn:
        def __init__(self, inner):
            self._inner = inner
        def __enter__(self):
            self._inner.__enter__()
            return self
        def __exit__(self, exc_type, exc_val, exc_tb):
            return self._inner.__exit__(exc_type, exc_val, exc_tb)
        def execute(self, *args, **kwargs):
            return self._inner.execute(*args, **kwargs)
        def executemany(self, sql, seq):
            rows = list(seq)
            self._inner.execute(sql, rows[0])
            raise sqlite3.OperationalError("simulated crash after row 1")
        def close(self):
            self._inner.close()

    monkeypatch.setattr(col, "_get_sqlite_conn", lambda: FailingBatchConn(orig_conn_fn()))
    with pytest.raises(sqlite3.OperationalError, match="simulated crash after row 1"):
        await col.insert_many([
            {"_id": "leg-3", "value": "192.0.2.12"},
            {"_id": "leg-4", "value": "192.0.2.13"},
        ])
    monkeypatch.setattr(col, "_get_sqlite_conn", orig_conn_fn)

    # Confirm SQLite rolled back leg-3 as well as memory
    assert await col.count_documents({}) == 2
    conn = sqlite3.connect(col.db_path)
    try:
        ids = [r[0] for r in conn.execute("SELECT _id FROM legacy_first_init ORDER BY _id").fetchall()]
        assert ids == ["leg-1", "leg-2"]
    finally:
        conn.close()

    # 3. Clear SQLite via delete_many({}) while simulating JSON mirror failure (leaving stale JSON on disk)
    monkeypatch.setattr(col, "_save_json_mirror", lambda: None)
    del_res = await col.delete_many({})
    assert del_res.deleted_count == 2
    # Stale JSON still has 2 records on disk
    assert len(json.loads(legacy_json.read_text(encoding="utf-8"))) == 2

    # Restart collection: intentionally empty SQLite MUST NOT resurrect deleted records from stale JSON
    del col
    restarted = database.ResilientCollection("legacy_first_init")
    assert await restarted.count_documents({}) == 0

    # 4. Atomic JSON mirror failure leaves existing JSON intact with no dangling .tmp files
    def failing_replace(src, dst):
        raise OSError("simulated atomic replace failure")

    monkeypatch.setattr(os, "replace", failing_replace)
    await restarted.insert_one({"_id": "rec-new", "value": "192.0.2.99"})
    # Stale/previous JSON remains valid JSON and .tmp was cleaned up
    assert len(json.loads(legacy_json.read_text(encoding="utf-8"))) == 2
    assert not list(tmp_path.glob("legacy_first_init.json.*.tmp"))
    # Recovery from SQLite still succeeds on restart
    del restarted
    recovered = database.ResilientCollection("legacy_first_init")
    assert await recovered.count_documents({}) == 1
    assert (await recovered.find_one({"_id": "rec-new"}))["value"] == "192.0.2.99"


@pytest.mark.asyncio
async def test_json_mirror_transient_winerror5_retries_and_permanent_failure_safety(tmp_path, monkeypatch):
    """Batch 1B: Transient Windows PermissionError/WinError 5 retries and succeeds; permanent failure preserves SQLite."""
    import json
    import sqlite3
    import app.database as database

    monkeypatch.setattr(database, "DATA_DIR", str(tmp_path))
    # Speed up retry delays for deterministic test
    monkeypatch.setattr(database.time, "sleep", lambda _: None)

    col = database.ResilientCollection("win_mirror_retry")
    real_replace = os.replace
    attempts = {"count": 0}

    def flaky_replace(src, dst):
        attempts["count"] += 1
        if attempts["count"] <= 2:
            err = PermissionError(13, "Access is denied")
            err.winerror = 5
            raise err
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", flaky_replace)
    await col.insert_one({"_id": "w-1", "value": "198.51.100.200"})
    assert attempts["count"] == 3
    assert col._last_mirror_error is None
    mirror_data = json.loads((tmp_path / "win_mirror_retry.json").read_text(encoding="utf-8"))
    assert len(mirror_data) == 1
    assert mirror_data[0]["value"] == "198.51.100.200"
    assert not list(tmp_path.glob("win_mirror_retry.json.*.tmp"))

    # Permanent PermissionError on mirror leaves SQLite authoritative & records error;
    # simultaneous SQLite failure raises instead of reporting success.
    def permanent_access_denied(src, dst):
        err = PermissionError(13, "Access is denied permanently")
        err.winerror = 5
        raise err

    monkeypatch.setattr(os, "replace", permanent_access_denied)
    await col.insert_one({"_id": "w-2", "value": "198.51.100.201"})
    assert col._last_mirror_error is not None
    assert not list(tmp_path.glob("win_mirror_retry.json.*.tmp"))

    # Restart loads all 2 rows authoritatively from SQLite despite stale 1-row JSON
    del col
    reloaded = database.ResilientCollection("win_mirror_retry")
    assert await reloaded.count_documents({}) == 2

    # If SQLite ALSO fails alongside mirror failure, insert_one MUST fail loudly and roll back memory
    def broken_sqlite():
        raise sqlite3.OperationalError("sqlite unavailable")
    monkeypatch.setattr(reloaded, "_get_sqlite_conn", broken_sqlite)
    with pytest.raises(sqlite3.OperationalError):
        await reloaded.insert_one({"_id": "w-3", "value": "198.51.100.202"})
    assert await reloaded.count_documents({}) == 2
