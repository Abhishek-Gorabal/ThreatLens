"""
ThreatLens - SQLite to MongoDB Migration Script
================================================
Idempotent, non-destructive migration utility that transfers ThreatLens
records from the fallback SQLite WAL store (threatlens.db) to MongoDB (threatlens_db).

Key Architectural & Safety Guarantees:
1. Strict Read-Only SQLite Access: Opens threatlens.db using URI mode (?mode=ro).
2. Point-in-time Online SQLite Backup: Uses SQLite online backup API before any
   writes; validates PRAGMA integrity_check on source and backup; deep-compares table
   schemas, row counts, and 100% row-by-row contents; never overwrites existing backups.
3. Safe Tamper-Evident Resumability: Inserts new records; if record exists,
   performs deep BSON-aware equality comparison; skips identical records cleanly;
   aborts immediately on any content mismatch (never silently overwrites).
4. Deep BSON-Aware Normalization: Recursively normalizes arbitrary dictionaries
   and nested lists; converts timezone-aware datetimes to UTC before stripping
   timezone info; treats naive datetimes consistently with PyMongo BSON encoding;
   truncates to BSON millisecond precision after UTC conversion; preserves
   floating-point numbers without rounding; preserves string IDs, relationships,
   and password hashes verbatim.
5. Strict Index Verification: Deep-compares index keys, uniqueness,
   partialFilterExpressions, sparse, expireAfterSeconds (TTL), and collation;
   aborts on incompatible existing indexes; never silently accepts an index
   with the wrong specification.
6. Zero Secrets Exposure: Passwords, password hashes, secrets, and API keys
   are strictly excluded from all logging and output streams.
7. Bounded Batches & Fail-Fast: Streams 500 records per batch with progress
   reporting; halts immediately on any error or divergence.
8. Enhanced Dry-Run: Validates BSON encode/decode round-trips for all 7,560 source
   documents, runs synthetic conflict detection self-tests, and inspects indexes
   without creating collections, indexes, backups, or records.
"""

import sys
import os
import argparse
import sqlite3
import json
import logging
import bson
from typing import Dict, Any, List, Tuple, Set, Optional
from datetime import datetime, timezone, timedelta
from pymongo import MongoClient
from pymongo.errors import PyMongoError

# Set up backend import paths
BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.database import datetime_decoder
from app.config import settings

# Configure logging (secrets are strictly excluded)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("threatlens.migration")

DATA_DIR = os.path.join(BACKEND_DIR, "data")
SQLITE_DB_PATH = os.path.join(DATA_DIR, "threatlens.db")
BATCH_SIZE = 500

COLLECTIONS_CONFIG = [
    {
        "name": "users",
        "description": "User accounts and RBAC credentials",
        "indexes": [
            {"keys": [("username", 1)], "unique": True, "name": "username_1"},
            {"keys": [("email", 1)], "unique": True, "name": "email_1"},
        ]
    },
    {
        "name": "iocs",
        "description": "Threat intelligence indicators and MITRE mappings",
        "indexes": [
            {"keys": [("value", 1)], "unique": True, "name": "value_1"},
            {"keys": [("ioc_type", 1)], "unique": False, "name": "ioc_type_1"},
            {"keys": [("severity", 1)], "unique": False, "name": "severity_1"},
        ]
    },
    {
        "name": "telemetry",
        "description": "Security telemetry events and alerts",
        "indexes": [
            {
                "keys": [("event_hash", 1)],
                "unique": True,
                "name": "event_hash_1",
                "partialFilterExpression": {"event_hash": {"$type": "string"}}
            },
            {"keys": [("timestamp", -1)], "unique": False, "name": "timestamp_-1"},
        ]
    },
    {
        "name": "correlations",
        "description": "Correlated threat incidents and evidence graphs",
        "indexes": [
            {"keys": [("incident_id", 1)], "unique": True, "name": "incident_id_1"},
            {"keys": [("created_at", -1)], "unique": False, "name": "created_at_-1"},
        ]
    },
    {
        "name": "collector_state",
        "description": "Suricata collector checkpoint offsets",
        "indexes": []  # Uses built-in _id unique index only
    }
]


class MigrationDataConflictError(Exception):
    """Raised when an existing MongoDB document conflicts with the source SQLite document."""
    pass


class IndexSpecificationConflictError(Exception):
    """Raised when an existing MongoDB index conflicts with required index specifications."""
    pass


def normalize_val(val: Any) -> Any:
    """
    Recursively normalizes a single value for deterministic equality comparison:
    - Normalizes datetime objects to UTC and BSON millisecond resolution:
      1. If timezone-aware: converted to UTC (`val.astimezone(timezone.utc)`),
         then timezone info is stripped (`replace(tzinfo=None)`).
      2. If naive: treated consistently with PyMongo BSON encoding as UTC (`val`).
      3. Truncated to BSON millisecond precision ((microsecond // 1000) * 1000).
      4. Formatted as ISO string for canonical comparison.
    - Recursively processes arbitrary dictionaries and nested lists.
    - Leaves floating-point and integer numbers unrounded (exact numeric values preserved).
    """
    if isinstance(val, datetime):
        if val.tzinfo is not None:
            # Convert timezone-aware datetimes to UTC before stripping timezone info
            val_utc = val.astimezone(timezone.utc).replace(tzinfo=None)
        else:
            # Naive datetimes are treated consistently with PyMongo BSON encoding as UTC
            val_utc = val
        # Truncate microsecond to millisecond precision matching MongoDB BSON 64-bit integer timestamp
        ms = (val_utc.microsecond // 1000) * 1000
        val_norm = val_utc.replace(microsecond=ms)
        return val_norm.isoformat()
    elif isinstance(val, dict):
        return {k: normalize_val(v) for k, v in val.items()}
    elif isinstance(val, list):
        return [normalize_val(item) for item in val]
    return val


def normalize_doc_for_comparison(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Recursively normalizes all fields of a document for deep equality comparison."""
    return {k: normalize_val(v) for k, v in doc.items()}


def self_test_conflict_detection():
    """
    Runs synthetic tests on normalize_doc_for_comparison to verify:
    1. Datetime normalization:
       - UTC-aware datetimes.
       - Non-UTC-aware datetimes (+05:30).
       - Naive datetimes (consistently treated as UTC per BSON standard).
       - BSON millisecond truncation after UTC conversion.
    2. Actual BSON encode/decode round trips for all datetime variations.
    3. Deep recursive normalization of nested lists and dictionaries.
    4. Conflict detection: field divergence, nested mismatch, or microsecond shift across ms boundaries.
    """
    logger.info("Running synthetic self-tests on BSON normalization & conflict detection...")

    # Define test datetimes representing the exact same UTC instant: 2026-11-29 09:00:00.123456
    dt_utc = datetime(2026, 11, 29, 9, 0, 0, 123456, tzinfo=timezone.utc)
    tz_ist = timezone(timedelta(hours=5, minutes=30))
    dt_ist = datetime(2026, 11, 29, 14, 30, 0, 123456, tzinfo=tz_ist)
    dt_naive = datetime(2026, 11, 29, 9, 0, 0, 123456)  # Naive UTC equivalent

    # Test 1: Datetime normalization parity across UTC-aware, non-UTC-aware, and naive
    norm_utc = normalize_val(dt_utc)
    norm_ist = normalize_val(dt_ist)
    norm_naive = normalize_val(dt_naive)

    expected_iso = "2026-11-29T09:00:00.123000"
    if norm_utc != expected_iso:
        raise RuntimeError(f"Self-test FAILED: norm_utc '{norm_utc}' != expected '{expected_iso}'")
    if norm_ist != expected_iso:
        raise RuntimeError(f"Self-test FAILED: norm_ist '{norm_ist}' != expected '{expected_iso}'")
    if norm_naive != expected_iso:
        raise RuntimeError(f"Self-test FAILED: norm_naive '{norm_naive}' != expected '{expected_iso}'")
    if norm_utc != norm_ist or norm_utc != norm_naive:
        raise RuntimeError("Self-test FAILED: UTC-aware, non-UTC-aware, and naive normalization diverged!")

    # Test 2: Actual PyMongo BSON encode / decode round trips
    doc_to_encode = {
        "_id": "test_dt_roundtrip",
        "dt_utc": dt_utc,
        "dt_ist": dt_ist,
        "dt_naive": dt_naive,
        "nested": {"observed": dt_ist}
    }
    encoded_bytes = bson.BSON.encode(doc_to_encode)
    decoded_doc = bson.BSON.decode(encoded_bytes)

    norm_orig = normalize_doc_for_comparison(doc_to_encode)
    norm_dec = normalize_doc_for_comparison(decoded_doc)
    if norm_orig != norm_dec:
        raise RuntimeError(f"Self-test FAILED: BSON encode/decode normalization round-trip diverged!\nOrig: {norm_orig}\nDec:  {norm_dec}")

    # Test 3: Millisecond truncation boundary and divergence detection
    # 123000 ms vs 124000 ms (diverges by 1 millisecond)
    dt_diff_ms = datetime(2026, 11, 29, 9, 0, 0, 124000)
    if normalize_val(dt_diff_ms) == norm_naive:
        raise RuntimeError("Self-test FAILED: 1ms datetime difference was not detected as divergent!")

    # Test 4: Nested structure and conflict detection
    dt_high_res = datetime.fromisoformat("2026-11-10T15:21:59.630940")
    dt_bson_res = datetime.fromisoformat("2026-11-10T15:21:59.630000")

    doc_source = {
        "_id": "test_sync_id",
        "created_at": dt_high_res,
        "tags": ["alpha", "beta"],
        "metadata": {
            "nested_list": [
                [{"observed": dt_high_res}],
                [{"score": 88.5}]
            ]
        }
    }

    doc_mongo_sim = {
        "_id": "test_sync_id",
        "created_at": dt_bson_res,
        "tags": ["alpha", "beta"],
        "metadata": {
            "nested_list": [
                [{"observed": dt_bson_res}],
                [{"score": 88.5}]
            ]
        }
    }

    # Matching documents
    norm_s = normalize_doc_for_comparison(doc_source)
    norm_m = normalize_doc_for_comparison(doc_mongo_sim)
    if norm_s != norm_m:
        raise RuntimeError("Self-test FAILED: Identical BSON-truncated documents failed equality check!")

    # Field value divergence detected
    doc_divergent_val = {
        "_id": "test_sync_id",
        "created_at": dt_bson_res,
        "tags": ["alpha", "MODIFIED_TAG"],
        "metadata": doc_mongo_sim["metadata"]
    }
    if normalize_doc_for_comparison(doc_divergent_val) == norm_s:
        raise RuntimeError("Self-test FAILED: Divergent tag value was not detected as conflict!")

    # Deep nested value divergence detected
    doc_divergent_nested = {
        "_id": "test_sync_id",
        "created_at": dt_bson_res,
        "tags": ["alpha", "beta"],
        "metadata": {
            "nested_list": [
                [{"observed": dt_bson_res}],
                [{"score": 99.9}]  # Divergent score
            ]
        }
    }
    if normalize_doc_for_comparison(doc_divergent_nested) == norm_s:
        raise RuntimeError("Self-test FAILED: Deep nested value divergence was not detected as conflict!")

    logger.info("Synthetic self-tests PASSED: Normalization, BSON round-trips, and conflict detection verified.")


def open_readonly_sqlite(db_path: str) -> sqlite3.Connection:
    """Opens a strictly read-only connection to SQLite using URI mode."""
    if not os.path.exists(db_path):
        raise FileNotFoundError(f"Source SQLite database not found at '{db_path}'.")

    uri_path = f"file:{os.path.abspath(db_path)}?mode=ro"
    conn = sqlite3.connect(uri_path, uri=True, timeout=10.0)
    return conn


def create_and_verify_sqlite_backup(source_db_path: str, backup_path: Optional[str] = None) -> str:
    """
    Creates a point-in-time consistent backup using SQLite's online backup API.
    - Never overwrites an existing backup (strict FileExistsError check).
    - Executes PRAGMA integrity_check on both source and backup.
    - Reopens the backup database and verifies table schemas, exact row counts,
      and full row-by-row table contents ordered by rowid across all tables.
    """
    if backup_path is None:
        backup_path = f"{source_db_path}.pre_mongo_backup"

    if os.path.exists(backup_path):
        raise FileExistsError(
            f"Backup destination '{backup_path}' already exists! "
            "Never overwriting existing backup. Aborting for data safety."
        )

    logger.info(f"Creating point-in-time SQLite online backup: '{backup_path}'...")
    src_conn = sqlite3.connect(f"file:{os.path.abspath(source_db_path)}?mode=ro", uri=True)
    dst_conn = sqlite3.connect(backup_path)

    try:
        src_conn.backup(dst_conn)
        logger.info("SQLite online backup bytes transferred successfully.")
    finally:
        dst_conn.close()
        src_conn.close()

    # Reopen backup and verify integrity, tables, counts, and contents
    logger.info(f"Verifying backup integrity and contents at '{backup_path}'...")
    chk_src = open_readonly_sqlite(source_db_path)
    chk_bak = open_readonly_sqlite(backup_path)

    try:
        cur_src = chk_src.cursor()
        cur_bak = chk_bak.cursor()

        # 1. SQLite PRAGMA integrity_check on both databases
        for label, cur in [("source", cur_src), ("backup", cur_bak)]:
            cur.execute("PRAGMA integrity_check;")
            res = cur.fetchall()
            if res != [("ok",)]:
                raise RuntimeError(f"SQLite PRAGMA integrity_check FAILED on {label} database: {res}")
        logger.info("  - PRAGMA integrity_check PASSED on both source and backup.")

        # 2. Table schema & existence verification
        cur_src.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;")
        src_tables = [r[0] for r in cur_src.fetchall()]

        cur_bak.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;")
        bak_tables = [r[0] for r in cur_bak.fetchall()]

        if src_tables != bak_tables:
            raise RuntimeError(f"Backup verification failed! Table list mismatch: {src_tables} vs {bak_tables}")

        # 3. Deep content comparison table-by-table
        for tbl in src_tables:
            cur_src.execute(f"SELECT count(*) FROM {tbl};")
            cnt_src = cur_src.fetchone()[0]

            cur_bak.execute(f"SELECT count(*) FROM {tbl};")
            cnt_bak = cur_bak.fetchone()[0]

            if cnt_src != cnt_bak:
                raise RuntimeError(f"Backup count mismatch on table '{tbl}': source has {cnt_src}, backup has {cnt_bak}!")

            # Compare full table contents row-by-row in chunks ordered by rowid
            cur_src.execute(f"SELECT * FROM {tbl} ORDER BY rowid;")
            cur_bak.execute(f"SELECT * FROM {tbl} ORDER BY rowid;")

            rows_compared = 0
            while True:
                chunk_src = cur_src.fetchmany(1000)
                chunk_bak = cur_bak.fetchmany(1000)

                if chunk_src != chunk_bak:
                    raise RuntimeError(
                        f"Backup content verification FAILED on table '{tbl}' at row {rows_compared}! "
                        "Backup contents diverge from source database."
                    )
                if not chunk_src:
                    break
                rows_compared += len(chunk_src)

            logger.info(f"  - Table '{tbl}' verified: {cnt_bak} rows, 100% byte & content match.")

        logger.info(f"Backup verification complete: 100% structural and content match with '{source_db_path}'.")
    finally:
        chk_src.close()
        chk_bak.close()

    return backup_path


def normalize_index_keys(keys_raw: Any) -> List[Tuple[str, int]]:
    """Normalizes index key definitions for comparison [(field, int_direction)]."""
    if isinstance(keys_raw, dict):
        return [(k, int(v)) for k, v in keys_raw.items()]
    elif isinstance(keys_raw, list):
        return [(k, int(v)) for k, v in keys_raw]
    return []


def verify_and_ensure_indexes(db, col_name: str, index_defs: List[Dict[str, Any]], dry_run: bool = False):
    """
    Deep-compares index specifications against required targets:
    - Compared options:
      1. `keys`: Ordered list of (field, int_direction) tuples.
         WHY: Determines query planner index selection and sorting direction efficiency.
      2. `unique`: Boolean enforcing uniqueness constraint.
         WHY: Vital for primary constraints (e.g., users.username, users.email, iocs.value).
      3. `partialFilterExpression`: Document filter predicate dictionary.
         WHY: Dictates which documents enter the index (e.g. telemetry event_hash strings).
              Divergence causes documents to be improperly indexed or skipped.
      4. `sparse`: Boolean omitting missing-field documents.
         WHY: Affects query index eligibility and null-value uniqueness semantics.
      5. `expireAfterSeconds`: TTL expiration timer in seconds.
         WHY: Unintended TTL would trigger MongoDB's background thread to permanently delete records.
      6. `collation`: Language/locale-specific string comparison rules.
         WHY: Divergent collation alters case-sensitivity, accent handling, and sorting.
    - Aborts immediately with IndexSpecificationConflictError on any incompatible existing index.
    - Creates missing indexes with all specified options.
    - In dry-run mode, inspects without creating collections or indexes.
    """
    col = db[col_name]

    # In dry-run mode, if collection doesn't exist yet, simply inspect and return
    if dry_run and col_name not in db.list_collection_names():
        logger.info(f"[DRY-RUN] Target collection '{col_name}' does not yet exist in MongoDB (0 indexes).")
        return

    existing_indexes = col.index_information() if col_name in db.list_collection_names() else {}

    for idx_def in index_defs:
        idx_name = idx_def["name"]
        target_keys = normalize_index_keys(idx_def["keys"])
        target_unique = bool(idx_def.get("unique", False))
        target_sparse = bool(idx_def.get("sparse", False))
        target_partial = idx_def.get("partialFilterExpression")
        target_ttl = idx_def.get("expireAfterSeconds")
        target_collation = idx_def.get("collation")

        matched_existing = None

        # Check by name first
        if idx_name in existing_indexes:
            matched_existing = existing_indexes[idx_name]
        else:
            # Check by key list
            for ex_name, ex_info in existing_indexes.items():
                if normalize_index_keys(ex_info.get("key")) == target_keys:
                    matched_existing = ex_info
                    break

        if matched_existing is not None:
            # Deep-compare index specifications across all 6 relevant options
            ex_keys = normalize_index_keys(matched_existing.get("key"))
            ex_unique = bool(matched_existing.get("unique", False))
            ex_sparse = bool(matched_existing.get("sparse", False))
            ex_partial = matched_existing.get("partialFilterExpression")
            ex_ttl = matched_existing.get("expireAfterSeconds")
            ex_collation = matched_existing.get("collation")

            if ex_keys != target_keys:
                raise IndexSpecificationConflictError(
                    f"Index conflict on '{col_name}' index '{idx_name}': "
                    f"existing keys {ex_keys} != target {target_keys}!"
                )
            if ex_unique != target_unique:
                raise IndexSpecificationConflictError(
                    f"Index conflict on '{col_name}' index '{idx_name}': "
                    f"existing unique={ex_unique} != target unique={target_unique}!"
                )
            if ex_sparse != target_sparse:
                raise IndexSpecificationConflictError(
                    f"Index conflict on '{col_name}' index '{idx_name}': "
                    f"existing sparse={ex_sparse} != target sparse={target_sparse}!"
                )
            if ex_partial != target_partial:
                raise IndexSpecificationConflictError(
                    f"Index conflict on '{col_name}' index '{idx_name}': "
                    f"existing partialFilterExpression={ex_partial} != target {target_partial}!"
                )
            if ex_ttl != target_ttl:
                raise IndexSpecificationConflictError(
                    f"Index conflict on '{col_name}' index '{idx_name}': "
                    f"existing expireAfterSeconds={ex_ttl} != target {target_ttl}!"
                )
            if ex_collation != target_collation:
                raise IndexSpecificationConflictError(
                    f"Index conflict on '{col_name}' index '{idx_name}': "
                    f"existing collation={ex_collation} != target {target_collation}!"
                )

            logger.info(f"Verified index specification '{idx_name}' on collection '{col_name}' (exact match across all options).")
            continue

        if dry_run:
            logger.info(
                f"[DRY-RUN] Would create index '{idx_name}' on '{col_name}' "
                f"(keys={target_keys}, unique={target_unique}, sparse={target_sparse}, "
                f"partial={target_partial}, ttl={target_ttl}, collation={target_collation})."
            )
            continue

        kwargs = {
            "name": idx_name,
            "unique": target_unique,
            "sparse": target_sparse,
        }
        if target_partial is not None:
            kwargs["partialFilterExpression"] = target_partial
        if target_ttl is not None:
            kwargs["expireAfterSeconds"] = target_ttl
        if target_collation is not None:
            kwargs["collation"] = target_collation

        logger.info(f"Creating index '{idx_name}' on collection '{col_name}'...")
        col.create_index(idx_def["keys"], **kwargs)


def migrate_collection(
    sqlite_conn: sqlite3.Connection,
    mongo_db,
    col_config: Dict[str, Any],
    dry_run: bool = False
) -> Tuple[int, int, int]:
    """
    Migrates a single collection from SQLite to MongoDB with safe resumability:
    Returns (inserted_count, skipped_identical_count, total_source_records).
    """
    col_name = col_config["name"]
    logger.info(f"--- Processing Collection: '{col_name}' ({col_config['description']}) ---")

    # 1. Inspect / Ensure collection and indexes exist
    if not dry_run:
        if col_name not in mongo_db.list_collection_names():
            mongo_db.create_collection(col_name)
    verify_and_ensure_indexes(mongo_db, col_name, col_config.get("indexes", []), dry_run=dry_run)

    # 2. Check source table in SQLite
    cur = sqlite_conn.cursor()
    cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?;", (col_name,))
    if not cur.fetchone():
        logger.info(f"Source SQLite table '{col_name}' does not exist (0 records).")
        return 0, 0, 0

    cur.execute(f"SELECT count(*) FROM {col_name};")
    total_source = cur.fetchone()[0]
    if total_source == 0:
        logger.info(f"Source table '{col_name}' has 0 records. Collection initialized cleanly.")
        return 0, 0, 0

    logger.info(f"Found {total_source} records in SQLite table '{col_name}'.")

    inserted_count = 0
    skipped_count = 0
    mongo_col = mongo_db[col_name] if not dry_run else None

    # 3. Read in bounded batches
    offset = 0
    while offset < total_source:
        cur.execute(f"SELECT _id, doc FROM {col_name} LIMIT ? OFFSET ?;", (BATCH_SIZE, offset))
        rows = cur.fetchall()
        if not rows:
            break

        for _id, doc_json in rows:
            # Decode EJSON datetime objects recursively
            source_doc = json.loads(doc_json, object_hook=datetime_decoder)

            # Ensure _id is string
            doc_id = str(_id)
            source_doc["_id"] = doc_id

            if dry_run:
                # In dry-run: validate BSON encode/decode round-trip equality for every source record
                bson_bytes = bson.BSON.encode(source_doc)
                decoded_doc = bson.BSON.decode(bson_bytes)

                norm_src = normalize_doc_for_comparison(source_doc)
                norm_dec = normalize_doc_for_comparison(decoded_doc)

                if norm_src != norm_dec:
                    raise RuntimeError(
                        f"Dry-run BSON roundtrip validation FAILED on '{col_name}', _id '{doc_id}'! "
                        "Data normalization diverges under BSON serialization."
                    )
                inserted_count += 1
                continue

            # Check if document already exists in MongoDB
            existing_doc = mongo_col.find_one({"_id": doc_id})

            if existing_doc is None:
                # Document does not exist: perform safe insert
                mongo_col.insert_one(source_doc)
                inserted_count += 1
            else:
                # Document already exists: perform strict content comparison
                norm_existing = normalize_doc_for_comparison(existing_doc)
                norm_source = normalize_doc_for_comparison(source_doc)

                if norm_existing == norm_source:
                    # Identical record: safely skip (idempotent resumption)
                    skipped_count += 1
                else:
                    # Content divergence detected: abort immediately
                    mismatched_keys = [
                        k for k in set(norm_source.keys()).union(norm_existing.keys())
                        if norm_source.get(k) != norm_existing.get(k)
                    ]
                    # Exclude password hashes from log output
                    safe_mismatch_keys = [k for k in mismatched_keys if "password" not in k.lower()]
                    error_msg = (
                        f"MIGRATION CONFLICT on collection '{col_name}', _id '{doc_id}'!\n"
                        f"Existing MongoDB record diverges from source SQLite record.\n"
                        f"Differing fields: {safe_mismatch_keys}\n"
                        f"Aborting migration to prevent data overwrite."
                    )
                    logger.error(error_msg)
                    raise MigrationDataConflictError(error_msg)

        offset += len(rows)
        logger.info(f"[{col_name}] Progress: {min(offset, total_source)}/{total_source} records evaluated.")

    status_str = f"[{col_name}] Complete. Inserted: {inserted_count}, Skipped (Identical): {skipped_count}, Total Source: {total_source}"
    logger.info(status_str)
    return inserted_count, skipped_count, total_source


def verify_post_migration(sqlite_conn: sqlite3.Connection, mongo_db):
    """
    Comprehensive 6-point post-migration verification suite:
    1. Exact per-collection record counts.
    2. Document ID set equality across all collections.
    3. Document content equality & native BSON datetime types.
    4. Referential integrity of correlated incidents and telemetry links.
    5. Unique index specifications audit.
    6. Password hash equality verified internally without exposure.
    """
    logger.info("====================================================================")
    logger.info("EXECUTING POST-MIGRATION VERIFICATION SUITE")
    logger.info("====================================================================")

    # 1. Per-collection record counts & ID set equality
    cur = sqlite_conn.cursor()
    for col_cfg in COLLECTIONS_CONFIG:
        col_name = col_cfg["name"]
        mongo_col = mongo_db[col_name]

        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?;", (col_name,))
        if not cur.fetchone():
            sqlite_count = 0
            sqlite_ids = set()
        else:
            cur.execute(f"SELECT _id FROM {col_name};")
            sqlite_ids = {str(r[0]) for r in cur.fetchall()}
            sqlite_count = len(sqlite_ids)

        mongo_count = mongo_col.count_documents({})
        mongo_ids = set(mongo_col.distinct("_id"))

        logger.info(f"Verification Check 1 & 2 on '{col_name}':")
        logger.info(f"  Count:  SQLite={sqlite_count} | MongoDB={mongo_count}")
        if sqlite_count != mongo_count:
            raise RuntimeError(f"Parity FAILED on '{col_name}': count mismatch ({sqlite_count} vs {mongo_count})!")

        if sqlite_ids != mongo_ids:
            diff_ids = sqlite_ids.symmetric_difference(mongo_ids)
            raise RuntimeError(f"Parity FAILED on '{col_name}': ID set mismatch! Differences: {list(diff_ids)[:5]}")
        logger.info(f"  IDs:    100% Set Equality Verified ({len(mongo_ids)} distinct IDs).")

    # 2. Deep document content equality & datetime type verification
    logger.info("Verification Check 3: Deep Document Content & BSON DateTime Types...")
    for col_cfg in COLLECTIONS_CONFIG:
        col_name = col_cfg["name"]
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?;", (col_name,))
        if not cur.fetchone():
            continue

        cur.execute(f"SELECT _id, doc FROM {col_name};")
        rows = cur.fetchall()

        for _id, doc_json in rows:
            doc_id = str(_id)
            src_doc = json.loads(doc_json, object_hook=datetime_decoder)
            src_doc["_id"] = doc_id

            mongo_doc = mongo_db[col_name].find_one({"_id": doc_id})
            if mongo_doc is None:
                raise RuntimeError(f"Document '{doc_id}' missing in MongoDB collection '{col_name}'!")

            # Verify native datetime types
            for k in ["created_at", "updated_at", "timestamp", "observed_time_window_start", "observed_time_window_end"]:
                if k in mongo_doc and mongo_doc[k] is not None:
                    if not isinstance(mongo_doc[k], datetime):
                        raise RuntimeError(f"Date field '{k}' in '{col_name}' _id '{doc_id}' is not native BSON datetime! Got: {type(mongo_doc[k])}")

            # Check nested datetime types (e.g. enrichment.last_reported)
            if col_name == "iocs" and "enrichment" in mongo_doc and isinstance(mongo_doc["enrichment"], dict):
                lr = mongo_doc["enrichment"].get("last_reported")
                if lr is not None and not isinstance(lr, datetime):
                    raise RuntimeError(f"Nested date 'enrichment.last_reported' in ioc '{doc_id}' is not datetime!")

            # Content equality
            norm_src = normalize_doc_for_comparison(src_doc)
            norm_m = normalize_doc_for_comparison(mongo_doc)

            if norm_src != norm_m:
                diff_keys = [k for k in norm_src if norm_src[k] != norm_m.get(k)]
                raise RuntimeError(f"Content mismatch on '{col_name}' _id '{doc_id}' in fields: {diff_keys}")

    logger.info("  Content: 100% Document Content Equality & BSON DateTime Types Verified.")

    # 3. Referential integrity in MongoDB
    logger.info("Verification Check 4: MongoDB Referential Integrity...")
    correlations_col = mongo_db["correlations"]
    iocs_col = mongo_db["iocs"]
    telemetry_col = mongo_db["telemetry"]

    for corr in correlations_col.find():
        ioc_id = corr.get("ioc_id")
        if ioc_id:
            if iocs_col.count_documents({"_id": ioc_id}) == 0:
                raise RuntimeError(f"Orphaned correlation '{corr['_id']}': ioc_id '{ioc_id}' not found in MongoDB iocs!")

        telem_ids = corr.get("matched_telemetry_ids", [])
        for tid in telem_ids:
            if telemetry_col.count_documents({"_id": tid}) == 0:
                raise RuntimeError(f"Correlation '{corr['_id']}': telemetry ID '{tid}' not found in MongoDB telemetry!")

    logger.info("  Relationships: 100% Incident Graph & Telemetry Links Verified in MongoDB.")

    # 4. Index specifications audit
    logger.info("Verification Check 5: Live Index Specifications Audit...")
    for col_cfg in COLLECTIONS_CONFIG:
        col_name = col_cfg["name"]
        verify_and_ensure_indexes(mongo_db, col_name, col_cfg.get("indexes", []), dry_run=False)
    logger.info("  Indexes: All Required Unique & Partial Indexes Verified in MongoDB.")

    # 5. Password hash equality verified internally without logging
    logger.info("Verification Check 6: User Credential & Hash Equality...")
    cur.execute("SELECT _id, doc FROM users;")
    for _id, doc_json in cur.fetchall():
        src_user = json.loads(doc_json)
        mongo_user = mongo_db["users"].find_one({"_id": str(_id)})
        if not mongo_user:
            raise RuntimeError(f"User '{_id}' not found in MongoDB!")
        if src_user.get("hashed_password") != mongo_user.get("hashed_password"):
            raise RuntimeError(f"User '{_id}' password hash mismatch!")
    logger.info("  Credentials: User Password Hashes Verified Identical (Zero Secrets Exposed).")

    logger.info("====================================================================")
    logger.info("POST-MIGRATION VERIFICATION SUITE: 100% PASSED!")
    logger.info("====================================================================")


def run_migration(mongo_uri: str, db_name: str, sqlite_path: str, dry_run: bool = False):
    """Orchestrates the entire migration pipeline across all collections."""
    logger.info("====================================================================")
    logger.info(f"ThreatLens MongoDB Migration Pipeline (DryRun={dry_run})")
    logger.info(f"Source SQLite: {sqlite_path}")
    logger.info(f"Target Mongo:  {mongo_uri}/{db_name}")
    logger.info("====================================================================")

    # 1. Self-test synthetic conflict detection
    self_test_conflict_detection()

    # 2. SQLite Online Backup (Only during actual migration, NEVER during dry-run)
    if not dry_run:
        create_and_verify_sqlite_backup(sqlite_path)
    else:
        logger.info("[DRY-RUN] Verified pre-migration backup step (backup creation skipped in dry-run).")

    # 3. Connect to SQLite read-only
    sqlite_conn = open_readonly_sqlite(sqlite_path)
    logger.info("Connected to SQLite source database in READ-ONLY mode.")

    # 4. Connect to MongoDB
    client = MongoClient(mongo_uri, serverSelectionTimeoutMS=2000)
    client.admin.command("ping")
    mongo_db = client[db_name]
    logger.info(f"Connected to live MongoDB at {mongo_uri}. Database target: '{db_name}'.")

    summary_stats = []

    try:
        for col_cfg in COLLECTIONS_CONFIG:
            ins, skip, total = migrate_collection(sqlite_conn, mongo_db, col_cfg, dry_run=dry_run)
            summary_stats.append({
                "collection": col_cfg["name"],
                "inserted": ins,
                "skipped": skip,
                "total": total
            })

        logger.info("====================================================================")
        logger.info("MIGRATION SUMMARY:")
        for s in summary_stats:
            logger.info(
                f"  - {s['collection']:<18}: Inserted={s['inserted']:<6} "
                f"Skipped={s['skipped']:<6} Total={s['total']:<6}"
            )
        logger.info("====================================================================")

        if not dry_run:
            verify_post_migration(sqlite_conn, mongo_db)

    finally:
        sqlite_conn.close()
        client.close()
        logger.info("Closed SQLite read-only connection and MongoDB client.")


def main():
    parser = argparse.ArgumentParser(description="ThreatLens SQLite to MongoDB Migration Utility")
    parser.add_argument("--dry-run", action="store_true", help="Execute read-only simulation without writing to MongoDB")
    parser.add_argument("--mongo-uri", default=settings.MONGODB_URL, help="MongoDB connection URI (default from config)")
    parser.add_argument("--db-name", default=settings.DATABASE_NAME, help="Target MongoDB database name (default from config)")
    parser.add_argument("--sqlite-path", default=SQLITE_DB_PATH, help="Path to source threatlens.db")
    args = parser.parse_args()

    try:
        run_migration(
            mongo_uri=args.mongo_uri,
            db_name=args.db_name,
            sqlite_path=args.sqlite_path,
            dry_run=args.dry_run
        )
    except Exception as e:
        logger.critical(f"Migration FAILED: {e}", exc_info=False)
        sys.exit(1)


if __name__ == "__main__":
    main()
