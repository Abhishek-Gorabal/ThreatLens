import asyncio
import logging
import json
import os
import re
import threading
import time
import uuid
import sqlite3
import weakref
from typing import Dict, Any, List, Optional, Iterable
from datetime import datetime, timezone
from bson import ObjectId
from pymongo.errors import DuplicateKeyError, WriteError
from pymongo import ReturnDocument
from app.config import settings

logger = logging.getLogger("threatlens.database")

DATA_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data"))
os.makedirs(DATA_DIR, exist_ok=True)

class DateTimeEncoder(json.JSONEncoder):
    def default(self, obj):
        if isinstance(obj, datetime):
            return {"$date": obj.isoformat()}
        return super().default(obj)

def datetime_decoder(dct):
    if "$date" in dct:
        try:
            return datetime.fromisoformat(dct["$date"])
        except Exception:
            return dct["$date"]
    return dct


def _normalize_dt_for_cmp(a: Any, b: Any):
    """Normalize datetime objects for comparison to avoid naive vs aware TypeError."""
    if isinstance(a, datetime) and isinstance(b, datetime):
        return a.replace(tzinfo=None), b.replace(tzinfo=None)
    return a, b


def _match_doc(doc: Dict[str, Any], query: Dict[str, Any]) -> bool:
    """Evaluates whether a document matches a MongoDB-style query."""
    if not query:
        return True
    for k, v in query.items():
        if k == "$or":
            if not isinstance(v, list) or not any(_match_doc(doc, subq) for subq in v):
                return False
        elif k == "$and":
            if not isinstance(v, list) or not all(_match_doc(doc, subq) for subq in v):
                return False
        elif isinstance(v, dict):
            field_val = doc.get(k)
            for op, target_val in v.items():
                norm_f, norm_t = _normalize_dt_for_cmp(field_val, target_val)
                if op == "$in":
                    if norm_f not in [_normalize_dt_for_cmp(item, norm_f)[0] for item in target_val]:
                        return False
                elif op == "$nin":
                    if norm_f in [_normalize_dt_for_cmp(item, norm_f)[0] for item in target_val]:
                        return False
                elif op == "$lt":
                    if norm_f is None or not (norm_f < norm_t):
                        return False
                elif op == "$lte":
                    if norm_f is None or not (norm_f <= norm_t):
                        return False
                elif op == "$gt":
                    if norm_f is None or not (norm_f > norm_t):
                        return False
                elif op == "$gte":
                    if norm_f is None or not (norm_f >= norm_t):
                        return False
                elif op == "$ne":
                    if norm_f == norm_t:
                        return False
                elif op == "$exists":
                    if (k in doc) != bool(target_val):
                        return False
                elif op == "$regex":
                    flags = 0
                    opts = v.get("$options")
                    if isinstance(opts, str) and "i" in opts.lower():
                        flags |= re.IGNORECASE
                    try:
                        pattern = target_val if isinstance(target_val, re.Pattern) else re.compile(str(target_val), flags)
                    except re.error:
                        return False
                    if isinstance(field_val, list):
                        if not any(isinstance(item, str) and pattern.search(item) for item in field_val):
                            return False
                    elif isinstance(field_val, str):
                        if not pattern.search(field_val):
                            return False
                    else:
                        return False
                elif op == "$options":
                    continue
        else:
            norm_f, norm_v = _normalize_dt_for_cmp(doc.get(k), v)
            if norm_f != norm_v:
                return False
    return True


def _project_doc(doc: Dict[str, Any], projection: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Applies MongoDB-style inclusion or exclusion projection on a document copy."""
    if not projection:
        return dict(doc)
    include_keys = [k for k, v in projection.items() if k != "_id" and v]
    exclude_keys = [k for k, v in projection.items() if k != "_id" and not v]
    include_id = projection.get("_id", 1)

    if include_keys:
        out = {k: doc[k] for k in include_keys if k in doc}
        if include_id and "_id" in doc:
            out["_id"] = doc["_id"]
        return out

    out = dict(doc)
    for k in exclude_keys:
        out.pop(k, None)
    if not include_id:
        out.pop("_id", None)
    return out


class ResilientCollection:
    """Thread-safe file-backed collection mimicking async MongoDB collection API with disk recovery."""
    def __init__(self, name: str):
        self.name = name
        self.data: List[Dict[str, Any]] = []
        self._unique_indexes: Dict[str, set] = {}
        self._index_options: Dict[str, Dict[str, Any]] = {}
        self._mirror_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._data_version: int = 0
        self._mirrored_version: int = 0
        self._last_mirror_error: Optional[str] = None
        self._mirror_dirty: bool = False
        self._load_from_disk()

    @property
    def file_path(self) -> str:
        return os.path.join(DATA_DIR, f"{self.name}.json")

    @property
    def db_path(self) -> str:
        return os.path.join(DATA_DIR, "threatlens.db")

    def _get_sqlite_conn(self):
        conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _generate_id(self) -> str:
        existing_ids = {str(d.get("_id")) for d in self.data if d.get("_id") is not None}
        new_id = uuid.uuid4().hex
        while new_id in existing_ids:
            new_id = uuid.uuid4().hex
        return new_id

    def _matches_partial_filter(self, doc: Dict[str, Any], partial_filter: Dict[str, Any]) -> bool:
        for field, cond in partial_filter.items():
            val = doc.get(field)
            if isinstance(cond, dict):
                if "$type" in cond:
                    expected_type = cond["$type"]
                    if expected_type == "string" and not isinstance(val, str):
                        return False
                    elif expected_type == "int" and not (isinstance(val, int) and not isinstance(val, bool)):
                        return False
                    elif expected_type == "bool" and not isinstance(val, bool):
                        return False
                if "$exists" in cond:
                    if (field in doc) != bool(cond["$exists"]):
                        return False
                if "$ne" in cond:
                    if val == cond["$ne"]:
                        return False
            else:
                if val != cond:
                    return False
        return True

    def _extract_index_entry(self, key: str, doc: Dict[str, Any]) -> tuple:
        """
        Determines whether doc should be indexed for key under its index options,
        and returns (should_index: bool, indexed_value: Any).
        Matches MongoDB semantics for normal unique, sparse, and partial indexes.
        """
        opts = self._index_options.get(key, {})
        partial_filter = opts.get("partialFilterExpression")
        if partial_filter:
            if not self._matches_partial_filter(doc, partial_filter):
                return False, None
            return True, doc.get(key)

        if opts.get("sparse"):
            if key not in doc:
                return False, None
            return True, doc.get(key)

        # Standard unique index: all documents are indexed (missing/None indexed as None)
        return True, doc.get(key)

    def _rebuild_unique_indexes(self):
        for key in list(self._unique_indexes.keys()):
            self._unique_indexes[key] = set()
            for doc in self.data:
                should_idx, val = self._extract_index_entry(key, doc)
                if should_idx:
                    self._unique_indexes[key].add(val)

    def _table_exists(self, conn: sqlite3.Connection, table_name: str) -> bool:
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            (table_name,),
        ).fetchone()
        return row is not None

    def _get_meta_state(self, conn: sqlite3.Connection) -> Optional[str]:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS _collection_meta (collection_name TEXT PRIMARY KEY, state TEXT NOT NULL);"
        )
        row = conn.execute(
            "SELECT state FROM _collection_meta WHERE collection_name = ?",
            (self.name,),
        ).fetchone()
        return row[0] if row else None

    def _set_meta_state(self, conn: sqlite3.Connection, state: str):
        conn.execute(
            "CREATE TABLE IF NOT EXISTS _collection_meta (collection_name TEXT PRIMARY KEY, state TEXT NOT NULL);"
        )
        conn.execute(
            "INSERT OR REPLACE INTO _collection_meta (collection_name, state) VALUES (?, ?)",
            (self.name, state),
        )

    def _load_from_disk(self):
        # 1. First attempt to load records from SQLite WAL store
        meta_state: Optional[str] = None
        sqlite_ok = False
        try:
            conn = self._get_sqlite_conn()
            try:
                with conn:
                    meta_state = self._get_meta_state(conn)
                    conn.execute(
                        f"CREATE TABLE IF NOT EXISTS {self.name} (_id TEXT PRIMARY KEY, doc JSON NOT NULL);"
                    )
                    rows = conn.execute(f"SELECT doc FROM {self.name}").fetchall()
                    if rows:
                        self.data = [json.loads(r[0], object_hook=datetime_decoder) for r in rows]
                        if meta_state is None:
                            self._set_meta_state(conn, "active")
                        logger.info(
                            f"Loaded {len(self.data)} records from SQLite WAL store for collection '{self.name}'."
                        )
                        self._rebuild_unique_indexes()
                        return
                sqlite_ok = True
            finally:
                conn.close()
        except Exception as e:
            logger.warning(f"Could not load SQLite store for '{self.name}': {e}")

        # 2. Respect intentionally cleared/initialized empty SQLite collections (never resurrect stale JSON)
        if sqlite_ok and meta_state in ("seeded", "active", "cleared"):
            self.data = []
            self._rebuild_unique_indexes()
            return

        # 3. First-time initialization: seed SQLite from existing JSON file if present
        if os.path.exists(self.file_path):
            try:
                with open(self.file_path, "r", encoding="utf-8") as f:
                    content = f.read().strip()
                if content:
                    seeded_data = json.loads(content, object_hook=datetime_decoder)
                    if not isinstance(seeded_data, list):
                        seeded_data = []
                    for item in seeded_data:
                        raw_id = item.get("_id") or uuid.uuid4().hex
                        item["_id"] = str(raw_id)
                    if sqlite_ok:
                        conn = self._get_sqlite_conn()
                        try:
                            with conn:
                                conn.execute(
                                    f"CREATE TABLE IF NOT EXISTS {self.name} (_id TEXT PRIMARY KEY, doc JSON NOT NULL);"
                                )
                                if seeded_data:
                                    conn.executemany(
                                        f"INSERT OR REPLACE INTO {self.name} (_id, doc) VALUES (?, ?)",
                                        [(str(item["_id"]), json.dumps(item, cls=DateTimeEncoder)) for item in seeded_data],
                                    )
                                self._set_meta_state(conn, "seeded")
                        finally:
                            conn.close()
                    self.data = seeded_data
                    logger.info(
                        f"Seeded {len(self.data)} records from JSON into SQLite for collection '{self.name}'."
                    )
            except Exception as e:
                logger.warning(f"Could not seed from JSON for '{self.name}': {e}")
                self.data = []
        self._rebuild_unique_indexes()

    def _save_json_mirror(self) -> bool:
        """Writes an atomic-swap JSON snapshot (via os.replace) of in-memory collection state after SQLite commit."""
        retry_delays = (0.05, 0.1, 0.2, 0.4)
        # Lock order invariant: always acquire _mirror_lock before _state_lock (never reverse).
        with self._mirror_lock:
            temp_path = f"{self.file_path}.{uuid.uuid4().hex[:8]}.tmp"
            try:
                with self._state_lock:
                    snapshot_version = self._data_version
                    snapshot_json = json.dumps(self.data, cls=DateTimeEncoder, indent=2)

                with open(temp_path, "w", encoding="utf-8") as f:
                    f.write(snapshot_json)
                    f.flush()
                    os.fsync(f.fileno())

                last_err: Optional[Exception] = None
                for attempt in range(len(retry_delays) + 1):
                    try:
                        os.replace(temp_path, self.file_path)
                        with self._state_lock:
                            if snapshot_version > self._mirrored_version:
                                self._mirrored_version = snapshot_version
                            self._last_mirror_error = None
                            self._mirror_dirty = self._data_version > self._mirrored_version
                        return True
                    except (PermissionError, OSError) as err:
                        is_transient_win = isinstance(err, PermissionError) or getattr(err, "winerror", None) in (5, 32)
                        if not is_transient_win or attempt >= len(retry_delays):
                            last_err = err
                            break
                        time.sleep(retry_delays[attempt])
                if last_err is not None:
                    raise last_err
            except Exception as e:
                with self._state_lock:
                    self._last_mirror_error = str(e)
                    self._mirror_dirty = True
                logger.error(f"Failed to persist collection '{self.name}' to JSON disk: {e}")
                return False
            finally:
                if os.path.exists(temp_path):
                    try:
                        os.remove(temp_path)
                    except OSError:
                        pass
        with self._state_lock:
            self._mirror_dirty = True
        return False

    def sync_json_mirror(self) -> bool:
        """Flushes pending JSON mirror snapshot if out of sync or missing on disk."""
        with self._state_lock:
            needs_sync = self._mirror_dirty or (self._data_version > self._mirrored_version)
        if not needs_sync and os.path.exists(self.file_path):
            return True
        return self._save_json_mirror()

    def _sqlite_upsert_docs(self, docs: List[Dict[str, Any]]):
        if not docs:
            return
        try:
            conn = self._get_sqlite_conn()
            try:
                with conn:
                    conn.execute(f"CREATE TABLE IF NOT EXISTS {self.name} (_id TEXT PRIMARY KEY, doc JSON NOT NULL);")
                    conn.executemany(
                        f"INSERT OR REPLACE INTO {self.name} (_id, doc) VALUES (?, ?)",
                        [(str(d.get("_id")), json.dumps(d, cls=DateTimeEncoder)) for d in docs]
                    )
                    self._set_meta_state(conn, "active")
            finally:
                conn.close()
        except Exception as e:
            logger.error(f"Failed incremental SQLite upsert for collection '{self.name}': {e}")
            raise

    def _sqlite_delete_ids(self, deleted_ids: Optional[List[str]] = None, clear_all: bool = False):
        if not clear_all and not deleted_ids:
            return
        try:
            conn = self._get_sqlite_conn()
            try:
                with conn:
                    conn.execute(f"CREATE TABLE IF NOT EXISTS {self.name} (_id TEXT PRIMARY KEY, doc JSON NOT NULL);")
                    if clear_all:
                        conn.execute(f"DELETE FROM {self.name};")
                        self._set_meta_state(conn, "cleared")
                    elif deleted_ids:
                        for i in range(0, len(deleted_ids), 500):
                            chunk = deleted_ids[i:i + 500]
                            placeholders = ",".join("?" for _ in chunk)
                            conn.execute(
                                f"DELETE FROM {self.name} WHERE _id IN ({placeholders});",
                                chunk,
                            )
                        self._set_meta_state(conn, "active")
            finally:
                conn.close()
        except Exception as e:
            logger.error(f"Failed incremental SQLite delete for collection '{self.name}': {e}")
            raise

    def _persist_changes(
        self,
        upserted_docs: Optional[List[Dict[str, Any]]] = None,
        deleted_ids: Optional[List[str]] = None,
        clear_all: bool = False,
        mirror_json: bool = True,
    ):
        if clear_all or deleted_ids or upserted_docs:
            try:
                conn = self._get_sqlite_conn()
                try:
                    with conn:
                        conn.execute(
                            f"CREATE TABLE IF NOT EXISTS {self.name} (_id TEXT PRIMARY KEY, doc JSON NOT NULL);"
                        )
                        if clear_all:
                            conn.execute(f"DELETE FROM {self.name};")
                        elif deleted_ids:
                            for i in range(0, len(deleted_ids), 500):
                                chunk = deleted_ids[i:i + 500]
                                placeholders = ",".join("?" for _ in chunk)
                                conn.execute(
                                    f"DELETE FROM {self.name} WHERE _id IN ({placeholders});",
                                    chunk,
                                )
                        if upserted_docs:
                            conn.executemany(
                                f"INSERT OR REPLACE INTO {self.name} (_id, doc) VALUES (?, ?)",
                                [(str(d.get("_id")), json.dumps(d, cls=DateTimeEncoder)) for d in upserted_docs],
                            )
                        next_state = "cleared" if (clear_all and not upserted_docs) else "active"
                        self._set_meta_state(conn, next_state)
                finally:
                    conn.close()
            except Exception as e:
                logger.error(f"Transactional SQLite persistence failed for collection '{self.name}': {e}")
                raise
        if mirror_json:
            self._save_json_mirror()

    def _save_to_disk(self):
        # Full rewrite retained only as explicit fallback helper
        try:
            conn = self._get_sqlite_conn()
            try:
                with conn:
                    conn.execute(f"CREATE TABLE IF NOT EXISTS {self.name} (_id TEXT PRIMARY KEY, doc JSON NOT NULL);")
                    conn.execute(f"DELETE FROM {self.name};")
                    conn.executemany(
                        f"INSERT INTO {self.name} (_id, doc) VALUES (?, ?)",
                        [(str(d.get("_id")), json.dumps(d, cls=DateTimeEncoder)) for d in self.data]
                    )
                    self._set_meta_state(conn, "active" if self.data else "cleared")
            finally:
                conn.close()
        except Exception as e:
            logger.error(f"Failed to persist collection '{self.name}' to SQLite: {e}")
            raise

        self._save_json_mirror()

    async def create_index(self, key_or_list: Any, unique: bool = False, **kwargs) -> str:
        if isinstance(key_or_list, (list, tuple)):
            if len(key_or_list) > 1:
                raise ValueError(
                    f"Compound indexes are not currently supported by ResilientCollection: {key_or_list}"
                )
            first_item = key_or_list[0]
            key = first_item[0] if isinstance(first_item, (list, tuple)) else str(first_item)
        else:
            key = str(key_or_list)

        opts = dict(kwargs)
        opts["unique"] = unique
        self._index_options[key] = opts
        if unique:
            self._unique_indexes[key] = set()
            for doc in self.data:
                should_idx, val = self._extract_index_entry(key, doc)
                if should_idx:
                    self._unique_indexes[key].add(val)
        return f"{key}_1"

    async def insert_one(self, doc: Dict[str, Any]):
        doc_copy = dict(doc)
        raw_id = doc_copy.get("_id")
        existing_ids = {str(d.get("_id")) for d in self.data if d.get("_id") is not None}

        # 1. Enforce _id uniqueness for explicit IDs; generate UUID for missing/None/empty
        if raw_id is not None and (not isinstance(raw_id, str) or raw_id.strip()):
            clean_id = str(raw_id)
            if clean_id in existing_ids:
                raise DuplicateKeyError(
                    f"E11000 duplicate key error collection: {self.name} index: _id_ dup key: {{_id: '{clean_id}'}}"
                )
            doc_copy["_id"] = clean_id
        else:
            doc_copy["_id"] = self._generate_id()

        # 2. Check unique constraint violations for secondary unique indexes
        for key, existing_vals in self._unique_indexes.items():
            should_idx, val = self._extract_index_entry(key, doc_copy)
            if should_idx:
                if val in existing_vals:
                    raise DuplicateKeyError(
                        f"E11000 duplicate key error collection: {self.name} index: {key}_1 dup key: {{{key}: '{val}'}}"
                    )

        self._persist_changes(upserted_docs=[doc_copy], mirror_json=False)
        with self._state_lock:
            self.data.append(doc_copy)
            for key, existing_vals in self._unique_indexes.items():
                should_idx, val = self._extract_index_entry(key, doc_copy)
                if should_idx:
                    existing_vals.add(val)
            self._data_version += 1
            self._mirror_dirty = True
        self._save_json_mirror()
        class InsertResult:
            def __init__(self, id_val):
                self.inserted_id = id_val
        return InsertResult(doc_copy["_id"])

    async def insert_many(self, docs: List[Dict[str, Any]]):
        existing_ids = {str(d.get("_id")) for d in self.data if d.get("_id") is not None}
        batch_ids_seen = set()

        # 1. Pre-check _id uniqueness across existing documents and within the batch
        for doc in docs:
            raw_id = doc.get("_id")
            if raw_id is not None and (not isinstance(raw_id, str) or raw_id.strip()):
                clean_id = str(raw_id)
                if clean_id in existing_ids or clean_id in batch_ids_seen:
                    raise DuplicateKeyError(
                        f"E11000 duplicate key error collection: {self.name} index: _id_ dup key: {{_id: '{clean_id}'}}"
                    )
                batch_ids_seen.add(clean_id)

        # 2. Pre-check unique constraints for secondary indexes across existing docs and within the batch
        batch_seen: Dict[str, set] = {k: set() for k in self._unique_indexes.keys()}
        for doc in docs:
            for key, existing_vals in self._unique_indexes.items():
                should_idx, val = self._extract_index_entry(key, doc)
                if should_idx:
                    if val in existing_vals or val in batch_seen[key]:
                        raise DuplicateKeyError(
                            f"E11000 duplicate key error collection: {self.name} index: {key}_1 dup key: {{{key}: '{val}'}}"
                        )
                    batch_seen[key].add(val)

        # 3. Prepare and persist batch transactionally before committing in-memory state
        inserted_ids = []
        inserted_docs: List[Dict[str, Any]] = []
        for doc in docs:
            doc_copy = dict(doc)
            raw_id = doc_copy.get("_id")
            if raw_id is not None and (not isinstance(raw_id, str) or raw_id.strip()):
                doc_copy["_id"] = str(raw_id)
            else:
                doc_copy["_id"] = self._generate_id()
            inserted_ids.append(doc_copy["_id"])
            inserted_docs.append(doc_copy)

        self._persist_changes(upserted_docs=inserted_docs, mirror_json=False)
        with self._state_lock:
            for doc_copy in inserted_docs:
                self.data.append(doc_copy)
                for key, existing_vals in self._unique_indexes.items():
                    should_idx, val = self._extract_index_entry(key, doc_copy)
                    if should_idx:
                        existing_vals.add(val)
            self._data_version += 1
            self._mirror_dirty = True
        self._save_json_mirror()
        class InsertManyResult:
            def __init__(self, ids):
                self.inserted_ids = ids
        return InsertManyResult(inserted_ids)

    async def find_one(self, query: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        if not query:
            return dict(self.data[0]) if self.data else None
        for item in self.data:
            if _match_doc(item, query):
                return dict(item)
        return None

    def find(self, query: Optional[Dict[str, Any]] = None, projection: Optional[Dict[str, Any]] = None):
        parent = self
        class Cursor:
            def __init__(self):
                self._query = query or {}
                self._projection = projection
                self._limit: Optional[int] = None
                self._skip: int = 0
                self._sort_field: Optional[str] = None
                self._sort_dir: int = 1

            def sort(self, field: str, direction: int = 1):
                self._sort_field = field
                self._sort_dir = direction
                return self

            def limit(self, n: int):
                self._limit = n
                return self

            def skip(self, n: int):
                self._skip = n
                return self

            async def to_list(self, length: Optional[int] = None) -> List[Dict[str, Any]]:
                results = []
                for item in parent.data:
                    if _match_doc(item, self._query):
                        results.append(_project_doc(item, self._projection))

                if self._sort_field:
                    def _sort_key(doc_item: Dict[str, Any]):
                        val = doc_item.get(self._sort_field)
                        if val is None:
                            return (0, "")
                        if isinstance(val, datetime):
                            norm = val.astimezone(timezone.utc).replace(tzinfo=None) if val.tzinfo is not None else val
                            return (1, norm.isoformat())
                        return (1, str(val))

                    results.sort(key=_sort_key, reverse=(self._sort_dir == -1))
                start = self._skip
                end = (start + self._limit) if self._limit is not None else None
                if length is not None:
                    end = min(end or len(results), start + length)
                return results[start:end]

            def __aiter__(self):
                async def generator():
                    items = await self.to_list()
                    for item in items:
                        yield item
                return generator()

        return Cursor()

    async def count_documents(self, query: Optional[Dict[str, Any]] = None) -> int:
        if not query:
            return len(self.data)
        count = 0
        for item in self.data:
            if _match_doc(item, query):
                count += 1
        return count

    async def update_one(self, query: Dict[str, Any], update: Dict[str, Any], upsert: bool = False):
        target = None
        for item in self.data:
            if _match_doc(item, query):
                target = item
                break

        if target:
            # 1. Build simulated updated document without mutating target
            simulated = dict(target)
            if "$set" in update:
                set_data = dict(update["$set"])
                if "_id" in set_data:
                    new_id_val = set_data["_id"]
                    # If caller attempts to modify _id to a different value, reject immutability violation
                    if new_id_val is not None and (not isinstance(new_id_val, str) or new_id_val.strip()):
                        if str(new_id_val) != str(target.get("_id")):
                            raise WriteError(
                                "Performing an update on the path '_id' would modify the immutable field '_id'"
                            )
                    set_data.pop("_id", None)
                simulated.update(set_data)
            if "$inc" in update:
                for k, v in update["$inc"].items():
                    simulated[k] = simulated.get(k, 0) + v

            # 2. Validate simulated document against all secondary unique indexes excluding target
            for key in self._unique_indexes.keys():
                should_idx, val = self._extract_index_entry(key, simulated)
                if should_idx:
                    for other_doc in self.data:
                        if other_doc is target:
                            continue
                        other_should_idx, other_val = self._extract_index_entry(key, other_doc)
                        if other_should_idx and other_val == val:
                            raise DuplicateKeyError(
                                f"E11000 duplicate key error collection: {self.name} index: {key}_1 dup key: {{{key}: '{val}'}}"
                            )

            # 3. Persist simulated state to SQLite transactionally BEFORE mutating in-memory doc
            self._persist_changes(upserted_docs=[simulated], mirror_json=False)
            with self._state_lock:
                target.clear()
                target.update(simulated)
                self._rebuild_unique_indexes()
                self._data_version += 1
                self._mirror_dirty = True
            self._save_json_mirror()
            return {"matched": 1, "modified": 1}
        elif upsert:
            new_doc = dict(query)
            if "$set" in update:
                set_data = dict(update["$set"])
                new_doc.update(set_data)
            raw_id = new_doc.get("_id")
            if raw_id is not None and (not isinstance(raw_id, str) or raw_id.strip()):
                clean_id = str(raw_id)
                existing_ids = {str(d.get("_id")) for d in self.data if d.get("_id") is not None}
                if clean_id in existing_ids:
                    raise DuplicateKeyError(
                        f"E11000 duplicate key error collection: {self.name} index: _id_ dup key: {{_id: '{clean_id}'}}"
                    )
                new_doc["_id"] = clean_id
            else:
                new_doc["_id"] = self._generate_id()

            # Validate new_doc against all secondary unique indexes
            for key, existing_vals in self._unique_indexes.items():
                should_idx, val = self._extract_index_entry(key, new_doc)
                if should_idx and val in existing_vals:
                    raise DuplicateKeyError(
                        f"E11000 duplicate key error collection: {self.name} index: {key}_1 dup key: {{{key}: '{val}'}}"
                    )

            self._persist_changes(upserted_docs=[new_doc], mirror_json=False)
            with self._state_lock:
                self.data.append(new_doc)
                self._rebuild_unique_indexes()
                self._data_version += 1
                self._mirror_dirty = True
            self._save_json_mirror()
            return {"matched": 0, "upserted": new_doc["_id"]}
        return {"matched": 0, "modified": 0}

    async def find_one_and_update(
        self,
        filter: Dict[str, Any],
        update: Dict[str, Any],
        return_document: Any = False,
        sort: Optional[List] = None,
        **kwargs
    ) -> Optional[Dict[str, Any]]:
        return_after = bool(return_document)
        target = None
        for item in self.data:
            if _match_doc(item, filter):
                target = item
                break

        if not target:
            return None

        # 1. Build simulated updated document without mutating target
        simulated = dict(target)
        if "$set" in update:
            set_data = dict(update["$set"])
            if "_id" in set_data:
                new_id_val = set_data["_id"]
                if new_id_val is not None and (not isinstance(new_id_val, str) or new_id_val.strip()):
                    if str(new_id_val) != str(target.get("_id")):
                        raise WriteError(
                            "Performing an update on the path '_id' would modify the immutable field '_id'"
                        )
                set_data.pop("_id", None)
            simulated.update(set_data)
        if "$inc" in update:
            for k, v in update["$inc"].items():
                simulated[k] = simulated.get(k, 0) + v
        if "$unset" in update:
            for k in update["$unset"].keys():
                simulated.pop(k, None)

        # 2. Validate simulated document against all secondary unique indexes excluding target
        for key in self._unique_indexes.keys():
            should_idx, val = self._extract_index_entry(key, simulated)
            if should_idx:
                for other_doc in self.data:
                    if other_doc is target:
                        continue
                    other_should_idx, other_val = self._extract_index_entry(key, other_doc)
                    if other_should_idx and other_val == val:
                        raise DuplicateKeyError(
                            f"E11000 duplicate key error collection: {self.name} index: {key}_1 dup key: {{{key}: '{val}'}}"
                        )

        # 3. Persist simulated state to SQLite transactionally BEFORE mutating in-memory doc
        self._persist_changes(upserted_docs=[simulated], mirror_json=False)
        with self._state_lock:
            before_copy = dict(target)
            target.clear()
            target.update(simulated)
            self._rebuild_unique_indexes()
            self._data_version += 1
            self._mirror_dirty = True
            ret_doc = dict(target) if return_after else before_copy
        self._save_json_mirror()
        return ret_doc

    async def delete_many(self, query: Dict[str, Any]):
        initial = len(self.data)
        if not query:
            self._persist_changes(clear_all=True, mirror_json=False)
            with self._state_lock:
                self.data = []
                deleted = initial
                self._rebuild_unique_indexes()
                self._data_version += 1
                self._mirror_dirty = True
            self._save_json_mirror()
        else:
            remaining = []
            deleted_ids: List[str] = []
            for item in self.data:
                if _match_doc(item, query):
                    deleted_ids.append(str(item.get("_id")))
                else:
                    remaining.append(item)
            if deleted_ids:
                self._persist_changes(deleted_ids=deleted_ids, mirror_json=False)
                deleted_id_set = set(deleted_ids)
                with self._state_lock:
                    prev_len = len(self.data)
                    self.data = [d for d in self.data if str(d.get("_id")) not in deleted_id_set]
                    deleted = prev_len - len(self.data)
                    self._rebuild_unique_indexes()
                    self._data_version += 1
                    self._mirror_dirty = True
                self._save_json_mirror()
            else:
                deleted = 0
        class DeleteResult:
            def __init__(self, count):
                self.deleted_count = count
        return DeleteResult(deleted)


class DatabaseManager:
    def __init__(self):
        self.is_connected = False
        self.is_mongo = False
        self.db = None
        self.client = None
        self._collections: Dict[str, Any] = {}
        self._lock_file = None

    def _acquire_single_worker_lock(self):
        if self._lock_file is not None:
            return
        lock_path = os.path.join(DATA_DIR, ".single_worker.lock")
        f = None
        try:
            f = open(lock_path, "a+b")
            if os.name == "nt":
                import msvcrt
                f.seek(0)
                if os.path.getsize(lock_path) == 0:
                    f.write(b"L")
                    f.flush()
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._lock_file = f
            logger.info("Acquired single-worker lock for JSON resilient storage.")
        except Exception as e:
            logger.error(
                f"Could not acquire exclusive single-worker lock ({e}). "
                f"Ensure only one ThreatLens instance operates on JSON files in '{DATA_DIR}'."
            )
            if f is not None and not f.closed:
                try:
                    f.close()
                except Exception:
                    pass
            self._lock_file = None
            raise RuntimeError(
                f"Failed to acquire single-worker storage lock ({e}). "
                f"Another ThreatLens instance is already running against '{DATA_DIR}'."
            )

    def _release_single_worker_lock(self):
        if self._lock_file is not None:
            try:
                if os.name == "nt":
                    import msvcrt
                    self._lock_file.seek(0)
                    msvcrt.locking(self._lock_file.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_UN)
                self._lock_file.close()
            except Exception as e:
                logger.debug(f"Error releasing single worker lock: {e}")
            finally:
                self._lock_file = None

    async def connect(self):
        if not settings.MONGODB_URL:
            self.client = None
            self.db = None
            self.is_connected = True
            self.is_mongo = False
            self._acquire_single_worker_lock()
            return
        client = None
        try:
            import motor.motor_asyncio
            client = motor.motor_asyncio.AsyncIOMotorClient(
                settings.MONGODB_URL,
                serverSelectionTimeoutMS=1200
            )
            await client.admin.command('ping')
            self.client = client
            self.db = client[settings.DATABASE_NAME]
            self.is_connected = True
            self.is_mongo = True
            logger.info("Successfully connected to live MongoDB instance.")
        except Exception as e:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass
            self.client = None
            self.db = None
            if not settings.USE_FALLBACK_STORE:
                self.is_connected = False
                self.is_mongo = False
                raise RuntimeError(
                    f"MongoDB service unavailable at {settings.MONGODB_URL} and USE_FALLBACK_STORE=False ({e})."
                )
            logger.info(
                f"MongoDB service unavailable at {settings.MONGODB_URL} ({e}). "
                "Engaging resilient file-backed persistent storage engine."
            )
            self.is_connected = True
            self.is_mongo = False
            self._acquire_single_worker_lock()

    def get_collection(self, name: str):
        if self.is_mongo and self.db is not None:
            return self.db[name]
        if name not in self._collections:
            self._collections[name] = ResilientCollection(name)
        return self._collections[name]

    def get_storage_health(self) -> Dict[str, Any]:
        """Reports persistence engine mode, single-worker lock state, and SQLite/JSON mirror sync status."""
        if self.is_mongo:
            return {
                "mode": "mongodb",
                "single_worker_lock_held": False,
                "sqlite_json_jointly_atomic": False,
                "mirror_dirty_collections": [],
                "mirror_errors": {},
            }
        dirty: List[str] = []
        errors: Dict[str, str] = {}
        for name, col in self._collections.items():
            if getattr(col, "_mirror_dirty", False):
                dirty.append(name)
            err = getattr(col, "_last_mirror_error", None)
            if err:
                errors[name] = err
        return {
            "mode": "sqlite_wal_with_json_mirror",
            "single_worker_lock_held": self._lock_file is not None,
            "sqlite_json_jointly_atomic": False,
            "mirror_dirty_collections": sorted(dirty),
            "mirror_errors": errors,
        }

    async def close(self):
        for col in self._collections.values():
            if isinstance(col, ResilientCollection) and col._mirror_dirty:
                try:
                    col._save_json_mirror()
                except Exception as flush_err:
                    logger.warning(f"Mirror flush during shutdown failed for '{col.name}': {flush_err}")
        self._release_single_worker_lock()
        if self.client is not None:
            try:
                self.client.close()
                logger.info("Closed MongoDB client connection pool.")
            except Exception as e:
                logger.debug(f"Error closing MongoDB client: {e}")
            finally:
                self.client = None
                self.db = None
        self.is_connected = False
        self.is_mongo = False

db_manager = DatabaseManager()

def get_collection(name: str):
    return db_manager.get_collection(name)


def prepare_mongo_insert_doc(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Ensure documents inserted into MongoDB or ResilientCollection never carry _id: None."""
    cleaned = dict(doc)
    raw_id = cleaned.get("_id")
    if raw_id is None or (isinstance(raw_id, str) and not raw_id.strip()):
        cleaned["_id"] = str(uuid.uuid4().hex)
    return cleaned


def coerce_object_id_str(v: Any) -> Optional[str]:
    """Safely coerces MongoDB BSON ObjectId (or string) values to string IDs."""
    if v is None:
        return None
    return str(v)


def expand_id_candidates(raw_ids: Iterable[Any]) -> List[Any]:
    """Expands IDs to both string and BSON ObjectId representations for cross-backend $in queries."""
    candidates: List[Any] = []
    seen = set()
    for raw_id in raw_ids:
        if raw_id is None:
            continue
        str_id = str(raw_id)
        if str_id not in seen:
            seen.add(str_id)
            candidates.append(str_id)
        if ObjectId.is_valid(str_id):
            oid = ObjectId(str_id)
            if oid not in seen:
                seen.add(oid)
                candidates.append(oid)
    return candidates


def build_id_filter(raw_id: Any) -> Any:
    """Builds a MongoDB/ResilientCollection _id filter matching both string IDs and BSON ObjectIds."""
    str_id = str(raw_id)
    if ObjectId.is_valid(str_id):
        return {"$in": [str_id, ObjectId(str_id)]}
    return str_id


_ioc_canonical_locks: "weakref.WeakValueDictionary" = weakref.WeakValueDictionary()


def _prepare_update_or_upsert_doc(
    collection: "ResilientCollection",
    query: Dict[str, Any],
    set_fields: Dict[str, Any],
    upsert: bool,
):
    target = None
    for item in collection.data:
        if _match_doc(item, query):
            target = item
            break

    clean_set = dict(set_fields)
    if target is not None:
        simulated = dict(target)
        if "_id" in clean_set:
            new_id_val = clean_set["_id"]
            if new_id_val is not None and (not isinstance(new_id_val, str) or new_id_val.strip()):
                if str(new_id_val) != str(target.get("_id")):
                    raise WriteError(
                        "Performing an update on the path '_id' would modify the immutable field '_id'"
                    )
            clean_set.pop("_id", None)
        simulated.update(clean_set)
        is_upsert = False
    elif upsert:
        simulated = dict(query)
        simulated.update(clean_set)
        raw_id = simulated.get("_id")
        if raw_id is not None and (not isinstance(raw_id, str) or raw_id.strip()):
            clean_id = str(raw_id)
            existing_ids = {str(d.get("_id")) for d in collection.data if d.get("_id") is not None}
            if clean_id in existing_ids:
                raise DuplicateKeyError(
                    f"E11000 duplicate key error collection: {collection.name} index: _id_ dup key: {{_id: '{clean_id}'}}"
                )
            simulated["_id"] = clean_id
        else:
            simulated["_id"] = collection._generate_id()
        is_upsert = True
    else:
        return None, None, False

    for key in collection._unique_indexes.keys():
        should_idx, val = collection._extract_index_entry(key, simulated)
        if should_idx:
            for other_doc in collection.data:
                if other_doc is target:
                    continue
                other_should_idx, other_val = collection._extract_index_entry(key, other_doc)
                if other_should_idx and other_val == val:
                    raise DuplicateKeyError(
                        f"E11000 duplicate key error collection: {collection.name} index: {key}_1 dup key: {{{key}: '{val}'}}"
                    )

    return target, simulated, is_upsert


async def persist_ioc_and_correlation_atomically(
    iocs_col: Any,
    ioc_filter: Dict[str, Any],
    ioc_set: Dict[str, Any],
    corr_col: Any,
    corr_filter: Dict[str, Any],
    corr_set: Dict[str, Any],
    flush_mirror: bool = True,
) -> Optional[str]:
    """Persists synchronized IOC and Correlation updates atomically under SQLite, with compensation fallback otherwise.

    When flush_mirror=False on ResilientCollection, SQLite commit and in-memory updates remain
    per-call atomic while JSON mirror writes are deferred (marking _mirror_dirty=True) for a
    single caller-managed sync_json_mirror() flush.
    """
    iocs_unpatched = getattr(getattr(iocs_col, "update_one", None), "__func__", None) is ResilientCollection.update_one
    corr_unpatched = getattr(getattr(corr_col, "update_one", None), "__func__", None) is ResilientCollection.update_one
    if (
        isinstance(iocs_col, ResilientCollection)
        and isinstance(corr_col, ResilientCollection)
        and iocs_unpatched
        and corr_unpatched
    ):
        ioc_target, ioc_sim, ioc_upsert = _prepare_update_or_upsert_doc(
            iocs_col, ioc_filter, ioc_set, upsert=False
        )
        corr_target, corr_sim, corr_upsert = _prepare_update_or_upsert_doc(
            corr_col, corr_filter, corr_set, upsert=True
        )

        conn = iocs_col._get_sqlite_conn()
        try:
            with conn:
                if ioc_sim is not None:
                    conn.execute(
                        f"CREATE TABLE IF NOT EXISTS {iocs_col.name} (_id TEXT PRIMARY KEY, doc JSON NOT NULL);"
                    )
                    conn.execute(
                        f"INSERT OR REPLACE INTO {iocs_col.name} (_id, doc) VALUES (?, ?)",
                        (str(ioc_sim.get("_id")), json.dumps(ioc_sim, cls=DateTimeEncoder)),
                    )
                    iocs_col._set_meta_state(conn, "active")

                if corr_sim is not None:
                    conn.execute(
                        f"CREATE TABLE IF NOT EXISTS {corr_col.name} (_id TEXT PRIMARY KEY, doc JSON NOT NULL);"
                    )
                    conn.execute(
                        f"INSERT OR REPLACE INTO {corr_col.name} (_id, doc) VALUES (?, ?)",
                        (str(corr_sim.get("_id")), json.dumps(corr_sim, cls=DateTimeEncoder)),
                    )
                    corr_col._set_meta_state(conn, "active")
        finally:
            conn.close()

        if ioc_sim is not None:
            with iocs_col._state_lock:
                if ioc_upsert:
                    iocs_col.data.append(ioc_sim)
                elif ioc_target is not None:
                    ioc_target.clear()
                    ioc_target.update(ioc_sim)
                iocs_col._rebuild_unique_indexes()
                iocs_col._data_version += 1
                iocs_col._mirror_dirty = True
            if flush_mirror:
                iocs_col._save_json_mirror()

        if corr_sim is not None:
            with corr_col._state_lock:
                if corr_upsert:
                    corr_col.data.append(corr_sim)
                elif corr_target is not None:
                    corr_target.clear()
                    corr_target.update(corr_sim)
                corr_col._rebuild_unique_indexes()
                corr_col._data_version += 1
                corr_col._mirror_dirty = True
            if flush_mirror:
                corr_col._save_json_mirror()
            return str(corr_sim.get("_id"))
        return None

    # Non-SQLite / Motor or mocked collections fallback with rollback compensation
    prev_ioc = await iocs_col.find_one(ioc_filter)
    await iocs_col.update_one(ioc_filter, {"$set": dict(ioc_set)}, upsert=False)
    try:
        up_res = await corr_col.update_one(corr_filter, {"$set": dict(corr_set)}, upsert=True)
    except Exception:
        if prev_ioc is not None:
            rollback_fields = {k: v for k, v in prev_ioc.items() if k != "_id"}
            await iocs_col.update_one(ioc_filter, {"$set": rollback_fields}, upsert=False)
        raise

    if isinstance(up_res, dict) and up_res.get("upserted"):
        return str(up_res["upserted"])
    if hasattr(up_res, "upserted_id") and up_res.upserted_id:
        return str(up_res.upserted_id)
    saved_corr = await corr_col.find_one(corr_filter)
    if saved_corr and saved_corr.get("_id"):
        return str(saved_corr["_id"])
    return None


def get_ioc_canonical_lock(canonical_value: str) -> asyncio.Lock:
    """Returns a per-loop, per-canonical-IOC asyncio.Lock without unbounded memory growth."""
    try:
        loop_id = id(asyncio.get_running_loop())
    except RuntimeError:
        loop_id = 0
    key = (loop_id, canonical_value)
    lock = _ioc_canonical_locks.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _ioc_canonical_locks[key] = lock
    return lock


async def find_existing_ioc(
    iocs_col: Any, value: str, ioc_type: Optional[Any] = None
) -> Optional[Dict[str, Any]]:
    """Finds an existing IOC document using type-aware canonical identity."""
    from app.services.normalization import canonicalize_ioc_value, defang_clean

    cleaned = defang_clean(str(value or "").strip())
    if not cleaned:
        return None
    canon = canonicalize_ioc_value(cleaned, ioc_type)

    doc = await iocs_col.find_one(
        {"$or": [{"canonical_value": canon}, {"value": canon}, {"value": cleaned}]}
    )
    if doc:
        return doc

    resolved_type = getattr(ioc_type, "value", str(ioc_type or "")).lower()
    if resolved_type == "ip" and ":" in canon:
        async for cand in iocs_col.find({"ioc_type": "ip"}):
            if canonicalize_ioc_value(cand.get("value"), "ip") == canon:
                return cand
    elif resolved_type == "url" or "://" in canon:
        _, _, rest = canon.partition("://")
        _, sep, path_rest = rest.partition("/")
        escaped_path = re.escape(sep + path_rest) if (sep or path_rest) else ""
        pattern = f"^https?://.*{escaped_path}$" if escaped_path else "^https?://"
        async for cand in iocs_col.find({"value": {"$regex": pattern, "$options": "i"}}):
            if canonicalize_ioc_value(cand.get("value"), "url") == canon:
                return cand
    else:
        async for cand in iocs_col.find({"value": {"$regex": f"^{re.escape(canon)}$", "$options": "i"}}):
            if canonicalize_ioc_value(cand.get("value"), cand.get("ioc_type") or ioc_type) == canon:
                return cand

    return None


async def ensure_iocs_value_unique_index(iocs_col: Any) -> bool:
    """Safely creates unique indexes on iocs.value and iocs.canonical_value if no duplicates exist.

    Never deletes, truncates, or auto-merges existing records.
    """
    from app.services.normalization import canonicalize_ioc_value

    seen_values = set()
    seen_canonical = set()
    async for doc in iocs_col.find({}, {"_id": 0, "value": 1, "ioc_type": 1, "canonical_value": 1}):
        val = doc.get("value")
        if val is None:
            continue
        canon = doc.get("canonical_value") or canonicalize_ioc_value(val, doc.get("ioc_type"))
        if val in seen_values or (canon and canon in seen_canonical):
            logger.warning(
                "Legacy duplicate or canonical collision IOC values detected in 'iocs' collection; "
                "skipping unique index creation to preserve existing data."
            )
            return False
        seen_values.add(val)
        if canon:
            seen_canonical.add(canon)

    await iocs_col.create_index("value", unique=True)
    await iocs_col.create_index(
        "canonical_value",
        unique=True,
        partialFilterExpression={"canonical_value": {"$type": "string"}},
    )
    return True
