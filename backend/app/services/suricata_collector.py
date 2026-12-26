import os
import time
import json
import asyncio
import logging
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List

from app.models.alert import (
    TelemetryLog,
    TelemetrySourceType,
    TelemetryDataOrigin,
    _clean_defang
)
from app.services.suricata_parser import parse_eve_event
from app.services.normalization import normalize_telemetry_event
from app.services.correlation_engine import correlation_engine
from app.services.telemetry_broadcaster import telemetry_broadcaster
from app.services.ml_detector import ml_detector
from app.database import get_collection, prepare_mongo_insert_doc
from app.config import settings

logger = logging.getLogger("threatlens.suricata_collector")

CHECKPOINT_DOC_ID = "suricata_collector_checkpoint"


def validate_suricata_log_path(raw_path: str, allowed_subdirs: tuple = ("data", "tests")) -> str:
    """Canonicalizes a Suricata file path via realpath and enforces trusted backend root containment."""
    base_dir = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))
    allowed_dirs = [os.path.realpath(os.path.join(base_dir, sub)) for sub in allowed_subdirs]
    resolved = os.path.realpath(raw_path)
    if not any(resolved == ad or resolved.startswith(ad + os.sep) for ad in allowed_dirs):
        raise ValueError(f"Path '{raw_path}' is outside allowed Suricata directories.")
    return resolved


class ContinuousSuricataCollector:
    """
    Administrator-controlled continuous Suricata EVE JSON file collector.
    Tails a configured eve.json file line-by-line, processes newly appended records,
    maintains persistent byte offset checkpoints across restarts, handles file truncation/rotation,
    deduplicates events, executes AI-assisted threat evaluation, correlates against live CTI,
    and streams updates to the SOC dashboard.
    """

    def __init__(self):
        self.is_running: bool = False
        self._task: Optional[asyncio.Task] = None
        self.file_path: str = os.path.abspath(settings.SURICATA_EVE_PATH)
        self.poll_interval: float = getattr(settings, "SURICATA_COLLECTOR_POLL_INTERVAL", 1.5)
        self.total_processed: int = 0
        self.total_correlated: int = 0
        self.total_errors: int = 0
        self.duplicates_skipped: int = 0
        self.last_offset: int = 0
        self.last_event_time: Optional[str] = None
        self.last_error_message: Optional[str] = None

    async def load_checkpoint(self, path: str) -> int:
        """Loads persistent byte offset and metrics for the given file path from SQLite/JSON."""
        col = get_collection("collector_state")
        doc = await col.find_one({"_id": CHECKPOINT_DOC_ID})
        if doc and doc.get("file_path") == path:
            self.last_offset = int(doc.get("last_offset", 0))
            self.total_processed = int(doc.get("total_processed", 0))
            self.total_correlated = int(doc.get("total_correlated", 0))
            self.total_errors = int(doc.get("total_errors", 0))
            self.last_event_time = doc.get("last_event_time")
            logger.info(f"Loaded Suricata collector checkpoint: offset={self.last_offset} for {path}")
            return self.last_offset
        self.last_offset = 0
        return 0

    async def save_checkpoint(self, path: str, offset: int):
        """Persists current byte offset and collection counters to SQLite/JSON store."""
        col = get_collection("collector_state")
        self.last_offset = offset
        checkpoint_data = {
            "_id": CHECKPOINT_DOC_ID,
            "file_path": path,
            "last_offset": offset,
            "total_processed": self.total_processed,
            "total_correlated": self.total_correlated,
            "total_errors": self.total_errors,
            "duplicates_skipped": self.duplicates_skipped,
            "last_event_time": self.last_event_time,
            "updated_at": datetime.utcnow().isoformat()
        }
        await col.update_one({"_id": CHECKPOINT_DOC_ID}, {"$set": checkpoint_data}, upsert=True)

    async def start(self, file_path: Optional[str] = None, poll_interval: Optional[float] = None):
        """Starts continuous monitoring loop in background."""
        if self.is_running:
            return {"status": "already_running", "message": "Collector is already running."}

        if file_path:
            self.file_path = validate_suricata_log_path(file_path, allowed_subdirs=("data", "tests"))
        if poll_interval:
            self.poll_interval = max(0.5, float(poll_interval))

        await self.load_checkpoint(self.file_path)
        self.is_running = True
        self._task = asyncio.create_task(self._collector_loop())
        logger.info(f"Continuous Suricata collector started on '{self.file_path}' (interval: {self.poll_interval}s)")
        return {
            "status": "started",
            "file_path": self.file_path,
            "poll_interval": self.poll_interval,
            "resuming_offset": self.last_offset
        }

    def stop(self):
        """Stops the continuous monitoring loop safely."""
        if not self.is_running:
            return {"status": "already_stopped", "message": "Collector is not currently running."}

        self.is_running = False
        if self._task and not self._task.done():
            self._task.cancel()
        logger.info("Continuous Suricata collector stopped.")
        return {"status": "stopped", "message": "Collector deactivated."}

    def get_status(self) -> Dict[str, Any]:
        """Returns the current operational status, counters, and checkpoint metrics."""
        file_exists = os.path.exists(self.file_path)
        current_file_size = os.path.getsize(self.file_path) if file_exists else 0

        return {
            "status": "active" if self.is_running else "idle",
            "is_running": self.is_running,
            "file_path": self.file_path,
            "file_exists": file_exists,
            "file_size_bytes": current_file_size,
            "last_offset": self.last_offset,
            "total_processed": self.total_processed,
            "total_correlated": self.total_correlated,
            "total_errors": self.total_errors,
            "duplicates_skipped": self.duplicates_skipped,
            "last_event_time": self.last_event_time,
            "last_error": self.last_error_message,
            "poll_interval_sec": self.poll_interval
        }

    async def _collector_loop(self):
        """Main asynchronous tailing and event ingestion loop."""
        while self.is_running:
            try:
                await self.poll_once()
            except asyncio.CancelledError:
                break
            except Exception as e:
                self.total_errors += 1
                self.last_error_message = str(e)
                logger.error(f"Error in Suricata collector loop: {e}")

            try:
                await asyncio.sleep(self.poll_interval)
            except asyncio.CancelledError:
                break

    async def poll_once(self) -> int:
        """
        Performs a single polling cycle:
        1. Checks file existence, truncation, and rotation.
        2. Reads any newly appended lines.
        3. Parses, deduplicates, runs AI detection, correlates, and broadcasts.
        4. Updates persistent checkpoint.
        Returns the number of events processed in this cycle.
        """
        if not os.path.exists(self.file_path):
            return 0

        try:
            curr_size = os.path.getsize(self.file_path)
        except OSError as e:
            self.total_errors += 1
            self.last_error_message = f"File stat error: {e}"
            return 0

        # Handle file rotation or truncation (file size smaller than last checkpoint offset)
        if curr_size < self.last_offset:
            logger.warning(
                f"Suricata log truncation/rotation detected: current size {curr_size} < last offset {self.last_offset}. "
                "Resetting offset to 0."
            )
            self.last_offset = 0

        # No new content appended
        if curr_size == self.last_offset:
            return 0

        # Determine provenance: live capture unless sample is in filename
        if "sample" in os.path.basename(self.file_path).lower():
            origin = TelemetryDataOrigin.SYNTHETIC_SAMPLE
        else:
            origin = TelemetryDataOrigin.LIVE_CAPTURE

        events_in_cycle = 0
        telem_col = get_collection("telemetry")

        try:
            with open(self.file_path, "r", encoding="utf-8", errors="replace") as f:
                f.seek(self.last_offset)
                while self.is_running:
                    line = f.readline()
                    if not line:
                        # End of file reached
                        break

                    line_str = line.strip()
                    if not line_str:
                        continue

                    try:
                        event_dict = json.loads(line_str)
                    except json.JSONDecodeError as err:
                        self.total_errors += 1
                        self.last_error_message = f"JSON parse error: {err}"
                        continue

                    log = parse_eve_event(event_dict, origin=origin)
                    if log is None:
                        # Unsupported event type or missing IP endpoints
                        continue

                    # Deduplication check
                    existing = await telem_col.find_one({"event_hash": log.event_hash})
                    if existing:
                        self.duplicates_skipped += 1
                        continue

                    # AI-assisted threat evaluation
                    ai_eval = ml_detector.evaluate_event(log)

                    # Persist event
                    try:
                        insert_res = await telem_col.insert_one(prepare_mongo_insert_doc(log.model_dump(by_alias=True)))
                        log.id = str(insert_res.inserted_id)
                        events_in_cycle += 1
                        self.total_processed += 1
                        self.last_event_time = log.timestamp.isoformat()
                    except Exception as ins_err:
                        self.total_errors += 1
                        self.last_error_message = f"Persistence error: {ins_err}"
                        continue

                    # Live CTI correlation
                    correlated = []
                    try:
                        correlated = await correlation_engine.process_live_telemetry_event(log)
                        if correlated:
                            self.total_correlated += len(correlated)
                    except Exception as c_err:
                        logger.error(f"Correlation error on collector event: {c_err}")

                    # Broadcast event to connected SSE clients with AI detection insights
                    try:
                        ts_str = log.timestamp.isoformat() if hasattr(log.timestamp, "isoformat") else str(log.timestamp)
                        await telemetry_broadcaster.broadcast({
                            "type": "suricata_live_event",
                            "event_hash": log.event_hash,
                            "source_type": log.source_type.value,
                            "src_ip": log.src_ip,
                            "dst_ip": log.dst_ip,
                            "dst_port": log.dst_port,
                            "action": log.action,
                            "data_origin": origin.value,
                            "timestamp": ts_str,
                            "is_threat": len(correlated) > 0 or ai_eval.get("is_suspicious", False),
                            "matched_iocs": [c.ioc_value for c in correlated],
                            "incident_ids": [c.incident_id for c in correlated if c.incident_id],
                            "ai_detection": ai_eval
                        })
                    except Exception as b_err:
                        logger.warning(f"Broadcaster notification failed: {b_err}")

                # Update offset to current file position
                new_offset = f.tell()
                await self.save_checkpoint(self.file_path, new_offset)

        except Exception as e:
            self.total_errors += 1
            self.last_error_message = f"File reading error: {e}"
            logger.error(f"Error reading Suricata EVE log: {e}")

        return events_in_cycle


suricata_collector = ContinuousSuricataCollector()
