import asyncio
import json
import logging
import os
import time
from datetime import datetime
from fastapi import APIRouter, Query, HTTPException, Depends, status, Request
from fastapi.responses import StreamingResponse
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field
from pymongo.errors import DuplicateKeyError
from app.models.alert import (
    TelemetryLog,
    TelemetryIngestEvent,
    TelemetryBatchIngestRequest,
    TelemetryItemResult,
    TelemetryBatchIngestResponse,
    TelemetryDataOrigin
)
from app.services.suricata_parser import stream_suricata_eve_lines
from app.database import get_collection, prepare_mongo_insert_doc
from app.api.auth import get_current_user, get_stream_user, get_user_role, require_roles
from app.models.user import UserBase
from app.services.normalization import normalize_telemetry_event
from app.services.correlation_engine import correlation_engine
from app.services.telemetry_broadcaster import telemetry_broadcaster
from app.services.telemetry_generator import generate_telemetry_batch
from app.services.ml_detector import ml_detector
from app.config import settings

logger = logging.getLogger("threatlens.telemetry_api")

router = APIRouter(prefix="/telemetry", tags=["Telemetry & Network Activity"])


@router.get("/stream")
async def stream_telemetry_events(
    request: Request,
    limit: Optional[int] = Query(None, ge=1, description="Optional maximum events before closing stream"),
    current_user: UserBase = Depends(get_stream_user)
):
    """
    Authenticated Server-Sent Events (SSE) stream for live telemetry and threat updates.
    Accepts token via Authorization header or single-use ?ticket= query parameter (for browser EventSource).
    Streams live telemetry events and periodic heartbeats (: ping\\n\\n) every 15 seconds.
    Supports optional limit parameter for graceful testing and health check stream termination.
    """
    async def event_generator():
        client_q = await telemetry_broadcaster.subscribe()
        yielded_count = 0
        try:
            # Send initial connected event
            init_payload = json.dumps({
                "status": "connected",
                "user": current_user.username,
                "connected_at": datetime.utcnow().isoformat()
            })
            yield f"event: connected\ndata: {init_payload}\n\n"
            yielded_count += 1
            if limit is not None and yielded_count >= limit:
                return

            while True:
                try:
                    # Wait for next event or 15s keepalive heartbeat
                    msg = await asyncio.wait_for(client_q.get(), timeout=15.0)
                    yield f"event: telemetry\ndata: {json.dumps(msg, default=str)}\n\n"
                    yielded_count += 1
                    if limit is not None and yielded_count >= limit:
                        return
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
        finally:
            await telemetry_broadcaster.unsubscribe(client_q)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no"
        }
    )


@router.post("/ingest", response_model=TelemetryItemResult, dependencies=[Depends(require_roles(["admin", "analyst"]))])
async def ingest_single_telemetry(payload: TelemetryIngestEvent):
    """Ingests a single live telemetry log, normalizes, defangs, deduplicates and automatically correlates."""
    col = get_collection("telemetry")
    try:
        log = normalize_telemetry_event(payload)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid telemetry payload: {e}")

    # Deduplication check
    if not payload.allow_duplicates:
        existing = await col.find_one({"event_hash": log.event_hash})
        if existing:
            return TelemetryItemResult(
                index=0,
                status="duplicate",
                event_hash=log.event_hash,
                detail="Duplicate event already recorded. Ingestion skipped.",
                correlation_status=existing.get("correlation_status", "skipped")
            )

    try:
        insert_res = await col.insert_one(prepare_mongo_insert_doc(log.model_dump(by_alias=True)))
        log.id = str(insert_res.inserted_id)
    except DuplicateKeyError:
        return TelemetryItemResult(
            index=0,
            status="duplicate",
            event_hash=log.event_hash,
            detail="Duplicate event already recorded. Ingestion skipped.",
            correlation_status="skipped"
        )

    # Automatic event-triggered correlation
    try:
        correlated = await correlation_engine.process_live_telemetry_event(log)
        matched_iocs = [c.ioc_value for c in correlated]
        incident_ids = [c.incident_id for c in correlated]
        corr_status = "correlated" if matched_iocs else "processed"
    except Exception as err:
        logger.error(f"Error during live correlation for event {log.event_hash}: {err}")
        matched_iocs = []
        incident_ids = []
        corr_status = "pending"

    res = TelemetryItemResult(
        index=0,
        status="ingested",
        event_hash=log.event_hash,
        matched_iocs=matched_iocs,
        correlation_status=corr_status,
        incident_ids=incident_ids
    )

    try:
        ts_str = log.timestamp.isoformat() if hasattr(log.timestamp, "isoformat") else str(log.timestamp)
        await telemetry_broadcaster.broadcast({
            "type": "telemetry_ingested",
            "event_hash": log.event_hash,
            "correlation_status": corr_status,
            "matched_iocs": matched_iocs,
            "incident_ids": incident_ids,
            "is_threat": len(matched_iocs) > 0,
            "action": log.action,
            "host_id": log.host_name,
            "source_ip": log.src_ip,
            "destination_ip": log.dst_ip,
            "timestamp": ts_str
        })
    except Exception as e:
        logger.warning(f"Telemetry broadcaster notification failed: {e}")

    return res


@router.post("/batch", response_model=TelemetryBatchIngestResponse, dependencies=[Depends(require_roles(["admin", "analyst"]))])
async def ingest_batch_telemetry(request: TelemetryBatchIngestRequest):
    """Ingests a batch of telemetry logs with per-item validation, partial success reporting and live correlation."""
    col = get_collection("telemetry")
    raw_events = request.events

    if len(raw_events) == 0:
        raise HTTPException(status_code=400, detail="Batch events list cannot be empty.")
    if len(raw_events) > settings.TELEMETRY_BATCH_MAX_LIMIT:
        raise HTTPException(
            status_code=400,
            detail=f"Batch size {len(raw_events)} exceeds maximum configured limit of {settings.TELEMETRY_BATCH_MAX_LIMIT}."
        )

    results: List[TelemetryItemResult] = []
    valid_logs: List[tuple] = []
    errors_count = 0

    # Step 1: Per-item validation
    for idx, raw_item in enumerate(raw_events):
        try:
            if request.allow_duplicates and isinstance(raw_item, dict):
                raw_item = dict(raw_item)
                raw_item["allow_duplicates"] = True
            log_item = normalize_telemetry_event(raw_item)
            valid_logs.append((idx, log_item))
        except Exception as e:
            errors_count += 1
            results.append(TelemetryItemResult(
                index=idx,
                status="error",
                error=str(e),
                detail=f"Validation error on item {idx}"
            ))

    # Reject if 100% invalid
    if len(valid_logs) == 0:
        first_err = results[0].error if results else "Validation failure"
        raise HTTPException(
            status_code=400,
            detail=f"All {len(raw_events)} batch items failed validation. First error: {first_err}"
        )

    # Step 2: Deduplication and persistence
    seen_hashes_in_batch = set()
    accepted_logs: List[tuple] = []
    duplicates_skipped = 0

    for idx, log in valid_logs:
        if not (request.allow_duplicates or log.event_hash is None):
            if log.event_hash in seen_hashes_in_batch:
                duplicates_skipped += 1
                results.append(TelemetryItemResult(
                    index=idx,
                    status="duplicate",
                    event_hash=log.event_hash,
                    detail="Duplicate event within same batch.",
                    correlation_status="skipped"
                ))
                continue
            existing = await col.find_one({"event_hash": log.event_hash})
            if existing:
                duplicates_skipped += 1
                results.append(TelemetryItemResult(
                    index=idx,
                    status="duplicate",
                    event_hash=log.event_hash,
                    detail="Duplicate event already exists in database.",
                    correlation_status=existing.get("correlation_status", "skipped")
                ))
                continue
            seen_hashes_in_batch.add(log.event_hash)

        try:
            insert_res = await col.insert_one(prepare_mongo_insert_doc(log.model_dump(by_alias=True)))
            log.id = str(insert_res.inserted_id)
            accepted_logs.append((idx, log))
        except DuplicateKeyError:
            duplicates_skipped += 1
            results.append(TelemetryItemResult(
                index=idx,
                status="duplicate",
                event_hash=log.event_hash,
                detail="Duplicate event identity detected concurrently.",
                correlation_status="skipped"
            ))

    # Step 3: Trigger live correlation for accepted items
    for idx, log in accepted_logs:
        try:
            correlated = await correlation_engine.process_live_telemetry_event(log)
            matched = [c.ioc_value for c in correlated]
            inc_ids = [c.incident_id for c in correlated]
            corr_status = "correlated" if matched else "processed"
        except Exception as err:
            logger.error(f"Error correlating batch event {log.event_hash}: {err}")
            matched = []
            inc_ids = []
            corr_status = "pending"

        results.append(TelemetryItemResult(
            index=idx,
            status="ingested",
            event_hash=log.event_hash,
            matched_iocs=matched,
            correlation_status=corr_status,
            incident_ids=inc_ids
        ))

    results.sort(key=lambda r: r.index)
    accepted_count = len(accepted_logs)
    partial_success = accepted_count > 0 and (errors_count > 0 or duplicates_skipped > 0)
    all_incident_ids = []
    for r in results:
        all_incident_ids.extend(r.incident_ids)
    all_incident_ids = list(dict.fromkeys(all_incident_ids))

    batch_resp = TelemetryBatchIngestResponse(
        status="partial_success" if partial_success else ("success" if accepted_count > 0 else "rejected"),
        total_submitted=len(raw_events),
        total_received=len(raw_events),
        accepted=accepted_count,
        accepted_count=accepted_count,
        duplicates_skipped=duplicates_skipped,
        errors_count=errors_count,
        rejected_count=errors_count,
        matched_count=len([r for r in results if r.matched_iocs]),
        correlated_incident_ids=all_incident_ids,
        results=results,
        partial_success=partial_success
    )

    if accepted_count > 0:
        try:
            await telemetry_broadcaster.broadcast({
                "type": "telemetry_batch_ingested",
                "accepted_count": accepted_count,
                "matched_count": len([r for r in results if r.matched_iocs]),
                "correlated_incident_ids": all_incident_ids,
                "status": batch_resp.status
            })
        except Exception as e:
            logger.warning(f"Batch telemetry broadcaster notification failed: {e}")

    return batch_resp


@router.get("/logs", response_model=List[TelemetryLog])
async def list_telemetry_logs(
    limit: int = Query(50, ge=1, le=200),
    action: Optional[str] = None,
    current_user: UserBase = Depends(get_current_user),
):
    col = get_collection("telemetry")
    if get_user_role(current_user) != "viewer":
        count = await col.count_documents({})
        if count == 0:
            iocs_col = get_collection("iocs")
            ioc_docs = await iocs_col.find().to_list(10)
            logs = generate_telemetry_batch(count=60, include_ioc_matches=True, target_iocs=ioc_docs)
            await col.insert_many([prepare_mongo_insert_doc(l.model_dump(by_alias=True)) for l in logs])

    query = {}
    if action:
        query["action"] = action.upper()

    cursor = col.find(query).sort("timestamp", -1).limit(limit)
    docs = await cursor.to_list()
    return [TelemetryLog(**d) for d in docs]


class TelemetrySimulateRequest(BaseModel):
    count: int = Field(25, ge=1, le=500)


@router.post("/simulate", response_model=Dict[str, Any], dependencies=[Depends(require_roles(["admin", "analyst"]))])
async def simulate_telemetry_stream(payload: TelemetrySimulateRequest = TelemetrySimulateRequest()):
    count = payload.count
    col = get_collection("telemetry")
    iocs_col = get_collection("iocs")
    ioc_docs = await iocs_col.find().to_list(10)

    logs = generate_telemetry_batch(
        count=count,
        include_ioc_matches=True,
        target_iocs=ioc_docs
    )
    await col.insert_many([prepare_mongo_insert_doc(l.model_dump(by_alias=True)) for l in logs])
    return {
        "status": "success",
        "generated_count": len(logs),
        "is_simulated": True,
        "message": f"Successfully injected {len(logs)} simulated telemetry events."
    }


@router.get("/anomalies", dependencies=[Depends(get_current_user)])
async def detect_anomalies():
    col = get_collection("telemetry")
    raw_logs = await col.find().sort("timestamp", -1).limit(100).to_list()
    logs = [TelemetryLog(**d) for d in raw_logs]
    anomalies = ml_detector.detect_telemetry_anomalies(logs)
    return {
        "analyzed_count": len(logs),
        "anomalies_detected": len(anomalies),
        "anomalies": anomalies
    }


class SuricataImportRequest(BaseModel):
    file_path: Optional[str] = Field(None, description="Path to local Suricata EVE JSON file. Defaults to sample file if use_sample=True.")
    use_sample: bool = Field(False, description="Whether to ingest the pre-packaged synthetic sample file.")
    raw_lines: Optional[str] = Field(None, description="Optional raw EVE JSON Lines content passed directly.")
    allow_duplicates: bool = Field(False, description="Whether to allow duplicate event hashes.")


class SuricataImportResponse(BaseModel):
    status: str = "success"
    file_source: str
    data_origin: str
    total_lines: int = 0
    valid_events_parsed: int = 0
    malformed_or_skipped_lines: int = 0
    ingested_count: int = 0
    duplicates_skipped: int = 0
    matched_iocs_count: int = 0
    matched_iocs: List[str] = Field(default_factory=list)
    correlated_incident_ids: List[str] = Field(default_factory=list)
    processing_time_ms: float = 0.0
    details: List[str] = Field(default_factory=list)


@router.post("/import-suricata", response_model=SuricataImportResponse)
async def import_suricata_eve_json(
    req: Optional[SuricataImportRequest] = None,
    current_user: Optional[UserBase] = Depends(require_roles(["admin", "analyst"]))
):
    """
    Imports and parses Suricata EVE JSON events line-by-line using streaming generator (O(1) memory).
    Deduplicates, persists, automatically correlates against IOCs, and broadcasts via SSE.
    Requires authentication (admin or analyst role).
    """
    t0 = time.perf_counter()
    req = req or SuricataImportRequest(use_sample=True)
    col = get_collection("telemetry")

    MAX_RAW_LINES_CHARS = 10 * 1024 * 1024  # 10 MB maximum string length
    MAX_LINES_COUNT = 10000

    # Determine file source and origin
    file_handle = None
    lines_source = None

    if req.raw_lines is not None:
        if len(req.raw_lines) > MAX_RAW_LINES_CHARS:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Uploaded payload size ({len(req.raw_lines)} bytes) exceeds maximum allowed limit of {MAX_RAW_LINES_CHARS // (1024 * 1024)} MB."
            )
        if not req.raw_lines.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded file is empty. Please provide valid Suricata EVE JSON records."
            )
        lines_source = req.raw_lines.splitlines()
        if len(lines_source) > MAX_LINES_COUNT:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Uploaded line count ({len(lines_source)}) exceeds maximum limit of {MAX_LINES_COUNT} records."
            )
        file_source = "<inline_raw_lines>"
        origin = TelemetryDataOrigin.IMPORTED_FILE
    elif req.use_sample or not req.file_path:
        base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        file_source = os.path.join(base_dir, "data", "samples", "suricata_sample_eve.json")
        origin = TelemetryDataOrigin.SYNTHETIC_SAMPLE
    else:
        # Prevent arbitrary filesystem or symlink paths supplied by client
        try:
            file_source = validate_suricata_log_path(
                req.file_path,
                allowed_subdirs=(os.path.join("data", "samples"),),
            )
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Arbitrary filesystem paths are prohibited. Please supply raw_lines or use_sample=True."
            )
        if not os.path.exists(file_source):
            raise HTTPException(status_code=404, detail=f"Suricata EVE JSON file not found: {file_source}")
        if "sample" in os.path.basename(file_source).lower():
            origin = TelemetryDataOrigin.SYNTHETIC_SAMPLE
        else:
            origin = TelemetryDataOrigin.IMPORTED_FILE

    if lines_source is None:
        try:
            file_handle = open(file_source, "r", encoding="utf-8", errors="replace")
            lines_source = file_handle
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Failed to open Suricata file: {e}")

    total_lines = 0
    valid_events_parsed = 0
    malformed_or_skipped = 0
    ingested_count = 0
    duplicates_skipped = 0
    matched_iocs = []
    incident_ids = []
    details = []

    try:
        for line_no, log, err in stream_suricata_eve_lines(lines_source, origin=origin):
            total_lines += 1
            if err:
                malformed_or_skipped += 1
                if len(details) < 5:
                    details.append(f"Line {line_no}: {err}")
                continue

            valid_events_parsed += 1

            # Deduplication
            if not req.allow_duplicates:
                existing = await col.find_one({"event_hash": log.event_hash})
                if existing:
                    duplicates_skipped += 1
                    continue

            try:
                insert_res = await col.insert_one(prepare_mongo_insert_doc(log.model_dump(by_alias=True)))
                log.id = str(insert_res.inserted_id)
                ingested_count += 1
            except DuplicateKeyError:
                duplicates_skipped += 1
                continue

            # Live event correlation
            correlated = []
            try:
                correlated = await correlation_engine.process_live_telemetry_event(log)
                if correlated:
                    for c in correlated:
                        if c.ioc_value not in matched_iocs:
                            matched_iocs.append(c.ioc_value)
                        if c.incident_id and c.incident_id not in incident_ids:
                            incident_ids.append(c.incident_id)
                    corr_status = "correlated"
                else:
                    corr_status = "processed"
            except Exception as c_err:
                logger.error(f"Correlation error on Suricata event line {line_no}: {c_err}")
                corr_status = "pending"

            # SSE Broadcaster notification
            try:
                ts_str = log.timestamp.isoformat() if hasattr(log.timestamp, "isoformat") else str(log.timestamp)
                await telemetry_broadcaster.broadcast({
                    "type": "telemetry_ingested",
                    "event_hash": log.event_hash,
                    "correlation_status": corr_status,
                    "matched_iocs": [c.ioc_value for c in correlated],
                    "incident_ids": [c.incident_id for c in correlated if c.incident_id],
                    "is_threat": len(correlated) > 0,
                    "action": log.action,
                    "host_id": log.host_name,
                    "source_ip": log.src_ip,
                    "destination_ip": log.dst_ip,
                    "data_origin": origin.value,
                    "timestamp": ts_str
                })
            except Exception as b_err:
                logger.warning(f"Broadcaster notification failed on line {line_no}: {b_err}")

    finally:
        if file_handle:
            file_handle.close()

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    status_str = "success"
    if malformed_or_skipped > 0 and ingested_count == 0:
        status_str = "error"
    elif malformed_or_skipped > 0:
        status_str = "partial_success"

    return SuricataImportResponse(
        status=status_str,
        file_source=file_source,
        data_origin=origin.value,
        total_lines=total_lines,
        valid_events_parsed=valid_events_parsed,
        malformed_or_skipped_lines=malformed_or_skipped,
        ingested_count=ingested_count,
        duplicates_skipped=duplicates_skipped,
        matched_iocs_count=len(matched_iocs),
        matched_iocs=matched_iocs,
        correlated_incident_ids=incident_ids,
        processing_time_ms=elapsed_ms,
        details=details
    )


# ---------------------------------------------------------------------------
# Real-World Live Network Telemetry Sensor Endpoints
# ---------------------------------------------------------------------------
from app.services.live_sensor import live_sensor


class LiveSensorSimulateRequest(BaseModel):
    target_ip: Optional[str] = Field(None, description="Optional target C2 IP to simulate connection towards")
    malware_name: Optional[str] = Field("QakBot", description="Malware family name for explanation")


@router.get("/live-sensor/status")
async def get_live_sensor_status(current_user: UserBase = Depends(get_current_user)):
    """Returns the operational status and capture metrics of the real-world host sensor."""
    return {
        "status": "active" if live_sensor.is_running else "idle",
        "is_running": live_sensor.is_running,
        "total_captured": live_sensor.total_captured,
        "total_correlated": live_sensor.total_correlated,
        "active_seen_cache": len(live_sensor._seen_connections)
    }


@router.post("/live-sensor/start")
async def start_live_sensor(
    poll_interval: float = Query(3.0, ge=1.0, le=60.0),
    current_admin: UserBase = Depends(require_roles(["admin"]))
):
    """Starts the real-world live network telemetry monitor (Administrator only)."""
    if live_sensor.is_running:
        return {"status": "already_running", "message": "Live sensor is already actively monitoring."}

    task = asyncio.create_task(live_sensor.start(poll_interval=poll_interval))
    live_sensor._task = task
    return {
        "status": "started",
        "message": f"Real-world network sensor activated with {poll_interval}s interval."
    }


@router.post("/live-sensor/stop")
async def stop_live_sensor(current_admin: UserBase = Depends(require_roles(["admin"]))):
    """Stops the real-world live network telemetry monitor (Administrator only)."""
    live_sensor.stop()
    return {"status": "stopped", "message": "Live sensor deactivated."}


@router.post("/live-sensor/simulate-c2-hit")
async def simulate_live_c2_hit(
    req: LiveSensorSimulateRequest = LiveSensorSimulateRequest(),
    current_user: UserBase = Depends(require_roles(["admin", "analyst"]))
):
    """Simulates a live host outbound connection to an active C2 IP to demonstrate end-to-end detection."""
    result = await live_sensor.simulate_live_c2_hit(
        target_ip=req.target_ip,
        malware_name=req.malware_name or "QakBot"
    )
    return result


# ---------------------------------------------------------------------------
# Continuous Suricata Collector Endpoints
# ---------------------------------------------------------------------------
from app.services.suricata_collector import suricata_collector, validate_suricata_log_path


class SuricataCollectorStartRequest(BaseModel):
    file_path: Optional[str] = Field(None, description="Optional path to Suricata EVE JSON file to tail. Defaults to configured path.")
    poll_interval: Optional[float] = Field(None, ge=0.5, le=30.0, description="Polling interval in seconds (default 1.5s)")


@router.get("/suricata-collector/status")
async def get_suricata_collector_status(current_user: UserBase = Depends(get_current_user)):
    """Returns continuous Suricata EVE collector metrics, file status, and byte offset checkpoint."""
    return suricata_collector.get_status()


@router.post("/suricata-collector/start")
async def start_suricata_collector(
    req: SuricataCollectorStartRequest = SuricataCollectorStartRequest(),
    current_admin: UserBase = Depends(require_roles(["admin"]))
):
    """Starts the continuous Suricata EVE collector background loop (Administrator only)."""
    canonical_path: Optional[str] = None
    if req.file_path:
        try:
            canonical_path = validate_suricata_log_path(req.file_path, allowed_subdirs=("data", "tests"))
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid or prohibited Suricata EVE log path."
            )
    res = await suricata_collector.start(file_path=canonical_path, poll_interval=req.poll_interval)
    return res


@router.post("/suricata-collector/stop")
async def stop_suricata_collector(current_admin: UserBase = Depends(require_roles(["admin"]))):
    """Stops the continuous Suricata EVE collector (Administrator only)."""
    return suricata_collector.stop()


# ---------------------------------------------------------------------------
# AI Threat Detection Endpoints
# ---------------------------------------------------------------------------
@router.get("/ai-detector/status")
async def get_ai_detector_status(current_user: UserBase = Depends(get_current_user)):
    """Returns AI model version, features, threat classes, and validation evaluation metrics."""
    return ml_detector.get_model_metadata()


@router.post("/ai-detector/evaluate")
async def evaluate_telemetry_with_ai(
    log: TelemetryIngestEvent,
    current_user: UserBase = Depends(require_roles(["admin", "analyst"]))
):
    """Runs evidence-grounded AI threat classification on a telemetry record with explainable features."""
    try:
        norm_log = normalize_telemetry_event(log)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid telemetry payload: {e}")
    eval_res = ml_detector.evaluate_event(norm_log)
    return {
        "event_hash": norm_log.event_hash,
        "source": norm_log.src_ip,
        "destination": f"{norm_log.dst_ip}:{norm_log.dst_port or 80}",
        "protocol": norm_log.protocol,
        "ai_evaluation": eval_res
    }
