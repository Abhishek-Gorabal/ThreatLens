"""
ThreatLens Local Performance Benchmark Script
=============================================
Measures endpoint latencies (20 iterations each) and telemetry load-test throughput
against an isolated temporary copy of the local SQLite/JSON database using the
in-memory FastAPI ASGI client (zero external network calls).

Run from project root:
    backend\venv\Scripts\python.exe backend\scripts\benchmark_performance.py
"""

import asyncio
import ctypes
import os
import platform
import shutil
import statistics
import sys
import tempfile
import time
import uuid
from typing import Any, Dict, List

import httpx

# Ensure backend root is on sys.path
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BACKEND_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import app.database as database
from app.config import settings
from app.database import db_manager, get_collection
from app.main import app
from app.services.correlation_engine import telemetry_reconciler
from app.services.cti.scheduler import cti_scheduler
from app.utils.security import create_access_token, get_password_hash


def get_system_specs() -> Dict[str, Any]:
    cpu_name = platform.processor() or "Unknown"
    if platform.system() == "Windows":
        try:
            import winreg

            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            )
            cpu_name = winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
        except Exception:
            pass

    os_label = platform.platform()
    if platform.system() == "Windows":
        try:
            import winreg

            cv_key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            )
            product = winreg.QueryValueEx(cv_key, "ProductName")[0]
            build = winreg.QueryValueEx(cv_key, "CurrentBuild")[0]
            try:
                disp_ver = winreg.QueryValueEx(cv_key, "DisplayVersion")[0]
            except OSError:
                disp_ver = ""
            # Windows 11 reports build >= 22000 even when ProductName says Windows 10
            if int(build) >= 22000 and "Windows 10" in product:
                product = product.replace("Windows 10", "Windows 11")
            os_label = f"{product} {disp_ver} (Build {build}, {platform.machine()})".strip()
        except Exception:
            pass

    ram_bytes = 0
    if platform.system() == "Windows":
        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        mem = MEMORYSTATUSEX()
        mem.dwLength = ctypes.sizeof(mem)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem))
        ram_bytes = int(mem.ullTotalPhys)

    return {
        "cpu": f"{cpu_name} ({os.cpu_count()} logical cores)",
        "ram": f"{ram_bytes / (1024 ** 3):.2f} GiB ({ram_bytes:,} bytes)" if ram_bytes else "Unknown",
        "os": os_label,
    }


def install_offline_guards(temp_data_dir: str) -> None:
    """Blocks outbound HTTP calls and isolates DB/caches to a temp copy of local data."""
    async def guarded_async_send(self, request, *args, **kwargs):
        raise RuntimeError(f"External async HTTP blocked in benchmark: {request.method} {request.url}")

    def guarded_sync_send(self, request, *args, **kwargs):
        raise RuntimeError(f"External sync HTTP blocked in benchmark: {request.method} {request.url}")

    httpx.AsyncHTTPTransport.handle_async_request = guarded_async_send
    httpx.HTTPTransport.handle_request = guarded_sync_send

    async def noop_coro(*args, **kwargs):
        return None

    cti_scheduler.start = noop_coro
    cti_scheduler.stop = noop_coro
    telemetry_reconciler.start = noop_coro
    telemetry_reconciler.stop = noop_coro

    database.DATA_DIR = temp_data_dir
    settings.MONGODB_URL = ""
    db_manager._acquire_single_worker_lock = lambda: None
    db_manager._release_single_worker_lock = lambda: None

    import app.services.cti.feodotracker_service as feodo_mod
    import app.services.cti.urlhaus_service as urlhaus_mod

    feodo_mod.CACHE_FILE = os.path.join(temp_data_dir, "cache_feodotracker.json")
    urlhaus_mod.CACHE_FILE = os.path.join(temp_data_dir, "cache_urlhaus.json")

    db_manager.is_mongo = False
    db_manager.is_connected = True
    db_manager.db = None
    db_manager._collections.clear()


def prepare_temp_data_copy(temp_dir: str) -> str:
    src_data_dir = os.path.join(BACKEND_DIR, "data")
    dst_data_dir = os.path.join(temp_dir, "data")
    os.makedirs(dst_data_dir, exist_ok=True)

    for fname in os.listdir(src_data_dir):
        src_path = os.path.join(src_data_dir, fname)
        if os.path.isfile(src_path) and (fname.endswith(".db") or fname.endswith(".json")):
            shutil.copy2(src_path, os.path.join(dst_data_dir, fname))
    return dst_data_dir


def summarize_ms(samples_ms: List[float]) -> Dict[str, float]:
    return {
        "min_ms": min(samples_ms),
        "avg_ms": statistics.mean(samples_ms),
        "median_ms": statistics.median(samples_ms),
        "max_ms": max(samples_ms),
    }


async def run_benchmark() -> None:
    temp_root = tempfile.mkdtemp(prefix="threatlens_bench_")
    try:
        temp_data_dir = prepare_temp_data_copy(temp_root)
        install_offline_guards(temp_data_dir)

        iocs_col = get_collection("iocs")
        tel_col = get_collection("telemetry")
        users_col = get_collection("users")

        # Ensure benchmark analyst account exists in isolated DB
        await users_col.update_one(
            {"username": "bench_analyst"},
            {
                "$set": {
                    "username": "bench_analyst",
                    "email": "bench@threatlens.soc",
                    "role": "analyst",
                    "hashed_password": get_password_hash("BenchPass!2026"),
                    "is_active": True,
                    "token_version": 1,
                }
            },
            upsert=True,
        )
        token = create_access_token("bench_analyst", token_version=1)
        headers = {"Authorization": f"Bearer {token}"}

        initial_ioc_count = await iocs_col.count_documents({})
        initial_tel_count = await tel_col.count_documents({})

        # Pick an existing stored IOC for lookup and search
        sample_ioc = await iocs_col.find_one({})
        if not sample_ioc:
            raise RuntimeError("No IOCs found in local test database.")
        lookup_value = sample_ioc["value"]
        search_term = lookup_value[: max(3, min(6, len(lookup_value)))]

        run_id = uuid.uuid4().hex[:8]
        iterations = 20

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
            timeout=60.0,
        ) as client:
            # 1. GET /api/v1/iocs (IOC list)
            lat_ioc_list: List[float] = []
            for _ in range(iterations):
                t0 = time.perf_counter()
                r = await client.get("/api/v1/iocs", headers=headers)
                t1 = time.perf_counter()
                assert r.status_code == 200, f"IOC list failed: {r.status_code} {r.text}"
                lat_ioc_list.append((t1 - t0) * 1000.0)

            # 2. GET /api/v1/iocs?search=... (IOC search)
            lat_ioc_search: List[float] = []
            for _ in range(iterations):
                t0 = time.perf_counter()
                r = await client.get("/api/v1/iocs", params={"search": search_term}, headers=headers)
                t1 = time.perf_counter()
                assert r.status_code == 200, f"IOC search failed: {r.status_code} {r.text}"
                lat_ioc_search.append((t1 - t0) * 1000.0)

            # 3. GET /api/v1/iocs/lookup?value=... (IOC lookup for one stored indicator)
            lat_ioc_lookup: List[float] = []
            for _ in range(iterations):
                t0 = time.perf_counter()
                r = await client.get("/api/v1/iocs/lookup", params={"value": lookup_value}, headers=headers)
                t1 = time.perf_counter()
                assert r.status_code == 200, f"IOC lookup failed: {r.status_code} {r.text}"
                lat_ioc_lookup.append((t1 - t0) * 1000.0)

            # 4. POST /api/v1/scoring/calculate
            scoring_payload = {
                "value": lookup_value,
                "ioc_type": sample_ioc.get("ioc_type"),
                "source": sample_ioc.get("source") or "AbuseIPDB",
                "confidence": 85.0,
                "severity": "HIGH",
                "reputation_score": 80.0,
                "correlation_strength": 65.0,
                "ml_anomaly_score": 40.0,
                "use_stored_timestamps": True,
            }
            lat_scoring: List[float] = []
            for _ in range(iterations):
                t0 = time.perf_counter()
                r = await client.post("/api/v1/scoring/calculate", json=scoring_payload, headers=headers)
                t1 = time.perf_counter()
                assert r.status_code == 200, f"Scoring calculate failed: {r.status_code} {r.text}"
                lat_scoring.append((t1 - t0) * 1000.0)

            # 5. POST /api/v1/telemetry/ingest (one unique event per call)
            lat_ingest: List[float] = []
            for i in range(iterations):
                ingest_payload = {
                    "source_type": "firewall",
                    "src_ip": f"10.200.{i // 250}.{(i % 250) + 1}",
                    "dst_ip": "8.8.8.8",
                    "src_port": 50000 + i,
                    "dst_port": 53,
                    "protocol": "UDP",
                    "action": "ALLOW",
                    "host_name": f"bench-host-{i}",
                    "sensor_id": "bench-sensor-01",
                    "source_event_id": f"bench-seq-{run_id}-{i}",
                }
                t0 = time.perf_counter()
                r = await client.post("/api/v1/telemetry/ingest", json=ingest_payload, headers=headers)
                t1 = time.perf_counter()
                assert r.status_code == 200, f"Telemetry ingest failed: {r.status_code} {r.text}"
                assert r.json()["status"] == "ingested", f"Unexpected ingest status: {r.json()}"
                lat_ingest.append((t1 - t0) * 1000.0)

            # 6. POST /api/v1/correlation/analyze
            lat_corr: List[float] = []
            for _ in range(iterations):
                t0 = time.perf_counter()
                r = await client.post("/api/v1/correlation/analyze", headers=headers)
                t1 = time.perf_counter()
                assert r.status_code == 200, f"Correlation analyze failed: {r.status_code} {r.text}"
                lat_corr.append((t1 - t0) * 1000.0)

            mid_ioc_count = await iocs_col.count_documents({})
            mid_tel_count = await tel_col.count_documents({})

            # Load Test 1: One batch of 100 telemetry events to /api/v1/telemetry/batch
            batch_events = [
                {
                    "source_type": "firewall",
                    "src_ip": f"10.201.{i // 250}.{(i % 250) + 1}",
                    "dst_ip": "1.1.1.1",
                    "src_port": 51000 + i,
                    "dst_port": 443,
                    "protocol": "TCP",
                    "action": "ALLOW",
                    "host_name": f"bench-batch-host-{i}",
                    "sensor_id": "bench-batch-sensor",
                    "source_event_id": f"bench-batch-{run_id}-{i}",
                }
                for i in range(100)
            ]
            t0 = time.perf_counter()
            batch_resp = await client.post(
                "/api/v1/telemetry/batch",
                json={"events": batch_events, "allow_duplicates": False},
                headers=headers,
            )
            batch_total_s = time.perf_counter() - t0
            batch_body = batch_resp.json() if batch_resp.status_code == 200 else {}
            batch_ok = batch_body.get("accepted_count", 0) if batch_resp.status_code == 200 else 0
            batch_fail = 100 - batch_ok

            # Load Test 2: 50 concurrent single ingest requests
            async def send_single(idx: int) -> bool:
                payload = {
                    "source_type": "firewall",
                    "src_ip": f"10.202.{idx // 250}.{(idx % 250) + 1}",
                    "dst_ip": "8.8.4.4",
                    "src_port": 52000 + idx,
                    "dst_port": 443,
                    "protocol": "TCP",
                    "action": "ALLOW",
                    "host_name": f"bench-conc-host-{idx}",
                    "sensor_id": "bench-conc-sensor",
                    "source_event_id": f"bench-conc-{run_id}-{idx}",
                }
                resp = await client.post("/api/v1/telemetry/ingest", json=payload, headers=headers)
                return resp.status_code == 200 and resp.json().get("status") == "ingested"

            t0 = time.perf_counter()
            conc_results = await asyncio.gather(*(send_single(i) for i in range(50)), return_exceptions=True)
            conc_total_s = time.perf_counter() - t0
            conc_ok = sum(1 for res in conc_results if res is True)
            conc_fail = 50 - conc_ok

        final_ioc_count = await iocs_col.count_documents({})
        final_tel_count = await tel_col.count_documents({})

        specs = get_system_specs()
        rows = [
            ("GET /api/v1/iocs (list)", summarize_ms(lat_ioc_list)),
            (f"GET /api/v1/iocs?search={search_term}", summarize_ms(lat_ioc_search)),
            (f"GET /api/v1/iocs/lookup?value={lookup_value}", summarize_ms(lat_ioc_lookup)),
            ("POST /api/v1/scoring/calculate", summarize_ms(lat_scoring)),
            ("POST /api/v1/telemetry/ingest (1 event)", summarize_ms(lat_ingest)),
            ("POST /api/v1/correlation/analyze", summarize_ms(lat_corr)),
        ]

        print("SYSTEM SPECS")
        print(f"CPU : {specs['cpu']}")
        print(f"RAM : {specs['ram']}")
        print(f"OS  : {specs['os']}")
        print()
        print("DATABASE RECORD COUNTS (ISOLATED COPY OF LOCAL threatlens.db)")
        print(f"Initial (before tests)           : IOCs = {initial_ioc_count}, Telemetry = {initial_tel_count}")
        print(f"After 20x endpoint timings       : IOCs = {mid_ioc_count}, Telemetry = {mid_tel_count}")
        print(f"After batch(100) + concurrent(50): IOCs = {final_ioc_count}, Telemetry = {final_tel_count}")
        print()
        print("ENDPOINT LATENCY BENCHMARK (20 ITERATIONS EACH, IN-MEMORY ASGI CLIENT)")
        print(f"{'Endpoint':<46} | {'Min (ms)':>9} | {'Avg (ms)':>9} | {'Median (ms)':>11} | {'Max (ms)':>9}")
        print("-" * 96)
        for name, stats in rows:
            print(
                f"{name:<46} | {stats['min_ms']:>9.2f} | {stats['avg_ms']:>9.2f} | "
                f"{stats['median_ms']:>11.2f} | {stats['max_ms']:>9.2f}"
            )
        print()
        print("LOAD TESTS")
        print(f"{'Test':<40} | {'Total (s)':>9} | {'Req/s':>8} | {'Events/s':>9} | {'Succeeded':>9} | {'Failed':>6}")
        print("-" * 96)
        print(
            f"{'POST /api/v1/telemetry/batch (100 evts)':<40} | {batch_total_s:>9.3f} | "
            f"{(1.0 / batch_total_s):>8.2f} | {(100.0 / batch_total_s):>9.2f} | {batch_ok:>9} | {batch_fail:>6}"
        )
        print(
            f"{'50x concurrent POST /telemetry/ingest':<40} | {conc_total_s:>9.3f} | "
            f"{(50.0 / conc_total_s):>8.2f} | {(50.0 / conc_total_s):>9.2f} | {conc_ok:>9} | {conc_fail:>6}"
        )
    finally:
        await db_manager.close()
        shutil.rmtree(temp_root, ignore_errors=True)


if __name__ == "__main__":
    asyncio.run(run_benchmark())
