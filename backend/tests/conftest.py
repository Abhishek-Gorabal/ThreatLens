import pytest
import asyncio
import sys
import os

# Ensure backend root is on Python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import app.database as database
from app.database import db_manager
from app.config import settings
from app.services.telemetry_broadcaster import telemetry_broadcaster


@pytest.fixture(autouse=True)
def setup_test_database(tmp_path, monkeypatch):
    """Provides isolated temporary storage and disables live MongoDB network polling for test execution."""
    test_data_dir = str(tmp_path / "test_data")
    os.makedirs(test_data_dir, exist_ok=True)
    monkeypatch.setattr(database, "DATA_DIR", test_data_dir)
    monkeypatch.setattr(settings, "MONGODB_URL", "")

    # Isolate single-worker lock to the test directory and prevent collisions with running dev server
    monkeypatch.setattr(db_manager, "_acquire_single_worker_lock", lambda: None)
    monkeypatch.setattr(db_manager, "_release_single_worker_lock", lambda: None)

    # Isolate CTI collector disk cache paths to temporary directory
    import app.services.cti.feodotracker_service as feodo_mod
    import app.services.cti.urlhaus_service as urlhaus_mod
    monkeypatch.setattr(feodo_mod, "CACHE_FILE", os.path.join(test_data_dir, "cache_feodotracker.json"))
    monkeypatch.setattr(urlhaus_mod, "CACHE_FILE", os.path.join(test_data_dir, "cache_urlhaus.json"))

    db_manager.is_mongo = False
    db_manager.is_connected = True
    db_manager.db = None
    db_manager._collections.clear()

    yield

    db_manager._collections.clear()


@pytest.fixture(autouse=True)
def isolate_background_workers_and_broadcaster(monkeypatch):
    """
    Stabilizes async test execution:
    1. Prevents background CTI worker and telemetry reconciler from spawning infinite loops.
    2. Resets telemetry broadcaster subscribers and locks between tests to avoid cross-loop leaks.
    """
    async def noop_coro(*args, **kwargs):
        return None

    from app.services.cti.scheduler import cti_scheduler
    from app.services.correlation_engine import telemetry_reconciler

    monkeypatch.setattr(cti_scheduler, "start", noop_coro)
    monkeypatch.setattr(cti_scheduler, "stop", noop_coro)
    monkeypatch.setattr(telemetry_reconciler, "start", noop_coro)
    monkeypatch.setattr(telemetry_reconciler, "stop", noop_coro)

    # Clean up telemetry broadcaster before and after test
    telemetry_broadcaster._subscribers.clear()
    telemetry_broadcaster._lock = asyncio.Lock()

    yield

    telemetry_broadcaster._subscribers.clear()
    telemetry_broadcaster._lock = asyncio.Lock()


@pytest.fixture(autouse=True)
def block_unmocked_external_http(monkeypatch):
    """Safety guard: prevents any unmocked outbound network requests during tests.

    Does not interfere with ASGITransport (which routes directly to the in-memory FastAPI app).
    """
    import httpx

    async def guarded_async_send(self, request, *args, **kwargs):
        raise RuntimeError(
            f"Unmocked external async HTTP request blocked in test environment: {request.method} {request.url}"
        )

    def guarded_sync_send(self, request, *args, **kwargs):
        raise RuntimeError(
            f"Unmocked external sync HTTP request blocked in test environment: {request.method} {request.url}"
        )

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", guarded_async_send)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", guarded_sync_send)
    yield
