"""
ThreatLens — Admin-Controlled Live Monitoring Tests
Validates that Windows live host network monitoring is explicitly administrator-controlled:
- Only administrators may start or stop the live sensor.
- Analysts receive 403 Forbidden on start/stop.
- Unauthenticated requests receive 401 Unauthorized.
- Status endpoint is accessible to authenticated users without leaking sensitive host data.
- Sensor remains stopped by default after startup.
- Normal telemetry ingestion is unaffected.
"""
import pytest
from unittest.mock import MagicMock, patch
from fastapi import HTTPException, status
from fastapi.routing import _IncludedRouter

from app.main import app
from app.api.auth import require_roles, get_current_user
from app.models.user import UserBase
from app.models.alert import (
    TelemetryLog,
    TelemetrySourceType,
    TelemetryDataOrigin,
)
from app.api.telemetry import (
    start_live_sensor,
    stop_live_sensor,
    get_live_sensor_status,
    router as telemetry_router,
)
from app.services.live_sensor import LiveNetworkSensor, live_sensor


@pytest.fixture
def admin_user():
    return UserBase(
        username="admin",
        email="admin@threatlens.soc",
        role="admin",
        is_active=True
    )


@pytest.fixture
def analyst_user():
    return UserBase(
        username="analyst",
        email="analyst@threatlens.soc",
        role="analyst",
        is_active=True
    )


def test_sensor_endpoints_mounted_on_app():
    """Verifies that live-sensor routes are registered on the app with correct HTTP methods."""
    mounted_routes = {}
    for r in app.routes:
        if isinstance(r, _IncludedRouter):
            prefix = r.include_context.prefix
            for sub_r in r.original_router.routes:
                full_path = prefix + sub_r.path
                if "live-sensor" in full_path:
                    mounted_routes[full_path] = list(sub_r.methods)

    assert "/api/v1/telemetry/live-sensor/status" in mounted_routes
    assert "GET" in mounted_routes["/api/v1/telemetry/live-sensor/status"]

    assert "/api/v1/telemetry/live-sensor/start" in mounted_routes
    assert "POST" in mounted_routes["/api/v1/telemetry/live-sensor/start"]

    assert "/api/v1/telemetry/live-sensor/stop" in mounted_routes
    assert "POST" in mounted_routes["/api/v1/telemetry/live-sensor/stop"]


def test_sensor_routes_enforce_admin_dependency():
    """Verifies that the route definitions on the router have the admin role_checker dependency."""
    start_route = next(r for r in telemetry_router.routes if r.path == "/telemetry/live-sensor/start")
    stop_route = next(r for r in telemetry_router.routes if r.path == "/telemetry/live-sensor/stop")
    status_route = next(r for r in telemetry_router.routes if r.path == "/telemetry/live-sensor/status")

    # Start and stop routes must have role_checker dependency
    start_deps = [d.call.__name__ for d in start_route.dependant.dependencies if hasattr(d.call, "__name__")]
    stop_deps = [d.call.__name__ for d in stop_route.dependant.dependencies if hasattr(d.call, "__name__")]
    status_deps = [d.call.__name__ for d in status_route.dependant.dependencies if hasattr(d.call, "__name__")]

    assert "role_checker" in start_deps
    assert "role_checker" in stop_deps
    assert "get_current_user" in status_deps


def test_analyst_start_stop_rejected_with_403(analyst_user):
    """Verifies that calling the admin role checker with an analyst user raises 403 Forbidden."""
    admin_checker = require_roles(["admin"])
    coro = admin_checker(analyst_user)

    with pytest.raises(HTTPException) as exc_info:
        coro.send(None)

    assert exc_info.value.status_code == status.HTTP_403_FORBIDDEN
    assert "Access denied" in exc_info.value.detail
    assert "admin" in exc_info.value.detail


def test_admin_role_checker_accepted(admin_user):
    """Verifies that calling the admin role checker with an admin user passes."""
    admin_checker = require_roles(["admin"])
    coro = admin_checker(admin_user)

    with pytest.raises(StopIteration) as ret:
        coro.send(None)

    assert ret.value.value.role == "admin"
    assert ret.value.value.username == "admin"


def test_unauthenticated_request_rejected_with_401():
    """Verifies that unauthenticated requests to get_current_user raise 401 Unauthorized."""
    mock_request = MagicMock()
    mock_request.query_params = {}

    coro = get_current_user(mock_request, token=None)
    with pytest.raises(HTTPException) as exc_info:
        coro.send(None)

    assert exc_info.value.status_code == status.HTTP_401_UNAUTHORIZED
    assert "credentials were not provided" in exc_info.value.detail


def test_admin_start_endpoint_execution(admin_user):
    """Verifies that start_live_sensor succeeds when called by an admin."""
    # Ensure sensor is initially stopped
    live_sensor.stop()

    with patch("asyncio.create_task", side_effect=lambda coro: (coro.close(), MagicMock())[1]):
        coro = start_live_sensor(poll_interval=5.0, current_admin=admin_user)
        try:
            coro.send(None)
        except StopIteration as ret:
            res = ret.value
            assert res["status"] == "started"
            assert "activated with 5.0s interval" in res["message"]

        # If already running, returns already_running
        live_sensor.is_running = True
        coro2 = start_live_sensor(poll_interval=5.0, current_admin=admin_user)
        try:
            coro2.send(None)
        except StopIteration as ret2:
            res2 = ret2.value
            assert res2["status"] == "already_running"

    live_sensor.stop()


def test_admin_stop_endpoint_execution(admin_user):
    """Verifies that stop_live_sensor succeeds when called by an admin."""
    live_sensor.is_running = True
    coro = stop_live_sensor(current_admin=admin_user)
    try:
        coro.send(None)
    except StopIteration as ret:
        res = ret.value
        assert res["status"] == "stopped"
        assert res["message"] == "Live sensor deactivated."

    assert live_sensor.is_running is False


def test_status_endpoint_permissions_and_safe_output(analyst_user, admin_user):
    """Verifies that get_live_sensor_status is accessible to both roles without leaking host PIDs/names."""
    for user in [analyst_user, admin_user]:
        coro = get_live_sensor_status(current_user=user)
        try:
            coro.send(None)
        except StopIteration as ret:
            data = ret.value
            assert "status" in data
            assert data["status"] in ("active", "idle")
            assert "is_running" in data
            assert isinstance(data["is_running"], bool)
            assert "total_captured" in data
            assert "total_correlated" in data
            assert "active_seen_cache" in data

            # Verify no sensitive OS/machine details are leaked in status
            assert "hostname" not in data
            assert "pid" not in data
            assert "process_name" not in data
            assert "os" not in data


def test_sensor_remains_stopped_after_app_initialization():
    """Verifies that live_sensor is stopped by default."""
    assert live_sensor.is_running is False
    assert live_sensor._task is None


def test_normal_telemetry_ingestion_unaffected():
    """Verifies that standard telemetry log creation and ingestion models remain intact."""
    log = TelemetryLog(
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="192.168.1.50",
        dst_ip="8.8.8.8",
        src_port=54321,
        dst_port=53,
        protocol="UDP",
        action="ALLOW",
        is_simulated=False,
        data_origin=TelemetryDataOrigin.LIVE_CAPTURE
    )
    assert log.src_ip == "192.168.1.50"
    assert log.dst_ip == "8.8.8.8"
    assert log.action == "ALLOW"
    assert log.is_simulated is False
    assert log.data_origin.value == "live_capture"
