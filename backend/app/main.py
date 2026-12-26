import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Depends
from fastapi.middleware.cors import CORSMiddleware
from app.config import settings
from app.database import db_manager, ensure_iocs_value_unique_index
from app.api import auth, iocs, correlation, scoring, mitre, telemetry, evaluation, settings as settings_api, users as users_api
from app.api.auth import get_current_user
from app.services.cti.scheduler import cti_scheduler
from app.services.correlation_engine import telemetry_reconciler
from app.services.cti.vault import cti_vault

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("threatlens")

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup sequence
    logger.info("Initializing ThreatLens backend platform...")
    await db_manager.connect()

    # Ensure indexes for telemetry with partial filter expression (allows multiple null/missing hashes)
    try:
        telemetry_col = db_manager.get_collection("telemetry")
        await telemetry_col.create_index(
            "event_hash",
            unique=True,
            partialFilterExpression={"event_hash": {"$type": "string"}}
        )
    except Exception as e:
        logger.warning(f"Could not create telemetry unique index at startup: {e}")

    try:
        iocs_col = db_manager.get_collection("iocs")
        await ensure_iocs_value_unique_index(iocs_col)
    except Exception as e:
        logger.warning(f"Could not verify/create IOC value unique index at startup: {e}")

    # Load persistent CTI keys from secure vault before background scheduler starts
    await cti_vault.load_and_apply_keys()

    # Initialize background CTI worker
    logger.info("Starting CTI background scheduler...")
    import asyncio
    cti_task = asyncio.create_task(cti_scheduler.start(interval_seconds=3600))
    app.state.cti_task = cti_task

    # Initialize background Telemetry Reconciler
    logger.info(f"Starting Telemetry reconciler (interval={settings.RECONCILER_INTERVAL_SECONDS}s)...")
    reconciler_task = asyncio.create_task(telemetry_reconciler.start(interval_seconds=settings.RECONCILER_INTERVAL_SECONDS))
    app.state.reconciler_task = reconciler_task

    yield

    # Shutdown sequence
    logger.info("Shutting down ThreatLens platform...")
    from app.services.live_sensor import live_sensor
    from app.services.suricata_collector import suricata_collector
    live_sensor.stop()
    suricata_collector.stop()
    await cti_scheduler.stop()
    await telemetry_reconciler.stop()
    await db_manager.close()

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="Threat Intelligence Platform with Correlation-Based Risk Scoring (VTU MCA Final Year Project)",
    lifespan=lifespan
)

# CORS configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.BACKEND_CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount API Routers under /api/v1
# Public authentication router (login endpoint)
app.include_router(auth.router, prefix=settings.API_V1_STR)

# Protected feature routers (require valid Bearer token authentication)
auth_dependency = [Depends(get_current_user)]
app.include_router(iocs.router, prefix=settings.API_V1_STR, dependencies=auth_dependency)
app.include_router(correlation.router, prefix=settings.API_V1_STR, dependencies=auth_dependency)
app.include_router(scoring.router, prefix=settings.API_V1_STR, dependencies=auth_dependency)
app.include_router(mitre.router, prefix=settings.API_V1_STR, dependencies=auth_dependency)
# Telemetry routes enforce route-level auth/RBAC individually so /stream can use single-use stream tickets
app.include_router(telemetry.router, prefix=settings.API_V1_STR)
app.include_router(evaluation.router, prefix=settings.API_V1_STR, dependencies=auth_dependency)
app.include_router(settings_api.router, prefix=settings.API_V1_STR, dependencies=auth_dependency)
app.include_router(users_api.router, prefix=settings.API_V1_STR)

@app.get("/health", tags=["Health"])
async def health_check():
    return {
        "status": "healthy",
        "service": settings.PROJECT_NAME,
        "version": settings.VERSION,
        "database_connected": db_manager.is_connected,
        "is_mongodb": db_manager.is_mongo
    }

@app.get("/", tags=["Root"])
async def root():
    return {
        "project": "ThreatLens",
        "version": settings.VERSION,
        "documentation": "/docs",
        "status": "operational",
        "environment": settings.ENVIRONMENT
    }
