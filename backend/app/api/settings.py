from fastapi import APIRouter, HTTPException, Depends
from typing import Dict, Any, List, Optional
from app.config import settings
from app.database import db_manager, get_collection, prepare_mongo_insert_doc
from app.services.cti.scheduler import cti_scheduler
from app.services.cti.registry import cti_registry
from app.services.cti.vault import cti_vault, mask_key, VaultError
from app.api.auth import get_current_user, require_roles
from app.models.user import UserBase

router = APIRouter(prefix="/settings", tags=["System Settings & Environment"])

@router.get("/status")
async def get_system_status(current_user: UserBase = Depends(get_current_user)):
    iocs_col = get_collection("iocs")
    correlations_col = get_collection("correlations")
    telemetry_col = get_collection("telemetry")

    ioc_count = await iocs_col.count_documents({})
    corr_count = await correlations_col.count_documents({})
    tel_count = await telemetry_col.count_documents({})

    vault_status = await cti_vault.get_configured_status()

    return {
        "project": settings.PROJECT_NAME,
        "version": settings.VERSION,
        "environment": settings.ENVIRONMENT,
        "database_mode": "MongoDB (Active)" if db_manager.is_mongo else "Resilient File-Backed Persistent Fallback",
        "is_mongodb": db_manager.is_mongo,
        "offline_demo_mode": settings.OFFLINE_DEMO_MODE,
        "total_iocs_stored": ioc_count,
        "total_correlations_stored": corr_count,
        "total_telemetry_logs_stored": tel_count,
        "cti_scheduler_active": cti_scheduler.is_running,
        "cti_api_keys": {
            "AlienVault_OTX": vault_status.get("AlienVault_OTX") or mask_key(settings.OTX_API_KEY),
            "AbuseIPDB": vault_status.get("AbuseIPDB") or mask_key(settings.ABUSEIPDB_API_KEY),
            "VirusTotal": vault_status.get("VirusTotal") or mask_key(settings.VIRUSTOTAL_API_KEY),
            "URLhaus": vault_status.get("URLhaus") or mask_key(settings.URLHAUS_AUTH_KEY)
        },
        "is_vault_persistent": vault_status.get("is_vault_persistent", False),
        "storage_health": db_manager.get_storage_health(),
    }

@router.get("/scheduler")
async def get_scheduler_status():
    configured_providers = cti_registry.get_configured_providers()
    provider_health = cti_registry.get_provider_health()
    bulk_cols = ["Feodo Tracker (abuse.ch)"]
    if configured_providers.get("urlhaus", False):
        bulk_cols.append("URLhaus (abuse.ch)")
    active_cols = list(bulk_cols) + ["AlienVault OTX", "AbuseIPDB", "VirusTotal"]
    try:
        history = await cti_scheduler.get_collection_history(limit=1)
    except Exception:
        history = []
    return {
        "is_running": cti_scheduler.is_running,
        "is_collecting": getattr(cti_scheduler, "is_collecting", False),
        "offline_demo_mode": settings.OFFLINE_DEMO_MODE,
        "interval_seconds": 3600,
        "active_collectors": active_cols,
        "bulk_providers": bulk_cols,
        "on_demand_providers": ["AlienVault OTX", "AbuseIPDB", "VirusTotal"],
        "has_live_keys": {
            "otx": configured_providers.get("otx", False),
            "abuseipdb": configured_providers.get("abuseipdb", False),
            "virustotal": configured_providers.get("virustotal", False),
            "urlhaus": configured_providers.get("urlhaus", False)
        },
        "providers": provider_health,
        "last_collection_run": history[0] if history else None,
    }

@router.post("/keys", dependencies=[Depends(require_roles(["admin"]))])
async def update_api_keys(payload: Dict[str, Any], current_user: UserBase = Depends(get_current_user)):
    try:
        delete_list = payload.get("delete_providers") or []
        for prov in delete_list:
            await cti_vault.delete_key(prov, current_user.username)

        masked = await cti_vault.update_keys(payload, current_user.username)
        return {
            "status": "success",
            "message": f"API keys updated and persisted securely by administrator '{current_user.username}'.",
            "configured_keys": masked
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to update API keys: {e}")

@router.delete("/keys/{provider}", dependencies=[Depends(require_roles(["admin"]))])
async def delete_api_key(provider: str, current_user: UserBase = Depends(get_current_user)):
    try:
        masked = await cti_vault.delete_key(provider, current_user.username)
        return {
            "status": "success",
            "message": f"API key for '{provider}' successfully deleted by administrator '{current_user.username}'.",
            "configured_keys": masked
        }
    except VaultError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to delete key: {e}")

@router.post("/reset-demo", dependencies=[Depends(require_roles(["admin"]))])
async def reset_demo_database(current_user: UserBase = Depends(get_current_user)):
    """Resets database and re-seeds baseline CTI feeds and telemetry under mutual exclusion lock."""
    async with cti_scheduler.lock:
        for col_name in ["iocs", "correlations", "telemetry"]:
            col = get_collection(col_name)
            await col.delete_many({})

        await cti_scheduler.run_once(bypass_lock=True, trigger_type="reset_demo")
        from app.services.telemetry_generator import generate_telemetry_batch
        from app.services.correlation_engine import correlation_engine

        iocs_col = get_collection("iocs")
        ioc_docs = await iocs_col.find().to_list(10)
        logs = generate_telemetry_batch(count=60, include_ioc_matches=True, target_iocs=ioc_docs)
        tel_col = get_collection("telemetry")
        await tel_col.insert_many([prepare_mongo_insert_doc(l.model_dump(by_alias=True)) for l in logs])
        await correlation_engine.run_global_correlation()

    return {
        "status": "success",
        "message": f"Demo database successfully reset and re-seeded by '{current_user.username}'."
    }
