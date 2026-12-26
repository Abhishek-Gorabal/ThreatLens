import os
import json
import base64
import pytest
import httpx
import asyncio
from typing import Dict, Any

from app.main import app
from app.config import settings
from app.database import get_collection
from app.utils.security import create_access_token, get_password_hash
from app.services.cti.vault import (
    cti_vault,
    mask_key,
    _dpapi_protect,
    _dpapi_unprotect,
    VaultIntegrityError,
    VaultMasterKeyMissingError
)
from app.services.cti.scheduler import cti_scheduler
from app.services.cti.registry import cti_registry
from app.services.enrichment import otx_collector, abuse_collector, vt_collector


@pytest.fixture
def isolated_vault(tmp_path, monkeypatch):
    """Provides an isolated temporary vault directory for testing."""
    test_vault_dir = str(tmp_path / "test_vault")
    os.makedirs(test_vault_dir, exist_ok=True)
    monkeypatch.setattr(settings, "THREATLENS_VAULT_DIR", test_vault_dir)

    # Clean in-memory keys
    settings.OTX_API_KEY = ""
    settings.ABUSEIPDB_API_KEY = ""
    settings.VIRUSTOTAL_API_KEY = ""
    cti_registry.apply_keys(None, None, None)

    yield test_vault_dir

    # Cleanup in-memory keys
    settings.OTX_API_KEY = ""
    settings.ABUSEIPDB_API_KEY = ""
    settings.VIRUSTOTAL_API_KEY = ""
    cti_registry.apply_keys(None, None, None)


@pytest.fixture
async def admin_auth_headers():
    users_col = get_collection("users")
    await users_col.update_one(
        {"username": "admin"},
        {"$set": {
            "username": "admin",
            "email": "admin@threatlens.soc",
            "role": "admin",
            "hashed_password": get_password_hash("threatlensAdmin2026"),
            "is_active": True
        }},
        upsert=True
    )
    token = create_access_token("admin")
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
async def analyst_auth_headers():
    users_col = get_collection("users")
    await users_col.update_one(
        {"username": "analyst"},
        {"$set": {
            "username": "analyst",
            "email": "analyst@threatlens.soc",
            "role": "analyst",
            "hashed_password": get_password_hash("threatlens2026"),
            "is_active": True
        }},
        upsert=True
    )
    token = create_access_token("analyst")
    return {"Authorization": f"Bearer {token}"}


def test_windows_dpapi_protect_unprotect():
    """Verifies that Windows DPAPI CryptProtectData and CryptUnprotectData function correctly on Windows."""
    secret = b"TestMasterKeyEntropyBytes123456"
    protected = _dpapi_protect(secret)
    assert protected != secret
    unprotected = _dpapi_unprotect(protected)
    assert unprotected == secret


@pytest.mark.asyncio
async def test_vault_atomic_single_file_persistence(isolated_vault, admin_auth_headers):
    """Verifies that keys are encrypted at rest in one atomic versioned file without plaintext."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        payload = {
            "otx_key": "otx_secret_token_12345",
            "abuseipdb_key": "abuse_secret_token_67890",
            "virustotal_key": "vt_secret_token_abcde"
        }
        resp = await client.post("/api/v1/settings/keys", json=payload, headers=admin_auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "success"

    # Verify vault.json file on disk
    vault_file = os.path.join(isolated_vault, "vault.json")
    assert os.path.exists(vault_file)

    with open(vault_file, "r", encoding="utf-8") as f:
        envelope = json.load(f)

    # Must contain salt, version, and ciphertext together in one file
    assert envelope["format_version"] == 1
    assert envelope["vault_version"] >= 1
    assert "salt_b64" in envelope["kdf"]
    assert "ciphertext_b64" in envelope
    assert envelope["updated_by"] == "admin"

    # Plaintext secrets must NEVER be present anywhere in the file
    raw_content = open(vault_file, "r").read()
    assert "otx_secret_token" not in raw_content
    assert "abuse_secret_token" not in raw_content
    assert "vt_secret_token" not in raw_content


@pytest.mark.asyncio
async def test_vault_restart_persistence(isolated_vault, admin_auth_headers):
    """Verifies that saved keys survive process restart and load into memory on startup."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        payload = {
            "otx_key": "otx_persisted_key_9999",
            "abuseipdb_key": "abuse_persisted_key_8888",
            "virustotal_key": "vt_persisted_key_7777"
        }
        await client.post("/api/v1/settings/keys", json=payload, headers=admin_auth_headers)

    # Simulate backend crash/restart: clear in-memory state
    settings.OTX_API_KEY = ""
    settings.ABUSEIPDB_API_KEY = ""
    settings.VIRUSTOTAL_API_KEY = ""
    cti_scheduler.otx.api_key = None
    cti_scheduler.abuseipdb.api_key = None
    cti_scheduler.virustotal.api_key = None

    # Simulate FastAPI lifespan startup routine
    await cti_vault.load_and_apply_keys()

    # Verify restored state
    assert settings.OTX_API_KEY == "otx_persisted_key_9999"
    assert settings.ABUSEIPDB_API_KEY == "abuse_persisted_key_8888"
    assert settings.VIRUSTOTAL_API_KEY == "vt_persisted_key_7777"
    assert cti_scheduler.otx.api_key == "otx_persisted_key_9999"
    assert cti_scheduler.abuseipdb.api_key == "abuse_persisted_key_8888"
    assert cti_scheduler.virustotal.api_key == "vt_persisted_key_7777"


@pytest.mark.asyncio
async def test_partial_updates_preserve_existing_keys(isolated_vault, admin_auth_headers):
    """Verifies that updating one key does NOT erase or overwrite the other two keys."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Step 1: Initial full configuration
        init_payload = {
            "otx_key": "initial_otx_key_1111",
            "abuseipdb_key": "initial_abuse_key_2222",
            "virustotal_key": "initial_vt_key_3333"
        }
        await client.post("/api/v1/settings/keys", json=init_payload, headers=admin_auth_headers)

        # Step 2: Update only AbuseIPDB with empty strings for others
        update_payload = {
            "otx_key": "",  # Empty string should preserve existing
            "abuseipdb_key": "NEW_abuse_key_9999",
            "virustotal_key": ""
        }
        resp = await client.post("/api/v1/settings/keys", json=update_payload, headers=admin_auth_headers)
        assert resp.status_code == 200

        # Step 3: Check status
        status_resp = await client.get("/api/v1/settings/status", headers=admin_auth_headers)
        keys_status = status_resp.json()["cti_api_keys"]

        # OTX and VT must be preserved!
        assert keys_status["AlienVault_OTX"] == mask_key("initial_otx_key_1111")
        assert keys_status["AbuseIPDB"] == mask_key("NEW_abuse_key_9999")
        assert keys_status["VirusTotal"] == mask_key("initial_vt_key_3333")

    assert settings.OTX_API_KEY == "initial_otx_key_1111"
    assert settings.ABUSEIPDB_API_KEY == "NEW_abuse_key_9999"
    assert settings.VIRUSTOTAL_API_KEY == "initial_vt_key_3333"


@pytest.mark.asyncio
async def test_individual_key_deletion(isolated_vault, admin_auth_headers):
    """Verifies that an admin can delete a single provider key without affecting others."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Set all 3
        await client.post("/api/v1/settings/keys", json={
            "otx_key": "keep_otx_key_1",
            "abuseipdb_key": "delete_abuse_key_2",
            "virustotal_key": "keep_vt_key_3"
        }, headers=admin_auth_headers)

        # Delete only AbuseIPDB
        del_resp = await client.delete("/api/v1/settings/keys/abuseipdb", headers=admin_auth_headers)
        assert del_resp.status_code == 200
        configured = del_resp.json()["configured_keys"]
        assert configured["abuseipdb"] == "Not Configured"
        assert configured["otx"] == mask_key("keep_otx_key_1")
        assert configured["virustotal"] == mask_key("keep_vt_key_3")

        # Verify status endpoint reflects deletion
        status_resp = await client.get("/api/v1/settings/status", headers=admin_auth_headers)
        cti_keys = status_resp.json()["cti_api_keys"]
        assert cti_keys["AbuseIPDB"] == "Not Configured"
        assert cti_keys["AlienVault_OTX"] == mask_key("keep_otx_key_1")
        assert cti_keys["VirusTotal"] == mask_key("keep_vt_key_3")

    assert settings.ABUSEIPDB_API_KEY == ""
    assert cti_scheduler.abuseipdb.api_key is None
    assert settings.OTX_API_KEY == "keep_otx_key_1"
    assert settings.VIRUSTOTAL_API_KEY == "keep_vt_key_3"


@pytest.mark.asyncio
async def test_vault_tamper_detection_and_safeguards(isolated_vault, admin_auth_headers):
    """Verifies that a tampered or corrupted vault raises an integrity error and is NEVER silently overwritten."""
    # Write a valid vault
    await cti_vault.update_keys({"otx_key": "uncompromised_otx_key"}, admin_user="admin")

    vault_file = os.path.join(isolated_vault, "vault.json")
    with open(vault_file, "r", encoding="utf-8") as f:
        envelope = json.load(f)

    # Tamper with the ciphertext bytes
    tampered_bytes = b"X" * len(base64.b64decode(envelope["ciphertext_b64"]))
    envelope["ciphertext_b64"] = base64.b64encode(tampered_bytes).decode("ascii")

    with open(vault_file, "w", encoding="utf-8") as f:
        json.dump(envelope, f)

    # Attempting to update keys must fail with integrity error and REFUSE to overwrite the file
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.post("/api/v1/settings/keys", json={"otx_key": "new_key"}, headers=admin_auth_headers)
        assert resp.status_code == 400
        assert "tampered" in resp.json()["detail"].lower() or "integrity" in resp.json()["detail"].lower()

    # Verify the tampered file was NOT overwritten with empty/new data
    with open(vault_file, "r", encoding="utf-8") as f:
        check_envelope = json.load(f)
    assert check_envelope["ciphertext_b64"] == envelope["ciphertext_b64"]


@pytest.mark.asyncio
async def test_missing_master_key_safeguard_anti_orphan(isolated_vault):
    """Verifies that if vault.json exists but .master.dpapi is missing, the service refuses to generate a replacement."""
    # Create valid vault
    await cti_vault.update_keys({"otx_key": "valuable_otx_key"}, admin_user="admin")

    # Manually remove .master.dpapi (simulating lost master key)
    master_file = os.path.join(isolated_vault, ".master.dpapi")
    os.remove(master_file)

    # Calling update_keys must raise VaultMasterKeyMissingError and REFUSE to generate a new key
    with pytest.raises(VaultMasterKeyMissingError) as exc_info:
        await cti_vault.update_keys({"otx_key": "will_fail"}, admin_user="admin")

    assert "refusing to generate a new key" in str(exc_info.value).lower()
    # Confirm .master.dpapi was NOT regenerated
    assert not os.path.exists(master_file)


@pytest.mark.asyncio
async def test_concurrent_vault_updates(isolated_vault, admin_auth_headers):
    """Verifies that concurrent update requests serialize safely via cross-process locking and OCC."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Send 5 concurrent updates
        tasks = [
            client.post("/api/v1/settings/keys", json={"otx_key": f"key_concurrent_{i}"}, headers=admin_auth_headers)
            for i in range(5)
        ]
        responses = await asyncio.gather(*tasks)
        for r in responses:
            assert r.status_code == 200

    # Verify vault file is valid and consistent
    vault_file = os.path.join(isolated_vault, "vault.json")
    with open(vault_file, "r", encoding="utf-8") as f:
        envelope = json.load(f)
    assert envelope["vault_version"] >= 5


@pytest.mark.asyncio
async def test_unauthorized_vault_access_rejected(isolated_vault, analyst_auth_headers):
    """Verifies that unauthenticated and non-admin users cannot access or modify the vault."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Unauthenticated
        resp1 = await client.post("/api/v1/settings/keys", json={"otx_key": "test"})
        assert resp1.status_code == 401

        resp2 = await client.delete("/api/v1/settings/keys/otx")
        assert resp2.status_code == 401

        # Analyst role (Forbidden)
        resp3 = await client.post("/api/v1/settings/keys", json={"otx_key": "test"}, headers=analyst_auth_headers)
        assert resp3.status_code == 403

        resp4 = await client.delete("/api/v1/settings/keys/otx", headers=analyst_auth_headers)
        assert resp4.status_code == 403


@pytest.mark.asyncio
async def test_masking_zero_leakage(isolated_vault, admin_auth_headers):
    """Verifies that API responses, status, and scheduler endpoints NEVER leak raw key bytes."""
    secret = "very_sensitive_otx_secret_token_12345678"
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Save key
        save_resp = await client.post("/api/v1/settings/keys", json={"otx_key": secret}, headers=admin_auth_headers)
        assert save_resp.status_code == 200
        save_data = save_resp.json()
        assert secret not in str(save_data)
        assert save_data["configured_keys"]["otx"] == mask_key(secret)

        # Status endpoint
        status_resp = await client.get("/api/v1/settings/status", headers=admin_auth_headers)
        status_data = status_resp.json()
        assert secret not in str(status_data)
        assert status_data["cti_api_keys"]["AlienVault_OTX"] == mask_key(secret)

        # Scheduler endpoint
        sched_resp = await client.get("/api/v1/settings/scheduler", headers=admin_auth_headers)
        sched_data = sched_resp.json()
        assert secret not in str(sched_data)
        assert sched_data["has_live_keys"]["otx"] is True


@pytest.mark.asyncio
async def test_dynamic_key_propagation_to_enrichment_and_scheduler(isolated_vault, admin_auth_headers):
    """Verifies that updating vault keys immediately propagates to enrichment collectors and scheduler."""
    # 1. Update partial keys (OTX and AbuseIPDB only)
    otx_test_key = "otx_live_dynamic_token_111"
    abuse_test_key = "abuse_live_dynamic_token_222"

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.post(
            "/api/v1/settings/keys",
            json={"otx_key": otx_test_key, "abuseipdb_key": abuse_test_key},
            headers=admin_auth_headers
        )
        assert resp.status_code == 200

    # Verify enrichment collectors immediately have the updated keys
    assert otx_collector.api_key == otx_test_key
    assert otx_collector.is_configured() is True
    assert abuse_collector.api_key == abuse_test_key
    assert abuse_collector.is_configured() is True
    # VirusTotal was not in the update payload, so it must remain unconfigured
    assert vt_collector.api_key is None
    assert vt_collector.is_configured() is False

    # Verify scheduler collectors reference the identical updated keys
    assert cti_scheduler.otx.api_key == otx_test_key
    assert cti_scheduler.otx.is_configured() is True
    assert cti_scheduler.abuseipdb.api_key == abuse_test_key
    assert cti_scheduler.abuseipdb.is_configured() is True
    assert cti_scheduler.virustotal.api_key is None
    assert cti_scheduler.virustotal.is_configured() is False

    # Verify shared registry configuration status
    assert cti_registry.get_configured_providers() == {
        "otx": True,
        "abuseipdb": True,
        "virustotal": False,
        "feodotracker": True,
        "urlhaus": False
    }

    # 2. Update remaining key (VirusTotal)
    vt_test_key = "vt_live_dynamic_token_333"
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        resp2 = await client.post(
            "/api/v1/settings/keys",
            json={"virustotal_key": vt_test_key},
            headers=admin_auth_headers
        )
        assert resp2.status_code == 200

    # Verify all 3 collectors in both services are now configured
    assert otx_collector.api_key == otx_test_key
    assert abuse_collector.api_key == abuse_test_key
    assert vt_collector.api_key == vt_test_key
    assert vt_collector.is_configured() is True

    assert cti_scheduler.virustotal.api_key == vt_test_key
    assert cti_scheduler.virustotal.is_configured() is True
    assert cti_registry.get_configured_providers() == {
        "otx": True,
        "abuseipdb": True,
        "virustotal": True,
        "feodotracker": True,
        "urlhaus": False
    }


@pytest.mark.asyncio
async def test_dynamic_key_deletion_clears_enrichment_and_scheduler(isolated_vault, admin_auth_headers):
    """Verifies that deleting an individual key immediately clears it in both enrichment and scheduler."""
    # Set all three keys first
    await cti_vault.update_keys({
        "otx_key": "otx_del_test_key",
        "abuseipdb_key": "abuse_del_test_key",
        "virustotal_key": "vt_del_test_key"
    }, admin_user="admin")

    assert otx_collector.is_configured() is True
    assert abuse_collector.is_configured() is True
    assert vt_collector.is_configured() is True

    # Delete OTX key via endpoint
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        del_resp = await client.delete("/api/v1/settings/keys/otx", headers=admin_auth_headers)
        assert del_resp.status_code == 200

    # Verify OTX is cleared across enrichment and scheduler
    assert otx_collector.api_key is None
    assert otx_collector.is_configured() is False
    assert cti_scheduler.otx.api_key is None
    assert cti_scheduler.otx.is_configured() is False

    # Verify other collectors remain intact
    assert abuse_collector.api_key == "abuse_del_test_key"
    assert abuse_collector.is_configured() is True
    assert vt_collector.api_key == "vt_del_test_key"
    assert vt_collector.is_configured() is True

    assert cti_scheduler.abuseipdb.api_key == "abuse_del_test_key"
    assert cti_scheduler.virustotal.api_key == "vt_del_test_key"


@pytest.mark.asyncio
async def test_vault_restart_persistence_restores_all_collectors(isolated_vault):
    """Verifies that vault restart restores keys to all collectors across enrichment and scheduler."""
    # Write keys into vault
    await cti_vault.update_keys({
        "otx_key": "persisted_otx_key",
        "abuseipdb_key": "persisted_abuse_key",
        "virustotal_key": "persisted_vt_key"
    }, admin_user="admin")

    # Simulate restart by wiping in-memory state
    settings.OTX_API_KEY = ""
    settings.ABUSEIPDB_API_KEY = ""
    settings.VIRUSTOTAL_API_KEY = ""
    cti_registry.apply_keys(None, None, None)

    assert otx_collector.is_configured() is False
    assert abuse_collector.is_configured() is False
    assert vt_collector.is_configured() is False
    assert cti_scheduler.otx.is_configured() is False

    # Call startup routine
    await cti_vault.load_and_apply_keys()

    # Verify all collectors have been restored
    assert otx_collector.api_key == "persisted_otx_key"
    assert otx_collector.is_configured() is True
    assert abuse_collector.api_key == "persisted_abuse_key"
    assert abuse_collector.is_configured() is True
    assert vt_collector.api_key == "persisted_vt_key"
    assert vt_collector.is_configured() is True

    assert cti_scheduler.otx.api_key == "persisted_otx_key"
    assert cti_scheduler.abuseipdb.api_key == "persisted_abuse_key"
    assert cti_scheduler.virustotal.api_key == "persisted_vt_key"


@pytest.mark.asyncio
async def test_vault_urlhaus_auth_key_support(isolated_vault):
    """Verifies that the encrypted vault stores, hot-applies, masks, and deletes urlhaus_auth_key."""
    # 1. Update vault with dummy URLhaus Auth-Key
    res = await cti_vault.update_keys({
        "urlhaus_auth_key": "dummy_urlhaus_auth_key_99999"
    }, admin_user="admin")

    assert "urlhaus" in res
    assert res["urlhaus"] != "dummy_urlhaus_auth_key_99999"  # Masked
    assert res["urlhaus"].startswith("dum")

    # 2. Check hot-apply to registry and settings
    assert settings.URLHAUS_AUTH_KEY == "dummy_urlhaus_auth_key_99999"
    assert cti_registry.urlhaus.is_configured() is True
    assert cti_registry.urlhaus.api_key == "dummy_urlhaus_auth_key_99999"
    assert cti_registry.urlhaus.supports_bulk_feed is True
    assert cti_registry.urlhaus.role == "bulk_feed"

    # 3. Check get_configured_status includes URLhaus
    status = await cti_vault.get_configured_status()
    assert "URLhaus" in status
    assert status["URLhaus"] == res["urlhaus"]

    # 4. Delete key and verify rollback
    del_res = await cti_vault.delete_key("urlhaus", admin_user="admin")
    assert del_res["urlhaus"] in ("Not Configured", "", None)
    assert cti_registry.urlhaus.is_configured() is False
    assert cti_registry.urlhaus.supports_bulk_feed is False
    assert cti_registry.urlhaus.role == "curated_fallback"
