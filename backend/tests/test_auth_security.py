import pytest
import httpx
from app.main import app
from app.config import Settings, settings
from app.utils.security import create_access_token, decode_access_token, verify_password, get_password_hash

def test_password_hashing_and_verification():
    pwd = "SecretSOCPassword!2026"
    hashed = get_password_hash(pwd)
    assert hashed != pwd
    assert verify_password(pwd, hashed) is True
    assert verify_password("WrongPassword", hashed) is False

def test_jwt_token_creation_and_expiration():
    token = create_access_token("analyst_bob")
    assert token is not None
    username = decode_access_token(token)
    assert username == "analyst_bob"

def test_invalid_jwt_token():
    assert decode_access_token("invalid.jwt.token") is None

def test_production_secret_key_enforcement():
    # 1. Missing or default SECRET_KEY in production must raise ValueError
    with pytest.raises(ValueError, match="Production configuration error"):
        Settings(ENVIRONMENT="production", SECRET_KEY="threatlens-dev-secret-key-mca-vtu-2026")

    with pytest.raises(ValueError, match="Production configuration error"):
        Settings(ENVIRONMENT="production", SECRET_KEY="")

    # 2. Short SECRET_KEY in production must raise ValueError
    with pytest.raises(ValueError, match="at least 32 characters long"):
        Settings(ENVIRONMENT="production", SECRET_KEY="short-secret-key-12345")

    # 3. Valid production configuration succeeds
    prod_settings = Settings(ENVIRONMENT="production", SECRET_KEY="super-secure-production-key-for-threatlens-2026-vtu")
    assert prod_settings.ENVIRONMENT == "production"
    assert len(prod_settings.SECRET_KEY) >= 32

@pytest.mark.asyncio
async def test_auth_login_endpoint():
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Test valid login
        resp = await client.post(
            "/api/v1/auth/login",
            data={"username": "analyst", "password": "threatlens2026"},
            headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
        assert resp.status_code == 200
        data = resp.json()
        assert "access_token" in data
        assert data["user"]["username"] == "analyst"

        # Test invalid password
        resp_invalid = await client.post(
            "/api/v1/auth/login",
            data={"username": "analyst", "password": "wrong_password"},
            headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
        assert resp_invalid.status_code == 401

@pytest.mark.asyncio
async def test_demo_presets_restricted_by_environment(monkeypatch):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # In development, demo presets are accessible
        monkeypatch.setattr(settings, "ENVIRONMENT", "development")
        resp_dev = await client.get("/api/v1/auth/demo-presets")
        assert resp_dev.status_code == 200
        data = resp_dev.json()
        assert data["enabled"] is True
        assert data["analyst"]["username"] == "analyst"

        # In production, demo presets return 404 Not Found
        monkeypatch.setattr(settings, "ENVIRONMENT", "production")
        resp_prod = await client.get("/api/v1/auth/demo-presets")
        assert resp_prod.status_code == 404

        # Reset back to development
        monkeypatch.setattr(settings, "ENVIRONMENT", "development")


def test_production_and_non_dev_environment_config_hardening():
    valid_prod_key = "super-secure-production-key-for-threatlens-2026-vtu"

    # 1. Production does NOT require DEFAULT_ANALYST_PASSWORD or DEFAULT_ADMIN_PASSWORD
    prod_ok = Settings(ENVIRONMENT="  Production  ", SECRET_KEY=valid_prod_key)
    assert prod_ok.ENVIRONMENT == "production"
    assert prod_ok.DEFAULT_ANALYST_PASSWORD is None
    assert prod_ok.DEFAULT_ADMIN_PASSWORD is None

    # Empty strings are treated as unset and cleared to None
    prod_empty = Settings(
        ENVIRONMENT="production",
        SECRET_KEY=valid_prod_key,
        DEFAULT_ANALYST_PASSWORD="",
        DEFAULT_ADMIN_PASSWORD="",
    )
    assert prod_empty.DEFAULT_ANALYST_PASSWORD is None
    assert prod_empty.DEFAULT_ADMIN_PASSWORD is None

    # 2. Production rejects whitespace-only or padded-short SECRET_KEY
    with pytest.raises(ValueError, match="Production configuration error"):
        Settings(ENVIRONMENT="production", SECRET_KEY=" " * 40)

    with pytest.raises(ValueError, match="at least 32 characters long"):
        Settings(ENVIRONMENT="production", SECRET_KEY="   short-key   ")

    # 3. Production rejects any non-empty DEFAULT_ANALYST_PASSWORD or DEFAULT_ADMIN_PASSWORD
    with pytest.raises(ValueError, match="DEFAULT_ANALYST_PASSWORD"):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY=valid_prod_key,
            DEFAULT_ANALYST_PASSWORD="threatlens2026",
        )

    with pytest.raises(ValueError, match="DEFAULT_ADMIN_PASSWORD"):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY=valid_prod_key,
            DEFAULT_ADMIN_PASSWORD="threatlensAdmin2026",
        )

    with pytest.raises(ValueError, match="DEFAULT_ANALYST_PASSWORD"):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY=valid_prod_key,
            DEFAULT_ANALYST_PASSWORD="CustomNonEmptyPassword!123",
        )

    with pytest.raises(ValueError, match="DEFAULT_ADMIN_PASSWORD"):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY=valid_prod_key,
            DEFAULT_ADMIN_PASSWORD="   ",
        )

    # 4. Staging and unknown/blank environments must not receive dev defaults and require strong SECRET_KEY
    for non_dev_env in ("staging", "qa", "unknown_env", "", "   "):
        with pytest.raises(ValueError, match="SECRET_KEY"):
            Settings(ENVIRONMENT=non_dev_env)

        with pytest.raises(ValueError, match="SECRET_KEY"):
            Settings(ENVIRONMENT=non_dev_env, SECRET_KEY="threatlens-dev-secret-key-mca-vtu-2026")

        with pytest.raises(ValueError, match="SECRET_KEY"):
            Settings(ENVIRONMENT=non_dev_env, SECRET_KEY=" " * 40)

        with pytest.raises(ValueError, match="DEFAULT_ANALYST_PASSWORD"):
            Settings(
                ENVIRONMENT=non_dev_env,
                SECRET_KEY=valid_prod_key,
                DEFAULT_ANALYST_PASSWORD="threatlens2026",
            )

    staging_ok = Settings(ENVIRONMENT=" Staging ", SECRET_KEY=valid_prod_key)
    assert staging_ok.ENVIRONMENT == "staging"
    assert staging_ok.DEFAULT_ANALYST_PASSWORD is None
    assert staging_ok.DEFAULT_ADMIN_PASSWORD is None

    # 5. Only development receives dev defaults and normalizes mixed case/whitespace
    dev_norm = Settings(ENVIRONMENT="  Development  ")
    assert dev_norm.ENVIRONMENT == "development"
    assert dev_norm.SECRET_KEY == "threatlens-dev-secret-key-mca-vtu-2026"
    assert dev_norm.DEFAULT_ANALYST_PASSWORD == "threatlens2026"
    assert dev_norm.DEFAULT_ADMIN_PASSWORD == "threatlensAdmin2026"


@pytest.mark.asyncio
async def test_environment_normalization_and_no_autoseed_outside_development(monkeypatch):
    from app.api.auth import get_default_analyst, get_default_admin
    from app.database import get_collection

    users_col = get_collection("users")
    await users_col.delete_many({})

    # Pre-provisioned production user works without DEFAULT_*_PASSWORD
    await users_col.insert_one({
        "username": "prod_operator",
        "email": "operator@threatlens.soc",
        "role": "analyst",
        "hashed_password": get_password_hash("ProdOperatorPass!2026"),
        "is_active": True,
        "token_version": 1,
    })

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # 1. Mixed-case/whitespace non-development environments block demo-presets, factories, and auto-seeding
        for non_dev_env in ("production", "  PRODUCTION ", "staging", "unknown"):
            monkeypatch.setattr(settings, "ENVIRONMENT", non_dev_env)
            monkeypatch.setattr(settings, "DEFAULT_ANALYST_PASSWORD", "threatlens2026")
            monkeypatch.setattr(settings, "DEFAULT_ADMIN_PASSWORD", "threatlensAdmin2026")

            assert get_default_analyst() is None
            assert get_default_admin() is None
            assert (await client.get("/api/v1/auth/demo-presets")).status_code == 404

            r_analyst_seed = await client.post(
                "/api/v1/auth/login",
                data={"username": "analyst", "password": "threatlens2026"},
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            assert r_analyst_seed.status_code == 401
            assert await users_col.find_one({"username": "analyst"}) is None

            r_admin_seed = await client.post(
                "/api/v1/auth/login",
                data={"username": "admin", "password": "threatlensAdmin2026"},
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            assert r_admin_seed.status_code == 401
            assert await users_col.find_one({"username": "admin"}) is None

            # Provisioned user still authenticates cleanly in production without default passwords
            monkeypatch.setattr(settings, "DEFAULT_ANALYST_PASSWORD", None)
            monkeypatch.setattr(settings, "DEFAULT_ADMIN_PASSWORD", None)
            r_prod_user = await client.post(
                "/api/v1/auth/login",
                data={"username": "prod_operator", "password": "ProdOperatorPass!2026"},
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            assert r_prod_user.status_code == 200
            assert r_prod_user.json()["user"]["username"] == "prod_operator"

        # 2. Mixed-case/whitespace development preserves demo presets and auto-seeding
        monkeypatch.setattr(settings, "ENVIRONMENT", " Development ")
        monkeypatch.setattr(settings, "DEFAULT_ANALYST_PASSWORD", "threatlens2026")
        monkeypatch.setattr(settings, "DEFAULT_ADMIN_PASSWORD", "threatlensAdmin2026")

        assert get_default_analyst() is not None
        assert get_default_admin() is not None
        assert (await client.get("/api/v1/auth/demo-presets")).status_code == 200

        r_dev_admin = await client.post(
            "/api/v1/auth/login",
            data={"username": "admin", "password": "threatlensAdmin2026"},
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert r_dev_admin.status_code == 200
        assert r_dev_admin.json()["user"]["username"] == "admin"
        assert await users_col.find_one({"username": "admin"}) is not None

@pytest.mark.asyncio
async def test_protected_endpoints_require_authentication():
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Missing token on /auth/me returns 401
        r_me = await client.get("/api/v1/auth/me")
        assert r_me.status_code == 401

        # Missing token on protected feature route returns 401
        r_iocs = await client.get("/api/v1/iocs")
        assert r_iocs.status_code == 401

        # Invalid token returns 401
        r_bad = await client.get("/api/v1/auth/me", headers={"Authorization": "Bearer bad.token.here"})
        assert r_bad.status_code == 401

        # Unknown user token returns 401 (no synthetic user)
        unknown_token = create_access_token("nonexistent_user_xyz")
        r_unknown = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {unknown_token}"})
        assert r_unknown.status_code == 401

@pytest.mark.asyncio
async def test_rbac_admin_vs_analyst(tmp_path, monkeypatch):
    import os
    test_vault_dir = str(tmp_path / "vault")
    os.makedirs(test_vault_dir, exist_ok=True)
    monkeypatch.setattr(settings, "THREATLENS_VAULT_DIR", test_vault_dir)

    from app.database import get_collection
    users_col = get_collection("users")
    # Seed admin and analyst
    await users_col.insert_one({
        "username": "admin_test",
        "hashed_password": get_password_hash("adminPass123"),
        "role": "admin",
        "is_active": True
    })
    await users_col.insert_one({
        "username": "analyst_test",
        "hashed_password": get_password_hash("analystPass123"),
        "role": "analyst",
        "is_active": True
    })

    admin_token = create_access_token("admin_test")
    analyst_token = create_access_token("analyst_test")

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Analyst cannot update API keys (forbidden 403)
        r_analyst = await client.post(
            "/api/v1/settings/keys",
            json={"otx_key": "test_key"},
            headers={"Authorization": f"Bearer {analyst_token}"}
        )
        assert r_analyst.status_code == 403

        # Admin can update API keys (success 200)
        r_admin = await client.post(
            "/api/v1/settings/keys",
            json={"otx_key": "test_key"},
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert r_admin.status_code == 200


@pytest.mark.asyncio
async def test_logout_security_workflow_analyst_and_admin():
    """Verifies that POST /api/v1/auth/logout revokes active sessions via token_version increment."""
    from app.database import get_collection
    users_col = get_collection("users")

    # 1. Seed test analyst and admin accounts
    analyst_pass = "AnalystSecretPass2026!"
    admin_pass = "AdminSecretPass2026!"
    await users_col.insert_one({
        "username": "logout_analyst",
        "email": "analyst_logout@threatlens.soc",
        "hashed_password": get_password_hash(analyst_pass),
        "role": "analyst",
        "is_active": True,
        "token_version": 1
    })
    await users_col.insert_one({
        "username": "logout_admin",
        "email": "admin_logout@threatlens.soc",
        "hashed_password": get_password_hash(admin_pass),
        "role": "admin",
        "is_active": True,
        "token_version": 1
    })

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # --- TEST ANALYST LOGOUT ---
        # Login to obtain pre-logout JWT
        r_login = await client.post(
            "/api/v1/auth/login",
            data={"username": "logout_analyst", "password": analyst_pass},
            headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
        assert r_login.status_code == 200
        analyst_jwt_old = r_login.json()["access_token"]

        # Verify old token works before logout
        r_me_before = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {analyst_jwt_old}"})
        assert r_me_before.status_code == 200
        assert r_me_before.json()["username"] == "logout_analyst"

        # Logout via POST /api/v1/auth/logout
        r_logout = await client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {analyst_jwt_old}"})
        assert r_logout.status_code == 200
        assert r_logout.json()["status"] == "success"

        # Verify old JWT is REJECTED with 401 after logout
        r_me_after = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {analyst_jwt_old}"})
        assert r_me_after.status_code == 401
        assert "session expired" in r_me_after.json()["detail"].lower() or "password was recently changed" in r_me_after.json()["detail"].lower()

        # Login again to obtain fresh JWT
        r_relogin = await client.post(
            "/api/v1/auth/login",
            data={"username": "logout_analyst", "password": analyst_pass},
            headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
        assert r_relogin.status_code == 200
        analyst_jwt_new = r_relogin.json()["access_token"]
        assert analyst_jwt_new != analyst_jwt_old

        # Verify fresh JWT works
        r_me_new = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {analyst_jwt_new}"})
        assert r_me_new.status_code == 200
        assert r_me_new.json()["username"] == "logout_analyst"

        # --- TEST ADMIN LOGOUT ---
        r_admin_login = await client.post(
            "/api/v1/auth/login",
            data={"username": "logout_admin", "password": admin_pass},
            headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
        assert r_admin_login.status_code == 200
        admin_jwt_old = r_admin_login.json()["access_token"]

        # Admin logout succeeds
        r_admin_logout = await client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {admin_jwt_old}"})
        assert r_admin_logout.status_code == 200
        assert r_admin_logout.json()["status"] == "success"

        # Pre-logout admin token rejected with 401
        r_admin_me_after = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {admin_jwt_old}"})
        assert r_admin_me_after.status_code == 401


@pytest.mark.asyncio
async def test_logout_unauthenticated_rejected():
    """Verifies that unauthenticated or malformed logout requests are rejected with 401."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Missing token
        r_missing = await client.post("/api/v1/auth/logout")
        assert r_missing.status_code == 401

        # Invalid token
        r_invalid = await client.post("/api/v1/auth/logout", headers={"Authorization": "Bearer fake_token_xyz"})
        assert r_invalid.status_code == 401


@pytest.mark.asyncio
async def test_rbac_matrix_admin_analyst_viewer():
    """Verifies RBAC enforcement across admin, analyst, and viewer roles."""
    from app.database import get_collection
    users_col = get_collection("users")
    role_headers = {}
    for uname, role_name in [
        ("rbac_admin", "admin"),
        ("rbac_analyst", "analyst"),
        ("rbac_viewer", "viewer"),
    ]:
        await users_col.update_one(
            {"username": uname},
            {"$set": {
                "username": uname,
                "email": f"{uname}@threatlens.soc",
                "role": role_name,
                "hashed_password": get_password_hash("StrongRbacPass!99"),
                "is_active": True,
                "token_version": 1,
            }},
            upsert=True
        )
        tok = create_access_token(uname, token_version=1)
        role_headers[role_name] = {"Authorization": f"Bearer {tok}"}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # 1. Viewer: allowed on read endpoints
        for get_path in [
            "/api/v1/telemetry/logs",
            "/api/v1/telemetry/anomalies",
            "/api/v1/telemetry/live-sensor/status",
            "/api/v1/scoring/weights",
        ]:
            r_read = await client.get(get_path, headers=role_headers["viewer"])
            assert r_read.status_code == 200, f"Viewer blocked on {get_path}: {r_read.text}"

        # 2. Viewer: forbidden (403) on analyst mutating/compute and admin endpoints
        viewer_forbidden_posts = [
            ("/api/v1/iocs/enrich", {"value": "194.26.29.112"}),
            ("/api/v1/iocs/sync", None),
            ("/api/v1/correlation/analyze", None),
            ("/api/v1/telemetry/ingest", {"src_ip": "10.0.0.1", "dst_ip": "8.8.8.8"}),
            ("/api/v1/telemetry/batch", {"events": [{"src_ip": "10.0.0.1", "dst_ip": "8.8.8.8"}]}),
            ("/api/v1/telemetry/simulate", {"count": 5}),
            ("/api/v1/telemetry/import-suricata", {"use_sample": True}),
            ("/api/v1/telemetry/live-sensor/simulate-c2-hit", {}),
            ("/api/v1/telemetry/ai-detector/evaluate", {"src_ip": "10.0.0.1", "dst_ip": "8.8.8.8"}),
            ("/api/v1/settings/reset-demo", None),
        ]
        for path, body in viewer_forbidden_posts:
            r_v = await client.post(path, json=body, headers=role_headers["viewer"])
            assert r_v.status_code == 403, f"Expected 403 for viewer on {path}, got {r_v.status_code}"

        assert (await client.get("/api/v1/users", headers=role_headers["viewer"])).status_code == 403

        # 3. Analyst: allowed on analyst write/compute endpoints, forbidden on admin endpoints
        r_ingest = await client.post(
            "/api/v1/telemetry/ingest",
            json={"src_ip": "10.9.9.1", "dst_ip": "8.8.8.8"},
            headers=role_headers["analyst"],
        )
        assert r_ingest.status_code == 200
        r_eval = await client.post(
            "/api/v1/telemetry/ai-detector/evaluate",
            json={"src_ip": "10.9.9.2", "dst_ip": "8.8.4.4", "dst_port": 443, "protocol": "TCP"},
            headers=role_headers["analyst"],
        )
        assert r_eval.status_code == 200
        assert (await client.get("/api/v1/users", headers=role_headers["analyst"])).status_code == 403
        assert (await client.post("/api/v1/telemetry/live-sensor/start", headers=role_headers["analyst"])).status_code == 403

        # 4. Admin: allowed on /users and can create a viewer account
        assert (await client.get("/api/v1/users", headers=role_headers["admin"])).status_code == 200
        r_create_viewer = await client.post(
            "/api/v1/users",
            json={
                "username": "viewer_audit_user",
                "email": "viewer_audit@threatlens.soc",
                "password": "ViewerStrongPass!99",
                "role": "viewer",
            },
            headers=role_headers["admin"],
        )
        assert r_create_viewer.status_code == 201
        assert r_create_viewer.json()["role"] == "viewer"


@pytest.mark.asyncio
async def test_viewer_get_endpoints_do_not_autoseed_empty_collections():
    """Read-only viewer GET calls must not auto-seed IOC, telemetry, or correlation collections."""
    from app.database import get_collection

    users_col = get_collection("users")
    await users_col.update_one(
        {"username": "readonly_viewer"},
        {"$set": {
            "username": "readonly_viewer",
            "email": "readonly_viewer@threatlens.soc",
            "role": "viewer",
            "hashed_password": get_password_hash("ViewerStrongPass!99"),
            "is_active": True,
            "token_version": 1,
        }},
        upsert=True
    )
    viewer_headers = {"Authorization": f"Bearer {create_access_token('readonly_viewer', token_version=1)}"}

    for cname in ("iocs", "telemetry", "correlations"):
        await get_collection(cname).delete_many({})

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        assert (await client.get("/api/v1/iocs", headers=viewer_headers)).status_code == 200
        assert (await client.get("/api/v1/iocs/summary", headers=viewer_headers)).status_code == 200
        assert (await client.get("/api/v1/telemetry/logs", headers=viewer_headers)).status_code == 200
        assert (await client.get("/api/v1/correlation/events", headers=viewer_headers)).status_code == 200

    for cname in ("iocs", "telemetry", "correlations"):
        assert await get_collection(cname).count_documents({}) == 0
