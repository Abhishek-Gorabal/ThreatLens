import pytest
import httpx
from datetime import datetime, timedelta
from jose import jwt
from app.main import app
from app.config import settings
from app.utils.security import create_access_token, get_password_hash, decode_token_payload
from app.database import get_collection

@pytest.mark.asyncio
async def test_password_change_security_workflow():
    users_col = get_collection("users")
    await users_col.delete_many({})

    # Seed an active analyst user
    initial_password = "OldSecurePassword123!"
    await users_col.insert_one({
        "username": "analyst_alice",
        "email": "alice@threatlens.soc",
        "hashed_password": get_password_hash(initial_password),
        "role": "analyst",
        "is_active": True
    })

    old_token = create_access_token("analyst_alice")

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # 1. Unauthenticated request is rejected with 401
        res_unauth = await client.post(
            "/api/v1/auth/change-password",
            json={"current_password": initial_password, "new_password": "NewValidPassword2026!"}
        )
        assert res_unauth.status_code == 401

        # 2. Incorrect current password is rejected with 400
        res_wrong_cur = await client.post(
            "/api/v1/auth/change-password",
            json={"current_password": "WrongOldPassword999!", "new_password": "NewValidPassword2026!"},
            headers={"Authorization": f"Bearer {old_token}"}
        )
        assert res_wrong_cur.status_code == 400
        assert "Current password verification failed" in res_wrong_cur.json()["detail"]

        # 3. Weak new password (< 8 chars) is rejected with 422
        res_weak = await client.post(
            "/api/v1/auth/change-password",
            json={"current_password": initial_password, "new_password": "short"},
            headers={"Authorization": f"Bearer {old_token}"}
        )
        assert res_weak.status_code == 422

        # 4. Weak new password (no digits or symbols) is rejected with 422
        res_no_digits = await client.post(
            "/api/v1/auth/change-password",
            json={"current_password": initial_password, "new_password": "allletterspassword"},
            headers={"Authorization": f"Bearer {old_token}"}
        )
        assert res_no_digits.status_code == 422

        # 5. New password identical to old password is rejected with 400
        res_identical = await client.post(
            "/api/v1/auth/change-password",
            json={"current_password": initial_password, "new_password": initial_password},
            headers={"Authorization": f"Bearer {old_token}"}
        )
        assert res_identical.status_code == 400
        assert "cannot be identical" in res_identical.json()["detail"]

        # 6. Successful password change
        new_password = "BrandNewSecretPassword2026!"
        res_success = await client.post(
            "/api/v1/auth/change-password",
            json={"current_password": initial_password, "new_password": new_password},
            headers={"Authorization": f"Bearer {old_token}"}
        )
        assert res_success.status_code == 200
        body = res_success.json()
        assert body["status"] == "success"
        # Ensure password hashes are never exposed
        assert "hashed_password" not in body
        assert "password" not in body

        # 7. Old password no longer works for authentication
        res_login_old = await client.post(
            "/api/v1/auth/login",
            data={"username": "analyst_alice", "password": initial_password},
            headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
        assert res_login_old.status_code == 401

        # 8. New password works for authentication
        res_login_new = await client.post(
            "/api/v1/auth/login",
            data={"username": "analyst_alice", "password": new_password},
            headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
        assert res_login_new.status_code == 200
        new_token_data = res_login_new.json()
        assert "access_token" in new_token_data
        new_token = new_token_data["access_token"]

        # 9. Session Invalidation: The OLD token issued before the password change is rejected with 401
        res_old_token_use = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {old_token}"}
        )
        assert res_old_token_use.status_code == 401
        assert "Password was recently changed" in res_old_token_use.json()["detail"]

        # 10. The NEW token works cleanly on protected endpoints
        res_new_token_use = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {new_token}"}
        )
        assert res_new_token_use.status_code == 200
        assert res_new_token_use.json()["username"] == "analyst_alice"

@pytest.mark.asyncio
async def test_inactive_user_cannot_change_password():
    users_col = get_collection("users")
    await users_col.delete_many({})

    # Seed a deactivated user
    await users_col.insert_one({
        "username": "inactive_bob",
        "email": "bob_inactive@threatlens.soc",
        "hashed_password": get_password_hash("BobPassword123!"),
        "role": "analyst",
        "is_active": False
    })

    token = create_access_token("inactive_bob")

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Inactive user token is rejected with 403 Forbidden
        res = await client.post(
            "/api/v1/auth/change-password",
            json={"current_password": "BobPassword123!", "new_password": "NewBobPassword2026!"},
            headers={"Authorization": f"Bearer {token}"}
        )
        assert res.status_code == 403
        assert "deactivated" in res.json()["detail"]

@pytest.mark.asyncio
async def test_jwt_token_version_validation_and_rejection():
    users_col = get_collection("users")
    await users_col.delete_many({})

    # 1. Seed a legacy user WITHOUT explicit token_version in document
    await users_col.insert_one({
        "username": "legacy_user",
        "email": "legacy@threatlens.soc",
        "hashed_password": get_password_hash("LegacyPass123!"),
        "role": "analyst",
        "is_active": True
    })

    # Token issued defaults to integer version 1
    valid_token = create_access_token("legacy_user")
    payload = decode_token_payload(valid_token)
    assert payload is not None
    assert payload.get("ver") == 1
    assert isinstance(payload.get("ver"), int)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Legacy user without token_version in DB authenticates successfully with default version 1
        res_valid = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {valid_token}"}
        )
        assert res_valid.status_code == 200
        assert res_valid.json()["username"] == "legacy_user"

        # 2. Reject token missing 'ver' claim (fail-closed)
        exp = datetime.utcnow() + timedelta(minutes=15)
        raw_missing_ver = jwt.encode(
            {"sub": "legacy_user", "exp": exp, "iat": int(datetime.utcnow().timestamp())},
            settings.SECRET_KEY,
            algorithm=settings.ALGORITHM
        )
        res_missing = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {raw_missing_ver}"}
        )
        assert res_missing.status_code == 401
        assert "missing or malformed token version claim" in res_missing.json()["detail"]

        # 3. Reject token with malformed 'ver' claim (string instead of int)
        raw_str_ver = jwt.encode(
            {"sub": "legacy_user", "exp": exp, "ver": "1"},
            settings.SECRET_KEY,
            algorithm=settings.ALGORITHM
        )
        res_str = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {raw_str_ver}"}
        )
        assert res_str.status_code == 401
        assert "missing or malformed token version claim" in res_str.json()["detail"]

        # 4. Reject token with boolean 'ver' claim
        raw_bool_ver = jwt.encode(
            {"sub": "legacy_user", "exp": exp, "ver": True},
            settings.SECRET_KEY,
            algorithm=settings.ALGORITHM
        )
        res_bool = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {raw_bool_ver}"}
        )
        assert res_bool.status_code == 401
        assert "missing or malformed token version claim" in res_bool.json()["detail"]

        # 5. Reject token with mismatched version claim
        raw_mismatch_ver = jwt.encode(
            {"sub": "legacy_user", "exp": exp, "ver": 99},
            settings.SECRET_KEY,
            algorithm=settings.ALGORITHM
        )
        res_mismatch = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {raw_mismatch_ver}"}
        )
        assert res_mismatch.status_code == 401
        assert "Active session invalidated" in res_mismatch.json()["detail"]

@pytest.mark.asyncio
async def test_concurrent_password_change_conflict_409(monkeypatch):
    from app.api import auth as auth_module
    users_col = get_collection("users")
    await users_col.delete_many({})

    pwd = "OriginalPassword123!"
    await users_col.insert_one({
        "username": "concurrency_user",
        "email": "concurrency@threatlens.soc",
        "hashed_password": get_password_hash(pwd),
        "role": "analyst",
        "is_active": True,
        "token_version": 1
    })

    token = create_access_token("concurrency_user", token_version=1)

    # Intercept password hashing inside change_password to simulate a concurrent request
    # advancing token_version in storage right after user_doc was read but before update_one executes
    original_hasher = auth_module.get_password_hash
    def conflicting_hasher(plain_pwd):
        for item in getattr(users_col, "data", []):
            if item.get("username") == "concurrency_user":
                item["token_version"] = 2
        return original_hasher(plain_pwd)

    monkeypatch.setattr(auth_module, "get_password_hash", conflicting_hasher)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        res = await client.post(
            "/api/v1/auth/change-password",
            json={"current_password": pwd, "new_password": "NewConcurrentPassword123!"},
            headers={"Authorization": f"Bearer {token}"}
        )
        assert res.status_code == 409
        assert "Concurrent modification conflict" in res.json()["detail"]
