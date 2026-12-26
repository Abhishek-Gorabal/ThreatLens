import pytest
import httpx
from app.main import app
from app.utils.security import create_access_token, get_password_hash
from app.database import get_collection

@pytest.mark.asyncio
async def test_user_management_auth_and_rbac():
    users_col = get_collection("users")
    await users_col.delete_many({})

    # Seed an admin and an analyst
    await users_col.insert_one({
        "username": "root_admin",
        "email": "root@threatlens.soc",
        "hashed_password": get_password_hash("AdminPass123!"),
        "role": "admin",
        "is_active": True
    })
    await users_col.insert_one({
        "username": "analyst_bob",
        "email": "bob@threatlens.soc",
        "hashed_password": get_password_hash("BobPassword123!"),
        "role": "analyst",
        "is_active": True
    })

    admin_token = create_access_token("root_admin")
    analyst_token = create_access_token("analyst_bob")

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # 1. Unauthenticated access returns 401
        res_unauth = await client.get("/api/v1/users")
        assert res_unauth.status_code == 401

        # 2. Analyst access returns 403 Forbidden
        res_analyst = await client.get(
            "/api/v1/users",
            headers={"Authorization": f"Bearer {analyst_token}"}
        )
        assert res_analyst.status_code == 403

        # 3. Admin can list users
        res_admin = await client.get(
            "/api/v1/users",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert res_admin.status_code == 200
        users_list = res_admin.json()
        assert len(users_list) == 2

        # 4. Password hashes are NEVER exposed in response
        for u in users_list:
            assert "hashed_password" not in u
            assert "password" not in u

@pytest.mark.asyncio
async def test_admin_create_user_and_validation():
    users_col = get_collection("users")
    await users_col.delete_many({})

    await users_col.insert_one({
        "username": "super_admin",
        "email": "super@threatlens.soc",
        "hashed_password": get_password_hash("AdminSuperPass1!"),
        "role": "admin",
        "is_active": True
    })

    admin_token = create_access_token("super_admin")

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # 1. Admin creates a new Analyst account
        new_user_payload = {
            "username": "charlie_analyst",
            "email": "charlie@threatlens.soc",
            "password": "SecurePassword123!",
            "role": "analyst"
        }
        res_create = await client.post(
            "/api/v1/users",
            json=new_user_payload,
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert res_create.status_code == 201
        created = res_create.json()
        assert created["username"] == "charlie_analyst"
        assert created["email"] == "charlie@threatlens.soc"
        assert created["role"] == "analyst"
        assert created["is_active"] is True
        assert "password" not in created
        assert "hashed_password" not in created

        # Verify password in DB is properly hashed with bcrypt
        db_doc = await users_col.find_one({"username": "charlie_analyst"})
        assert db_doc is not None
        assert db_doc["hashed_password"].startswith("$2b$")
        assert db_doc["hashed_password"] != "SecurePassword123!"

        # 2. Reject duplicate username
        dup_username_payload = {
            "username": "Charlie_Analyst",  # case-insensitive duplicate
            "email": "another_email@threatlens.soc",
            "password": "Password123!",
            "role": "analyst"
        }
        res_dup_u = await client.post(
            "/api/v1/users",
            json=dup_username_payload,
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert res_dup_u.status_code == 409

        # 3. Reject duplicate email
        dup_email_payload = {
            "username": "unique_username_99",
            "email": "CHARLIE@threatlens.soc",  # case-insensitive duplicate
            "password": "Password123!",
            "role": "analyst"
        }
        res_dup_e = await client.post(
            "/api/v1/users",
            json=dup_email_payload,
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert res_dup_e.status_code == 409

        # 4. Reject weak password (< 8 chars)
        weak_pwd_payload = {
            "username": "weak_user",
            "email": "weak@threatlens.soc",
            "password": "short",
            "role": "analyst"
        }
        res_weak = await client.post(
            "/api/v1/users",
            json=weak_pwd_payload,
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert res_weak.status_code == 422

        # 5. Newly created Analyst can authenticate successfully
        res_login = await client.post(
            "/api/v1/auth/login",
            data={"username": "charlie_analyst", "password": "SecurePassword123!"},
            headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
        assert res_login.status_code == 200
        token_data = res_login.json()
        assert "access_token" in token_data
        assert token_data["user"]["username"] == "charlie_analyst"

@pytest.mark.asyncio
async def test_last_active_admin_protection_and_deactivation():
    users_col = get_collection("users")
    await users_col.delete_many({})

    # Seed exactly ONE admin and ONE analyst
    await users_col.insert_one({
        "username": "sole_admin",
        "email": "sole@threatlens.soc",
        "hashed_password": get_password_hash("AdminPass123!"),
        "role": "admin",
        "is_active": True
    })
    await users_col.insert_one({
        "username": "target_analyst",
        "email": "target@threatlens.soc",
        "hashed_password": get_password_hash("AnalystPass123!"),
        "role": "analyst",
        "is_active": True
    })

    admin_token = create_access_token("sole_admin")

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # 1. Attempt to deactivate the sole remaining admin -> MUST FAIL (400)
        res_deact_admin = await client.patch(
            "/api/v1/users/sole_admin/status",
            json={"is_active": False},
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert res_deact_admin.status_code == 400
        assert "Cannot deactivate or demote the last remaining active Administrator" in res_deact_admin.json()["detail"]

        # 2. Attempt to demote the sole remaining admin to analyst -> MUST FAIL (400)
        res_demote_admin = await client.patch(
            "/api/v1/users/sole_admin/status",
            json={"role": "analyst"},
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert res_demote_admin.status_code == 400

        # 3. Attempt to delete the sole remaining admin -> MUST FAIL (400)
        res_del_admin = await client.delete(
            "/api/v1/users/sole_admin",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert res_del_admin.status_code == 400

        # 4. Issue a valid token for target_analyst while active
        pre_deact_token = create_access_token("target_analyst", token_version=1)
        res_pre_me = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {pre_deact_token}"}
        )
        assert res_pre_me.status_code == 200

        # 5. Admin deactivates the analyst account (must increment token_version)
        res_deact_analyst = await client.patch(
            "/api/v1/users/target_analyst/status",
            json={"is_active": False},
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert res_deact_analyst.status_code == 200
        assert res_deact_analyst.json()["is_active"] is False

        # 6. Inactive analyst cannot log in -> returns 403 Forbidden
        res_login_inactive = await client.post(
            "/api/v1/auth/login",
            data={"username": "target_analyst", "password": "AnalystPass123!"},
            headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
        assert res_login_inactive.status_code == 403
        assert "User account has been deactivated" in res_login_inactive.json()["detail"]

        # 7. Token for inactive user is rejected on protected endpoints -> 403 Forbidden
        res_protected = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {pre_deact_token}"}
        )
        assert res_protected.status_code == 403
        assert "User account has been deactivated" in res_protected.json()["detail"]

        # 8. Admin reactivates the analyst account
        res_reactivate = await client.patch(
            "/api/v1/users/target_analyst/status",
            json={"is_active": True},
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert res_reactivate.status_code == 200
        assert res_reactivate.json()["is_active"] is True

        # 9. Reactivation must NOT revive the pre-deactivation session (old token version 1 != new DB version 2)
        res_old_token_after_reactivate = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {pre_deact_token}"}
        )
        assert res_old_token_after_reactivate.status_code == 401
        assert "Active session invalidated" in res_old_token_after_reactivate.json()["detail"]

        # 10. Newly issued login token after reactivation receives incremented token_version and works cleanly
        res_login_active = await client.post(
            "/api/v1/auth/login",
            data={"username": "target_analyst", "password": "AnalystPass123!"},
            headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
        assert res_login_active.status_code == 200
        new_active_token = res_login_active.json()["access_token"]

        res_new_token_me = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {new_active_token}"}
        )
        assert res_new_token_me.status_code == 200
        assert res_new_token_me.json()["username"] == "target_analyst"
