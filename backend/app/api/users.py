import logging
from typing import List, Optional, Dict, Any
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, status
from app.api.auth import get_current_user, require_roles
from app.models.user import UserBase, UserResponse, UserCreateRequest, UserStatusUpdateRequest
from app.utils.security import get_password_hash
from app.database import get_collection, prepare_mongo_insert_doc

logger = logging.getLogger("threatlens.users")

router = APIRouter(
    prefix="/users",
    tags=["User Management (Admin)"],
    dependencies=[Depends(get_current_user), Depends(require_roles(["admin"]))]
)

@router.get("", response_model=List[UserResponse])
async def list_users(current_user: UserBase = Depends(get_current_user)):
    """List all registered users in the ThreatLens SOC."""
    users_col = get_collection("users")
    docs = await users_col.find().to_list(None)
    # Never expose hashed_password or secrets
    results = []
    for u in docs:
        created_val = u.get("created_at")
        created_dt = created_val if isinstance(created_val, datetime) else None
        results.append(
            UserResponse(
                username=u.get("username", ""),
                email=u.get("email"),
                role=u.get("role", "analyst"),
                is_active=u.get("is_active", True),
                created_at=created_dt
            )
        )
    return results

@router.post("", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def create_user(
    payload: UserCreateRequest,
    current_user: UserBase = Depends(get_current_user)
):
    """Admin-controlled user creation with strict validation and password policy."""
    users_col = get_collection("users")
    all_users = await users_col.find().to_list(None)

    # Enforce case-insensitive uniqueness check for username and email
    req_username_lower = payload.username.strip().lower()
    req_email_lower = payload.email.strip().lower()

    for u in all_users:
        if u.get("username", "").strip().lower() == req_username_lower:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Username '{payload.username}' is already registered in the system."
            )
        if u.get("email") and u.get("email", "").strip().lower() == req_email_lower:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Email address '{payload.email}' is already registered in the system."
            )

    hashed_password = get_password_hash(payload.password)
    now = datetime.utcnow()

    new_user_doc = {
        "username": payload.username.strip(),
        "email": req_email_lower,
        "role": payload.role,
        "hashed_password": hashed_password,
        "is_active": True,
        "token_version": 1,
        "created_at": now
    }
    await users_col.insert_one(prepare_mongo_insert_doc(new_user_doc))

    logger.info(
        "Administrator '%s' created new user account '%s' (role: %s)",
        current_user.username,
        payload.username,
        payload.role
    )

    return UserResponse(
        username=new_user_doc["username"],
        email=new_user_doc["email"],
        role=new_user_doc["role"],
        is_active=new_user_doc["is_active"],
        created_at=now
    )

@router.patch("/{username}/status", response_model=UserResponse)
async def update_user_status(
    username: str,
    payload: UserStatusUpdateRequest,
    current_user: UserBase = Depends(get_current_user)
):
    """Activate, deactivate, or change role for a user. Prevents deactivating or demoting the last active Admin."""
    users_col = get_collection("users")
    target_user = await users_col.find_one({"username": username})

    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User account '{username}' was not found."
        )

    is_target_active_admin = (
        target_user.get("role") == "admin" and target_user.get("is_active", True) is True
    )

    demoting = payload.role is not None and payload.role != "admin"
    deactivating = payload.is_active is False

    if is_target_active_admin and (demoting or deactivating):
        # Count all currently active admin accounts
        active_admins = await users_col.count_documents({"role": "admin", "is_active": True})
        if active_admins <= 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Security policy violation: Cannot deactivate or demote the last remaining active Administrator."
            )

    update_fields: Dict[str, Any] = {}
    if payload.is_active is not None:
        if payload.is_active is False and target_user.get("is_active", True) is True:
            current_ver = int(target_user.get("token_version", 1))
            update_fields["token_version"] = current_ver + 1
        update_fields["is_active"] = payload.is_active
    if payload.role is not None:
        update_fields["role"] = payload.role

    if update_fields:
        await users_col.update_one({"username": username}, {"$set": update_fields})

    updated_doc = await users_col.find_one({"username": username})
    created_val = updated_doc.get("created_at")
    created_dt = created_val if isinstance(created_val, datetime) else None

    logger.info(
        "Administrator '%s' updated account '%s' (fields: %s)",
        current_user.username,
        username,
        list(update_fields.keys())
    )

    return UserResponse(
        username=updated_doc.get("username", username),
        email=updated_doc.get("email"),
        role=updated_doc.get("role", "analyst"),
        is_active=updated_doc.get("is_active", True),
        created_at=created_dt
    )

@router.delete("/{username}")
async def delete_user(
    username: str,
    current_user: UserBase = Depends(get_current_user)
):
    """Permanently delete a user account. Cannot delete the last active Admin."""
    users_col = get_collection("users")
    target_user = await users_col.find_one({"username": username})

    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User account '{username}' was not found."
        )

    if target_user.get("role") == "admin" and target_user.get("is_active", True) is True:
        active_admins = await users_col.count_documents({"role": "admin", "is_active": True})
        if active_admins <= 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Security policy violation: Cannot delete the last remaining active Administrator."
            )

    await users_col.delete_many({"username": username})
    logger.info("Administrator '%s' deleted user account '%s'", current_user.username, username)
    return {"status": "success", "message": f"User account '{username}' has been deleted."}
