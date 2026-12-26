import asyncio
import logging
import secrets
import time
from fastapi import APIRouter, Depends, HTTPException, status, Request
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from typing import Any, Dict, List, Optional
from app.models.user import UserCreate, UserInDB, Token, UserBase, PasswordChangeRequest
from app.utils.security import (
    verify_password,
    get_password_hash,
    create_access_token,
    decode_access_token,
    decode_token_payload
)
from app.database import get_collection, prepare_mongo_insert_doc
from app.config import settings
from datetime import datetime

logger = logging.getLogger("threatlens.auth")

router = APIRouter(prefix="/auth", tags=["Authentication"])
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)

# NOTE: ThreatLens uses an in-process asyncio SSE broadcaster and single-worker persistence
# lock in fallback mode. Stream tickets are stored in-memory for single-worker deployment
# (multi-worker deployments would require an external shared store for both SSE pub/sub and tickets).
STREAM_TICKET_TTL_SECONDS = 30
MAX_ACTIVE_STREAM_TICKETS_PER_USER = 10
_stream_tickets: Dict[str, Dict[str, Any]] = {}
_stream_tickets_lock = asyncio.Lock()


def _prune_expired_stream_tickets(now: float) -> None:
    expired = [k for k, v in _stream_tickets.items() if v["expires_at"] <= now]
    for k in expired:
        _stream_tickets.pop(k, None)


def get_user_role(user: Any) -> Optional[str]:
    """Safely extracts role string from a UserBase model or dict override."""
    if hasattr(user, "role"):
        return user.role
    if isinstance(user, dict):
        return user.get("role")
    return None

def is_development_environment() -> bool:
    """Returns True only when ENVIRONMENT normalizes to 'development'."""
    return (settings.ENVIRONMENT or "").strip().lower() == "development"


def get_default_analyst() -> Optional[dict]:
    if not is_development_environment() or not settings.DEFAULT_ANALYST_PASSWORD:
        return None
    return {
        "username": "analyst",
        "email": "analyst@threatlens.soc",
        "role": "analyst",
        "hashed_password": get_password_hash(settings.DEFAULT_ANALYST_PASSWORD),
        "is_active": True,
        "token_version": 1,
        "created_at": datetime.utcnow()
    }

def get_default_admin() -> Optional[dict]:
    if not is_development_environment() or not settings.DEFAULT_ADMIN_PASSWORD:
        return None
    return {
        "username": "admin",
        "email": "admin@threatlens.soc",
        "role": "admin",
        "hashed_password": get_password_hash(settings.DEFAULT_ADMIN_PASSWORD),
        "is_active": True,
        "token_version": 1,
        "created_at": datetime.utcnow()
    }

async def _load_and_validate_user(username: str, token_ver: Any) -> UserBase:
    users_col = get_collection("users")
    user_doc = await users_col.find_one({"username": username})
    if not user_doc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account does not exist or has been removed",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not user_doc.get("is_active", True):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account has been deactivated"
        )
    # Token version validation: fail-closed on missing, malformed, or mismatched version claim
    if token_ver is None or not isinstance(token_ver, int) or isinstance(token_ver, bool):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token: missing or malformed token version claim",
            headers={"WWW-Authenticate": "Bearer"},
        )
    user_ver = int(user_doc.get("token_version", 1))
    if token_ver != user_ver:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Password was recently changed or session expired. Active session invalidated. Please log in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return UserBase(**user_doc)


async def get_current_user(
    request: Request,
    token: Optional[str] = Depends(oauth2_scheme)
) -> UserBase:
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided",
            headers={"WWW-Authenticate": "Bearer"},
        )
    payload = decode_token_payload(token)
    if not payload or not payload.get("sub"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return await _load_and_validate_user(payload["sub"], payload.get("ver"))


async def get_stream_user(
    request: Request,
    token: Optional[str] = Depends(oauth2_scheme)
) -> UserBase:
    """Authenticate SSE stream via Bearer header or single-use opaque ?ticket= query param."""
    if "token" in request.query_params:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Query-parameter JWT tokens are not permitted; use a single-use stream ticket.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if token:
        payload = decode_token_payload(token)
        if not payload or not payload.get("sub"):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired authentication credentials",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return await _load_and_validate_user(payload["sub"], payload.get("ver"))

    ticket = request.query_params.get("ticket")
    if not ticket:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided",
            headers={"WWW-Authenticate": "Bearer"},
        )

    now = time.monotonic()
    async with _stream_tickets_lock:
        _prune_expired_stream_tickets(now)
        entry = _stream_tickets.pop(ticket, None)

    if not entry:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, expired, or already used stream ticket",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if now > entry["expires_at"]:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Stream ticket has expired",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return await _load_and_validate_user(entry["username"], entry["token_version"])

def require_roles(allowed_roles: List[str]):
    async def role_checker(user: UserBase = Depends(get_current_user)):
        role = get_user_role(user)
        if role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied. Required role in {allowed_roles}, but user has '{role}'."
            )
        return user
    return role_checker

@router.get("/demo-presets")
async def get_demo_presets():
    """Returns quick-login credentials ONLY when explicitly running in development mode."""
    if not is_development_environment():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Demo credentials are only accessible when ENVIRONMENT=development."
        )
    return {
        "enabled": True,
        "analyst": {
            "username": "analyst",
            "password": settings.DEFAULT_ANALYST_PASSWORD or ""
        },
        "admin": {
            "username": "admin",
            "password": settings.DEFAULT_ADMIN_PASSWORD or ""
        }
    }

@router.post("/login", response_model=Token)
async def login_for_access_token(form_data: OAuth2PasswordRequestForm = Depends()):
    users_col = get_collection("users")
    user = await users_col.find_one({"username": form_data.username})

    # Auto-seed default accounts ONLY when ENVIRONMENT=development
    if not user and is_development_environment():
        if form_data.username == "analyst" and settings.DEFAULT_ANALYST_PASSWORD and form_data.password == settings.DEFAULT_ANALYST_PASSWORD:
            default_user = get_default_analyst()
            if default_user:
                await users_col.insert_one(prepare_mongo_insert_doc(default_user))
                user = default_user
        elif form_data.username == "admin" and settings.DEFAULT_ADMIN_PASSWORD and form_data.password == settings.DEFAULT_ADMIN_PASSWORD:
            default_admin = get_default_admin()
            if default_admin:
                await users_col.insert_one(prepare_mongo_insert_doc(default_admin))
                user = default_admin

    if not user or not verify_password(form_data.password, user.get("hashed_password", "")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.get("is_active", True):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account has been deactivated"
        )

    token_ver = int(user.get("token_version", 1))
    access_token = create_access_token(subject=user["username"], token_version=token_ver)
    return Token(
        access_token=access_token,
        token_type="bearer",
        user=UserBase(
            username=user["username"],
            email=user.get("email"),
            role=user.get("role", "analyst"),
            is_active=user.get("is_active", True)
        )
    )

@router.post("/change-password")
async def change_password(
    payload: PasswordChangeRequest,
    current_user: UserBase = Depends(get_current_user)
):
    """Authenticated self-service password change. Enforces complexity and invalidates previous sessions."""
    users_col = get_collection("users")
    user_doc = await users_col.find_one({"username": current_user.username})
    if not user_doc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User account not found."
        )

    # 1. Verify current password
    if not verify_password(payload.current_password, user_doc.get("hashed_password", "")):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password verification failed. Please verify and retry."
        )

    # 2. Prevent identical new password
    if payload.current_password == payload.new_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password cannot be identical to the current password."
        )

    # 3. Hash new password with bcrypt
    new_hashed_pwd = get_password_hash(payload.new_password)
    now_ts = int(datetime.utcnow().timestamp())
    current_ver = int(user_doc.get("token_version", 1))
    next_ver = current_ver + 1

    # 4. Atomically update password hash and increment token_version using optimistic locking
    query = {
        "username": current_user.username,
        "hashed_password": user_doc.get("hashed_password")
    }
    if "token_version" in user_doc:
        query["token_version"] = user_doc["token_version"]

    update_doc = {
        "$set": {
            "hashed_password": new_hashed_pwd,
            "password_changed_at": now_ts,
            "token_version": next_ver
        }
    }
    result = await users_col.update_one(query, update_doc)
    matched = result.get("matched", 0) if isinstance(result, dict) else getattr(result, "matched_count", 0)
    if matched == 0:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Concurrent modification conflict: credentials or session state changed. Please retry."
        )

    logger.info("User '%s' successfully changed password. Token version advanced to %d.", current_user.username, next_ver)

    return {
        "status": "success",
        "message": "Password changed successfully. Existing sessions have been invalidated. Please log in with your new password."
    }

@router.get("/me", response_model=UserBase)
async def read_users_me(current_user: UserBase = Depends(get_current_user)):
    return current_user


@router.post("/logout")
async def logout(current_user: UserBase = Depends(get_current_user)):
    """
    Revokes active authentication sessions for the current user by incrementing token_version.

    Important: Incrementing user-level token_version invalidates all active sessions
    belonging to that user across all browsers/devices, enforcing immediate re-authentication.
    """
    users_col = get_collection("users")
    user_doc = await users_col.find_one({"username": current_user.username})
    if not user_doc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User account not found."
        )

    current_ver = int(user_doc.get("token_version", 1))
    next_ver = current_ver + 1

    query = {"username": current_user.username}
    if "token_version" in user_doc:
        query["token_version"] = user_doc["token_version"]

    update_doc = {
        "$set": {
            "token_version": next_ver,
            "last_logout_at": int(datetime.utcnow().timestamp())
        }
    }
    result = await users_col.update_one(query, update_doc)
    matched = result.get("matched", 0) if isinstance(result, dict) else getattr(result, "matched_count", 0)
    if matched == 0:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Concurrent modification conflict: credentials or session state changed. Please retry."
        )

    logger.info("User '%s' successfully logged out. Token version advanced to %d.", current_user.username, next_ver)

    return {
        "status": "success",
        "message": f"User '{current_user.username}' successfully logged out. Active sessions have been invalidated."
    }


@router.post("/stream-ticket")
async def create_stream_ticket(current_user: UserBase = Depends(get_current_user)):
    """Issues a short-lived single-use opaque ticket for SSE EventSource connections."""
    users_col = get_collection("users")
    user_doc = await users_col.find_one({"username": current_user.username})
    if not user_doc or not user_doc.get("is_active", True):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive or unavailable",
        )
    ticket = secrets.token_urlsafe(32)
    now = time.monotonic()
    async with _stream_tickets_lock:
        _prune_expired_stream_tickets(now)
        active_for_user = sum(
            1 for entry in _stream_tickets.values() if entry.get("username") == current_user.username
        )
        if active_for_user >= MAX_ACTIVE_STREAM_TICKETS_PER_USER:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many active stream tickets requested. Retry shortly.",
            )
        _stream_tickets[ticket] = {
            "username": current_user.username,
            "token_version": int(user_doc.get("token_version", 1)),
            "expires_at": now + STREAM_TICKET_TTL_SECONDS,
        }
    return {
        "ticket": ticket,
        "expires_in": STREAM_TICKET_TTL_SECONDS,
    }
