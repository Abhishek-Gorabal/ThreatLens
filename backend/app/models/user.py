from pydantic import BaseModel, Field, ConfigDict, field_validator, BeforeValidator
from typing import Annotated, Optional
from datetime import datetime
import re
from app.database import coerce_object_id_str

PyObjectIdStr = Annotated[Optional[str], BeforeValidator(coerce_object_id_str)]

class UserBase(BaseModel):
    username: str
    email: Optional[str] = None
    role: str = "analyst"  # analyst, admin
    is_active: bool = True

class UserResponse(BaseModel):
    username: str
    email: Optional[str] = None
    role: str = "analyst"
    is_active: bool = True
    created_at: Optional[datetime] = None

class UserCreate(UserBase):
    password: str

class UserCreateRequest(BaseModel):
    username: str
    email: str
    password: str
    role: str = "analyst"

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str) -> str:
        v = v.strip()
        if not re.match(r"^[a-zA-Z0-9_-]{3,30}$", v):
            raise ValueError("Username must be 3-30 characters long and contain only letters, numbers, underscores, or hyphens.")
        return v

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        v = v.strip().lower()
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", v):
            raise ValueError("A valid email address is required.")
        return v

    @field_validator("password")
    @classmethod
    def validate_password(cls, v: str) -> str:
        if len(v) < 8:
            raise ValueError("Password must be at least 8 characters long.")
        if not any(c.isalpha() for c in v):
            raise ValueError("Password must contain at least one letter.")
        if not any(c.isdigit() or not c.isalnum() for c in v):
            raise ValueError("Password must contain at least one digit or special character.")
        return v

    @field_validator("role")
    @classmethod
    def validate_role(cls, v: str) -> str:
        v = v.strip().lower()
        if v not in ["viewer", "analyst", "admin"]:
            raise ValueError("Role must be 'viewer', 'analyst', or 'admin'.")
        return v

class UserStatusUpdateRequest(BaseModel):
    is_active: Optional[bool] = None
    role: Optional[str] = None

    @field_validator("role")
    @classmethod
    def validate_role(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            v = v.strip().lower()
            if v not in ["viewer", "analyst", "admin"]:
                raise ValueError("Role must be 'viewer', 'analyst', or 'admin'.")
        return v

class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, v: str) -> str:
        if len(v) < 8:
            raise ValueError("New password must be at least 8 characters long.")
        if not any(c.isalpha() for c in v):
            raise ValueError("New password must contain at least one letter.")
        if not any(c.isdigit() or not c.isalnum() for c in v):
            raise ValueError("New password must contain at least one digit or special character.")
        return v

class UserInDB(UserBase):
    id: PyObjectIdStr = Field(None, alias="_id")
    hashed_password: str
    created_at: datetime = Field(default_factory=datetime.utcnow)

    model_config = ConfigDict(populate_by_name=True)

class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserBase

class TokenData(BaseModel):
    username: Optional[str] = None
