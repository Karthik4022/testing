from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, EmailStr, Field, field_validator

from backend.app.schemas.common import ORMModel


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    email: EmailStr | None = None
    password: str = Field(min_length=8, max_length=256)
    role: Literal["analyst", "viewer"] | None = None

    @field_validator("password")
    @classmethod
    def _strength(cls, value: str) -> str:
        if value.lower() in {"password", "12345678", "qwertyui", "letmein1"}:
            raise ValueError("password is too common")
        if value.isdigit():
            raise ValueError("password must not be only digits")
        return value


class UserOut(ORMModel):
    id: int
    username: str
    email: str | None = None
    role: str
    is_active: bool
    last_login_at: datetime | None = None
    created_at: datetime


class TokenResponse(BaseModel):
    user: UserOut
    csrf_token: str
    expires_in: int


class PasswordChange(BaseModel):
    current_password: str
    new_password: str = Field(min_length=8, max_length=256)


class UserUpdate(BaseModel):
    role: Literal["admin", "analyst", "viewer"] | None = None
    is_active: bool | None = None
