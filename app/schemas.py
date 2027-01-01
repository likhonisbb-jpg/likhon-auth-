"""Pydantic request and response schemas for Client and Admin APIs."""

from datetime import datetime
from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


# =============================================================================
# Standard Client API Response
# =============================================================================

class ClientResponse(BaseModel):
    success: bool
    message: str
    info: Optional[dict[str, Any]] = None


# =============================================================================
# Client API Requests
# =============================================================================

class ClientInitRequest(BaseModel):
    app_name: str = Field(..., min_length=1, max_length=100)
    owner_id: str = Field(..., min_length=1, max_length=64)
    secret_key: str = Field(..., min_length=1, max_length=128)
    version: str = Field(..., min_length=1, max_length=32)


class ClientRegisterRequest(BaseModel):
    session_id: str = Field(..., min_length=1)
    username: str = Field(..., min_length=3, max_length=100)
    password: str = Field(..., min_length=4, max_length=128)
    license_key: str = Field(..., min_length=4, max_length=64)
    hwid: Optional[str] = Field(default=None, max_length=255)


class ClientLoginRequest(BaseModel):
    session_id: str = Field(..., min_length=1)
    username: str = Field(..., min_length=1, max_length=100)
    password: str = Field(..., min_length=1, max_length=128)
    hwid: Optional[str] = Field(default=None, max_length=255)


class ClientLicenseRequest(BaseModel):
    session_id: str = Field(..., min_length=1)
    license_key: str = Field(..., min_length=4, max_length=64)
    hwid: Optional[str] = Field(default=None, max_length=255)


class ClientVarRequest(BaseModel):
    session_id: str = Field(..., min_length=1)
    var_name: Optional[str] = Field(
        default=None,
        max_length=100,
        description="Variable name to fetch. Omit or pass '*' to fetch all accessible variables.",
    )


class ClientSheetAuthRequest(BaseModel):
    sheet_id: str = Field(..., min_length=5, max_length=128)
    license_key: str = Field(..., min_length=4, max_length=64)
    hwid: Optional[str] = Field(default=None, max_length=255)
    version: Optional[str] = Field(default=None, max_length=32)
    auto_login: bool = False


# =============================================================================
# Admin API Requests
# =============================================================================

class AdminLoginRequest(BaseModel):
    secret: str = Field(..., min_length=1)


class AppCreateRequest(BaseModel):
    app_name: str = Field(..., min_length=2, max_length=100)
    owner_id: Optional[str] = Field(default=None, max_length=64)
    version: str = Field(default="1.0", max_length=32)
    download_url: Optional[str] = Field(default=None, max_length=512)
    hwid_lock: bool = True
    discord_webhook: Optional[str] = Field(default=None, max_length=512)


class AppUpdateRequest(BaseModel):
    app_name: Optional[str] = Field(default=None, min_length=2, max_length=100)
    version: Optional[str] = Field(default=None, max_length=32)
    download_url: Optional[str] = Field(default=None, max_length=512)
    enabled: Optional[bool] = None
    hwid_lock: Optional[bool] = None
    discord_webhook: Optional[str] = Field(default=None, max_length=512)
    key_prefix: Optional[str] = Field(default=None, max_length=32)
    sheet_script_url: Optional[str] = Field(default=None, max_length=512)


class SheetConnectRequest(BaseModel):
    sheet_id_or_url: str = Field(..., min_length=10, max_length=512)
    sheet_name: Optional[str] = Field(default=None, max_length=100)
    script_url: Optional[str] = Field(default=None, max_length=512)


class SubscriptionCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    level: int = Field(default=1, ge=1, le=1000)


class LicenseGenerateRequest(BaseModel):
    amount: int = Field(default=1, ge=1, le=500)
    subscription_id: Optional[int] = None
    duration_days: int = Field(
        default=30,
        ge=0,
        le=36500,
        description="Duration in days. Use 0 for Lifetime.",
    )
    prefix: str = Field(default="LIKHON", min_length=2, max_length=16)
    note: Optional[str] = Field(default=None, max_length=255)


class BanRequest(BaseModel):
    reason: Optional[str] = Field(default="Banned by administrator", max_length=255)


class UserCreateRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=100)
    password: str = Field(..., min_length=4, max_length=128)
    subscription_id: Optional[int] = None
    duration_days: int = Field(
        default=30,
        ge=0,
        le=36500,
        description="Duration in days. Use 0 for Lifetime.",
    )
    hwid: Optional[str] = Field(default=None, max_length=255)


class UserUpdateRequest(BaseModel):
    subscription_id: Optional[int] = None
    extend_days: Optional[int] = Field(default=None, ge=1, le=36500)
    set_lifetime: Optional[bool] = None
    new_password: Optional[str] = Field(default=None, min_length=4, max_length=128)


class BlacklistCreateRequest(BaseModel):
    type: Literal["hwid", "ip"]
    value: str = Field(..., min_length=2, max_length=255)
    reason: Optional[str] = Field(default=None, max_length=255)


class VariableUpsertRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    value: str = Field(..., min_length=0, max_length=10000)
    user_id: Optional[int] = Field(
        default=None,
        description="Leave null for a global app variable, or specify a user_id for a per-user variable.",
    )


# =============================================================================
# Helper Serializers
# =============================================================================

def fmt_dt(dt: Optional[datetime]) -> Optional[str]:
    """Format a datetime as ISO-8601 UTC string."""
    if dt is None:
        return None
    return dt.isoformat() + "Z"
