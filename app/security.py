"""Security utilities: bcrypt hashing, key generation, HMAC admin tokens, and IP helpers."""

import base64
import hashlib
import hmac
import secrets
import time
from typing import Optional

import bcrypt
from fastapi import Header, HTTPException, Request, status

from app.config import settings

# Unambiguous uppercase alphanumeric alphabet (excludes 0/O, 1/I/L)
KEY_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"


def hash_password(password: str) -> str:
    """Hash a plaintext password using bcrypt."""
    pw_bytes = password.encode("utf-8")[:72]
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(pw_bytes, salt).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash."""
    try:
        pw_bytes = password.encode("utf-8")[:72]
        return bcrypt.checkpw(pw_bytes, password_hash.encode("utf-8"))
    except Exception:
        return False


def generate_secret_key() -> str:
    """Generate a cryptographically secure 64-character hex secret key."""
    return secrets.token_hex(32)


def generate_owner_id() -> str:
    """Generate a short alphanumeric owner ID (KeyAuth style)."""
    return "".join(secrets.choice(KEY_ALPHABET) for _ in range(10))


def generate_session_id() -> str:
    """Generate a unique client session ID."""
    return secrets.token_urlsafe(24)


def generate_license_key(prefix: str = "LIKHON", segments: int = 2, segment_len: int = 4) -> str:
    """Generate a license key in the format `LIKHON-XXXX-XXXX`."""
    clean_prefix = (prefix or "LIKHON").strip().upper().replace(" ", "-").strip("-") or "LIKHON"
    parts = [clean_prefix]
    for _ in range(segments):
        parts.append("".join(secrets.choice(KEY_ALPHABET) for _ in range(segment_len)))
    return "-".join(parts)


def create_admin_token() -> tuple[str, int]:
    """Create a signed HMAC token for admin dashboard sessions.

    Returns (token, expires_at_unix).
    """
    expires_at = int(time.time()) + settings.ADMIN_TOKEN_EXPIRE_HOURS * 3600
    payload = f"admin:{expires_at}".encode("utf-8")
    sig = hmac.new(
        settings.ADMIN_SECRET.encode("utf-8"), payload, hashlib.sha256
    ).hexdigest()
    raw = f"{expires_at}.{sig}".encode("utf-8")
    token = base64.urlsafe_b64encode(raw).decode("utf-8")
    return token, expires_at


def verify_admin_token(token: str) -> bool:
    """Verify a signed HMAC admin token."""
    try:
        decoded = base64.urlsafe_b64decode(token.encode("utf-8")).decode("utf-8")
        expires_str, provided_sig = decoded.split(".", 1)
        expires_at = int(expires_str)
        if expires_at < int(time.time()):
            return False
        payload = f"admin:{expires_at}".encode("utf-8")
        expected_sig = hmac.new(
            settings.ADMIN_SECRET.encode("utf-8"), payload, hashlib.sha256
        ).hexdigest()
        return hmac.compare_digest(provided_sig, expected_sig)
    except Exception:
        return False


def verify_admin_secret(secret: str) -> bool:
    """Constant-time comparison against ADMIN_SECRET."""
    return hmac.compare_digest(secret, settings.ADMIN_SECRET)


def require_admin(
    x_admin_secret: Optional[str] = Header(default=None, alias="X-Admin-Secret"),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
) -> bool:
    """FastAPI dependency protecting all `/api/admin/*` endpoints.

    Accepts either:
    - `X-Admin-Secret: <ADMIN_SECRET>`
    - `Authorization: Bearer <ADMIN_SECRET or signed admin token>`
    """
    if x_admin_secret and verify_admin_secret(x_admin_secret):
        return True

    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
        if verify_admin_secret(token) or verify_admin_token(token):
            return True

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Unauthorized: invalid or missing admin credentials.",
    )


def get_client_ip(request: Request) -> str:
    """Extract real client IP, honoring reverse-proxy headers (Render/Koyeb/Cloudflare)."""
    cf_ip = request.headers.get("cf-connecting-ip")
    if cf_ip:
        return cf_ip.strip()
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    real_ip = request.headers.get("x-real-ip")
    if real_ip:
        return real_ip.strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown"
