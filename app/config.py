"""Application configuration loaded from environment variables."""

import os
from dotenv import load_dotenv

load_dotenv(override=True)


def _normalize_database_url(url: str) -> str:
    """Normalize PostgreSQL URLs for SQLAlchemy 2.x compatibility.

    Cloud providers (Render, Heroku, Neon, Supabase) sometimes provide
    `postgres://` which SQLAlchemy 2.x requires to be `postgresql://`.
    """
    if url.startswith("postgres://"):
        return url.replace("postgres://", "postgresql://", 1)
    return url


class Settings:
    APP_TITLE: str = os.getenv("APP_TITLE", "Likhon Auth")
    APP_VERSION: str = os.getenv("APP_VERSION", "2.0.0")
    DATABASE_URL: str = _normalize_database_url(
        os.getenv("DATABASE_URL", "sqlite:///./likhon_auth.db")
    )
    ADMIN_SECRET: str = os.getenv("ADMIN_SECRET", "change-me-super-secret-admin-key")
    SESSION_EXPIRE_MINUTES: int = int(os.getenv("SESSION_EXPIRE_MINUTES", "60"))
    ADMIN_TOKEN_EXPIRE_HOURS: int = int(os.getenv("ADMIN_TOKEN_EXPIRE_HOURS", "24"))
    CORS_ORIGINS: list[str] = [
        origin.strip()
        for origin in os.getenv("CORS_ORIGINS", "*").split(",")
        if origin.strip()
    ]


settings = Settings()
