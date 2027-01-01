"""SQLAlchemy ORM models for Likhon Auth."""

from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship

from app.database import Base


def utcnow() -> datetime:
    """Return naive UTC datetime for consistent SQLite & PostgreSQL storage."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Application(Base):
    """Multi-application container (KeyAuth equivalent)."""

    __tablename__ = "applications"
    __table_args__ = (
        UniqueConstraint("owner_id", "app_name", name="uq_owner_app_name"),
    )

    id = Column(Integer, primary_key=True, index=True)
    app_name = Column(String(100), nullable=False, index=True)
    owner_id = Column(String(64), nullable=False, index=True)
    secret_key = Column(String(128), nullable=False, unique=True, index=True)
    version = Column(String(32), nullable=False, default="1.0")
    download_url = Column(String(512), nullable=True)
    enabled = Column(Boolean, nullable=False, default=True)
    hwid_lock = Column(Boolean, nullable=False, default=True)
    discord_webhook = Column(String(512), nullable=True)
    sheet_id = Column(String(128), nullable=True, index=True)
    sheet_script_url = Column(String(512), nullable=True)
    key_prefix = Column(String(32), nullable=False, default="LIKHON-")
    created_at = Column(DateTime, nullable=False, default=utcnow)

    subscriptions = relationship(
        "Subscription", back_populates="app", cascade="all, delete-orphan"
    )
    licenses = relationship(
        "License", back_populates="app", cascade="all, delete-orphan"
    )
    users = relationship(
        "User", back_populates="app", cascade="all, delete-orphan"
    )
    blacklist_entries = relationship(
        "Blacklist", back_populates="app", cascade="all, delete-orphan"
    )
    variables = relationship(
        "AppVariable", back_populates="app", cascade="all, delete-orphan"
    )
    sessions = relationship(
        "ClientSession", back_populates="app", cascade="all, delete-orphan"
    )
    logs = relationship(
        "AuditLog", back_populates="app", cascade="all, delete-orphan"
    )


class Subscription(Base):
    """Subscription tier/level per application (e.g., Default, VIP, Lifetime)."""

    __tablename__ = "subscriptions"
    __table_args__ = (
        UniqueConstraint("app_id", "name", name="uq_app_subscription_name"),
    )

    id = Column(Integer, primary_key=True, index=True)
    app_id = Column(
        Integer, ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name = Column(String(64), nullable=False)
    level = Column(Integer, nullable=False, default=1)
    created_at = Column(DateTime, nullable=False, default=utcnow)

    app = relationship("Application", back_populates="subscriptions")
    licenses = relationship("License", back_populates="subscription")
    users = relationship("User", back_populates="subscription")


class License(Base):
    """License keys (`LIKHON-XXXX-XXXX`) bound to an app and subscription tier."""

    __tablename__ = "licenses"

    id = Column(Integer, primary_key=True, index=True)
    app_id = Column(
        Integer, ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True
    )
    subscription_id = Column(
        Integer, ForeignKey("subscriptions.id", ondelete="SET NULL"), nullable=True
    )
    key = Column(String(64), nullable=False, unique=True, index=True)
    duration_days = Column(Integer, nullable=False, default=30)  # 0 = Lifetime
    status = Column(
        String(20), nullable=False, default="unused", index=True
    )  # unused | used | banned | expired
    note = Column(String(255), nullable=True)
    used_by = Column(String(100), nullable=True)
    hwid = Column(String(255), nullable=True, index=True)
    ip = Column(String(64), nullable=True)
    ban_reason = Column(String(255), nullable=True)
    expires_at = Column(DateTime, nullable=True)  # NULL when unused or lifetime
    created_at = Column(DateTime, nullable=False, default=utcnow)
    used_at = Column(DateTime, nullable=True)

    app = relationship("Application", back_populates="licenses")
    subscription = relationship("Subscription", back_populates="licenses")


class User(Base):
    """Registered end-user with bcrypt password, HWID lock, IP, and expiration."""

    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("app_id", "username", name="uq_app_username"),
    )

    id = Column(Integer, primary_key=True, index=True)
    app_id = Column(
        Integer, ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True
    )
    subscription_id = Column(
        Integer, ForeignKey("subscriptions.id", ondelete="SET NULL"), nullable=True
    )
    username = Column(String(100), nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    license_key = Column(String(64), nullable=True)
    hwid = Column(String(255), nullable=True, index=True)
    ip = Column(String(64), nullable=True)
    expires_at = Column(DateTime, nullable=True)  # NULL = Lifetime
    is_banned = Column(Boolean, nullable=False, default=False)
    ban_reason = Column(String(255), nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)
    last_login = Column(DateTime, nullable=True)

    app = relationship("Application", back_populates="users")
    subscription = relationship("Subscription", back_populates="users")
    variables = relationship(
        "AppVariable", back_populates="user", cascade="all, delete-orphan"
    )


class Blacklist(Base):
    """Blacklisted HWIDs or IP addresses per application."""

    __tablename__ = "blacklist"
    __table_args__ = (
        UniqueConstraint("app_id", "type", "value", name="uq_app_blacklist_entry"),
    )

    id = Column(Integer, primary_key=True, index=True)
    app_id = Column(
        Integer, ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True
    )
    type = Column(String(16), nullable=False)  # "hwid" | "ip"
    value = Column(String(255), nullable=False, index=True)
    reason = Column(String(255), nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)

    app = relationship("Application", back_populates="blacklist_entries")


class AppVariable(Base):
    """Server-side global or per-user variables fetched only after login."""

    __tablename__ = "variables"
    __table_args__ = (
        UniqueConstraint("app_id", "user_id", "name", name="uq_app_user_var_name"),
    )

    id = Column(Integer, primary_key=True, index=True)
    app_id = Column(
        Integer, ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id = Column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True
    )  # NULL = Global app variable; set = Per-user variable
    name = Column(String(100), nullable=False, index=True)
    value = Column(Text, nullable=False)
    created_at = Column(DateTime, nullable=False, default=utcnow)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    app = relationship("Application", back_populates="variables")
    user = relationship("User", back_populates="variables")


class ClientSession(Base):
    """Short-lived session issued by `/api/client/init`."""

    __tablename__ = "client_sessions"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String(64), nullable=False, unique=True, index=True)
    app_id = Column(
        Integer, ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id = Column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    license_id = Column(
        Integer, ForeignKey("licenses.id", ondelete="SET NULL"), nullable=True
    )
    authenticated = Column(Boolean, nullable=False, default=False)
    ip = Column(String(64), nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)
    expires_at = Column(DateTime, nullable=False)

    app = relationship("Application", back_populates="sessions")


class AuditLog(Base):
    """Activity log for logins, registrations, and invalid attempts."""

    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    app_id = Column(
        Integer, ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_type = Column(String(32), nullable=False, index=True)
    username = Column(String(100), nullable=True)
    ip = Column(String(64), nullable=True)
    hwid = Column(String(255), nullable=True)
    success = Column(Boolean, nullable=False, default=True)
    message = Column(String(512), nullable=False)
    created_at = Column(DateTime, nullable=False, default=utcnow)

    app = relationship("Application", back_populates="logs")
