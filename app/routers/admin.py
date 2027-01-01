"""Admin Management API (`/api/admin/*`).

Protected by `ADMIN_SECRET` via `X-Admin-Secret` header or `Authorization: Bearer <token>`.
"""

from datetime import timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func
from sqlalchemy.orm import Session, joinedload

from app.database import get_db
from app.models import (
    Application,
    AppVariable,
    AuditLog,
    Blacklist,
    ClientSession,
    License,
    Subscription,
    User,
    utcnow,
)
from app.schemas import (
    AdminLoginRequest,
    AppCreateRequest,
    AppUpdateRequest,
    BanRequest,
    BlacklistCreateRequest,
    LicenseGenerateRequest,
    SheetConnectRequest,
    SubscriptionCreateRequest,
    UserCreateRequest,
    UserUpdateRequest,
    VariableUpsertRequest,
    fmt_dt,
)
from app.sheets import extract_sheet_id, fetch_public_sheet_rows
from app.security import (
    create_admin_token,
    generate_license_key,
    generate_owner_id,
    generate_secret_key,
    hash_password,
    require_admin,
    verify_admin_secret,
)

router = APIRouter(prefix="/api/admin", tags=["Admin API"])


# =============================================================================
# Authentication
# =============================================================================

@router.post("/login")
def admin_login(payload: AdminLoginRequest):
    """Exchange ADMIN_SECRET for a signed Bearer token (used by the Web Dashboard)."""
    if not verify_admin_secret(payload.secret):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid admin secret.",
        )
    token, expires_at = create_admin_token()
    return {
        "success": True,
        "message": "Authenticated.",
        "token": token,
        "expires_at": expires_at,
    }


# =============================================================================
# Overview Stats
# =============================================================================

@router.get("/stats", dependencies=[Depends(require_admin)])
def get_stats(db: Session = Depends(get_db)):
    """Global platform statistics across all applications."""
    banned_users = db.query(User).filter(User.is_banned.is_(True)).count()
    banned_licenses = db.query(License).filter(License.status == "banned").count()
    return {
        "success": True,
        "stats": {
            "total_apps": db.query(Application).count(),
            "active_apps": db.query(Application).filter(Application.enabled.is_(True)).count(),
            "total_users": db.query(User).count(),
            "total_licenses": db.query(License).count(),
            "unused_licenses": db.query(License).filter(License.status == "unused").count(),
            "used_licenses": db.query(License).filter(License.status == "used").count(),
            "banned_users": banned_users,
            "banned_licenses": banned_licenses,
            "banned_count": banned_users + banned_licenses,
            "blacklist_entries": db.query(Blacklist).count(),
        },
    }


# =============================================================================
# Applications
# =============================================================================

def _serialize_app(app: Application, db: Session) -> dict:
    return {
        "id": app.id,
        "app_name": app.app_name,
        "owner_id": app.owner_id,
        "secret_key": app.secret_key,
        "version": app.version,
        "download_url": app.download_url,
        "enabled": app.enabled,
        "hwid_lock": app.hwid_lock,
        "discord_webhook": app.discord_webhook,
        "sheet_id": app.sheet_id,
        "sheet_script_url": app.sheet_script_url,
        "key_prefix": app.key_prefix or "LIKHON-",
        "created_at": fmt_dt(app.created_at),
        "users_count": db.query(User).filter(User.app_id == app.id).count(),
        "licenses_count": db.query(License).filter(License.app_id == app.id).count(),
    }


@router.get("/apps", dependencies=[Depends(require_admin)])
def list_apps(db: Session = Depends(get_db)):
    apps = db.query(Application).order_by(Application.created_at.desc()).all()
    user_counts = dict(
        db.query(User.app_id, func.count(User.id)).group_by(User.app_id).all()
    )
    lic_counts = dict(
        db.query(License.app_id, func.count(License.id)).group_by(License.app_id).all()
    )
    result = []
    for app in apps:
        result.append({
            "id": app.id,
            "app_name": app.app_name,
            "owner_id": app.owner_id,
            "secret_key": app.secret_key,
            "version": app.version,
            "download_url": app.download_url,
            "enabled": app.enabled,
            "hwid_lock": app.hwid_lock,
            "discord_webhook": app.discord_webhook,
            "sheet_id": app.sheet_id,
            "sheet_script_url": app.sheet_script_url,
            "key_prefix": app.key_prefix or "LIKHON-",
            "created_at": fmt_dt(app.created_at),
            "users_count": user_counts.get(app.id, 0),
            "licenses_count": lic_counts.get(app.id, 0),
        })
    return {"success": True, "apps": result}


@router.post("/apps", dependencies=[Depends(require_admin)])
def create_app(payload: AppCreateRequest, db: Session = Depends(get_db)):
    owner_id = (payload.owner_id or generate_owner_id()).strip()
    app_name = payload.app_name.strip()

    existing = (
        db.query(Application)
        .filter(Application.owner_id == owner_id, Application.app_name == app_name)
        .first()
    )
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An application with this name and owner_id already exists.",
        )

    app = Application(
        app_name=app_name,
        owner_id=owner_id,
        secret_key=generate_secret_key(),
        version=payload.version.strip(),
        download_url=payload.download_url.strip() if payload.download_url else None,
        hwid_lock=payload.hwid_lock,
        discord_webhook=payload.discord_webhook.strip() if payload.discord_webhook else None,
    )
    db.add(app)
    db.flush()

    # Seed standard subscription levels (Default, VIP, Lifetime)
    default_subs = [
        Subscription(app_id=app.id, name="Default", level=1),
        Subscription(app_id=app.id, name="VIP", level=2),
        Subscription(app_id=app.id, name="Lifetime", level=3),
    ]
    db.add_all(default_subs)
    db.commit()
    db.refresh(app)

    return {
        "success": True,
        "message": f"Application '{app.app_name}' created successfully.",
        "app": _serialize_app(app, db),
    }


@router.patch("/apps/{app_id}", dependencies=[Depends(require_admin)])
def update_app(app_id: int, payload: AppUpdateRequest, db: Session = Depends(get_db)):
    app = db.query(Application).filter(Application.id == app_id).first()
    if not app:
        raise HTTPException(status_code=404, detail="Application not found.")

    if payload.app_name is not None:
        app.app_name = payload.app_name.strip()
    if payload.version is not None:
        app.version = payload.version.strip()
    if payload.download_url is not None:
        app.download_url = payload.download_url.strip() or None
    if payload.enabled is not None:
        app.enabled = payload.enabled
    if payload.hwid_lock is not None:
        app.hwid_lock = payload.hwid_lock
    if payload.discord_webhook is not None:
        app.discord_webhook = payload.discord_webhook.strip() or None
    if payload.key_prefix is not None:
        cleaned = payload.key_prefix.strip().upper()
        app.key_prefix = cleaned if cleaned else "LIKHON-"
    if payload.sheet_script_url is not None:
        app.sheet_script_url = payload.sheet_script_url.strip() or None

    db.commit()
    db.refresh(app)
    return {"success": True, "message": "Application updated.", "app": _serialize_app(app, db)}


def _import_sheet_rows(db: Session, app: Application, rows: list[dict]) -> int:
    """Import any license keys found in a Google Sheet CSV into this app."""
    default_sub = (
        db.query(Subscription)
        .filter(Subscription.app_id == app.id)
        .order_by(Subscription.level.asc())
        .first()
    )
    sub_id = default_sub.id if default_sub else None
    imported = 0

    for row in rows:
        lower = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        key_val = (
            lower.get("key")
            or lower.get("license")
            or lower.get("license_key")
            or lower.get("license key")
        )
        if not key_val or len(key_val) < 4:
            continue
        if db.query(License).filter(License.key == key_val).first():
            continue

        status_raw = (lower.get("status") or "unused").lower()
        status_val = status_raw if status_raw in ("unused", "used", "banned", "expired") else "unused"

        days_raw = lower.get("days") or lower.get("duration") or lower.get("duration_days") or "0"
        try:
            duration_days = max(0, int(days_raw))
        except ValueError:
            duration_days = 0

        lic = License(
            app_id=app.id,
            subscription_id=sub_id,
            key=key_val,
            duration_days=duration_days,
            status=status_val,
            hwid=lower.get("hwid") or None,
            note=lower.get("note") or lower.get("notes") or "Imported from Google Sheet",
        )
        db.add(lic)
        imported += 1

    if imported:
        db.commit()
    return imported


@router.post("/sheets/connect", dependencies=[Depends(require_admin)])
def connect_google_sheet(payload: SheetConnectRequest, db: Session = Depends(get_db)):
    """Connect a Google Sheet by pasting its Sheet ID or full Google Sheets URL."""
    sheet_id = extract_sheet_id(payload.sheet_id_or_url)
    if not sheet_id:
        raise HTTPException(
            status_code=400,
            detail="Invalid Google Sheet ID or URL. Paste a valid Sheet ID or docs.google.com/spreadsheets/d/... link.",
        )

    app = db.query(Application).filter(Application.sheet_id == sheet_id).first()
    if app:
        if payload.sheet_name and payload.sheet_name.strip():
            app.app_name = payload.sheet_name.strip()
        if payload.script_url is not None:
            app.sheet_script_url = payload.script_url.strip() or None
        db.commit()
        db.refresh(app)
    else:
        app_name = (payload.sheet_name or "").strip() or f"Sheet-{sheet_id[:8]}"
        owner_id = generate_owner_id()
        app = Application(
            app_name=app_name,
            owner_id=owner_id,
            secret_key=generate_secret_key(),
            version="1.0",
            hwid_lock=True,
            sheet_id=sheet_id,
            sheet_script_url=payload.script_url.strip() if payload.script_url else None,
            key_prefix="LIKHON-",
        )
        db.add(app)
        db.flush()
        db.add_all([
            Subscription(app_id=app.id, name="Default", level=1),
            Subscription(app_id=app.id, name="VIP", level=2),
            Subscription(app_id=app.id, name="Lifetime", level=3),
        ])
        db.commit()
        db.refresh(app)

    ok, rows, warn = fetch_public_sheet_rows(sheet_id)
    imported = _import_sheet_rows(db, app, rows) if ok else 0

    msg = f"Connected Sheet '{app.app_name}' ({sheet_id[:10]}...)"
    if imported:
        msg += f" — imported {imported} key(s) from Google Sheet."

    return {
        "success": True,
        "message": msg,
        "app": _serialize_app(app, db),
        "imported_keys": imported,
        "sheet_warning": warn,
    }


@router.post("/sheets/{app_id}/sync", dependencies=[Depends(require_admin)])
def sync_google_sheet(app_id: int, db: Session = Depends(get_db)):
    """Pull and import any new keys from the connected Google Sheet."""
    app = db.query(Application).filter(Application.id == app_id).first()
    if not app or not app.sheet_id:
        raise HTTPException(status_code=404, detail="No Google Sheet ID connected to this app.")

    ok, rows, err = fetch_public_sheet_rows(app.sheet_id)
    if not ok:
        raise HTTPException(status_code=400, detail=err or "Could not fetch Google Sheet.")

    imported = _import_sheet_rows(db, app, rows)
    return {
        "success": True,
        "message": f"Sync complete: {imported} new key(s) imported from Google Sheet.",
        "imported_keys": imported,
    }


@router.post("/apps/{app_id}/regenerate-secret", dependencies=[Depends(require_admin)])
def regenerate_app_secret(app_id: int, db: Session = Depends(get_db)):
    app = db.query(Application).filter(Application.id == app_id).first()
    if not app:
        raise HTTPException(status_code=404, detail="Application not found.")
    app.secret_key = generate_secret_key()
    db.commit()
    db.refresh(app)
    return {
        "success": True,
        "message": "Secret key regenerated.",
        "secret_key": app.secret_key,
    }


@router.delete("/apps/{app_id}", dependencies=[Depends(require_admin)])
def delete_app(app_id: int, db: Session = Depends(get_db)):
    app = db.query(Application).filter(Application.id == app_id).first()
    if not app:
        raise HTTPException(status_code=404, detail="Application not found.")
    db.delete(app)
    db.commit()
    return {"success": True, "message": "Application deleted."}


# =============================================================================
# Subscriptions
# =============================================================================

@router.get("/apps/{app_id}/subscriptions", dependencies=[Depends(require_admin)])
def list_subscriptions(app_id: int, db: Session = Depends(get_db)):
    subs = (
        db.query(Subscription)
        .filter(Subscription.app_id == app_id)
        .order_by(Subscription.level.asc())
        .all()
    )
    return {
        "success": True,
        "subscriptions": [
            {
                "id": s.id,
                "app_id": s.app_id,
                "name": s.name,
                "level": s.level,
                "created_at": fmt_dt(s.created_at),
            }
            for s in subs
        ],
    }


@router.post("/apps/{app_id}/subscriptions", dependencies=[Depends(require_admin)])
def create_subscription(
    app_id: int, payload: SubscriptionCreateRequest, db: Session = Depends(get_db)
):
    app = db.query(Application).filter(Application.id == app_id).first()
    if not app:
        raise HTTPException(status_code=404, detail="Application not found.")

    existing = (
        db.query(Subscription)
        .filter(Subscription.app_id == app_id, Subscription.name == payload.name.strip())
        .first()
    )
    if existing:
        raise HTTPException(status_code=409, detail="Subscription name already exists for this app.")

    sub = Subscription(app_id=app_id, name=payload.name.strip(), level=payload.level)
    db.add(sub)
    db.commit()
    db.refresh(sub)
    return {
        "success": True,
        "message": "Subscription created.",
        "subscription": {"id": sub.id, "name": sub.name, "level": sub.level},
    }


@router.delete("/subscriptions/{sub_id}", dependencies=[Depends(require_admin)])
def delete_subscription(sub_id: int, db: Session = Depends(get_db)):
    sub = db.query(Subscription).filter(Subscription.id == sub_id).first()
    if not sub:
        raise HTTPException(status_code=404, detail="Subscription not found.")
    db.query(License).filter(License.subscription_id == sub_id).update({License.subscription_id: None})
    db.query(User).filter(User.subscription_id == sub_id).update({User.subscription_id: None})
    db.delete(sub)
    db.commit()
    return {"success": True, "message": "Subscription deleted."}


# =============================================================================
# Licenses (Keys)
# =============================================================================

def _serialize_license(lic: License) -> dict:
    # Auto-detect expiration for display
    status_val = lic.status
    if status_val == "used" and lic.expires_at is not None and lic.expires_at < utcnow():
        status_val = "expired"
    return {
        "id": lic.id,
        "app_id": lic.app_id,
        "key": lic.key,
        "subscription": lic.subscription.name if lic.subscription else "Default",
        "subscription_id": lic.subscription_id,
        "duration_days": lic.duration_days,
        "lifetime": lic.duration_days == 0,
        "status": status_val,
        "note": lic.note,
        "used_by": lic.used_by,
        "hwid": lic.hwid,
        "ip": lic.ip,
        "ban_reason": lic.ban_reason,
        "expires_at": fmt_dt(lic.expires_at),
        "created_at": fmt_dt(lic.created_at),
        "used_at": fmt_dt(lic.used_at),
    }


@router.get("/apps/{app_id}/licenses", dependencies=[Depends(require_admin)])
def list_licenses(
    app_id: int,
    status_filter: Optional[str] = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
):
    q = (
        db.query(License)
        .options(joinedload(License.subscription))
        .filter(License.app_id == app_id)
    )
    if status_filter:
        q = q.filter(License.status == status_filter)
    licenses = q.order_by(License.created_at.desc()).limit(500).all()
    return {"success": True, "licenses": [_serialize_license(l) for l in licenses]}


@router.post("/apps/{app_id}/licenses", dependencies=[Depends(require_admin)])
def generate_licenses(
    app_id: int, payload: LicenseGenerateRequest, db: Session = Depends(get_db)
):
    app = db.query(Application).filter(Application.id == app_id).first()
    if not app:
        raise HTTPException(status_code=404, detail="Application not found.")

    sub_id = payload.subscription_id
    if sub_id is None:
        default_sub = (
            db.query(Subscription)
            .filter(Subscription.app_id == app_id)
            .order_by(Subscription.level.asc())
            .first()
        )
        sub_id = default_sub.id if default_sub else None
    else:
        sub = (
            db.query(Subscription)
            .filter(Subscription.id == sub_id, Subscription.app_id == app_id)
            .first()
        )
        if not sub:
            raise HTTPException(status_code=404, detail="Subscription not found for this app.")

    created_keys: list[str] = []
    new_records: list[License] = []

    for _ in range(payload.amount):
        # Ensure uniqueness
        for _attempt in range(10):
            candidate = generate_license_key(prefix=payload.prefix)
            if not db.query(License).filter(License.key == candidate).first():
                break
        lic = License(
            app_id=app_id,
            subscription_id=sub_id,
            key=candidate,
            duration_days=payload.duration_days,
            status="unused",
            note=payload.note.strip() if payload.note else None,
        )
        new_records.append(lic)
        created_keys.append(candidate)

    db.add_all(new_records)
    db.commit()

    return {
        "success": True,
        "message": f"Generated {len(created_keys)} license key(s).",
        "keys": created_keys,
    }


@router.post("/licenses/{license_id}/ban", dependencies=[Depends(require_admin)])
def ban_license(license_id: int, payload: BanRequest, db: Session = Depends(get_db)):
    lic = db.query(License).filter(License.id == license_id).first()
    if not lic:
        raise HTTPException(status_code=404, detail="License not found.")
    lic.status = "banned"
    lic.ban_reason = payload.reason
    db.commit()
    return {"success": True, "message": f"License '{lic.key}' banned."}


@router.post("/licenses/{license_id}/unban", dependencies=[Depends(require_admin)])
def unban_license(license_id: int, db: Session = Depends(get_db)):
    lic = db.query(License).filter(License.id == license_id).first()
    if not lic:
        raise HTTPException(status_code=404, detail="License not found.")
    if lic.used_at is not None:
        if lic.expires_at is not None and lic.expires_at < utcnow():
            lic.status = "expired"
        else:
            lic.status = "used"
    else:
        lic.status = "unused"
    lic.ban_reason = None
    db.commit()
    return {"success": True, "message": f"License '{lic.key}' unbanned (status: {lic.status})."}


@router.post("/licenses/{license_id}/reset-hwid", dependencies=[Depends(require_admin)])
def reset_license_hwid(license_id: int, db: Session = Depends(get_db)):
    lic = db.query(License).filter(License.id == license_id).first()
    if not lic:
        raise HTTPException(status_code=404, detail="License not found.")
    lic.hwid = None
    lic.ip = None
    lic.used_by = None
    if lic.status == "used":
        lic.status = "unused"
        lic.used_at = None
        lic.expires_at = None
    db.query(ClientSession).filter(ClientSession.license_id == license_id).delete()
    db.commit()
    return {"success": True, "message": f"MAC / HWID reset for license '{lic.key}'."}


@router.delete("/licenses/{license_id}", dependencies=[Depends(require_admin)])
def delete_license(license_id: int, db: Session = Depends(get_db)):
    lic = db.query(License).filter(License.id == license_id).first()
    if not lic:
        raise HTTPException(status_code=404, detail="License not found.")
    db.query(ClientSession).filter(ClientSession.license_id == license_id).update({ClientSession.license_id: None})
    db.delete(lic)
    db.commit()
    return {"success": True, "message": "License deleted."}


@router.post("/apps/{app_id}/licenses/reset-all", dependencies=[Depends(require_admin)])
def reset_all_licenses(app_id: int, db: Session = Depends(get_db)):
    """Reset MAC / HWID on all licenses for an application."""
    licenses = db.query(License).filter(License.app_id == app_id).all()
    count = 0
    for lic in licenses:
        lic.hwid = None
        lic.ip = None
        lic.used_by = None
        if lic.status == "used":
            lic.status = "unused"
            lic.used_at = None
            lic.expires_at = None
        count += 1
    db.query(ClientSession).filter(ClientSession.app_id == app_id).delete()
    db.commit()
    return {"success": True, "message": f"Reset MAC / HWID for {count} license(s)."}


@router.delete("/apps/{app_id}/licenses/delete-all", dependencies=[Depends(require_admin)])
def delete_all_licenses(app_id: int, db: Session = Depends(get_db)):
    """Delete all license keys for an application."""
    db.query(ClientSession).filter(ClientSession.app_id == app_id).update({ClientSession.license_id: None})
    deleted = db.query(License).filter(License.app_id == app_id).delete()
    db.commit()
    return {"success": True, "message": f"Deleted {deleted} license key(s)."}


# =============================================================================
# Users
# =============================================================================

def _serialize_user(user: User) -> dict:
    now = utcnow()
    is_expired = user.expires_at is not None and user.expires_at < now
    return {
        "id": user.id,
        "app_id": user.app_id,
        "username": user.username,
        "subscription": user.subscription.name if user.subscription else "Default",
        "subscription_id": user.subscription_id,
        "license_key": user.license_key,
        "hwid": user.hwid,
        "ip": user.ip,
        "lifetime": user.expires_at is None,
        "expires_at": fmt_dt(user.expires_at),
        "is_expired": is_expired,
        "is_banned": user.is_banned,
        "ban_reason": user.ban_reason,
        "created_at": fmt_dt(user.created_at),
        "last_login": fmt_dt(user.last_login),
    }


@router.get("/apps/{app_id}/users", dependencies=[Depends(require_admin)])
def list_users(app_id: int, db: Session = Depends(get_db)):
    users = (
        db.query(User)
        .options(joinedload(User.subscription))
        .filter(User.app_id == app_id)
        .order_by(User.created_at.desc())
        .limit(500)
        .all()
    )
    return {"success": True, "users": [_serialize_user(u) for u in users]}


@router.post("/apps/{app_id}/users", dependencies=[Depends(require_admin)])
def create_user_manual(
    app_id: int, payload: UserCreateRequest, db: Session = Depends(get_db)
):
    """Manually create a user account from the Admin Dashboard."""
    app = db.query(Application).filter(Application.id == app_id).first()
    if not app:
        raise HTTPException(status_code=404, detail="Application not found.")

    username = payload.username.strip()
    existing = (
        db.query(User)
        .filter(User.app_id == app_id, User.username == username)
        .first()
    )
    if existing:
        raise HTTPException(status_code=409, detail="Username already exists in this application.")

    sub_id = payload.subscription_id
    if sub_id is None:
        default_sub = (
            db.query(Subscription)
            .filter(Subscription.app_id == app_id)
            .order_by(Subscription.level.asc())
            .first()
        )
        sub_id = default_sub.id if default_sub else None
    else:
        sub = (
            db.query(Subscription)
            .filter(Subscription.id == sub_id, Subscription.app_id == app_id)
            .first()
        )
        if not sub:
            raise HTTPException(status_code=404, detail="Subscription not found for this app.")

    expires_at = (
        None
        if payload.duration_days == 0
        else utcnow() + timedelta(days=payload.duration_days)
    )

    user = User(
        app_id=app_id,
        subscription_id=sub_id,
        username=username,
        password_hash=hash_password(payload.password),
        license_key="ADMIN-CREATED",
        hwid=payload.hwid.strip() if payload.hwid else None,
        expires_at=expires_at,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    return {
        "success": True,
        "message": f"User '{user.username}' created successfully.",
        "user": _serialize_user(user),
    }


@router.patch("/users/{user_id}", dependencies=[Depends(require_admin)])
def update_user(user_id: int, payload: UserUpdateRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    if payload.subscription_id is not None:
        sub = (
            db.query(Subscription)
            .filter(Subscription.id == payload.subscription_id, Subscription.app_id == user.app_id)
            .first()
        )
        if not sub:
            raise HTTPException(status_code=404, detail="Subscription not found for this app.")
        user.subscription_id = sub.id

    if payload.set_lifetime:
        user.expires_at = None
    elif payload.extend_days is not None:
        base = user.expires_at if (user.expires_at and user.expires_at > utcnow()) else utcnow()
        user.expires_at = base + timedelta(days=payload.extend_days)

    if payload.new_password:
        user.password_hash = hash_password(payload.new_password)

    db.commit()
    db.refresh(user)
    return {"success": True, "message": "User updated.", "user": _serialize_user(user)}


@router.post("/users/{user_id}/ban", dependencies=[Depends(require_admin)])
def ban_user(user_id: int, payload: BanRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    user.is_banned = True
    user.ban_reason = payload.reason
    db.commit()
    return {"success": True, "message": f"User '{user.username}' banned."}


@router.post("/users/{user_id}/unban", dependencies=[Depends(require_admin)])
def unban_user(user_id: int, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    user.is_banned = False
    user.ban_reason = None
    db.commit()
    return {"success": True, "message": f"User '{user.username}' unbanned."}


@router.post("/users/{user_id}/reset-hwid", dependencies=[Depends(require_admin)])
def reset_user_hwid(user_id: int, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    user.hwid = None
    db.commit()
    return {"success": True, "message": f"HWID reset for user '{user.username}'."}


@router.delete("/users/{user_id}", dependencies=[Depends(require_admin)])
def delete_user(user_id: int, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    db.query(ClientSession).filter(ClientSession.user_id == user_id).update({ClientSession.user_id: None})
    db.delete(user)
    db.commit()
    return {"success": True, "message": "User deleted."}


# =============================================================================
# Blacklist (HWID / IP)
# =============================================================================

@router.get("/apps/{app_id}/blacklist", dependencies=[Depends(require_admin)])
def list_blacklist(app_id: int, db: Session = Depends(get_db)):
    entries = (
        db.query(Blacklist)
        .filter(Blacklist.app_id == app_id)
        .order_by(Blacklist.created_at.desc())
        .all()
    )
    return {
        "success": True,
        "blacklist": [
            {
                "id": b.id,
                "type": b.type,
                "value": b.value,
                "reason": b.reason,
                "created_at": fmt_dt(b.created_at),
            }
            for b in entries
        ],
    }


@router.post("/apps/{app_id}/blacklist", dependencies=[Depends(require_admin)])
def add_blacklist(
    app_id: int, payload: BlacklistCreateRequest, db: Session = Depends(get_db)
):
    app = db.query(Application).filter(Application.id == app_id).first()
    if not app:
        raise HTTPException(status_code=404, detail="Application not found.")

    val = payload.value.strip()
    existing = (
        db.query(Blacklist)
        .filter(Blacklist.app_id == app_id, Blacklist.type == payload.type, Blacklist.value == val)
        .first()
    )
    if existing:
        raise HTTPException(status_code=409, detail="Entry is already blacklisted.")

    entry = Blacklist(
        app_id=app_id,
        type=payload.type,
        value=val,
        reason=payload.reason.strip() if payload.reason else None,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return {
        "success": True,
        "message": f"{payload.type.upper()} blacklisted.",
        "entry": {"id": entry.id, "type": entry.type, "value": entry.value, "reason": entry.reason},
    }


@router.delete("/blacklist/{entry_id}", dependencies=[Depends(require_admin)])
def remove_blacklist(entry_id: int, db: Session = Depends(get_db)):
    entry = db.query(Blacklist).filter(Blacklist.id == entry_id).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Blacklist entry not found.")
    db.delete(entry)
    db.commit()
    return {"success": True, "message": "Removed from blacklist."}


# =============================================================================
# Variables (Global & Per-User)
# =============================================================================

@router.get("/apps/{app_id}/variables", dependencies=[Depends(require_admin)])
def list_variables(app_id: int, db: Session = Depends(get_db)):
    variables = (
        db.query(AppVariable)
        .options(joinedload(AppVariable.user))
        .filter(AppVariable.app_id == app_id)
        .order_by(AppVariable.user_id.asc().nullsfirst(), AppVariable.name.asc())
        .all()
    )
    return {
        "success": True,
        "variables": [
            {
                "id": v.id,
                "name": v.name,
                "value": v.value,
                "scope": "user" if v.user_id else "global",
                "user_id": v.user_id,
                "username": v.user.username if v.user else None,
                "updated_at": fmt_dt(v.updated_at),
            }
            for v in variables
        ],
    }


@router.post("/apps/{app_id}/variables", dependencies=[Depends(require_admin)])
def upsert_variable(
    app_id: int, payload: VariableUpsertRequest, db: Session = Depends(get_db)
):
    app = db.query(Application).filter(Application.id == app_id).first()
    if not app:
        raise HTTPException(status_code=404, detail="Application not found.")

    if payload.user_id is not None:
        user = (
            db.query(User)
            .filter(User.id == payload.user_id, User.app_id == app_id)
            .first()
        )
        if not user:
            raise HTTPException(status_code=404, detail="User not found in this application.")

    name = payload.name.strip()
    q = db.query(AppVariable).filter(AppVariable.app_id == app_id, AppVariable.name == name)
    if payload.user_id is None:
        q = q.filter(AppVariable.user_id.is_(None))
    else:
        q = q.filter(AppVariable.user_id == payload.user_id)

    existing = q.first()
    if existing:
        existing.value = payload.value
        db.commit()
        return {"success": True, "message": f"Variable '{name}' updated."}

    var = AppVariable(
        app_id=app_id,
        user_id=payload.user_id,
        name=name,
        value=payload.value,
    )
    db.add(var)
    db.commit()
    return {"success": True, "message": f"Variable '{name}' created."}


@router.delete("/variables/{var_id}", dependencies=[Depends(require_admin)])
def delete_variable(var_id: int, db: Session = Depends(get_db)):
    var = db.query(AppVariable).filter(AppVariable.id == var_id).first()
    if not var:
        raise HTTPException(status_code=404, detail="Variable not found.")
    db.delete(var)
    db.commit()
    return {"success": True, "message": "Variable deleted."}


# =============================================================================
# Audit Logs
# =============================================================================

@router.get("/logs", dependencies=[Depends(require_admin)])
def list_recent_logs(
    app_id: Optional[int] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    db: Session = Depends(get_db),
):
    """Fetch recent activity logs across all apps or filtered by app_id."""
    q = db.query(AuditLog).options(joinedload(AuditLog.app))
    if app_id is not None:
        q = q.filter(AuditLog.app_id == app_id)
    logs = q.order_by(AuditLog.created_at.desc()).limit(limit).all()
    return {
        "success": True,
        "logs": [
            {
                "id": l.id,
                "app_id": l.app_id,
                "app_name": l.app.app_name if l.app else "Unknown",
                "event_type": l.event_type,
                "username": l.username,
                "ip": l.ip,
                "hwid": l.hwid,
                "success": l.success,
                "message": l.message,
                "created_at": fmt_dt(l.created_at),
            }
            for l in logs
        ],
    }


@router.get("/apps/{app_id}/logs", dependencies=[Depends(require_admin)])
def list_logs(
    app_id: int,
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    logs = (
        db.query(AuditLog)
        .filter(AuditLog.app_id == app_id)
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
        .all()
    )
    return {
        "success": True,
        "logs": [
            {
                "id": l.id,
                "event_type": l.event_type,
                "username": l.username,
                "ip": l.ip,
                "hwid": l.hwid,
                "success": l.success,
                "message": l.message,
                "created_at": fmt_dt(l.created_at),
            }
            for l in logs
        ],
    }
