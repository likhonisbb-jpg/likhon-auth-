"""Client Authentication & Licensing API (`/api/client/*`).

All responses follow the standard JSON structure:
`{"success": true/false, "message": "...", "info": {...}}`
"""

import hmac
from datetime import timedelta
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, Request
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import (
    Application,
    AppVariable,
    AuditLog,
    Blacklist,
    ClientSession,
    License,
    User,
    utcnow,
)
from app.schemas import (
    ClientInitRequest,
    ClientLicenseRequest,
    ClientLoginRequest,
    ClientRegisterRequest,
    ClientResponse,
    ClientSheetAuthRequest,
    ClientVarRequest,
    fmt_dt,
)
from app.security import (
    generate_session_id,
    get_client_ip,
    hash_password,
    verify_password,
)
from app.webhooks import send_discord_webhook

router = APIRouter(prefix="/api/client", tags=["Client API"])


# =============================================================================
# Internal Helpers
# =============================================================================

def _record_event(
    db: Session,
    bg: BackgroundTasks,
    app: Application,
    event_type: str,
    message: str,
    success: bool,
    username: Optional[str] = None,
    ip: Optional[str] = None,
    hwid: Optional[str] = None,
    extra: Optional[dict] = None,
) -> None:
    """Persist an audit log entry and schedule Discord webhook notification."""
    log = AuditLog(
        app_id=app.id,
        event_type=event_type,
        username=username,
        ip=ip,
        hwid=hwid,
        success=success,
        message=message,
    )
    db.add(log)
    db.commit()

    if app.discord_webhook:
        bg.add_task(
            send_discord_webhook,
            webhook_url=app.discord_webhook,
            app_name=app.app_name,
            event=event_type,
            message=message,
            success=success,
            username=username,
            ip=ip,
            hwid=hwid,
            extra=extra,
        )


def _check_blacklist(
    db: Session, app_id: int, ip: Optional[str], hwid: Optional[str]
) -> Optional[Blacklist]:
    """Return a matching Blacklist record if the IP or HWID is blocked."""
    if ip:
        entry = (
            db.query(Blacklist)
            .filter(Blacklist.app_id == app_id, Blacklist.type == "ip", Blacklist.value == ip)
            .first()
        )
        if entry:
            return entry
    if hwid:
        entry = (
            db.query(Blacklist)
            .filter(Blacklist.app_id == app_id, Blacklist.type == "hwid", Blacklist.value == hwid)
            .first()
        )
        if entry:
            return entry
    return None


def _get_valid_session(
    db: Session, session_id: str
) -> tuple[Optional[ClientSession], Optional[Application], Optional[str]]:
    """Validate a session_id and return (session, app, error_message)."""
    sess = (
        db.query(ClientSession)
        .filter(ClientSession.session_id == session_id)
        .first()
    )
    if not sess:
        return None, None, "Invalid session ID. Call /api/client/init first."

    if sess.expires_at < utcnow():
        db.delete(sess)
        db.commit()
        return None, None, "Session expired. Please re-initialize."

    app = db.query(Application).filter(Application.id == sess.app_id).first()
    if not app or not app.enabled:
        return None, None, "Application is disabled or no longer exists."

    return sess, app, None


def _serialize_user_info(user: User) -> dict:
    sub_name = user.subscription.name if user.subscription else "Default"
    sub_level = user.subscription.level if user.subscription else 1
    is_lifetime = user.expires_at is None
    days_left = None
    if user.expires_at:
        delta = user.expires_at - utcnow()
        days_left = max(0, delta.days)
    return {
        "username": user.username,
        "subscription": sub_name,
        "subscription_level": sub_level,
        "hwid": user.hwid,
        "ip": user.ip,
        "lifetime": is_lifetime,
        "expires_at": fmt_dt(user.expires_at),
        "days_left": days_left,
        "created_at": fmt_dt(user.created_at),
        "last_login": fmt_dt(user.last_login),
    }


def _serialize_license_info(lic: License) -> dict:
    sub_name = lic.subscription.name if lic.subscription else "Default"
    sub_level = lic.subscription.level if lic.subscription else 1
    is_lifetime = lic.duration_days == 0 or lic.expires_at is None
    days_left = None
    if lic.expires_at:
        delta = lic.expires_at - utcnow()
        days_left = max(0, delta.days)
    return {
        "license_key": lic.key,
        "subscription": sub_name,
        "subscription_level": sub_level,
        "status": lic.status,
        "hwid": lic.hwid,
        "ip": lic.ip,
        "lifetime": is_lifetime,
        "expires_at": fmt_dt(lic.expires_at),
        "days_left": days_left,
        "note": lic.note,
    }


# =============================================================================
# Endpoints
# =============================================================================

@router.post("/init", response_model=ClientResponse)
def client_init(
    payload: ClientInitRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    """Initialize a client session, verify app credentials, and enforce version control."""
    client_ip = get_client_ip(request)

    app = (
        db.query(Application)
        .filter(
            Application.owner_id == payload.owner_id.strip(),
            Application.app_name == payload.app_name.strip(),
        )
        .first()
    )

    if not app or not hmac.compare_digest(app.secret_key, payload.secret_key.strip()):
        return ClientResponse(
            success=False,
            message="Application not found or invalid secret key.",
        )

    if not app.enabled:
        _record_event(
            db, background_tasks, app, "init", "Init rejected: application disabled.", False, ip=client_ip
        )
        return ClientResponse(
            success=False,
            message="This application is currently disabled.",
        )

    blocked = _check_blacklist(db, app.id, client_ip, None)
    if blocked:
        _record_event(
            db,
            background_tasks,
            app,
            "init",
            f"Init rejected: IP blacklisted ({blocked.reason or 'No reason'}).",
            False,
            ip=client_ip,
        )
        return ClientResponse(
            success=False,
            message="Access denied: your IP address is blacklisted.",
        )

    if payload.version.strip() != app.version.strip():
        _record_event(
            db,
            background_tasks,
            app,
            "init",
            f"Outdated client version `{payload.version}` (required `{app.version}`).",
            False,
            ip=client_ip,
        )
        return ClientResponse(
            success=False,
            message=f"Outdated version ({payload.version}). Please update to version {app.version}.",
            info={
                "update_required": True,
                "latest_version": app.version,
                "download_url": app.download_url,
            },
        )

    # Clean up expired sessions for this app opportunistically
    now = utcnow()
    session_id = generate_session_id()
    sess = ClientSession(
        session_id=session_id,
        app_id=app.id,
        ip=client_ip,
        authenticated=False,
        expires_at=now + timedelta(minutes=settings.SESSION_EXPIRE_MINUTES),
    )
    db.add(sess)
    db.commit()

    num_users = db.query(User).filter(User.app_id == app.id).count()
    num_keys = db.query(License).filter(License.app_id == app.id).count()

    return ClientResponse(
        success=True,
        message="Initialized successfully.",
        info={
            "session_id": session_id,
            "app_name": app.app_name,
            "version": app.version,
            "hwid_lock": app.hwid_lock,
            "num_users": num_users,
            "num_keys": num_keys,
            "expires_at": fmt_dt(sess.expires_at),
        },
    )


@router.post("/register", response_model=ClientResponse)
def client_register(
    payload: ClientRegisterRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    """Register a new user account using a valid unused license key."""
    client_ip = get_client_ip(request)
    hwid = payload.hwid.strip() if payload.hwid else None
    username = payload.username.strip()
    key_str = payload.license_key.strip()

    sess, app, err = _get_valid_session(db, payload.session_id)
    if err or not sess or not app:
        return ClientResponse(success=False, message=err or "Invalid session.")

    blocked = _check_blacklist(db, app.id, client_ip, hwid)
    if blocked:
        _record_event(
            db,
            background_tasks,
            app,
            "register",
            f"Registration blocked: {blocked.type.upper()} is blacklisted.",
            False,
            username=username,
            ip=client_ip,
            hwid=hwid,
        )
        return ClientResponse(
            success=False,
            message=f"Access denied: your {blocked.type.upper()} is blacklisted.",
        )

    if app.hwid_lock and not hwid:
        return ClientResponse(
            success=False,
            message="HWID is required to register for this application.",
        )

    existing_user = (
        db.query(User)
        .filter(User.app_id == app.id, User.username == username)
        .first()
    )
    if existing_user:
        _record_event(
            db,
            background_tasks,
            app,
            "register",
            "Registration failed: username already taken.",
            False,
            username=username,
            ip=client_ip,
            hwid=hwid,
        )
        return ClientResponse(
            success=False,
            message="Username is already taken.",
        )

    lic = (
        db.query(License)
        .filter(License.app_id == app.id, License.key == key_str)
        .first()
    )
    if not lic:
        _record_event(
            db,
            background_tasks,
            app,
            "register",
            f"Registration failed: invalid license key `{key_str}`.",
            False,
            username=username,
            ip=client_ip,
            hwid=hwid,
        )
        return ClientResponse(
            success=False,
            message="Invalid license key.",
        )

    if lic.status != "unused":
        _record_event(
            db,
            background_tasks,
            app,
            "register",
            f"Registration failed: license `{key_str}` is `{lic.status}`.",
            False,
            username=username,
            ip=client_ip,
            hwid=hwid,
        )
        return ClientResponse(
            success=False,
            message=f"License key cannot be used (status: {lic.status}).",
        )

    now = utcnow()
    expires_at = None if lic.duration_days == 0 else now + timedelta(days=lic.duration_days)

    user = User(
        app_id=app.id,
        subscription_id=lic.subscription_id,
        username=username,
        password_hash=hash_password(payload.password),
        license_key=lic.key,
        hwid=hwid,
        ip=client_ip,
        expires_at=expires_at,
        last_login=now,
    )
    db.add(user)
    db.flush()

    lic.status = "used"
    lic.used_by = user.username
    lic.hwid = hwid
    lic.ip = client_ip
    lic.used_at = now
    lic.expires_at = expires_at

    sess.authenticated = True
    sess.user_id = user.id
    sess.license_id = lic.id
    db.commit()
    db.refresh(user)

    sub_name = user.subscription.name if user.subscription else "Default"
    _record_event(
        db,
        background_tasks,
        app,
        "register",
        f"New user `{user.username}` registered with key `{lic.key}`.",
        True,
        username=user.username,
        ip=client_ip,
        hwid=hwid,
        extra={"Subscription": sub_name, "Duration": "Lifetime" if expires_at is None else f"{lic.duration_days}d"},
    )

    return ClientResponse(
        success=True,
        message="Registration successful.",
        info=_serialize_user_info(user),
    )


@router.post("/login", response_model=ClientResponse)
def client_login(
    payload: ClientLoginRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    """Authenticate an existing user with username, password, and HWID lock."""
    client_ip = get_client_ip(request)
    hwid = payload.hwid.strip() if payload.hwid else None
    username = payload.username.strip()

    sess, app, err = _get_valid_session(db, payload.session_id)
    if err or not sess or not app:
        return ClientResponse(success=False, message=err or "Invalid session.")

    blocked = _check_blacklist(db, app.id, client_ip, hwid)
    if blocked:
        _record_event(
            db,
            background_tasks,
            app,
            "login",
            f"Login blocked: {blocked.type.upper()} is blacklisted.",
            False,
            username=username,
            ip=client_ip,
            hwid=hwid,
        )
        return ClientResponse(
            success=False,
            message=f"Access denied: your {blocked.type.upper()} is blacklisted.",
        )

    user = (
        db.query(User)
        .filter(User.app_id == app.id, User.username == username)
        .first()
    )
    if not user or not verify_password(payload.password, user.password_hash):
        _record_event(
            db,
            background_tasks,
            app,
            "login",
            "Login failed: invalid username or password.",
            False,
            username=username,
            ip=client_ip,
            hwid=hwid,
        )
        return ClientResponse(
            success=False,
            message="Invalid username or password.",
        )

    if user.is_banned:
        reason = user.ban_reason or "Account banned."
        _record_event(
            db,
            background_tasks,
            app,
            "login",
            f"Login rejected: user is banned ({reason}).",
            False,
            username=user.username,
            ip=client_ip,
            hwid=hwid,
        )
        return ClientResponse(
            success=False,
            message=f"Your account is banned: {reason}",
        )

    now = utcnow()
    if user.expires_at is not None and user.expires_at < now:
        _record_event(
            db,
            background_tasks,
            app,
            "login",
            "Login rejected: subscription expired.",
            False,
            username=user.username,
            ip=client_ip,
            hwid=hwid,
        )
        return ClientResponse(
            success=False,
            message="Your subscription has expired.",
        )

    if app.hwid_lock:
        if not hwid:
            return ClientResponse(
                success=False,
                message="HWID is required for this application.",
            )
        if user.hwid is None:
            user.hwid = hwid
        elif user.hwid != hwid:
            _record_event(
                db,
                background_tasks,
                app,
                "login",
                "Login rejected: HWID mismatch.",
                False,
                username=user.username,
                ip=client_ip,
                hwid=hwid,
            )
            return ClientResponse(
                success=False,
                message="HWID mismatch. Contact support to reset your HWID.",
            )

    user.ip = client_ip
    user.last_login = now
    sess.authenticated = True
    sess.user_id = user.id
    db.commit()
    db.refresh(user)

    sub_name = user.subscription.name if user.subscription else "Default"
    _record_event(
        db,
        background_tasks,
        app,
        "login",
        f"User `{user.username}` logged in.",
        True,
        username=user.username,
        ip=client_ip,
        hwid=hwid,
        extra={"Subscription": sub_name},
    )

    return ClientResponse(
        success=True,
        message="Logged in successfully.",
        info=_serialize_user_info(user),
    )


@router.post("/license", response_model=ClientResponse)
def client_license_login(
    payload: ClientLicenseRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    """License-only authentication (activate or verify a key directly without username/password)."""
    client_ip = get_client_ip(request)
    hwid = payload.hwid.strip() if payload.hwid else None
    key_str = payload.license_key.strip()

    sess, app, err = _get_valid_session(db, payload.session_id)
    if err or not sess or not app:
        return ClientResponse(success=False, message=err or "Invalid session.")

    blocked = _check_blacklist(db, app.id, client_ip, hwid)
    if blocked:
        _record_event(
            db,
            background_tasks,
            app,
            "license",
            f"License login blocked: {blocked.type.upper()} is blacklisted.",
            False,
            username=key_str,
            ip=client_ip,
            hwid=hwid,
        )
        return ClientResponse(
            success=False,
            message=f"Access denied: your {blocked.type.upper()} is blacklisted.",
        )

    lic = (
        db.query(License)
        .filter(License.app_id == app.id, License.key == key_str)
        .first()
    )
    if not lic:
        _record_event(
            db,
            background_tasks,
            app,
            "license",
            f"Invalid license key `{key_str}`.",
            False,
            username=key_str,
            ip=client_ip,
            hwid=hwid,
        )
        return ClientResponse(
            success=False,
            message="Invalid license key.",
        )

    if lic.status == "banned":
        reason = lic.ban_reason or "License banned."
        _record_event(
            db,
            background_tasks,
            app,
            "license",
            f"License login rejected: key is banned ({reason}).",
            False,
            username=lic.key,
            ip=client_ip,
            hwid=hwid,
        )
        return ClientResponse(
            success=False,
            message=f"This license key is banned: {reason}",
        )

    now = utcnow()
    if lic.status == "expired" or (lic.expires_at is not None and lic.expires_at < now):
        if lic.status != "expired":
            lic.status = "expired"
            db.commit()
        _record_event(
            db,
            background_tasks,
            app,
            "license",
            f"License login rejected: key `{lic.key}` has expired.",
            False,
            username=lic.key,
            ip=client_ip,
            hwid=hwid,
        )
        return ClientResponse(
            success=False,
            message="This license key has expired.",
        )

    if app.hwid_lock and not hwid:
        return ClientResponse(
            success=False,
            message="HWID is required for this application.",
        )

    event_type = "license"
    if lic.status == "unused":
        event_type = "license_activate"
        lic.status = "used"
        lic.used_at = now
        lic.hwid = hwid
        lic.ip = client_ip
        lic.expires_at = None if lic.duration_days == 0 else now + timedelta(days=lic.duration_days)
    else:
        if app.hwid_lock:
            if lic.hwid is None:
                lic.hwid = hwid
            elif lic.hwid != hwid:
                _record_event(
                    db,
                    background_tasks,
                    app,
                    "license",
                    f"License login rejected: HWID mismatch for `{lic.key}`.",
                    False,
                    username=lic.key,
                    ip=client_ip,
                    hwid=hwid,
                )
                return ClientResponse(
                    success=False,
                    message="HWID mismatch. Contact support to reset your license HWID.",
                )
        lic.ip = client_ip

    sess.authenticated = True
    sess.license_id = lic.id
    db.commit()
    db.refresh(lic)

    sub_name = lic.subscription.name if lic.subscription else "Default"
    _record_event(
        db,
        background_tasks,
        app,
        event_type,
        f"License `{lic.key}` authenticated.",
        True,
        username=lic.key,
        ip=client_ip,
        hwid=hwid,
        extra={"Subscription": sub_name},
    )

    return ClientResponse(
        success=True,
        message="License verified successfully.",
        info=_serialize_license_info(lic),
    )


@router.post("/var", response_model=ClientResponse)
def client_get_variable(
    payload: ClientVarRequest,
    db: Session = Depends(get_db),
):
    """Fetch server-side global or per-user variables (requires authenticated session)."""
    sess, app, err = _get_valid_session(db, payload.session_id)
    if err or not sess or not app:
        return ClientResponse(success=False, message=err or "Invalid session.")

    if not sess.authenticated:
        return ClientResponse(
            success=False,
            message="Unauthorized: you must log in before fetching variables.",
        )

    # Fetch all accessible variables if var_name is omitted or "*"
    if not payload.var_name or payload.var_name.strip() == "*":
        global_vars = (
            db.query(AppVariable)
            .filter(AppVariable.app_id == app.id, AppVariable.user_id.is_(None))
            .all()
        )
        result = {v.name: v.value for v in global_vars}

        if sess.user_id:
            user_vars = (
                db.query(AppVariable)
                .filter(AppVariable.app_id == app.id, AppVariable.user_id == sess.user_id)
                .all()
            )
            for v in user_vars:
                result[v.name] = v.value

        return ClientResponse(
            success=True,
            message="Variables retrieved successfully.",
            info={"variables": result},
        )

    var_name = payload.var_name.strip()

    # Check per-user variable first
    if sess.user_id:
        user_var = (
            db.query(AppVariable)
            .filter(
                AppVariable.app_id == app.id,
                AppVariable.user_id == sess.user_id,
                AppVariable.name == var_name,
            )
            .first()
        )
        if user_var:
            return ClientResponse(
                success=True,
                message="Variable retrieved successfully.",
                info={"name": user_var.name, "value": user_var.value, "scope": "user"},
            )

    # Fall back to global app variable
    global_var = (
        db.query(AppVariable)
        .filter(
            AppVariable.app_id == app.id,
            AppVariable.user_id.is_(None),
            AppVariable.name == var_name,
        )
        .first()
    )
    if global_var:
        return ClientResponse(
            success=True,
            message="Variable retrieved successfully.",
            info={"name": global_var.name, "value": global_var.value, "scope": "global"},
        )

    return ClientResponse(
        success=False,
        message=f"Variable '{var_name}' not found.",
    )


@router.post("/sheet/auth", response_model=ClientResponse)
def client_sheet_auth(
    payload: ClientSheetAuthRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    """Direct Sheet-ID license authentication (Alone Auth style: only sheet_id + license_key + hwid)."""
    client_ip = get_client_ip(request)
    hwid = payload.hwid.strip() if payload.hwid else None
    key_str = payload.license_key.strip()
    sid = payload.sheet_id.strip()

    app = db.query(Application).filter(Application.sheet_id == sid).first()
    if not app:
        return ClientResponse(
            success=False,
            message="No application is connected to this Sheet ID.",
        )

    if not app.enabled:
        return ClientResponse(success=False, message="This application is currently disabled.")

    if payload.version and payload.version.strip() != app.version.strip():
        return ClientResponse(
            success=False,
            message=f"Outdated version ({payload.version}). Please update to {app.version}.",
            info={"update_required": True, "latest_version": app.version, "download_url": app.download_url},
        )

    blocked = _check_blacklist(db, app.id, client_ip, hwid)
    if blocked:
        _record_event(
            db, background_tasks, app, "sheet_auth",
            f"Blocked: {blocked.type.upper()} is blacklisted.", False,
            username=key_str, ip=client_ip, hwid=hwid,
        )
        return ClientResponse(success=False, message=f"Access denied: your {blocked.type.upper()} is blacklisted.")

    lic = db.query(License).filter(License.app_id == app.id, License.key == key_str).first()
    if not lic:
        _record_event(
            db, background_tasks, app, "sheet_auth",
            f"Invalid license key `{key_str}`.", False,
            username=key_str, ip=client_ip, hwid=hwid,
        )
        return ClientResponse(success=False, message="Invalid license key.")

    if lic.status == "banned":
        return ClientResponse(success=False, message=f"License banned: {lic.ban_reason or 'Banned'}")

    now = utcnow()
    if lic.status == "expired" or (lic.expires_at is not None and lic.expires_at < now):
        if lic.status != "expired":
            lic.status = "expired"
            db.commit()
        return ClientResponse(success=False, message="This license key has expired.")

    if app.hwid_lock and not hwid:
        return ClientResponse(success=False, message="HWID is required for this application.")

    if lic.status == "unused":
        if payload.auto_login:
            return ClientResponse(
                success=False,
                message="License was reset. Please enter your license key again.",
            )
        lic.status = "used"
        lic.used_at = now
        lic.hwid = hwid
        lic.ip = client_ip
        lic.expires_at = None if lic.duration_days == 0 else now + timedelta(days=lic.duration_days)
    else:
        if app.hwid_lock:
            if lic.hwid is None:
                if payload.auto_login:
                    return ClientResponse(
                        success=False,
                        message="MAC / HWID was reset. Please enter your license key again.",
                    )
                lic.hwid = hwid
            elif lic.hwid != hwid:
                _record_event(
                    db, background_tasks, app, "sheet_auth",
                    f"MAC / HWID mismatch for `{lic.key}`.", False,
                    username=lic.key, ip=client_ip, hwid=hwid,
                )
                return ClientResponse(success=False, message="MAC / HWID mismatch. Contact support to reset.")
        lic.ip = client_ip

    db.commit()
    db.refresh(lic)
    _record_event(
        db, background_tasks, app, "sheet_auth",
        f"License `{lic.key}` authenticated via Sheet ID.", True,
        username=lic.key, ip=client_ip, hwid=hwid,
    )
    return ClientResponse(
        success=True,
        message="Authenticated successfully.",
        info=_serialize_license_info(lic),
    )
