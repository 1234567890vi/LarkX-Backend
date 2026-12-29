from __future__ import annotations

import hmac
import logging
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Tuple

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, HTTPException, Request, Response, status
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.config import get_admin_app_key, get_jwt_secret, get_session_ttl_hours, is_cookie_secure
from app.database import get_db
from app.models import AdminSession, AdminUser

logger = logging.getLogger("larkx.security")

# Hardcoded JWT verification algorithm (never allow 'none' or header-derived alg)
JWT_ALGORITHM = "HS256"
JWT_SECRET = get_jwt_secret()

password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)


def session_cookie_name() -> str:
    return "__Host-larkx_session" if is_cookie_secure() else "larkx_session"


def csrf_cookie_name() -> str:
    return "__Host-larkx_csrf" if is_cookie_secure() else "larkx_csrf"


def hash_password(password: str) -> str:
    return password_hasher.hash(password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    try:
        return password_hasher.verify(password_hash, plain_password)
    except VerifyMismatchError:
        return False


def ensure_bootstrap_admin(db: Session) -> None:
    existing = db.execute(select(AdminUser).limit(1)).scalar_one_or_none()
    if existing is not None:
        return

    username = os.getenv("ADMIN_USERNAME", "admin").strip() or "admin"
    prehashed = os.getenv("ADMIN_PASSWORD_HASH", "").strip()
    initial_pw = os.getenv("ADMIN_INITIAL_PASSWORD", "").strip()

    if prehashed:
        pw_hash = prehashed
    elif initial_pw:
        if len(initial_pw) < 12:
            raise RuntimeError("ADMIN_INITIAL_PASSWORD must be at least 12 characters")
        pw_hash = hash_password(initial_pw)
    else:
        env_mode = os.getenv("LARKX_ENV", "development").lower()
        if env_mode == "production":
            raise RuntimeError(
                "ADMIN_INITIAL_PASSWORD or ADMIN_PASSWORD_HASH must be set in production"
            )
        # Local/dev ephemeral bootstrap credential (never hardcoded literal)
        generated_pw = secrets.token_urlsafe(18)
        pw_hash = hash_password(generated_pw)
        logger.warning(
            "Bootstrapped initial dev admin user '%s' with a one-time generated credential. "
            "Set ADMIN_INITIAL_PASSWORD in environment for deterministic login.",
            username,
        )
        # Write exclusively to local non-production dev bootstrap note if writable
        from app.config import BASE_DIR
        try:
            (BASE_DIR / ".dev_admin_password").write_text(
                f"username={username}\npassword={generated_pw}\n", encoding="utf-8"
            )
        except OSError:
            pass

    admin = AdminUser(
        username=username,
        password_hash=pw_hash,
        role="superadmin",
        is_active=True,
    )
    db.add(admin)
    db.commit()


def create_admin_session(db: Session, admin: AdminUser) -> Tuple[str, str, datetime]:
    ttl_hours = get_session_ttl_hours()
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(hours=ttl_hours)
    jti = secrets.token_hex(24)
    csrf_token = secrets.token_urlsafe(32)

    db_session = AdminSession(
        jti=jti,
        admin_id=admin.id,
        csrf_token=csrf_token,
        expires_at=expires_at,
        revoked=False,
    )
    db.add(db_session)
    db.commit()

    payload = {
        "sub": str(admin.id),
        "username": admin.username,
        "role": admin.role,
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return token, csrf_token, expires_at


def set_auth_cookies(response: Response, jwt_token: str, csrf_token: str, expires_at: datetime) -> None:
    secure = is_cookie_secure()
    max_age = int((expires_at - datetime.now(timezone.utc)).total_seconds())
    response.set_cookie(
        key=session_cookie_name(),
        value=jwt_token,
        max_age=max_age,
        path="/",
        httponly=True,
        secure=secure,
        samesite="strict",
    )
    response.set_cookie(
        key=csrf_cookie_name(),
        value=csrf_token,
        max_age=max_age,
        path="/",
        httponly=False,
        secure=secure,
        samesite="strict",
    )


def clear_auth_cookies(response: Response) -> None:
    secure = is_cookie_secure()
    response.delete_cookie(key=session_cookie_name(), path="/", httponly=True, secure=secure, samesite="strict")
    response.delete_cookie(key=csrf_cookie_name(), path="/", httponly=False, secure=secure, samesite="strict")


def revoke_all_admin_sessions(db: Session, admin_id: int) -> None:
    db.execute(
        update(AdminSession)
        .where(AdminSession.admin_id == admin_id, AdminSession.revoked == False)  # noqa: E712
        .values(revoked=True)
    )
    db.commit()


def verify_prelogin_csrf(request: Request) -> None:
    cookie_csrf = request.cookies.get(csrf_cookie_name(), "")
    header_csrf = request.headers.get("X-CSRF-Token", "")
    if not cookie_csrf or not header_csrf or not hmac.compare_digest(cookie_csrf, header_csrf):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token missing or invalid",
        )


def require_admin(
    request: Request,
    db: Session = Depends(get_db),
) -> Tuple[AdminUser, AdminSession]:
    # Direct standalone Admin App key authentication (bypasses login & CSRF)
    app_key_header = request.headers.get("X-Admin-App-Key", "").strip()
    expected_app_key = get_admin_app_key()
    if app_key_header and expected_app_key and hmac.compare_digest(app_key_header, expected_app_key):
        admin = db.execute(select(AdminUser).order_by(AdminUser.id.asc()).limit(1)).scalar_one_or_none()
        if admin is None:
            ensure_bootstrap_admin(db)
            admin = db.execute(select(AdminUser).order_by(AdminUser.id.asc()).limit(1)).scalar_one_or_none()
        if admin is None or not admin.is_active:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied")
        synthetic_session = AdminSession(
            jti="admin-app-direct",
            admin_id=admin.id,
            csrf_token="admin-app-direct",
            expires_at=datetime.now(timezone.utc) + timedelta(hours=24),
            revoked=False,
        )
        return admin, synthetic_session

    token = request.cookies.get(session_cookie_name())
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )

    try:
        payload = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM],
            options={"require": ["exp", "sub", "jti"]},
        )
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session",
        )

    jti = payload.get("jti")
    sub = payload.get("sub")
    if not isinstance(jti, str) or not isinstance(sub, str) or not sub.isdigit():
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid session token")

    session_row = db.execute(
        select(AdminSession).where(AdminSession.jti == jti)
    ).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    if (
        session_row is None
        or session_row.revoked
        or session_row.expires_at.replace(tzinfo=timezone.utc) <= now
    ):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired or revoked")

    admin = db.execute(
        select(AdminUser).where(AdminUser.id == int(sub))
    ).scalar_one_or_none()
    if admin is None or not admin.is_active or admin.role not in ("admin", "superadmin"):
        if admin is not None and not admin.is_active:
            revoke_all_admin_sessions(db, admin.id)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied")

    # Enforce Double-Submit CSRF verification on all state-changing admin methods
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        cookie_csrf = request.cookies.get(csrf_cookie_name(), "")
        header_csrf = request.headers.get("X-CSRF-Token", "")
        if (
            not cookie_csrf
            or not header_csrf
            or not hmac.compare_digest(cookie_csrf, header_csrf)
            or not hmac.compare_digest(session_row.csrf_token, header_csrf)
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="CSRF validation failed",
            )

    return admin, session_row
