from __future__ import annotations

import hashlib
import os
import re
import secrets
import shutil
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Tuple

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from sqlalchemy import desc, func, or_, select
from sqlalchemy.orm import Session

from app.config import get_releases_dir, is_cookie_secure
from app.database import get_db
from app.models import (
    AdminSession,
    AdminUser,
    DailyActivePing,
    DeviceTelemetry,
    ManagedDevice,
    VipActivation,
    VipKey,
)
from app.rate_limit import limit_admin_api, limit_strict_auth
from app.realtime import build_device_command_payload, realtime_manager
from app.routers.public import config_to_schema, get_or_create_config
from app.schemas import (
    AdminOverviewResponse,
    AdminPasswordChangeRequest,
    AnalyticsResponse,
    ApkUploadResponse,
    AppPowerRequest,
    AppPowerResponse,
    BreakdownItem,
    DailySeriesPoint,
    DeviceHeadphonesControlRequest,
    DevicePlaybackCommandRequest,
    LoginRequest,
    LoginResponse,
    ManagedDeviceItem,
    ManagedDevicePatchRequest,
    PIN_CODE_RE,
    RemoteConfigSchema,
    VipKeyCreateRequest,
    VipKeyItem,
)
from app.security import (
    clear_auth_cookies,
    create_admin_session,
    csrf_cookie_name,
    hash_password,
    require_admin,
    revoke_all_admin_sessions,
    set_auth_cookies,
    verify_password,
    verify_prelogin_csrf,
)

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])

KEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def generate_vip_code() -> str:
    def block() -> str:
        return "".join(secrets.choice(KEY_ALPHABET) for _ in range(4))

    return f"LARKX-{block()}-{block()}-{block()}"


@router.get("/csrf", dependencies=[Depends(limit_admin_api)])
def get_prelogin_csrf_token(response: Response) -> dict[str, str]:
    token = secrets.token_urlsafe(32)
    response.set_cookie(
        key=csrf_cookie_name(),
        value=token,
        max_age=3600,
        path="/",
        httponly=False,
        secure=is_cookie_secure(),
        samesite="strict",
    )
    return {"csrf_token": token}


@router.post("/login", response_model=LoginResponse, dependencies=[Depends(limit_strict_auth)])
def admin_login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> LoginResponse:
    verify_prelogin_csrf(request)

    admin = db.execute(
        select(AdminUser).where(AdminUser.username == payload.username.strip())
    ).scalar_one_or_none()

    if admin is None or not admin.is_active or not verify_password(payload.password, admin.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    jwt_token, csrf_token, expires_at = create_admin_session(db, admin)
    set_auth_cookies(response, jwt_token, csrf_token, expires_at)

    return LoginResponse(
        authenticated=True,
        username=admin.username,
        role=admin.role,
        csrf_token=csrf_token,
    )


@router.post("/logout", dependencies=[Depends(limit_admin_api)])
def admin_logout(
    response: Response,
    auth: Tuple[AdminUser, AdminSession] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    admin, _ = auth
    revoke_all_admin_sessions(db, admin.id)
    clear_auth_cookies(response)
    return {"authenticated": False}


@router.get("/me", response_model=LoginResponse, dependencies=[Depends(limit_admin_api)])
def admin_me(auth: Tuple[AdminUser, AdminSession] = Depends(require_admin)) -> LoginResponse:
    admin, session_row = auth
    return LoginResponse(
        authenticated=True,
        username=admin.username,
        role=admin.role,
        csrf_token=session_row.csrf_token,
    )


@router.post("/password", response_model=LoginResponse, dependencies=[Depends(limit_strict_auth)])
def change_admin_password(
    payload: AdminPasswordChangeRequest,
    response: Response,
    auth: Tuple[AdminUser, AdminSession] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> LoginResponse:
    admin, _ = auth
    if not verify_password(payload.current_password, admin.password_hash):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect")

    admin.password_hash = hash_password(payload.new_password)
    db.add(admin)
    db.commit()

    revoke_all_admin_sessions(db, admin.id)
    jwt_token, csrf_token, expires_at = create_admin_session(db, admin)
    set_auth_cookies(response, jwt_token, csrf_token, expires_at)

    return LoginResponse(
        authenticated=True,
        username=admin.username,
        role=admin.role,
        csrf_token=csrf_token,
    )


@router.get("/config", response_model=RemoteConfigSchema, dependencies=[Depends(limit_admin_api)])
def admin_get_config(
    auth: Tuple[AdminUser, AdminSession] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> RemoteConfigSchema:
    _ = auth
    cfg = get_or_create_config(db)
    return config_to_schema(cfg)


@router.put("/config", response_model=RemoteConfigSchema, dependencies=[Depends(limit_admin_api)])
def admin_update_config(
    payload: RemoteConfigSchema,
    auth: Tuple[AdminUser, AdminSession] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> RemoteConfigSchema:
    _ = auth
    cfg = get_or_create_config(db)
    cfg.remote_version_code = payload.remote_version_code
    cfg.remote_version_name = payload.remote_version_name
    cfg.apk_download_url = payload.apk_download_url
    cfg.apk_sha256 = payload.apk_sha256
    cfg.changelog = payload.changelog
    cfg.force_update = payload.force_update
    cfg.maintenance_mode = payload.maintenance_mode
    cfg.maintenance_message = payload.maintenance_message
    cfg.announcement_id = payload.announcement_id
    cfg.announcement_banner = payload.announcement_banner
    cfg.accent_color = payload.accent_color
    cfg.support_url = payload.support_url
    cfg.app_enabled = payload.app_enabled
    if payload.stop_message.strip():
        cfg.stop_message = payload.stop_message.strip()
    db.add(cfg)
    db.commit()
    db.refresh(cfg)
    return config_to_schema(cfg)


def _format_listening_duration(seconds: int) -> str:
    total = max(0, int(seconds))
    hours = total // 3600
    mins = (total % 3600) // 60
    if hours > 0:
        return f"{hours}h {mins:02d}m"
    if mins > 0:
        return f"{mins}m {total % 60:02d}s"
    return f"{total}s"


def _device_to_item(dev: ManagedDevice, online_cutoff: datetime) -> ManagedDeviceItem:
    last_seen = dev.last_seen_at
    if last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=timezone.utc)
    sec = int(dev.listening_seconds or 0)
    return ManagedDeviceItem(
        device_id=dev.device_id,
        custom_name=dev.custom_name,
        phone_marketing_name=dev.phone_marketing_name,
        raw_model=dev.raw_model,
        manufacturer=dev.manufacturer,
        android_version=dev.android_version,
        app_version=dev.app_version,
        status=dev.status,
        status_message=dev.status_message or "",
        is_vip=bool(dev.is_vip),
        listening_seconds=sec,
        listening_hours=round(sec / 3600.0, 2),
        formatted_duration=_format_listening_duration(sec),
        is_online=(last_seen >= online_cutoff) or realtime_manager.is_device_connected(dev.device_id),
        last_song_title=dev.last_song_title,
        last_song_artist=dev.last_song_artist,
        last_song_played_at=dev.last_song_played_at,
        is_playing_now=bool(dev.is_playing_now),
        pending_command=dev.pending_command,
        command_id=int(dev.command_id or 0),
        pin_lock_enabled=bool(dev.pin_lock_enabled),
        pin_lock_code=dev.pin_lock_code,
        pin_lock_version=int(dev.pin_lock_version or 0),
        headphones_connected=bool(getattr(dev, "headphones_connected", False))
        or ((getattr(dev, "audio_output_type", "PHONE_SPEAKER") or "PHONE_SPEAKER") != "PHONE_SPEAKER"),
        headphone_name=(getattr(dev, "audio_device_name", "") or getattr(dev, "headphone_name", None) or None),
        audio_output_type=(
            getattr(dev, "audio_output_type", None)
            if (getattr(dev, "audio_output_type", None) and getattr(dev, "audio_output_type", None) != "PHONE_SPEAKER")
            else ("EARBUDS" if getattr(dev, "headphones_connected", False) else "PHONE_SPEAKER")
        ),
        audio_device_name=(getattr(dev, "audio_device_name", "") or getattr(dev, "headphone_name", "") or ""),
        current_ear_mode=(getattr(dev, "current_ear_mode", None) or "both"),
        remote_ear_mode=(getattr(dev, "remote_ear_mode", None) or "both"),
        remote_ear_mono_downmix=bool(
            True
            if getattr(dev, "remote_ear_mono_downmix", None) is None
            else getattr(dev, "remote_ear_mono_downmix", True)
        ),
        ear_control_version=int(getattr(dev, "ear_control_version", 0) or 0),
        last_seen_at=dev.last_seen_at,
        created_at=dev.created_at,
    )


@router.get("/overview", response_model=AdminOverviewResponse, dependencies=[Depends(limit_admin_api)])
def admin_get_overview(
    auth: Tuple[AdminUser, AdminSession] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminOverviewResponse:
    _ = auth
    cfg = get_or_create_config(db)
    online_cutoff = datetime.now(timezone.utc) - timedelta(minutes=3)

    total_users = db.execute(select(func.count(ManagedDevice.id))).scalar_one() or 0
    online_users = (
        db.execute(
            select(func.count(ManagedDevice.id)).where(ManagedDevice.last_seen_at >= online_cutoff)
        ).scalar_one()
        or 0
    )
    vip_users = (
        db.execute(
            select(func.count(ManagedDevice.id)).where(ManagedDevice.is_vip == True)  # noqa: E712
        ).scalar_one()
        or 0
    )
    suspended_count = (
        db.execute(
            select(func.count(ManagedDevice.id)).where(ManagedDevice.status == "suspended")
        ).scalar_one()
        or 0
    )
    banned_count = (
        db.execute(
            select(func.count(ManagedDevice.id)).where(ManagedDevice.status == "banned")
        ).scalar_one()
        or 0
    )
    total_sec = db.execute(select(func.coalesce(func.sum(ManagedDevice.listening_seconds), 0))).scalar_one() or 0

    return AdminOverviewResponse(
        app_enabled=bool(cfg.app_enabled),
        stop_message=cfg.stop_message or "",
        global_pin_enabled=bool(getattr(cfg, "global_pin_enabled", False)),
        global_pin_code=getattr(cfg, "global_pin_code", None),
        global_pin_version=int(getattr(cfg, "global_pin_version", 0) or 0),
        total_users=int(total_users),
        online_users=int(online_users),
        vip_users=int(vip_users),
        suspended_count=int(suspended_count),
        banned_count=int(banned_count),
        total_listening_hours=round(int(total_sec) / 3600.0, 2),
        total_listening_seconds=int(total_sec),
        remote_version_code=cfg.remote_version_code,
        remote_version_name=cfg.remote_version_name,
        force_update=bool(cfg.force_update),
    )


@router.put("/app-power", response_model=AppPowerResponse, dependencies=[Depends(limit_admin_api)])
async def admin_set_app_power(
    payload: AppPowerRequest,
    auth: Tuple[AdminUser, AdminSession] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AppPowerResponse:
    _ = auth
    cfg = get_or_create_config(db)
    cfg.app_enabled = bool(payload.app_enabled)
    cleaned_msg = payload.stop_message.strip()
    if cleaned_msg:
        cfg.stop_message = cleaned_msg
    elif not cfg.stop_message:
        cfg.stop_message = "LarkX is temporarily paused by the administrator."

    if payload.global_pin_enabled is not None or payload.global_pin_code is not None or payload.force_global_relock:
        next_enabled = (
            bool(payload.global_pin_enabled)
            if payload.global_pin_enabled is not None
            else bool(cfg.global_pin_enabled)
        )
        next_code = (
            payload.global_pin_code
            if payload.global_pin_code is not None
            else (cfg.global_pin_code or "")
        )
        if next_enabled and not PIN_CODE_RE.match(next_code or ""):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Global PIN code must be 4 to 6 numeric digits",
            )
        became_enabled = next_enabled and not bool(cfg.global_pin_enabled)
        code_changed = payload.global_pin_code is not None and (next_code != (cfg.global_pin_code or ""))
        if next_enabled and (became_enabled or code_changed or payload.force_global_relock):
            cfg.global_pin_version = int(cfg.global_pin_version or 0) + 1
        cfg.global_pin_enabled = next_enabled
        if payload.global_pin_code is not None:
            cfg.global_pin_code = next_code or None

    db.add(cfg)
    db.commit()
    db.refresh(cfg)

    # Instant WebSocket push to every connected LarkX device & all connected Admin clients
    connected_ids = realtime_manager.connected_device_ids()
    if connected_ids:
        devices = db.execute(
            select(ManagedDevice).where(ManagedDevice.device_id.in_(connected_ids))
        ).scalars().all()
        by_id = {d.device_id: d for d in devices}
        for cid in connected_ids:
            dev_row = by_id.get(cid)
            if dev_row is not None:
                await realtime_manager.push_to_device(
                    cid, build_device_command_payload(dev_row, cfg, event_type="power_update")
                )
            else:
                await realtime_manager.push_to_device(
                    cid,
                    {
                        "type": "power_update",
                        "device_id": cid,
                        "app_enabled": bool(cfg.app_enabled),
                        "stop_message": cfg.stop_message,
                    },
                )
    await realtime_manager.broadcast_to_admins(
        {
            "type": "power_update",
            "app_enabled": bool(cfg.app_enabled),
            "stop_message": cfg.stop_message,
            "global_pin_enabled": bool(cfg.global_pin_enabled),
            "global_pin_code": cfg.global_pin_code,
            "global_pin_version": int(cfg.global_pin_version or 0),
        }
    )

    return AppPowerResponse(
        app_enabled=bool(cfg.app_enabled),
        stop_message=cfg.stop_message,
        global_pin_enabled=bool(cfg.global_pin_enabled),
        global_pin_code=cfg.global_pin_code,
        global_pin_version=int(cfg.global_pin_version or 0),
    )


@router.get("/users", response_model=list[ManagedDeviceItem], dependencies=[Depends(limit_admin_api)])
def admin_list_users(
    q: str = Query(default="", max_length=120),
    filter: str = Query(default="all", max_length=24),
    auth: Tuple[AdminUser, AdminSession] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[ManagedDeviceItem]:
    _ = auth
    online_cutoff = datetime.now(timezone.utc) - timedelta(minutes=3)
    stmt = select(ManagedDevice)

    term = q.strip()
    if term:
        like_term = f"%{term}%"
        stmt = stmt.where(
            or_(
                ManagedDevice.custom_name.ilike(like_term),
                ManagedDevice.phone_marketing_name.ilike(like_term),
                ManagedDevice.raw_model.ilike(like_term),
                ManagedDevice.device_id.ilike(like_term),
            )
        )

    f = filter.strip().lower()
    if f == "online":
        stmt = stmt.where(ManagedDevice.last_seen_at >= online_cutoff)
    elif f == "vip":
        stmt = stmt.where(ManagedDevice.is_vip == True)  # noqa: E712
    elif f == "suspended":
        stmt = stmt.where(ManagedDevice.status == "suspended")
    elif f == "banned":
        stmt = stmt.where(ManagedDevice.status == "banned")

    rows = db.execute(stmt.order_by(desc(ManagedDevice.last_seen_at))).scalars().all()
    return [_device_to_item(r, online_cutoff) for r in rows]


@router.patch("/users/{device_id}", response_model=ManagedDeviceItem, dependencies=[Depends(limit_admin_api)])
async def admin_patch_user(
    device_id: str,
    payload: ManagedDevicePatchRequest,
    auth: Tuple[AdminUser, AdminSession] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> ManagedDeviceItem:
    _ = auth
    dev = db.execute(select(ManagedDevice).where(ManagedDevice.device_id == device_id)).scalar_one_or_none()
    if dev is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")

    if "custom_name" in payload.model_fields_set:
        cleaned = (payload.custom_name or "").strip()
        dev.custom_name = cleaned if cleaned else None
    if payload.status is not None:
        dev.status = payload.status
    if payload.status_message is not None:
        dev.status_message = payload.status_message.strip()
    if payload.is_vip is not None:
        dev.is_vip = bool(payload.is_vip)

    if payload.pin_lock_enabled is not None or payload.pin_lock_code is not None or payload.force_relock:
        next_enabled = (
            bool(payload.pin_lock_enabled)
            if payload.pin_lock_enabled is not None
            else bool(dev.pin_lock_enabled)
        )
        next_code = (
            payload.pin_lock_code
            if payload.pin_lock_code is not None
            else (dev.pin_lock_code or "")
        )
        if next_enabled and not PIN_CODE_RE.match(next_code or ""):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="PIN lock code must be 4 to 6 numeric digits",
            )
        became_enabled = next_enabled and not bool(dev.pin_lock_enabled)
        code_changed = payload.pin_lock_code is not None and (next_code != (dev.pin_lock_code or ""))
        if next_enabled and (became_enabled or code_changed or payload.force_relock):
            dev.pin_lock_version = int(dev.pin_lock_version or 0) + 1
        dev.pin_lock_enabled = next_enabled
        if payload.pin_lock_code is not None:
            dev.pin_lock_code = next_code or None

    if payload.remote_ear_mode is not None or payload.remote_ear_mono_downmix is not None:
        if payload.remote_ear_mode is not None:
            dev.remote_ear_mode = payload.remote_ear_mode
        if payload.remote_ear_mono_downmix is not None:
            dev.remote_ear_mono_downmix = bool(payload.remote_ear_mono_downmix)
        dev.ear_control_version = int(dev.ear_control_version or 0) + 1

    db.add(dev)
    db.commit()
    db.refresh(dev)
    cfg = get_or_create_config(db)
    await realtime_manager.push_to_device(
        dev.device_id, build_device_command_payload(dev, cfg, event_type="device_patch")
    )
    online_cutoff = datetime.now(timezone.utc) - timedelta(minutes=3)
    item = _device_to_item(dev, online_cutoff)
    await realtime_manager.broadcast_to_admins({"type": "device_update", "device": item.model_dump(mode="json")})
    return item


@router.post("/users/{device_id}/headphones", response_model=ManagedDeviceItem, dependencies=[Depends(limit_admin_api)])
async def admin_set_device_headphones(
    device_id: str,
    payload: DeviceHeadphonesControlRequest,
    auth: Tuple[AdminUser, AdminSession] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> ManagedDeviceItem:
    _ = auth
    dev = db.execute(select(ManagedDevice).where(ManagedDevice.device_id == device_id)).scalar_one_or_none()
    if dev is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")

    dev.remote_ear_mode = payload.ear_mode
    dev.remote_ear_mono_downmix = bool(payload.mono_downmix)
    dev.ear_control_version = int(dev.ear_control_version or 0) + 1
    db.add(dev)
    db.commit()
    db.refresh(dev)
    cfg = get_or_create_config(db)
    await realtime_manager.push_to_device(
        dev.device_id, build_device_command_payload(dev, cfg, event_type="headphones_command")
    )
    online_cutoff = datetime.now(timezone.utc) - timedelta(minutes=3)
    item = _device_to_item(dev, online_cutoff)
    await realtime_manager.broadcast_to_admins({"type": "device_update", "device": item.model_dump(mode="json")})
    return item


@router.post("/users/{device_id}/playback", response_model=ManagedDeviceItem, dependencies=[Depends(limit_admin_api)])
async def admin_send_playback_command(
    device_id: str,
    payload: DevicePlaybackCommandRequest,
    auth: Tuple[AdminUser, AdminSession] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> ManagedDeviceItem:
    _ = auth
    dev = db.execute(select(ManagedDevice).where(ManagedDevice.device_id == device_id)).scalar_one_or_none()
    if dev is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")

    dev.pending_command = payload.action
    dev.command_id = int(dev.command_id or 0) + 1
    db.add(dev)
    db.commit()
    db.refresh(dev)
    cfg = get_or_create_config(db)
    await realtime_manager.push_to_device(
        dev.device_id, build_device_command_payload(dev, cfg, event_type="playback_command")
    )
    online_cutoff = datetime.now(timezone.utc) - timedelta(minutes=3)
    item = _device_to_item(dev, online_cutoff)
    await realtime_manager.broadcast_to_admins({"type": "device_update", "device": item.model_dump(mode="json")})
    return item


MAX_APK_UPLOAD_BYTES = 200 * 1024 * 1024


@router.post("/upload-apk", response_model=ApkUploadResponse, dependencies=[Depends(limit_admin_api)])
async def admin_upload_apk(
    request: Request,
    apk_file: UploadFile = File(...),
    remote_version_code: int = Form(..., ge=1, le=999_999_999),
    remote_version_name: str = Form(..., min_length=1, max_length=32),
    changelog: str = Form(default="", max_length=4000),
    force_update: bool = Form(default=False),
    auth: Tuple[AdminUser, AdminSession] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> ApkUploadResponse:
    _ = auth
    orig_name = (apk_file.filename or "").strip()
    if not orig_name.lower().endswith(".apk"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only .apk files are permitted")

    safe_ver_name = re.sub(r"[^A-Za-z0-9._-]", "", remote_version_name.strip()) or "release"
    releases_dir = get_releases_dir()
    safe_filename = f"larkx-{remote_version_code}-{safe_ver_name}.apk"
    dest_path = (releases_dir / safe_filename).resolve()
    latest_path = (releases_dir / "larkx-latest.apk").resolve()
    tmp_path = (releases_dir / f".upload-{secrets.token_hex(8)}.part").resolve()

    if not str(dest_path).startswith(str(releases_dir) + os.sep):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid release version path")

    hasher = hashlib.sha256()
    total_size = 0
    try:
        with tmp_path.open("wb") as out_f:
            while True:
                chunk = await apk_file.read(1024 * 1024)
                if not chunk:
                    break
                total_size += len(chunk)
                if total_size > MAX_APK_UPLOAD_BYTES:
                    raise HTTPException(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        detail="APK exceeds 200 MB upload limit",
                    )
                out_f.write(chunk)
                hasher.update(chunk)

        if total_size < 100 or not zipfile.is_zipfile(tmp_path):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or corrupt APK archive")

        with zipfile.ZipFile(tmp_path, "r") as zf:
            if "AndroidManifest.xml" not in zf.namelist():
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Uploaded archive is missing AndroidManifest.xml",
                )

        os.replace(tmp_path, dest_path)
        shutil.copy2(dest_path, latest_path)
    except HTTPException:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
    except Exception as exc:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"APK validation failed: {exc}") from exc

    sha256_hex = hasher.hexdigest().lower()
    public_base = os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/") or str(request.base_url).rstrip("/")
    download_url = f"{public_base}/downloads/{safe_filename}"

    cfg = get_or_create_config(db)
    cfg.remote_version_code = remote_version_code
    cfg.remote_version_name = remote_version_name.strip()
    cfg.apk_download_url = download_url
    cfg.apk_sha256 = sha256_hex
    cfg.changelog = changelog.strip() or f"LarkX Release v{remote_version_name.strip()} ({remote_version_code})"
    cfg.force_update = force_update
    db.add(cfg)
    db.commit()
    db.refresh(cfg)

    return ApkUploadResponse(
        filename=safe_filename,
        size_bytes=total_size,
        sha256=sha256_hex,
        config=config_to_schema(cfg),
    )


@router.get("/vip-keys", response_model=list[VipKeyItem], dependencies=[Depends(limit_admin_api)])
def list_vip_keys(
    auth: Tuple[AdminUser, AdminSession] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[VipKeyItem]:
    _ = auth
    rows = db.execute(select(VipKey).order_by(desc(VipKey.created_at))).scalars().all()
    counts = dict(
        db.execute(
            select(VipActivation.vip_key_id, func.count(VipActivation.id)).group_by(VipActivation.vip_key_id)
        ).all()
    )
    return [
        VipKeyItem(
            id=row.id,
            key_code=row.key_code,
            label=row.label,
            max_devices=row.max_devices,
            used_devices=int(counts.get(row.id, 0)),
            expires_at=row.expires_at,
            is_revoked=row.is_revoked,
            created_at=row.created_at,
        )
        for row in rows
    ]


@router.post("/vip-keys", response_model=VipKeyItem, status_code=201, dependencies=[Depends(limit_admin_api)])
def create_vip_key(
    payload: VipKeyCreateRequest,
    auth: Tuple[AdminUser, AdminSession] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> VipKeyItem:
    _ = auth
    code = payload.custom_code or generate_vip_code()
    existing = db.execute(select(VipKey.id).where(VipKey.key_code == code)).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="VIP key already exists")

    expires_at = (
        datetime.now(timezone.utc) + timedelta(days=payload.expires_days)
        if payload.expires_days
        else None
    )
    row = VipKey(
        key_code=code,
        label=payload.label.strip() or "Pro Member",
        max_devices=payload.max_devices,
        expires_at=expires_at,
        is_revoked=False,
    )
    db.add(row)
    db.commit()
    db.refresh(row)

    return VipKeyItem(
        id=row.id,
        key_code=row.key_code,
        label=row.label,
        max_devices=row.max_devices,
        used_devices=0,
        expires_at=row.expires_at,
        is_revoked=row.is_revoked,
        created_at=row.created_at,
    )


@router.delete("/vip-keys/{key_id}", dependencies=[Depends(limit_admin_api)])
def revoke_vip_key(
    key_id: int,
    auth: Tuple[AdminUser, AdminSession] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    _ = auth
    row = db.execute(select(VipKey).where(VipKey.id == key_id)).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="VIP key not found")
    row.is_revoked = True
    db.add(row)
    db.commit()
    return {"revoked": True}


@router.get("/analytics", response_model=AnalyticsResponse, dependencies=[Depends(limit_admin_api)])
def get_analytics(
    auth: Tuple[AdminUser, AdminSession] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AnalyticsResponse:
    _ = auth
    now = datetime.now(timezone.utc)
    today_str = now.strftime("%Y-%m-%d")

    total_installs = db.execute(select(func.count(DeviceTelemetry.id))).scalar_one()
    dau = db.execute(
        select(func.count(DailyActivePing.id)).where(DailyActivePing.ping_date == today_str)
    ).scalar_one()
    active_vip_users = db.execute(
        select(func.count(DeviceTelemetry.id)).where(DeviceTelemetry.is_vip == True)  # noqa: E712
    ).scalar_one()
    total_vip_keys = db.execute(
        select(func.count(VipKey.id)).where(VipKey.is_revoked == False)  # noqa: E712
    ).scalar_one()

    # Build continuous 14-day series
    start_date = (now - timedelta(days=13)).strftime("%Y-%m-%d")
    raw_series = dict(
        db.execute(
            select(DailyActivePing.ping_date, func.count(DailyActivePing.id))
            .where(DailyActivePing.ping_date >= start_date)
            .group_by(DailyActivePing.ping_date)
        ).all()
    )
    daily_series = []
    for offset in range(13, -1, -1):
        d = (now - timedelta(days=offset)).strftime("%Y-%m-%d")
        daily_series.append(DailySeriesPoint(date=d, active_users=int(raw_series.get(d, 0))))

    ver_rows = db.execute(
        select(DeviceTelemetry.app_version_name, func.count(DeviceTelemetry.id))
        .group_by(DeviceTelemetry.app_version_name)
        .order_by(desc(func.count(DeviceTelemetry.id)))
        .limit(8)
    ).all()
    os_rows = db.execute(
        select(DeviceTelemetry.os_version, func.count(DeviceTelemetry.id))
        .group_by(DeviceTelemetry.os_version)
        .order_by(desc(func.count(DeviceTelemetry.id)))
        .limit(8)
    ).all()

    return AnalyticsResponse(
        total_installs=int(total_installs),
        daily_active_users=int(dau),
        active_vip_users=int(active_vip_users),
        total_vip_keys=int(total_vip_keys),
        daily_series=daily_series,
        version_breakdown=[BreakdownItem(label=r[0], count=int(r[1])) for r in ver_rows],
        os_breakdown=[BreakdownItem(label=r[0], count=int(r[1])) for r in os_rows],
    )
