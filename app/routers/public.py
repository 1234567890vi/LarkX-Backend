from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import (
    AppRemoteConfig,
    DailyActivePing,
    DeviceTelemetry,
    ManagedDevice,
    VipActivation,
    VipKey,
)
from app.rate_limit import limit_public_api, limit_strict_auth
from app.realtime import compute_effective_pin, realtime_manager
from app.schemas import (
    HeartbeatRequest,
    HeartbeatResponse,
    RemoteConfigSchema,
    TelemetryPingRequest,
    VipVerifyRequest,
    VipVerifyResponse,
)

router = APIRouter(prefix="/api/v1", tags=["public"])


def config_to_schema(cfg: AppRemoteConfig) -> RemoteConfigSchema:
    return RemoteConfigSchema(
        remote_version_code=cfg.remote_version_code,
        remote_version_name=cfg.remote_version_name,
        apk_download_url=cfg.apk_download_url,
        apk_sha256=getattr(cfg, "apk_sha256", "") or "",
        changelog=cfg.changelog,
        force_update=cfg.force_update,
        maintenance_mode=cfg.maintenance_mode,
        maintenance_message=cfg.maintenance_message,
        announcement_id=cfg.announcement_id,
        announcement_banner=cfg.announcement_banner,
        accent_color=cfg.accent_color,
        support_url=cfg.support_url,
        app_enabled=bool(getattr(cfg, "app_enabled", True)),
        stop_message=getattr(cfg, "stop_message", "") or "",
    )


def get_or_create_config(db: Session) -> AppRemoteConfig:
    cfg = db.execute(select(AppRemoteConfig).order_by(AppRemoteConfig.id.asc()).limit(1)).scalar_one_or_none()
    if cfg is None:
        cfg = AppRemoteConfig(
            remote_version_code=100,
            remote_version_name="1.0.0",
            apk_download_url="https://github.com/example/larkx-player/releases/latest",
            apk_sha256="",
            changelog="Initial release with C++20 DSP/FFT engine & Python media intelligence.",
            force_update=False,
            maintenance_mode=False,
            maintenance_message="",
            announcement_id="welcome-100",
            announcement_banner="Welcome to LarkX Player Hybrid Edition!",
            accent_color="#7C4DFF",
            support_url="https://github.com/example/larkx-player/issues",
        )
        db.add(cfg)
        db.commit()
        db.refresh(cfg)
    return cfg


@router.get("/app/config", response_model=RemoteConfigSchema, dependencies=[Depends(limit_public_api)])
def get_public_app_config(db: Session = Depends(get_db)) -> RemoteConfigSchema:
    cfg = get_or_create_config(db)
    return config_to_schema(cfg)


@router.post("/app/telemetry", dependencies=[Depends(limit_public_api)])
def record_telemetry(payload: TelemetryPingRequest, db: Session = Depends(get_db)) -> dict[str, str]:
    now = datetime.now(timezone.utc)
    today_str = now.strftime("%Y-%m-%d")

    device = db.execute(
        select(DeviceTelemetry).where(DeviceTelemetry.device_id_hash == payload.device_id_hash)
    ).scalar_one_or_none()

    if device is None:
        device = DeviceTelemetry(
            device_id_hash=payload.device_id_hash,
            device_model=payload.device_model,
            os_version=payload.os_version,
            app_version_code=payload.app_version_code,
            app_version_name=payload.app_version_name,
            is_vip=payload.is_vip,
            first_seen_at=now,
            last_seen_at=now,
        )
        db.add(device)
    else:
        device.device_model = payload.device_model
        device.os_version = payload.os_version
        device.app_version_code = payload.app_version_code
        device.app_version_name = payload.app_version_name
        device.is_vip = payload.is_vip or device.is_vip
        device.last_seen_at = now

    existing_ping = db.execute(
        select(DailyActivePing.id).where(
            DailyActivePing.ping_date == today_str,
            DailyActivePing.device_id_hash == payload.device_id_hash,
        )
    ).scalar_one_or_none()

    if existing_ping is None:
        db.add(DailyActivePing(ping_date=today_str, device_id_hash=payload.device_id_hash))

    db.commit()
    return {"status": "ok"}


@router.post("/app/heartbeat", response_model=HeartbeatResponse, dependencies=[Depends(limit_public_api)])
async def record_app_heartbeat(payload: HeartbeatRequest, db: Session = Depends(get_db)) -> HeartbeatResponse:
    now = datetime.now(timezone.utc)
    today_str = now.strftime("%Y-%m-%d")
    cfg = get_or_create_config(db)

    device = db.execute(
        select(ManagedDevice).where(ManagedDevice.device_id == payload.device_id)
    ).scalar_one_or_none()

    delta_sec = max(0, int(payload.delta_listening_seconds))
    marketing_name = payload.phone_marketing_name.strip() or "Android Device"
    incoming_title = (payload.last_song_title or "").strip() if payload.last_song_title is not None else ""
    incoming_artist = (payload.last_song_artist or "").strip() if payload.last_song_artist is not None else ""

    incoming_out_type = payload.audio_output_type
    incoming_dev_name = (payload.audio_device_name or "").strip() if payload.audio_device_name is not None else None
    incoming_hp_name = (payload.headphone_name or "").strip() if payload.headphone_name is not None else None

    if device is None:
        if incoming_out_type is not None:
            resolved_out_type = incoming_out_type
            resolved_connected = resolved_out_type != "PHONE_SPEAKER"
        else:
            resolved_connected = bool(payload.headphones_connected) if payload.headphones_connected is not None else False
            resolved_out_type = "EARBUDS" if resolved_connected else "PHONE_SPEAKER"
        resolved_dev_name = (incoming_dev_name or incoming_hp_name or "") if resolved_connected else ""
        device = ManagedDevice(
            device_id=payload.device_id,
            phone_marketing_name=marketing_name,
            raw_model=payload.raw_model.strip(),
            manufacturer=payload.manufacturer.strip(),
            android_version=payload.android_version.strip(),
            app_version=payload.app_version.strip() or "1.0.0",
            status="active",
            status_message="",
            is_vip=False,
            listening_seconds=delta_sec,
            last_song_title=incoming_title or None,
            last_song_artist=incoming_artist or None,
            last_song_played_at=now if incoming_title else None,
            is_playing_now=bool(payload.is_playing_now) if payload.is_playing_now is not None else False,
            headphones_connected=resolved_connected,
            headphone_name=resolved_dev_name or None,
            audio_output_type=resolved_out_type,
            audio_device_name=resolved_dev_name,
            current_ear_mode=payload.current_ear_mode or "both",
            last_seen_at=now,
            created_at=now,
        )
        db.add(device)
    else:
        device.phone_marketing_name = marketing_name
        if payload.raw_model.strip():
            device.raw_model = payload.raw_model.strip()
        if payload.manufacturer.strip():
            device.manufacturer = payload.manufacturer.strip()
        if payload.android_version.strip():
            device.android_version = payload.android_version.strip()
        if payload.app_version.strip():
            device.app_version = payload.app_version.strip()
        # Server accumulates positive deltas monotonically (never overwritten backwards)
        if delta_sec > 0:
            device.listening_seconds = int(device.listening_seconds or 0) + delta_sec
        # Never overwrite a saved last_song_title with empty/null
        if incoming_title:
            title_changed = incoming_title != (device.last_song_title or "")
            device.last_song_title = incoming_title
            if payload.last_song_artist is not None:
                device.last_song_artist = incoming_artist or None
            if title_changed or payload.is_playing_now is True or device.last_song_played_at is None:
                device.last_song_played_at = now
        if payload.is_playing_now is not None:
            device.is_playing_now = bool(payload.is_playing_now)
        if payload.ack_command_id is not None and payload.ack_command_id == int(device.command_id or 0):
            device.pending_command = None
        if incoming_out_type is not None:
            device.audio_output_type = incoming_out_type
            device.headphones_connected = incoming_out_type != "PHONE_SPEAKER"
            if not device.headphones_connected:
                device.audio_device_name = ""
                device.headphone_name = None
        elif payload.headphones_connected is not None:
            device.headphones_connected = bool(payload.headphones_connected)
            if not device.headphones_connected:
                device.headphone_name = None
                device.audio_output_type = "PHONE_SPEAKER"
                device.audio_device_name = ""
            elif (getattr(device, "audio_output_type", None) or "PHONE_SPEAKER") == "PHONE_SPEAKER":
                device.audio_output_type = "EARBUDS"

        if incoming_dev_name is not None:
            if device.headphones_connected:
                device.audio_device_name = incoming_dev_name
                device.headphone_name = incoming_dev_name or None
            else:
                device.audio_device_name = ""
                device.headphone_name = None
        elif incoming_hp_name is not None:
            if incoming_hp_name and device.headphones_connected:
                device.headphone_name = incoming_hp_name
                device.audio_device_name = incoming_hp_name
            elif not device.headphones_connected:
                device.headphone_name = None
                device.audio_device_name = ""
        if payload.current_ear_mode is not None:
            device.current_ear_mode = payload.current_ear_mode
        device.last_seen_at = now
        db.add(device)

    id_hash = hashlib.sha256(payload.device_id.encode("utf-8")).hexdigest()[:32]
    existing_ping = db.execute(
        select(DailyActivePing.id).where(
            DailyActivePing.ping_date == today_str,
            DailyActivePing.device_id_hash == id_hash,
        )
    ).scalar_one_or_none()
    if existing_ping is None:
        db.add(DailyActivePing(ping_date=today_str, device_id_hash=id_hash))

    db.commit()
    db.refresh(device)

    eff_pin_enabled, eff_len, eff_hash, eff_version = compute_effective_pin(device, cfg)

    # Notify connected LarkX-Admin clients immediately of live heartbeat changes
    from app.routers.admin import _device_to_item
    online_cutoff = datetime.now(timezone.utc) - timedelta(minutes=3)
    await realtime_manager.broadcast_to_admins(
        {
            "type": "device_update",
            "device": _device_to_item(device, online_cutoff).model_dump(mode="json"),
        }
    )

    return HeartbeatResponse(
        app_enabled=bool(cfg.app_enabled),
        stop_message=cfg.stop_message or "",
        device_status=device.status,
        status_message=device.status_message or "",
        is_vip=bool(device.is_vip),
        total_listening_seconds=int(device.listening_seconds or 0),
        remote_version_code=cfg.remote_version_code,
        remote_version_name=cfg.remote_version_name,
        pending_command=device.pending_command,
        command_id=int(device.command_id or 0),
        pin_lock_enabled=eff_pin_enabled,
        pin_lock_length=eff_len,
        pin_lock_hash=eff_hash,
        pin_lock_version=eff_version,
        remote_ear_mode=(device.remote_ear_mode or "both"),
        remote_ear_mono_downmix=bool(
            True if device.remote_ear_mono_downmix is None else device.remote_ear_mono_downmix
        ),
        ear_control_version=int(device.ear_control_version or 0),
    )


@router.post("/vip/verify", response_model=VipVerifyResponse, dependencies=[Depends(limit_strict_auth)])
def verify_vip_key(payload: VipVerifyRequest, db: Session = Depends(get_db)) -> VipVerifyResponse:
    now = datetime.now(timezone.utc)
    key_row = db.execute(
        select(VipKey).where(VipKey.key_code == payload.vip_key)
    ).scalar_one_or_none()

    if key_row is None or key_row.is_revoked:
        return VipVerifyResponse(valid=False, message="VIP key not found or revoked")

    if key_row.expires_at is not None:
        exp_utc = key_row.expires_at.replace(tzinfo=timezone.utc)
        if exp_utc <= now:
            return VipVerifyResponse(valid=False, message="VIP key has expired")

    existing_activation = db.execute(
        select(VipActivation).where(
            VipActivation.vip_key_id == key_row.id,
            VipActivation.device_id_hash == payload.device_id_hash,
        )
    ).scalar_one_or_none()

    if existing_activation is None:
        used_count = db.execute(
            select(func.count(VipActivation.id)).where(VipActivation.vip_key_id == key_row.id)
        ).scalar_one()
        if used_count >= key_row.max_devices:
            return VipVerifyResponse(valid=False, message="Device limit reached for this VIP key")
        db.add(VipActivation(vip_key_id=key_row.id, device_id_hash=payload.device_id_hash))

    device = db.execute(
        select(DeviceTelemetry).where(DeviceTelemetry.device_id_hash == payload.device_id_hash)
    ).scalar_one_or_none()
    if device is not None:
        device.is_vip = True

    db.commit()
    exp_text = key_row.expires_at.strftime("%Y-%m-%d") if key_row.expires_at else "Lifetime"
    return VipVerifyResponse(valid=True, message="VIP activated", expires_at=exp_text)
