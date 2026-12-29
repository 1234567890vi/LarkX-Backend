from __future__ import annotations

from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AdminUser(Base):
    __tablename__ = "admin_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="admin", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AdminSession(Base):
    __tablename__ = "admin_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    jti: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    admin_id: Mapped[int] = mapped_column(Integer, ForeignKey("admin_users.id", ondelete="CASCADE"), nullable=False)
    csrf_token: Mapped[str] = mapped_column(String(128), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AppRemoteConfig(Base):
    __tablename__ = "app_remote_config"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    remote_version_code: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    remote_version_name: Mapped[str] = mapped_column(String(32), default="1.0.0", nullable=False)
    apk_download_url: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    apk_sha256: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    changelog: Mapped[str] = mapped_column(Text, default="Initial stable hybrid audio/video release.", nullable=False)
    force_update: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    maintenance_mode: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    maintenance_message: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    announcement_id: Mapped[str] = mapped_column(String(64), default="welcome-1", nullable=False)
    announcement_banner: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    accent_color: Mapped[str] = mapped_column(String(16), default="#7C4DFF", nullable=False)
    support_url: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    app_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    stop_message: Mapped[str] = mapped_column(
        String(512),
        default="LarkX is temporarily paused by the administrator.",
        nullable=False,
    )
    global_pin_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    global_pin_code: Mapped[str | None] = mapped_column(String(12), nullable=True)
    global_pin_version: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class VipKey(Base):
    __tablename__ = "vip_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    key_code: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    label: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    max_devices: Mapped[int] = mapped_column(Integer, default=2, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class VipActivation(Base):
    __tablename__ = "vip_activations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    vip_key_id: Mapped[int] = mapped_column(Integer, ForeignKey("vip_keys.id", ondelete="CASCADE"), nullable=False)
    device_id_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    activated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class DeviceTelemetry(Base):
    __tablename__ = "device_telemetry"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    device_model: Mapped[str] = mapped_column(String(128), default="Unknown", nullable=False)
    os_version: Mapped[str] = mapped_column(String(32), default="Android", nullable=False)
    app_version_code: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    app_version_name: Mapped[str] = mapped_column(String(32), default="1.0.0", nullable=False)
    is_vip: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class DailyActivePing(Base):
    __tablename__ = "daily_active_pings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ping_date: Mapped[str] = mapped_column(String(10), index=True, nullable=False)  # YYYY-MM-DD
    device_id_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ManagedDevice(Base):
    __tablename__ = "managed_devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    device_id: Mapped[str] = mapped_column(String(96), unique=True, index=True, nullable=False)
    custom_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    phone_marketing_name: Mapped[str] = mapped_column(String(128), default="Android Device", nullable=False)
    raw_model: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    manufacturer: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    android_version: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    app_version: Mapped[str] = mapped_column(String(32), default="1.0.0", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="active", index=True, nullable=False)
    status_message: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    is_vip: Mapped[bool] = mapped_column(Boolean, default=False, index=True, nullable=False)
    listening_seconds: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_song_title: Mapped[str | None] = mapped_column(String(256), nullable=True)
    last_song_artist: Mapped[str | None] = mapped_column(String(256), nullable=True)
    last_song_played_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_playing_now: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    pending_command: Mapped[str | None] = mapped_column(String(16), nullable=True)
    command_id: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    pin_lock_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    pin_lock_code: Mapped[str | None] = mapped_column(String(12), nullable=True)
    pin_lock_version: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    headphones_connected: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    headphone_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    audio_output_type: Mapped[str] = mapped_column(String(32), default="PHONE_SPEAKER", nullable=False)
    audio_device_name: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    current_ear_mode: Mapped[str] = mapped_column(String(24), default="both", nullable=False)
    remote_ear_mode: Mapped[str] = mapped_column(String(24), default="both", nullable=False)
    remote_ear_mono_downmix: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    ear_control_version: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
