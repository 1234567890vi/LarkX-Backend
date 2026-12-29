from __future__ import annotations

import re
from datetime import datetime
from typing import List, Optional
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator

HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SAFE_KEY_RE = re.compile(r"^[A-Za-z0-9\-_]{6,64}$")
SAFE_HASH_RE = re.compile(r"^[A-Za-z0-9\-_]{8,64}$")


def validate_safe_http_url(value: str) -> str:
    cleaned = (value or "").strip()
    if not cleaned:
        return ""
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ("https", "http") or not parsed.netloc:
        raise ValueError("URL must use http:// or https:// with a valid host")
    return cleaned


class LoginRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)


class LoginResponse(BaseModel):
    authenticated: bool
    username: str
    role: str
    csrf_token: str


class AdminPasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=8, max_length=128)
    new_password: str = Field(min_length=12, max_length=128)


class RemoteConfigSchema(BaseModel):
    remote_version_code: int = Field(ge=1, le=999_999_999)
    remote_version_name: str = Field(min_length=1, max_length=32)
    apk_download_url: str = Field(default="", max_length=512)
    apk_sha256: str = Field(default="", max_length=64)
    changelog: str = Field(default="", max_length=4000)
    force_update: bool = False
    maintenance_mode: bool = False
    maintenance_message: str = Field(default="", max_length=512)
    announcement_id: str = Field(default="", max_length=64)
    announcement_banner: str = Field(default="", max_length=512)
    accent_color: str = Field(default="#7C4DFF")
    support_url: str = Field(default="", max_length=512)
    app_enabled: bool = True
    stop_message: str = Field(default="", max_length=512)

    @field_validator("apk_download_url", "support_url")
    @classmethod
    def check_urls(cls, v: str) -> str:
        return validate_safe_http_url(v)

    @field_validator("apk_sha256")
    @classmethod
    def check_sha256(cls, v: str) -> str:
        cleaned = (v or "").strip().lower()
        if cleaned and not SHA256_RE.match(cleaned):
            raise ValueError("apk_sha256 must be a valid 64-character hex digest")
        return cleaned

    @field_validator("accent_color")
    @classmethod
    def check_accent_color(cls, v: str) -> str:
        cleaned = (v or "").strip()
        if not HEX_COLOR_RE.match(cleaned):
            raise ValueError("accent_color must be a 6-digit hex color like #7C4DFF")
        return cleaned.upper()


class ApkUploadResponse(BaseModel):
    filename: str
    size_bytes: int
    sha256: str
    config: RemoteConfigSchema


class VipKeyCreateRequest(BaseModel):
    label: str = Field(default="Pro Member", max_length=128)
    max_devices: int = Field(default=2, ge=1, le=100)
    expires_days: Optional[int] = Field(default=30, ge=1, le=3650)
    custom_code: Optional[str] = Field(default=None, max_length=64)

    @field_validator("custom_code")
    @classmethod
    def check_custom_code(cls, v: Optional[str]) -> Optional[str]:
        if v is None or not v.strip():
            return None
        cleaned = v.strip().upper()
        if not SAFE_KEY_RE.match(cleaned):
            raise ValueError("VIP key must be 6-64 alphanumeric/dash/underscore characters")
        return cleaned


class VipKeyItem(BaseModel):
    id: int
    key_code: str
    label: str
    max_devices: int
    used_devices: int
    expires_at: Optional[datetime]
    is_revoked: bool
    created_at: datetime


class TelemetryPingRequest(BaseModel):
    device_id_hash: str = Field(min_length=8, max_length=64)
    device_model: str = Field(min_length=1, max_length=128)
    os_version: str = Field(min_length=1, max_length=32)
    app_version_code: int = Field(ge=1, le=999_999_999)
    app_version_name: str = Field(min_length=1, max_length=32)
    is_vip: bool = False

    @field_validator("device_id_hash")
    @classmethod
    def check_hash(cls, v: str) -> str:
        if not SAFE_HASH_RE.match(v):
            raise ValueError("Invalid device_id_hash format")
        return v


class VipVerifyRequest(BaseModel):
    vip_key: str = Field(min_length=6, max_length=64)
    device_id_hash: str = Field(min_length=8, max_length=64)

    @field_validator("vip_key")
    @classmethod
    def check_key(cls, v: str) -> str:
        cleaned = v.strip().upper()
        if not SAFE_KEY_RE.match(cleaned):
            raise ValueError("Invalid VIP key format")
        return cleaned

    @field_validator("device_id_hash")
    @classmethod
    def check_device_hash(cls, v: str) -> str:
        if not SAFE_HASH_RE.match(v):
            raise ValueError("Invalid device_id_hash format")
        return v


class VipVerifyResponse(BaseModel):
    valid: bool
    message: str
    expires_at: Optional[str] = None


class DailySeriesPoint(BaseModel):
    date: str
    active_users: int


class BreakdownItem(BaseModel):
    label: str
    count: int


class AnalyticsResponse(BaseModel):
    total_installs: int
    daily_active_users: int
    active_vip_users: int
    total_vip_keys: int
    daily_series: List[DailySeriesPoint]
    version_breakdown: List[BreakdownItem]
    os_breakdown: List[BreakdownItem]


SAFE_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{4,96}$")
VALID_DEVICE_STATUSES = ("active", "suspended", "banned")
VALID_PLAYBACK_ACTIONS = ("play", "pause")
VALID_EAR_MODES = ("both", "left_only", "right_only")
VALID_AUDIO_OUTPUT_TYPES = ("EARBUDS", "HEADPHONES", "CAR", "TV", "BT_SPEAKER", "PHONE_SPEAKER")
PIN_CODE_RE = re.compile(r"^[0-9]{4,6}$")


class HeartbeatRequest(BaseModel):
    device_id: str = Field(min_length=4, max_length=96)
    phone_marketing_name: str = Field(default="Android Device", min_length=1, max_length=128)
    raw_model: str = Field(default="", max_length=128)
    manufacturer: str = Field(default="", max_length=64)
    android_version: str = Field(default="", max_length=32)
    app_version: str = Field(default="1.0.0", max_length=32)
    delta_listening_seconds: int = Field(default=0, ge=0, le=86400)
    last_song_title: Optional[str] = Field(default=None, max_length=256)
    last_song_artist: Optional[str] = Field(default=None, max_length=256)
    is_playing_now: Optional[bool] = None
    ack_command_id: Optional[int] = Field(default=None, ge=0)
    headphones_connected: Optional[bool] = None
    headphone_name: Optional[str] = Field(default=None, max_length=128)
    audio_output_type: Optional[str] = Field(default=None, max_length=32)
    audio_device_name: Optional[str] = Field(default=None, max_length=128)
    current_ear_mode: Optional[str] = None

    @field_validator("audio_output_type")
    @classmethod
    def check_audio_output_type(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip().upper()
        return cleaned if cleaned in VALID_AUDIO_OUTPUT_TYPES else "PHONE_SPEAKER"

    @field_validator("current_ear_mode")
    @classmethod
    def check_current_ear_mode(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip().lower()
        return cleaned if cleaned in VALID_EAR_MODES else "both"

    @field_validator("device_id")
    @classmethod
    def check_device_id(cls, v: str) -> str:
        cleaned = (v or "").strip()
        if not SAFE_DEVICE_ID_RE.match(cleaned):
            raise ValueError("Invalid device_id format")
        return cleaned


class HeartbeatResponse(BaseModel):
    app_enabled: bool
    stop_message: str
    device_status: str
    status_message: str
    is_vip: bool
    total_listening_seconds: int
    remote_version_code: int = 100
    remote_version_name: str = "1.0.0"
    pending_command: Optional[str] = None
    command_id: int = 0
    pin_lock_enabled: bool = False
    pin_lock_length: int = 4
    pin_lock_hash: str = ""
    pin_lock_version: int = 0
    remote_ear_mode: str = "both"
    remote_ear_mono_downmix: bool = True
    ear_control_version: int = 0


class AppPowerRequest(BaseModel):
    app_enabled: bool
    stop_message: str = Field(default="", max_length=512)
    global_pin_enabled: Optional[bool] = None
    global_pin_code: Optional[str] = Field(default=None, max_length=12)
    force_global_relock: bool = False

    @field_validator("global_pin_code")
    @classmethod
    def check_global_pin_code(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        if cleaned and not PIN_CODE_RE.match(cleaned):
            raise ValueError("global_pin_code must be 4 to 6 numeric digits")
        return cleaned


class AppPowerResponse(BaseModel):
    app_enabled: bool
    stop_message: str
    global_pin_enabled: bool = False
    global_pin_code: Optional[str] = None
    global_pin_version: int = 0


class AdminOverviewResponse(BaseModel):
    app_enabled: bool
    stop_message: str
    global_pin_enabled: bool = False
    global_pin_code: Optional[str] = None
    global_pin_version: int = 0
    total_users: int
    online_users: int
    vip_users: int
    suspended_count: int
    banned_count: int
    total_listening_hours: float
    total_listening_seconds: int
    remote_version_code: int
    remote_version_name: str
    force_update: bool


class ManagedDeviceItem(BaseModel):
    device_id: str
    custom_name: Optional[str] = None
    phone_marketing_name: str
    raw_model: str
    manufacturer: str
    android_version: str
    app_version: str
    status: str
    status_message: str
    is_vip: bool
    listening_seconds: int
    listening_hours: float
    formatted_duration: str
    is_online: bool
    last_song_title: Optional[str] = None
    last_song_artist: Optional[str] = None
    last_song_played_at: Optional[datetime] = None
    is_playing_now: bool = False
    pending_command: Optional[str] = None
    command_id: int = 0
    pin_lock_enabled: bool = False
    pin_lock_code: Optional[str] = None
    pin_lock_version: int = 0
    headphones_connected: bool = False
    headphone_name: Optional[str] = None
    audio_output_type: str = "PHONE_SPEAKER"
    audio_device_name: str = ""
    current_ear_mode: str = "both"
    remote_ear_mode: str = "both"
    remote_ear_mono_downmix: bool = True
    ear_control_version: int = 0
    last_seen_at: datetime
    created_at: datetime


class ManagedDevicePatchRequest(BaseModel):
    custom_name: Optional[str] = Field(default=None, max_length=128)
    status: Optional[str] = None
    status_message: Optional[str] = Field(default=None, max_length=512)
    is_vip: Optional[bool] = None
    pin_lock_enabled: Optional[bool] = None
    pin_lock_code: Optional[str] = Field(default=None, max_length=12)
    force_relock: bool = False
    remote_ear_mode: Optional[str] = None
    remote_ear_mono_downmix: Optional[bool] = None

    @field_validator("remote_ear_mode")
    @classmethod
    def check_remote_ear_mode(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip().lower()
        if cleaned not in VALID_EAR_MODES:
            raise ValueError("remote_ear_mode must be one of: both, left_only, right_only")
        return cleaned

    @field_validator("status")
    @classmethod
    def check_status(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip().lower()
        if cleaned not in VALID_DEVICE_STATUSES:
            raise ValueError("status must be one of: active, suspended, banned")
        return cleaned

    @field_validator("pin_lock_code")
    @classmethod
    def check_pin_lock_code(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        if cleaned and not PIN_CODE_RE.match(cleaned):
            raise ValueError("pin_lock_code must be 4 to 6 numeric digits")
        return cleaned


class DevicePlaybackCommandRequest(BaseModel):
    action: str

    @field_validator("action")
    @classmethod
    def check_action(cls, v: str) -> str:
        cleaned = (v or "").strip().lower()
        if cleaned not in VALID_PLAYBACK_ACTIONS:
            raise ValueError("action must be 'play' or 'pause'")
        return cleaned


class DeviceHeadphonesControlRequest(BaseModel):
    ear_mode: str
    mono_downmix: bool = True

    @field_validator("ear_mode")
    @classmethod
    def check_ear_mode(cls, v: str) -> str:
        cleaned = (v or "").strip().lower()
        if cleaned not in VALID_EAR_MODES:
            raise ValueError("ear_mode must be one of: both, left_only, right_only")
        return cleaned
