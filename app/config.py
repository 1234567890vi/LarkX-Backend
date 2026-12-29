from __future__ import annotations

import logging
import os
import secrets
from pathlib import Path

logger = logging.getLogger("larkx.config")

BASE_DIR = Path(__file__).resolve().parent.parent


def get_jwt_secret() -> str:
    env_secret = os.getenv("JWT_SECRET_KEY", "").strip()
    if env_secret:
        if len(env_secret) < 32:
            raise RuntimeError("JWT_SECRET_KEY must be at least 32 characters long")
        return env_secret

    env_mode = os.getenv("LARKX_ENV", "development").lower()
    if env_mode == "production":
        raise RuntimeError("JWT_SECRET_KEY environment variable is required in production")

    secret_file = BASE_DIR / "jwt_secret.txt"
    if secret_file.is_file():
        saved = secret_file.read_text(encoding="utf-8").strip()
        if len(saved) >= 32:
            return saved

    ephemeral = secrets.token_hex(32)
    logger.warning(
        "Generating ephemeral JWT secret for local/sandbox use. "
        "Instance-isolated; configure JWT_SECRET_KEY in production!"
    )
    try:
        secret_file.write_text(ephemeral, encoding="utf-8")
    except OSError:
        pass
    return ephemeral


def get_data_dir() -> Path:
    custom = os.getenv("DATA_DIR", "").strip()
    data_dir = Path(custom).resolve() if custom else (BASE_DIR / "data").resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir


def get_database_url() -> str:
    env_url = os.getenv("DATABASE_URL", "").strip()
    if env_url:
        return env_url
    # Preserve existing SQLite DB in admin-backend root if already populated;
    # otherwise store inside admin-backend/data/ for clean persistent volume mounting.
    legacy_db = BASE_DIR / "larkx_admin.db"
    if legacy_db.is_file():
        return f"sqlite:///{legacy_db.as_posix()}"
    return f"sqlite:///{(get_data_dir() / 'larkx_admin.db').as_posix()}"


def get_releases_dir() -> Path:
    custom = os.getenv("RELEASES_DIR", "").strip()
    releases_dir = Path(custom).resolve() if custom else (BASE_DIR / "releases").resolve()
    releases_dir.mkdir(parents=True, exist_ok=True)
    return releases_dir


def get_allowed_origins() -> list[str]:
    raw = os.getenv(
        "ALLOWED_ORIGINS",
        "http://127.0.0.1:5173,http://localhost:5173,http://127.0.0.1:8000,http://localhost:8000,http://127.0.0.1:8090,http://localhost:8090",
    )
    return [o.strip() for o in raw.split(",") if o.strip() and o.strip() != "*"]


def is_cookie_secure() -> bool:
    val = os.getenv("COOKIE_SECURE", "").strip().lower()
    if val in ("false", "0", "no"):
        return False
    return True


def get_session_ttl_hours() -> int:
    try:
        return max(1, min(72, int(os.getenv("SESSION_TTL_HOURS", "8"))))
    except ValueError:
        return 8


# Static embedded app key shared with standalone LarkX-Admin APK for zero-login direct dashboard access
DEFAULT_ADMIN_APP_KEY = "lx_adm_9f4c2a8b71d3e604a5c918f02b7e4d3a"


def get_admin_app_key() -> str:
    env_key = os.getenv("LARKX_ADMIN_APP_KEY", "").strip()
    return env_key if env_key else DEFAULT_ADMIN_APP_KEY
