from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import re
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import inspect, select, text

from app.config import BASE_DIR, get_admin_app_key, get_allowed_origins, get_data_dir, get_releases_dir
from app.database import Base, SessionLocal, engine
from app.models import ManagedDevice
from app.rate_limit import limit_public_api
from app.realtime import build_device_command_payload, realtime_manager
from app.routers import admin, public
from app.routers.admin import _device_to_item
from app.routers.public import get_or_create_config
from app.schemas import VALID_AUDIO_OUTPUT_TYPES, VALID_EAR_MODES
from app.security import ensure_bootstrap_admin

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

ALLOWED_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
SAFE_APK_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.apk$")


def _ensure_schema_upgrades() -> None:
    inspector = inspect(engine)
    table_names = set(inspector.get_table_names())
    if "app_remote_config" in table_names:
        cols = {col["name"] for col in inspector.get_columns("app_remote_config")}
        with engine.begin() as conn:
            if "apk_sha256" not in cols:
                conn.execute(text("ALTER TABLE app_remote_config ADD COLUMN apk_sha256 VARCHAR(64) NOT NULL DEFAULT ''"))
            if "app_enabled" not in cols:
                conn.execute(text("ALTER TABLE app_remote_config ADD COLUMN app_enabled BOOLEAN NOT NULL DEFAULT 1"))
            if "stop_message" not in cols:
                conn.execute(
                    text(
                        "ALTER TABLE app_remote_config ADD COLUMN stop_message VARCHAR(512) "
                        "NOT NULL DEFAULT 'LarkX is temporarily paused by the administrator.'"
                    )
                )
            if "global_pin_enabled" not in cols:
                conn.execute(text("ALTER TABLE app_remote_config ADD COLUMN global_pin_enabled BOOLEAN NOT NULL DEFAULT 0"))
            if "global_pin_code" not in cols:
                conn.execute(text("ALTER TABLE app_remote_config ADD COLUMN global_pin_code VARCHAR(12)"))
            if "global_pin_version" not in cols:
                conn.execute(text("ALTER TABLE app_remote_config ADD COLUMN global_pin_version INTEGER NOT NULL DEFAULT 0"))
    if "managed_devices" in table_names:
        cols = {col["name"] for col in inspector.get_columns("managed_devices")}
        with engine.begin() as conn:
            if "last_song_title" not in cols:
                conn.execute(text("ALTER TABLE managed_devices ADD COLUMN last_song_title VARCHAR(256)"))
            if "last_song_artist" not in cols:
                conn.execute(text("ALTER TABLE managed_devices ADD COLUMN last_song_artist VARCHAR(256)"))
            if "last_song_played_at" not in cols:
                conn.execute(text("ALTER TABLE managed_devices ADD COLUMN last_song_played_at DATETIME"))
            if "is_playing_now" not in cols:
                conn.execute(text("ALTER TABLE managed_devices ADD COLUMN is_playing_now BOOLEAN NOT NULL DEFAULT 0"))
            if "pending_command" not in cols:
                conn.execute(text("ALTER TABLE managed_devices ADD COLUMN pending_command VARCHAR(16)"))
            if "command_id" not in cols:
                conn.execute(text("ALTER TABLE managed_devices ADD COLUMN command_id INTEGER NOT NULL DEFAULT 0"))
            if "pin_lock_enabled" not in cols:
                conn.execute(text("ALTER TABLE managed_devices ADD COLUMN pin_lock_enabled BOOLEAN NOT NULL DEFAULT 0"))
            if "pin_lock_code" not in cols:
                conn.execute(text("ALTER TABLE managed_devices ADD COLUMN pin_lock_code VARCHAR(12)"))
            if "pin_lock_version" not in cols:
                conn.execute(text("ALTER TABLE managed_devices ADD COLUMN pin_lock_version INTEGER NOT NULL DEFAULT 0"))
            if "headphones_connected" not in cols:
                conn.execute(text("ALTER TABLE managed_devices ADD COLUMN headphones_connected BOOLEAN NOT NULL DEFAULT 0"))
            if "headphone_name" not in cols:
                conn.execute(text("ALTER TABLE managed_devices ADD COLUMN headphone_name VARCHAR(128)"))
            if "audio_output_type" not in cols:
                conn.execute(text("ALTER TABLE managed_devices ADD COLUMN audio_output_type TEXT NOT NULL DEFAULT 'PHONE_SPEAKER'"))
            if "audio_device_name" not in cols:
                conn.execute(text("ALTER TABLE managed_devices ADD COLUMN audio_device_name TEXT NOT NULL DEFAULT ''"))
            if "current_ear_mode" not in cols:
                conn.execute(text("ALTER TABLE managed_devices ADD COLUMN current_ear_mode VARCHAR(24) NOT NULL DEFAULT 'both'"))
            if "remote_ear_mode" not in cols:
                conn.execute(text("ALTER TABLE managed_devices ADD COLUMN remote_ear_mode VARCHAR(24) NOT NULL DEFAULT 'both'"))
            if "remote_ear_mono_downmix" not in cols:
                conn.execute(text("ALTER TABLE managed_devices ADD COLUMN remote_ear_mono_downmix BOOLEAN NOT NULL DEFAULT 1"))
            if "ear_control_version" not in cols:
                conn.execute(text("ALTER TABLE managed_devices ADD COLUMN ear_control_version INTEGER NOT NULL DEFAULT 0"))


def _write_state_snapshot() -> None:
    """Persist lightweight JSON snapshot of live config & device rules inside admin-backend/data/."""
    try:
        data_dir = get_data_dir()
        with SessionLocal() as db:
            cfg = get_or_create_config(db)
            devices = db.execute(select(ManagedDevice)).scalars().all()
            snapshot = {
                "updated_at": datetime.now(timezone.utc).isoformat(),
                "config": {
                    "remote_version_code": cfg.remote_version_code,
                    "remote_version_name": cfg.remote_version_name,
                    "force_update": bool(cfg.force_update),
                    "app_enabled": bool(cfg.app_enabled),
                    "stop_message": cfg.stop_message or "",
                    "global_pin_enabled": bool(cfg.global_pin_enabled),
                    "global_pin_version": int(cfg.global_pin_version or 0),
                },
                "device_count": len(devices),
                "online_ws_devices": realtime_manager.online_device_count(),
            }
        tmp = data_dir / "server_state.json.tmp"
        dst = data_dir / "server_state.json"
        tmp.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        tmp.replace(dst)
    except Exception:
        pass


@asynccontextmanager
async def lifespan(_app: FastAPI):
    get_data_dir()
    Base.metadata.create_all(bind=engine)
    _ensure_schema_upgrades()
    with SessionLocal() as db:
        ensure_bootstrap_admin(db)
        get_or_create_config(db)
    _write_state_snapshot()
    realtime_manager.start_heartbeat()
    try:
        yield
    finally:
        await realtime_manager.stop_heartbeat()
        _write_state_snapshot()


app = FastAPI(
    title="LarkX Cloud Admin API",
    version="1.0.0",
    docs_url="/api/docs" if os.getenv("LARKX_ENV", "development").lower() != "production" else None,
    redoc_url=None,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=get_allowed_origins(),
    allow_origin_regex=r"^https?://.*$",
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-CSRF-Token", "X-Admin-App-Key", "Authorization"],
)


@app.middleware("http")
async def security_guard_middleware(request: Request, call_next):
    if request.method.upper() not in ALLOWED_HTTP_METHODS:
        return JSONResponse(status_code=405, content={"detail": "Method not allowed"})

    response: Response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "font-src 'self'; "
        "object-src 'none'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    if request.url.path.startswith("/api/v1/admin"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/health")
@app.get("/api/v1/health", dependencies=[Depends(limit_public_api)])
def health_check() -> dict[str, object]:
    with SessionLocal() as db:
        cfg = get_or_create_config(db)
        ver_name = cfg.remote_version_name
        ver_code = cfg.remote_version_code
    return {
        "status": "ok",
        "version": ver_name,
        "version_code": ver_code,
        "online_devices": realtime_manager.online_device_count(),
    }


@app.api_route("/downloads/{filename}", methods=["GET", "HEAD"], dependencies=[Depends(limit_public_api)])
def download_apk_release(filename: str):
    if not SAFE_APK_FILENAME_RE.match(filename):
        raise HTTPException(status_code=400, detail="Invalid APK filename")
    releases_dir = get_releases_dir()
    target = (releases_dir / filename).resolve()
    if not str(target).startswith(str(releases_dir) + os.sep) or not target.is_file():
        raise HTTPException(status_code=404, detail="APK release not found")
    return FileResponse(
        path=str(target),
        media_type="application/vnd.android.package-archive",
        filename=filename,
    )


app.include_router(public.router)
app.include_router(admin.router)


@app.websocket("/ws/device/{device_id}")
async def ws_device_endpoint(websocket: WebSocket, device_id: str):
    clean_id = device_id.strip()
    if len(clean_id) < 4 or len(clean_id) > 128:
        await websocket.close(code=1008)
        return

    await websocket.accept()
    realtime_manager.connect_device(clean_id, websocket)

    # Immediately push current enforcement/pending command state and mark online for admins
    with SessionLocal() as db:
        cfg = get_or_create_config(db)
        dev = db.execute(select(ManagedDevice).where(ManagedDevice.device_id == clean_id)).scalar_one_or_none()
        if dev is not None:
            dev.last_seen_at = datetime.now(timezone.utc)
            db.add(dev)
            db.commit()
            db.refresh(dev)
            await realtime_manager.push_to_device(
                clean_id, build_device_command_payload(dev, cfg, event_type="initial_sync")
            )
            online_cutoff = datetime.now(timezone.utc) - timedelta(minutes=3)
            await realtime_manager.broadcast_to_admins(
                {
                    "type": "device_update",
                    "device": _device_to_item(dev, online_cutoff).model_dump(mode="json"),
                }
            )

    try:
        while True:
            frame = await asyncio.wait_for(
                websocket.receive_json(),
                timeout=realtime_manager.STALE_TIMEOUT_SEC,
            )
            realtime_manager.touch_socket(websocket)
            if not isinstance(frame, dict):
                continue
            ftype = str(frame.get("type") or "").strip().lower()
            if ftype == "ping":
                await websocket.send_json({"type": "pong", "ts_ms": int(datetime.now(timezone.utc).timestamp() * 1000)})
                continue
            if ftype == "pong":
                continue

            if ftype in ("ack_command", "playback_state", "headphones_state", "device_state"):
                with SessionLocal() as db:
                    dev = db.execute(
                        select(ManagedDevice).where(ManagedDevice.device_id == clean_id)
                    ).scalar_one_or_none()
                    if dev is None:
                        continue
                    now = datetime.now(timezone.utc)
                    ack_id = frame.get("ack_command_id")
                    if isinstance(ack_id, int) and ack_id == int(dev.command_id or 0):
                        dev.pending_command = None
                    if "is_playing_now" in frame and isinstance(frame["is_playing_now"], bool):
                        dev.is_playing_now = frame["is_playing_now"]
                    raw_title = frame.get("last_song_title")
                    if isinstance(raw_title, str) and raw_title.strip():
                        cleaned_title = raw_title.strip()[:256]
                        title_changed = cleaned_title != (dev.last_song_title or "")
                        dev.last_song_title = cleaned_title
                        raw_artist = frame.get("last_song_artist")
                        if isinstance(raw_artist, str):
                            dev.last_song_artist = raw_artist.strip()[:256] or None
                        if title_changed or dev.is_playing_now or dev.last_song_played_at is None:
                            dev.last_song_played_at = now
                    raw_out_type = frame.get("audio_output_type")
                    if isinstance(raw_out_type, str) and raw_out_type.strip():
                        cleaned_out = raw_out_type.strip().upper()
                        if cleaned_out in VALID_AUDIO_OUTPUT_TYPES:
                            dev.audio_output_type = cleaned_out
                            dev.headphones_connected = cleaned_out != "PHONE_SPEAKER"
                            if cleaned_out == "PHONE_SPEAKER":
                                dev.audio_device_name = ""
                                dev.headphone_name = None
                    elif "headphones_connected" in frame and isinstance(frame["headphones_connected"], bool):
                        dev.headphones_connected = frame["headphones_connected"]
                        if not dev.headphones_connected:
                            dev.headphone_name = None
                            dev.audio_output_type = "PHONE_SPEAKER"
                            dev.audio_device_name = ""
                        elif (dev.audio_output_type or "PHONE_SPEAKER") == "PHONE_SPEAKER":
                            dev.audio_output_type = "EARBUDS"

                    if "audio_device_name" in frame:
                        dn_raw = frame.get("audio_device_name")
                        if isinstance(dn_raw, str):
                            cleaned_dn = dn_raw.strip()[:128]
                            dev.audio_device_name = cleaned_dn if dev.headphones_connected else ""
                            dev.headphone_name = cleaned_dn if (cleaned_dn and dev.headphones_connected) else None
                    elif "headphone_name" in frame:
                        hp_raw = frame.get("headphone_name")
                        if isinstance(hp_raw, str) and hp_raw.strip() and dev.headphones_connected:
                            cleaned_hp = hp_raw.strip()[:128]
                            dev.headphone_name = cleaned_hp
                            dev.audio_device_name = cleaned_hp
                        elif not dev.headphones_connected:
                            dev.headphone_name = None
                            dev.audio_device_name = ""
                    raw_ear = frame.get("current_ear_mode")
                    if isinstance(raw_ear, str) and raw_ear.strip().lower() in VALID_EAR_MODES:
                        dev.current_ear_mode = raw_ear.strip().lower()
                    dev.last_seen_at = now
                    db.add(dev)
                    db.commit()
                    db.refresh(dev)
                    online_cutoff = datetime.now(timezone.utc) - timedelta(minutes=3)
                    item_json = _device_to_item(dev, online_cutoff).model_dump(mode="json")
                await realtime_manager.broadcast_to_admins({"type": "device_update", "device": item_json})
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        realtime_manager.disconnect_device(clean_id, websocket)
        with SessionLocal() as db:
            dev = db.execute(select(ManagedDevice).where(ManagedDevice.device_id == clean_id)).scalar_one_or_none()
            if dev is not None:
                online_cutoff = datetime.now(timezone.utc) - timedelta(minutes=3)
                item_json = _device_to_item(dev, online_cutoff).model_dump(mode="json")
                await realtime_manager.broadcast_to_admins(
                    {
                        "type": "device_update",
                        "device": item_json,
                        "ws_disconnected": True,
                    }
                )


@app.websocket("/ws/admin")
async def ws_admin_endpoint(websocket: WebSocket):
    expected_key = get_admin_app_key()
    provided_key = (
        websocket.headers.get("x-admin-app-key")
        or websocket.query_params.get("key")
        or ""
    ).strip()
    if not provided_key or not hmac.compare_digest(provided_key, expected_key):
        await websocket.close(code=1008)
        return

    await websocket.accept()
    realtime_manager.connect_admin(websocket)
    try:
        await websocket.send_json({"type": "connected", "online_devices": realtime_manager.online_device_count()})
        while True:
            frame = await asyncio.wait_for(
                websocket.receive_json(),
                timeout=realtime_manager.STALE_TIMEOUT_SEC,
            )
            realtime_manager.touch_socket(websocket)
            if isinstance(frame, dict):
                ftype = str(frame.get("type") or "").strip().lower()
                if ftype == "ping":
                    await websocket.send_json({"type": "pong", "ts_ms": int(datetime.now(timezone.utc).timestamp() * 1000)})
                elif ftype == "pong":
                    continue
    except (WebSocketDisconnect, asyncio.TimeoutError):
        pass
    except Exception:
        pass
    finally:
        realtime_manager.disconnect_admin(websocket)


def _resolve_spa_dist() -> Path | None:
    candidates = [
        BASE_DIR / "static",
        BASE_DIR.parent / "admin-web" / "dist",
    ]
    for candidate in candidates:
        if (candidate / "index.html").is_file():
            return candidate.resolve()
    return None


spa_dist = _resolve_spa_dist()
if spa_dist is not None:
    assets_dir = spa_dist / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="spa-assets")

    @app.get("/{full_path:path}")
    def serve_spa(full_path: str):
        if full_path.startswith("api/") or full_path.startswith("downloads/"):
            return JSONResponse(status_code=404, content={"detail": "Not found"})
        requested = (spa_dist / full_path).resolve()
        # Enforce strict directory boundary containment
        if full_path and requested.is_file() and str(requested).startswith(str(spa_dist) + os.sep):
            return FileResponse(str(requested))
        return FileResponse(str(spa_dist / "index.html"))


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("PORT", "8090"))
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=port,
        proxy_headers=True,
        forwarded_allow_ips="*",
    )
