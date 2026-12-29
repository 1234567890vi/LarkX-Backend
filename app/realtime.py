from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from typing import Any

from fastapi import WebSocket

from app.models import AppRemoteConfig, ManagedDevice

logger = logging.getLogger("larkx.realtime")


def compute_effective_pin(device: ManagedDevice, cfg: AppRemoteConfig) -> tuple[bool, int, str, int]:
    """Compute effective PIN lock state (per-user PIN takes priority over global PIN)."""
    user_pin_code = (device.pin_lock_code or "").strip()
    global_pin_code = (cfg.global_pin_code or "").strip()
    user_pin_active = (
        bool(device.pin_lock_enabled)
        and len(user_pin_code) in (4, 5, 6)
        and user_pin_code.isdigit()
    )
    global_pin_active = (
        bool(cfg.global_pin_enabled)
        and len(global_pin_code) in (4, 5, 6)
        and global_pin_code.isdigit()
    )

    user_ver = int(device.pin_lock_version or 0)
    global_ver = int(cfg.global_pin_version or 0)
    if user_pin_active:
        eff_pin_enabled = True
        eff_code = user_pin_code
        eff_version = (user_ver * 100_000) + (global_ver * 2) + 1
    elif global_pin_active:
        eff_pin_enabled = True
        eff_code = global_pin_code
        eff_version = (user_ver * 100_000) + (global_ver * 2) + 2
    else:
        eff_pin_enabled = False
        eff_code = ""
        eff_version = 0

    eff_hash = (
        hashlib.sha256(f"larkx-pin:{eff_code}".encode("utf-8")).hexdigest().lower()
        if eff_pin_enabled
        else ""
    )
    eff_len = len(eff_code) if eff_pin_enabled else 4
    return eff_pin_enabled, eff_len, eff_hash, eff_version


def build_device_command_payload(
    device: ManagedDevice,
    cfg: AppRemoteConfig,
    event_type: str = "command_sync",
) -> dict[str, Any]:
    eff_pin_enabled, eff_len, eff_hash, eff_version = compute_effective_pin(device, cfg)
    return {
        "type": event_type,
        "device_id": device.device_id,
        "app_enabled": bool(cfg.app_enabled),
        "stop_message": cfg.stop_message or "",
        "device_status": device.status,
        "status_message": device.status_message or "",
        "is_vip": bool(device.is_vip),
        "pending_command": device.pending_command,
        "command_id": int(device.command_id or 0),
        "pin_lock_enabled": eff_pin_enabled,
        "pin_lock_length": eff_len,
        "pin_lock_hash": eff_hash,
        "pin_lock_version": eff_version,
        "remote_ear_mode": (getattr(device, "remote_ear_mode", None) or "both"),
        "remote_ear_mono_downmix": bool(
            True
            if getattr(device, "remote_ear_mono_downmix", None) is None
            else getattr(device, "remote_ear_mono_downmix", True)
        ),
        "ear_control_version": int(getattr(device, "ear_control_version", 0) or 0),
        "ts_ms": int(time.time() * 1000),
    }


class ConnectionManager:
    """Async WebSocket manager with 20s server heartbeat & 45s stale-socket cleanup
    for reliable mobile 4G/5G, Cloudflare Tunnel, and cloud reverse-proxy connections."""

    HEARTBEAT_INTERVAL_SEC = 20.0
    STALE_TIMEOUT_SEC = 45.0

    def __init__(self) -> None:
        self._device_sockets: dict[str, set[WebSocket]] = {}
        self._admin_sockets: set[WebSocket] = set()
        self._socket_last_seen: dict[WebSocket, float] = {}
        self._heartbeat_task: asyncio.Task[None] | None = None

    def connect_device(self, device_id: str, websocket: WebSocket) -> None:
        bucket = self._device_sockets.setdefault(device_id, set())
        bucket.add(websocket)
        self._socket_last_seen[websocket] = time.monotonic()

    def disconnect_device(self, device_id: str, websocket: WebSocket) -> None:
        self._socket_last_seen.pop(websocket, None)
        bucket = self._device_sockets.get(device_id)
        if not bucket:
            return
        bucket.discard(websocket)
        if not bucket:
            self._device_sockets.pop(device_id, None)

    def connect_admin(self, websocket: WebSocket) -> None:
        self._admin_sockets.add(websocket)
        self._socket_last_seen[websocket] = time.monotonic()

    def disconnect_admin(self, websocket: WebSocket) -> None:
        self._socket_last_seen.pop(websocket, None)
        self._admin_sockets.discard(websocket)

    def touch_socket(self, websocket: WebSocket) -> None:
        self._socket_last_seen[websocket] = time.monotonic()

    def is_device_connected(self, device_id: str) -> bool:
        return bool(self._device_sockets.get(device_id))

    def online_device_count(self) -> int:
        return sum(1 for bucket in self._device_sockets.values() if bucket)

    def connected_device_ids(self) -> list[str]:
        return list(self._device_sockets.keys())

    def start_heartbeat(self) -> None:
        if self._heartbeat_task is not None and not self._heartbeat_task.done():
            return
        self._heartbeat_task = asyncio.create_task(self._heartbeat_loop(), name="larkx-ws-heartbeat")

    async def stop_heartbeat(self) -> None:
        task = self._heartbeat_task
        self._heartbeat_task = None
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    async def _heartbeat_loop(self) -> None:
        while True:
            await asyncio.sleep(self.HEARTBEAT_INTERVAL_SEC)
            now_mono = time.monotonic()
            ping_payload = {"type": "ping", "ts_ms": int(time.time() * 1000)}

            # Check & ping connected device sockets
            for device_id, bucket in list(self._device_sockets.items()):
                for ws in list(bucket):
                    last_seen = self._socket_last_seen.get(ws, now_mono)
                    if (now_mono - last_seen) > self.STALE_TIMEOUT_SEC:
                        logger.info("Closing stale device WebSocket for %s", device_id)
                        self.disconnect_device(device_id, ws)
                        try:
                            await ws.close(code=1001, reason="Heartbeat timeout")
                        except Exception:
                            pass
                        continue
                    ok = await self._send_json_safe(ws, ping_payload)
                    if not ok:
                        self.disconnect_device(device_id, ws)

            # Check & ping connected admin sockets
            for ws in list(self._admin_sockets):
                last_seen = self._socket_last_seen.get(ws, now_mono)
                if (now_mono - last_seen) > self.STALE_TIMEOUT_SEC:
                    logger.info("Closing stale admin WebSocket")
                    self.disconnect_admin(ws)
                    try:
                        await ws.close(code=1001, reason="Heartbeat timeout")
                    except Exception:
                        pass
                    continue
                ok = await self._send_json_safe(ws, ping_payload)
                if not ok:
                    self.disconnect_admin(ws)

    async def _send_json_safe(self, ws: WebSocket, payload: dict[str, Any]) -> bool:
        try:
            await ws.send_json(payload)
            return True
        except Exception:
            return False

    async def push_to_device(self, device_id: str, payload: dict[str, Any]) -> int:
        sockets = list(self._device_sockets.get(device_id, ()))
        if not sockets:
            return 0
        results = await asyncio.gather(
            *(self._send_json_safe(ws, payload) for ws in sockets),
            return_exceptions=False,
        )
        sent = 0
        for ws, ok in zip(sockets, results):
            if ok:
                sent += 1
            else:
                self.disconnect_device(device_id, ws)
        return sent

    async def broadcast_to_admins(self, payload: dict[str, Any]) -> int:
        sockets = list(self._admin_sockets)
        if not sockets:
            return 0
        results = await asyncio.gather(
            *(self._send_json_safe(ws, payload) for ws in sockets),
            return_exceptions=False,
        )
        sent = 0
        for ws, ok in zip(sockets, results):
            if ok:
                sent += 1
            else:
                self.disconnect_admin(ws)
        return sent


realtime_manager = ConnectionManager()
