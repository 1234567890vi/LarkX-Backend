from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from typing import Deque, Dict

from fastapi import HTTPException, Request, status


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter keyed by (bucket, client_ip)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)

    def check(self, key: str, max_requests: int, window_seconds: int) -> None:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= max_requests:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many requests. Please try again later.",
                )
            q.append(now)


rate_limiter = SlidingWindowRateLimiter()


def client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def limit_public_api(request: Request) -> None:
    rate_limiter.check(f"pub:{client_ip(request)}", max_requests=240, window_seconds=60)


def limit_strict_auth(request: Request) -> None:
    rate_limiter.check(f"auth:{client_ip(request)}:{request.url.path}", max_requests=12, window_seconds=60)


def limit_admin_api(request: Request) -> None:
    rate_limiter.check(f"adm:{client_ip(request)}", max_requests=180, window_seconds=60)
