"""Argon2id password hashing, JWT authentication, and local-network guard."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import ipaddress
import time
from typing import Dict, List

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
import jwt

_ph = PasswordHasher()


def hash_password(plain: str) -> str:
    if len(plain) < 6:
        raise ValueError("Password minimal 6 karakter.")
    return _ph.hash(plain)


def verify_password(hashed: str, plain: str) -> bool:
    try:
        return _ph.verify(hashed, plain)
    except VerifyMismatchError:
        return False
    except Exception:
        return False


def create_access_token(username: str, secret: str, expire_hours: int = 12) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": username,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=expire_hours)).timestamp()),
    }
    return jwt.encode(payload, secret, algorithm="HS256")


def decode_access_token(token: str, secret: str) -> str:
    try:
        data = jwt.decode(token, secret, algorithms=["HS256"])
        sub = data.get("sub")
        if not sub:
            raise ValueError("Token tidak memiliki subjek.")
        return str(sub)
    except jwt.ExpiredSignatureError as exc:
        raise ValueError("Sesi login telah berakhir. Silakan login ulang.") from exc
    except jwt.InvalidTokenError as exc:
        raise ValueError("Token autentikasi tidak valid.") from exc


def is_local_client_ip(host: str | None) -> bool:
    """Allow only loopback or RFC1918 local network clients (and Starlette TestClient)."""
    if not host or host == "testclient":
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private
    except ValueError:
        return False


class LoginRateLimiter:
    """Simple sliding-window login brute-force protection per client IP."""

    def __init__(self, max_attempts: int = 8, window_sec: int = 60) -> None:
        self.max_attempts = max_attempts
        self.window_sec = window_sec
        self._attempts: Dict[str, List[float]] = defaultdict(list)

    def check_allowed(self, client_ip: str) -> bool:
        now = time.time()
        recent = [t for t in self._attempts[client_ip] if (now - t) < self.window_sec]
        self._attempts[client_ip] = recent
        return len(recent) < self.max_attempts

    def record_failure(self, client_ip: str) -> None:
        self._attempts[client_ip].append(time.time())

    def reset(self, client_ip: str) -> None:
        self._attempts.pop(client_ip, None)
