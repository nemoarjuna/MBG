"""Shared FastAPI application state and auth dependencies."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.auth import LoginRateLimiter, decode_access_token
from backend.config import Settings
from backend.database import Database
from backend.ipc_client import IPCClient
from engine.hotspot import HotspotMonitor

_bearer = HTTPBearer(auto_error=False)


@dataclass
class AppContainer:
    settings: Settings
    db: Database
    ipc: IPCClient
    fallback_monitor: HotspotMonitor
    rate_limiter: LoginRateLimiter
    latest_telemetry: dict


def get_container(request: Request) -> AppContainer:
    return request.app.state.container


def get_current_admin(
    request: Request,
    creds: Optional[HTTPAuthorizationCredentials] = Depends(_bearer),
    container: AppContainer = Depends(get_container),
) -> str:
    if creds is None or not creds.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Autentikasi diperlukan.",
        )
    try:
        return decode_access_token(creds.credentials, container.settings.jwt_secret)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc


def get_client_ip(request: Request) -> str:
    return request.client.host if request.client else "127.0.0.1"
