"""Blocked access logs, admin audit logs, and historical usage routes."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException

from backend.deps import AppContainer, get_container, get_current_admin
from backend.validators import normalize_mac

router = APIRouter(prefix="/api", tags=["logs"])


@router.get("/logs/blocked")
def get_blocked_logs(
    limit: int = 200,
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    safe_limit = max(1, min(limit, 1000))
    return {"logs": container.db.list_blocked_logs(limit=safe_limit)}


@router.get("/logs/audit")
def get_audit_logs(
    limit: int = 200,
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    safe_limit = max(1, min(limit, 1000))
    return {"logs": container.db.list_audit_logs(limit=safe_limit)}


@router.get("/usage/history")
def get_usage_history(
    days: int = 7,
    mac: Optional[str] = None,
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    safe_days = max(1, min(days, 90))
    norm_mac: Optional[str] = None
    if mac:
        try:
            norm_mac = normalize_mac(mac)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "days": safe_days,
        "mac": norm_mac,
        "history": container.db.get_usage_history(days=safe_days, mac=norm_mac),
    }
