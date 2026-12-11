"""Bandwidth limit and preset profile routes."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from backend.deps import AppContainer, get_client_ip, get_container, get_current_admin
from backend.validators import normalize_mac, validate_bandwidth_kbps

router = APIRouter(prefix="/api", tags=["bandwidth"])


class DeviceLimitRequest(BaseModel):
    profile_id: str = "custom"
    dl_limit_kbps: Optional[int] = None
    ul_limit_kbps: Optional[int] = None


class DefaultLimitRequest(BaseModel):
    profile_id: str = "normal"
    dl_limit_kbps: Optional[int] = None
    ul_limit_kbps: Optional[int] = None


@router.get("/presets")
def list_presets(
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    return {"presets": container.db.list_presets()}


@router.put("/devices/{mac}/limit")
def update_device_limit(
    mac: str,
    body: DeviceLimitRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    try:
        norm_mac = normalize_mac(mac)
        profile_id = body.profile_id.strip().lower() or "custom"
        preset = container.db.get_preset(profile_id)
        if preset:
            dl = preset["dl_limit_kbps"]
            ul = preset["ul_limit_kbps"]
        else:
            profile_id = "custom"
            dl = validate_bandwidth_kbps(body.dl_limit_kbps)
            ul = validate_bandwidth_kbps(body.ul_limit_kbps)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    dev = container.db.update_device_limits(norm_mac, profile_id, dl, ul)
    if not dev:
        raise HTTPException(status_code=404, detail="Perangkat tidak ditemukan.")
    container.ipc.try_call("sync_rules")
    container.db.add_audit_log(
        username=admin,
        action="device_limit_update",
        details=f"MAC={norm_mac}, profil={profile_id}, dl={dl}, ul={ul}",
        client_ip=get_client_ip(request),
    )
    return {"device": dev}


@router.put("/settings/default-limit")
def update_default_limit(
    body: DefaultLimitRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    try:
        profile_id = body.profile_id.strip().lower() or "custom"
        preset = container.db.get_preset(profile_id)
        if preset:
            dl = preset["dl_limit_kbps"]
            ul = preset["ul_limit_kbps"]
        else:
            profile_id = "custom"
            dl = validate_bandwidth_kbps(body.dl_limit_kbps)
            ul = validate_bandwidth_kbps(body.ul_limit_kbps)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    container.db.set_setting("default_profile_id", profile_id)
    container.db.set_setting("default_dl_limit_kbps", str(dl) if dl is not None else "none")
    container.db.set_setting("default_ul_limit_kbps", str(ul) if ul is not None else "none")
    container.ipc.try_call("sync_rules")
    container.db.add_audit_log(
        username=admin,
        action="default_limit_update",
        details=f"profil={profile_id}, dl={dl}, ul={ul}",
        client_ip=get_client_ip(request),
    )
    return {"ok": True, "profile_id": profile_id, "dl_limit_kbps": dl, "ul_limit_kbps": ul}
