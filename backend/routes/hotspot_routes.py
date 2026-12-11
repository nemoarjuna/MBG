"""Hotspot status, device listing, and MAC registration routes."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from backend.deps import AppContainer, get_client_ip, get_container, get_current_admin
from backend.validators import (
    VALID_DEVICE_STATUSES,
    normalize_mac,
    sanitize_text,
    validate_bandwidth_kbps,
)

router = APIRouter(prefix="/api", tags=["hotspot"])


class ManualDeviceRequest(BaseModel):
    mac: str
    name: str = ""
    owner: str = ""
    notes: str = ""
    status: str = "approved"
    profile_id: str = "normal"
    dl_limit_kbps: Optional[int] = None
    ul_limit_kbps: Optional[int] = None


class DeviceStatusRequest(BaseModel):
    status: str


@router.get("/hotspot")
def get_hotspot_status(
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    tele = container.latest_telemetry
    hotspot = tele.get("hotspot")
    if not hotspot:
        hotspot, _ = container.fallback_monitor.refresh()
        hotspot = hotspot.to_dict()
    return {
        "hotspot": hotspot,
        "engine": tele.get("engine_status") or {"engine_running": False, "engine_enabled": False},
    }


@router.get("/devices")
def list_devices(
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    devs = container.db.list_devices()
    live_devs = (container.latest_telemetry.get("snapshot") or {}).get("devices") or {}
    enriched = []
    for d in devs:
        live = live_devs.get(d["mac"], {})
        enriched.append(
            {
                **d,
                "online": bool(d["online"]),
                "dl_kbps": live.get("dl_kbps", 0.0),
                "ul_kbps": live.get("ul_kbps", 0.0),
                "dl_bps": live.get("dl_bps", 0.0),
                "ul_bps": live.get("ul_bps", 0.0),
            }
        )
    return {"devices": enriched}


@router.post("/devices/manual")
def upsert_manual_device(
    body: ManualDeviceRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    try:
        mac = normalize_mac(body.mac)
        if body.status not in VALID_DEVICE_STATUSES:
            raise ValueError(f"Status tidak valid. Pilih: {', '.join(sorted(VALID_DEVICE_STATUSES))}")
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

    dev = container.db.save_manual_device(
        mac=mac,
        name=sanitize_text(body.name, 80),
        owner=sanitize_text(body.owner, 80),
        notes=sanitize_text(body.notes, 240),
        status=body.status,
        profile_id=profile_id,
        dl_limit_kbps=dl,
        ul_limit_kbps=ul,
    )
    container.ipc.try_call("sync_rules")
    container.db.add_audit_log(
        username=admin,
        action="device_manual_save",
        details=f"MAC={mac}, nama={dev['name']}, status={dev['status']}, profil={profile_id}",
        client_ip=get_client_ip(request),
    )
    return {"device": dev}


@router.post("/devices/{mac}/status")
def update_device_status(
    mac: str,
    body: DeviceStatusRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    try:
        norm_mac = normalize_mac(mac)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if body.status not in VALID_DEVICE_STATUSES:
        raise HTTPException(status_code=400, detail="Status perangkat tidak valid.")
    dev = container.db.update_device_status(norm_mac, body.status)
    if not dev:
        raise HTTPException(status_code=404, detail="Perangkat tidak ditemukan.")
    container.ipc.try_call("sync_rules")
    container.db.add_audit_log(
        username=admin,
        action="device_status_change",
        details=f"MAC={norm_mac} -> {body.status}",
        client_ip=get_client_ip(request),
    )
    return {"device": dev}


@router.delete("/devices/{mac}")
def delete_device(
    mac: str,
    request: Request,
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    try:
        norm_mac = normalize_mac(mac)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not container.db.delete_device(norm_mac):
        raise HTTPException(status_code=404, detail="Perangkat tidak ditemukan.")
    container.ipc.try_call("sync_rules")
    container.db.add_audit_log(
        username=admin,
        action="device_delete",
        details=f"MAC={norm_mac}",
        client_ip=get_client_ip(request),
    )
    return {"ok": True}
