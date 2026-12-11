"""System settings, Kill Switch (Matikan engine), and Reset semua aturan routes."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from backend.deps import AppContainer, get_client_ip, get_container, get_current_admin
from backend.validators import VALID_MAC_MODES

router = APIRouter(prefix="/api/system", tags=["system"])


class KillSwitchRequest(BaseModel):
    enabled: bool


class UpdateSettingsRequest(BaseModel):
    mac_mode: Optional[str] = None
    limiter_mode: Optional[str] = None
    block_quic: Optional[bool] = None
    block_dot_doh: Optional[bool] = None
    dns_block_action: Optional[str] = None


@router.get("/status")
def get_system_status(
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    engine_status = container.ipc.try_call("ping")
    return {
        "engine_connected": engine_status is not None,
        "engine": engine_status or {"engine_running": False, "engine_enabled": False, "windivert_active": False},
        "settings": container.db.get_settings(),
        "hotspot": container.latest_telemetry.get("hotspot")
        or container.fallback_monitor.get_hotspot_info().to_dict(),
    }


@router.put("/settings")
def update_settings(
    body: UpdateSettingsRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    changed = []
    if body.mac_mode is not None:
        if body.mac_mode not in VALID_MAC_MODES:
            raise HTTPException(status_code=400, detail="Mode MAC harus 'open' atau 'allowlist'.")
        container.db.set_setting("mac_mode", body.mac_mode)
        changed.append(f"mac_mode={body.mac_mode}")
    if body.limiter_mode is not None:
        if body.limiter_mode not in ("delay", "drop"):
            raise HTTPException(status_code=400, detail="Mode limiter harus 'delay' atau 'drop'.")
        container.db.set_setting("limiter_mode", body.limiter_mode)
        changed.append(f"limiter_mode={body.limiter_mode}")
    if body.block_quic is not None:
        container.db.set_setting("block_quic", "true" if body.block_quic else "false")
        changed.append(f"block_quic={body.block_quic}")
    if body.block_dot_doh is not None:
        container.db.set_setting("block_dot_doh", "true" if body.block_dot_doh else "false")
        changed.append(f"block_dot_doh={body.block_dot_doh}")
    if body.dns_block_action is not None:
        if body.dns_block_action not in ("nxdomain", "zero_ip", "drop"):
            raise HTTPException(status_code=400, detail="Aksi DNS harus nxdomain, zero_ip, atau drop.")
        container.db.set_setting("dns_block_action", body.dns_block_action)
        changed.append(f"dns_block_action={body.dns_block_action}")

    container.ipc.try_call("sync_rules")
    container.db.add_audit_log(
        username=admin,
        action="settings_update",
        details=", ".join(changed),
        client_ip=get_client_ip(request),
    )
    return {"settings": container.db.get_settings()}


@router.post("/kill-switch")
def toggle_kill_switch(
    body: KillSwitchRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    container.db.set_setting("engine_enabled", "true" if body.enabled else "false")
    res = container.ipc.try_call("set_kill_switch", {"enabled": body.enabled})
    container.db.add_audit_log(
        username=admin,
        action="engine_kill_switch",
        details=f"engine_enabled={body.enabled}",
        client_ip=get_client_ip(request),
    )
    return {
        "engine_enabled": body.enabled,
        "engine_connected": res is not None,
        "engine": res,
    }


@router.post("/reset-rules")
def reset_all_rules(
    request: Request,
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    container.db.reset_all_rules()
    res = container.ipc.try_call("reset_all")
    container.db.add_audit_log(
        username=admin,
        action="reset_all_rules",
        details="Semua batas kecepatan, blokir situs, dan mode allowlist direset",
        client_ip=get_client_ip(request),
    )
    return {"ok": True, "engine_connected": res is not None}
