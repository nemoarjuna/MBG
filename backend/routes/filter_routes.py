"""Content moderation routes: domains, categories, blocklist import, and schedules."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from backend.deps import AppContainer, get_client_ip, get_container, get_current_admin
from backend.validators import (
    VALID_CATEGORIES,
    normalize_domain,
    normalize_mac,
    validate_schedule_window,
)

router = APIRouter(prefix="/api/filter", tags=["filter"])


class AddDomainRequest(BaseModel):
    domain: str
    category: str = "custom"
    scope: str = "global"
    target_mac: str = ""
    schedule_start: Optional[str] = None
    schedule_end: Optional[str] = None
    schedule_days: Optional[List[int]] = None


class ToggleRuleRequest(BaseModel):
    enabled: bool


class CategoryToggleRequest(BaseModel):
    enabled: bool


class ImportBlocklistRequest(BaseModel):
    content: str
    category: str = "custom"
    scope: str = "global"
    target_mac: str = ""


@router.get("/rules")
def list_filter_rules(
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    return {
        "rules": container.db.list_blocked_domains(),
        "categories": container.db.get_category_states(),
    }


@router.post("/rules")
def add_filter_rule(
    body: AddDomainRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    try:
        domain = normalize_domain(body.domain)
        cat = body.category.strip().lower()
        if cat not in VALID_CATEGORIES:
            raise ValueError("Kategori tidak valid.")
        scope = body.scope.strip().lower()
        if scope not in ("global", "device"):
            raise ValueError("Scope harus 'global' atau 'device'.")
        target_mac = ""
        if scope == "device":
            target_mac = normalize_mac(body.target_mac)
        s_start, s_end, s_days = validate_schedule_window(
            body.schedule_start, body.schedule_end, body.schedule_days
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    rule = container.db.add_blocked_domain(
        domain=domain,
        category=cat,
        scope=scope,
        target_mac=target_mac,
        schedule_start=s_start,
        schedule_end=s_end,
        schedule_days=s_days,
    )
    container.ipc.try_call("sync_rules")
    container.db.add_audit_log(
        username=admin,
        action="filter_add_domain",
        details=f"domain={domain}, scope={scope}, mac={target_mac}",
        client_ip=get_client_ip(request),
    )
    return {"rule": rule}


@router.patch("/rules/{rule_id}")
def toggle_filter_rule(
    rule_id: int,
    body: ToggleRuleRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    if not container.db.toggle_blocked_domain(rule_id, body.enabled):
        raise HTTPException(status_code=404, detail="Aturan domain tidak ditemukan.")
    container.ipc.try_call("sync_rules")
    container.db.add_audit_log(
        username=admin,
        action="filter_toggle_rule",
        details=f"id={rule_id}, enabled={body.enabled}",
        client_ip=get_client_ip(request),
    )
    return {"ok": True}


@router.delete("/rules/{rule_id}")
def delete_filter_rule(
    rule_id: int,
    request: Request,
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    if not container.db.remove_blocked_domain(rule_id):
        raise HTTPException(status_code=404, detail="Aturan domain tidak ditemukan.")
    container.ipc.try_call("sync_rules")
    container.db.add_audit_log(
        username=admin,
        action="filter_delete_rule",
        details=f"id={rule_id}",
        client_ip=get_client_ip(request),
    )
    return {"ok": True}


@router.post("/categories/{category}")
def toggle_category(
    category: str,
    body: CategoryToggleRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    cat = category.strip().lower()
    if cat not in VALID_CATEGORIES:
        raise HTTPException(status_code=400, detail="Kategori tidak dikenal.")
    container.db.set_category_enabled(cat, body.enabled)
    container.ipc.try_call("sync_rules")
    container.db.add_audit_log(
        username=admin,
        action="filter_toggle_category",
        details=f"category={cat}, enabled={body.enabled}",
        client_ip=get_client_ip(request),
    )
    return {"ok": True, "category": cat, "enabled": body.enabled}


@router.post("/import")
def import_blocklist(
    body: ImportBlocklistRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    cat = body.category.strip().lower()
    if cat not in VALID_CATEGORIES:
        raise HTTPException(status_code=400, detail="Kategori tidak valid.")
    scope = body.scope.strip().lower()
    if scope not in ("global", "device"):
        raise HTTPException(status_code=400, detail="Scope harus global atau device.")
    target_mac = ""
    if scope == "device":
        try:
            target_mac = normalize_mac(body.target_mac)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    added = 0
    skipped = 0
    lines = body.content.splitlines()[:5000]
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        # Support hosts-file syntax like "0.0.0.0 badsite.com" or "127.0.0.1 badsite.com"
        parts = line.split()
        candidate = parts[1] if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1") else parts[0]
        try:
            dom = normalize_domain(candidate)
        except ValueError:
            skipped += 1
            continue
        container.db.add_blocked_domain(
            domain=dom, category=cat, scope=scope, target_mac=target_mac
        )
        added += 1

    container.ipc.try_call("sync_rules")
    container.db.add_audit_log(
        username=admin,
        action="filter_import_blocklist",
        details=f"added={added}, skipped={skipped}, category={cat}",
        client_ip=get_client_ip(request),
    )
    return {"added": added, "skipped": skipped}
