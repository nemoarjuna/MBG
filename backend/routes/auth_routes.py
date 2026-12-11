"""Authentication routes (Argon2id + JWT)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel

from backend.auth import create_access_token, hash_password, verify_password
from backend.deps import AppContainer, get_client_ip, get_container, get_current_admin

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


@router.post("/login")
def login(
    body: LoginRequest,
    request: Request,
    container: AppContainer = Depends(get_container),
):
    client_ip = get_client_ip(request)
    if not container.rate_limiter.check_allowed(client_ip):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Terlalu banyak percobaan login gagal. Coba lagi dalam 1 menit.",
        )

    user = container.db.get_admin_by_username(body.username.strip())
    if not user or not verify_password(user["password_hash"], body.password):
        container.rate_limiter.record_failure(client_ip)
        container.db.add_audit_log(
            username=body.username.strip() or "unknown",
            action="login_failed",
            details="Password atau username salah",
            client_ip=client_ip,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Username atau password salah.",
        )

    container.rate_limiter.reset(client_ip)
    token = create_access_token(
        user["username"], container.settings.jwt_secret, container.settings.jwt_expire_hours
    )
    container.db.add_audit_log(
        username=user["username"],
        action="login_success",
        details="Admin login ke dashboard MBG",
        client_ip=client_ip,
    )
    return {"access_token": token, "token_type": "bearer", "username": user["username"]}


@router.get("/me")
def me(admin: str = Depends(get_current_admin)):
    return {"username": admin}


@router.post("/change-password")
def change_password(
    body: ChangePasswordRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    container: AppContainer = Depends(get_container),
):
    user = container.db.get_admin_by_username(admin)
    if not user or not verify_password(user["password_hash"], body.current_password):
        raise HTTPException(status_code=400, detail="Password lama tidak sesuai.")
    try:
        new_hash = hash_password(body.new_password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    container.db.upsert_admin(admin, new_hash)
    container.db.add_audit_log(
        username=admin,
        action="change_password",
        details="Password admin diperbarui",
        client_ip=get_client_ip(request),
    )
    return {"ok": True, "message": "Password berhasil diubah."}
