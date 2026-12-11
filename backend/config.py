"""Configuration management for MBG Hotspot Manager."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import secrets


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("MBG_DATA_DIR", str(BASE_DIR / "data")))
FRONTEND_DIST_DIR = BASE_DIR / "frontend" / "dist"


def ensure_data_dir() -> Path:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    return DATA_DIR


def load_or_create_secret(filename: str) -> str:
    ensure_data_dir()
    path = DATA_DIR / filename
    if path.exists():
        val = path.read_text(encoding="utf-8").strip()
        if len(val) >= 32:
            return val
    secret = secrets.token_hex(32)
    path.write_text(secret, encoding="utf-8")
    return secret


@dataclass
class Settings:
    db_path: Path = DATA_DIR / "mbg.db"
    api_host: str = os.environ.get("MBG_API_HOST", "127.0.0.1")
    api_port: int = int(os.environ.get("MBG_API_PORT", "8765"))
    ipc_host: str = "127.0.0.1"
    ipc_port: int = int(os.environ.get("MBG_IPC_PORT", "8766"))
    ipc_pipe_name: str = os.environ.get("MBG_IPC_PIPE", r"\\.\pipe\mbg_packet_engine")
    jwt_secret: str = ""
    ipc_secret: str = ""
    jwt_expire_hours: int = 12
    default_admin_user: str = os.environ.get("MBG_ADMIN_USER", "admin")
    default_admin_password: str = os.environ.get("MBG_ADMIN_PASSWORD", "mbg-admin-123")

    def __post_init__(self) -> None:
        ensure_data_dir()
        if not self.jwt_secret:
            self.jwt_secret = os.environ.get("MBG_JWT_SECRET") or load_or_create_secret(".jwt_secret")
        if not self.ipc_secret:
            self.ipc_secret = os.environ.get("MBG_IPC_SECRET") or load_or_create_secret(".ipc_secret")
