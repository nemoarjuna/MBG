"""FastAPI Backend + WebSocket server for MBG Hotspot Manager.

Runs as a minimal-privilege process (does NOT require Administrator), binds only
to local network interfaces, and communicates with the privileged Packet Engine
over HMAC-authenticated localhost IPC.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import logging
import os
from pathlib import Path
import time
from typing import Optional, Set

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from backend.auth import (
    LoginRateLimiter,
    decode_access_token,
    hash_password,
    is_local_client_ip,
)
from backend.config import FRONTEND_DIST_DIR, Settings
from backend.database import Database
from backend.deps import AppContainer
from backend.ipc_client import IPCClient
from backend.routes import (
    auth_routes,
    bandwidth_routes,
    filter_routes,
    hotspot_routes,
    logs_routes,
    system_routes,
)
from engine.hotspot import HotspotMonitor

logger = logging.getLogger("mbg.backend")


def create_app(
    settings: Optional[Settings] = None,
    enable_background_loop: bool = True,
) -> FastAPI:
    cfg = settings or Settings()
    db = Database(cfg.db_path)

    # Seed default admin if none exists yet
    if db.count_admins() == 0:
        db.upsert_admin(cfg.default_admin_user, hash_password(cfg.default_admin_password))

    ipc = IPCClient(cfg.ipc_host, cfg.ipc_port, cfg.ipc_secret)
    fallback_monitor = HotspotMonitor()
    rate_limiter = LoginRateLimiter()
    container = AppContainer(
        settings=cfg,
        db=db,
        ipc=ipc,
        fallback_monitor=fallback_monitor,
        rate_limiter=rate_limiter,
        latest_telemetry={},
    )

    ws_clients: Set[WebSocket] = set()

    async def telemetry_loop() -> None:
        while True:
            try:
                tele = await asyncio.to_thread(ipc.try_call, "get_telemetry")
                if tele is not None:
                    engine_connected = True
                    hotspot = tele.get("hotspot") or {}
                    snapshot = tele.get("snapshot") or {}
                    engine_status = tele.get("status") or {}
                else:
                    engine_connected = False
                    hs_obj, devs = await asyncio.to_thread(fallback_monitor.refresh)
                    for d in devs:
                        db.upsert_discovered_device(
                            mac=d.mac,
                            ip=d.ip,
                            hostname=d.hostname,
                            online=d.online,
                            last_seen=d.last_seen,
                        )
                    hotspot = hs_obj.to_dict()
                    snapshot = {
                        "timestamp": time.time(),
                        "total_dl_kbps": 0.0,
                        "total_ul_kbps": 0.0,
                        "devices": {},
                        "series": [],
                    }
                    engine_status = {
                        "engine_running": False,
                        "engine_enabled": db.get_settings().get("engine_enabled", "true") == "true",
                        "windivert_active": False,
                    }

                devices_db = db.list_devices()
                live_devs = snapshot.get("devices") or {}
                merged_devices = []
                for d in devices_db:
                    live = live_devs.get(d["mac"], {})
                    merged_devices.append(
                        {
                            **d,
                            "online": bool(d["online"]),
                            "dl_kbps": live.get("dl_kbps", 0.0),
                            "ul_kbps": live.get("ul_kbps", 0.0),
                        }
                    )

                payload = {
                    "type": "telemetry",
                    "timestamp": time.time(),
                    "engine_connected": engine_connected,
                    "engine_status": engine_status,
                    "hotspot": hotspot,
                    "snapshot": snapshot,
                    "devices": merged_devices,
                    "pending_count": sum(1 for d in merged_devices if d["status"] == "pending"),
                }
                container.latest_telemetry = payload

                if ws_clients:
                    dead: list[WebSocket] = []
                    for ws in list(ws_clients):
                        try:
                            await ws.send_json(payload)
                        except Exception:
                            dead.append(ws)
                    for ws in dead:
                        ws_clients.discard(ws)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.debug("Telemetry loop error: %s", exc)
            await asyncio.sleep(1.2)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        task: Optional[asyncio.Task] = None
        if enable_background_loop:
            task = asyncio.create_task(telemetry_loop())
        try:
            yield
        finally:
            if task is not None:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
            fallback_monitor.shutdown()
            db.close()

    app = FastAPI(title="MBG Hotspot Manager", version="1.0.0", lifespan=lifespan)
    app.state.container = container

    @app.middleware("http")
    async def local_network_only_guard(request: Request, call_next):
        client_host = request.client.host if request.client else None
        if not is_local_client_ip(client_host):
            return JSONResponse(
                status_code=403,
                content={"detail": "Akses ditolak: Dashboard MBG hanya dapat diakses dari jaringan lokal."},
            )
        return await call_next(request)

    app.include_router(auth_routes.router)
    app.include_router(hotspot_routes.router)
    app.include_router(bandwidth_routes.router)
    app.include_router(filter_routes.router)
    app.include_router(logs_routes.router)
    app.include_router(system_routes.router)

    @app.get("/api/health")
    def health():
        return {"status": "ok", "app": "MBG Hotspot Manager"}

    @app.websocket("/ws/telemetry")
    async def ws_telemetry(websocket: WebSocket, token: str = ""):
        client_host = websocket.client.host if websocket.client else None
        if not is_local_client_ip(client_host):
            await websocket.close(code=1008)
            return
        try:
            decode_access_token(token, cfg.jwt_secret)
        except ValueError:
            await websocket.close(code=1008)
            return

        await websocket.accept()
        ws_clients.add(websocket)
        try:
            if container.latest_telemetry:
                await websocket.send_json(container.latest_telemetry)
            while True:
                # Keepalive / ignore pings from client
                await websocket.receive_text()
        except WebSocketDisconnect:
            pass
        except Exception:
            pass
        finally:
            ws_clients.discard(websocket)

    # Serve built React frontend if present
    if FRONTEND_DIST_DIR.exists():
        assets_dir = FRONTEND_DIST_DIR / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}")
        def serve_spa(full_path: str):
            candidate = FRONTEND_DIST_DIR / full_path
            if full_path and candidate.is_file():
                return FileResponse(str(candidate))
            return FileResponse(str(FRONTEND_DIST_DIR / "index.html"))

    return app


app = create_app()


def main() -> None:
    import uvicorn

    cfg = Settings()
    if cfg.api_host not in ("127.0.0.1", "localhost") and not is_local_client_ip(cfg.api_host):
        raise SystemExit("Keamanan: MBG_API_HOST harus berupa alamat loopback atau IP lokal.")
    uvicorn.run(
        "backend.main:app",
        host=cfg.api_host,
        port=cfg.api_port,
        log_level="info",
    )


if __name__ == "__main__":
    main()
