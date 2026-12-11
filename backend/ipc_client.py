"""HMAC-authenticated local IPC client for communicating with the Packet Engine."""

from __future__ import annotations

import json
import socket
import time
from typing import Any, Dict, Optional

from engine.ipc_server import sign_payload


class IPCClient:
    """Connects to the privileged Packet Engine on 127.0.0.1 using HMAC-SHA256."""

    def __init__(self, host: str, port: int, secret: str, timeout: float = 2.0) -> None:
        if host not in ("127.0.0.1", "localhost"):
            raise ValueError("IPCClient hanya boleh terhubung ke localhost.")
        self.host = host
        self.port = port
        self.secret = secret
        self.timeout = timeout

    def call(self, cmd: str, data: Optional[dict] = None) -> Dict[str, Any]:
        payload_json = json.dumps({"cmd": cmd, "data": data or {}})
        ts = int(time.time())
        sig = sign_payload(self.secret, ts, payload_json)
        envelope = json.dumps({"ts": ts, "sig": sig, "payload": payload_json}) + "\n"

        with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
            sock.settimeout(self.timeout)
            sock.sendall(envelope.encode("utf-8"))
            buf = b""
            while b"\n" not in buf:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                buf += chunk
        if not buf:
            raise ConnectionError("IPC engine tidak mengirim respons.")
        resp = json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))
        if not resp.get("ok"):
            raise RuntimeError(resp.get("error", "Kesalahan IPC tidak diketahui"))
        return resp.get("data") or {}

    def try_call(self, cmd: str, data: Optional[dict] = None) -> Optional[Dict[str, Any]]:
        try:
            return self.call(cmd, data)
        except Exception:
            return None
