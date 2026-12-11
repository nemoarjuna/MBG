"""HMAC-authenticated local IPC server running inside the privileged Packet Engine."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import socket
import threading
import time
from typing import Callable, Dict

logger = logging.getLogger("mbg.ipc_server")


def sign_payload(secret: str, timestamp: int, payload_json: str) -> str:
    msg = f"{timestamp}:{payload_json}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_payload(secret: str, timestamp: int, payload_json: str, signature: str, max_skew_sec: int = 30) -> bool:
    if abs(int(time.time()) - int(timestamp)) > max_skew_sec:
        return False
    expected = sign_payload(secret, timestamp, payload_json)
    return hmac.compare_digest(expected, signature)


class IPCServer:
    """Newline-delimited JSON TCP server bound strictly to 127.0.0.1."""

    def __init__(
        self,
        host: str,
        port: int,
        secret: str,
        handler: Callable[[str, dict], dict],
    ) -> None:
        if host not in ("127.0.0.1", "localhost"):
            raise ValueError("IPC server must only bind to loopback (127.0.0.1).")
        self._host = host
        self._port = port
        self._secret = secret
        self._handler = handler
        self._sock: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> int:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self._host, self._port))
        self._sock.listen(16)
        self._sock.settimeout(0.5)
        actual_port = self._sock.getsockname()[1]
        self._stop.clear()
        self._thread = threading.Thread(target=self._accept_loop, name="mbg-ipc", daemon=True)
        self._thread.start()
        logger.info("IPC server listening on %s:%s", self._host, actual_port)
        return actual_port

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None
        if self._thread:
            self._thread.join(timeout=1.5)

    def _accept_loop(self) -> None:
        while not self._stop.is_set() and self._sock is not None:
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            t.start()

    def _handle_conn(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(5.0)
            try:
                buf = b""
                while b"\n" not in buf:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                    if len(buf) > 2 * 1024 * 1024:
                        raise ValueError("IPC frame too large")
                raw = buf.split(b"\n", 1)[0].decode("utf-8")
                if not raw:
                    return
                envelope = json.loads(raw)
                ts = int(envelope["ts"])
                sig = str(envelope["sig"])
                payload_json = str(envelope["payload"])
                if not verify_payload(self._secret, ts, payload_json, sig):
                    resp = {"ok": False, "error": "Unauthorized IPC signature"}
                else:
                    req = json.loads(payload_json)
                    cmd = str(req.get("cmd", ""))
                    data = req.get("data") or {}
                    result = self._handler(cmd, data)
                    resp = {"ok": True, "data": result}
            except Exception as exc:
                resp = {"ok": False, "error": str(exc)}
            try:
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
            except Exception:
                pass
