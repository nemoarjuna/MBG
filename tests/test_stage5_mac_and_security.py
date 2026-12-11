"""Stage 5 Tests: MAC Registration (Allowlist/Open), Validators, PacketPipeline, & Secure IPC."""

import socket
import struct
import time

import pytest

from backend.validators import normalize_domain, normalize_mac, validate_ipv4
from engine.content_filter import ContentFilter
from engine.hotspot import HotspotInfo, HotspotMonitor, InterfaceCandidate, MIB_IPNET_TYPE_DYNAMIC, NeighborEntry
from engine.ipc_server import IPCServer, sign_payload
from engine.mac_guard import MacGuard
from engine.main import PacketPipeline
from engine.packet_parser import PROTO_UDP
from engine.stats import TrafficStats
from engine.token_bucket import BandwidthLimiter


def _udp_pkt(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> bytes:
    udp_len = 8 + len(payload)
    total_len = 20 + udp_len
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, 1, 0x4000, 64, PROTO_UDP, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    return ip_hdr + struct.pack("!HHHH", sport, dport, udp_len, 0) + payload


def test_mac_guard_open_vs_allowlist():
    guard = MacGuard(mode="open")
    guard.sync("open", {"AA:BB:CC:DD:EE:01": "pending", "AA:BB:CC:DD:EE:02": "blocked"})
    assert guard.is_allowed("AA:BB:CC:DD:EE:01")[0] is True
    assert guard.is_allowed("AA:BB:CC:DD:EE:02")[0] is False
    assert guard.is_allowed("11:22:33:44:55:66")[0] is True  # new unknown MAC allowed in open mode

    guard.sync("allowlist", {"AA:BB:CC:DD:EE:01": "pending", "AA:BB:CC:DD:EE:03": "approved"})
    assert guard.is_allowed("AA:BB:CC:DD:EE:01")[0] is False
    assert guard.is_allowed("AA:BB:CC:DD:EE:03")[0] is True
    assert guard.is_allowed("11:22:33:44:55:66")[0] is False
    assert guard.is_allowed(None)[0] is False


def test_pipeline_end_to_end_enforcement():
    candidates = [
        InterfaceCandidate("Local Area Connection* 10", "Microsoft Wi-Fi Direct Virtual Adapter", 24, "192.168.137.1", "255.255.255.0", 24, "FA:28:9D:9D:AB:5C", True)
    ]
    neighbors = [
        NeighborEntry(24, "192.168.137.10", "AA:BB:CC:DD:EE:01", MIB_IPNET_TYPE_DYNAMIC),
        NeighborEntry(24, "192.168.137.20", "AA:BB:CC:DD:EE:02", MIB_IPNET_TYPE_DYNAMIC),
    ]
    hm = HotspotMonitor(lambda: candidates, lambda: neighbors, lambda: "192.168.137.1", lambda ip: "")
    hotspot, _ = hm.refresh()

    stats = TrafficStats()
    limiter = BandwidthLimiter(mode="drop")
    cf = ContentFilter()
    guard = MacGuard(mode="allowlist")
    guard.sync("allowlist", {"AA:BB:CC:DD:EE:01": "approved", "AA:BB:CC:DD:EE:02": "pending"})

    pipeline = PacketPipeline(hm, stats, limiter, cf, guard)

    # Approved device normal packet passes & counted
    p_ok = _udp_pkt("192.168.137.10", "1.2.3.4", 50000, 12345, b"x" * 100)
    assert pipeline.process_forwarded_packet(p_ok, hotspot)["action"] == "allow"

    # Pending device in allowlist mode is dropped
    p_denied = _udp_pkt("192.168.137.20", "1.2.3.4", 50000, 12345, b"x" * 100)
    res_denied = pipeline.process_forwarded_packet(p_denied, hotspot)
    assert res_denied["action"] == "drop"
    assert "not_approved" in res_denied["reason"]
    hm.shutdown()


def test_validators_reject_injection_and_bad_formats():
    assert normalize_mac("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF"
    assert normalize_mac("aabbccddeeff") == "AA:BB:CC:DD:EE:FF"
    with pytest.raises(ValueError):
        normalize_mac("AA:BB:CC:DD:EE:GG")
    with pytest.raises(ValueError):
        normalize_mac("00:00:00:00:00:00")
    with pytest.raises(ValueError):
        normalize_mac("AA:BB:CC:DD:EE:FF; whoami")

    assert validate_ipv4(" 192.168.137.5 ") == "192.168.137.5"
    with pytest.raises(ValueError):
        validate_ipv4("192.168.137.999")

    assert normalize_domain("HTTPS://Sub.Example.COM/path") == "sub.example.com"
    assert normalize_domain("*.tiktok.com") == "*.tiktok.com"
    with pytest.raises(ValueError):
        normalize_domain("localhost")
    with pytest.raises(ValueError):
        normalize_domain("evil.com; rm -rf /")


def test_ipc_hmac_authentication():
    import json

    secret = "test-secret-key-at-least-32-chars-long"
    srv = IPCServer("127.0.0.1", 0, secret, lambda cmd, data: {"echo": cmd, "v": data.get("x")})
    port = srv.start()
    try:
        # Valid signed request
        payload = json.dumps({"cmd": "ping", "data": {"x": 42}})
        ts = int(time.time())
        sig = sign_payload(secret, ts, payload)
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            s.sendall((json.dumps({"ts": ts, "sig": sig, "payload": payload}) + "\n").encode())
            resp = json.loads(s.recv(4096).decode())
        assert resp["ok"] is True
        assert resp["data"]["v"] == 42

        # Tampered signature rejected
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            s.sendall((json.dumps({"ts": ts, "sig": "bad-sig", "payload": payload}) + "\n").encode())
            resp2 = json.loads(s.recv(4096).decode())
        assert resp2["ok"] is False
    finally:
        srv.stop()
