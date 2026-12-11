"""Stage 2 Tests: Packet Parser, Per-Device Speed Monitoring & SQLite Usage History."""

from datetime import datetime, timedelta
import socket
import struct
import time

from backend.database import Database
from engine.packet_parser import PROTO_TCP, PROTO_UDP, parse_ipv4_packet
from engine.stats import TrafficStats


def _make_ipv4_udp(src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes) -> bytes:
    udp_len = 8 + len(payload)
    total_len = 20 + udp_len
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0x4000,
        64,
        PROTO_UDP,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    return ip_hdr + udp_hdr + payload


def _make_ipv4_tcp(src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes) -> bytes:
    total_len = 40 + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        2,
        0x4000,
        64,
        PROTO_TCP,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    tcp_hdr = struct.pack("!HHIIBBHHH", src_port, dst_port, 100, 200, 5 << 4, 0x18, 65535, 0, 0)
    return ip_hdr + tcp_hdr + payload


def test_packet_parser_ipv4_udp_and_tcp():
    udp_raw = _make_ipv4_udp("192.168.137.10", "8.8.8.8", 55000, 53, b"hello")
    p = parse_ipv4_packet(udp_raw)
    assert p is not None
    assert p.protocol == PROTO_UDP
    assert p.src_ip == "192.168.137.10"
    assert p.dst_ip == "8.8.8.8"
    assert p.dst_port == 53
    assert p.payload_len == 5

    tcp_raw = _make_ipv4_tcp("192.168.137.10", "1.2.3.4", 44444, 443, b"tls-data")
    p2 = parse_ipv4_packet(tcp_raw)
    assert p2 is not None
    assert p2.protocol == PROTO_TCP
    assert p2.dst_port == 443
    assert p2.payload_len == 8


def test_traffic_stats_speed_and_ip_change():
    stats = TrafficStats()
    stats._last_tick = 100.0
    mac = "AA:BB:CC:DD:EE:FF"

    # Simulate 125,000 bytes DL and 25,000 bytes UL over 1.0 second = 1000 kbps DL, 200 kbps UL
    stats.record_packet("192.168.137.40", "dl", 125_000, mac=mac)
    stats.record_packet("192.168.137.40", "ul", 25_000, mac=mac)

    snap = stats.sample_rates(now_monotonic=101.0)
    assert snap["devices"][mac]["dl_kbps"] == 1000.0
    assert snap["devices"][mac]["ul_kbps"] == 200.0
    assert snap["total_dl_kbps"] == 1000.0

    # Device IP changes; traffic still accumulates under same MAC
    stats.record_packet("192.168.137.91", "dl", 62_500, mac=mac)
    snap2 = stats.sample_rates(now_monotonic=102.0)
    assert snap2["devices"][mac]["dl_kbps"] == 500.0
    assert snap2["devices"][mac]["total_dl_bytes"] == 187_500


def test_sqlite_usage_history_and_mac_persistence(tmp_path):
    db = Database(tmp_path / "test_mbg.db")
    mac = "11:22:33:44:55:66"
    db.upsert_discovered_device(mac, "192.168.137.15", "iPhone-Budi", True, time.time())

    today = datetime.now()
    yesterday = today - timedelta(days=1)
    db.record_usage_delta(mac, 500_000, 100_000, when=yesterday)
    db.record_usage_delta(mac, 1_500_000, 250_000, when=today)

    # IP changes later
    dev = db.upsert_discovered_device(mac, "192.168.137.77", "iPhone-Budi", True, time.time())
    assert dev["last_ip"] == "192.168.137.77"
    assert dev["total_dl_bytes"] == 2_000_000
    assert dev["total_ul_bytes"] == 350_000

    hist = db.get_usage_history(days=7, mac=mac)
    assert len(hist) == 2
    assert sum(h["dl_bytes"] for h in hist) == 2_000_000
    db.close()
