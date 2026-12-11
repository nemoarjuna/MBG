"""Stage 4 Tests: DNS Interception, TLS SNI Extraction, QUIC & DoT/DoH Blocking, Schedules."""

from datetime import datetime
import socket
import struct

from engine.content_filter import ContentFilter
from engine.packet_parser import (
    PROTO_TCP,
    PROTO_UDP,
    build_dns_block_ipv4_packet,
    build_tcp_rst_to_client,
    extract_tls_sni,
    parse_dns_query_domain,
    parse_ipv4_packet,
)


def _build_dns_query_payload(domain: str, qtype: int = 1, tx_id: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", qtype, 1)


def _build_tls_client_hello(sni: str) -> bytes:
    host_bytes = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(host_bytes)) + host_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    extensions = struct.pack("!H", len(sni_ext)) + sni_ext

    # ClientHello body: version(2) + random(32) + sid_len(1) + cs(4) + comp(2) + extensions
    body = (
        b"\x03\x03"
        + (b"\x11" * 32)
        + b"\x00"
        + struct.pack("!HH", 2, 0x1301)
        + b"\x01\x00"
        + extensions
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs
    return record


def _wrap_ipv4_udp(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> bytes:
    udp_len = 8 + len(payload)
    total_len = 20 + udp_len
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, 1, 0x4000, 64, PROTO_UDP, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    return ip_hdr + struct.pack("!HHHH", sport, dport, udp_len, 0) + payload


def _wrap_ipv4_tcp(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> bytes:
    total_len = 40 + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, 1, 0x4000, 64, PROTO_TCP, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    tcp_hdr = struct.pack("!HHIIBBHHH", sport, dport, 1000, 500, 5 << 4, 0x18, 65535, 0, 0)
    return ip_hdr + tcp_hdr + payload


def test_dns_query_parse_and_block_response():
    dns_payload = _build_dns_query_payload("www.tiktok.com")
    assert parse_dns_query_domain(dns_payload) == "www.tiktok.com"

    cf = ContentFilter()
    cf.sync_rules(
        rules=[{"domain": "tiktok.com", "category": "media_sosial", "scope": "global", "enabled": True}],
        category_states={"media_sosial": True},
        dns_block_action="nxdomain",
    )
    raw = _wrap_ipv4_udp("192.168.137.25", "192.168.137.1", 51234, 53, dns_payload)
    parsed = parse_ipv4_packet(raw)
    assert parsed is not None
    dec = cf.evaluate_outbound_packet(parsed, raw, mac="AA:BB:CC:DD:EE:01")
    assert dec.action == "dns_block"
    assert dec.domain == "www.tiktok.com"

    nx_pkt = build_dns_block_ipv4_packet(raw, parsed, mode="nxdomain")
    assert nx_pkt is not None
    nx_parsed = parse_ipv4_packet(nx_pkt)
    assert nx_parsed.src_ip == "192.168.137.1"
    assert nx_parsed.dst_ip == "192.168.137.25"
    # RCODE == 3 (NXDOMAIN)
    flags = struct.unpack_from("!H", nx_pkt, nx_parsed.payload_offset + 2)[0]
    assert (flags & 0x000F) == 3


def test_tls_sni_extraction_and_tcp_rst():
    hello = _build_tls_client_hello("m.youtube.com")
    assert extract_tls_sni(hello) == "m.youtube.com"

    cf = ContentFilter()
    cf.sync_rules(
        rules=[{"domain": "*.youtube.com", "category": "streaming", "scope": "device", "target_mac": "AA:BB:CC:DD:EE:01"}],
        category_states={"streaming": True},
    )
    raw = _wrap_ipv4_tcp("192.168.137.25", "142.250.4.93", 55001, 443, hello)
    parsed = parse_ipv4_packet(raw)

    # Blocked for target MAC
    dec1 = cf.evaluate_outbound_packet(parsed, raw, mac="AA:BB:CC:DD:EE:01")
    assert dec1.action == "tls_rst"
    rst = build_tcp_rst_to_client(parsed)
    rst_parsed = parse_ipv4_packet(rst)
    assert rst_parsed.tcp_flags & 0x04  # RST bit set

    # Allowed for other MAC (per-device rule)
    dec2 = cf.evaluate_outbound_packet(parsed, raw, mac="AA:BB:CC:DD:EE:99")
    assert dec2.action == "allow"


def test_quic_dot_doh_and_schedule():
    cf = ContentFilter()
    cf.sync_rules(
        rules=[
            {
                "domain": "instagram.com",
                "category": "custom",
                "scope": "global",
                "schedule_start": "08:00",
                "schedule_end": "17:00",
                "schedule_days": [0, 1, 2, 3, 4],  # Senin-Jumat
            }
        ],
        category_states={},
        block_quic=True,
        block_dot_doh=True,
    )

    # QUIC UDP 443 dropped
    quic_raw = _wrap_ipv4_udp("192.168.137.25", "157.240.1.1", 50000, 443, b"\xc0\x00\x00\x00\x01")
    assert cf.evaluate_outbound_packet(parse_ipv4_packet(quic_raw), quic_raw).action == "drop"

    # DoT TCP 853 dropped
    dot_raw = _wrap_ipv4_tcp("192.168.137.25", "1.1.1.1", 50001, 853, b"\x00\x10")
    assert cf.evaluate_outbound_packet(parse_ipv4_packet(dot_raw), dot_raw).action == "drop"

    # Public DoH IP 1.1.1.1:443 reset
    doh_raw = _wrap_ipv4_tcp("192.168.137.25", "1.1.1.1", 50002, 443, _build_tls_client_hello("cloudflare-dns.com"))
    assert cf.evaluate_outbound_packet(parse_ipv4_packet(doh_raw), doh_raw).action == "tls_rst"

    # Schedule check: Monday 10:00 blocked, Monday 20:00 allowed
    ig_raw = _wrap_ipv4_tcp("192.168.137.25", "157.240.1.174", 50003, 443, _build_tls_client_hello("instagram.com"))
    ig_parsed = parse_ipv4_packet(ig_raw)
    mon_10 = datetime(2026, 12, 7, 10, 0)  # Monday
    mon_20 = datetime(2026, 12, 7, 20, 0)
    assert cf.evaluate_outbound_packet(ig_parsed, ig_raw, now_dt=mon_10).action == "tls_rst"
    assert cf.evaluate_outbound_packet(ig_parsed, ig_raw, now_dt=mon_20).action == "allow"

    events = cf.drain_events()
    assert len(events) >= 3
