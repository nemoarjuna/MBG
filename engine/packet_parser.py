"""Fast pure-Python IPv4/TCP/UDP/DNS/TLS-SNI/QUIC packet parser & response builder.

Operates on raw IPv4 packet bytes (memoryview/bytes) as received from WinDivert
NETWORK_FORWARD or NETWORK layers without allocating heavy intermediate objects.
"""

from __future__ import annotations

from dataclasses import dataclass
import socket
import struct
from typing import Optional

PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10


@dataclass(slots=True)
class ParsedIPv4Packet:
    version: int
    ihl: int
    total_len: int
    protocol: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    tcp_flags: int
    seq_num: int
    ack_num: int
    payload_offset: int
    payload_len: int


def parse_ipv4_packet(raw: bytes | bytearray | memoryview) -> Optional[ParsedIPv4Packet]:
    """Parse IPv4 + L4 (TCP/UDP) headers from raw packet buffer."""
    view = memoryview(raw)
    n = len(view)
    if n < 20:
        return None
    v_ihl = view[0]
    version = v_ihl >> 4
    if version != 4:
        return None
    ihl = (v_ihl & 0x0F) * 4
    if ihl < 20 or n < ihl:
        return None

    total_len = struct.unpack_from("!H", view, 2)[0]
    if total_len < ihl or total_len > n:
        total_len = n
    protocol = view[9]
    src_ip = socket.inet_ntoa(bytes(view[12:16]))
    dst_ip = socket.inet_ntoa(bytes(view[16:20]))

    src_port = 0
    dst_port = 0
    tcp_flags = 0
    seq_num = 0
    ack_num = 0
    payload_offset = ihl

    if protocol == PROTO_TCP:
        if total_len < ihl + 20:
            return None
        src_port, dst_port, seq_num, ack_num = struct.unpack_from("!HHII", view, ihl)
        data_offset = (view[ihl + 12] >> 4) * 4
        if data_offset < 20 or total_len < ihl + data_offset:
            return None
        tcp_flags = view[ihl + 13]
        payload_offset = ihl + data_offset
    elif protocol == PROTO_UDP:
        if total_len < ihl + 8:
            return None
        src_port, dst_port = struct.unpack_from("!HH", view, ihl)
        payload_offset = ihl + 8

    payload_len = max(0, total_len - payload_offset)
    return ParsedIPv4Packet(
        version=version,
        ihl=ihl,
        total_len=total_len,
        protocol=protocol,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags=tcp_flags,
        seq_num=seq_num,
        ack_num=ack_num,
        payload_offset=payload_offset,
        payload_len=payload_len,
    )


def parse_dns_query_domain(payload: bytes | memoryview) -> Optional[str]:
    """Extract the queried QNAME from a DNS request payload (UDP or TCP-prefixed)."""
    view = memoryview(payload)
    if len(view) < 12:
        return None
    flags = struct.unpack_from("!H", view, 2)[0]
    qr = (flags >> 15) & 1
    if qr != 0:
        return None  # Not a query
    qdcount = struct.unpack_from("!H", view, 4)[0]
    if qdcount < 1:
        return None

    pos = 12
    labels: list[str] = []
    limit = len(view)
    for _ in range(64):  # Guard against malformed loops
        if pos >= limit:
            return None
        length = view[pos]
        pos += 1
        if length == 0:
            break
        if (length & 0xC0) == 0xC0:
            # Compression pointer not expected in first question, bail safely
            return None
        if length > 63 or pos + length > limit:
            return None
        try:
            labels.append(bytes(view[pos : pos + length]).decode("ascii", errors="strict").lower())
        except UnicodeDecodeError:
            return None
        pos += length

    if not labels:
        return None
    return ".".join(labels)


def extract_tls_sni(payload: bytes | memoryview) -> Optional[str]:
    """Extract SNI hostname from a TLS ClientHello record without decrypting traffic."""
    view = memoryview(payload)
    n = len(view)
    # TLS Record header: ContentType=22 (Handshake), LegacyVersion(2), Length(2)
    if n < 43 or view[0] != 0x16:
        return None
    rec_len = struct.unpack_from("!H", view, 3)[0]
    hs_start = 5
    hs_end = min(n, hs_start + rec_len)
    if hs_end - hs_start < 38:
        return None

    # Handshake header: HandshakeType=1 (ClientHello), Length(3)
    if view[hs_start] != 0x01:
        return None
    pos = hs_start + 4
    # ClientVersion(2) + Random(32)
    pos += 34
    if pos >= hs_end:
        return None

    # SessionID
    sid_len = view[pos]
    pos += 1 + sid_len
    if pos + 2 > hs_end:
        return None

    # CipherSuites
    cs_len = struct.unpack_from("!H", view, pos)[0]
    pos += 2 + cs_len
    if pos + 1 > hs_end:
        return None

    # CompressionMethods
    cm_len = view[pos]
    pos += 1 + cm_len
    if pos + 2 > hs_end:
        return None

    # Extensions
    ext_total_len = struct.unpack_from("!H", view, pos)[0]
    pos += 2
    ext_end = min(hs_end, pos + ext_total_len)

    while pos + 4 <= ext_end:
        ext_type, ext_len = struct.unpack_from("!HH", view, pos)
        pos += 4
        if pos + ext_len > ext_end:
            break
        if ext_type == 0x0000:  # server_name extension
            if ext_len < 5:
                return None
            list_len = struct.unpack_from("!H", view, pos)[0]
            s_pos = pos + 2
            s_end = min(pos + 2 + list_len, pos + ext_len)
            while s_pos + 3 <= s_end:
                name_type = view[s_pos]
                name_len = struct.unpack_from("!H", view, s_pos + 1)[0]
                s_pos += 3
                if s_pos + name_len > s_end:
                    break
                if name_type == 0x00:  # host_name
                    try:
                        return bytes(view[s_pos : s_pos + name_len]).decode("ascii").lower().rstrip(".")
                    except UnicodeDecodeError:
                        return None
                s_pos += name_len
            return None
        pos += ext_len
    return None


def is_quic_initial(parsed: ParsedIPv4Packet, payload: bytes | memoryview) -> bool:
    """Detect QUIC traffic (UDP 443; IETF QUIC long header or general UDP/443)."""
    if parsed.protocol != PROTO_UDP or parsed.dst_port != 443:
        return False
    return len(payload) >= 1


def build_dns_block_ipv4_packet(
    req_raw: bytes | bytearray | memoryview,
    req: ParsedIPv4Packet,
    mode: str = "nxdomain",
) -> Optional[bytes]:
    """Build an IPv4+UDP DNS block response (NXDOMAIN or 0.0.0.0 A-record) swapping src/dst.

    Checksums are left 0 so pydivert `recalculate_checksum=True` computes valid
    IPv4 and UDP checksums on send.
    """
    if req.protocol != PROTO_UDP:
        return None
    view = memoryview(req_raw)
    dns_req = bytes(view[req.payload_offset : req.total_len])
    if len(dns_req) < 12:
        return None

    tx_id = struct.unpack_from("!H", dns_req, 0)[0]
    req_flags = struct.unpack_from("!H", dns_req, 2)[0]
    rd = req_flags & 0x0100

    # Extract Question section to echo back cleanly
    pos = 12
    limit = len(dns_req)
    while pos < limit:
        length = dns_req[pos]
        pos += 1
        if length == 0:
            break
        if (length & 0xC0) == 0xC0 or pos + length > limit:
            return None
        pos += length
    if pos + 4 > limit:
        return None
    question = dns_req[12 : pos + 4]
    qtype = struct.unpack_from("!H", dns_req, pos)[0]

    if mode == "zero_ip" and qtype == 1:  # A record -> 0.0.0.0
        resp_flags = 0x8000 | rd | 0x0080  # NOERROR
        answer = struct.pack("!HHHLH4s", 0xC00C, 1, 1, 60, 4, b"\x00\x00\x00\x00")
        dns_resp = struct.pack("!HHHHHH", tx_id, resp_flags, 1, 1, 0, 0) + question + answer
    else:
        # QR=1 (0x8000), RA=1 (0x0080), RCODE=3 NXDOMAIN (0x0003)
        resp_flags = 0x8000 | rd | 0x0080 | 0x0003
        dns_resp = struct.pack("!HHHHHH", tx_id, resp_flags, 1, 0, 0, 0) + question

    udp_len = 8 + len(dns_resp)
    total_len = 20 + udp_len

    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0,
        0x4000,  # DF
        64,
        PROTO_UDP,
        0,
        socket.inet_aton(req.dst_ip),
        socket.inet_aton(req.src_ip),
    )
    udp_hdr = struct.pack("!HHHH", req.dst_port, req.src_port, udp_len, 0)
    return ip_hdr + udp_hdr + dns_resp


def build_dns_nxdomain_ipv4_packet(req_raw: bytes | bytearray | memoryview, req: ParsedIPv4Packet) -> Optional[bytes]:
    """Backwards-compatible helper for NXDOMAIN DNS responses."""
    return build_dns_block_ipv4_packet(req_raw, req, mode="nxdomain")


def build_tcp_rst_to_client(req: ParsedIPv4Packet) -> Optional[bytes]:
    """Build a TCP RST+ACK packet from server->client to immediately abort a blocked TLS connection."""
    if req.protocol != PROTO_TCP:
        return None
    total_len = 40  # 20B IPv4 + 20B TCP
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0,
        0x4000,
        64,
        PROTO_TCP,
        0,
        socket.inet_aton(req.dst_ip),
        socket.inet_aton(req.src_ip),
    )
    rst_seq = req.ack_num
    rst_ack = (req.seq_num + max(1, req.payload_len)) & 0xFFFFFFFF
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        req.dst_port,
        req.src_port,
        rst_seq,
        rst_ack,
        (5 << 4),  # Data offset 20 bytes
        TCP_RST | TCP_ACK,
        0,
        0,
        0,
    )
    return ip_hdr + tcp_hdr
