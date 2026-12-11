"""Windows Mobile Hotspot (ICS) auto-detection and ARP/neighbor discovery.

Uses native Windows APIs (Registry SharedAccess ScopeAddress + iphlpapi.dll
GetIpNetTable + psutil/if_nameindex) with zero shell spawning, and falls back
gracefully when Mobile Hotspot is inactive or during unit tests via pluggable
providers.
"""

from __future__ import annotations

import concurrent.futures
import ctypes
from ctypes import wintypes
from dataclasses import dataclass, field
import ipaddress
import logging
import socket
import struct
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

import psutil

logger = logging.getLogger("mbg.hotspot")

ICS_REG_PATH = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters"

# MIB_IPNETROW.dwType constants
MIB_IPNET_TYPE_OTHER = 1
MIB_IPNET_TYPE_INVALID = 2
MIB_IPNET_TYPE_DYNAMIC = 3
MIB_IPNET_TYPE_STATIC = 4


@dataclass
class InterfaceCandidate:
    name: str
    description: str
    index: int
    ipv4: str
    netmask: str
    prefix_len: int
    mac: str
    is_up: bool


@dataclass
class HotspotInfo:
    active: bool
    interface_index: int | None = None
    interface_name: str = ""
    interface_description: str = ""
    gateway_ip: str = ""
    subnet_cidr: str = ""
    prefix_len: int = 24
    adapter_mac: str = ""
    detected_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "active": self.active,
            "interface_index": self.interface_index,
            "interface_name": self.interface_name,
            "interface_description": self.interface_description,
            "gateway_ip": self.gateway_ip,
            "subnet_cidr": self.subnet_cidr,
            "prefix_len": self.prefix_len,
            "adapter_mac": self.adapter_mac,
            "detected_at": self.detected_at,
        }


@dataclass
class NeighborEntry:
    interface_index: int
    ip: str
    mac: str
    entry_type: int = MIB_IPNET_TYPE_DYNAMIC
    state: str = "Reachable"


@dataclass
class DiscoveredDevice:
    mac: str
    ip: str
    hostname: str
    online: bool
    last_seen: float
    interface_index: int
    first_seen: float = field(default_factory=time.time)
    previous_ips: List[str] = field(default_factory=list)


def _normalize_mac_bytes(raw: bytes) -> str:
    return ":".join(f"{b:02X}" for b in raw)


def _normalize_mac_str(mac: str) -> str:
    cleaned = mac.strip().replace("-", ":").upper()
    parts = cleaned.split(":")
    if len(parts) != 6 or any(len(p) != 2 for p in parts):
        raise ValueError(f"Invalid MAC format: {mac}")
    int("".join(parts), 16)
    return ":".join(parts)


def read_ics_scope_address() -> str:
    """Read Windows ICS configured gateway IP from registry (default 192.168.137.1)."""
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, ICS_REG_PATH) as key:
            val, _ = winreg.QueryValueEx(key, "ScopeAddress")
            ipaddress.IPv4Address(str(val))
            return str(val)
    except Exception:
        return "192.168.137.1"


def _netmask_to_prefix(netmask: str) -> int:
    try:
        return ipaddress.IPv4Network(f"0.0.0.0/{netmask}").prefixlen
    except Exception:
        return 24


def _get_windows_adapter_details() -> Dict[str, Tuple[int, str]]:
    """Return mapping friendly_name -> (if_index, description) via iphlpapi or socket."""
    result: Dict[str, Tuple[int, str]] = {}
    try:
        # Use GetAdaptersAddresses via ctypes for FriendlyName, Description, IfIndex
        AF_UNSPEC = 0
        GAA_FLAG_SKIP_ANYCAST = 0x0002
        GAA_FLAG_SKIP_MULTICAST = 0x0004
        GAA_FLAG_SKIP_DNS_SERVER = 0x0008
        ERROR_BUFFER_OVERFLOW = 111

        class SOCKET_ADDRESS(ctypes.Structure):
            _fields_ = [
                ("lpSockaddr", ctypes.c_void_p),
                ("iSockaddrLength", ctypes.c_int),
            ]

        class IP_ADAPTER_ADDRESSES_LH(ctypes.Structure):
            pass

        IP_ADAPTER_ADDRESSES_LH._fields_ = [
            ("Length", wintypes.ULONG),
            ("IfIndex", wintypes.DWORD),
            ("Next", ctypes.POINTER(IP_ADAPTER_ADDRESSES_LH)),
            ("AdapterName", ctypes.c_char_p),
            ("FirstUnicastAddress", ctypes.c_void_p),
            ("FirstAnycastAddress", ctypes.c_void_p),
            ("FirstMulticastAddress", ctypes.c_void_p),
            ("FirstDnsServerAddress", ctypes.c_void_p),
            ("DnsSuffix", ctypes.c_wchar_p),
            ("Description", ctypes.c_wchar_p),
            ("FriendlyName", ctypes.c_wchar_p),
        ]

        iphlpapi = ctypes.WinDLL("iphlpapi")
        flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER
        size = wintypes.ULONG(15000)
        for _ in range(3):
            buf = ctypes.create_string_buffer(size.value)
            ret = iphlpapi.GetAdaptersAddresses(
                AF_UNSPEC, flags, None, ctypes.cast(buf, ctypes.c_void_p), ctypes.byref(size)
            )
            if ret == 0:
                ptr = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES_LH))
                while ptr:
                    node = ptr.contents
                    fname = node.FriendlyName or ""
                    desc = node.Description or ""
                    if fname:
                        result[fname] = (int(node.IfIndex), desc)
                    ptr = node.Next
                break
            if ret != ERROR_BUFFER_OVERFLOW:
                break
    except Exception as exc:
        logger.debug("GetAdaptersAddresses fallback: %s", exc)
    return result


def list_interface_candidates() -> List[InterfaceCandidate]:
    """Collect active/configured IPv4 interfaces on Windows without shell commands."""
    adapter_details = _get_windows_adapter_details()
    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()
    candidates: List[InterfaceCandidate] = []

    for if_name, if_addrs in addrs.items():
        if_stat = stats.get(if_name)
        is_up = bool(if_stat.isup) if if_stat else False
        if_idx, desc = adapter_details.get(if_name, (0, if_name))
        mac = ""
        for a in if_addrs:
            if a.family == psutil.AF_LINK and a.address:
                try:
                    mac = _normalize_mac_str(a.address)
                except ValueError:
                    mac = ""
        for a in if_addrs:
            if a.family == socket.AF_INET and a.address:
                netmask = a.netmask or "255.255.255.0"
                candidates.append(
                    InterfaceCandidate(
                        name=if_name,
                        description=desc,
                        index=if_idx,
                        ipv4=a.address,
                        netmask=netmask,
                        prefix_len=_netmask_to_prefix(netmask),
                        mac=mac,
                        is_up=is_up,
                    )
                )
    return candidates


def read_windows_arp_table() -> List[NeighborEntry]:
    """Read IPv4 ARP/neighbor table directly from iphlpapi.GetIpNetTable."""

    class MIB_IPNETROW(ctypes.Structure):
        _fields_ = [
            ("dwIndex", wintypes.DWORD),
            ("dwPhysAddrLen", wintypes.DWORD),
            ("bPhysAddr", ctypes.c_ubyte * 8),
            ("dwAddr", wintypes.DWORD),
            ("dwType", wintypes.DWORD),
        ]

    entries: List[NeighborEntry] = []
    try:
        iphlpapi = ctypes.WinDLL("iphlpapi")
        size = wintypes.ULONG(0)
        iphlpapi.GetIpNetTable(None, ctypes.byref(size), False)
        if size.value == 0:
            return entries
        buf = ctypes.create_string_buffer(size.value)
        ret = iphlpapi.GetIpNetTable(buf, ctypes.byref(size), False)
        if ret != 0:
            return entries
        count = struct.unpack_from("<I", buf.raw, 0)[0]
        row_size = ctypes.sizeof(MIB_IPNETROW)
        for i in range(count):
            offset = 4 + i * row_size
            if offset + row_size > len(buf.raw):
                break
            row = MIB_IPNETROW.from_buffer_copy(buf.raw, offset)
            if row.dwPhysAddrLen != 6:
                continue
            ip = socket.inet_ntoa(struct.pack("<I", row.dwAddr))
            mac = _normalize_mac_bytes(bytes(row.bPhysAddr[:6]))
            if mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
                continue
            state = {
                MIB_IPNET_TYPE_DYNAMIC: "Reachable",
                MIB_IPNET_TYPE_STATIC: "Permanent",
                MIB_IPNET_TYPE_OTHER: "Other",
                MIB_IPNET_TYPE_INVALID: "Invalid",
            }.get(row.dwType, "Unknown")
            entries.append(
                NeighborEntry(
                    interface_index=int(row.dwIndex),
                    ip=ip,
                    mac=mac,
                    entry_type=int(row.dwType),
                    state=state,
                )
            )
    except Exception as exc:
        logger.warning("Failed reading Windows ARP table via iphlpapi: %s", exc)
    return entries


def parse_net_neighbor_lines(text: str) -> List[NeighborEntry]:
    """Parse fallback text lines from `arp -a` or `Get-NetNeighbor` tabular output."""
    entries: List[NeighborEntry] = []
    current_idx = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.lower().startswith("interface:"):
            # e.g. "Interface: 192.168.137.1 --- 0x12"
            if "---" in line:
                hex_part = line.split("---")[-1].strip()
                try:
                    current_idx = int(hex_part, 16)
                except ValueError:
                    current_idx = 0
            continue
        parts = line.split()
        if len(parts) >= 3:
            try:
                ipaddress.IPv4Address(parts[0])
                mac = _normalize_mac_str(parts[1])
            except Exception:
                continue
            if mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
                continue
            kind = parts[2].lower()
            entry_type = MIB_IPNET_TYPE_DYNAMIC if "dynamic" in kind or "reach" in kind else MIB_IPNET_TYPE_STATIC
            entries.append(
                NeighborEntry(
                    interface_index=current_idx,
                    ip=parts[0],
                    mac=mac,
                    entry_type=entry_type,
                    state=parts[2],
                )
            )
    return entries


def detect_hotspot_interface(
    candidates: Optional[List[InterfaceCandidate]] = None,
    ics_scope_ip: Optional[str] = None,
) -> HotspotInfo:
    """Auto-detect the active Windows Mobile Hotspot (ICS) interface.

    Priority:
    1. Active interface whose IPv4 address matches Registry ICS ScopeAddress
       (default 192.168.137.1).
    2. Active interface whose description is "Microsoft Wi-Fi Direct Virtual Adapter"
       (or Hosted Network) with a non-link-local IPv4 address.
    3. Active "Local Area Connection*" interface with a /24 RFC1918 .1 gateway IP.
    """
    if candidates is None:
        candidates = list_interface_candidates()
    if ics_scope_ip is None:
        ics_scope_ip = read_ics_scope_address()

    def _to_info(c: InterfaceCandidate) -> HotspotInfo:
        net = ipaddress.IPv4Network(f"{c.ipv4}/{c.prefix_len}", strict=False)
        return HotspotInfo(
            active=True,
            interface_index=c.index,
            interface_name=c.name,
            interface_description=c.description,
            gateway_ip=c.ipv4,
            subnet_cidr=str(net),
            prefix_len=c.prefix_len,
            adapter_mac=c.mac,
        )

    up_candidates = [
        c for c in candidates if c.is_up and not c.ipv4.startswith(("127.", "169.254."))
    ]

    # Priority 1: Exact match with ICS ScopeAddress
    for c in up_candidates:
        if c.ipv4 == ics_scope_ip:
            return _to_info(c)

    # Priority 2: Microsoft Wi-Fi Direct Virtual Adapter (Mobile Hotspot adapter)
    for c in up_candidates:
        desc_l = c.description.lower()
        if "wi-fi direct virtual adapter" in desc_l or "hosted network" in desc_l:
            return _to_info(c)

    # Priority 3: Local Area Connection* with .1 private gateway
    for c in up_candidates:
        if c.name.lower().startswith("local area connection*") and c.ipv4.endswith(".1"):
            ip_obj = ipaddress.IPv4Address(c.ipv4)
            if ip_obj.is_private:
                return _to_info(c)

    return HotspotInfo(active=False)


class HotspotMonitor:
    """Periodically detects hotspot interface, discovers devices by MAC, and resolves hostnames."""

    def __init__(
        self,
        interface_provider: Callable[[], List[InterfaceCandidate]] = list_interface_candidates,
        neighbor_provider: Callable[[], List[NeighborEntry]] = read_windows_arp_table,
        scope_ip_provider: Callable[[], str] = read_ics_scope_address,
        hostname_resolver: Optional[Callable[[str], str]] = None,
        offline_timeout_sec: float = 30.0,
    ) -> None:
        self._interface_provider = interface_provider
        self._neighbor_provider = neighbor_provider
        self._scope_ip_provider = scope_ip_provider
        self._hostname_resolver = hostname_resolver or self._default_resolve_hostname
        self._offline_timeout_sec = offline_timeout_sec

        self._lock = threading.RLock()
        self._hotspot = HotspotInfo(active=False)
        self._devices_by_mac: Dict[str, DiscoveredDevice] = {}
        self._ip_to_mac: Dict[str, str] = {}
        self._hostname_cache: Dict[str, Tuple[str, float]] = {}
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=2, thread_name_prefix="mbg-rdns"
        )
        self._resolving_ips: set[str] = set()

    @staticmethod
    def _default_resolve_hostname(ip: str) -> str:
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            return host.split(".")[0] if host else ""
        except Exception:
            return ""

    def _schedule_hostname_lookup(self, ip: str, mac: str) -> None:
        now = time.time()
        cached = self._hostname_cache.get(ip)
        if cached and (now - cached[1]) < 300.0:
            return
        if ip in self._resolving_ips:
            return
        self._resolving_ips.add(ip)

        def _worker() -> None:
            try:
                name = self._hostname_resolver(ip) or ""
            except Exception:
                name = ""
            with self._lock:
                self._hostname_cache[ip] = (name, time.time())
                self._resolving_ips.discard(ip)
                dev = self._devices_by_mac.get(mac)
                if dev and name and not dev.hostname:
                    dev.hostname = name

        self._executor.submit(_worker)

    def refresh(self, active_packet_ips: Optional[Dict[str, float]] = None) -> Tuple[HotspotInfo, List[DiscoveredDevice]]:
        """Refresh hotspot status and neighbor table; return (HotspotInfo, device list)."""
        now = time.time()
        active_packet_ips = active_packet_ips or {}
        candidates = self._interface_provider()
        scope_ip = self._scope_ip_provider()
        hotspot = detect_hotspot_interface(candidates=candidates, ics_scope_ip=scope_ip)
        neighbors = self._neighbor_provider() if hotspot.active else []

        with self._lock:
            self._hotspot = hotspot
            if not hotspot.active:
                for dev in self._devices_by_mac.values():
                    dev.online = False
                return hotspot, list(self._devices_by_mac.values())

            subnet = ipaddress.IPv4Network(hotspot.subnet_cidr, strict=False)
            gateway = hotspot.gateway_ip
            seen_macs_now: set[str] = set()
            new_ip_to_mac: Dict[str, str] = {}

            for n in neighbors:
                if hotspot.interface_index and n.interface_index and n.interface_index != hotspot.interface_index:
                    continue
                try:
                    ip_obj = ipaddress.IPv4Address(n.ip)
                except ipaddress.AddressValueError:
                    continue
                if ip_obj not in subnet:
                    continue
                if n.ip == gateway or ip_obj == subnet.broadcast_address or ip_obj.is_multicast:
                    continue
                if n.entry_type == MIB_IPNET_TYPE_INVALID:
                    continue

                mac = n.mac
                seen_macs_now.add(mac)
                new_ip_to_mac[n.ip] = mac

                pkt_ts = active_packet_ips.get(n.ip, 0.0)
                is_reachable = (n.entry_type == MIB_IPNET_TYPE_DYNAMIC) or (
                    (now - pkt_ts) <= self._offline_timeout_sec
                )

                existing = self._devices_by_mac.get(mac)
                if existing is None:
                    cached_host = self._hostname_cache.get(n.ip, ("", 0.0))[0]
                    existing = DiscoveredDevice(
                        mac=mac,
                        ip=n.ip,
                        hostname=cached_host,
                        online=is_reachable,
                        last_seen=max(now, pkt_ts) if is_reachable else now,
                        interface_index=hotspot.interface_index or n.interface_index,
                        first_seen=now,
                    )
                    self._devices_by_mac[mac] = existing
                else:
                    if existing.ip != n.ip:
                        if existing.ip and existing.ip not in existing.previous_ips:
                            existing.previous_ips.append(existing.ip)
                        existing.ip = n.ip
                    existing.online = is_reachable
                    if is_reachable:
                        existing.last_seen = max(existing.last_seen, now, pkt_ts)
                    existing.interface_index = hotspot.interface_index or n.interface_index

                if not existing.hostname:
                    self._schedule_hostname_lookup(n.ip, mac)

            # Update offline status for devices not currently reachable in ARP
            for mac, dev in self._devices_by_mac.items():
                if mac not in seen_macs_now:
                    pkt_ts = active_packet_ips.get(dev.ip, 0.0)
                    if (now - max(dev.last_seen, pkt_ts)) > self._offline_timeout_sec:
                        dev.online = False
                if dev.ip and mac not in seen_macs_now and dev.online:
                    new_ip_to_mac[dev.ip] = mac

            self._ip_to_mac = new_ip_to_mac
            return hotspot, list(self._devices_by_mac.values())

    def get_mac_for_ip(self, ip: str) -> Optional[str]:
        with self._lock:
            return self._ip_to_mac.get(ip)

    def get_ip_to_mac_map(self) -> Dict[str, str]:
        with self._lock:
            return dict(self._ip_to_mac)

    def get_hotspot_info(self) -> HotspotInfo:
        with self._lock:
            return self._hotspot

    def get_devices(self) -> List[DiscoveredDevice]:
        with self._lock:
            return list(self._devices_by_mac.values())

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False)
