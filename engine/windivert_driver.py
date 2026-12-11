"""WinDivert 2.x driver wrapper (NETWORK_FORWARD + local ICS DNS NETWORK layer) with fail-open."""

from __future__ import annotations

import ctypes
import logging
import os
import threading
from typing import Optional, Tuple

import pydivert
from pydivert.consts import Direction, Flag, Layer

logger = logging.getLogger("mbg.windivert")


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def build_forward_filter(subnet_cidr: str, gateway_ip: str) -> str:
    """Build WinDivert NETWORK_FORWARD filter matching hotspot client traffic."""
    import ipaddress

    net = ipaddress.IPv4Network(subnet_cidr, strict=False)
    first_ip = str(net.network_address + 1)
    last_ip = str(net.broadcast_address - 1)
    return (
        f"ip and ((ip.SrcAddr >= {first_ip} and ip.SrcAddr <= {last_ip} and ip.SrcAddr != {gateway_ip}) "
        f"or (ip.DstAddr >= {first_ip} and ip.DstAddr <= {last_ip} and ip.DstAddr != {gateway_ip}))"
    )


def build_local_dns_filter(subnet_cidr: str, gateway_ip: str) -> str:
    """Build WinDivert NETWORK inbound filter for client DNS queries hitting Windows ICS DNS proxy."""
    import ipaddress

    net = ipaddress.IPv4Network(subnet_cidr, strict=False)
    first_ip = str(net.network_address + 1)
    last_ip = str(net.broadcast_address - 1)
    return (
        f"inbound and ip and ip.DstAddr == {gateway_ip} and "
        f"ip.SrcAddr >= {first_ip} and ip.SrcAddr <= {last_ip} and "
        f"(udp.DstPort == 53 or tcp.DstPort == 53)"
    )


class WinDivertHandlePair:
    """Manages NETWORK_FORWARD + NETWORK (ICS DNS + injection) handles with guaranteed fail-open close."""

    def __init__(self, subnet_cidr: str, gateway_ip: str) -> None:
        self.subnet_cidr = subnet_cidr
        self.gateway_ip = gateway_ip
        self.forward_handle: Optional[pydivert.WinDivert] = None
        self.dns_handle: Optional[pydivert.WinDivert] = None
        self._send_lock = threading.Lock()

    def open(self) -> None:
        fwd_filter = build_forward_filter(self.subnet_cidr, self.gateway_ip)
        dns_filter = build_local_dns_filter(self.subnet_cidr, self.gateway_ip)
        logger.info("Opening WinDivert NETWORK_FORWARD filter: %s", fwd_filter)
        self.forward_handle = pydivert.WinDivert(
            filter=fwd_filter,
            layer=Layer.NETWORK_FORWARD,
            priority=0,
            flags=Flag.DEFAULT,
        )
        self.forward_handle.open()

        try:
            logger.info("Opening WinDivert NETWORK local ICS DNS filter: %s", dns_filter)
            self.dns_handle = pydivert.WinDivert(
                filter=dns_filter,
                layer=Layer.NETWORK,
                priority=0,
                flags=Flag.DEFAULT,
            )
            self.dns_handle.open()
        except Exception:
            self.close()
            raise

    def recv_forward(self, timeout: float = 0.5) -> Optional[pydivert.Packet]:
        if self.forward_handle is None:
            return None
        return self.forward_handle.recv(timeout=timeout)

    def recv_local_dns(self, timeout: float = 0.5) -> Optional[pydivert.Packet]:
        if self.dns_handle is None:
            return None
        return self.dns_handle.recv(timeout=timeout)

    def send_forward(self, packet: pydivert.Packet, recalculate_checksum: bool = False) -> None:
        if self.forward_handle is None:
            return
        with self._send_lock:
            self.forward_handle.send(packet, recalculate_checksum=recalculate_checksum)

    def inject_outbound_reply(
        self, raw_bytes: bytes, interface: Tuple[int, int] | int | None
    ) -> None:
        """Inject a crafted DNS reply or TCP RST outbound toward the hotspot client."""
        if self.dns_handle is None:
            return
        pkt = pydivert.Packet(
            raw=raw_bytes,
            interface=interface,
            direction=Direction.OUTBOUND,
            layer=Layer.NETWORK,
        )
        with self._send_lock:
            self.dns_handle.send(pkt, recalculate_checksum=True)

    def close(self) -> None:
        for attr in ("forward_handle", "dns_handle"):
            h = getattr(self, attr, None)
            if h is not None:
                try:
                    h.close()
                except Exception:
                    pass
                setattr(self, attr, None)
