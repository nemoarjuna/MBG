"""Thread-safe real-time traffic & bandwidth statistics per MAC address."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import threading
import time
from typing import Deque, Dict, List, Optional


@dataclass
class DeviceTrafficCounter:
    mac: str
    last_ip: str = ""
    total_dl_bytes: int = 0
    total_ul_bytes: int = 0
    _prev_dl_bytes: int = 0
    _prev_ul_bytes: int = 0
    dl_bps: float = 0.0
    ul_bps: float = 0.0
    last_seen: float = field(default_factory=time.time)
    dropped_bytes: int = 0
    delayed_packets: int = 0


class TrafficStats:
    """Tracks per-device and aggregate download/upload rates and byte deltas."""

    def __init__(self, history_points: int = 60) -> None:
        self._lock = threading.Lock()
        self._counters: Dict[str, DeviceTrafficCounter] = {}
        self._ip_last_packet: Dict[str, float] = {}
        self._last_tick: float = time.monotonic()
        self._series: Deque[dict] = deque(maxlen=history_points)

    def record_packet(
        self,
        ip: str,
        direction: str,
        byte_len: int,
        mac: Optional[str],
        dropped: bool = False,
        delayed: bool = False,
    ) -> None:
        """Record packet bytes for a hotspot client (`direction` is 'dl' or 'ul')."""
        now = time.time()
        key = mac if mac else f"IP:{ip}"
        with self._lock:
            self._ip_last_packet[ip] = now
            counter = self._counters.get(key)
            if counter is None:
                counter = DeviceTrafficCounter(mac=key, last_ip=ip, last_seen=now)
                self._counters[key] = counter
            else:
                counter.last_ip = ip
                counter.last_seen = now

            if dropped:
                counter.dropped_bytes += byte_len
                return
            if delayed:
                counter.delayed_packets += 1

            if direction == "dl":
                counter.total_dl_bytes += byte_len
            else:
                counter.total_ul_bytes += byte_len

    def rekey_ip_to_mac(self, ip: str, mac: str) -> None:
        """Merge temporary `IP:<ip>` stats into real MAC entry once ARP resolves."""
        temp_key = f"IP:{ip}"
        with self._lock:
            temp = self._counters.pop(temp_key, None)
            if temp is None:
                return
            real = self._counters.get(mac)
            if real is None:
                temp.mac = mac
                self._counters[mac] = temp
            else:
                real.total_dl_bytes += temp.total_dl_bytes
                real.total_ul_bytes += temp.total_ul_bytes
                real.dropped_bytes += temp.dropped_bytes
                real.delayed_packets += temp.delayed_packets
                real.last_seen = max(real.last_seen, temp.last_seen)
                real.last_ip = ip

    def sample_rates(self, now_monotonic: Optional[float] = None) -> dict:
        """Compute instantaneous bit/s rates since last sample and return snapshot + deltas."""
        now_m = now_monotonic if now_monotonic is not None else time.monotonic()
        wall_now = time.time()
        with self._lock:
            dt = max(0.1, now_m - self._last_tick)
            self._last_tick = now_m

            total_dl_bps = 0.0
            total_ul_bps = 0.0
            per_device: Dict[str, dict] = {}
            deltas: List[dict] = []

            for key, c in self._counters.items():
                delta_dl = max(0, c.total_dl_bytes - c._prev_dl_bytes)
                delta_ul = max(0, c.total_ul_bytes - c._prev_ul_bytes)
                c._prev_dl_bytes = c.total_dl_bytes
                c._prev_ul_bytes = c.total_ul_bytes

                c.dl_bps = (delta_dl * 8.0) / dt
                c.ul_bps = (delta_ul * 8.0) / dt
                total_dl_bps += c.dl_bps
                total_ul_bps += c.ul_bps

                per_device[key] = {
                    "mac": key,
                    "ip": c.last_ip,
                    "dl_bps": round(c.dl_bps, 2),
                    "ul_bps": round(c.ul_bps, 2),
                    "dl_kbps": round(c.dl_bps / 1000.0, 2),
                    "ul_kbps": round(c.ul_bps / 1000.0, 2),
                    "total_dl_bytes": c.total_dl_bytes,
                    "total_ul_bytes": c.total_ul_bytes,
                    "dropped_bytes": c.dropped_bytes,
                    "delayed_packets": c.delayed_packets,
                    "last_seen": c.last_seen,
                }
                if (delta_dl > 0 or delta_ul > 0) and not key.startswith("IP:"):
                    deltas.append(
                        {
                            "mac": key,
                            "delta_dl_bytes": delta_dl,
                            "delta_ul_bytes": delta_ul,
                        }
                    )

            point = {
                "ts": wall_now,
                "total_dl_bps": round(total_dl_bps, 2),
                "total_ul_bps": round(total_ul_bps, 2),
                "total_dl_kbps": round(total_dl_bps / 1000.0, 2),
                "total_ul_kbps": round(total_ul_bps / 1000.0, 2),
                "devices": {
                    k: {"dl_kbps": v["dl_kbps"], "ul_kbps": v["ul_kbps"]}
                    for k, v in per_device.items()
                },
            }
            self._series.append(point)
            return {
                "timestamp": wall_now,
                "interval_sec": round(dt, 3),
                "total_dl_bps": round(total_dl_bps, 2),
                "total_ul_bps": round(total_ul_bps, 2),
                "total_dl_kbps": round(total_dl_bps / 1000.0, 2),
                "total_ul_kbps": round(total_ul_bps / 1000.0, 2),
                "devices": per_device,
                "deltas": deltas,
                "series": list(self._series),
            }

    def get_active_packet_ips(self) -> Dict[str, float]:
        with self._lock:
            return dict(self._ip_last_packet)

    def reset(self) -> None:
        with self._lock:
            self._counters.clear()
            self._series.clear()
