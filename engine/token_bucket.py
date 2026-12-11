"""Per-device Download/Upload Token Bucket rate limiter with bounded delay queue.

Supports two enforcement strategies:
- 'delay' (default): traffic shaper with a bounded queue (max_queue_packets,
  max_delay_sec). Micro-bursts are smoothed by delaying packets in a dedicated
  release thread (never blocking WinDivert recv()), and excess bursts beyond
  the queue cap are tail-dropped to trigger TCP congestion control cleanly.
- 'drop': strict token-bucket policer that drops packets immediately when the
  bucket lacks tokens.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import heapq
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple


@dataclass
class TokenBucket:
    rate_bps: float  # bytes per second
    burst_bytes: float
    tokens: float
    last_refill: float

    @classmethod
    def from_kbps(cls, kbps: int, now: Optional[float] = None) -> "TokenBucket":
        rate_bps = (kbps * 1000.0) / 8.0
        # 200ms burst window, minimum 16 KB (~11 MTU packets) for smooth TCP start
        burst_bytes = max(16384.0, rate_bps * 0.20)
        ts = now if now is not None else time.monotonic()
        # Start with 1 packet-worth / half burst so initial ramp doesn't overshoot long tests
        return cls(rate_bps=rate_bps, burst_bytes=burst_bytes, tokens=min(burst_bytes, 16384.0), last_refill=ts)

    def refill(self, now: float) -> None:
        if now > self.last_refill:
            elapsed = now - self.last_refill
            self.tokens = min(self.burst_bytes, self.tokens + elapsed * self.rate_bps)
            self.last_refill = now

    def try_consume(self, nbytes: int, now: float) -> Tuple[bool, float]:
        """Try to consume `nbytes`. Returns (allowed_now, wait_seconds_needed)."""
        self.refill(now)
        if self.tokens >= nbytes:
            self.tokens -= nbytes
            return True, 0.0
        deficit = nbytes - self.tokens
        wait_sec = deficit / self.rate_bps
        return False, wait_sec

    def reserve_for_delay(self, nbytes: int, now: float) -> Tuple[bool, float]:
        """Reserve tokens in advance for delayed release; returns (accepted, release_at)."""
        self.refill(now)
        # How far into the future the bucket is already committed
        if self.tokens >= nbytes:
            self.tokens -= nbytes
            return True, now
        deficit = nbytes - self.tokens
        wait_sec = deficit / self.rate_bps
        return True, now + wait_sec

    def commit_delayed(self, nbytes: int) -> None:
        self.tokens -= nbytes


@dataclass
class DeviceLimitConfig:
    mac: str
    dl_limit_kbps: Optional[int] = None
    ul_limit_kbps: Optional[int] = None


@dataclass(order=True)
class QueuedPacket:
    release_at: float
    seq: int
    packet: Any = field(compare=False)
    mac: str = field(compare=False)
    direction: str = field(compare=False)
    byte_len: int = field(compare=False)


class BandwidthLimiter:
    """Thread-safe per-MAC Download & Upload token bucket manager."""

    def __init__(
        self,
        mode: str = "delay",
        max_queue_packets_per_dir: int = 64,
        max_delay_sec: float = 0.15,
        default_dl_kbps: Optional[int] = None,
        default_ul_kbps: Optional[int] = None,
        release_callback: Optional[Callable[[Any], None]] = None,
    ) -> None:
        self._lock = threading.Lock()
        self._mode = mode if mode in ("delay", "drop") else "delay"
        self._max_queue_packets = max_queue_packets_per_dir
        self._max_delay_sec = max_delay_sec
        self._default_dl_kbps = default_dl_kbps
        self._default_ul_kbps = default_ul_kbps
        self._release_callback = release_callback

        self._configs: Dict[str, DeviceLimitConfig] = {}
        self._buckets: Dict[Tuple[str, str], TokenBucket] = {}
        self._pending_counts: Dict[Tuple[str, str], int] = {}

        self._heap: List[QueuedPacket] = []
        self._seq = 0
        self._cv = threading.Condition(self._lock)
        self._stop = False
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop = False
            self._thread = threading.Thread(
                target=self._release_loop, name="mbg-shaper", daemon=True
            )
            self._thread.start()

    def stop(self) -> None:
        with self._cv:
            self._stop = True
            self._heap.clear()
            self._pending_counts.clear()
            self._cv.notify_all()
        if self._thread is not None:
            self._thread.join(timeout=1.5)
            self._thread = None

    def set_release_callback(self, cb: Callable[[Any], None]) -> None:
        with self._lock:
            self._release_callback = cb

    def configure(
        self,
        mode: Optional[str] = None,
        default_dl_kbps: Optional[int] = None,
        default_ul_kbps: Optional[int] = None,
        update_defaults: bool = False,
    ) -> None:
        with self._lock:
            if mode in ("delay", "drop"):
                self._mode = mode
            if update_defaults:
                self._default_dl_kbps = default_dl_kbps
                self._default_ul_kbps = default_ul_kbps

    def set_device_limit(
        self, mac: str, dl_limit_kbps: Optional[int], ul_limit_kbps: Optional[int], now: Optional[float] = None
    ) -> None:
        with self._lock:
            self._configs[mac] = DeviceLimitConfig(
                mac=mac, dl_limit_kbps=dl_limit_kbps, ul_limit_kbps=ul_limit_kbps
            )
            for direction, kbps in (("dl", dl_limit_kbps), ("ul", ul_limit_kbps)):
                key = (mac, direction)
                if kbps is None or kbps <= 0:
                    self._buckets.pop(key, None)
                else:
                    existing = self._buckets.get(key)
                    new_rate = (kbps * 1000.0) / 8.0
                    if existing is None or abs(existing.rate_bps - new_rate) > 1.0:
                        self._buckets[key] = TokenBucket.from_kbps(kbps, now=now)

    def sync_device_limits(self, configs: Dict[str, Tuple[Optional[int], Optional[int]]]) -> None:
        with self._lock:
            now = time.monotonic()
            for mac, (dl, ul) in configs.items():
                self._configs[mac] = DeviceLimitConfig(mac=mac, dl_limit_kbps=dl, ul_limit_kbps=ul)
                for direction, kbps in (("dl", dl), ("ul", ul)):
                    key = (mac, direction)
                    if kbps is None or kbps <= 0:
                        self._buckets.pop(key, None)
                    else:
                        new_rate = (kbps * 1000.0) / 8.0
                        existing = self._buckets.get(key)
                        if existing is None or abs(existing.rate_bps - new_rate) > 1.0:
                            self._buckets[key] = TokenBucket.from_kbps(kbps, now=now)

    def reset_all(self) -> None:
        with self._cv:
            self._configs.clear()
            self._buckets.clear()
            self._default_dl_kbps = None
            self._default_ul_kbps = None
            self._heap.clear()
            self._pending_counts.clear()
            self._cv.notify_all()

    def _get_or_init_bucket(self, mac: str, direction: str, now: float) -> Optional[TokenBucket]:
        key = (mac, direction)
        bucket = self._buckets.get(key)
        if bucket is not None:
            return bucket
        cfg = self._configs.get(mac)
        if cfg is not None:
            kbps = cfg.dl_limit_kbps if direction == "dl" else cfg.ul_limit_kbps
        else:
            kbps = self._default_dl_kbps if direction == "dl" else self._default_ul_kbps
        if kbps is None or kbps <= 0:
            return None
        bucket = TokenBucket.from_kbps(kbps, now=now)
        self._buckets[key] = bucket
        return bucket

    def evaluate(
        self,
        mac: str,
        direction: str,
        byte_len: int,
        packet: Any = None,
        now: Optional[float] = None,
    ) -> str:
        """Evaluate packet against device's token bucket.

        Returns one of:
        - 'allow': forward immediately
        - 'delay': packet queued for delayed release (do not forward now)
        - 'drop': drop packet immediately
        """
        ts = now if now is not None else time.monotonic()
        with self._cv:
            bucket = self._get_or_init_bucket(mac, direction, ts)
            if bucket is None:
                return "allow"

            allowed, wait_sec = bucket.try_consume(byte_len, ts)
            if allowed:
                return "allow"

            if self._mode == "drop":
                return "drop"

            key = (mac, direction)
            pending = self._pending_counts.get(key, 0)
            if pending >= self._max_queue_packets or wait_sec > self._max_delay_sec:
                return "drop"

            # Reserve deficit tokens so queued packets serialize evenly
            bucket.commit_delayed(byte_len)
            release_at = ts + wait_sec
            self._seq += 1
            heapq.heappush(
                self._heap,
                QueuedPacket(
                    release_at=release_at,
                    seq=self._seq,
                    packet=packet,
                    mac=mac,
                    direction=direction,
                    byte_len=byte_len,
                ),
            )
            self._pending_counts[key] = pending + 1
            self._cv.notify()
            return "delay"

    def _release_loop(self) -> None:
        while True:
            to_send: List[Any] = []
            with self._cv:
                while not self._stop and not self._heap:
                    self._cv.wait(timeout=0.5)
                if self._stop:
                    return

                now = time.monotonic()
                while self._heap and self._heap[0].release_at <= now:
                    item = heapq.heappop(self._heap)
                    key = (item.mac, item.direction)
                    cur = self._pending_counts.get(key, 0)
                    if cur > 1:
                        self._pending_counts[key] = cur - 1
                    else:
                        self._pending_counts.pop(key, None)
                    if item.packet is not None:
                        to_send.append(item.packet)

                if not to_send and self._heap:
                    wait_for = min(0.05, max(0.001, self._heap[0].release_at - now))
                    self._cv.wait(timeout=wait_for)
                    continue
                cb = self._release_callback

            if cb is not None:
                for pkt in to_send:
                    try:
                        cb(pkt)
                    except Exception:
                        pass
