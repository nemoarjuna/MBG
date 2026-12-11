"""Privileged Packet Engine process for MBG Hotspot Manager.

Runs as Administrator (Windows Service or elevated shell). Coordinates:
- Stage 1: Hotspot auto-detection & ARP/neighbor discovery
- Stage 2: Per-device DL/UL traffic accounting
- Stage 3: Per-device token bucket bandwidth limiting
- Stage 4: DNS/SNI/QUIC/DoT/DoH content moderation
- Stage 5: MAC Allowlist/Open enforcement + fail-open kill switch + local IPC
"""

from __future__ import annotations

import ipaddress
import logging
import os
import signal
import sys
import threading
import time
from typing import Any, Dict, Optional

from backend.config import Settings
from backend.database import Database
from engine.content_filter import ContentFilter
from engine.hotspot import HotspotInfo, HotspotMonitor
from engine.ipc_server import IPCServer
from engine.mac_guard import MacGuard
from engine.packet_parser import (
    build_dns_block_ipv4_packet,
    build_tcp_rst_to_client,
    parse_ipv4_packet,
)
from engine.stats import TrafficStats
from engine.token_bucket import BandwidthLimiter
from engine.windivert_driver import WinDivertHandlePair, is_admin

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("mbg.engine")


class PacketPipeline:
    """Pure packet evaluation pipeline (shared by live WinDivert loop & integration tests)."""

    def __init__(
        self,
        hotspot_monitor: HotspotMonitor,
        stats: TrafficStats,
        limiter: BandwidthLimiter,
        content_filter: ContentFilter,
        mac_guard: MacGuard,
    ) -> None:
        self.hotspot_monitor = hotspot_monitor
        self.stats = stats
        self.limiter = limiter
        self.content_filter = content_filter
        self.mac_guard = mac_guard
        self.dns_block_mode = "nxdomain"

    def process_forwarded_packet(
        self,
        raw_bytes: bytes | bytearray | memoryview,
        hotspot: HotspotInfo,
        packet_obj: Any = None,
        interface: Any = None,
    ) -> Dict[str, Any]:
        """Evaluate a NETWORK_FORWARD packet and return action + optional reply bytes."""
        if not hotspot.active or not hotspot.subnet_cidr:
            return {"action": "allow", "reply": None}

        parsed = parse_ipv4_packet(raw_bytes)
        if parsed is None:
            return {"action": "allow", "reply": None}

        subnet = ipaddress.IPv4Network(hotspot.subnet_cidr, strict=False)
        src_in_subnet = ipaddress.IPv4Address(parsed.src_ip) in subnet and parsed.src_ip != hotspot.gateway_ip
        dst_in_subnet = ipaddress.IPv4Address(parsed.dst_ip) in subnet and parsed.dst_ip != hotspot.gateway_ip

        if not src_in_subnet and not dst_in_subnet:
            return {"action": "allow", "reply": None}

        client_ip = parsed.src_ip if src_in_subnet else parsed.dst_ip
        direction = "ul" if src_in_subnet else "dl"
        mac = self.hotspot_monitor.get_mac_for_ip(client_ip)
        if mac:
            self.stats.rekey_ip_to_mac(client_ip, mac)

        # Stage 5: MAC Registration check
        mac_allowed, mac_reason = self.mac_guard.is_allowed(mac)
        if not mac_allowed:
            self.stats.record_packet(client_ip, direction, parsed.total_len, mac=mac, dropped=True)
            return {"action": "drop", "reason": mac_reason, "reply": None}

        # Stage 4: Content moderation on client outbound packets
        if direction == "ul":
            dec = self.content_filter.evaluate_outbound_packet(parsed, raw_bytes, mac=mac or "")
            if dec.action == "dns_block":
                reply = build_dns_block_ipv4_packet(raw_bytes, parsed, mode=self.dns_block_mode)
                self.stats.record_packet(client_ip, direction, parsed.total_len, mac=mac, dropped=True)
                return {"action": "dns_block", "reason": dec.reason, "reply": reply, "interface": interface}
            if dec.action == "tls_rst":
                reply = build_tcp_rst_to_client(parsed)
                self.stats.record_packet(client_ip, direction, parsed.total_len, mac=mac, dropped=True)
                return {"action": "tls_rst", "reason": dec.reason, "reply": reply, "interface": interface}
            if dec.action == "drop":
                self.stats.record_packet(client_ip, direction, parsed.total_len, mac=mac, dropped=True)
                return {"action": "drop", "reason": dec.reason, "reply": None}

        # Stage 3: Token bucket bandwidth limit (keyed by MAC, fallback IP if unresolved)
        bucket_key = mac or f"IP:{client_ip}"
        bw_action = self.limiter.evaluate(bucket_key, direction, parsed.total_len, packet=packet_obj)
        if bw_action == "drop":
            self.stats.record_packet(client_ip, direction, parsed.total_len, mac=mac, dropped=True)
            return {"action": "drop", "reason": "bandwidth_limit", "reply": None}
        if bw_action == "delay":
            self.stats.record_packet(client_ip, direction, parsed.total_len, mac=mac, delayed=True)
            return {"action": "delay", "reason": "bandwidth_shaped", "reply": None}

        # Stage 2: Count forwarded bytes
        self.stats.record_packet(client_ip, direction, parsed.total_len, mac=mac)
        return {"action": "allow", "reply": None}

    def process_local_dns_packet(
        self,
        raw_bytes: bytes | bytearray | memoryview,
        interface: Any = None,
    ) -> Dict[str, Any]:
        """Evaluate DNS packet targeting local Windows ICS gateway (e.g. 192.168.137.1:53)."""
        parsed = parse_ipv4_packet(raw_bytes)
        if parsed is None:
            return {"action": "allow", "reply": None}
        mac = self.hotspot_monitor.get_mac_for_ip(parsed.src_ip)
        mac_allowed, mac_reason = self.mac_guard.is_allowed(mac)
        if not mac_allowed:
            return {"action": "drop", "reason": mac_reason, "reply": None}
        dec = self.content_filter.evaluate_outbound_packet(parsed, raw_bytes, mac=mac or "")
        if dec.action == "dns_block":
            reply = build_dns_block_ipv4_packet(raw_bytes, parsed, mode=self.dns_block_mode)
            return {"action": "dns_block", "reason": dec.reason, "reply": reply, "interface": interface}
        if dec.action == "drop":
            return {"action": "drop", "reason": dec.reason, "reply": None}
        return {"action": "allow", "reply": None}


class PacketEngineService:
    """Orchestrates WinDivert handles, background ARP refresh, SQLite sync, and IPC."""

    def __init__(self, settings: Optional[Settings] = None, dry_run: bool = False) -> None:
        self.settings = settings or Settings()
        self.dry_run = dry_run
        self.db = Database(self.settings.db_path)

        self.hotspot_monitor = HotspotMonitor()
        self.stats = TrafficStats()
        self.limiter = BandwidthLimiter()
        self.content_filter = ContentFilter()
        self.mac_guard = MacGuard()
        self.pipeline = PacketPipeline(
            self.hotspot_monitor, self.stats, self.limiter, self.content_filter, self.mac_guard
        )

        self._stop_event = threading.Event()
        self._engine_enabled = True
        self._windivert_active = False
        self._last_error = ""
        self._handles: Optional[WinDivertHandlePair] = None
        self._handles_lock = threading.Lock()
        self._ipc: Optional[IPCServer] = None
        self._last_snapshot: dict = {}

        self.load_state_from_db()

    def load_state_from_db(self) -> None:
        cfg = self.db.get_settings()
        self._engine_enabled = cfg.get("engine_enabled", "true") == "true"
        dl_def_raw = cfg.get("default_dl_limit_kbps", "5120")
        ul_def_raw = cfg.get("default_ul_limit_kbps", "2048")
        dl_def = int(dl_def_raw) if dl_def_raw not in ("", "none", "null") else None
        ul_def = int(ul_def_raw) if ul_def_raw not in ("", "none", "null") else None
        self.limiter.configure(
            mode=cfg.get("limiter_mode", "delay"),
            default_dl_kbps=dl_def,
            default_ul_kbps=ul_def,
            update_defaults=True,
        )
        devices = self.db.list_devices()
        self.limiter.sync_device_limits(
            {d["mac"]: (d["dl_limit_kbps"], d["ul_limit_kbps"]) for d in devices}
        )
        self.mac_guard.sync(
            mode=cfg.get("mac_mode", "open"),
            mac_statuses={d["mac"]: d["status"] for d in devices},
        )
        dns_action = cfg.get("dns_block_action", "nxdomain")
        self.pipeline.dns_block_mode = dns_action
        self.content_filter.sync_rules(
            rules=self.db.list_blocked_domains(),
            category_states=self.db.get_category_states(),
            block_quic=cfg.get("block_quic", "true") == "true",
            block_dot_doh=cfg.get("block_dot_doh", "true") == "true",
            dns_block_action=dns_action,
        )

    def _release_delayed_packet(self, pkt: Any) -> None:
        with self._handles_lock:
            if self._handles is not None and self._engine_enabled:
                self._handles.send_forward(pkt, recalculate_checksum=False)

    def handle_ipc_command(self, cmd: str, data: dict) -> dict:
        if cmd == "ping":
            return self.get_status()
        if cmd == "get_telemetry":
            return {
                "status": self.get_status(),
                "hotspot": self.hotspot_monitor.get_hotspot_info().to_dict(),
                "snapshot": self._last_snapshot,
                "blocked_events": self.content_filter.drain_events(),
            }
        if cmd == "sync_rules":
            self.load_state_from_db()
            return {"synced": True, "status": self.get_status()}
        if cmd == "set_kill_switch":
            enabled = bool(data.get("enabled", True))
            self._engine_enabled = enabled
            self.db.set_setting("engine_enabled", "true" if enabled else "false")
            if not enabled:
                self._close_windivert()
            return self.get_status()
        if cmd == "reset_all":
            self.db.reset_all_rules()
            self.limiter.reset_all()
            self.content_filter.reset_all()
            self.mac_guard.reset_all()
            self.load_state_from_db()
            return {"reset": True, "status": self.get_status()}
        raise ValueError(f"Unknown IPC command: {cmd}")

    def get_status(self) -> dict:
        return {
            "engine_running": not self._stop_event.is_set(),
            "engine_enabled": self._engine_enabled,
            "windivert_active": self._windivert_active,
            "is_admin": is_admin(),
            "dry_run": self.dry_run,
            "mac_mode": self.mac_guard.get_mode(),
            "last_error": self._last_error,
            "hotspot": self.hotspot_monitor.get_hotspot_info().to_dict(),
        }

    def _close_windivert(self) -> None:
        with self._handles_lock:
            if self._handles is not None:
                self._handles.close()
                self._handles = None
            self._windivert_active = False

    def _discovery_and_stats_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                active_ips = self.stats.get_active_packet_ips()
                hotspot, devices = self.hotspot_monitor.refresh(active_packet_ips=active_ips)
                for dev in devices:
                    self.db.upsert_discovered_device(
                        mac=dev.mac,
                        ip=dev.ip,
                        hostname=dev.hostname,
                        online=dev.online,
                        last_seen=dev.last_seen,
                    )
                snap = self.stats.sample_rates()
                self._last_snapshot = snap
                for delta in snap.get("deltas", []):
                    self.db.record_usage_delta(
                        delta["mac"], delta["delta_dl_bytes"], delta["delta_ul_bytes"]
                    )
                for ev in self.content_filter.drain_events():
                    dev_row = self.db.get_device(ev["mac"]) if ev["mac"] else None
                    self.db.add_blocked_log(
                        mac=ev["mac"],
                        ip=ev["ip"],
                        device_name=(dev_row or {}).get("name", ""),
                        domain=ev["domain"],
                        reason=ev["reason"],
                        ts=ev["ts"],
                    )
                # Keep MAC statuses & limits fresh
                all_devs = self.db.list_devices()
                cfg = self.db.get_settings()
                self.mac_guard.sync(
                    mode=cfg.get("mac_mode", "open"),
                    mac_statuses={d["mac"]: d["status"] for d in all_devs},
                )
            except Exception as exc:
                logger.exception("Discovery/stats loop error: %s", exc)
            self._stop_event.wait(1.0)

    def _local_dns_loop(self) -> None:
        while not self._stop_event.is_set():
            if not self._engine_enabled or not self._windivert_active or self._handles is None:
                self._stop_event.wait(0.25)
                continue
            try:
                pkt = self._handles.recv_local_dns(timeout=0.5)
                if pkt is None:
                    continue
                res = self.pipeline.process_local_dns_packet(pkt.raw, interface=pkt.interface)
                action = res["action"]
                if action == "allow":
                    self._handles.dns_handle.send(pkt, recalculate_checksum=False)
                elif action == "dns_block" and res.get("reply"):
                    self._handles.inject_outbound_reply(res["reply"], pkt.interface)
            except Exception as exc:
                if not self._stop_event.is_set() and self._engine_enabled:
                    logger.debug("Local DNS recv loop note: %s", exc)
                self._stop_event.wait(0.1)

    def _forward_loop(self) -> None:
        while not self._stop_event.is_set():
            hotspot = self.hotspot_monitor.get_hotspot_info()
            if self.dry_run or not self._engine_enabled or not hotspot.active:
                if self._windivert_active:
                    self._close_windivert()
                self._stop_event.wait(0.5)
                continue

            if not is_admin():
                self._last_error = "Packet engine memerlukan hak Administrator untuk membuka driver WinDivert."
                self._stop_event.wait(2.0)
                continue

            # Ensure WinDivert handles are opened for current hotspot subnet
            if self._handles is None or self._handles.subnet_cidr != hotspot.subnet_cidr:
                self._close_windivert()
                try:
                    pair = WinDivertHandlePair(hotspot.subnet_cidr, hotspot.gateway_ip)
                    pair.open()
                    with self._handles_lock:
                        self._handles = pair
                        self._windivert_active = True
                        self._last_error = ""
                except Exception as exc:
                    self._last_error = f"Gagal membuka WinDivert: {exc}"
                    logger.error(self._last_error)
                    self._close_windivert()
                    self._stop_event.wait(2.0)
                    continue

            try:
                pkt = self._handles.recv_forward(timeout=0.5)
                if pkt is None:
                    continue
                res = self.pipeline.process_forwarded_packet(
                    pkt.raw, hotspot, packet_obj=pkt, interface=pkt.interface
                )
                action = res["action"]
                if action == "allow":
                    self._handles.send_forward(pkt, recalculate_checksum=False)
                elif action in ("dns_block", "tls_rst") and res.get("reply"):
                    self._handles.inject_outbound_reply(res["reply"], pkt.interface)
                # 'delay' is handled by BandwidthLimiter release thread; 'drop' is simply not re-sent.
            except Exception as exc:
                if self._engine_enabled and not self._stop_event.is_set():
                    self._last_error = f"WinDivert loop error (fail-open): {exc}"
                    logger.error(self._last_error)
                    self._close_windivert()
                    self._stop_event.wait(0.5)

    def start(self) -> None:
        self.limiter.set_release_callback(self._release_delayed_packet)
        self.limiter.start()
        self._ipc = IPCServer(
            self.settings.ipc_host,
            self.settings.ipc_port,
            self.settings.ipc_secret,
            self.handle_ipc_command,
        )
        self._ipc.start()

        threads = [
            threading.Thread(target=self._discovery_and_stats_loop, name="mbg-discovery", daemon=True),
            threading.Thread(target=self._local_dns_loop, name="mbg-local-dns", daemon=True),
            threading.Thread(target=self._forward_loop, name="mbg-forward", daemon=True),
        ]
        for t in threads:
            t.start()
        logger.info("MBG Packet Engine started (dry_run=%s, admin=%s)", self.dry_run, is_admin())

        try:
            while not self._stop_event.is_set():
                self._stop_event.wait(0.5)
        finally:
            self.stop()

    def stop(self) -> None:
        """Fail-open shutdown: closes WinDivert handles immediately so OS resumes normal forwarding."""
        self._stop_event.set()
        self._close_windivert()
        self.limiter.stop()
        if self._ipc:
            self._ipc.stop()
        self.hotspot_monitor.shutdown()
        self.db.close()
        logger.info("MBG Packet Engine stopped cleanly (fail-open).")


def main() -> None:
    dry_run = "--dry-run" in sys.argv or os.environ.get("MBG_ENGINE_DRY_RUN") == "1"
    svc = PacketEngineService(dry_run=dry_run)

    def _sig_handler(signum, frame):
        svc.stop()

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)
    svc.start()


if __name__ == "__main__":
    main()
