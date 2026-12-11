"""Content moderation engine: DNS, TLS SNI, QUIC (UDP 443), DoT (853), and DoH blocking."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
import threading
import time
from typing import Deque, Dict, List, Optional, Set, Tuple

from backend.database import DEFAULT_DOH_DOMAINS, DEFAULT_DOH_IPS
from engine.packet_parser import (
    PROTO_TCP,
    PROTO_UDP,
    ParsedIPv4Packet,
    extract_tls_sni,
    is_quic_initial,
    parse_dns_query_domain,
)


@dataclass
class DomainRule:
    domain: str
    category: str = "custom"
    scope: str = "global"  # 'global' or 'device'
    target_mac: str = ""
    schedule_start: Optional[str] = None  # 'HH:MM'
    schedule_end: Optional[str] = None
    schedule_days: List[int] = field(default_factory=lambda: [0, 1, 2, 3, 4, 5, 6])
    enabled: bool = True

    def clean_pattern(self) -> str:
        d = self.domain.strip().lower().rstrip(".")
        return d[2:] if d.startswith("*.") else d


@dataclass
class FilterDecision:
    action: str  # 'allow', 'drop', 'dns_block', 'tls_rst'
    domain: str = ""
    reason: str = ""


def _is_schedule_active(rule: DomainRule, now_dt: Optional[datetime] = None) -> bool:
    if not rule.schedule_start or not rule.schedule_end:
        return True
    dt = now_dt or datetime.now()
    weekday = dt.weekday()
    if rule.schedule_days and weekday not in rule.schedule_days:
        return False
    cur_hm = dt.strftime("%H:%M")
    start = rule.schedule_start
    end = rule.schedule_end
    if start <= end:
        return start <= cur_hm <= end
    # Overnight window (e.g. 22:00 -> 06:00)
    return cur_hm >= start or cur_hm <= end


def domain_matches(queried: str, pattern: str) -> bool:
    """Match queried hostname against exact or subdomain-suffix pattern."""
    q = queried.strip().lower().rstrip(".")
    p = pattern.strip().lower().rstrip(".")
    if p.startswith("*."):
        p = p[2:]
    if not q or not p:
        return False
    return q == p or q.endswith("." + p)


class ContentFilter:
    """Thread-safe content filter evaluating DNS, TLS SNI, QUIC, DoT, and DoH."""

    def __init__(self, max_event_log: int = 1000) -> None:
        self._lock = threading.RLock()
        self._rules: List[DomainRule] = []
        self._category_states: Dict[str, bool] = {}
        self._block_quic: bool = True
        self._block_dot_doh: bool = True
        self._dns_block_action: str = "nxdomain"  # 'nxdomain', 'zero_ip', 'drop'
        self._doh_ips: Set[str] = set(DEFAULT_DOH_IPS)
        self._doh_domains: Set[str] = set(DEFAULT_DOH_DOMAINS)
        self._events: Deque[dict] = deque(maxlen=max_event_log)
        self._last_logged: Dict[Tuple[str, str, str], float] = {}

    def sync_rules(
        self,
        rules: List[dict],
        category_states: Dict[str, bool],
        block_quic: bool = True,
        block_dot_doh: bool = True,
        dns_block_action: str = "nxdomain",
    ) -> None:
        parsed_rules: List[DomainRule] = []
        for r in rules:
            if not r.get("enabled", True):
                continue
            parsed_rules.append(
                DomainRule(
                    domain=r["domain"],
                    category=r.get("category", "custom"),
                    scope=r.get("scope", "global"),
                    target_mac=r.get("target_mac", ""),
                    schedule_start=r.get("schedule_start"),
                    schedule_end=r.get("schedule_end"),
                    schedule_days=list(r.get("schedule_days") or [0, 1, 2, 3, 4, 5, 6]),
                    enabled=True,
                )
            )
        with self._lock:
            self._rules = parsed_rules
            self._category_states = dict(category_states)
            self._block_quic = bool(block_quic)
            self._block_dot_doh = bool(block_dot_doh)
            self._dns_block_action = (
                dns_block_action if dns_block_action in ("nxdomain", "zero_ip", "drop") else "nxdomain"
            )

    def reset_all(self) -> None:
        with self._lock:
            self._rules.clear()
            self._category_states = {k: False for k in self._category_states}

    def match_domain(
        self, domain: str, mac: str = "", now_dt: Optional[datetime] = None
    ) -> Optional[Tuple[str, str]]:
        """Return (matched_rule_domain, reason) if blocked, else None."""
        q = domain.strip().lower().rstrip(".")
        if not q:
            return None
        with self._lock:
            if self._block_dot_doh:
                for doh_dom in self._doh_domains:
                    if domain_matches(q, doh_dom):
                        return doh_dom, "doh_domain"

            for rule in self._rules:
                if not rule.enabled:
                    continue
                if rule.category != "custom" and not self._category_states.get(rule.category, False):
                    continue
                if rule.scope == "device" and rule.target_mac != mac:
                    continue
                if not _is_schedule_active(rule, now_dt=now_dt):
                    continue
                if domain_matches(q, rule.domain):
                    return rule.domain, f"category:{rule.category}"
        return None

    def _record_event(self, mac: str, ip: str, domain: str, reason: str) -> None:
        now = time.time()
        dedup_key = (mac or ip, domain, reason)
        last = self._last_logged.get(dedup_key, 0.0)
        # Deduplicate repeated browser retries within 3 seconds
        if (now - last) < 3.0:
            return
        self._last_logged[dedup_key] = now
        self._events.append(
            {
                "ts": now,
                "mac": mac,
                "ip": ip,
                "domain": domain,
                "reason": reason,
            }
        )

    def drain_events(self) -> List[dict]:
        with self._lock:
            items = list(self._events)
            self._events.clear()
            return items

    def evaluate_outbound_packet(
        self,
        parsed: ParsedIPv4Packet,
        raw_packet: bytes | bytearray | memoryview,
        mac: str = "",
        now_dt: Optional[datetime] = None,
    ) -> FilterDecision:
        """Inspect a client->internet (or client->gateway DNS) packet."""
        payload = memoryview(raw_packet)[parsed.payload_offset : parsed.total_len]

        with self._lock:
            block_quic = self._block_quic
            block_dot_doh = self._block_dot_doh
            dns_action = self._dns_block_action
            doh_ips = self._doh_ips

        # 1. DNS-over-TLS (port 853) & Public DoH IP endpoints (port 443)
        if block_dot_doh:
            if parsed.dst_port == 853 and parsed.protocol in (PROTO_TCP, PROTO_UDP):
                self._record_event(mac, parsed.src_ip, f"{parsed.dst_ip}:853", "dot_853")
                return FilterDecision(action="drop", domain=f"{parsed.dst_ip}:853", reason="dot_853")
            if parsed.dst_port == 443 and parsed.dst_ip in doh_ips:
                self._record_event(mac, parsed.src_ip, parsed.dst_ip, "doh_ip")
                action = "tls_rst" if parsed.protocol == PROTO_TCP else "drop"
                return FilterDecision(action=action, domain=parsed.dst_ip, reason="doh_ip")

        # 2. DNS Interception (UDP/TCP 53)
        if parsed.dst_port == 53 and parsed.protocol in (PROTO_UDP, PROTO_TCP):
            dns_payload = payload[2:] if parsed.protocol == PROTO_TCP and len(payload) > 2 else payload
            qname = parse_dns_query_domain(dns_payload)
            if qname:
                hit = self.match_domain(qname, mac=mac, now_dt=now_dt)
                if hit:
                    _, reason = hit
                    self._record_event(mac, parsed.src_ip, qname, f"dns:{reason}")
                    if parsed.protocol == PROTO_UDP and dns_action in ("nxdomain", "zero_ip"):
                        return FilterDecision(action="dns_block", domain=qname, reason=f"dns:{reason}")
                    return FilterDecision(action="drop", domain=qname, reason=f"dns:{reason}")
            return FilterDecision(action="allow")

        # 3. Block QUIC (UDP 443) so browsers fallback to TCP/TLS where SNI is visible
        if block_quic and is_quic_initial(parsed, payload):
            return FilterDecision(action="drop", domain=parsed.dst_ip, reason="quic_fallback")

        # 4. TLS SNI Inspection (TCP 443)
        if parsed.protocol == PROTO_TCP and parsed.dst_port == 443 and len(payload) > 40:
            sni = extract_tls_sni(payload)
            if sni:
                hit = self.match_domain(sni, mac=mac, now_dt=now_dt)
                if hit:
                    _, reason = hit
                    self._record_event(mac, parsed.src_ip, sni, f"sni:{reason}")
                    return FilterDecision(action="tls_rst", domain=sni, reason=f"sni:{reason}")

        return FilterDecision(action="allow")
