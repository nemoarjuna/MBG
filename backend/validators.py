"""Input validation and sanitization helpers for MBG Hotspot Manager.

All user-supplied values (MAC, IP, domains, profile names, schedules) are
strictly validated here. External inputs are never interpolated into shell or
PowerShell command strings.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Tuple

_MAC_RE = re.compile(
    r"^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$|^[0-9A-Fa-f]{12}$"
)
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TIME_HHMM_RE = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")

VALID_CATEGORIES = {
    "media_sosial",
    "streaming",
    "judi",
    "dewasa",
    "custom",
    "doh",
}

VALID_DEVICE_STATUSES = {"pending", "approved", "rejected", "blocked"}
VALID_MAC_MODES = {"open", "allowlist"}


def normalize_mac(mac: str) -> str:
    """Validate and normalize a MAC address to uppercase colon-separated form."""
    if not isinstance(mac, str):
        raise ValueError("MAC address harus berupa string.")
    cleaned = mac.strip()
    if not _MAC_RE.match(cleaned):
        raise ValueError(
            "Format MAC address tidak valid. Gunakan format AA:BB:CC:DD:EE:FF atau AA-BB-CC-DD-EE-FF."
        )
    hex_only = re.sub(r"[:-]", "", cleaned).upper()
    if hex_only in {"000000000000", "FFFFFFFFFFFF"}:
        raise ValueError("MAC address nol atau broadcast tidak valid untuk perangkat.")
    return ":".join(hex_only[i : i + 2] for i in range(0, 12, 2))


def validate_ipv4(ip: str) -> str:
    """Validate an IPv4 address string and return canonical dotted-quad string."""
    if not isinstance(ip, str):
        raise ValueError("Alamat IP harus berupa string.")
    try:
        addr = ipaddress.IPv4Address(ip.strip())
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"Alamat IPv4 tidak valid: {ip}") from exc
    return str(addr)


def normalize_domain(domain: str) -> str:
    """Validate and normalize a domain name (supports optional leading wildcard '*.' )."""
    if not isinstance(domain, str):
        raise ValueError("Domain harus berupa string.")
    raw = domain.strip().lower().rstrip(".")
    # Strip scheme/path if user pasted a URL accidentally, only if clearly a host
    if raw.startswith(("http://", "https://")):
        raw = raw.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
    if not raw or len(raw) > 253:
        raise ValueError("Panjang domain tidak valid (1-253 karakter).")
    wildcard = False
    if raw.startswith("*."):
        wildcard = True
        raw = raw[2:]
    if not raw or ".." in raw or any(ch.isspace() for ch in raw):
        raise ValueError(f"Format domain tidak valid: {domain}")
    labels = raw.split(".")
    if len(labels) < 2:
        raise ValueError(f"Domain harus memiliki TLD (contoh: example.com): {domain}")
    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            raise ValueError(f"Label domain tidak valid '{label}' pada '{domain}'")
    return f"*.{raw}" if wildcard else raw


def validate_bandwidth_kbps(value: int | float | None) -> int | None:
    """Validate bandwidth limit in kbps (None/0 means Unlimited; max 10 Gbps)."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError("Nilai limit bandwidth tidak valid.")
    num = int(value)
    if num <= 0:
        return None
    if num < 8:
        raise ValueError("Limit bandwidth minimal 8 kbps (atau 0/null untuk Unlimited).")
    if num > 10_000_000:
        raise ValueError("Limit bandwidth melebihi batas maksimum (10.000.000 kbps).")
    return num


def validate_schedule_window(
    start_time: str | None, end_time: str | None, days: list[int] | None = None
) -> Tuple[str | None, str | None, list[int]]:
    """Validate HH:MM schedule window and weekday list (0=Senin..6=Minggu)."""
    if (start_time is None) != (end_time is None):
        raise ValueError("Jam mulai dan jam selesai jadwal harus diisi keduanya.")
    if start_time is not None and end_time is not None:
        s = start_time.strip()
        e = end_time.strip()
        if not _TIME_HHMM_RE.match(s) or not _TIME_HHMM_RE.match(e):
            raise ValueError("Format jam jadwal harus HH:MM (00:00 - 23:59).")
        start_time, end_time = s, e
    valid_days = [0, 1, 2, 3, 4, 5, 6]
    if days is not None:
        if not isinstance(days, list) or not all(isinstance(d, int) and 0 <= d <= 6 for d in days):
            raise ValueError("Daftar hari jadwal harus integer 0..6.")
        valid_days = sorted(set(days))
    return start_time, end_time, valid_days


def sanitize_text(text: str | None, max_len: int = 120) -> str:
    """Sanitize display text (name, owner, notes) by stripping control chars."""
    if not text:
        return ""
    cleaned = "".join(ch for ch in str(text) if ch >= " " and ch != "\x7f")
    return cleaned.strip()[:max_len]
