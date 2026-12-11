"""SQLite persistence layer for MBG Hotspot Manager."""

from __future__ import annotations

from datetime import datetime, timedelta
import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional


DEFAULT_PRESETS = [
    ("hemat", "Hemat", 1024, 512, "Cocok untuk browsing & chat (1 Mbps DL / 512 kbps UL)"),
    ("normal", "Normal", 5120, 2048, "Seimbang untuk kerja & video HD (5 Mbps DL / 2 Mbps UL)"),
    ("unlimited", "Unlimited", None, None, "Tanpa batas kecepatan"),
]

DEFAULT_CATEGORIES: Dict[str, List[str]] = {
    "media_sosial": [
        "facebook.com",
        "*.facebook.com",
        "instagram.com",
        "*.instagram.com",
        "tiktok.com",
        "*.tiktok.com",
        "x.com",
        "*.x.com",
        "twitter.com",
        "*.twitter.com",
    ],
    "streaming": [
        "youtube.com",
        "*.youtube.com",
        "netflix.com",
        "*.netflix.com",
        "twitch.tv",
        "*.twitch.tv",
        "vidio.com",
        "*.vidio.com",
    ],
    "judi": [
        "slot88.example",
        "*.slot88.example",
        "judionline.example",
        "*.judionline.example",
    ],
    "dewasa": [
        "pornhub.com",
        "*.pornhub.com",
        "xvideos.com",
        "*.xvideos.com",
        "xnxx.com",
        "*.xnxx.com",
    ],
}

DEFAULT_DOH_DOMAINS = [
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "1dot1dot1dot1.cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "dns.quad9.net",
    "dns.adguard-dns.com",
    "doh.opendns.com",
    "dns.nextdns.io",
]

DEFAULT_DOH_IPS = [
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "149.112.112.112",
    "94.140.14.14",
    "94.140.15.15",
    "208.67.222.222",
    "208.67.220.220",
]


class Database:
    """Thread-safe SQLite repository with WAL concurrency."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS admin_users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS bandwidth_presets (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    dl_limit_kbps INTEGER,
                    ul_limit_kbps INTEGER,
                    description TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS devices (
                    mac TEXT PRIMARY KEY,
                    name TEXT DEFAULT '',
                    owner TEXT DEFAULT '',
                    notes TEXT DEFAULT '',
                    last_ip TEXT DEFAULT '',
                    hostname TEXT DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'pending',
                    online INTEGER NOT NULL DEFAULT 0,
                    profile_id TEXT DEFAULT 'normal',
                    dl_limit_kbps INTEGER,
                    ul_limit_kbps INTEGER,
                    total_dl_bytes INTEGER NOT NULL DEFAULT 0,
                    total_ul_bytes INTEGER NOT NULL DEFAULT 0,
                    first_seen REAL NOT NULL,
                    last_seen REAL NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS usage_history (
                    mac TEXT NOT NULL,
                    bucket_date TEXT NOT NULL,
                    bucket_hour INTEGER NOT NULL,
                    dl_bytes INTEGER NOT NULL DEFAULT 0,
                    ul_bytes INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (mac, bucket_date, bucket_hour)
                );

                CREATE TABLE IF NOT EXISTS blocked_domains (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT NOT NULL,
                    category TEXT NOT NULL DEFAULT 'custom',
                    scope TEXT NOT NULL DEFAULT 'global',
                    target_mac TEXT DEFAULT '',
                    schedule_start TEXT,
                    schedule_end TEXT,
                    schedule_days TEXT DEFAULT '[0,1,2,3,4,5,6]',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL,
                    UNIQUE(domain, scope, target_mac)
                );

                CREATE TABLE IF NOT EXISTS category_states (
                    category TEXT PRIMARY KEY,
                    enabled INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS blocked_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    mac TEXT DEFAULT '',
                    ip TEXT DEFAULT '',
                    device_name TEXT DEFAULT '',
                    domain TEXT NOT NULL,
                    reason TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    username TEXT NOT NULL,
                    action TEXT NOT NULL,
                    details TEXT DEFAULT '',
                    client_ip TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            now = time.time()
            for pid, pname, dl, ul, desc in DEFAULT_PRESETS:
                cur.execute(
                    """
                    INSERT OR IGNORE INTO bandwidth_presets (id, name, dl_limit_kbps, ul_limit_kbps, description)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (pid, pname, dl, ul, desc),
                )

            for cat, domains in DEFAULT_CATEGORIES.items():
                cur.execute(
                    "INSERT OR IGNORE INTO category_states (category, enabled) VALUES (?, 0)",
                    (cat,),
                )
                for d in domains:
                    cur.execute(
                        """
                        INSERT OR IGNORE INTO blocked_domains
                        (domain, category, scope, target_mac, enabled, created_at)
                        VALUES (?, ?, 'global', '', 1, ?)
                        """,
                        (d, cat, now),
                    )

            default_settings = {
                "mac_mode": "open",
                "default_profile_id": "normal",
                "default_dl_limit_kbps": "5120",
                "default_ul_limit_kbps": "2048",
                "limiter_mode": "delay",
                "block_quic": "true",
                "block_dot_doh": "true",
                "dns_block_action": "nxdomain",
                "engine_enabled": "true",
                "allow_lan_access": "false",
            }
            for k, v in default_settings.items():
                cur.execute(
                    "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                    (k, v),
                )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # --- Settings ---
    def get_settings(self) -> Dict[str, str]:
        with self._lock:
            rows = self._conn.execute("SELECT key, value FROM settings").fetchall()
            return {r["key"]: r["value"] for r in rows}

    def set_setting(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, str(value)),
            )
            self._conn.commit()

    # --- Admin Users ---
    def get_admin_by_username(self, username: str) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM admin_users WHERE username = ?", (username,)
            ).fetchone()
            return dict(row) if row else None

    def count_admins(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS cnt FROM admin_users").fetchone()
            return int(row["cnt"])

    def upsert_admin(self, username: str, password_hash: str) -> None:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO admin_users (username, password_hash, created_at, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash, updated_at=excluded.updated_at
                """,
                (username, password_hash, now, now),
            )
            self._conn.commit()

    # --- Presets & Devices ---
    def list_presets(self) -> List[dict]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM bandwidth_presets").fetchall()
            return [dict(r) for r in rows]

    def get_preset(self, preset_id: str) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM bandwidth_presets WHERE id = ?", (preset_id,)
            ).fetchone()
            return dict(row) if row else None

    def list_devices(self) -> List[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM devices ORDER BY online DESC, last_seen DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def get_device(self, mac: str) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM devices WHERE mac = ?", (mac,)
            ).fetchone()
            return dict(row) if row else None

    def upsert_discovered_device(
        self,
        mac: str,
        ip: str,
        hostname: str,
        online: bool,
        last_seen: float,
    ) -> dict:
        now = time.time()
        with self._lock:
            existing = self.get_device(mac)
            if existing is None:
                settings = self.get_settings()
                mode = settings.get("mac_mode", "open")
                default_profile = settings.get("default_profile_id", "normal")
                dl_raw = settings.get("default_dl_limit_kbps", "5120")
                ul_raw = settings.get("default_ul_limit_kbps", "2048")
                dl = int(dl_raw) if dl_raw not in ("", "none", "null") else None
                ul = int(ul_raw) if ul_raw not in ("", "none", "null") else None
                status = "pending" if mode == "allowlist" else "pending"
                self._conn.execute(
                    """
                    INSERT INTO devices
                    (mac, name, owner, notes, last_ip, hostname, status, online,
                     profile_id, dl_limit_kbps, ul_limit_kbps, total_dl_bytes, total_ul_bytes,
                     first_seen, last_seen, updated_at)
                    VALUES (?, ?, '', '', ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?)
                    """,
                    (
                        mac,
                        hostname or "",
                        ip,
                        hostname or "",
                        status,
                        1 if online else 0,
                        default_profile,
                        dl,
                        ul,
                        now,
                        last_seen,
                        now,
                    ),
                )
            else:
                new_hostname = hostname or existing["hostname"]
                new_name = existing["name"] or new_hostname
                self._conn.execute(
                    """
                    UPDATE devices
                    SET last_ip = ?, hostname = ?, name = ?, online = ?, last_seen = ?, updated_at = ?
                    WHERE mac = ?
                    """,
                    (
                        ip or existing["last_ip"],
                        new_hostname,
                        new_name,
                        1 if online else 0,
                        max(last_seen, existing["last_seen"]),
                        now,
                        mac,
                    ),
                )
            self._conn.commit()
            return self.get_device(mac)  # type: ignore[return-value]

    def save_manual_device(
        self,
        mac: str,
        name: str,
        owner: str,
        notes: str,
        status: str,
        profile_id: str,
        dl_limit_kbps: Optional[int],
        ul_limit_kbps: Optional[int],
    ) -> dict:
        now = time.time()
        with self._lock:
            existing = self.get_device(mac)
            if existing is None:
                self._conn.execute(
                    """
                    INSERT INTO devices
                    (mac, name, owner, notes, last_ip, hostname, status, online,
                     profile_id, dl_limit_kbps, ul_limit_kbps, total_dl_bytes, total_ul_bytes,
                     first_seen, last_seen, updated_at)
                    VALUES (?, ?, ?, ?, '', '', ?, 0, ?, ?, ?, 0, 0, ?, ?, ?)
                    """,
                    (mac, name, owner, notes, status, profile_id, dl_limit_kbps, ul_limit_kbps, now, now, now),
                )
            else:
                self._conn.execute(
                    """
                    UPDATE devices
                    SET name = ?, owner = ?, notes = ?, status = ?, profile_id = ?,
                        dl_limit_kbps = ?, ul_limit_kbps = ?, updated_at = ?
                    WHERE mac = ?
                    """,
                    (name, owner, notes, status, profile_id, dl_limit_kbps, ul_limit_kbps, now, mac),
                )
            self._conn.commit()
            return self.get_device(mac)  # type: ignore[return-value]

    def update_device_status(self, mac: str, status: str) -> Optional[dict]:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE devices SET status = ?, updated_at = ? WHERE mac = ?",
                (status, time.time(), mac),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
            return self.get_device(mac)

    def update_device_limits(
        self,
        mac: str,
        profile_id: str,
        dl_limit_kbps: Optional[int],
        ul_limit_kbps: Optional[int],
    ) -> Optional[dict]:
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE devices
                SET profile_id = ?, dl_limit_kbps = ?, ul_limit_kbps = ?, updated_at = ?
                WHERE mac = ?
                """,
                (profile_id, dl_limit_kbps, ul_limit_kbps, time.time(), mac),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
            return self.get_device(mac)

    def delete_device(self, mac: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM devices WHERE mac = ?", (mac,))
            self._conn.commit()
            return cur.rowcount > 0

    def record_usage_delta(
        self,
        mac: str,
        delta_dl_bytes: int,
        delta_ul_bytes: int,
        when: Optional[datetime] = None,
    ) -> None:
        if delta_dl_bytes <= 0 and delta_ul_bytes <= 0:
            return
        dt = when or datetime.now()
        bucket_date = dt.strftime("%Y-%m-%d")
        bucket_hour = dt.hour
        with self._lock:
            self._conn.execute(
                """
                UPDATE devices
                SET total_dl_bytes = total_dl_bytes + ?, total_ul_bytes = total_ul_bytes + ?,
                    last_seen = ?, updated_at = ?
                WHERE mac = ?
                """,
                (delta_dl_bytes, delta_ul_bytes, time.time(), time.time(), mac),
            )
            self._conn.execute(
                """
                INSERT INTO usage_history (mac, bucket_date, bucket_hour, dl_bytes, ul_bytes)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(mac, bucket_date, bucket_hour) DO UPDATE SET
                    dl_bytes = dl_bytes + excluded.dl_bytes,
                    ul_bytes = ul_bytes + excluded.ul_bytes
                """,
                (mac, bucket_date, bucket_hour, delta_dl_bytes, delta_ul_bytes),
            )
            self._conn.commit()

    def get_usage_history(self, days: int = 7, mac: Optional[str] = None) -> List[dict]:
        cutoff = (datetime.now() - timedelta(days=max(1, days) - 1)).strftime("%Y-%m-%d")
        with self._lock:
            if mac:
                rows = self._conn.execute(
                    """
                    SELECT bucket_date, SUM(dl_bytes) AS dl_bytes, SUM(ul_bytes) AS ul_bytes
                    FROM usage_history
                    WHERE bucket_date >= ? AND mac = ?
                    GROUP BY bucket_date
                    ORDER BY bucket_date ASC
                    """,
                    (cutoff, mac),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT bucket_date, SUM(dl_bytes) AS dl_bytes, SUM(ul_bytes) AS ul_bytes
                    FROM usage_history
                    WHERE bucket_date >= ?
                    GROUP BY bucket_date
                    ORDER BY bucket_date ASC
                    """,
                    (cutoff,),
                ).fetchall()
            return [dict(r) for r in rows]

    # --- Content Filtering ---
    def get_category_states(self) -> Dict[str, bool]:
        with self._lock:
            rows = self._conn.execute("SELECT category, enabled FROM category_states").fetchall()
            return {r["category"]: bool(r["enabled"]) for r in rows}

    def set_category_enabled(self, category: str, enabled: bool) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO category_states (category, enabled) VALUES (?, ?)
                ON CONFLICT(category) DO UPDATE SET enabled=excluded.enabled
                """,
                (category, 1 if enabled else 0),
            )
            self._conn.commit()

    def list_blocked_domains(self) -> List[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM blocked_domains ORDER BY category ASC, domain ASC"
            ).fetchall()
            res = []
            for r in rows:
                item = dict(r)
                item["enabled"] = bool(item["enabled"])
                try:
                    item["schedule_days"] = json.loads(item["schedule_days"] or "[0,1,2,3,4,5,6]")
                except Exception:
                    item["schedule_days"] = [0, 1, 2, 3, 4, 5, 6]
                res.append(item)
            return res

    def add_blocked_domain(
        self,
        domain: str,
        category: str = "custom",
        scope: str = "global",
        target_mac: str = "",
        schedule_start: Optional[str] = None,
        schedule_end: Optional[str] = None,
        schedule_days: Optional[List[int]] = None,
    ) -> dict:
        days_json = json.dumps(schedule_days if schedule_days is not None else [0, 1, 2, 3, 4, 5, 6])
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO blocked_domains
                (domain, category, scope, target_mac, schedule_start, schedule_end, schedule_days, enabled, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
                ON CONFLICT(domain, scope, target_mac) DO UPDATE SET
                    category=excluded.category,
                    schedule_start=excluded.schedule_start,
                    schedule_end=excluded.schedule_end,
                    schedule_days=excluded.schedule_days,
                    enabled=1
                """,
                (domain, category, scope, target_mac, schedule_start, schedule_end, days_json, time.time()),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM blocked_domains WHERE domain = ? AND scope = ? AND target_mac = ?",
                (domain, scope, target_mac),
            ).fetchone()
            item = dict(row)
            item["enabled"] = bool(item["enabled"])
            item["schedule_days"] = json.loads(item["schedule_days"])
            return item

    def remove_blocked_domain(self, domain_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM blocked_domains WHERE id = ?", (domain_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def toggle_blocked_domain(self, domain_id: int, enabled: bool) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE blocked_domains SET enabled = ? WHERE id = ?",
                (1 if enabled else 0, domain_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    # --- Logs ---
    def add_blocked_log(
        self, mac: str, ip: str, device_name: str, domain: str, reason: str, ts: Optional[float] = None
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO blocked_logs (ts, mac, ip, device_name, domain, reason)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (ts or time.time(), mac, ip, device_name, domain, reason),
            )
            self._conn.commit()

    def list_blocked_logs(self, limit: int = 200) -> List[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM blocked_logs ORDER BY ts DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def add_audit_log(
        self, username: str, action: str, details: str = "", client_ip: str = ""
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO audit_logs (ts, username, action, details, client_ip)
                VALUES (?, ?, ?, ?, ?)
                """,
                (time.time(), username, action, details, client_ip),
            )
            self._conn.commit()

    def list_audit_logs(self, limit: int = 200) -> List[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_logs ORDER BY ts DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def reset_all_rules(self) -> None:
        """Fail-safe reset: revert MAC mode to open, remove limits, disable category/custom blocks."""
        with self._lock:
            self._conn.execute(
                "UPDATE devices SET profile_id = 'unlimited', dl_limit_kbps = NULL, ul_limit_kbps = NULL, status = CASE WHEN status = 'blocked' THEN 'approved' ELSE status END"
            )
            self._conn.execute("UPDATE category_states SET enabled = 0")
            self._conn.execute("UPDATE blocked_domains SET enabled = 0 WHERE category = 'custom'")
            self.set_setting("mac_mode", "open")
            self.set_setting("default_profile_id", "unlimited")
            self.set_setting("default_dl_limit_kbps", "none")
            self.set_setting("default_ul_limit_kbps", "none")
            self._conn.commit()
