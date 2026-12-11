"""MAC Address Registration enforcement (Allowlist vs Open mode)."""

from __future__ import annotations

import threading
from typing import Dict, Optional


class MacGuard:
    """Enforces MAC registration policy on forwarded hotspot packets."""

    def __init__(self, mode: str = "open") -> None:
        self._lock = threading.RLock()
        self._mode = mode if mode in ("open", "allowlist") else "open"
        self._mac_statuses: Dict[str, str] = {}

    def sync(self, mode: str, mac_statuses: Dict[str, str]) -> None:
        with self._lock:
            if mode in ("open", "allowlist"):
                self._mode = mode
            self._mac_statuses = dict(mac_statuses)

    def reset_all(self) -> None:
        with self._lock:
            self._mode = "open"
            for mac, st in list(self._mac_statuses.items()):
                if st == "blocked":
                    self._mac_statuses[mac] = "approved"

    def get_mode(self) -> str:
        with self._lock:
            return self._mode

    def is_allowed(self, mac: Optional[str]) -> tuple[bool, str]:
        """Return (allowed, reason).

        - In 'open' mode: only explicitly 'blocked' or 'rejected' MACs are dropped.
          Unknown or 'pending' devices are allowed so they work out of the box
          while appearing as "belum terdaftar" in the UI.
        - In 'allowlist' mode: only 'approved' MACs are allowed. Unknown/pending/
          rejected/blocked MACs are dropped.
        """
        with self._lock:
            if not mac:
                if self._mode == "allowlist":
                    return False, "mac_unknown_allowlist"
                return True, "open_unmapped"

            status = self._mac_statuses.get(mac, "pending")
            if status in ("blocked", "rejected"):
                return False, f"mac_{status}"
            if self._mode == "allowlist":
                if status == "approved":
                    return True, "allowlist_approved"
                return False, f"mac_not_approved:{status}"
            return True, f"open:{status}"
