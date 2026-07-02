"""Threat-feed file management.

Encapsulates reading, validating, and atomically writing the plain-text
blocklist that FortiGate downloads, plus the audit log.
"""

from __future__ import annotations

import ipaddress
import os
import re
from datetime import datetime, timezone
from pathlib import Path

# Allow comment lines beginning with '#'.
_COMMENT_RE = re.compile(r"^\s*#")
# Match an IPv4/IPv6 range "start-end".
_RANGE_RE = re.compile(r"^\s*([0-9a-fA-F:.]+)\s*-\s*([0-9a-fA-F:.]+)\s*$")


def utc_now() -> str:
    """Return the current UTC time as an ISO-8601 'Z' timestamp."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_entry(raw: str) -> tuple[bool, str]:
    """Validate and normalize a single blocklist entry.

    Accepts a single IP, a CIDR subnet, or a ``start-end`` range
    (IPv4 or IPv6). Returns ``(ok, normalized_value_or_error_message)``.
    """
    s = raw.strip()
    if not s:
        return False, "Empty value."

    # Range, e.g. 203.0.113.40-203.0.113.60
    m = _RANGE_RE.match(s)
    if m:
        start, end = m.group(1), m.group(2)
        try:
            ip_a = ipaddress.ip_address(start)
            ip_b = ipaddress.ip_address(end)
        except ValueError:
            return False, "Invalid IP range: start/end must be valid IPs."
        if ip_a.version != ip_b.version:
            return False, "Invalid IP range: both ends must be the same IP version."
        if int(ip_a) > int(ip_b):
            return False, "Invalid IP range: start must be <= end."
        return True, f"{ip_a.compressed}-{ip_b.compressed}"

    # CIDR, e.g. 178.62.100.0/24
    if "/" in s:
        try:
            net = ipaddress.ip_network(s, strict=False)
        except ValueError:
            return False, "Invalid CIDR/subnet."
        return True, net.with_prefixlen

    # Single IP, e.g. 45.83.23.10 or 2001:db8::1
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False, "Invalid IP address / CIDR / range."
    return True, ip.compressed


def _atomic_write_lines(path: Path, lines: list[str]) -> None:
    """Write ``lines`` to ``path`` atomically (write to temp, then replace)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        f.write("\n".join(lines))
        if lines:
            f.write("\n")
    os.replace(tmp, path)


class FeedManager:
    """Manages the blocklist feed file and its audit log."""

    def __init__(self, feed_path: Path, audit_log: Path):
        self.feed_path = feed_path
        self.audit_log = audit_log

    def read_entries(self) -> list[str]:
        """Return de-duplicated, comment-stripped entries (order preserved)."""
        if not self.feed_path.exists():
            return []

        seen: set[str] = set()
        out: list[str] = []
        with self.feed_path.open("r", encoding="utf-8", errors="ignore") as f:
            for raw in f:
                line = raw.strip()
                if not line or _COMMENT_RE.match(line):
                    continue
                if line not in seen:
                    seen.add(line)
                    out.append(line)
        return out

    def add_entry(self, normalized: str) -> bool:
        """Append a (already-validated) entry. Returns False if it exists."""
        entries = self.read_entries()
        if normalized in entries:
            return False
        entries.append(normalized)
        _atomic_write_lines(self.feed_path, entries)
        return True

    def delete_entries(self, values: list[str]) -> int:
        """Remove the given entries. Returns the number actually removed."""
        entries = self.read_entries()
        to_remove = set(values)
        remaining = [e for e in entries if e not in to_remove]
        removed = len(entries) - len(remaining)
        if removed:
            _atomic_write_lines(self.feed_path, remaining)
        return removed

    def audit(self, *, user: str, src: str, action: str, value: str) -> None:
        """Append a line to the audit log; never raises on logging failure."""
        line = (
            f"{utc_now()} user={user} src={src} "
            f"action={action} value={value}\n"
        )
        try:
            self.audit_log.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_log.open("a", encoding="utf-8") as f:
                f.write(line)
        except OSError:
            # Auditing must not take down the request path.
            pass
