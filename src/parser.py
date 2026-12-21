"""Log parser for extracting external/public IPv4 addresses from firewall and DNS logs."""

from __future__ import annotations

import ipaddress
import os
import re
from collections import Counter
from pathlib import Path
from typing import Iterable

# Non-routable / private ranges that should never be sent to external threat intel APIs.
EXCLUDED_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),       # RFC 1918 Private-Use
    ipaddress.IPv4Network("172.16.0.0/12"),    # RFC 1918 Private-Use
    ipaddress.IPv4Network("192.168.0.0/16"),   # RFC 1918 Private-Use
    ipaddress.IPv4Network("100.64.0.0/10"),    # RFC 6598 CGNAT / Tailscale
    ipaddress.IPv4Network("127.0.0.0/8"),      # RFC 1122 Loopback
    ipaddress.IPv4Network("169.254.0.0/16"),   # RFC 3927 Link-Local
    ipaddress.IPv4Network("0.0.0.0/8"),        # RFC 1122 Unspecified / "This" network
    ipaddress.IPv4Network("224.0.0.0/4"),      # RFC 5771 Multicast
    ipaddress.IPv4Network("240.0.0.0/4"),      # RFC 1112 Reserved / Broadcast
)

# RFC 5737 documentation/example ranges (used in sanitized demo logs).
DOCUMENTATION_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("192.0.2.0/24"),     # TEST-NET-1
    ipaddress.IPv4Network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),   # TEST-NET-3
)

_IPV4_OCTET = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
_IPV4_PATTERN = rf"{_IPV4_OCTET}(?:\.{_IPV4_OCTET}){{3}}"

_UFW_BLOCK_SRC_RE = re.compile(rf"\[UFW BLOCK\].*?\bSRC=({_IPV4_PATTERN})\b")
_PIHOLE_IP_RE = re.compile(
    rf"\bdnsmasq\[\d+\]:\s+(?:reply|cached|config)\s+\S+\s+is\s+({_IPV4_PATTERN})\b"
    rf"|\bdnsmasq\[\d+\]:\s+query\[[A-Z]+\]\s+\S+\s+from\s+({_IPV4_PATTERN})\b"
)

VALID_LOG_TYPES = ("auto", "ufw", "pihole")


def is_public_ipv4(ip_str: str, allow_documentation_ips: bool = False) -> bool:
    """Return True if ``ip_str`` is a valid external/public IPv4 address.

    Filters out RFC 1918 private networks, Tailscale CGNAT (100.64.0.0/10),
    loopback, link-local, unspecified, multicast, and reserved ranges.
    RFC 5737 documentation ranges are excluded by default unless
    ``allow_documentation_ips=True`` (used for sanitized demo logs).
    """
    try:
        addr = ipaddress.IPv4Address(ip_str.strip())
    except (ipaddress.AddressValueError, AttributeError):
        return False

    if any(addr in net for net in EXCLUDED_NETWORKS):
        return False

    if not allow_documentation_ips and any(addr in net for net in DOCUMENTATION_NETWORKS):
        return False

    return True


def _extract_candidates_from_line(line: str, log_type: str) -> list[str]:
    """Extract raw IPv4 candidate strings from a single log line."""
    candidates: list[str] = []

    if log_type in ("auto", "ufw") and "[UFW BLOCK]" in line:
        match = _UFW_BLOCK_SRC_RE.search(line)
        if match:
            candidates.append(match.group(1))
        return candidates

    if log_type in ("auto", "pihole") and "dnsmasq[" in line:
        for match in _PIHOLE_IP_RE.finditer(line):
            ip_val = match.group(1) or match.group(2)
            if ip_val:
                candidates.append(ip_val)
        return candidates

    return candidates


def count_ip_hits(
    lines: Iterable[str],
    log_type: str = "auto",
    allow_documentation_ips: bool = False,
) -> dict[str, int]:
    """Count occurrences of each public IPv4 address across log lines.

    Args:
        lines: Iterable of raw log lines.
        log_type: One of ``"auto"``, ``"ufw"``, or ``"pihole"``.
        allow_documentation_ips: When True, allow RFC 5737 TEST-NET addresses.

    Returns:
        Dictionary mapping public IPv4 address to hit count, ordered by first appearance.
    """
    if log_type not in VALID_LOG_TYPES:
        raise ValueError(f"Unsupported log_type '{log_type}'. Expected one of {VALID_LOG_TYPES}.")

    counts: Counter[str] = Counter()
    for line in lines:
        for candidate in _extract_candidates_from_line(line, log_type):
            if is_public_ipv4(candidate, allow_documentation_ips=allow_documentation_ips):
                counts[candidate] += 1

    return dict(counts)


def extract_ips_from_lines(
    lines: Iterable[str],
    log_type: str = "auto",
    allow_documentation_ips: bool = False,
) -> list[str]:
    """Return deduplicated public IPv4 addresses extracted from log lines."""
    return list(
        count_ip_hits(
            lines,
            log_type=log_type,
            allow_documentation_ips=allow_documentation_ips,
        ).keys()
    )


def count_ip_hits_from_file(
    log_path: str | Path,
    log_type: str = "auto",
    allow_documentation_ips: bool = False,
) -> dict[str, int]:
    """Read a log file and count public IPv4 hits."""
    path = Path(log_path)
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        return count_ip_hits(
            handle,
            log_type=log_type,
            allow_documentation_ips=allow_documentation_ips,
        )


def count_ip_hits_from_offset(
    log_path: str | Path,
    log_type: str = "auto",
    allow_documentation_ips: bool = False,
    saved_inode: int | None = None,
    saved_offset: int | None = None,
) -> tuple[dict[str, int], int, int, bool]:
    """Read only new lines from ``log_path`` starting at ``saved_offset``.

    Resets the offset to 0 automatically if the file inode changes or the file
    shrinks (indicating log rotation or truncation).

    Returns:
        Tuple of ``(ip_hits, current_inode, new_byte_offset, was_reset)``.
    """
    if log_type not in VALID_LOG_TYPES:
        raise ValueError(f"Unsupported log_type '{log_type}'. Expected one of {VALID_LOG_TYPES}.")

    path = Path(log_path)
    stat_result = os.stat(path)
    current_inode = stat_result.st_ino
    current_size = stat_result.st_size

    has_saved_state = saved_inode is not None and saved_offset is not None
    if has_saved_state and (saved_inode != current_inode or current_size < saved_offset):
        start_offset = 0
        was_reset = True
    elif has_saved_state:
        start_offset = max(0, int(saved_offset))
        was_reset = False
    else:
        start_offset = 0
        was_reset = False

    counts: Counter[str] = Counter()
    with path.open("rb") as handle:
        handle.seek(start_offset)
        while True:
            raw_line = handle.readline()
            if not raw_line:
                break
            line = raw_line.decode("utf-8", errors="replace")
            for candidate in _extract_candidates_from_line(line, log_type):
                if is_public_ipv4(candidate, allow_documentation_ips=allow_documentation_ips):
                    counts[candidate] += 1
        new_offset = handle.tell()

    return dict(counts), current_inode, new_offset, was_reset


def extract_ips_from_file(
    log_path: str | Path,
    log_type: str = "auto",
    allow_documentation_ips: bool = False,
) -> list[str]:
    """Read a log file and return deduplicated public IPv4 addresses."""
    return list(
        count_ip_hits_from_file(
            log_path,
            log_type=log_type,
            allow_documentation_ips=allow_documentation_ips,
        ).keys()
    )
