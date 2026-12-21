"""Discord webhook alerting and terminal formatting for high-risk IPs."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import requests

from src.enricher import ThreatIntelResult

DEFAULT_THRESHOLD = 50
DEFAULT_HIGH_ALERT_THRESHOLD = 90
DEFAULT_TIMEOUT_SECONDS = 10
DEFAULT_BENIGN_ISPS: tuple[str, ...] = (
    "The Shadowserver Foundation",
    "Censys",
    "Shodan",
)

_ALLOWED_DISCORD_HOSTS = frozenset({"discord.com", "discordapp.com"})

# Discord embed decimal color codes
COLOR_HIGH = 0xE74C3C     # Red (high risk)
COLOR_MEDIUM = 0xE67E22   # Orange (medium risk)
COLOR_LOW = 0xF1C40F      # Yellow (low risk)
COLOR_INFO = 0x3498DB     # Blue (informational / benign-only digest)


def parse_benign_isps(raw: str | None) -> tuple[str, ...]:
    """Parse a comma-separated ISP allowlist, falling back to defaults when empty."""
    if not raw or not raw.strip():
        return DEFAULT_BENIGN_ISPS
    entries = tuple(item.strip() for item in raw.split(",") if item.strip())
    return entries or DEFAULT_BENIGN_ISPS


def is_benign_isp(isp: str, benign_isps: Sequence[str] = DEFAULT_BENIGN_ISPS) -> bool:
    """Return True if ``isp`` matches any entry in ``benign_isps`` (case-insensitive)."""
    isp_lower = (isp or "").strip().lower()
    if not isp_lower:
        return False
    return any(
        entry.strip().lower() in isp_lower
        for entry in benign_isps
        if entry and entry.strip()
    )


class AlerterError(RuntimeError):
    """Raised when sending a Discord webhook alert fails."""


def validate_webhook_url(url: str) -> str:
    """Validate that ``url`` is an HTTPS Discord webhook URL."""
    cleaned = (url or "").strip()
    parsed = urlparse(cleaned)
    if (
        parsed.scheme != "https"
        or (parsed.hostname or "").lower() not in _ALLOWED_DISCORD_HOSTS
        or not parsed.path.startswith("/api/webhooks/")
    ):
        raise ValueError(
            "Invalid DISCORD_WEBHOOK_URL: expected https://discord.com/api/webhooks/..."
        )
    return cleaned


def classify_severity(
    score: int,
    high_threshold: int = 80,
    medium_threshold: int = DEFAULT_THRESHOLD,
) -> tuple[str, int]:
    """Map an abuse confidence score (0-100) to a (label, discord_color) tuple."""
    if score >= high_threshold:
        return "HIGH", COLOR_HIGH
    if score >= medium_threshold:
        return "MEDIUM", COLOR_MEDIUM
    return "LOW", COLOR_LOW


def build_discord_embed(
    result: ThreatIntelResult,
    hits: int = 1,
    threshold: int = DEFAULT_THRESHOLD,
) -> dict[str, Any]:
    """Build a color-coded Discord webhook payload for a threat intel result."""
    severity, color = classify_severity(result.abuse_confidence_score)
    timestamp = datetime.now(timezone.utc).isoformat()
    cache_label = "cache hit" if result.cached else result.source

    return {
        "username": "Threat Intel Bot",
        "embeds": [
            {
                "title": f"[{severity}] Malicious IP Detected: {result.ip}",
                "description": (
                    f"Confidence score **{result.abuse_confidence_score}%** "
                    f"(threshold: {threshold}%)."
                ),
                "color": color,
                "fields": [
                    {"name": "IP Address", "value": f"`{result.ip}`", "inline": True},
                    {
                        "name": "Abuse Score",
                        "value": f"{result.abuse_confidence_score}%",
                        "inline": True,
                    },
                    {"name": "Country", "value": result.country_code, "inline": True},
                    {"name": "ISP", "value": result.isp, "inline": False},
                    {
                        "name": "Total Reports",
                        "value": str(result.total_reports),
                        "inline": True,
                    },
                    {"name": "Log Hits", "value": str(hits), "inline": True},
                    {"name": "Source", "value": cache_label, "inline": True},
                ],
                "footer": {"text": "Automated Threat Intel & Log Enrichment"},
                "timestamp": timestamp,
            }
        ],
    }


def format_alert_text(
    result: ThreatIntelResult,
    hits: int = 1,
    threshold: int = DEFAULT_THRESHOLD,
) -> str:
    """Render a concise terminal alert string for ``--dry-run`` mode."""
    severity, _ = classify_severity(result.abuse_confidence_score)
    source = "cache" if result.cached else result.source
    return (
        f"[ALERT:{severity}] {result.ip} | score={result.abuse_confidence_score}% "
        f"(>={threshold}%) | country={result.country_code} | isp={result.isp} "
        f"| reports={result.total_reports} | hits={hits} | source={source}"
    )


def categorize_digest_records(
    records: Sequence[dict[str, Any]],
    high_threshold: int = DEFAULT_HIGH_ALERT_THRESHOLD,
    medium_threshold: int = DEFAULT_THRESHOLD,
    benign_isps: Sequence[str] = DEFAULT_BENIGN_ISPS,
) -> dict[str, list[dict[str, Any]]]:
    """Bucket cached IP records into high, medium, low, and benign categories."""
    buckets: dict[str, list[dict[str, Any]]] = {
        "high": [],
        "medium": [],
        "low": [],
        "benign": [],
    }
    for record in records:
        if is_benign_isp(str(record.get("isp") or ""), benign_isps=benign_isps):
            buckets["benign"].append(record)
            continue
        score = int(record.get("abuse_confidence_score", 0))
        if score >= high_threshold:
            buckets["high"].append(record)
        elif score >= medium_threshold:
            buckets["medium"].append(record)
        else:
            buckets["low"].append(record)
    return buckets


def _format_digest_field_lines(
    records: Sequence[dict[str, Any]],
    max_chars: int = 1000,
) -> str:
    """Format digest records into a Discord-safe embed field value (<= 1024 chars)."""
    if not records:
        return "None"

    lines: list[str] = []
    used = 0
    for idx, rec in enumerate(records):
        ip = str(rec.get("ip", "unknown"))
        score = int(rec.get("abuse_confidence_score", 0))
        country = str(rec.get("country_code") or "XX")
        isp = str(rec.get("isp") or "Unknown")
        if len(isp) > 50:
            isp = f"{isp[:47]}..."
        reports = int(rec.get("total_reports", 0))
        line = f"`{ip}` (**{score}%**, {country}) — {isp} ({reports} reports)"

        remaining_after = len(records) - (idx + 1)
        reserve = len(f"\n… and {remaining_after} more") if remaining_after > 0 else 0
        addition = len(line) + (1 if lines else 0)
        if used + addition + reserve > max_chars:
            lines.append(f"… and {len(records) - idx} more")
            break
        lines.append(line)
        used += addition

    return "\n".join(lines)


def build_digest_embed(
    records: Sequence[dict[str, Any]],
    high_threshold: int = DEFAULT_HIGH_ALERT_THRESHOLD,
    medium_threshold: int = DEFAULT_THRESHOLD,
    benign_isps: Sequence[str] = DEFAULT_BENIGN_ISPS,
    hours: float = 24.0,
) -> dict[str, Any]:
    """Build a single Discord summary embed covering all unique IPs in the window."""
    buckets = categorize_digest_records(
        records,
        high_threshold=high_threshold,
        medium_threshold=medium_threshold,
        benign_isps=benign_isps,
    )
    if buckets["high"]:
        color = COLOR_HIGH
    elif buckets["medium"]:
        color = COLOR_MEDIUM
    elif buckets["low"]:
        color = COLOR_LOW
    else:
        color = COLOR_INFO

    window_label = f"{hours:g}h"
    timestamp = datetime.now(timezone.utc).isoformat()
    summary_line = (
        f"Observed **{len(records)}** unique external IP(s) in the last {window_label}: "
        f"**{len(buckets['high'])}** high (>={high_threshold}%), "
        f"**{len(buckets['medium'])}** medium ({medium_threshold}-{high_threshold - 1}%), "
        f"**{len(buckets['low'])}** low (<{medium_threshold}%), "
        f"**{len(buckets['benign'])}** benign scanner(s)."
    )

    fields = [
        {
            "name": f"High Risk (>= {high_threshold}%) [{len(buckets['high'])}]",
            "value": _format_digest_field_lines(buckets["high"]),
            "inline": False,
        },
        {
            "name": f"Medium Risk ({medium_threshold}-{high_threshold - 1}%) [{len(buckets['medium'])}]",
            "value": _format_digest_field_lines(buckets["medium"]),
            "inline": False,
        },
        {
            "name": f"Low Risk (< {medium_threshold}%) [{len(buckets['low'])}]",
            "value": _format_digest_field_lines(buckets["low"]),
            "inline": False,
        },
        {
            "name": f"Benign Scanners (Allowlisted) [{len(buckets['benign'])}]",
            "value": _format_digest_field_lines(buckets["benign"]),
            "inline": False,
        },
    ]

    return {
        "username": "Threat Intel Bot",
        "embeds": [
            {
                "title": f"Daily Threat Intel Digest ({window_label})",
                "description": summary_line,
                "color": color,
                "fields": fields,
                "footer": {"text": "Automated Threat Intel & Log Enrichment"},
                "timestamp": timestamp,
            }
        ],
    }


def format_digest_text(
    records: Sequence[dict[str, Any]],
    high_threshold: int = DEFAULT_HIGH_ALERT_THRESHOLD,
    medium_threshold: int = DEFAULT_THRESHOLD,
    benign_isps: Sequence[str] = DEFAULT_BENIGN_ISPS,
    hours: float = 24.0,
) -> str:
    """Render a concise terminal summary of the daily digest for ``--dry-run`` mode."""
    buckets = categorize_digest_records(
        records,
        high_threshold=high_threshold,
        medium_threshold=medium_threshold,
        benign_isps=benign_isps,
    )
    lines = [
        f"[DIGEST] Last {hours:g}h | total={len(records)} "
        f"| high={len(buckets['high'])} | medium={len(buckets['medium'])} "
        f"| low={len(buckets['low'])} | benign={len(buckets['benign'])}"
    ]
    sections = (
        (f"HIGH (>={high_threshold}%)", buckets["high"]),
        (f"MEDIUM ({medium_threshold}-{high_threshold - 1}%)", buckets["medium"]),
        (f"LOW (<{medium_threshold}%)", buckets["low"]),
        ("BENIGN SCANNERS", buckets["benign"]),
    )
    for label, items in sections:
        if not items:
            continue
        lines.append(f"  {label}:")
        for rec in items:
            lines.append(
                f"    - {rec.get('ip')} | score={rec.get('abuse_confidence_score', 0)}% "
                f"| country={rec.get('country_code', 'XX')} | isp={rec.get('isp', 'Unknown')} "
                f"| reports={rec.get('total_reports', 0)}"
            )
    return "\n".join(lines)


class DiscordAlerter:
    """Sends Discord webhook embeds when an IP meets or exceeds a risk threshold."""

    def __init__(
        self,
        webhook_url: str | None = None,
        threshold: int = DEFAULT_THRESHOLD,
        timeout: int = DEFAULT_TIMEOUT_SECONDS,
        session: requests.Session | None = None,
        benign_isps: Sequence[str] = DEFAULT_BENIGN_ISPS,
    ) -> None:
        if not 0 <= threshold <= 100:
            raise ValueError("threshold must be between 0 and 100.")
        self.webhook_url = validate_webhook_url(webhook_url) if webhook_url else None
        self.threshold = threshold
        self.timeout = timeout
        self.benign_isps = tuple(benign_isps)
        self._session = session or requests.Session()

    def is_benign(self, result: ThreatIntelResult) -> bool:
        """Return True if ``result.isp`` matches the configured benign scanner allowlist."""
        return is_benign_isp(result.isp, benign_isps=self.benign_isps)

    def should_alert(self, result: ThreatIntelResult) -> bool:
        """Return True if a fresh, non-benign lookup meets or exceeds threshold."""
        return (
            not result.cached
            and not self.is_benign(result)
            and result.abuse_confidence_score >= self.threshold
        )

    def _post_payload(self, payload: dict[str, Any], label: str) -> None:
        if not self.webhook_url:
            raise AlerterError("DISCORD_WEBHOOK_URL is required when not using --dry-run.")
        try:
            response = self._session.post(
                self.webhook_url,
                json=payload,
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise AlerterError(
                f"Network error sending Discord webhook for {label}: {exc}"
            ) from exc

        if response.status_code not in (200, 204):
            raise AlerterError(
                f"Discord webhook returned HTTP {response.status_code} for {label}."
            )

    def send_alert(
        self,
        result: ThreatIntelResult,
        hits: int = 1,
        dry_run: bool = False,
    ) -> bool:
        """Send an alert (or print in dry-run mode) when a fresh lookup meets threshold.

        Returns True if an alert was dispatched/printed, False if cached, benign, or below threshold.
        """
        if not self.should_alert(result):
            return False

        if dry_run:
            print(format_alert_text(result, hits=hits, threshold=self.threshold))
            return True

        payload = build_discord_embed(result, hits=hits, threshold=self.threshold)
        self._post_payload(payload, label=result.ip)
        return True

    def send_digest(
        self,
        records: Sequence[dict[str, Any]],
        medium_threshold: int = DEFAULT_THRESHOLD,
        hours: float = 24.0,
        dry_run: bool = False,
    ) -> bool:
        """Send one daily summary embed (or print in dry-run mode) for recent IPs."""
        if dry_run:
            print(
                format_digest_text(
                    records,
                    high_threshold=self.threshold,
                    medium_threshold=medium_threshold,
                    benign_isps=self.benign_isps,
                    hours=hours,
                )
            )
            return True

        payload = build_digest_embed(
            records,
            high_threshold=self.threshold,
            medium_threshold=medium_threshold,
            benign_isps=self.benign_isps,
            hours=hours,
        )
        self._post_payload(payload, label="daily digest")
        return True
