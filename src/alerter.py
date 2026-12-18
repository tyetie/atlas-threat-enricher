"""Discord webhook alerting and terminal formatting for high-risk IPs."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import requests

from src.enricher import ThreatIntelResult

DEFAULT_THRESHOLD = 50
DEFAULT_TIMEOUT_SECONDS = 10

_ALLOWED_DISCORD_HOSTS = frozenset({"discord.com", "discordapp.com"})

# Discord embed decimal color codes
COLOR_HIGH = 0xE74C3C     # Red (score >= 80)
COLOR_MEDIUM = 0xE67E22   # Orange (50 <= score < 80)
COLOR_LOW = 0xF1C40F      # Yellow (score < 50)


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


def classify_severity(score: int) -> tuple[str, int]:
    """Map an abuse confidence score (0-100) to a (label, discord_color) tuple."""
    if score >= 80:
        return "HIGH", COLOR_HIGH
    if score >= 50:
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


class DiscordAlerter:
    """Sends Discord webhook embeds when an IP meets or exceeds a risk threshold."""

    def __init__(
        self,
        webhook_url: str | None = None,
        threshold: int = DEFAULT_THRESHOLD,
        timeout: int = DEFAULT_TIMEOUT_SECONDS,
        session: requests.Session | None = None,
    ) -> None:
        if not 0 <= threshold <= 100:
            raise ValueError("threshold must be between 0 and 100.")
        self.webhook_url = validate_webhook_url(webhook_url) if webhook_url else None
        self.threshold = threshold
        self.timeout = timeout
        self._session = session or requests.Session()

    def should_alert(self, result: ThreatIntelResult) -> bool:
        """Return True if the IP's confidence score meets or exceeds threshold."""
        return result.abuse_confidence_score >= self.threshold

    def send_alert(
        self,
        result: ThreatIntelResult,
        hits: int = 1,
        dry_run: bool = False,
    ) -> bool:
        """Send an alert (or print in dry-run mode) when score meets threshold.

        Returns True if an alert was dispatched/printed, False if below threshold.
        """
        if not self.should_alert(result):
            return False

        if dry_run:
            print(format_alert_text(result, hits=hits, threshold=self.threshold))
            return True

        if not self.webhook_url:
            raise AlerterError("DISCORD_WEBHOOK_URL is required when not using --dry-run.")

        payload = build_discord_embed(result, hits=hits, threshold=self.threshold)
        try:
            response = self._session.post(
                self.webhook_url,
                json=payload,
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise AlerterError(
                f"Network error sending Discord webhook for {result.ip}: {exc}"
            ) from exc

        if response.status_code not in (200, 204):
            raise AlerterError(
                f"Discord webhook returned HTTP {response.status_code} for {result.ip}."
            )

        return True
