"""Tests for src.alerter Discord webhook formatting and dispatch."""

from unittest.mock import MagicMock

import pytest
import requests

from src.alerter import (
    COLOR_HIGH,
    COLOR_LOW,
    COLOR_MEDIUM,
    AlerterError,
    DiscordAlerter,
    build_discord_embed,
    classify_severity,
    validate_webhook_url,
)
from src.enricher import ThreatIntelResult

VALID_WEBHOOK = "https://discord.com/api/webhooks/123456/fake-token"


def _make_result(score: int, ip: str = "185.220.101.4") -> ThreatIntelResult:
    return ThreatIntelResult(
        ip=ip,
        abuse_confidence_score=score,
        isp="Example ISP",
        country_code="DE",
        total_reports=120,
        source="abuseipdb",
    )


def test_severity_color_coding() -> None:
    assert classify_severity(95) == ("HIGH", COLOR_HIGH)
    assert classify_severity(80) == ("HIGH", COLOR_HIGH)
    assert classify_severity(50) == ("MEDIUM", COLOR_MEDIUM)
    assert classify_severity(79) == ("MEDIUM", COLOR_MEDIUM)
    assert classify_severity(25) == ("LOW", COLOR_LOW)


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://discord.com/api/webhooks/1/abc",
        "https://evil.example.com/api/webhooks/1/abc",
        "https://discord.com/not-a-webhook",
        "",
    ],
)
def test_validate_webhook_url_rejects_invalid_urls(bad_url: str) -> None:
    with pytest.raises(ValueError, match="Invalid DISCORD_WEBHOOK_URL"):
        validate_webhook_url(bad_url)


def test_build_discord_embed_structure() -> None:
    payload = build_discord_embed(_make_result(92), hits=3, threshold=50)
    embed = payload["embeds"][0]
    assert embed["color"] == COLOR_HIGH
    assert "[HIGH]" in embed["title"]
    field_map = {field["name"]: field["value"] for field in embed["fields"]}
    assert field_map["Abuse Score"] == "92%"
    assert field_map["Country"] == "DE"
    assert field_map["ISP"] == "Example ISP"
    assert field_map["Log Hits"] == "3"


def test_alerter_skips_below_threshold() -> None:
    session = MagicMock()
    alerter = DiscordAlerter(webhook_url=VALID_WEBHOOK, threshold=50, session=session)
    assert alerter.send_alert(_make_result(49)) is False
    session.post.assert_not_called()


def test_alerter_dry_run_prints_without_http_call(capsys: pytest.CaptureFixture[str]) -> None:
    session = MagicMock()
    alerter = DiscordAlerter(webhook_url=None, threshold=50, session=session)
    sent = alerter.send_alert(_make_result(88), hits=2, dry_run=True)

    assert sent is True
    session.post.assert_not_called()
    output = capsys.readouterr().out
    assert "[ALERT:HIGH]" in output
    assert "185.220.101.4" in output
    assert "score=88%" in output


def test_alerter_posts_webhook_on_threshold_met() -> None:
    session = MagicMock()
    resp = MagicMock(status_code=204)
    session.post.return_value = resp

    alerter = DiscordAlerter(webhook_url=VALID_WEBHOOK, threshold=50, session=session)
    assert alerter.send_alert(_make_result(75), hits=4) is True

    session.post.assert_called_once()
    call_args, call_kwargs = session.post.call_args
    assert call_args[0] == VALID_WEBHOOK
    assert call_kwargs["timeout"] == 10
    assert call_kwargs["json"]["embeds"][0]["color"] == COLOR_MEDIUM


def test_alerter_raises_on_webhook_errors() -> None:
    session = MagicMock()
    session.post.return_value = MagicMock(status_code=500)
    alerter = DiscordAlerter(webhook_url=VALID_WEBHOOK, threshold=50, session=session)

    with pytest.raises(AlerterError, match="HTTP 500"):
        alerter.send_alert(_make_result(90))

    session.post.side_effect = requests.ConnectionError("boom")
    with pytest.raises(AlerterError, match="Network error"):
        alerter.send_alert(_make_result(90))


def test_alerter_requires_webhook_when_not_dry_run() -> None:
    alerter = DiscordAlerter(webhook_url=None, threshold=50)
    with pytest.raises(AlerterError, match="DISCORD_WEBHOOK_URL"):
        alerter.send_alert(_make_result(90), dry_run=False)
