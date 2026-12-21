"""Tests for src.alerter Discord webhook formatting and dispatch."""

from unittest.mock import MagicMock

import pytest
import requests

from src.alerter import (
    COLOR_HIGH,
    COLOR_INFO,
    COLOR_LOW,
    COLOR_MEDIUM,
    DEFAULT_BENIGN_ISPS,
    AlerterError,
    DiscordAlerter,
    build_digest_embed,
    build_discord_embed,
    categorize_digest_records,
    classify_severity,
    is_benign_isp,
    parse_benign_isps,
    validate_webhook_url,
)
from src.enricher import ThreatIntelResult

VALID_WEBHOOK = "https://discord.com/api/webhooks/123456/fake-token"


def _make_result(
    score: int,
    ip: str = "185.220.101.4",
    isp: str = "Example ISP",
    cached: bool = False,
    source: str = "abuseipdb",
) -> ThreatIntelResult:
    return ThreatIntelResult(
        ip=ip,
        abuse_confidence_score=score,
        isp=isp,
        country_code="DE",
        total_reports=120,
        cached=cached,
        source=source,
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


def test_alerter_skips_cached_result(capsys: pytest.CaptureFixture[str]) -> None:
    session = MagicMock()
    alerter = DiscordAlerter(webhook_url=VALID_WEBHOOK, threshold=50, session=session)
    cached_high = _make_result(95, cached=True, source="cache")

    assert alerter.should_alert(cached_high) is False
    assert alerter.send_alert(cached_high, dry_run=False) is False
    assert alerter.send_alert(cached_high, dry_run=True) is False
    session.post.assert_not_called()
    assert capsys.readouterr().out == ""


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


def test_benign_isp_allowlist_defaults_and_parsing() -> None:
    assert list(DEFAULT_BENIGN_ISPS) == [
        "The Shadowserver Foundation",
        "Censys",
        "Shodan",
    ]
    assert parse_benign_isps(None) == DEFAULT_BENIGN_ISPS
    assert parse_benign_isps("   ") == DEFAULT_BENIGN_ISPS
    assert parse_benign_isps(" Censys , Shodan,  Custom Scanner ") == (
        "Censys",
        "Shodan",
        "Custom Scanner",
    )
    assert is_benign_isp("The Shadowserver Foundation") is True
    assert is_benign_isp("censys, inc.") is True
    assert is_benign_isp("Shodan LLC") is True
    assert is_benign_isp("Example Bulletproof Hosting") is False
    assert is_benign_isp("") is False


def test_alerter_suppresses_benign_scanner_isp() -> None:
    session = MagicMock()
    alerter = DiscordAlerter(webhook_url=VALID_WEBHOOK, threshold=90, session=session)
    scanner = _make_result(100, ip="198.51.100.99", isp="Censys, Inc.")

    assert alerter.is_benign(scanner) is True
    assert alerter.should_alert(scanner) is False
    assert alerter.send_alert(scanner, dry_run=False) is False
    session.post.assert_not_called()


def test_digest_categorization_and_embed_structure() -> None:
    records = [
        {"ip": "198.51.100.1", "abuse_confidence_score": 96, "isp": "Bad Host", "country_code": "RU", "total_reports": 500},
        {"ip": "198.51.100.2", "abuse_confidence_score": 89, "isp": "Med Host", "country_code": "DE", "total_reports": 120},
        {"ip": "198.51.100.3", "abuse_confidence_score": 50, "isp": "Scan VPS", "country_code": "NL", "total_reports": 40},
        {"ip": "198.51.100.4", "abuse_confidence_score": 18, "isp": "Low Telecom", "country_code": "US", "total_reports": 2},
        {"ip": "198.51.100.5", "abuse_confidence_score": 100, "isp": "The Shadowserver Foundation", "country_code": "US", "total_reports": 900},
    ]

    buckets = categorize_digest_records(records, high_threshold=90, medium_threshold=50)
    assert [r["ip"] for r in buckets["high"]] == ["198.51.100.1"]
    assert [r["ip"] for r in buckets["medium"]] == ["198.51.100.2", "198.51.100.3"]
    assert [r["ip"] for r in buckets["low"]] == ["198.51.100.4"]
    assert [r["ip"] for r in buckets["benign"]] == ["198.51.100.5"]

    payload = build_digest_embed(records, high_threshold=90, medium_threshold=50, hours=24)
    embed = payload["embeds"][0]
    assert embed["title"] == "Daily Threat Intel Digest (24h)"
    assert embed["color"] == COLOR_HIGH
    assert "5" in embed["description"]
    field_map = {f["name"]: f["value"] for f in embed["fields"]}
    assert "198.51.100.1" in field_map["High Risk (>= 90%) [1]"]
    assert "198.51.100.2" in field_map["Medium Risk (50-89%) [2]"]
    assert "198.51.100.3" in field_map["Medium Risk (50-89%) [2]"]
    assert "198.51.100.4" in field_map["Low Risk (< 50%) [1]"]
    assert "198.51.100.5" in field_map["Benign Scanners (Allowlisted) [1]"]


def test_digest_embed_handles_empty_and_truncates_large_lists() -> None:
    empty_payload = build_digest_embed([])
    assert empty_payload["embeds"][0]["color"] == COLOR_INFO

    many = [
        {
            "ip": f"198.51.100.{i}",
            "abuse_confidence_score": 95,
            "isp": "Very Long Bulletproof Hosting Provider Name Example",
            "country_code": "ZZ",
            "total_reports": 1000,
        }
        for i in range(40)
    ]
    large_payload = build_digest_embed(many, high_threshold=90)
    high_val = large_payload["embeds"][0]["fields"][0]["value"]
    assert len(high_val) <= 1024
    assert "more" in high_val


def test_send_digest_posts_single_webhook_and_supports_dry_run(
    capsys: pytest.CaptureFixture[str],
) -> None:
    records = [
        {"ip": "198.51.100.10", "abuse_confidence_score": 72, "isp": "Cloud", "country_code": "NL", "total_reports": 55},
        {"ip": "198.51.100.11", "abuse_confidence_score": 91, "isp": "Shodan", "country_code": "US", "total_reports": 800},
    ]
    session = MagicMock()
    session.post.return_value = MagicMock(status_code=204)
    alerter = DiscordAlerter(webhook_url=VALID_WEBHOOK, threshold=90, session=session)

    assert alerter.send_digest(records, dry_run=True) is True
    session.post.assert_not_called()
    out = capsys.readouterr().out
    assert "[DIGEST]" in out
    assert "198.51.100.10" in out
    assert "BENIGN SCANNERS" in out

    assert alerter.send_digest(records, dry_run=False) is True
    session.post.assert_called_once()
    assert session.post.call_args.kwargs["json"]["embeds"][0]["color"] == COLOR_MEDIUM
