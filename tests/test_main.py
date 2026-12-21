"""Tests for src.main CLI workflow."""

from pathlib import Path
from unittest.mock import MagicMock

import pytest

from src.alerter import DiscordAlerter
from src.cache import ThreatCache
from src.enricher import AbuseIPDBError, MockEnricher, ThreatIntelResult
from src.main import main, run_digest, run_pipeline

PROJECT_ROOT = Path(__file__).resolve().parent.parent
VALID_WEBHOOK = "https://discord.com/api/webhooks/123456/fake-token"


def _clear_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("src.main.load_dotenv", lambda *args, **kwargs: False)
    for key in (
        "ABUSEIPDB_API_KEY",
        "DISCORD_WEBHOOK_URL",
        "HIGH_ALERT_THRESHOLD",
        "BENIGN_ISPS",
        "CACHE_DB_PATH",
    ):
        monkeypatch.delenv(key, raising=False)


def test_cli_demo_mode_runs_without_env_keys(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _clear_env(monkeypatch)

    exit_code = main(["--demo"])
    assert exit_code == 0

    output = capsys.readouterr().out
    assert "[DEMO]" in output
    assert "198.51.100.42" in output
    assert "[ALERT:HIGH]" in output
    assert "unique_ips=5" in output
    assert "alerts=1" in output
    assert "benign=0" in output
    assert "below_threshold=4" in output


def test_cli_demo_mode_with_pihole_log_and_custom_threshold(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _clear_env(monkeypatch)
    pihole_log = str(PROJECT_ROOT / "sample_logs" / "pihole.log")

    exit_code = main(
        ["--demo", "--log-file", pihole_log, "--log-type", "pihole", "--threshold", "50", "--dry-run"]
    )
    assert exit_code == 0

    output = capsys.readouterr().out
    assert "unique_ips=5" in output
    assert "alerts=4" in output


def test_cli_errors_without_log_file_or_api_key(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _clear_env(monkeypatch)
    assert main([]) == 2
    assert main(["--log-file", str(tmp_path / "missing.log")]) == 2

    log_file = tmp_path / "ufw.log"
    log_file.write_text("", encoding="utf-8")
    assert main(["--log-file", str(log_file), "--dry-run"]) == 2


def test_pipeline_hits_cache_on_second_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log_file = PROJECT_ROOT / "sample_logs" / "ufw.log"
    db_file = tmp_path / "test_cache.db"
    alerter = DiscordAlerter(webhook_url=None, threshold=50)

    with ThreatCache(db_file, ttl_hours=24) as cache:
        enricher = MockEnricher(cache=cache)
        first = run_pipeline(
            log_file, enricher, alerter, dry_run=True, allow_documentation_ips=True
        )
        first_output = capsys.readouterr().out

        second = run_pipeline(
            log_file, enricher, alerter, dry_run=True, allow_documentation_ips=True
        )
        second_output = capsys.readouterr().out

    assert first["api_lookups"] == 5
    assert first["cache_hits"] == 0
    assert first["alerts_sent"] == 4
    assert first["below_threshold"] == 1
    assert "[ALERT:" in first_output

    assert second["api_lookups"] == 0
    assert second["cache_hits"] == 5
    assert second["alerts_sent"] == 0
    assert second["below_threshold"] == 0
    assert second_output == ""


def test_pipeline_does_not_send_duplicate_webhook_on_cache_hit(tmp_path: Path) -> None:
    log_file = PROJECT_ROOT / "sample_logs" / "ufw.log"
    db_file = tmp_path / "test_cache.db"
    session = MagicMock()
    session.post.return_value = MagicMock(status_code=204)
    alerter = DiscordAlerter(
        webhook_url=VALID_WEBHOOK,
        threshold=50,
        session=session,
    )

    with ThreatCache(db_file, ttl_hours=24) as cache:
        enricher = MockEnricher(cache=cache)
        first = run_pipeline(
            log_file, enricher, alerter, dry_run=False, allow_documentation_ips=True
        )
        assert session.post.call_count == 4

        second = run_pipeline(
            log_file, enricher, alerter, dry_run=False, allow_documentation_ips=True
        )

    assert first["alerts_sent"] == 4
    assert first["below_threshold"] == 1
    assert second["cache_hits"] == 5
    assert second["alerts_sent"] == 0
    assert second["below_threshold"] == 0
    assert session.post.call_count == 4


def test_pipeline_tracks_offset_suppresses_cached_and_handles_rotation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log_file = tmp_path / "ufw.log"
    db_file = tmp_path / "state.db"
    line_high = "Dec 18 01:00:01 fw kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.42 DST=192.0.2.1\n"
    line_med = "Dec 18 01:10:01 fw kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.77 DST=192.0.2.1\n"
    log_file.write_text(line_high, encoding="utf-8")

    session = MagicMock()
    session.post.return_value = MagicMock(status_code=204)
    alerter = DiscordAlerter(webhook_url=VALID_WEBHOOK, threshold=90, session=session)

    with ThreatCache(db_file, ttl_hours=24) as cache:
        enricher = MockEnricher(cache=cache)

        run1 = run_pipeline(
            log_file, enricher, alerter, dry_run=False, allow_documentation_ips=True, cache=cache
        )
        assert run1["unique_ips"] == 1
        assert run1["alerts_sent"] == 1
        assert session.post.call_count == 1

        # Re-run without changes: offset is at EOF, nothing re-parsed
        run2 = run_pipeline(
            log_file, enricher, alerter, dry_run=False, allow_documentation_ips=True, cache=cache
        )
        assert run2["unique_ips"] == 0
        assert run2["alerts_sent"] == 0

        # Append duplicate of cached IP + new medium-risk IP (score 68 < 90)
        with log_file.open("a", encoding="utf-8") as handle:
            handle.write(line_high)
            handle.write(line_med)

        run3 = run_pipeline(
            log_file, enricher, alerter, dry_run=False, allow_documentation_ips=True, cache=cache
        )
        assert run3["unique_ips"] == 2
        assert run3["cache_hits"] == 1
        assert run3["api_lookups"] == 1
        assert run3["below_threshold"] == 1
        assert run3["alerts_sent"] == 0
        assert session.post.call_count == 1

        # Simulate log rotation (truncate file)
        log_file.write_text(line_med, encoding="utf-8")
        run4 = run_pipeline(
            log_file, enricher, alerter, dry_run=False, allow_documentation_ips=True, cache=cache
        )
        out4 = capsys.readouterr().out
        assert run4["offset_reset"] == 1
        assert "Log rotation detected" in out4
        assert run4["unique_ips"] == 1
        assert run4["cache_hits"] == 1
        assert session.post.call_count == 1


def test_pipeline_does_not_advance_offset_on_enrichment_error(tmp_path: Path) -> None:
    log_file = tmp_path / "ufw.log"
    db_file = tmp_path / "state.db"
    log_file.write_text(
        "Dec 18 01:00:01 fw kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.42 DST=192.0.2.1\n",
        encoding="utf-8",
    )

    failing_enricher = MagicMock()
    failing_enricher.enrich.side_effect = AbuseIPDBError("rate limit")
    alerter = DiscordAlerter(webhook_url=None, threshold=90)

    with ThreatCache(db_file, ttl_hours=24) as cache:
        stats = run_pipeline(
            log_file, failing_enricher, alerter, dry_run=True, allow_documentation_ips=True, cache=cache
        )
        assert stats["errors"] == 1
        assert cache.get_log_offset(log_file) is None


def test_pipeline_logs_benign_scanner_as_info_without_alerting(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log_file = tmp_path / "ufw.log"
    log_file.write_text(
        "Dec 18 01:00:01 fw kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.99 DST=192.0.2.1\n",
        encoding="utf-8",
    )
    enricher = MagicMock()
    enricher.enrich.return_value = ThreatIntelResult(
        ip="198.51.100.99",
        abuse_confidence_score=99,
        isp="The Shadowserver Foundation",
        country_code="US",
        total_reports=400,
        cached=False,
        source="abuseipdb",
    )
    session = MagicMock()
    alerter = DiscordAlerter(webhook_url=VALID_WEBHOOK, threshold=90, session=session)

    stats = run_pipeline(
        log_file, enricher, alerter, dry_run=False, allow_documentation_ips=True
    )
    out = capsys.readouterr().out

    assert stats["benign_skipped"] == 1
    assert stats["alerts_sent"] == 0
    assert "[INFO] [BENIGN]" in out
    assert "The Shadowserver Foundation" in out
    session.post.assert_not_called()


def test_cli_digest_mode_queries_cache_and_sends_single_embed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _clear_env(monkeypatch)
    db_file = tmp_path / "cache.db"
    with ThreatCache(db_file, ttl_hours=24) as cache:
        cache.set(
            "198.51.100.42",
            {"abuse_confidence_score": 96, "isp": "Bad Host", "country_code": "RU", "total_reports": 1000},
        )
        cache.set(
            "203.0.113.77",
            {"abuse_confidence_score": 68, "isp": "Cloud Scan", "country_code": "NL", "total_reports": 180},
        )
        cache.set(
            "198.51.100.99",
            {"abuse_confidence_score": 92, "isp": "Censys, Inc.", "country_code": "US", "total_reports": 500},
        )

    # Works without --log-file and without ABUSEIPDB_API_KEY
    exit_code = main(["--digest", "--cache-db", str(db_file), "--dry-run"])
    assert exit_code == 0
    out = capsys.readouterr().out
    assert "[DIGEST]" in out
    assert "198.51.100.42" in out
    assert "203.0.113.77" in out
    assert "198.51.100.99" in out
    assert "[DIGEST SUMMARY] total=3 high=1 medium=1 low=0 benign=1" in out


def test_cli_demo_digest_mode_runs_offline(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _clear_env(monkeypatch)
    exit_code = main(["--demo", "--digest"])
    assert exit_code == 0
    out = capsys.readouterr().out
    assert "[DEMO]" in out
    assert "[DIGEST]" in out
    assert "[DIGEST SUMMARY] total=5 high=1 medium=3 low=1 benign=0" in out


def test_cli_respects_high_alert_threshold_and_benign_isps_env(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _clear_env(monkeypatch)
    monkeypatch.setenv("HIGH_ALERT_THRESHOLD", "60")
    monkeypatch.setenv("BENIGN_ISPS", "Example Bulletproof Hosting")

    exit_code = main(["--demo"])
    assert exit_code == 0
    out = capsys.readouterr().out
    # 198.51.100.42 (96%) is benign-skipped; 198.51.100.88 (82%) & 203.0.113.77 (68%) alert
    assert "benign=1" in out
    assert "alerts=2" in out
    assert "below_threshold=2" in out


def test_run_digest_live_webhook_sends_one_embed() -> None:
    session = MagicMock()
    session.post.return_value = MagicMock(status_code=204)
    alerter = DiscordAlerter(webhook_url=VALID_WEBHOOK, threshold=90, session=session)

    with ThreatCache(":memory:", ttl_hours=24) as cache:
        cache.set(
            "198.51.100.42",
            {"abuse_confidence_score": 96, "isp": "Bad Host", "country_code": "RU", "total_reports": 1000},
        )
        cache.set(
            "203.0.113.77",
            {"abuse_confidence_score": 68, "isp": "Cloud Scan", "country_code": "NL", "total_reports": 180},
        )
        stats = run_digest(cache, alerter, hours=24.0, dry_run=False)

    assert stats == {
        "total_ips": 2,
        "high_risk": 1,
        "medium_risk": 1,
        "low_risk": 0,
        "benign_scanners": 0,
    }
    session.post.assert_called_once()
