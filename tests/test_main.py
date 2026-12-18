"""Tests for src.main CLI workflow."""

from pathlib import Path

import pytest

from src.alerter import DiscordAlerter
from src.cache import ThreatCache
from src.enricher import MockEnricher
from src.main import main, run_pipeline

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_cli_demo_mode_runs_without_env_keys(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    monkeypatch.delenv("DISCORD_WEBHOOK_URL", raising=False)

    exit_code = main(["--demo"])
    assert exit_code == 0

    output = capsys.readouterr().out
    assert "[DEMO]" in output
    assert "198.51.100.42" in output
    assert "[ALERT:HIGH]" in output
    assert "unique_ips=5" in output
    assert "alerts=4" in output
    assert "below_threshold=1" in output


def test_cli_demo_mode_with_pihole_log(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("DISCORD_WEBHOOK_URL", raising=False)
    pihole_log = str(PROJECT_ROOT / "sample_logs" / "pihole.log")

    exit_code = main(["--demo", "--log-file", pihole_log, "--log-type", "pihole", "--dry-run"])
    assert exit_code == 0

    output = capsys.readouterr().out
    assert "unique_ips=5" in output
    assert "alerts=4" in output


def test_cli_errors_without_log_file_or_api_key(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    assert main([]) == 2
    assert main(["--log-file", str(tmp_path / "missing.log")]) == 2

    log_file = tmp_path / "ufw.log"
    log_file.write_text("", encoding="utf-8")
    assert main(["--log-file", str(log_file), "--dry-run"]) == 2


def test_pipeline_hits_cache_on_second_run(tmp_path: Path) -> None:
    log_file = PROJECT_ROOT / "sample_logs" / "ufw.log"
    db_file = tmp_path / "test_cache.db"
    alerter = DiscordAlerter(webhook_url=None, threshold=50)

    with ThreatCache(db_file, ttl_hours=24) as cache:
        enricher = MockEnricher(cache=cache)
        first = run_pipeline(
            log_file, enricher, alerter, dry_run=True, allow_documentation_ips=True
        )
        second = run_pipeline(
            log_file, enricher, alerter, dry_run=True, allow_documentation_ips=True
        )

    assert first["api_lookups"] == 5
    assert first["cache_hits"] == 0
    assert second["api_lookups"] == 0
    assert second["cache_hits"] == 5
