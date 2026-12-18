"""CLI entrypoint for Automated Threat Intel & Log Enrichment."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Protocol, Sequence

from dotenv import load_dotenv

from src.alerter import DEFAULT_THRESHOLD, AlerterError, DiscordAlerter
from src.cache import DEFAULT_CACHE_PATH, DEFAULT_TTL_HOURS, ThreatCache
from src.enricher import AbuseIPDBEnricher, AbuseIPDBError, MockEnricher, ThreatIntelResult
from src.parser import VALID_LOG_TYPES, count_ip_hits_from_file

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DEMO_LOG = PROJECT_ROOT / "sample_logs" / "ufw.log"


class EnricherProtocol(Protocol):
    """Minimal protocol implemented by live and mock enrichers."""

    def enrich(self, ip: str) -> ThreatIntelResult: ...


def build_arg_parser() -> argparse.ArgumentParser:
    """Create the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="threat-enricher",
        description=(
            "Parse firewall/DNS logs for external IPv4 addresses, enrich them "
            "via AbuseIPDB (with SQLite caching), and send Discord alerts."
        ),
    )
    parser.add_argument(
        "--log-file",
        type=str,
        default=None,
        help="Path to log file to analyze (defaults to sample_logs/ufw.log in --demo mode).",
    )
    parser.add_argument(
        "--log-type",
        choices=VALID_LOG_TYPES,
        default="auto",
        help="Log format parser to use (default: auto).",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run with mocked threat intel against sanitized sample logs (no API key needed).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print alerts to the terminal instead of sending them to Discord.",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=None,
        help=f"Minimum abuse confidence score (0-100) to trigger an alert (default: {DEFAULT_THRESHOLD}).",
    )
    parser.add_argument(
        "--cache-db",
        type=str,
        default=None,
        help=f"Path to SQLite cache database (default: {DEFAULT_CACHE_PATH}).",
    )
    parser.add_argument(
        "--cache-ttl-hours",
        type=float,
        default=None,
        help=f"Cache TTL in hours (default: {DEFAULT_TTL_HOURS:g}).",
    )
    return parser


def _resolve_threshold(cli_value: int | None) -> int:
    if cli_value is not None:
        return cli_value
    env_val = os.getenv("CONFIDENCE_THRESHOLD")
    return int(env_val) if env_val else DEFAULT_THRESHOLD


def _resolve_cache_path(cli_value: str | None, demo: bool) -> str:
    if cli_value is not None:
        return cli_value
    if demo:
        return ":memory:"
    return os.getenv("CACHE_DB_PATH") or DEFAULT_CACHE_PATH


def _resolve_cache_ttl(cli_value: float | None) -> float:
    if cli_value is not None:
        return cli_value
    env_val = os.getenv("CACHE_TTL_HOURS")
    return float(env_val) if env_val else DEFAULT_TTL_HOURS


def run_pipeline(
    log_file: str | Path,
    enricher: EnricherProtocol,
    alerter: DiscordAlerter,
    log_type: str = "auto",
    dry_run: bool = False,
    allow_documentation_ips: bool = False,
) -> dict[str, int]:
    """Execute log parsing, enrichment, and alerting. Returns run statistics."""
    stats = {
        "unique_ips": 0,
        "cache_hits": 0,
        "api_lookups": 0,
        "alerts_sent": 0,
        "below_threshold": 0,
        "errors": 0,
    }

    ip_hits = count_ip_hits_from_file(
        log_file,
        log_type=log_type,
        allow_documentation_ips=allow_documentation_ips,
    )
    stats["unique_ips"] = len(ip_hits)

    for ip, hits in ip_hits.items():
        try:
            result = enricher.enrich(ip)
        except AbuseIPDBError as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            stats["errors"] += 1
            continue

        if result.cached:
            stats["cache_hits"] += 1
        else:
            stats["api_lookups"] += 1

        try:
            alerted = alerter.send_alert(result, hits=hits, dry_run=dry_run)
        except AlerterError as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            stats["errors"] += 1
            continue

        if alerted:
            stats["alerts_sent"] += 1
        else:
            stats["below_threshold"] += 1

    return stats


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning a POSIX exit code."""
    load_dotenv()
    args = build_arg_parser().parse_args(argv)

    log_file = args.log_file or (str(DEFAULT_DEMO_LOG) if args.demo else None)
    if not log_file:
        print("Error: --log-file is required unless --demo is specified.", file=sys.stderr)
        return 2

    log_path = Path(log_file)
    if not log_path.is_file():
        print(f"Error: Log file not found: {log_path}", file=sys.stderr)
        return 2

    try:
        threshold = _resolve_threshold(args.threshold)
        cache_ttl_hours = _resolve_cache_ttl(args.cache_ttl_hours)
        cache_db = _resolve_cache_path(args.cache_db, demo=args.demo)
        webhook_url = os.getenv("DISCORD_WEBHOOK_URL") or None

        # In --demo mode, automatically fall back to dry-run if no webhook URL is configured.
        effective_dry_run = args.dry_run or (args.demo and not webhook_url)
        if not effective_dry_run and not webhook_url:
            print(
                "Error: DISCORD_WEBHOOK_URL is not set. Provide it in .env or use --dry-run.",
                file=sys.stderr,
            )
            return 2

        alerter = DiscordAlerter(
            webhook_url=None if effective_dry_run else webhook_url,
            threshold=threshold,
        )

        with ThreatCache(db_path=cache_db, ttl_hours=cache_ttl_hours) as cache:
            if args.demo:
                print(
                    f"[DEMO] Running offline enrichment on {log_path} "
                    f"(threshold={threshold}%, dry_run={effective_dry_run})."
                )
                enricher: EnricherProtocol = MockEnricher(cache=cache)
            else:
                api_key = os.getenv("ABUSEIPDB_API_KEY")
                if not api_key:
                    print(
                        "Error: ABUSEIPDB_API_KEY is not set. Provide it in .env or use --demo.",
                        file=sys.stderr,
                    )
                    return 2
                max_age_days = int(os.getenv("MAX_AGE_DAYS") or 90)
                enricher = AbuseIPDBEnricher(
                    api_key=api_key,
                    cache=cache,
                    max_age_days=max_age_days,
                )

            stats = run_pipeline(
                log_file=log_path,
                enricher=enricher,
                alerter=alerter,
                log_type=args.log_type,
                dry_run=effective_dry_run,
                allow_documentation_ips=args.demo,
            )
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    print(
        f"[SUMMARY] unique_ips={stats['unique_ips']} cache_hits={stats['cache_hits']} "
        f"lookups={stats['api_lookups']} alerts={stats['alerts_sent']} "
        f"below_threshold={stats['below_threshold']} errors={stats['errors']}"
    )
    return 1 if stats["errors"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
