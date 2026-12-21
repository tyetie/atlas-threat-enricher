"""CLI entrypoint for Automated Threat Intel & Log Enrichment."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Protocol, Sequence

from dotenv import load_dotenv

from src.alerter import (
    DEFAULT_HIGH_ALERT_THRESHOLD,
    DEFAULT_THRESHOLD,
    AlerterError,
    DiscordAlerter,
    categorize_digest_records,
    parse_benign_isps,
)
from src.cache import DEFAULT_CACHE_PATH, DEFAULT_TTL_HOURS, ThreatCache
from src.enricher import AbuseIPDBEnricher, AbuseIPDBError, MockEnricher, ThreatIntelResult
from src.parser import VALID_LOG_TYPES, count_ip_hits_from_file, count_ip_hits_from_offset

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
        help=(
            "Minimum abuse confidence score (0-100) to trigger an instant alert "
            f"(default: {DEFAULT_HIGH_ALERT_THRESHOLD})."
        ),
    )
    parser.add_argument(
        "--benign-isps",
        type=str,
        default=None,
        help="Comma-separated list of benign scanner ISPs to suppress from instant alerts.",
    )
    parser.add_argument(
        "--digest",
        action="store_true",
        help="Send one daily Discord summary embed for all unique IPs seen in the last 24 hours.",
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
    env_val = os.getenv("HIGH_ALERT_THRESHOLD")
    return int(env_val) if env_val else DEFAULT_HIGH_ALERT_THRESHOLD


def _resolve_benign_isps(cli_value: str | None) -> tuple[str, ...]:
    raw = cli_value if cli_value is not None else os.getenv("BENIGN_ISPS")
    return parse_benign_isps(raw)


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
    cache: ThreatCache | None = None,
) -> dict[str, int]:
    """Execute log parsing, enrichment, and alerting. Returns run statistics.

    When ``cache`` is provided, stateful log offset tracking is enabled so only
    newly appended lines are parsed on subsequent runs (with automatic reset to
    byte 0 on inode change or file truncation).
    """
    stats = {
        "unique_ips": 0,
        "cache_hits": 0,
        "api_lookups": 0,
        "alerts_sent": 0,
        "benign_skipped": 0,
        "below_threshold": 0,
        "offset_reset": 0,
        "errors": 0,
    }

    current_inode: int | None = None
    new_offset: int | None = None

    if cache is not None:
        saved = cache.get_log_offset(log_file)
        saved_inode = saved["inode"] if saved is not None else None
        saved_offset = saved["byte_offset"] if saved is not None else None
        ip_hits, current_inode, new_offset, was_reset = count_ip_hits_from_offset(
            log_file,
            log_type=log_type,
            allow_documentation_ips=allow_documentation_ips,
            saved_inode=saved_inode,
            saved_offset=saved_offset,
        )
        if was_reset:
            stats["offset_reset"] = 1
            print(f"[INFO] Log rotation detected for {log_file}; reset offset to 0.")
    else:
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
            continue

        stats["api_lookups"] += 1

        if alerter.is_benign(result):
            stats["benign_skipped"] += 1
            print(
                f"[INFO] [BENIGN] {result.ip} | score={result.abuse_confidence_score}% "
                f"| country={result.country_code} | isp={result.isp} "
                f"| reports={result.total_reports} | hits={hits} | source={result.source}"
            )
            continue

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

    # Persist the new offset only when all lookups/alerts succeeded so transient
    # API or webhook errors are retried next run (already-cached IPs won't re-alert).
    if cache is not None and current_inode is not None and new_offset is not None:
        if stats["errors"] == 0:
            cache.set_log_offset(log_file, current_inode, new_offset)

    return stats


def run_digest(
    cache: ThreatCache,
    alerter: DiscordAlerter,
    hours: float = 24.0,
    medium_threshold: int = DEFAULT_THRESHOLD,
    dry_run: bool = False,
) -> dict[str, int]:
    """Query SQLite for unique IPs seen in the last ``hours`` and send one summary embed."""
    records = cache.get_recent_ips(hours=hours)
    buckets = categorize_digest_records(
        records,
        high_threshold=alerter.threshold,
        medium_threshold=medium_threshold,
        benign_isps=alerter.benign_isps,
    )
    alerter.send_digest(
        records,
        medium_threshold=medium_threshold,
        hours=hours,
        dry_run=dry_run,
    )
    return {
        "total_ips": len(records),
        "high_risk": len(buckets["high"]),
        "medium_risk": len(buckets["medium"]),
        "low_risk": len(buckets["low"]),
        "benign_scanners": len(buckets["benign"]),
    }


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning a POSIX exit code."""
    load_dotenv()
    args = build_arg_parser().parse_args(argv)

    try:
        threshold = _resolve_threshold(args.threshold)
        benign_isps = _resolve_benign_isps(args.benign_isps)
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
            benign_isps=benign_isps,
        )

        if args.digest:
            with ThreatCache(db_path=cache_db, ttl_hours=cache_ttl_hours) as cache:
                if args.demo and cache_db == ":memory:":
                    demo_log = Path(args.log_file or str(DEFAULT_DEMO_LOG))
                    if not demo_log.is_file():
                        print(f"Error: Log file not found: {demo_log}", file=sys.stderr)
                        return 2
                    print(
                        f"[DEMO] Populating in-memory cache from {demo_log} "
                        f"for 24h digest preview (threshold={threshold}%, dry_run={effective_dry_run})."
                    )
                    demo_enricher = MockEnricher(cache=cache)
                    ip_hits = count_ip_hits_from_file(
                        demo_log,
                        log_type=args.log_type,
                        allow_documentation_ips=True,
                    )
                    for ip in ip_hits:
                        demo_enricher.enrich(ip)

                try:
                    digest_stats = run_digest(
                        cache=cache,
                        alerter=alerter,
                        hours=24.0,
                        dry_run=effective_dry_run,
                    )
                except AlerterError as exc:
                    print(f"[ERROR] {exc}", file=sys.stderr)
                    return 1

            print(
                f"[DIGEST SUMMARY] total={digest_stats['total_ips']} "
                f"high={digest_stats['high_risk']} medium={digest_stats['medium_risk']} "
                f"low={digest_stats['low_risk']} benign={digest_stats['benign_scanners']}"
            )
            return 0

        log_file = args.log_file or (str(DEFAULT_DEMO_LOG) if args.demo else None)
        if not log_file:
            print("Error: --log-file is required unless --demo is specified.", file=sys.stderr)
            return 2

        log_path = Path(log_file)
        if not log_path.is_file():
            print(f"Error: Log file not found: {log_path}", file=sys.stderr)
            return 2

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
                cache=cache,
            )
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    print(
        f"[SUMMARY] unique_ips={stats['unique_ips']} cache_hits={stats['cache_hits']} "
        f"lookups={stats['api_lookups']} alerts={stats['alerts_sent']} "
        f"benign={stats['benign_skipped']} below_threshold={stats['below_threshold']} "
        f"errors={stats['errors']}"
    )
    return 1 if stats["errors"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
