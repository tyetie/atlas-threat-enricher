"""Lightweight SQLite cache for AbuseIPDB enrichment lookups."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

DEFAULT_CACHE_PATH = "cache.db"
DEFAULT_TTL_HOURS = 24.0


class ThreatCache:
    """Caches IP enrichment records in SQLite to avoid exceeding API rate limits."""

    def __init__(
        self,
        db_path: str | Path = DEFAULT_CACHE_PATH,
        ttl_hours: float = DEFAULT_TTL_HOURS,
    ) -> None:
        if ttl_hours <= 0:
            raise ValueError("ttl_hours must be greater than 0.")
        self.db_path = str(db_path)
        self.ttl_seconds = ttl_hours * 3600.0
        self._conn = sqlite3.connect(self.db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ip_cache (
                    ip TEXT PRIMARY KEY,
                    abuse_confidence_score INTEGER NOT NULL,
                    isp TEXT NOT NULL,
                    country_code TEXT NOT NULL,
                    total_reports INTEGER NOT NULL,
                    domain TEXT NOT NULL DEFAULT '',
                    usage_type TEXT NOT NULL DEFAULT '',
                    raw_json TEXT NOT NULL DEFAULT '{}',
                    queried_at REAL NOT NULL
                )
                """
            )

    def get(self, ip: str, now: float | None = None) -> dict[str, Any] | None:
        """Return a cached enrichment dict if present and younger than TTL, else None."""
        current_time = time.time() if now is None else now
        row = self._conn.execute(
            """
            SELECT ip, abuse_confidence_score, isp, country_code, total_reports,
                   domain, usage_type, queried_at
            FROM ip_cache
            WHERE ip = ?
            """,
            (ip,),
        ).fetchone()

        if row is None:
            return None

        if (current_time - float(row["queried_at"])) >= self.ttl_seconds:
            return None

        return {
            "ip": row["ip"],
            "abuse_confidence_score": int(row["abuse_confidence_score"]),
            "isp": row["isp"],
            "country_code": row["country_code"],
            "total_reports": int(row["total_reports"]),
            "domain": row["domain"],
            "usage_type": row["usage_type"],
            "queried_at": float(row["queried_at"]),
        }

    def set(self, ip: str, data: dict[str, Any], now: float | None = None) -> None:
        """Insert or update an enrichment record for ``ip``."""
        timestamp = time.time() if now is None else now
        raw_json = json.dumps(data, sort_keys=True)
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO ip_cache (
                    ip, abuse_confidence_score, isp, country_code, total_reports,
                    domain, usage_type, raw_json, queried_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    abuse_confidence_score = excluded.abuse_confidence_score,
                    isp = excluded.isp,
                    country_code = excluded.country_code,
                    total_reports = excluded.total_reports,
                    domain = excluded.domain,
                    usage_type = excluded.usage_type,
                    raw_json = excluded.raw_json,
                    queried_at = excluded.queried_at
                """,
                (
                    ip,
                    int(data.get("abuse_confidence_score", 0)),
                    str(data.get("isp") or "Unknown"),
                    str(data.get("country_code") or "XX"),
                    int(data.get("total_reports", 0)),
                    str(data.get("domain") or ""),
                    str(data.get("usage_type") or ""),
                    raw_json,
                    timestamp,
                ),
            )

    def prune_expired(self, now: float | None = None) -> int:
        """Delete entries older than TTL and return the number of removed rows."""
        current_time = time.time() if now is None else now
        cutoff = current_time - self.ttl_seconds
        with self._conn:
            cursor = self._conn.execute(
                "DELETE FROM ip_cache WHERE queried_at <= ?",
                (cutoff,),
            )
            return cursor.rowcount

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    def __enter__(self) -> ThreatCache:
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.close()
