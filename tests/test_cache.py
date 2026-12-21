"""Tests for src.cache SQLite caching and TTL expiration."""

from pathlib import Path

import pytest

from src.cache import ThreatCache

SAMPLE_RECORD = {
    "abuse_confidence_score": 87,
    "isp": "Example Hosting",
    "country_code": "DE",
    "total_reports": 250,
    "domain": "bad.example.invalid",
    "usage_type": "Data Center/Web Hosting/Transit",
}


def test_cache_miss_then_hit_within_ttl() -> None:
    with ThreatCache(":memory:", ttl_hours=24) as cache:
        assert cache.get("185.220.101.4", now=1000.0) is None
        cache.set("185.220.101.4", SAMPLE_RECORD, now=1000.0)

        hit = cache.get("185.220.101.4", now=1000.0 + 3600.0)
        assert hit is not None
        assert hit["ip"] == "185.220.101.4"
        assert hit["abuse_confidence_score"] == 87
        assert hit["isp"] == "Example Hosting"
        assert hit["country_code"] == "DE"
        assert hit["total_reports"] == 250


def test_cache_expires_after_24_hours() -> None:
    with ThreatCache(":memory:", ttl_hours=24) as cache:
        cache.set("185.220.101.4", SAMPLE_RECORD, now=1000.0)
        assert cache.get("185.220.101.4", now=1000.0 + 86399.0) is not None
        assert cache.get("185.220.101.4", now=1000.0 + 86400.0) is None


def test_cache_upsert_updates_existing_record() -> None:
    with ThreatCache(":memory:", ttl_hours=24) as cache:
        cache.set("185.220.101.4", SAMPLE_RECORD, now=1000.0)
        updated = dict(SAMPLE_RECORD, abuse_confidence_score=99, total_reports=500)
        cache.set("185.220.101.4", updated, now=2000.0)

        hit = cache.get("185.220.101.4", now=2500.0)
        assert hit is not None
        assert hit["abuse_confidence_score"] == 99
        assert hit["total_reports"] == 500


def test_prune_expired_removes_only_stale_rows() -> None:
    with ThreatCache(":memory:", ttl_hours=24) as cache:
        cache.set("1.1.1.1", SAMPLE_RECORD, now=0.0)
        cache.set("8.8.8.8", SAMPLE_RECORD, now=80000.0)
        removed = cache.prune_expired(now=90000.0)

        assert removed == 1
        assert cache.get("1.1.1.1", now=90000.0) is None
        assert cache.get("8.8.8.8", now=90000.0) is not None


def test_file_backed_cache_persists_across_reopen(tmp_path: Path) -> None:
    db_file = tmp_path / "cache.sqlite3"
    with ThreatCache(db_file, ttl_hours=24) as cache:
        cache.set("45.155.205.233", SAMPLE_RECORD, now=1000.0)

    with ThreatCache(db_file, ttl_hours=24) as reopened:
        hit = reopened.get("45.155.205.233", now=1060.0)
        assert hit is not None
        assert hit["total_reports"] == 250


def test_invalid_ttl_raises() -> None:
    with pytest.raises(ValueError, match="ttl_hours"):
        ThreatCache(":memory:", ttl_hours=0)


def test_get_recent_ips_filters_by_window_and_orders_by_score() -> None:
    with ThreatCache(":memory:", ttl_hours=24) as cache:
        cache.set("198.51.100.1", dict(SAMPLE_RECORD, abuse_confidence_score=60), now=1000.0)
        cache.set("198.51.100.2", dict(SAMPLE_RECORD, abuse_confidence_score=95), now=90000.0)
        cache.set("198.51.100.3", dict(SAMPLE_RECORD, abuse_confidence_score=75), now=90000.0)
        cache.set("198.51.100.4", dict(SAMPLE_RECORD, abuse_confidence_score=10), now=85000.0)

        recent = cache.get_recent_ips(hours=24.0, now=90000.0)

    assert [rec["ip"] for rec in recent] == [
        "198.51.100.2",
        "198.51.100.3",
        "198.51.100.4",
    ]
    assert [rec["abuse_confidence_score"] for rec in recent] == [95, 75, 10]


def test_log_offset_persistence_and_upsert(tmp_path: Path) -> None:
    db_file = tmp_path / "cache.sqlite3"
    log_file = tmp_path / "ufw.log"
    log_file.write_text("line1\n", encoding="utf-8")

    with ThreatCache(db_file, ttl_hours=24) as cache:
        assert cache.get_log_offset(log_file) is None
        cache.set_log_offset(log_file, inode=111, byte_offset=6, now=100.0)
        cache.set_log_offset(log_file, inode=222, byte_offset=42, now=200.0)

    with ThreatCache(db_file, ttl_hours=24) as reopened:
        offset = reopened.get_log_offset(log_file)
        assert offset is not None
        assert offset["log_path"] == str(log_file.resolve())
        assert offset["inode"] == 222
        assert offset["byte_offset"] == 42
        assert offset["updated_at"] == 200.0


def test_set_log_offset_rejects_negative_offset(tmp_path: Path) -> None:
    with ThreatCache(":memory:", ttl_hours=24) as cache:
        with pytest.raises(ValueError, match="non-negative"):
            cache.set_log_offset(tmp_path / "ufw.log", inode=1, byte_offset=-5)
