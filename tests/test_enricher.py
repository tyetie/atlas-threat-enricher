"""Tests for src.enricher AbuseIPDB client and mock enricher."""

from unittest.mock import MagicMock

import pytest
import requests

from src.cache import ThreatCache
from src.enricher import (
    ABUSEIPDB_CHECK_URL,
    AbuseIPDBEnricher,
    AbuseIPDBError,
    MockEnricher,
)


def _mock_response(status_code: int = 200, json_data: dict | None = None) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    if json_data is not None:
        resp.json.return_value = json_data
    return resp


def test_enrich_queries_abuseipdb_and_caches_result() -> None:
    session = MagicMock()
    session.get.return_value = _mock_response(
        200,
        {
            "data": {
                "ipAddress": "185.220.101.4",
                "abuseConfidenceScore": 94,
                "isp": "Test Hosting ISP",
                "countryCode": "NL",
                "totalReports": 777,
                "domain": "exit.example.net",
                "usageType": "Data Center/Web Hosting/Transit",
            }
        },
    )

    with ThreatCache(":memory:", ttl_hours=24) as cache:
        enricher = AbuseIPDBEnricher(api_key="test-key", cache=cache, session=session)

        first = enricher.enrich("185.220.101.4")
        second = enricher.enrich("185.220.101.4")

    assert session.get.call_count == 1
    call_args, call_kwargs = session.get.call_args
    assert call_args[0] == ABUSEIPDB_CHECK_URL
    assert call_kwargs["headers"]["Key"] == "test-key"
    assert call_kwargs["params"]["ipAddress"] == "185.220.101.4"
    assert call_kwargs["timeout"] == 10

    assert first.cached is False
    assert first.source == "abuseipdb"
    assert first.abuse_confidence_score == 94
    assert first.isp == "Test Hosting ISP"
    assert first.country_code == "NL"
    assert first.total_reports == 777

    assert second.cached is True
    assert second.source == "cache"
    assert second.abuse_confidence_score == 94


def test_enrich_handles_rate_limit_and_http_errors() -> None:
    session = MagicMock()
    session.get.return_value = _mock_response(429)
    enricher = AbuseIPDBEnricher(api_key="test-key", session=session)

    with pytest.raises(AbuseIPDBError, match="rate limit"):
        enricher.enrich("185.220.101.4")

    session.get.return_value = _mock_response(500)
    with pytest.raises(AbuseIPDBError, match="HTTP 500"):
        enricher.enrich("185.220.101.4")


def test_enrich_handles_network_error_and_malformed_json() -> None:
    session = MagicMock()
    session.get.side_effect = requests.Timeout("timed out")
    enricher = AbuseIPDBEnricher(api_key="test-key", session=session)

    with pytest.raises(AbuseIPDBError, match="Network error"):
        enricher.enrich("185.220.101.4")

    session.get.side_effect = None
    session.get.return_value = _mock_response(200, {"unexpected": "shape"})
    with pytest.raises(AbuseIPDBError, match="Malformed JSON"):
        enricher.enrich("185.220.101.4")


def test_empty_api_key_raises() -> None:
    with pytest.raises(ValueError, match="ABUSEIPDB_API_KEY"):
        AbuseIPDBEnricher(api_key="   ")


def test_mock_enricher_returns_demo_data_and_uses_cache() -> None:
    with ThreatCache(":memory:", ttl_hours=24) as cache:
        mock = MockEnricher(cache=cache)
        first = mock.enrich("198.51.100.42")
        second = mock.enrich("198.51.100.42")
        unknown = mock.enrich("198.51.100.250")

    assert first.cached is False
    assert first.source == "mock"
    assert first.abuse_confidence_score == 96
    assert second.cached is True
    assert unknown.abuse_confidence_score == 0
