"""Threat intelligence enrichment via AbuseIPDB v2 API (plus demo mock enricher)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

import requests

from src.cache import ThreatCache

ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
DEFAULT_TIMEOUT_SECONDS = 10
DEFAULT_MAX_AGE_DAYS = 90


class AbuseIPDBError(RuntimeError):
    """Raised when an AbuseIPDB lookup fails or returns an invalid payload."""


@dataclass(frozen=True)
class ThreatIntelResult:
    """Normalized threat intelligence record for a single IPv4 address."""

    ip: str
    abuse_confidence_score: int
    isp: str
    country_code: str
    total_reports: int
    domain: str = ""
    usage_type: str = ""
    cached: bool = False
    source: str = "abuseipdb"

    def to_dict(self) -> dict[str, Any]:
        """Serialize this result to a plain dictionary."""
        return asdict(self)

    @classmethod
    def from_cache(cls, data: dict[str, Any]) -> ThreatIntelResult:
        """Construct a cached result from a ``ThreatCache`` entry."""
        return cls(
            ip=str(data["ip"]),
            abuse_confidence_score=int(data.get("abuse_confidence_score", 0)),
            isp=str(data.get("isp") or "Unknown"),
            country_code=str(data.get("country_code") or "XX"),
            total_reports=int(data.get("total_reports", 0)),
            domain=str(data.get("domain") or ""),
            usage_type=str(data.get("usage_type") or ""),
            cached=True,
            source="cache",
        )


class AbuseIPDBEnricher:
    """Queries AbuseIPDB v2 API with optional SQLite caching."""

    def __init__(
        self,
        api_key: str,
        cache: ThreatCache | None = None,
        max_age_days: int = DEFAULT_MAX_AGE_DAYS,
        timeout: int = DEFAULT_TIMEOUT_SECONDS,
        session: requests.Session | None = None,
    ) -> None:
        if not api_key or not api_key.strip():
            raise ValueError("ABUSEIPDB_API_KEY must be a non-empty string.")
        self._api_key = api_key.strip()
        self.cache = cache
        self.max_age_days = max_age_days
        self.timeout = timeout
        self._session = session or requests.Session()

    def enrich(self, ip: str) -> ThreatIntelResult:
        """Return threat intel for ``ip``, checking cache before calling AbuseIPDB."""
        if self.cache is not None:
            cached = self.cache.get(ip)
            if cached is not None:
                return ThreatIntelResult.from_cache(cached)

        headers = {
            "Key": self._api_key,
            "Accept": "application/json",
        }
        params = {
            "ipAddress": ip,
            "maxAgeInDays": str(self.max_age_days),
        }

        try:
            response = self._session.get(
                ABUSEIPDB_CHECK_URL,
                headers=headers,
                params=params,
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise AbuseIPDBError(f"Network error querying AbuseIPDB for {ip}: {exc}") from exc

        if response.status_code == 429:
            raise AbuseIPDBError(f"AbuseIPDB rate limit exceeded while querying {ip}.")
        if response.status_code >= 400:
            raise AbuseIPDBError(
                f"AbuseIPDB API returned HTTP {response.status_code} for {ip}."
            )

        try:
            payload = response.json()
            data = payload["data"]
        except (ValueError, KeyError, TypeError) as exc:
            raise AbuseIPDBError(
                f"Malformed JSON response from AbuseIPDB for {ip}."
            ) from exc

        result = ThreatIntelResult(
            ip=str(data.get("ipAddress") or ip),
            abuse_confidence_score=int(data.get("abuseConfidenceScore", 0)),
            isp=str(data.get("isp") or "Unknown"),
            country_code=str(data.get("countryCode") or "XX"),
            total_reports=int(data.get("totalReports", 0)),
            domain=str(data.get("domain") or ""),
            usage_type=str(data.get("usageType") or ""),
            cached=False,
            source="abuseipdb",
        )

        if self.cache is not None:
            self.cache.set(ip, result.to_dict())

        return result


# Deterministic synthetic threat intelligence for RFC 5737 demo IPs.
_DEMO_DATA: dict[str, dict[str, Any]] = {
    "198.51.100.42": {
        "abuse_confidence_score": 96,
        "isp": "Example Bulletproof Hosting Ltd.",
        "country_code": "RU",
        "total_reports": 1428,
        "domain": "host.example.invalid",
        "usage_type": "Data Center/Web Hosting/Transit",
    },
    "203.0.113.77": {
        "abuse_confidence_score": 68,
        "isp": "Sample Cloud Networks",
        "country_code": "NL",
        "total_reports": 184,
        "domain": "scan-node.example.invalid",
        "usage_type": "Data Center/Web Hosting/Transit",
    },
    "198.51.100.88": {
        "abuse_confidence_score": 82,
        "isp": "Demo VPS Provider",
        "country_code": "DE",
        "total_reports": 512,
        "domain": "rdp-probe.example.invalid",
        "usage_type": "Data Center/Web Hosting/Transit",
    },
    "203.0.113.15": {
        "abuse_confidence_score": 18,
        "isp": "Benign Example Telecom",
        "country_code": "US",
        "total_reports": 3,
        "domain": "crawler.example.org",
        "usage_type": "Commercial",
    },
    "192.0.2.201": {
        "abuse_confidence_score": 55,
        "isp": "Synthetic Broadband ISP",
        "country_code": "CN",
        "total_reports": 47,
        "domain": "iot-bot.example.invalid",
        "usage_type": "Fixed Line ISP",
    },
}


class MockEnricher:
    """Offline enricher returning deterministic mock data for ``--demo`` mode."""

    def __init__(self, cache: ThreatCache | None = None) -> None:
        self.cache = cache

    def enrich(self, ip: str) -> ThreatIntelResult:
        """Return mocked threat intel for ``ip`` (respecting cache if configured)."""
        if self.cache is not None:
            cached = self.cache.get(ip)
            if cached is not None:
                return ThreatIntelResult.from_cache(cached)

        record = _DEMO_DATA.get(
            ip,
            {
                "abuse_confidence_score": 0,
                "isp": "Unlisted Demo ISP",
                "country_code": "XX",
                "total_reports": 0,
                "domain": "example.invalid",
                "usage_type": "Reserved/Demo",
            },
        )

        result = ThreatIntelResult(
            ip=ip,
            abuse_confidence_score=int(record["abuse_confidence_score"]),
            isp=str(record["isp"]),
            country_code=str(record["country_code"]),
            total_reports=int(record["total_reports"]),
            domain=str(record["domain"]),
            usage_type=str(record["usage_type"]),
            cached=False,
            source="mock",
        )

        if self.cache is not None:
            self.cache.set(ip, result.to_dict())

        return result
