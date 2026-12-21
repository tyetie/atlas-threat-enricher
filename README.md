# Automated Threat Intel & Log Enrichment

**Automated Threat Intel & Log Enrichment** is a Python pipeline that automatically extracts external IPv4 addresses from UFW firewall and Pi-hole DNS logs, enriches them against the AbuseIPDB v2 API, and delivers severity-coded Discord webhook alerts for high-confidence threats. Built to streamline SOC triage workflows, it eliminates manual IP lookups, suppresses internal network noise, and preserves free-tier API quotas through local deduplication caching.

## Pipeline Architecture

```mermaid
flowchart LR
    A["UFW / Pi-hole Logs"] --> B["Regex Parser & RFC1918 Filter"]
    B --> C["SQLite Deduplication Cache (24h TTL)"]
    C -->|"Cache Miss"| D["AbuseIPDB Threat Intel API"]
    D -->|"Store Result"| C
    C -->|"Cache Hit"| E["Threshold Check (Default >= 50%)"]
    D --> E
    E -->|"Meets / Exceeds Threshold"| F["Discord Webhook Alert"]
    E -->|"Below Threshold"| G["Skip / Log Summary"]
```

## Features & Security Design

- **Rate-Limit Protection (SQLite Caching)**: Stores enrichment results locally in SQLite (`src/cache.py`) with a configurable TTL (default **24 hours**) so repeated log hits for the same IP never burn duplicate AbuseIPDB API queries.
- **RFC 1918 & Private-Range Filtering**: Uses regex extraction paired with strict `ipaddress.IPv4Address` network checks (`src/parser.py`) to ignore RFC 1918 private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), Tailscale CGNAT (`100.64.0.0/10`), loopback, link-local, multicast, unspecified, and reserved addresses.
- **Zero Hardcoded Secrets & Defensive Validation**: Loads credentials strictly from `.env` / environment variables (excluded via `.gitignore`), enforces HTTPS Discord webhook host/path validation (`src/alerter.py`), sets explicit timeouts on all HTTP calls, and uses parameterized SQL queries throughout.
- **Automated Testing & Security CI/CD**: GitHub Actions (`.github/workflows/ci.yml`) runs `pytest`, **Bandit** Python security linting, and **Trivy** filesystem/secret scanning on every push and pull request to `main` with minimal `contents: read` permissions.
- **Severity-Coded Alerting & Demo Mode**: Formats Discord embeds by abuse confidence score (Red `>= 80%`, Orange `50–79%`, Yellow `< 50%`) and includes an offline `--demo` mode with sanitized RFC 5737 sample logs (`sample_logs/`) so anyone can evaluate the tool without API keys.

## Quick Start

### 1. Install Dependencies

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Run Demo Mode Immediately (No API Keys Required)

Evaluate the full pipeline against the sanitized `sample_logs/` using deterministic mocked threat intelligence and terminal output:

```bash
python -m src.main --demo
python -m src.main --demo --log-file sample_logs/pihole.log --log-type pihole
```

### 3. Configure `.env` for Live Monitoring

Copy `.env.example` to `.env` and populate your credentials:

```bash
cp .env.example .env
```

```env
ABUSEIPDB_API_KEY=your_abuseipdb_api_key_here
DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/YOUR_WEBHOOK_ID/YOUR_WEBHOOK_TOKEN
# Optional configuration
HIGH_ALERT_THRESHOLD=90
BENIGN_ISPS=The Shadowserver Foundation,Censys,Shodan
CACHE_TTL_HOURS=24
CACHE_DB_PATH=cache.db
MAX_AGE_DAYS=90
```

Run against real firewall or DNS logs (use `--dry-run` first to preview alerts in your terminal), or run `--digest` once daily to send a 24-hour summary embed:

```bash
python -m src.main --log-file /var/log/ufw.log --dry-run
python -m src.main --log-file /var/log/ufw.log --threshold 75
python -m src.main --digest --dry-run
python -m src.main --demo --digest
```

### CLI Options

| Flag | Description |
| :--- | :--- |
| `--log-file <path>` | Path to the log file to analyze (defaults to `sample_logs/ufw.log` in `--demo` mode) |
| `--log-type {auto,ufw,pihole}` | Log format parser (default: `auto`) |
| `--demo` | Use offline mocked enrichment on sanitized sample logs (allows RFC 5737 TEST-NET IPs) |
| `--dry-run` | Print formatted alerts to stdout instead of sending Discord webhooks |
| `--threshold <0-100>` | Minimum abuse confidence score to trigger an instant alert (default: `HIGH_ALERT_THRESHOLD` or `90`) |
| `--benign-isps <list>` | Comma-separated benign scanner ISPs logged as INFO instead of alerted (default: `The Shadowserver Foundation,Censys,Shodan`) |
| `--digest` | Query SQLite for all unique IPs seen in the last 24 hours and send one Discord summary embed |
| `--cache-db <path>` | SQLite cache file path (default: `cache.db`, or `:memory:` in `--demo` mode) |
| `--cache-ttl-hours <float>` | Cache lifetime in hours (default: `CACHE_TTL_HOURS` or `24`) |

## Project Structure

```text
threat-enricher/
├── .github/workflows/ci.yml   # GitHub Actions CI (pytest, Bandit, Trivy)
├── sample_logs/
│   ├── ufw.log                # Sanitized UFW block log (RFC 5737 TEST-NET IPs)
│   └── pihole.log             # Sanitized Pi-hole log (RFC 5737 TEST-NET IPs)
├── src/
│   ├── parser.py              # IPv4 extraction & private/CGNAT filtering
│   ├── cache.py               # 24-hour SQLite cache
│   ├── enricher.py            # AbuseIPDB v2 API client & demo mock enricher
│   ├── alerter.py             # Discord webhook embed sender & dry-run formatter
│   └── main.py                # CLI entrypoint
├── tests/                     # Pytest unit tests with mocked HTTP calls
├── .env.example               # Environment variable template
└── requirements.txt
```

## Testing & Security Checks

```bash
pytest -v
bandit -r src
```

## Disclaimer

The sample files in `sample_logs/` use strictly reserved **RFC 5737 documentation IP ranges** (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) paired with synthetic enrichment data so no real hosts or third-party networks are implicated.
