"""Tests for src.parser IP extraction and private-range filtering."""

from pathlib import Path

import pytest

from src.parser import (
    count_ip_hits,
    extract_ips_from_file,
    extract_ips_from_lines,
    is_public_ipv4,
)

SAMPLE_DIR = Path(__file__).resolve().parent.parent / "sample_logs"


@pytest.mark.parametrize(
    "ip",
    [
        "10.0.0.1",
        "10.255.255.254",
        "172.16.0.1",
        "172.20.14.99",
        "172.31.255.255",
        "192.168.0.1",
        "192.168.100.42",
        "100.64.0.1",
        "100.100.100.200",
        "100.127.255.254",
        "127.0.0.1",
        "169.254.10.22",
        "0.0.0.0",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
    ],
)
def test_non_public_ips_are_filtered(ip: str) -> None:
    assert is_public_ipv4(ip) is False
    assert is_public_ipv4(ip, allow_documentation_ips=True) is False


@pytest.mark.parametrize("ip", ["1.1.1.1", "8.8.8.8", "185.220.101.4", "100.63.255.255", "100.128.0.1"])
def test_public_ips_are_allowed(ip: str) -> None:
    assert is_public_ipv4(ip) is True


@pytest.mark.parametrize("ip", ["192.0.2.1", "198.51.100.42", "203.0.113.77"])
def test_documentation_ips_toggle(ip: str) -> None:
    assert is_public_ipv4(ip) is False
    assert is_public_ipv4(ip, allow_documentation_ips=True) is True


@pytest.mark.parametrize("ip", ["not-an-ip", "999.1.2.3", "2001:db8::1", ""])
def test_invalid_or_ipv6_inputs_rejected(ip: str) -> None:
    assert is_public_ipv4(ip) is False


def test_ufw_block_extraction_ignores_allow_and_private_ranges() -> None:
    lines = [
        "Dec 18 01:00:01 fw kernel: [UFW BLOCK] IN=eth0 SRC=185.220.101.4 DST=192.0.2.1 PROTO=TCP DPT=22",
        "Dec 18 01:00:02 fw kernel: [UFW BLOCK] IN=eth0 SRC=185.220.101.4 DST=192.0.2.1 PROTO=TCP DPT=2222",
        "Dec 18 01:00:03 fw kernel: [UFW BLOCK] IN=eth0 SRC=10.0.0.5 DST=10.0.0.1 PROTO=TCP DPT=80",
        "Dec 18 01:00:04 fw kernel: [UFW BLOCK] IN=eth0 SRC=192.168.1.50 DST=192.168.1.1 PROTO=TCP DPT=22",
        "Dec 18 01:00:05 fw kernel: [UFW BLOCK] IN=eth0 SRC=172.16.4.2 DST=172.16.0.1 PROTO=TCP DPT=443",
        "Dec 18 01:00:06 fw kernel: [UFW BLOCK] IN=tailscale0 SRC=100.64.0.12 DST=100.64.0.1 PROTO=TCP DPT=5432",
        "Dec 18 01:00:07 fw kernel: [UFW ALLOW] IN=eth0 SRC=91.240.118.172 DST=192.0.2.1 PROTO=TCP DPT=443",
        "Dec 18 01:00:08 fw kernel: [UFW BLOCK] IN=eth0 SRC=45.155.205.233 DST=192.0.2.1 PROTO=TCP DPT=3389",
    ]
    assert extract_ips_from_lines(lines) == ["185.220.101.4", "45.155.205.233"]
    assert count_ip_hits(lines) == {"185.220.101.4": 2, "45.155.205.233": 1}


def test_pihole_log_extraction() -> None:
    lines = [
        "Dec 18 01:10:02 dnsmasq[1042]: query[A] example.org from 192.168.1.45",
        "Dec 18 01:10:02 dnsmasq[1042]: forwarded example.org to 185.220.101.99",
        "Dec 18 01:10:02 dnsmasq[1042]: reply example.org is 45.155.205.233",
        "Dec 18 01:10:03 dnsmasq[1042]: gravity blocked ads.example.com is 0.0.0.0",
        "Dec 18 01:10:04 dnsmasq[1042]: cached scanner.example.net is 185.220.101.4",
    ]
    assert extract_ips_from_lines(lines, log_type="pihole") == [
        "45.155.205.233",
        "185.220.101.4",
    ]


def test_invalid_log_type_raises() -> None:
    with pytest.raises(ValueError, match="Unsupported log_type"):
        extract_ips_from_lines([], log_type="syslog")


def test_sample_logs_extract_expected_demo_ips() -> None:
    ufw_ips = extract_ips_from_file(
        SAMPLE_DIR / "ufw.log", allow_documentation_ips=True
    )
    assert ufw_ips == [
        "198.51.100.42",
        "203.0.113.77",
        "198.51.100.88",
        "203.0.113.15",
        "192.0.2.201",
    ]

    pihole_ips = extract_ips_from_file(
        SAMPLE_DIR / "pihole.log", allow_documentation_ips=True
    )
    assert pihole_ips == [
        "203.0.113.15",
        "198.51.100.42",
        "203.0.113.77",
        "198.51.100.88",
        "192.0.2.201",
    ]
