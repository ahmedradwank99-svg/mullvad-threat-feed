#!/usr/bin/env python3
"""
Refresh Mullvad Sophos feeds from Mullvad's public relay API.

Inputs (already in this GitHub repository):
  Mullvad_2026.12_ThreatFeed_IPv4.txt
  Mullvad_2026.12_ThreatFeed_Domains.txt

Outputs (same feed URLs remain unchanged):
  Mullvad_2026.12_ThreatFeed_IPv4.txt       one IPv4 address per line
  Mullvad_2026.12_ThreatFeed_Domains.txt    one exact FQDN per line
  Mullvad_2026.12_active_IPv6.txt           IPv6 supplement (NOT supported by Sophos third-party feeds)
  Mullvad_DNS_Optional_IPv4.txt             optional Mullvad DNS resolver IPs
  Mullvad_ControlPlane_Optional_Domains.txt optional app/account/control-plane domains

The script merges the APK-derived endpoint inventory already in the repository
with active relays from Mullvad's public API. It does not add hosting-provider
subnets or guess IPs from ASN ownership.
"""

import ipaddress
import json
import re
import sys
from pathlib import Path
from urllib.request import Request, urlopen

API_URL = "https://api.mullvad.net/www/relays/all/"
IPV4_FILE = Path("Mullvad_2026.12_ThreatFeed_IPv4.txt")
DOMAINS_FILE = Path("Mullvad_2026.12_ThreatFeed_Domains.txt")
IPV6_FILE = Path("Mullvad_2026.12_active_IPv6.txt")
DNS_IPV4_FILE = Path("Mullvad_DNS_Optional_IPv4.txt")
CONTROL_DOMAINS_FILE = Path("Mullvad_ControlPlane_Optional_Domains.txt")

DNS_IPV4 = {
    "194.242.2.2", "194.242.2.3", "194.242.2.4",
    "194.242.2.5", "194.242.2.6", "194.242.2.9",
}
DNS_IPV6 = {
    "2a07:e340::2", "2a07:e340::3", "2a07:e340::4",
    "2a07:e340::5", "2a07:e340::6", "2a07:e340::9",
}
CONTROL_DOMAINS = {
    "api.mullvad.net",
    "mullvad.net",
    "mullvadvpn.net",
    "dns.mullvad.net",
    "adblock.dns.mullvad.net",
    "base.dns.mullvad.net",
    "extended.dns.mullvad.net",
    "family.dns.mullvad.net",
    "all.dns.mullvad.net",
}

IP_KEYS = {
    "ipv4_addr_in", "ipv6_addr_in",
    "shadowsocks_extra_addr_in", "addr_in",
}
DOMAIN_KEYS = {"fqdn", "socks_name", "domain"}

def read_lines(path):
    if not path.exists():
        return set()
    result = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        value = raw.strip()
        if value and not value.startswith("#"):
            result.add(value)
    return result

def fetch_api():
    req = Request(API_URL, headers={
        "User-Agent": "Mullvad-Sophos-Feed-Refresh/1.0",
        "Accept": "application/json",
    })
    with urlopen(req, timeout=45) as response:
        if response.status != 200:
            raise RuntimeError(f"Mullvad API returned HTTP {response.status}")
        payload = response.read()
    return json.loads(payload.decode("utf-8"))

def iter_records(payload):
    if isinstance(payload, list):
        for item in payload:
            if isinstance(item, dict):
                yield item
        return
    if isinstance(payload, dict):
        for key in ("relays", "data", "servers"):
            value = payload.get(key)
            if isinstance(value, list):
                for item in value:
                    if isinstance(item, dict):
                        yield item
                return
        # Fallback: recursively locate relay-like objects.
        stack = [payload]
        while stack:
            item = stack.pop()
            if isinstance(item, dict):
                if "ipv4_addr_in" in item and "hostname" in item:
                    yield item
                else:
                    stack.extend(v for v in item.values() if isinstance(v, (dict, list)))
            elif isinstance(item, list):
                stack.extend(item)

def add_ip_value(value, ipv4, ipv6):
    if isinstance(value, list):
        for item in value:
            add_ip_value(item, ipv4, ipv6)
        return
    if not isinstance(value, str):
        return
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return
    if address.version == 4:
        ipv4.add(str(address))
    else:
        ipv6.add(str(address))

def add_domain_value(value, domains):
    if isinstance(value, list):
        for item in value:
            add_domain_value(item, domains)
        return
    if not isinstance(value, str):
        return
    value = value.strip().lower().rstrip(".")
    # Only accept exact DNS names, not URLs, wildcards, or paths.
    if value.startswith("http://") or value.startswith("https://"):
        return
    if "*" in value or "/" in value or ":" in value:
        return
    if len(value) > 253 or "." not in value:
        return
    labels = value.split(".")
    if all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        domains.add(value)

def walk_record(node, ipv4, ipv6, domains):
    if isinstance(node, dict):
        if node.get("active") is False:
            return
        for key, value in node.items():
            if key in IP_KEYS:
                add_ip_value(value, ipv4, ipv6)
            elif key in DOMAIN_KEYS:
                add_domain_value(value, domains)
            if isinstance(value, (dict, list)):
                walk_record(value, ipv4, ipv6, domains)
    elif isinstance(node, list):
        for value in node:
            walk_record(value, ipv4, ipv6, domains)

def write_sorted(path, values, key=None):
    ordered = sorted(values, key=key) if key else sorted(values)
    path.write_text("".join(v + "\n" for v in ordered), encoding="utf-8")

def main():
    if not IPV4_FILE.exists() or not DOMAINS_FILE.exists():
        raise SystemExit(
            "Base feed files are missing. Keep the two existing APK-derived feed files "
            "in the repository with their current names."
        )

    print(f"Downloading current relay list: {API_URL}")
    payload = fetch_api()
    records = list(iter_records(payload))
    if len(records) < 100:
        raise RuntimeError(f"Unexpectedly small relay API response: {len(records)} records; refusing to overwrite feeds.")

    ipv4 = set()
    ipv6 = set()
    domains = set()

    # Preserve the APK-derived endpoint inventory (includes extra obfuscation endpoints).
    for value in read_lines(IPV4_FILE):
        add_ip_value(value, ipv4, ipv6)
    for value in read_lines(DOMAINS_FILE):
        add_domain_value(value, domains)

    active_records = 0
    for record in records:
        if record.get("active") is False:
            continue
        active_records += 1
        walk_record(record, ipv4, ipv6, domains)

    if active_records < 100 or len(ipv4) < 100:
        raise RuntimeError(
            f"API validation failed: active_records={active_records}, IPv4={len(ipv4)}. "
            "Refusing to overwrite existing feeds."
        )

    # Exact Mullvad DNS resolver names/IPs are separate from VPN relay endpoints.
    # They are written to optional files so they can be blocked only if intended.
    write_sorted(IPV4_FILE, ipv4, key=lambda x: ipaddress.ip_address(x))
    write_sorted(DOMAINS_FILE, domains)
    write_sorted(IPV6_FILE, ipv6, key=lambda x: ipaddress.ip_address(x))
    write_sorted(DNS_IPV4_FILE, DNS_IPV4, key=lambda x: ipaddress.ip_address(x))
    write_sorted(CONTROL_DOMAINS_FILE, CONTROL_DOMAINS)

    print("Refresh complete")
    print(f"API records: {len(records)} (active: {active_records})")
    print(f"IPv4 feed indicators: {len(ipv4)}")
    print(f"Domain feed indicators: {len(domains)}")
    print(f"IPv6 supplement indicators: {len(ipv6)} (not accepted by Sophos third-party feeds)")
    print(f"Optional Mullvad DNS IPv4 addresses: {len(DNS_IPV4)}")
    print(f"Optional control-plane/DNS domains: {len(CONTROL_DOMAINS)}")

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
