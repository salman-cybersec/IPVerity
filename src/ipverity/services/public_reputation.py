"""Credential-free reputation checks against public malicious-IP feeds.

These are current threat-intelligence lists, not a complete historical abuse database.
A match is attributed to its source; a clean result is never presented as proof of safety.
"""
from __future__ import annotations

import csv
import ipaddress
import io
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

import httpx

FEEDS = {
    "Feodo Tracker": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
    "Blocklist.de": "https://www.blocklist.de/downloads/export-ips_all.txt",
    "SANS DShield Threat Intelligence": "https://isc.sans.edu/feeds/threatintel.txt",
}
_CACHE_TTL = 3600  # Respect SANS DShield's once-per-hour feed guidance.
_CACHE_LOCK = threading.Lock()
_CACHE: dict[str, tuple[float, set[str], dict[str, str]]] = {}


def _parse_feed(name: str, body: str) -> tuple[set[str], dict[str, str]]:
    addresses: set[str] = set()
    first_seen: dict[str, str] = {}
    if name == "Feodo Tracker":
        for row in csv.DictReader(line for line in body.splitlines() if not line.lstrip().startswith("#")):
            raw_ip = (row.get("dst_ip") or row.get("ip") or "").strip()
            try:
                ip = str(ipaddress.ip_address(raw_ip))
            except ValueError:
                continue
            addresses.add(ip)
            seen = (row.get("first_seen") or row.get("firstseen") or "").strip()
            if seen:
                first_seen[ip] = seen
    elif name == "SANS DShield Threat Intelligence":
        # Tab-separated historical labels: first seen, last seen, IP, label, country.
        for line in body.splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            columns = line.split("\\t")
            if len(columns) < 5:
                columns = line.split()
            if len(columns) < 5:
                continue
            first, last, raw_ip, label, country = [part.strip() for part in columns[:5]]
            try:
                ip = str(ipaddress.ip_address(raw_ip))
            except ValueError:
                continue
            addresses.add(ip)
            first_seen[ip] = "|".join((first, last, label, country))
    else:
        for line in body.splitlines():
            raw_ip = line.split("#", 1)[0].strip().split()[0:1]
            if not raw_ip:
                continue
            try:
                addresses.add(str(ipaddress.ip_address(raw_ip[0])))
            except ValueError:
                continue
    return addresses, first_seen


def _load_feed(name: str, url: str, timeout: float) -> tuple[set[str], dict[str, str]]:
    now = time.monotonic()
    with _CACHE_LOCK:
        cached = _CACHE.get(name)
        if cached and cached[0] > now:
            return cached[1], cached[2]
    response = httpx.get(
        url, timeout=timeout, follow_redirects=True,
        headers={"User-Agent": "IPVerity/0.1.0", "Accept": "text/plain,text/csv,*/*"},
    )
    response.raise_for_status()
    if len(response.content) > 15_000_000:
        raise ValueError("Threat feed exceeded the 15 MB safety limit.")
    body = response.text
    addresses, first_seen = _parse_feed(name, body)
    if not addresses:
        raise ValueError("Threat feed contained no valid IP entries.")
    with _CACHE_LOCK:
        _CACHE[name] = (now + _CACHE_TTL, addresses, first_seen)
    return addresses, first_seen


def lookup_public_reputation(value: str, *, timeout: float = 8.0) -> dict[str, Any]:
    """Check a public IP against independent credential-free threat feeds."""
    ip = str(ipaddress.ip_address(value.strip()))
    if not ipaddress.ip_address(ip).is_global:
        raise ValueError("Public reputation lookup requires a globally routable IP.")
    checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    results: list[dict[str, Any]] = []
    errors: dict[str, str] = {}

    def fetch(item: tuple[str, str]) -> tuple[str, set[str], dict[str, str]]:
        name, url = item
        addresses, first_seen = _load_feed(name, url, timeout)
        return name, addresses, first_seen

    with ThreadPoolExecutor(max_workers=len(FEEDS)) as pool:
        futures = [pool.submit(fetch, item) for item in FEEDS.items()]
        for future in futures:
            try:
                name, addresses, first_seen = future.result()
                if ip in addresses:
                    results.append({
                        "source": name,
                        "url": FEEDS[name],
                        "first_seen": first_seen.get(ip),
                    })
            except Exception as exc:
                # Error details are bounded and never include proxy credentials.
                errors[str(exc.__class__.__name__)] = str(exc)[:160]

    successful_feeds = len(FEEDS) - len(errors)
    # DShield includes descriptive labels, not all of which are malicious.
    # Preserve its historical dates and label separately from risk evidence.
    dshield_entry = next(
        (hit for hit in results if hit["source"] == "SANS DShield Threat Intelligence"),
        None,
    )
    if dshield_entry and dshield_entry.get("first_seen"):
        first, last, label, country = (dshield_entry["first_seen"].split("|", 3) + ["", "", "", ""])[:4]
        dshield_entry["history"] = {
            "first_seen": first, "last_seen": last, "label": label, "country": country,
        }
        dshield_entry["first_seen"] = first
        dshield_entry["last_seen"] = last
        dshield_entry["label"] = label
        dshield_entry["country"] = country
        dshield_entry["risk_relevant"] = label.casefold() in {
            "miner", "torexit", "bruteforce", "sshscanner", "scanner", "botnet",
        }
    return {
        "provider": "Public threat intelligence",
        "source": " + ".join(hit["source"] for hit in results) or "Public threat feeds",
        "status": "available" if successful_feeds else "unavailable",
        "queried_at": checked_at,
        "ip": ip,
        "evidence_count": sum(1 for hit in results if hit.get("risk_relevant", True)),
        "public_feed_matches_count": len(results),
        "abuse_confidence_score": None,
        "last_reported_at": max(
            (hit["first_seen"] for hit in results if hit.get("first_seen")),
            default=None,
        ),
        "categories": ["malicious infrastructure"] if results else [],
        "reports": [],
        "public_feed_hits": results,
        "feeds_checked": successful_feeds,
        "feeds_total": len(FEEDS),
        "feed_errors": errors,
        "error_code": None if successful_feeds else "all_feeds_unavailable",
        "checked_at": checked_at,
    }
