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
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from typing import Any

import httpx

FEEDS = {
    "Feodo Tracker": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
    "Blocklist.de": "https://www.blocklist.de/downloads/export-ips_all.txt",
    "SANS DShield Threat Intelligence": "https://isc.sans.edu/feeds/threatintel.txt",
    "Tor Project Exit Nodes": "https://check.torproject.org/torbulkexitlist",
}
_CACHE_TTL = 3600  # Respect SANS DShield's once-per-hour feed guidance.
_CACHE_LOCK = threading.Lock()
_CACHE: dict[str, tuple[float, set[str], dict[str, str]]] = {}


def _parse_feed(name: str, body: str) -> tuple[set[str], dict[str, str]]:
    addresses: set[str] = set()
    first_seen: dict[str, str] = {}
    if name == "Feodo Tracker":
        # Feodo publishes its CSV header as a comment (for example
        # "# first_seen_utc,dst_ip,..."). Preserve and normalize that header;
        # dropping every comment line makes DictReader mistake the first data
        # row for column names and silently returns zero threat matches.
        csv_lines: list[str] = []
        for line in body.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("#"):
                candidate = stripped.lstrip("#").strip()
                if "dst_ip" in candidate.casefold() and "first_seen" in candidate.casefold():
                    csv_lines.append(candidate)
                continue
            csv_lines.append(line)
        for row in csv.DictReader(csv_lines):
            raw_ip = (row.get("dst_ip") or row.get("ip") or "").strip()
            try:
                ip = str(ipaddress.ip_address(raw_ip))
            except ValueError:
                continue
            addresses.add(ip)
            seen = (row.get("first_seen_utc") or row.get("first_seen") or row.get("firstseen") or "").strip()
            if seen:
                first_seen[ip] = seen
    elif name == "SANS DShield Threat Intelligence":
        # Tab-separated historical labels: first seen, last seen, IP, label, country.
        for line in body.splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            columns = line.split("\t")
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


def _build_reputation_result(
    ip: str,
    feed_data: dict[str, tuple[set[str], dict[str, str]]],
    errors: dict[str, str],
    checked_at: str,
) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    for name, (addresses, first_seen) in feed_data.items():
        if ip not in addresses:
            continue
        hit: dict[str, Any] = {
            "source": name,
            "url": FEEDS[name],
            "first_seen": first_seen.get(ip),
            "risk_relevant": name != "Tor Project Exit Nodes",
        }
        if name == "SANS DShield Threat Intelligence" and hit.get("first_seen"):
            first, last, label, country = (
                hit["first_seen"].split("|", 3) + ["", "", "", ""]
            )[:4]
            hit["history"] = {
                "first_seen": first, "last_seen": last,
                "label": label, "country": country,
            }
            hit.update({
                "first_seen": first, "last_seen": last,
                "label": label, "country": country,
                "risk_relevant": label.casefold() in {
                    "miner", "bruteforce", "sshscanner", "scanner", "botnet",
                },
            })
        results.append(hit)

    successful_feeds = len(feed_data)
    tor_exit_detected = (
        "Tor Project Exit Nodes" in feed_data
        and ip in feed_data["Tor Project Exit Nodes"][0]
    )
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
            (
                hit.get("last_seen") or hit.get("first_seen")
                for hit in results
                if hit.get("last_seen") or hit.get("first_seen")
            ),
            default=None,
        ),
        "categories": (["Tor exit node"] if tor_exit_detected else []) + (["malicious infrastructure"] if any(hit["source"] != "Tor Project Exit Nodes" for hit in results) else []),
        "is_tor": True if tor_exit_detected else None,
        "reports": [],
        "public_feed_hits": results,
        "feeds_checked": successful_feeds,
        "feeds_total": len(FEEDS),
        "feed_errors": dict(errors),
        "error_code": None if successful_feeds else "all_feeds_unavailable",
        "checked_at": checked_at,
    }


def lookup_public_reputation_batch(
    values: list[str] | tuple[str, ...],
    *,
    timeout: float = 8.0,
    cancel_event: threading.Event | None = None,
) -> dict[str, dict[str, Any]]:
    """Check many public IPs against each public feed with one feed refresh."""
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or timeout <= 0
    ):
        raise ValueError("timeout must be a positive number.")
    addresses: list[str] = []
    for value in values:
        ip = str(ipaddress.ip_address(value.strip()))
        if not ipaddress.ip_address(ip).is_global:
            continue
        if ip not in addresses:
            addresses.append(ip)
    if not addresses or (cancel_event is not None and cancel_event.is_set()):
        return {}

    checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    feed_data: dict[str, tuple[set[str], dict[str, str]]] = {}
    errors: dict[str, str] = {}

    def fetch(item: tuple[str, str]) -> tuple[str, set[str], dict[str, str]]:
        name, url = item
        found, first_seen = _load_feed(name, url, timeout)
        return name, found, first_seen

    pool = ThreadPoolExecutor(max_workers=len(FEEDS))
    futures = {pool.submit(fetch, item): item[0] for item in FEEDS.items()}
    pending = set(futures)
    cancelled = False
    try:
        while pending:
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                break
            done, pending = wait(pending, timeout=0.05, return_when=FIRST_COMPLETED)
            for future in done:
                feed_name = futures[future]
                try:
                    name, found, first_seen = future.result()
                    feed_data[name] = (found, first_seen)
                except Exception as exc:
                    # Attribute outages to the individual feed rather than
                    # collapsing multiple providers into one exception bucket.
                    errors[feed_name] = f"{exc.__class__.__name__}: {str(exc)[:120]}"
    finally:
        if cancelled or (cancel_event is not None and cancel_event.is_set()):
            for future in pending:
                future.cancel()
            pool.shutdown(wait=False, cancel_futures=True)
        else:
            pool.shutdown(wait=True)

    if cancelled or (cancel_event is not None and cancel_event.is_set()):
        return {}
    return {
        ip: _build_reputation_result(ip, feed_data, errors, checked_at)
        for ip in addresses
    }


def lookup_public_reputation(value: str, *, timeout: float = 8.0) -> dict[str, Any]:
    """Check one public IP against independent credential-free threat feeds."""
    ip = str(ipaddress.ip_address(value.strip()))
    if not ipaddress.ip_address(ip).is_global:
        raise ValueError("Public reputation lookup requires a globally routable IP.")
    result = lookup_public_reputation_batch([ip], timeout=timeout)
    return result[ip]
