"""Free public VPN/proxy CIDR evidence from community-maintained feeds."""
from __future__ import annotations
import ipaddress
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any
import httpx

FEEDS = {
    "X4BNet VPN IPv4": ("https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt", "VPN"),
    "X4BNet VPN IPv6": ("https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv6.txt", "VPN"),
    "FireHOL anonymous networks": ("https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_anonymous.netset", "Proxy / anonymizer"),
}
_CACHE_TTL = 43200
_CACHE_LOCK = threading.Lock()
_CACHE: dict[str, tuple[float, dict[tuple[int, int, int], str]]] = {}


def _parse_network_feed(body: str, category: str) -> dict[tuple[int, int, int], str]:
    entries = {}
    for line in body.splitlines():
        raw = line.split("#", 1)[0].strip()
        if not raw:
            continue
        try:
            network = ipaddress.ip_network(raw.split()[0].strip(",;"), strict=False)
        except ValueError:
            continue
        entries[(network.version, network.prefixlen, int(network.network_address))] = category
    return entries


def _load_feed(name: str, url: str, category: str, timeout: float):
    now = time.monotonic()
    with _CACHE_LOCK:
        cached = _CACHE.get(name)
        if cached and cached[0] > now:
            return cached[1]
    response = httpx.get(url, timeout=timeout, follow_redirects=True,
                         headers={"User-Agent": "IPVerity/0.1.0", "Accept": "text/plain"})
    response.raise_for_status()
    if len(response.content) > 25000000:
        raise ValueError("Public network feed exceeded the 25 MB safety limit.")
    parsed = _parse_network_feed(response.text, category)
    if not parsed:
        raise ValueError("Public network feed contained no valid CIDR entries.")
    with _CACHE_LOCK:
        _CACHE[name] = (now + _CACHE_TTL, parsed)
    return parsed


def lookup_vpn_proxy_evidence_batch(values: list[str] | tuple[str, ...], *, timeout: float = 8.0) -> dict[str, dict[str, Any]]:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValueError("timeout must be a positive number.")
    addresses = []
    for value in values:
        address = ipaddress.ip_address(str(value).strip())
        if address.is_global and str(address) not in addresses:
            addresses.append(str(address))
    if not addresses:
        return {}
    loaded = {}
    errors = {}
    with ThreadPoolExecutor(max_workers=len(FEEDS)) as pool:
        futures = {pool.submit(_load_feed, name, url, category, timeout): name
                   for name, (url, category) in FEEDS.items()}
        for future, name in ((future, name) for future, name in futures.items()):
            try:
                loaded[name] = future.result()
            except Exception as exc:
                errors[name] = str(exc)[:160]
    combined = {}
    source_by_key = {}
    for name, networks in loaded.items():
        for key, category in networks.items():
            combined[key] = category
            source_by_key.setdefault(key, []).append(name)
    checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    output = {}
    for value in addresses:
        address = ipaddress.ip_address(value)
        bits, numeric = address.max_prefixlen, int(address)
        matches = []
        for prefix in range(bits, -1, -1):
            mask = ((1 << prefix) - 1) << (bits - prefix) if prefix else 0
            key = (address.version, prefix, numeric & mask)
            category = combined.get(key)
            if category:
                network = ipaddress.ip_network((ipaddress.ip_address(key[2]), prefix), strict=False)
                for source in source_by_key.get(key, []):
                    matches.append({"source": source, "category": category, "matched_network": str(network)})
        output[value] = {
            "status": "available" if loaded else "unavailable",
            "checked_at": checked_at, "feeds_checked": len(loaded), "feeds_total": len(FEEDS),
            "feed_errors": errors, "matches": matches,
            "is_vpn": True if any(x["category"] == "VPN" for x in matches) else None,
            "is_proxy": True if any(x["category"] == "Proxy / anonymizer" for x in matches) else None,
            "sources": list(dict.fromkeys(x["source"] for x in matches)),
        }
    return output
