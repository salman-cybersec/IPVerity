"""Bounded enrichment of proxy exit IPs with provider-attributed metadata."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from ipverity.services.ip_lookup import lookup_ip
from ipverity.services.risk_score import calculate_risk

MAX_ENRICHED_EXIT_IPS = 25


def enrich_proxy_results(
    results: list[dict[str, Any]],
    *,
    max_unique_ips: int = MAX_ENRICHED_EXIT_IPS,
) -> list[dict[str, Any]]:
    """Enrich a bounded number of distinct successful exit IPs.

    Failed enrichment is non-fatal; proxy connectivity status remains intact.
    """
    if not 0 <= max_unique_ips <= MAX_ENRICHED_EXIT_IPS:
        raise ValueError(f"Enrichment limit must be between 0 and {MAX_ENRICHED_EXIT_IPS}.")
    unique_ips = list(dict.fromkeys(
        str(item["exit_ip"])
        for item in results
        if item.get("status") == "working" and item.get("exit_ip")
    ))[:max_unique_ips]
    lookups: dict[str, dict[str, Any]] = {}

    def fetch(address: str) -> tuple[str, dict[str, Any] | None]:
        try:
            return address, lookup_ip(address, timeout=3.0)
        except Exception:
            # Provider failures must not expose exception text or proxy credentials.
            return address, None

    if unique_ips:
        with ThreadPoolExecutor(max_workers=12) as pool:
            futures = [pool.submit(fetch, address) for address in unique_ips]
            for future in as_completed(futures):
                address, data = future.result()
                if data is not None:
                    lookups[address] = data

    for item in results:
        address = item.get("exit_ip")
        details = lookups.get(str(address)) if address else None
        if details:
            item.update({
                "country": details.get("country"),
                "region": details.get("region"),
                "city": details.get("city"),
                "isp": details.get("isp"),
                "organization": details.get("organization"),
                "asn": details.get("asn"),
                "is_proxy": details.get("is_proxy"),
                "is_vpn": details.get("is_vpn"),
                "is_tor": details.get("is_tor"),
                "intelligence_source": details.get("source"),
                "intelligence_checked_at": details.get("checked_at"),
            })
            item.update(calculate_risk(details))
        elif item.get("status") == "working":
            item["intelligence_note"] = (
                "Exit IP enrichment unavailable or beyond the per-batch enrichment limit."
            )
    return results
