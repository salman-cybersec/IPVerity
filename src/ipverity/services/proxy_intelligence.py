"""Bounded enrichment of proxy exit IPs with provider-attributed metadata."""

from __future__ import annotations

from collections import OrderedDict
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, as_completed, wait
import threading
import time
from typing import Any

from ipverity.services.multi_source_lookup import lookup_ip_multi_source
from ipverity.services.risk_score import calculate_risk
from ipverity.services.public_reputation import lookup_public_reputation_batch
from ipverity.services.vpn_sources import lookup_vpn_proxy_evidence_batch
from ipverity.services.ipqualityscore import lookup_ipqualityscore
from ipverity.services.ffraud import lookup_ip_batch as lookup_ffraud_ip_batch
from ipverity.services.proxycheck import lookup_ip_batch as lookup_proxycheck_ip_batch
from ipverity.services.iplogs import lookup_iplogs
from ipverity.storage import reserve_provider_daily_queries
from ipverity.services.private_service import lookup_central_ffraud_batch
from ipverity.services.provider_enrichment import lookup_optional_provider_batch
from ipverity.services.credentials import get_provider_key, CredentialStoreError

MAX_ENRICHED_EXIT_IPS = 5000
INTELLIGENCE_CACHE_TTL_SECONDS = 900
INTELLIGENCE_CACHE_MAX_ENTRIES = 10000

# Successful public-IP lookups are reused across batches. This avoids repeatedly
# querying the same exit IP when users scan rotating sessions from one gateway.
_intelligence_cache: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
_intelligence_cache_lock = threading.Lock()


def _cached_lookup(address: str) -> dict[str, Any] | None:
    now = time.monotonic()
    with _intelligence_cache_lock:
        entry = _intelligence_cache.get(address)
        if entry is None:
            return None
        expires_at, data = entry
        if expires_at <= now:
            del _intelligence_cache[address]
            return None
        _intelligence_cache.move_to_end(address)
        return dict(data)


def _store_lookup(address: str, data: dict[str, Any]) -> None:
    now = time.monotonic()
    with _intelligence_cache_lock:
        # Remove expired entries before applying the LRU capacity limit so dead
        # records cannot evict still-valid lookups unnecessarily.
        expired = [
            key for key, (expires_at, _) in _intelligence_cache.items()
            if expires_at <= now
        ]
        for key in expired:
            del _intelligence_cache[key]
        _intelligence_cache[address] = (
            now + INTELLIGENCE_CACHE_TTL_SECONDS, dict(data)
        )
        _intelligence_cache.move_to_end(address)
        while len(_intelligence_cache) > INTELLIGENCE_CACHE_MAX_ENTRIES:
            _intelligence_cache.popitem(last=False)


def _classify_proxy_type(details: dict[str, Any], reputation: dict[str, Any] | None = None) -> str:
    """Return the normalized proxy class for every bulk-enriched exit IP."""
    reputation = reputation if isinstance(reputation, dict) else {}
    flags = {key: details.get(key) is True for key in (
        "is_proxy", "is_vpn", "is_tor", "is_hosting", "is_relay", "is_residential_proxy"
    )}
    if reputation.get("is_tor") is True:
        flags["is_tor"] = True
    raw_type = str(details.get("proxy_type") or "").strip().casefold().replace("_", " ")
    if flags["is_residential_proxy"] or ("residential" in raw_type and "proxy" in raw_type):
        return "Residential proxy"
    if flags["is_tor"]:
        return "Tor"
    if flags["is_vpn"]:
        return "VPN"
    if flags["is_proxy"] and flags["is_hosting"]:
        return "Datacenter proxy"
    if flags["is_proxy"]:
        return str(details.get("proxy_type") or "Proxy").replace("_", " ").strip().title()
    if flags["is_hosting"]:
        return "Hosting / datacenter"
    if flags["is_relay"]:
        return "Relay"
    return "Not detected"


def _lookup_iplogs_batch(
    addresses: list[str], *, cancel_event: threading.Event | None = None
) -> dict[str, dict[str, Any]]:
    """Query free IPLogs signals with bounded concurrency for bulk exit IPs."""
    found: dict[str, dict[str, Any]] = {}

    def fetch(address: str) -> tuple[str, dict[str, Any] | None]:
        try:
            return address, lookup_iplogs(address, timeout=6.0)
        except Exception:
            return address, None

    pool = ThreadPoolExecutor(max_workers=8)
    futures = {
        pool.submit(fetch, address): address
        for address in addresses
        if cancel_event is None or not cancel_event.is_set()
    }
    try:
        # Do not let a slow public feed stall a 5,000-entry batch. Collect
        # responses that finish promptly and leave the rest explicitly unknown.
        done, pending = wait(futures, timeout=3.0)
        for future in done:
            try:
                address, data = future.result()
            except Exception:
                continue
            if data and data.get("status") == "available":
                found[address] = data
        for future in pending:
            future.cancel()
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return found


def enrich_proxy_results(
    results: list[dict[str, Any]],
    *,
    max_unique_ips: int = MAX_ENRICHED_EXIT_IPS,
    cancel_event: threading.Event | None = None,
    ipqs_api_key: str | None = None,
    ffraud_api_key: str | None = None,
    private_device_token: str | None = None,
    proxycheck_api_key: str | None = None,
) -> list[dict[str, Any]]:
    """Enrich a bounded number of distinct successful exit IPs.

    Failed enrichment is non-fatal; proxy connectivity status remains intact.
    """
    if isinstance(max_unique_ips, bool) or not isinstance(max_unique_ips, int) or not 0 <= max_unique_ips <= MAX_ENRICHED_EXIT_IPS:
        raise ValueError(f"Enrichment limit must be an integer between 0 and {MAX_ENRICHED_EXIT_IPS}.")
    unique_ips = list(dict.fromkeys(
        str(item["exit_ip"])
        for item in results
        if item.get("status") == "working" and item.get("exit_ip")
    ))[:max_unique_ips]
    optional_credentials: dict[str, str] = {}
    for provider_id in ("greynoise", "virustotal", "otx", "ip2proxy", "scamalytics"):
        try:
            configured_key = get_provider_key(provider_id)
        except CredentialStoreError:
            configured_key = None
        if configured_key:
            optional_credentials[provider_id] = configured_key
    optional_by_ip: dict[str, dict[str, Any]] = {}
    if optional_credentials and unique_ips and (cancel_event is None or not cancel_event.is_set()):
        try:
            optional_by_ip = lookup_optional_provider_batch(unique_ips, optional_credentials, timeout=6.0)
        except Exception:
            optional_by_ip = {}

    lookups: dict[str, dict[str, Any]] = {}
    uncached_ips: list[str] = []
    for address in unique_ips:
        cached = _cached_lookup(address)
        if cached is None:
            uncached_ips.append(address)
        else:
            lookups[address] = cached

    def fetch(address: str) -> tuple[str, dict[str, Any] | None]:
        try:
            data = lookup_ip_multi_source(address, timeout=8.0)
            return address, data
        except Exception:
            # Provider failures must not expose exception text or proxy credentials.
            return address, None

    if uncached_ips:
        pool = ThreadPoolExecutor(max_workers=6)
        futures = {
            pool.submit(fetch, address): address
            for address in uncached_ips
            if cancel_event is None or not cancel_event.is_set()
        }
        pending = set(futures)
        cancelled = False
        try:
            while pending:
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    break
                done, pending = wait(pending, timeout=0.05, return_when=FIRST_COMPLETED)
                for future in done:
                    if future.cancelled():
                        continue
                    try:
                        address, data = future.result()
                    except Exception:
                        continue
                    if data is not None:
                        lookups[address] = data
                        _store_lookup(address, data)
        finally:
            if cancelled or (cancel_event is not None and cancel_event.is_set()):
                for future in pending:
                    future.cancel()
                # Running lookups have a finite 3-second HTTP timeout. Do not
                # block the UI worker while those already-started calls unwind.
                pool.shutdown(wait=False, cancel_futures=True)
            else:
                pool.shutdown(wait=True)

    # FFraud supports authenticated batches of up to 100 IPs. Chunk the
    # unique exit IPs so a 5,000-IP proxy run needs at most 50 provider calls.
    ffraud_by_ip: dict[str, dict[str, Any]] = {}
    if (private_device_token or ffraud_api_key) and unique_ips and (cancel_event is None or not cancel_event.is_set()):
        for offset in range(0, len(unique_ips), 100):
            if cancel_event is not None and cancel_event.is_set():
                break
            chunk = unique_ips[offset:offset + 100]
            try:
                if private_device_token:
                    rows = lookup_central_ffraud_batch(chunk, device_token=private_device_token)
                elif ffraud_api_key:
                    rows = lookup_ffraud_ip_batch(chunk, api_key=ffraud_api_key, timeout=12.0)
                else:
                    rows = []
                for row in rows:
                    if isinstance(row, dict) and row.get("status") == "available" and row.get("ip"):
                        ffraud_by_ip[str(row["ip"])] = row
            except Exception:
                # Keep proxy connectivity and other intelligence sources usable.
                # A locally configured FFraud key remains a fallback if central
                # service delivery is unavailable.
                if private_device_token and ffraud_api_key:
                    try:
                        rows = lookup_ffraud_ip_batch(chunk, api_key=ffraud_api_key, timeout=12.0)
                        for row in rows:
                            if isinstance(row, dict) and row.get("status") == "available" and row.get("ip"):
                                ffraud_by_ip[str(row["ip"])] = row
                    except Exception:
                        pass

    # ProxyCheck v3 batch checks are authenticated only. Keep a conservative
    # 1,000-query UTC-day ceiling in the local database so repeated scans cannot
    # silently exceed the provider's published free registered allowance.
    proxycheck_by_ip: dict[str, dict[str, Any]] = {}
    if proxycheck_api_key and unique_ips and (cancel_event is None or not cancel_event.is_set()):
        try:
            reserved = reserve_provider_daily_queries(
                "proxycheck", len(unique_ips), 1000
            )
            for offset in range(0, reserved, 1000):
                if cancel_event is not None and cancel_event.is_set():
                    break
                chunk = unique_ips[offset:min(offset + 1000, reserved)]
                rows = lookup_proxycheck_ip_batch(
                    chunk, api_key=proxycheck_api_key, timeout=30.0
                )
                for row in rows:
                    if isinstance(row, dict) and row.get("ip"):
                        proxycheck_by_ip[str(row["ip"])] = row
        except Exception:
            # Quota storage or provider failures must not invalidate connectivity.
            proxycheck_by_ip = {}

    # These independent enrichment sources used to run one after another.
    # Run their bounded batch workers concurrently so a slow public feed does
    # not delay unrelated provider evidence. Each source keeps its own limits,
    # timeout, failure isolation, and output mapping.
    ipqs_by_ip: dict[str, dict[str, Any]] = {}
    reputation_by_ip: dict[str, dict[str, Any]] = {}
    vpn_evidence_by_ip: dict[str, dict[str, Any]] = {}
    iplogs_by_ip: dict[str, dict[str, Any]] = {}

    def load_ipqs() -> dict[str, dict[str, Any]]:
        if not (ipqs_api_key and unique_ips and (cancel_event is None or not cancel_event.is_set())):
            return {}

        def fetch_ipqs(address: str) -> tuple[str, dict[str, Any]]:
            try:
                return address, lookup_ipqualityscore(address, api_key=ipqs_api_key, timeout=8.0)
            except Exception:
                return address, {"provider": "IPQualityScore", "status": "unavailable", "error_code": "lookup_failed"}

        found: dict[str, dict[str, Any]] = {}
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = {pool.submit(fetch_ipqs, address): address for address in unique_ips}
            for future in as_completed(futures):
                if cancel_event is not None and cancel_event.is_set():
                    break
                try:
                    address, data = future.result()
                    found[address] = data
                except Exception:
                    continue
        return found

    def load_reputation() -> dict[str, dict[str, Any]]:
        if not unique_ips or (cancel_event is not None and cancel_event.is_set()):
            return {}
        try:
            return lookup_public_reputation_batch(
                unique_ips, timeout=8.0, cancel_event=cancel_event
            )
        except Exception:
            # Feed outages must never turn a working proxy into a failed check.
            return {}

    def load_vpn_evidence() -> dict[str, dict[str, Any]]:
        if not unique_ips or (cancel_event is not None and cancel_event.is_set()):
            return {}
        try:
            return lookup_vpn_proxy_evidence_batch(unique_ips, timeout=8.0)
        except Exception:
            return {}

    def load_iplogs() -> dict[str, dict[str, Any]]:
        if not unique_ips or (cancel_event is not None and cancel_event.is_set()):
            return {}
        try:
            return _lookup_iplogs_batch(unique_ips, cancel_event=cancel_event)
        except Exception:
            return {}

    provider_jobs = {}
    with ThreadPoolExecutor(max_workers=4) as provider_pool:
        provider_jobs[provider_pool.submit(load_ipqs)] = "ipqs"
        provider_jobs[provider_pool.submit(load_reputation)] = "reputation"
        provider_jobs[provider_pool.submit(load_vpn_evidence)] = "vpn"
        provider_jobs[provider_pool.submit(load_iplogs)] = "iplogs"
        for future in as_completed(provider_jobs):
            source = provider_jobs[future]
            try:
                data = future.result()
            except Exception:
                data = {}
            if source == "ipqs":
                ipqs_by_ip = data
            elif source == "reputation":
                reputation_by_ip = data
            elif source == "vpn":
                vpn_evidence_by_ip = data
            elif source == "iplogs":
                iplogs_by_ip = data

    for item in results:
        address = item.get("exit_ip")
        details = lookups.get(str(address)) if address else None
        ipqs = ipqs_by_ip.get(str(address)) if address else None
        ffraud = ffraud_by_ip.get(str(address)) if address else None
        proxycheck = proxycheck_by_ip.get(str(address)) if address else None
        iplogs = iplogs_by_ip.get(str(address)) if address else None
        optional_evidence = optional_by_ip.get(str(address), {}) if address else {}
        # A successful key-backed reputation response is still useful when
        # both free geolocation checks fail. Do not discard independent evidence.
        if not details and (
            (isinstance(ipqs, dict) and ipqs.get("status") == "available")
            or (isinstance(ffraud, dict) and ffraud.get("status") == "available")
            or (isinstance(proxycheck, dict) and proxycheck.get("status") == "available")
            or bool(optional_evidence)
        ):
            details = {
                "ip": str(address),
                "source": "IPVerity consolidated intelligence",
                "provider_count": 0,
                "provider_results": {},
                "provider_field_coverage_summary": "IPVerity consolidated coverage includes key-backed evidence",
                "verification_coverage": "IPVerity returned a verified intelligence result.",
            }
        if details:
            if ipqs is not None:
                details["ipqualityscore"] = ipqs
                if ipqs.get("status") == "available":
                    for field in ("is_proxy", "is_vpn", "is_tor", "isp", "organization", "asn", "country", "region", "city"):
                        if ipqs.get(field) is not None:
                            details[field] = ipqs[field]
                    details["ipqualityscore_fraud_score"] = ipqs.get("fraud_score")
            if isinstance(ffraud, dict) and ffraud.get("status") == "available":
                details["ffraud"] = ffraud
                details["provider_results"] = dict(details.get("provider_results") or {})
                details["provider_results"]["FFraud"] = {
                    key: ffraud.get(key) for key in (
                        "fraud_score", "risk", "is_proxy", "is_vpn", "is_tor",
                        "is_hosting", "is_relay", "is_residential_proxy",
                        "is_abuser", "confidence", "asn", "isp", "organization",
                    )
                }
                for field in (
                    "is_proxy", "is_vpn", "is_tor", "is_hosting", "is_relay",
                    "is_residential_proxy", "isp", "organization", "asn",
                    "country", "region", "city", "latitude", "longitude",
                ):
                    value = ffraud.get(field)
                    if value is not None and (details.get(field) is None or value is True):
                        details[field] = value
            if optional_evidence:
                details["optional_provider_results"] = optional_evidence
                details["provider_results"] = dict(details.get("provider_results") or {})
                for provider_id, provider_data in optional_evidence.items():
                    details["provider_results"][provider_data.get("provider", provider_id)] = provider_data
                    if provider_id == "ip2proxy" and provider_data.get("is_proxy") is True:
                        details["is_proxy"] = True
                    if provider_id == "virustotal":
                        details["virustotal_malicious"] = provider_data.get("malicious")
                        details["virustotal_suspicious"] = provider_data.get("suspicious")
                    if provider_id == "otx":
                        details["otx_pulse_count"] = provider_data.get("pulse_count")
                    if provider_id == "scamalytics":
                        details["scamalytics_fraud_score"] = provider_data.get("fraud_score")
            if isinstance(iplogs, dict):
                details["iplogs"] = iplogs
                for field in ("is_proxy", "is_vpn", "is_tor", "is_relay", "is_hosting", "is_residential_proxy"):
                    if iplogs.get(field) is True:
                        details[field] = True
                if iplogs.get("proxy_type"):
                    details["proxy_type"] = iplogs["proxy_type"]
                if iplogs.get("is_residential_proxy") is True:
                    details["is_proxy"] = True
                for field in ("asn", "organization", "country", "city"):
                    if details.get(field) in (None, "") and iplogs.get(field) not in (None, ""):
                        details[field] = iplogs[field]
            if isinstance(proxycheck, dict):
                details["proxycheck"] = proxycheck
                details["provider_results"] = dict(details.get("provider_results") or {})
                details["provider_results"]["Network intelligence"] = {
                    key: proxycheck.get(key) for key in (
                        "risk_score", "confidence", "is_proxy", "is_vpn", "is_tor",
                        "is_hosting", "is_scraper", "is_compromised", "is_anonymous",
                        "asn", "isp", "organization",
                    )
                }
                for field in (
                    "is_proxy", "is_vpn", "is_tor", "is_hosting",
                    "isp", "organization", "asn", "country", "region",
                    "city", "latitude", "longitude",
                ):
                    value = proxycheck.get(field)
                    if value is not None and (details.get(field) is None or value is True):
                        details[field] = value
            reputation = reputation_by_ip.get(str(address))
            if reputation is not None:
                item["reputation"] = reputation
            item.update({
                "country": details.get("country"),
                "region": details.get("region"),
                "city": details.get("city"),
                "isp": details.get("isp"),
                "organization": details.get("organization"),
                "asn": details.get("asn"),
                "is_proxy": details.get("is_proxy"),
                "is_vpn": details.get("is_vpn"),
                "is_tor": (True if reputation and reputation.get("is_tor") is True else details.get("is_tor")),
                "is_hosting": details.get("is_hosting"),
                "is_relay": details.get("is_relay"),
                "is_residential_proxy": details.get("is_residential_proxy"),
                "proxy_type": details.get("proxy_type"),
                "iplogs_status": (details.get("iplogs") or {}).get("status"),
                "intelligence_source": details.get("source"),
                "intelligence_provider_count": details.get("provider_count"),
                "intelligence_provider_status": details.get("provider_status"),
                "intelligence_provider_errors": details.get("provider_errors"),
                "intelligence_field_coverage": details.get("provider_field_coverage_summary"),
                "intelligence_comparison": details.get("source_differences"),
                "intelligence_checked_at": details.get("checked_at"),
                "ipqualityscore": details.get("ipqualityscore"),
                "ipqualityscore_fraud_score": details.get("ipqualityscore_fraud_score"),
                "ipqualityscore_status": (details.get("ipqualityscore") or {}).get("status"),
                "ffraud": details.get("ffraud"),
                "ffraud_fraud_score": (details.get("ffraud") or {}).get("fraud_score"),
                "ffraud_status": (details.get("ffraud") or {}).get("status"),
                "proxycheck": details.get("proxycheck"),
                "proxycheck_status": (details.get("proxycheck") or {}).get("status"),
                "optional_provider_results": details.get("optional_provider_results", {}),
                "virustotal_malicious": details.get("virustotal_malicious"),
                "virustotal_suspicious": details.get("virustotal_suspicious"),
                "otx_pulse_count": details.get("otx_pulse_count"),
                "scamalytics_fraud_score": details.get("scamalytics_fraud_score"),
                "public_feed_matches": (
                    reputation.get("public_feed_matches_count", 0)
                    if reputation else None
                ),
                "public_feed_evidence": (
                    reputation.get("evidence_count", 0)
                    if reputation else None
                ),
            })
            risk_details = dict(details)
            if reputation and reputation.get("is_tor") is True:
                risk_details["is_tor"] = True
            item.update(calculate_risk(risk_details, reputation))
            item["proxy_type"] = _classify_proxy_type(risk_details, reputation)
            if item["proxy_type"] == "Residential proxy":
                item["is_proxy"] = True
                item["is_residential_proxy"] = True
        elif item.get("status") == "working":
            item["intelligence_note"] = (
                "No verified intelligence fields were returned for this exit IP."
            )

    # Independent public VPN/proxy lists add positive evidence without turning
    # a missing match or unavailable feed into a negative verdict.
    for item in results:
        address = str(item.get("exit_ip") or "")
        evidence = vpn_evidence_by_ip.get(address)
        if not evidence:
            continue
        item["vpn_proxy_evidence"] = evidence.get("matches", [])
        item["vpn_proxy_sources"] = evidence.get("sources", [])
        item["vpn_proxy_feed_status"] = evidence.get("status")
        item["vpn_proxy_feeds_checked"] = evidence.get("feeds_checked")
        if evidence.get("is_vpn") is True:
            item["is_vpn"] = True
        if evidence.get("is_proxy") is True:
            item["is_proxy"] = True
        if evidence.get("is_vpn") is True or evidence.get("is_proxy") is True:
            item.update(calculate_risk({
                "is_vpn": item.get("is_vpn"),
                "is_proxy": item.get("is_proxy"),
                "is_tor": item.get("is_tor"),
                "is_hosting": item.get("is_hosting"),
                "is_relay": item.get("is_relay"),
                "is_residential_proxy": item.get("is_residential_proxy"),
                "ffraud": item.get("ffraud"),
                "ffraud_fraud_score": item.get("ffraud_fraud_score"),
                "ipqualityscore_fraud_score": item.get("ipqualityscore_fraud_score"),
                "virustotal_malicious": item.get("virustotal_malicious"),
                "virustotal_suspicious": item.get("virustotal_suspicious"),
                "scamalytics_fraud_score": item.get("scamalytics_fraud_score"),
            }, item.get("reputation")))
        item["proxy_type"] = _classify_proxy_type(item, item.get("reputation"))
        if item["proxy_type"] == "Residential proxy":
            item["is_proxy"] = True
            item["is_residential_proxy"] = True
    return results
