"""Bounded connectivity checks for proxies the operator is authorized to test.

Only a single controlled HTTPS egress endpoint is contacted through each
configured proxy. Credentials are never included in result records or errors.
"""
from __future__ import annotations

import asyncio
import ipaddress
import math
import re
import socket
import ssl
import time
import threading
from typing import Any, Callable
from urllib.parse import quote

import httpx
from httpx_socks import AsyncProxyTransport

from ipverity.services.proxy_parser import ProxyEndpoint

DEFAULT_TEST_URL = "https://api.ipify.org"
FALLBACK_TEST_URLS = (DEFAULT_TEST_URL, "https://api64.ipify.org", "https://checkip.amazonaws.com", "https://ipv4.icanhazip.com")
MAX_CONCURRENCY = 250

_FAILURE_GUIDANCE = {
    "timeout": ("network_timeout", "The proxy did not respond within the configured timeout; retry or increase timeout."),
    "connection_error": ("connectivity", "Check proxy host, port, availability, and local network access."),
    "proxy_connection_error": ("proxy_protocol", "Check proxy protocol compatibility and proxy server availability."),
    "proxy_dns_error": ("dns_resolution", "The proxy gateway hostname could not be resolved; verify its spelling and your DNS/network connection."),
    "proxy_tls_error": ("tls_handshake", "The proxy TLS handshake or certificate validation failed; verify the HTTPS proxy endpoint and certificate configuration."),
    "authentication_required": ("authentication", "Verify proxy credentials and authentication configuration."),
    "invalid_exit_ip": ("response_validation", "The proxy response did not contain a valid IP address."),
    "non_global_exit_ip": ("response_validation", "The proxy returned a non-public IP; review proxy routing."),
    "request_or_response_error": ("request_error", "Check proxy compatibility and the external check endpoint."),
    "unexpected_error": ("internal", "Review logs locally; sensitive exception details are intentionally hidden."),
}

def _has_dns_resolution_error(exc: BaseException) -> bool:
    """Detect DNS resolver failures without exposing low-level error details."""
    pending = [exc]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, socket.gaierror):
            return True
        cause = getattr(current, "__cause__", None)
        context = getattr(current, "__context__", None)
        if cause is not None:
            pending.append(cause)
        if context is not None:
            pending.append(context)
    return False


def _has_tls_error(exc: BaseException) -> bool:
    """Detect TLS/certificate failures through wrapped transport exceptions."""
    pending = [exc]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, ssl.SSLError):
            return True
        cause = getattr(current, "__cause__", None)
        context = getattr(current, "__context__", None)
        if cause is not None:
            pending.append(cause)
        if context is not None:
            pending.append(context)
    return False


def _add_failure_guidance(result: dict[str, Any]) -> dict[str, Any]:
    code = result.get("error_code")
    if code:
        category, recommendation = _FAILURE_GUIDANCE.get(
            code, ("http_error", "Review the proxy response and retry if the issue is transient."),
        )
        result["failure_category"] = category
        result["recommendation"] = recommendation
    else:
        result["failure_category"] = None
        result["recommendation"] = None
    return result



class BatchCheckCancelled(asyncio.CancelledError):
    """Cancellation carrying safely completed results and batch progress."""

    def __init__(self, completed_results: list[dict[str, Any] | None], total: int):
        super().__init__("Proxy batch cancelled.")
        self.completed_results = completed_results
        self.completed_count = sum(item is not None for item in completed_results)
        self.total = total


def _proxy_url(endpoint: ProxyEndpoint) -> str:
    auth = ""
    if endpoint.username is not None:
        auth = f"{quote(endpoint.username, safe='')}:{quote(endpoint.password or '', safe='')}@"
    host = f"[{endpoint.host}]" if ":" in endpoint.host else endpoint.host
    return f"{endpoint.scheme}://{auth}{host}:{endpoint.port}"


def _is_ipv4_host(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).version == 4
    except ValueError:
        return False


def _result_base(endpoint: ProxyEndpoint) -> dict[str, Any]:
    return {
        "proxy": endpoint.masked,
        "input_format": endpoint.input_format,
        "source_line_number": endpoint.source_line_number,
        "protocol": endpoint.scheme,
        "proxy_ip_version": (
            "IPv6" if ":" in endpoint.host else
            "IPv4" if _is_ipv4_host(endpoint.host) else "Hostname"
        ),
        "status": "failed",
        "exit_ip": None,
        "latency_ms": None,
        "error_code": None,
        "failure_category": None,
        "recommendation": None,
    }


async def _check_proxy_endpoint(
    endpoint: ProxyEndpoint,
    *,
    test_url: str,
    timeout: float = 4.0,
    connect_timeout: float | None = None,
) -> dict[str, Any]:
    """Check one proxy against one HTTPS egress-IP endpoint."""
    result = _result_base(endpoint)
    valid_timeout = (
        isinstance(timeout, (int, float))
        and not isinstance(timeout, bool)
        and math.isfinite(timeout)
        and 0.5 <= timeout <= 60
    )
    valid_connect_timeout = (
        connect_timeout is None
        or (
            isinstance(connect_timeout, (int, float))
            and not isinstance(connect_timeout, bool)
            and math.isfinite(connect_timeout)
            and 0.1 <= connect_timeout <= 60
        )
    )
    if not valid_timeout or not valid_connect_timeout:
        result["error_code"] = "invalid_timeout"
        return _add_failure_guidance(result)
    effective_connect_timeout = min(timeout, connect_timeout if connect_timeout is not None else 2.5)
    started = time.perf_counter()
    try:
        client_options = {
            "timeout": httpx.Timeout(timeout, connect=effective_connect_timeout, pool=0.5),
            "trust_env": False,
            "follow_redirects": False,
            "headers": {
                "User-Agent": "IPVerity/0.1.0",
                "Accept": "text/plain",
                # The endpoint returns only a short IP string; avoid compression
                # negotiation and decompression work for every proxy request.
                "Accept-Encoding": "identity",
            },
            # Each client checks exactly one proxy and is closed immediately.
            # Disable idle keep-alive sockets and cap the per-proxy pool to one
            # connection; batch parallelism is managed by the outer worker pool.
            "limits": httpx.Limits(max_connections=1, max_keepalive_connections=0),
        }
        proxy_url = _proxy_url(endpoint)
        if endpoint.scheme == "socks4":
            # HTTPX's built-in proxy transport supports SOCKS5 but not SOCKS4.
            # httpx-socks supplies the compatible async SOCKS4 transport.
            transport = AsyncProxyTransport.from_url(proxy_url)
            client_context = httpx.AsyncClient(transport=transport, **client_options)
        else:
            client_context = httpx.AsyncClient(proxy=proxy_url, **client_options)
        async with client_context as client:
            async with asyncio.timeout(timeout + 0.5):
                async with client.stream("GET", test_url) as response:
                    result["latency_ms"] = round((time.perf_counter() - started) * 1000, 2)
                    if response.status_code == 407:
                        result["error_code"] = "authentication_required"
                        return _add_failure_guidance(result)
                    response.raise_for_status()
                    # Valid IP text is at most 45 bytes. Bound reads so a broken
                    # endpoint cannot make every worker download a large page.
                    body = bytearray()
                    async for chunk in response.aiter_bytes(chunk_size=64):
                        body.extend(chunk)
                        if len(body) > 64:
                            result["error_code"] = "invalid_exit_ip"
                            return _add_failure_guidance(result)
        raw_ip = body.decode("ascii", errors="strict").strip()
        try:
            exit_ip = ipaddress.ip_address(raw_ip)
        except ValueError:
            result["error_code"] = "invalid_exit_ip"
            return _add_failure_guidance(result)
        if not exit_ip.is_global:
            result["error_code"] = "non_global_exit_ip"
            return _add_failure_guidance(result)
        result["status"] = "working"
        result["exit_ip"] = str(exit_ip)
        return result
    except (httpx.TimeoutException, TimeoutError):
        result["latency_ms"] = round((time.perf_counter() - started) * 1000, 2)
        result["error_code"] = "timeout"
    except (httpx.ProxyError, httpx.NetworkError, httpx.RemoteProtocolError) as exc:
        # Proxy transports may wrap DNS/TLS failures as ProxyError rather than
        # ConnectError. Inspect the cause chain before using the generic class.
        if _has_dns_resolution_error(exc):
            result["error_code"] = "proxy_dns_error"
        elif _has_tls_error(exc):
            result["error_code"] = "proxy_tls_error"
        elif isinstance(exc, httpx.ProxyError):
            result["error_code"] = "proxy_connection_error"
        else:
            result["error_code"] = "connection_error"
    except httpx.HTTPStatusError as exc:
        result["error_code"] = f"http_{exc.response.status_code}"
    except (httpx.HTTPError, ValueError, TypeError):
        result["error_code"] = "request_or_response_error"
    except Exception:
        # Do not expose exception text: proxy URLs may contain credentials.
        result["error_code"] = "unexpected_error"
    finally:
        # Record elapsed time for failures too, so reports can compare outcomes.
        if result["latency_ms"] is None:
            result["latency_ms"] = round((time.perf_counter() - started) * 1000, 2)
    return _add_failure_guidance(result)


async def check_proxy(
    endpoint: ProxyEndpoint,
    *,
    timeout: float = 4.0,
    connect_timeout: float | None = None,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Try independent HTTPS egress services before declaring a proxy failed."""
    attempts: list[dict[str, Any]] = []
    last_result: dict[str, Any] | None = None
    for endpoint_index, test_url in enumerate(FALLBACK_TEST_URLS):
        if cancel_event is not None and cancel_event.is_set():
            break
        if endpoint_index:
            # Give the UI cancellation monitor a chance to stop a long batch.
            await asyncio.sleep(0.1)
            if cancel_event is not None and cancel_event.is_set():
                break
        checked = await _check_proxy_endpoint(endpoint, test_url=test_url, timeout=timeout, connect_timeout=connect_timeout)
        attempts.append({"endpoint": test_url, "status": checked.get("status"), "error_code": checked.get("error_code")})
        last_result = checked
        # A timeout is an inconclusive proxy response, not evidence that the
        # proxy is dead. Stop cycling through four public egress services:
        # doing so multiplies the timeout for every slow residential gateway.
        # The batch layer may perform a bounded retry, then keep it Slow /
        # Unverified instead of counting it as a hard failure.
        if checked.get("error_code") == "timeout":
            checked["status"] = "slow"
            checked["slow_reason"] = "Proxy did not respond within this check window; connectivity is unverified, not confirmed dead."
            checked["check_endpoint"] = test_url
            checked["endpoint_attempts"] = attempts
            checked["endpoint_attempt_count"] = len(attempts)
            return checked
        # A 407 is a proxy credential failure, not a failed check service.
        if checked.get("error_code") == "authentication_required":
            break
        if checked.get("status") == "working":
            checked["check_endpoint"] = test_url
            checked["endpoint_attempts"] = attempts
            checked["endpoint_attempt_count"] = len(attempts)
            return checked
    result = last_result or _result_base(endpoint)
    result["check_endpoint"] = None
    result["endpoint_attempts"] = attempts
    result["endpoint_attempt_count"] = len(attempts)
    # A timeout is not proof that the proxy is dead. Keep it in a separate
    # unverified/slow state so the UI does not count a slow gateway as a hard
    # failure or falsely claim that it is working.
    retryable_errors = {
        "timeout", "connection_error", "proxy_connection_error",
        "proxy_dns_error", "http_429", "http_500", "http_502",
        "http_503", "http_504",
    }
    observed_errors = {str(item.get("error_code") or "") for item in attempts}
    if (
        "timeout" in observed_errors
        and observed_errors
        and observed_errors.issubset(retryable_errors)
        and result.get("error_code") != "authentication_required"
    ):
        result["status"] = "slow"
        result["slow_reason"] = "No egress endpoint responded before timeout; proxy remains unverified."
    return result


async def check_proxy_batch(
    endpoints: list[ProxyEndpoint],
    *,
    concurrency: int = 100,
    timeout: float = 4.0,
    connect_timeout: float | None = None,
    retry_attempts: int = 0,
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[int, int], None] | None = None,
    result_callback: Callable[[dict[str, Any], int, int], None] | None = None,
) -> list[dict[str, Any]]:
    """Check a bounded batch with cooperative cancellation and progress updates."""
    if (
        isinstance(concurrency, bool)
        or not isinstance(concurrency, int)
        or not 1 <= concurrency <= MAX_CONCURRENCY
    ):
        raise ValueError(f"Concurrency must be an integer between 1 and {MAX_CONCURRENCY}.")
    if len(endpoints) > 5000:
        raise ValueError("A proxy batch cannot exceed 5,000 entries.")
    if (
        isinstance(retry_attempts, bool)
        or not isinstance(retry_attempts, int)
        or not 0 <= retry_attempts <= 2
    ):
        raise ValueError("Retry attempts must be an integer between 0 and 2.")
    if (
        not isinstance(timeout, (int, float))
        or isinstance(timeout, bool)
        or not math.isfinite(timeout)
        or not 0.5 <= timeout <= 60
    ):
        raise ValueError("Timeout must be a finite number between 0.5 and 60 seconds.")
    if connect_timeout is not None and (
        not isinstance(connect_timeout, (int, float))
        or isinstance(connect_timeout, bool)
        or not math.isfinite(connect_timeout)
        or not 0.1 <= connect_timeout <= 60
    ):
        raise ValueError("Connect timeout must be a finite number between 0.1 and 60 seconds.")
    # A fixed worker pool claims input indexes lazily. This avoids allocating and
    # filling a second queue with up to 5,000 endpoint objects while keeping
    # task count strictly bounded by the configured concurrency.
    results: list[dict[str, Any] | None] = [None] * len(endpoints)
    completed = 0
    next_index = 0
    # Workers run on one asyncio event loop. Claiming an index contains no
    # await point, so this short synchronous section is atomic between tasks;
    # an asyncio.Lock would add a lock acquisition for every proxy without
    # protecting any concurrently executing code.
    # Progress drives Qt widgets and is much cheaper when coalesced. Live
    # result callbacks remain per-proxy so the table still updates immediately.
    progress_every = 10
    progress_interval = 0.1
    last_progress_completed = 0
    last_progress_at = time.perf_counter()

    async def worker() -> None:
        nonlocal completed, next_index, last_progress_completed, last_progress_at
        while True:
            if cancel_event is not None and cancel_event.is_set():
                return
            if next_index >= len(endpoints):
                return
            index = next_index
            next_index += 1
            # Cancellation may arrive after an index is claimed. Leave that
            # slot empty so the caller can safely offer it for resume.
            if cancel_event is not None and cancel_event.is_set():
                return
            attempt = 0
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    return
                checked = await check_proxy(
                    endpoints[index], timeout=timeout, connect_timeout=connect_timeout,
                    cancel_event=cancel_event,
                )
                error_code = str(checked.get("error_code") or "")
                transient_http_status = False
                if error_code.startswith("http_"):
                    try:
                        status_code = int(error_code[5:])
                        transient_http_status = status_code in {429, 500, 502, 503, 504}
                    except ValueError:
                        transient_http_status = False
                # A rate-limited egress endpoint may recover on a later attempt;
                # use bounded backoff instead of dropping a proxy result.
                retryable = error_code in {
                    "timeout", "connection_error", "proxy_connection_error",
                    # Gateway DNS failures can be transient resolver hiccups.
                    "proxy_dns_error",
                } or transient_http_status
                if not retryable or attempt >= retry_attempts:
                    checked["retry_count"] = attempt + max(0, int(checked.get("endpoint_attempt_count", 1)) - 1)
                    results[index] = calculate_proxy_quality(checked)
                    break
                attempt += 1
                # Small bounded backoff avoids hammering a temporarily unavailable
                # proxy while keeping cancellation responsive.
                await asyncio.sleep(0.2 * attempt)
            completed += 1
            if result_callback is not None:
                try:
                    result_callback(results[index], completed, len(endpoints))
                except Exception:
                    # UI/reporting callbacks must not abort network checks.
                    pass
            if progress_callback is not None:
                now = time.perf_counter()
                should_report_progress = (
                    completed == len(endpoints)
                    or completed - last_progress_completed >= progress_every
                    or now - last_progress_at >= progress_interval
                )
                if should_report_progress:
                    try:
                        progress_callback(completed, len(endpoints))
                    except Exception:
                        # UI/reporting callbacks must not abort network checks.
                        pass
                    last_progress_completed = completed
                    last_progress_at = now

    worker_count = min(concurrency, len(endpoints))
    workers = [asyncio.create_task(worker()) for _ in range(worker_count)]
    monitor: asyncio.Task[None] | None = None

    async def watch_cancel_event() -> None:
        # Threading events cannot be awaited directly; poll briefly so active
        # requests are cancelled promptly when the UI signals cancellation.
        while cancel_event is not None and not cancel_event.is_set():
            await asyncio.sleep(0.05)
        if cancel_event is not None and cancel_event.is_set():
            for task in workers:
                task.cancel()

    try:
        if cancel_event is not None:
            monitor = asyncio.create_task(watch_cancel_event())
        await asyncio.gather(*workers)
        if (
            cancel_event is not None
            and cancel_event.is_set()
            and completed < len(endpoints)
        ):
            raise asyncio.CancelledError
        return [item if item is not None else _result_base(endpoints[i])
                for i, item in enumerate(results)]
    except asyncio.CancelledError as exc:
        for task in workers:
            task.cancel()
        await asyncio.gather(*workers, return_exceptions=True)
        # Keep only results that actually completed; never mark pending checks
        # as completed or working. Preserve input order for caller recovery.
        raise BatchCheckCancelled(results.copy(), len(endpoints)) from exc
    finally:
        if monitor is not None:
            monitor.cancel()
            await asyncio.gather(monitor, return_exceptions=True)


def proxy_risk_matches_filter(risk_score: Any, maximum: int) -> bool:
    """Match a max-risk filter without treating missing intelligence as zero risk."""
    if isinstance(maximum, bool) or not isinstance(maximum, int) or not 0 <= maximum <= 100:
        raise ValueError("Maximum risk must be an integer between 0 and 100.")
    if maximum == 100:
        return True
    if isinstance(risk_score, bool) or risk_score is None:
        return False
    try:
        value = float(risk_score)
    except (TypeError, ValueError):
        return False
    return math.isfinite(value) and 0 <= value <= maximum


def calculate_proxy_quality(result: dict[str, Any]) -> dict[str, Any]:
    """Attach a transparent 0–100 quality score based on observed check outcomes."""
    if result.get("status") == "slow":
        result["quality_score"] = 0
        result["quality_label"] = "Slow / unverified"
        return result
    if result.get("status") != "working":
        score = 0
    else:
        score = 100
        latency = result.get("latency_ms")
        if isinstance(latency, (int, float)) and not isinstance(latency, bool) and math.isfinite(latency):
            if latency >= 5000:
                score -= 40
            elif latency >= 2000:
                score -= 25
            elif latency >= 1000:
                score -= 15
            elif latency >= 500:
                score -= 8
        try:
            score -= min(24, max(0, int(result.get("retry_count", 0) or 0)) * 12)
        except (TypeError, ValueError):
            pass
        try:
            risk = int(result.get("risk_score"))
            if 0 <= risk <= 100:
                score -= round(risk * 0.25)
        except (TypeError, ValueError):
            pass
        score = max(0, min(100, score))
    if score >= 90:
        label = "Excellent connection"
    elif score >= 75:
        label = "Good connection"
    elif score >= 55:
        label = "Fair connection"
    elif score > 0:
        label = "Poor connection"
    else:
        label = "Failed"
    result["quality_score"] = score
    result["quality_label"] = label
    return result


def rank_proxy_results(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return copied results ranked by observed quality; failed checks rank last."""
    ranked = [dict(item) for item in results if isinstance(item, dict)]
    for item in ranked:
        calculate_proxy_quality(item)

    def sort_key(item: dict[str, Any]) -> tuple[int, int, float]:
        status = str(item.get("status") or "").casefold()
        latency = item.get("latency_ms")
        safe_latency = float(latency) if isinstance(latency, (int, float)) and not isinstance(latency, bool) and math.isfinite(latency) and latency >= 0 else float("inf")
        status_order = 0 if status == "working" else 1 if status == "slow" else 2
        return (status_order, -int(item.get("quality_score", 0)), safe_latency)

    ranked.sort(key=sort_key)
    for index, item in enumerate(ranked, start=1):
        item["quality_rank"] = index
    return ranked


def working_proxy_results(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return copied working-proxy rows without changing caller data or credentials."""
    return [
        dict(item) for item in results
        if isinstance(item, dict) and str(item.get("status", "")).casefold() == "working"
    ]


def quality_proxy_results(results: list[dict[str, Any]], minimum_score: int = 75) -> list[dict[str, Any]]:
    """Return copied working proxies meeting a minimum 0–100 quality score."""
    if isinstance(minimum_score, bool) or not isinstance(minimum_score, int) or not 0 <= minimum_score <= 100:
        raise ValueError("minimum_score must be an integer from 0 to 100")
    selected = []
    for item in results:
        if not isinstance(item, dict) or str(item.get("status", "")).casefold() != "working":
            continue
        try:
            score = int(item.get("quality_score", 0) or 0)
        except (TypeError, ValueError):
            continue
        if minimum_score <= score <= 100:
            selected.append(dict(item))
    return selected


def summarize_proxy_results(results: list[dict[str, Any] | None]) -> dict[str, Any]:
    """Return a deterministic, export/UI-friendly summary for batch outcomes."""
    completed = [item for item in results if isinstance(item, dict)]
    working = [item for item in completed if item.get("status") == "working"]
    slow = [item for item in completed if item.get("status") == "slow"]
    failed = [item for item in completed if item.get("status") == "failed"]
    latencies = [item.get("latency_ms") for item in working
                 if isinstance(item.get("latency_ms"), (int, float)) and not isinstance(item.get("latency_ms"), bool) and math.isfinite(item.get("latency_ms")) and item.get("latency_ms") >= 0]
    protocol_counts: dict[str, int] = {}
    failure_counts: dict[str, int] = {}
    retry_counts = [
        max(0, int(item.get("retry_count", 0) or 0))
        for item in completed
        if str(item.get("retry_count", 0) or 0).lstrip("-").isdigit()
    ]
    retried_proxies = sum(count > 0 for count in retry_counts)
    total_retries = sum(retry_counts)
    recovered_by_retry = sum(
        item.get("status") == "working" and int(item.get("retry_count", 0) or 0) > 0
        for item in completed
        if str(item.get("retry_count", 0) or 0).lstrip("-").isdigit()
    )
    for item in completed:
        protocol = str(item.get("protocol") or "unknown")
        protocol_counts[protocol] = protocol_counts.get(protocol, 0) + 1
        if item.get("status") == "failed":
            raw_category = item.get("failure_category")
            if not raw_category:
                raw_code = str(item.get("error_code") or "")
                raw_category = _FAILURE_GUIDANCE.get(raw_code, (raw_code or "unknown", ""))[0]
            category = normalize_proxy_failure_reason(raw_category)
            failure_counts[category] = failure_counts.get(category, 0) + 1
    return {
        "total": len(results), "completed": len(completed),
        "pending": len(results) - len(completed), "working": len(working),
        "slow": len(slow), "failed": len(failed),
        "retried_proxies": retried_proxies,
        "total_retries": total_retries,
        "recovered_by_retry": recovered_by_retry,
        "success_rate_percent": round(len(working) * 100 / len(completed), 2) if completed else 0.0,
        "average_latency_ms": round(sum(latencies) / len(latencies), 2) if latencies else None,
        "fastest_latency_ms": min(latencies) if latencies else None,
        "slowest_latency_ms": max(latencies) if latencies else None,
        "p95_latency_ms": sorted(latencies)[max(0, math.ceil(len(latencies) * 0.95) - 1)] if latencies else None,
        "protocol_counts": protocol_counts, "failure_counts": failure_counts,
    }


def failed_proxy_results(results: list[dict[str, Any] | None]) -> list[dict[str, Any]]:
    """Return copied failed-proxy rows for focused troubleshooting exports."""
    return [
        dict(item) for item in results
        if isinstance(item, dict) and str(item.get("status", "")).casefold() == "failed"
    ]


def proxy_failure_reason_counts(results: list[dict[str, Any] | None]) -> dict[str, int]:
    """Count failed results by normalized reason for filter controls and summaries."""
    counts: dict[str, int] = {}
    for item in results:
        if not isinstance(item, dict) or str(item.get("status", "")).casefold() != "failed":
            continue
        raw_category = item.get("failure_category")
        if not raw_category:
            raw_code = str(item.get("error_code") or "")
            raw_category = _FAILURE_GUIDANCE.get(raw_code, (raw_code or "unknown", ""))[0]
        reason = normalize_proxy_failure_reason(raw_category)
        counts[reason] = counts.get(reason, 0) + 1
    return counts


def normalize_proxy_failure_reason(value: Any) -> str:
    """Normalize external/error-derived labels for safe, compact CSV output."""
    raw = str(value or "unknown").strip().casefold()
    normalized = "".join(
        char if char.isascii() and (char.isalnum() or char in "_-") else "_"
        for char in raw
    )
    normalized = re.sub(r"[_-]{2,}", "_", normalized)[:64].strip("_-")
    return normalized or "unknown"


def summarize_proxy_failures(results: list[dict[str, Any] | None]) -> list[dict[str, Any]]:
    """Summarize failed checks by safe reason labels, excluding proxy addresses and credentials."""
    counts: dict[str, int] = {}
    total = 0
    for item in results:
        if not isinstance(item, dict) or str(item.get("status", "")).casefold() != "failed":
            continue
        raw_category = item.get("failure_category")
        if not raw_category:
            raw_code = str(item.get("error_code") or "")
            raw_category = _FAILURE_GUIDANCE.get(raw_code, (raw_code or "unknown", ""))[0]
        category = normalize_proxy_failure_reason(raw_category)
        counts[category] = counts.get(category, 0) + 1
        total += 1
    return [
        {"failure_reason": category, "count": count, "percentage": round(count * 100 / total, 2)}
        for category, count in sorted(counts.items(), key=lambda pair: (-pair[1], pair[0].casefold()))
    ]