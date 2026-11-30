"""Bounded connectivity checks for proxies the operator is authorized to test.

Only a single controlled HTTPS egress endpoint is contacted through each
configured proxy. Credentials are never included in result records or errors.
"""
from __future__ import annotations

import asyncio
import ipaddress
import time
import threading
from typing import Any, Callable
from urllib.parse import quote

import httpx

from ipverity.services.proxy_parser import ProxyEndpoint

DEFAULT_TEST_URL = "https://api.ipify.org?format=json"
MAX_CONCURRENCY = 250


def _proxy_url(endpoint: ProxyEndpoint) -> str:
    auth = ""
    if endpoint.username is not None:
        auth = f"{quote(endpoint.username, safe='')}:{quote(endpoint.password or '', safe='')}@"
    host = f"[{endpoint.host}]" if ":" in endpoint.host else endpoint.host
    return f"{endpoint.scheme}://{auth}{host}:{endpoint.port}"


def _is_ipv4_host(host: str) -> bool:\n    try:\n        return ipaddress.ip_address(host).version == 4\n    except ValueError:\n        return False\n\n\ndef _result_base(endpoint: ProxyEndpoint) -> dict[str, Any]:
    return {
        "proxy": endpoint.masked,
        "protocol": endpoint.scheme,
        "proxy_ip_version": (\n            "IPv6" if ":" in endpoint.host else\n            "IPv4" if _is_ipv4_host(endpoint.host) else "Hostname"\n        ),
        "status": "failed",
        "exit_ip": None,
        "latency_ms": None,
        "error_code": None,
    }


async def check_proxy(
    endpoint: ProxyEndpoint,
    *,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Check one proxy against the configured HTTPS egress-IP endpoint."""
    result = _result_base(endpoint)
    if not 0.5 <= timeout <= 60:
        result["error_code"] = "invalid_timeout"
        return result
    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(
            proxy=_proxy_url(endpoint),
            timeout=httpx.Timeout(timeout, connect=min(timeout, 4.5), pool=1.0),
            follow_redirects=False,
            headers={"User-Agent": "IPVerity/0.1.0"},
        ) as client:
            async with asyncio.timeout(timeout + 0.5):
                response = await client.get(DEFAULT_TEST_URL)
        result["latency_ms"] = round((time.perf_counter() - started) * 1000, 2)
        if response.status_code == 407:
            result["error_code"] = "authentication_required"
            return result
        response.raise_for_status()
        payload = response.json()
        raw_ip = payload.get("ip") if isinstance(payload, dict) else None
        try:
            exit_ip = ipaddress.ip_address(str(raw_ip))
        except ValueError:
            result["error_code"] = "invalid_exit_ip"
            return result
        if not exit_ip.is_global:
            result["error_code"] = "non_global_exit_ip"
            return result
        result["status"] = "working"
        result["exit_ip"] = str(exit_ip)
        return result
    except (httpx.TimeoutException, TimeoutError):
        result["latency_ms"] = round((time.perf_counter() - started) * 1000, 2)
        result["error_code"] = "timeout"
    except httpx.ProxyError:
        result["error_code"] = "proxy_connection_error"
    except httpx.ConnectError:
        result["error_code"] = "connection_error"
    except httpx.HTTPStatusError as exc:
        result["error_code"] = f"http_{exc.response.status_code}"
    except (httpx.HTTPError, ValueError, TypeError):
        result["error_code"] = "request_or_response_error"
    except Exception:
        # Do not expose exception text: proxy URLs may contain credentials.
        result["error_code"] = "unexpected_error"
    return result


async def check_proxy_batch(
    endpoints: list[ProxyEndpoint],
    *,
    concurrency: int = 100,
    timeout: float = 8.0,
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[int, int], None] | None = None,
) -> list[dict[str, Any]]:
    """Check a bounded batch with cooperative cancellation and progress updates."""
    if not 1 <= concurrency <= MAX_CONCURRENCY:
        raise ValueError(f"Concurrency must be between 1 and {MAX_CONCURRENCY}.")
    if len(endpoints) > 5000:
        raise ValueError("A proxy batch cannot exceed 5,000 entries.")
    # A fixed worker pool avoids creating thousands of asyncio tasks at once.\n    results: list[dict[str, Any] | None] = [None] * len(endpoints)\n    queue: asyncio.Queue[tuple[int, ProxyEndpoint] | None] = asyncio.Queue()\n    for index, endpoint in enumerate(endpoints):\n        queue.put_nowait((index, endpoint))\n    completed = 0\n\n    async def worker() -> None:\n        nonlocal completed\n        while True:\n            if cancel_event is not None and cancel_event.is_set():\n                return\n            item = await queue.get()\n            try:\n                if item is None:\n                    return\n                index, endpoint = item\n                results[index] = await check_proxy(endpoint, timeout=timeout)\n                completed += 1\n                if progress_callback is not None:\n                    progress_callback(completed, len(endpoints))\n            finally:\n                queue.task_done()\n\n    worker_count = min(concurrency, len(endpoints))\n    for _ in range(worker_count):\n        queue.put_nowait(None)\n    workers = [asyncio.create_task(worker()) for _ in range(worker_count)]\n    try:\n        await asyncio.gather(*workers)\n        if cancel_event is not None and cancel_event.is_set():\n            raise asyncio.CancelledError\n        return [item if item is not None else _result_base(endpoints[i])\n                for i, item in enumerate(results)]\n    except asyncio.CancelledError:\n        for task in workers:\n            task.cancel()\n        await asyncio.gather(*workers, return_exceptions=True)\n        raise\n