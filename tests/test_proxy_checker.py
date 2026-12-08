import asyncio
from types import SimpleNamespace

import httpx
import pytest

from ipverity.services.proxy_parser import parse_proxy
from ipverity.services.proxy_checker import check_proxy, check_proxy_batch


class FakeResponse:
    status_code = 200

    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        return None

    @property
    def text(self):
        return str(self.payload.get("ip", "")) if isinstance(self.payload, dict) else str(self.payload)

    def json(self):
        return self.payload

    async def aiter_bytes(self, chunk_size=65536):
        yield self.text.encode("ascii")


class FakeStream:
    def __init__(self, client, url):
        self.client, self.url = client, url

    async def __aenter__(self):
        return await self.client.get(self.url)

    async def __aexit__(self, *args):
        return False


class FakeClient:
    response = FakeResponse({"ip": "8.8.8.8"})
    last_kwargs = None

    def __init__(self, **kwargs):
        type(self).last_kwargs = kwargs

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def get(self, url):
        return type(self).response

    def stream(self, method, url):
        assert method == "GET"
        return FakeStream(self, url)


def test_proxy_check_uses_plain_text_ipify_response(monkeypatch):
    class PlainTextResponse:
        status_code = 200
        text = "  8.8.4.4\n"

        def raise_for_status(self):
            return None

        async def aiter_bytes(self, chunk_size=65536):
            yield self.text.encode("ascii")

        def json(self):
            raise AssertionError("plain-text endpoint should not be JSON-decoded")

    class PlainTextClient(FakeClient):
        async def get(self, url):
            assert url == "https://api.ipify.org"
            return PlainTextResponse()

    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", PlainTextClient)
    result = asyncio.run(check_proxy(parse_proxy("192.0.2.10:8080")))
    assert result["status"] == "working"
    assert result["exit_ip"] == "8.8.4.4"



def test_proxy_check_falls_back_when_primary_ip_endpoint_is_unreachable(monkeypatch):
    class FallbackClient(FakeClient):
        async def get(self, url):
            if url == "https://api.ipify.org":
                raise httpx.ConnectError("primary endpoint blocked")
            assert url == "https://api64.ipify.org"
            return FakeResponse("1.1.1.1")

    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", FallbackClient)
    result = asyncio.run(check_proxy(parse_proxy("192.0.2.10:8080")))
    assert result["status"] == "working"
    assert result["exit_ip"] == "1.1.1.1"
    assert result["check_endpoint"] == "https://api64.ipify.org"
    assert result["endpoint_attempt_count"] == 2
    assert result["endpoint_attempts"][0]["error_code"] == "connection_error"


def test_proxy_check_reports_all_endpoint_attempts_when_all_checks_fail(monkeypatch):
    calls = []

    class UnavailableClient(FakeClient):
        async def get(self, url):
            calls.append(url)
            raise httpx.ConnectError("endpoint unavailable")

    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", UnavailableClient)
    result = asyncio.run(check_proxy(parse_proxy("192.0.2.10:8080")))
    assert result["status"] == "failed"
    assert result["endpoint_attempt_count"] == 4
    assert calls == [
        "https://api.ipify.org",
        "https://api64.ipify.org",
        "https://checkip.amazonaws.com",
        "https://ipv4.icanhazip.com",
    ]
    assert result["check_endpoint"] is None


def test_proxy_check_rejects_oversized_response(monkeypatch):
    class OversizedResponse(FakeResponse):
        async def aiter_bytes(self, chunk_size=65536):
            yield b"8.8.8.8"
            yield b"x" * 100000

    class OversizedClient(FakeClient):
        async def get(self, url):
            return OversizedResponse({})

    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", OversizedClient)
    result = asyncio.run(check_proxy(parse_proxy("192.0.2.10:8080")))
    assert result["status"] == "failed"
    assert result["error_code"] == "invalid_exit_ip"


def test_working_proxy_returns_public_exit_ip(monkeypatch):
    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", FakeClient)
    result = asyncio.run(check_proxy(parse_proxy("192.0.2.10:8080")))
    assert result["status"] == "working"
    assert result["exit_ip"] == "8.8.8.8"
    assert result["protocol"] == "http"


def test_proxy_credentials_are_masked_in_result_and_url_not_reported(monkeypatch):
    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", FakeClient)
    endpoint = parse_proxy("alice:topsecret@192.0.2.10:8080")
    result = asyncio.run(check_proxy(endpoint))
    assert "topsecret" not in str(result)
    assert "alice" not in str(result)


def test_authentication_required_is_classified(monkeypatch):
    class AuthClient(FakeClient):
        async def get(self, url):
            response = FakeResponse({})
            response.status_code = 407
            return response
    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", AuthClient)
    result = asyncio.run(check_proxy(parse_proxy("192.0.2.10:8080")))
    assert result["error_code"] == "authentication_required"


def test_invalid_exit_ip_is_not_marked_working(monkeypatch):
    class InvalidClient(FakeClient):
        async def get(self, url):
            return FakeResponse({"ip": "not-an-ip"})
    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", InvalidClient)
    result = asyncio.run(check_proxy(parse_proxy("192.0.2.10:8080")))
    assert result["status"] == "failed"
    assert result["error_code"] == "invalid_exit_ip"
    assert result["failure_category"] == "response_validation"
    assert "valid IP" in result["recommendation"]


def test_check_proxy_stops_fallback_on_timeout_and_marks_unverified(monkeypatch):
    calls = []

    async def timeout_once(endpoint, *, test_url, timeout=4.0, connect_timeout=None):
        calls.append(test_url)
        return {"status": "failed", "error_code": "timeout", "latency_ms": 100}

    monkeypatch.setattr("ipverity.services.proxy_checker._check_proxy_endpoint", timeout_once)
    result = asyncio.run(check_proxy(parse_proxy("127.0.0.1:8080"), timeout=1.0))
    assert result["status"] == "slow"
    assert result["error_code"] == "timeout"
    assert len(calls) == 2
    assert result["endpoint_attempt_count"] == 2
    assert "unverified" in result["slow_reason"].lower()


def test_timeout_is_classified(monkeypatch):
    class TimeoutClient(FakeClient):
        async def get(self, url):
            raise httpx.ReadTimeout("timeout")
    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", TimeoutClient)
    result = asyncio.run(check_proxy(parse_proxy("192.0.2.10:8080")))
    assert result["error_code"] == "timeout"


def test_batch_rejects_excessive_concurrency():
    with pytest.raises(ValueError, match="Concurrency"):
        asyncio.run(check_proxy_batch([], concurrency=251))

@pytest.mark.parametrize("concurrency", [0, 251, True, False, 1.5, "10", None])
def test_batch_rejects_invalid_concurrency_before_starting_workers(monkeypatch, concurrency):
    def fail_check(*args, **kwargs):
        raise AssertionError("workers must not start for invalid configuration")

    monkeypatch.setattr("ipverity.services.proxy_checker.check_proxy", fail_check)
    endpoint = parse_proxy("192.0.2.10:8080")
    with pytest.raises(ValueError, match="Concurrency"):
        asyncio.run(check_proxy_batch([endpoint], concurrency=concurrency))


@pytest.mark.parametrize("retry_attempts", [-1, 3, True, False, 1.5, "1", None])
def test_batch_rejects_invalid_retry_attempts_before_starting_workers(monkeypatch, retry_attempts):
    def fail_check(*args, **kwargs):
        raise AssertionError("workers must not start for invalid configuration")

    monkeypatch.setattr("ipverity.services.proxy_checker.check_proxy", fail_check)
    endpoint = parse_proxy("192.0.2.10:8080")
    with pytest.raises(ValueError, match="Retry attempts"):
        asyncio.run(check_proxy_batch([endpoint], retry_attempts=retry_attempts))


@pytest.mark.parametrize("timeout", [0, 0.1, 60.1, float("nan"), float("inf"), -float("inf"), True, "5", None])
def test_batch_rejects_invalid_timeout_before_starting_workers(monkeypatch, timeout):
    def fail_check(*args, **kwargs):
        raise AssertionError("workers must not start for invalid configuration")

    monkeypatch.setattr("ipverity.services.proxy_checker.check_proxy", fail_check)
    endpoint = parse_proxy("192.0.2.10:8080")
    with pytest.raises(ValueError, match="Timeout"):
        asyncio.run(check_proxy_batch([endpoint], timeout=timeout))


@pytest.mark.parametrize("connect_timeout", [0, 60.1, float("nan"), float("inf"), -float("inf"), True, "2"])
def test_batch_rejects_invalid_connect_timeout_before_starting_workers(monkeypatch, connect_timeout):
    def fail_check(*args, **kwargs):
        raise AssertionError("workers must not start for invalid configuration")

    monkeypatch.setattr("ipverity.services.proxy_checker.check_proxy", fail_check)
    endpoint = parse_proxy("192.0.2.10:8080")
    with pytest.raises(ValueError, match="Connect timeout"):
        asyncio.run(check_proxy_batch([endpoint], connect_timeout=connect_timeout))


def test_batch_rejects_more_than_5000():
    endpoints = [parse_proxy("192.0.2.10:8080")] * 5001
    with pytest.raises(ValueError, match="5,000"):
        asyncio.run(check_proxy_batch(endpoints))


def test_batch_retries_transient_failure_and_records_retry_count(monkeypatch):
    endpoint = parse_proxy("192.0.2.10:8080")
    calls = 0

    async def flaky_check(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            return {"status": "failed", "error_code": "connection_error", "latency_ms": 5}
        return {"status": "working", "exit_ip": "8.8.8.8", "latency_ms": 10}

    monkeypatch.setattr("ipverity.services.proxy_checker.check_proxy", flaky_check)
    result = asyncio.run(check_proxy_batch([endpoint], retry_attempts=1))[0]
    assert calls == 2
    assert result["status"] == "working"
    assert result["retry_count"] == 1


def test_batch_does_not_retry_timeout_results(monkeypatch):
    endpoint = parse_proxy("192.0.2.10:8080")
    calls = 0

    async def timeout_check(*args, **kwargs):
        nonlocal calls
        calls += 1
        return {"status": "slow", "error_code": "timeout", "latency_ms": 1000}

    monkeypatch.setattr("ipverity.services.proxy_checker.check_proxy", timeout_check)
    result = asyncio.run(check_proxy_batch([endpoint], retry_attempts=2))[0]
    assert calls == 1
    assert result["status"] == "slow"
    assert result["retry_count"] == 0


def test_batch_retries_http_429_rate_limit(monkeypatch):
    endpoint = parse_proxy("192.0.2.10:8080")
    calls = 0

    async def rate_limited_then_ok(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            return {"status": "failed", "error_code": "http_429", "latency_ms": 5}
        return {"status": "working", "exit_ip": "8.8.8.8", "latency_ms": 10}

    monkeypatch.setattr("ipverity.services.proxy_checker.check_proxy", rate_limited_then_ok)
    result = asyncio.run(check_proxy_batch([endpoint], retry_attempts=1))[0]
    assert calls == 2
    assert result["status"] == "working"
    assert result["retry_count"] == 1


def test_batch_does_not_retry_permanent_authentication_failure(monkeypatch):
    endpoint = parse_proxy("192.0.2.10:8080")
    calls = 0

    async def auth_failure(*args, **kwargs):
        nonlocal calls
        calls += 1
        return {"status": "failed", "error_code": "authentication_required", "latency_ms": 1}

    monkeypatch.setattr("ipverity.services.proxy_checker.check_proxy", auth_failure)
    result = asyncio.run(check_proxy_batch([endpoint], retry_attempts=2))[0]
    assert calls == 1
    assert result["error_code"] == "authentication_required"
    assert result["retry_count"] == 0


def test_batch_stops_retrying_at_configured_attempt_limit(monkeypatch):
    endpoint = parse_proxy("192.0.2.10:8080")
    calls = 0

    async def always_connection_error(*args, **kwargs):
        nonlocal calls
        calls += 1
        return {"status": "failed", "error_code": "connection_error", "latency_ms": 1}

    monkeypatch.setattr("ipverity.services.proxy_checker.check_proxy", always_connection_error)
    result = asyncio.run(check_proxy_batch([endpoint], retry_attempts=2))[0]
    assert calls == 3
    assert result["retry_count"] == 2
    assert result["error_code"] == "connection_error"


def test_batch_cancellation_after_final_result_returns_completed_batch(monkeypatch):
    import threading

    endpoint = parse_proxy("192.0.2.10:8080")
    event = threading.Event()

    async def instant_success(*args, **kwargs):
        return {"status": "working", "exit_ip": "8.8.8.8", "latency_ms": 1}

    def result_callback(result, done, total):
        if done == total:
            event.set()

    monkeypatch.setattr("ipverity.services.proxy_checker.check_proxy", instant_success)
    results = asyncio.run(check_proxy_batch(
        [endpoint], cancel_event=event, result_callback=result_callback
    ))
    assert len(results) == 1
    assert results[0]["status"] == "working"


def test_batch_reports_progress_in_completion_order():
    endpoints = [parse_proxy("192.0.2.10:8080"), parse_proxy("192.0.2.11:8080")]
    progress = []
    class InstantClient(FakeClient):
        async def get(self, url):
            return FakeResponse({"ip": "8.8.8.8"})
    async def run():
        from ipverity.services.proxy_checker import check_proxy_batch
        import threading
        return await check_proxy_batch(
            endpoints, progress_callback=lambda done, total: progress.append((done, total)),
            cancel_event=threading.Event(),
        )
    import threading
    monkeypatch = None
    # Replace the network client without making external requests.
    from unittest.mock import patch
    with patch("ipverity.services.proxy_checker.httpx.AsyncClient", InstantClient):
        results = asyncio.run(run())
    assert len(results) == 2
    assert progress[-1] == (2, 2)


def test_batch_cancels_pending_work_when_event_is_set():
    import threading
    from unittest.mock import patch

    endpoints = [parse_proxy("192.0.2.10:8080")] * 3
    event = threading.Event()

    class SlowClient(FakeClient):
        async def get(self, url):
            await asyncio.sleep(1)
            return FakeResponse({"ip": "8.8.8.8"})

    async def run():
        task = asyncio.create_task(check_proxy_batch(
            endpoints, concurrency=1, timeout=2, cancel_event=event
        ))
        await asyncio.sleep(0.15)
        event.set()
        with pytest.raises(asyncio.CancelledError):
            await task

    with patch("ipverity.services.proxy_checker.httpx.AsyncClient", SlowClient):
        asyncio.run(run())


def test_hostname_proxy_is_labelled_hostname_and_credentials_masked():
    from ipverity.services.proxy_checker import _result_base
    endpoint = parse_proxy("alice:secret@gw.example.net:1155")
    result = _result_base(endpoint)
    assert result["proxy_ip_version"] == "Hostname"
    assert "secret" not in str(result)


def test_proxy_request_is_https_no_redirects_and_uses_bounded_timeout(monkeypatch):
    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", FakeClient)
    asyncio.run(check_proxy(parse_proxy("192.0.2.10:8080"), timeout=3.0))
    kwargs = FakeClient.last_kwargs
    assert kwargs["follow_redirects"] is False
    assert kwargs["timeout"].connect == 2.5
    assert kwargs["timeout"].pool == 0.5
    assert kwargs["headers"]["User-Agent"].startswith("IPVerity/")
    assert kwargs["headers"]["Accept"] == "text/plain"
    assert kwargs["headers"]["Accept-Encoding"] == "identity"
    assert kwargs["trust_env"] is False
    assert kwargs["limits"].max_connections == 1
    assert kwargs["limits"].max_keepalive_connections == 0


def test_response_with_non_global_exit_ip_is_rejected(monkeypatch):
    class PrivateExitClient(FakeClient):
        async def get(self, url):
            return FakeResponse({"ip": "192.168.1.2"})
    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", PrivateExitClient)
    result = asyncio.run(check_proxy(parse_proxy("192.0.2.10:8080")))
    assert result["status"] == "failed"
    assert result["error_code"] == "non_global_exit_ip"
    assert result["failure_category"] == "response_validation"
    assert "non-public IP" in result["recommendation"]
    assert result["exit_ip"] is None


def test_proxy_tls_failure_has_specific_guidance(monkeypatch):
    import ssl

    class TlsFailureClient(FakeClient):
        async def get(self, url):
            error = httpx.ConnectError("TLS handshake failed")
            raise error from ssl.SSLCertVerificationError("certificate verify failed")

    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", TlsFailureClient)
    result = asyncio.run(check_proxy(parse_proxy("https://gateway.example.net:8443")))
    assert result["error_code"] == "proxy_tls_error"
    assert result["failure_category"] == "tls_handshake"
    assert "certificate" in result["recommendation"].lower()


def test_hostname_proxy_dns_failure_has_specific_guidance(monkeypatch):
    import socket

    class DnsFailureClient(FakeClient):
        async def get(self, url):
            error = httpx.ConnectError("name resolution failed")
            raise error from socket.gaierror(-2, "Name or service not known")

    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", DnsFailureClient)
    result = asyncio.run(check_proxy(parse_proxy("alice:secret@gw.example.net:1155")))
    assert result["error_code"] == "proxy_dns_error"
    assert result["failure_category"] == "dns_resolution"
    assert "hostname" in result["recommendation"].lower()
    assert "secret" not in str(result)


def test_proxy_connection_error_has_latency(monkeypatch):
    class ConnectionFailureClient(FakeClient):
        async def get(self, url):
            raise httpx.ConnectError("private exception details")
    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", ConnectionFailureClient)
    result = asyncio.run(check_proxy(parse_proxy("192.0.2.10:8080")))
    assert result["error_code"] == "connection_error"
    assert isinstance(result["latency_ms"], (int, float))
    assert result["latency_ms"] >= 0
    assert "private exception details" not in str(result)


def test_invalid_timeout_is_rejected_without_network(monkeypatch):
    def fail_client(**kwargs):
        raise AssertionError("network client must not be created")
    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", fail_client)
    result = asyncio.run(check_proxy(parse_proxy("192.0.2.10:8080"), timeout=0))
    assert result["error_code"] == "invalid_timeout"
    assert result["latency_ms"] is None

@pytest.mark.parametrize("timeout", [float("nan"), float("inf"), -float("inf"), True, False, "5", None])
def test_non_finite_or_non_numeric_timeout_is_rejected_without_network(monkeypatch, timeout):
    def fail_client(**kwargs):
        raise AssertionError("network client must not be created")
    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", fail_client)

    result = asyncio.run(check_proxy(parse_proxy("192.0.2.10:8080"), timeout=timeout))

    assert result["error_code"] == "invalid_timeout"
    assert result["latency_ms"] is None



def test_batch_progress_callback_exception_does_not_abort_checks():
    endpoints = [parse_proxy("192.0.2.10:8080"), parse_proxy("192.0.2.11:8080")]
    class InstantClient(FakeClient):
        async def get(self, url):
            return FakeResponse({"ip": "8.8.8.8"})
    from unittest.mock import patch
    def broken_callback(done, total):
        raise RuntimeError("callback failure")
    with patch("ipverity.services.proxy_checker.httpx.AsyncClient", InstantClient):
        results = asyncio.run(check_proxy_batch(endpoints, progress_callback=broken_callback))
    assert len(results) == 2
    assert all(result["status"] == "working" for result in results)


def test_batch_cancellation_interrupts_active_request_promptly():
    import threading
    import time
    from unittest.mock import patch

    endpoints = [parse_proxy("192.0.2.10:8080")]
    event = threading.Event()

    class VerySlowClient(FakeClient):
        async def get(self, url):
            await asyncio.sleep(10)
            return FakeResponse({"ip": "8.8.8.8"})

    async def run():
        task = asyncio.create_task(check_proxy_batch(
            endpoints, concurrency=1, timeout=20, cancel_event=event
        ))
        await asyncio.sleep(0.1)
        event.set()
        with pytest.raises(asyncio.CancelledError):
            await task

    started = time.perf_counter()
    with patch("ipverity.services.proxy_checker.httpx.AsyncClient", VerySlowClient):
        asyncio.run(run())
    assert time.perf_counter() - started < 2


def test_batch_cancellation_exposes_completed_results_and_count():
    import threading
    from unittest.mock import patch
    from ipverity.services.proxy_checker import BatchCheckCancelled

    endpoints = [parse_proxy(f"192.0.2.{i}:8080") for i in range(10, 22)]
    event = threading.Event()

    class QuickClient(FakeClient):
        async def get(self, url):
            return FakeResponse({"ip": "8.8.8.8"})

    def progress(done, total):
        if done == 10:
            event.set()

    async def run():
        with pytest.raises(BatchCheckCancelled) as caught:
            await check_proxy_batch(endpoints, concurrency=1, cancel_event=event,
                                   progress_callback=progress)
        exc = caught.value
        assert exc.completed_count == 10
        assert exc.total == 12
        assert len(exc.completed_results) == 12
        assert all(item["status"] == "working" for item in exc.completed_results[:10])
        assert exc.completed_results[10] is None
        assert exc.completed_results[11] is None

    with patch("ipverity.services.proxy_checker.httpx.AsyncClient", QuickClient):
        asyncio.run(run())


def test_failure_results_include_actionable_guidance(monkeypatch):
    class TimeoutClient(FakeClient):
        async def get(self, url):
            raise httpx.ReadTimeout("hidden timeout detail")
    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", TimeoutClient)
    result = asyncio.run(check_proxy(parse_proxy("192.0.2.10:8080")))
    assert result["failure_category"] == "network_timeout"
    assert "retry" in result["recommendation"].lower()
    assert "hidden timeout detail" not in str(result)


def test_success_result_has_no_failure_guidance(monkeypatch):
    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", FakeClient)
    result = asyncio.run(check_proxy(parse_proxy("192.0.2.10:8080")))
    assert result["failure_category"] is None
    assert result["recommendation"] is None


def test_batch_summary_reports_success_latency_failures_and_pending():
    from ipverity.services.proxy_checker import summarize_proxy_results
    results = [
        {"status":"working", "protocol":"http", "latency_ms":20.0},
        {"status":"working", "protocol":"socks5", "latency_ms":40.0},
        {"status":"failed", "protocol":"http", "error_code":"timeout", "failure_category":"network_timeout"},
        None,
    ]
    summary = summarize_proxy_results(results)
    assert summary["total"] == 4 and summary["completed"] == 3 and summary["pending"] == 1
    assert summary["working"] == 2 and summary["failed"] == 1
    assert summary["success_rate_percent"] == 66.67
    assert summary["average_latency_ms"] == 30.0
    assert summary["fastest_latency_ms"] == 20.0 and summary["slowest_latency_ms"] == 40.0
    assert summary["protocol_counts"] == {"http": 2, "socks5": 1}
    assert summary["failure_counts"] == {"network_timeout": 1}




def test_batch_summary_normalizes_failure_reason_keys():
    from ipverity.services.proxy_checker import summarize_proxy_results

    summary = summarize_proxy_results([
        {"status": "failed", "failure_category": "Network Timeout"},
        {"status": "failed", "error_code": "network_timeout"},
        {"status": "failed", "failure_category": '=HYPERLINK("https://bad.example")'},
    ])

    assert summary["failure_counts"] == {
        "network_timeout": 2,
        "hyperlink_https_bad_example": 1,
    }

def test_batch_summary_empty_and_no_success_latency():
    from ipverity.services.proxy_checker import summarize_proxy_results
    empty = summarize_proxy_results([])
    assert empty["total"] == 0 and empty["success_rate_percent"] == 0.0
    failed = summarize_proxy_results([{"status":"failed", "error_code":"timeout"}])
    assert failed["average_latency_ms"] is None
    assert failed["failure_counts"] == {"network_timeout": 1}



def test_batch_summary_ignores_invalid_latency_values():
    from ipverity.services.proxy_checker import summarize_proxy_results
    results = [
        {"status": "working", "latency_ms": 12.0},
        {"status": "working", "latency_ms": float("nan")},
        {"status": "working", "latency_ms": float("inf")},
        {"status": "working", "latency_ms": -5},
        {"status": "working", "latency_ms": True},
        {"status": "working", "latency_ms": "bad"},
    ]
    summary = summarize_proxy_results(results)
    assert summary["average_latency_ms"] == 12.0
    assert summary["fastest_latency_ms"] == 12.0
    assert summary["slowest_latency_ms"] == 12.0
    assert summary["p95_latency_ms"] == 12.0



def test_socks4_uses_compatible_async_transport(monkeypatch):
    from unittest.mock import Mock

    transport = object()
    factory = Mock(return_value=transport)
    monkeypatch.setattr("ipverity.services.proxy_checker.AsyncProxyTransport.from_url", factory)
    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", FakeClient)
    result = asyncio.run(check_proxy(parse_proxy("socks4://192.0.2.10:1080")))
    assert result["status"] == "working"
    factory.assert_called_once_with("socks4://192.0.2.10:1080")
    assert FakeClient.last_kwargs["transport"] is transport
    assert "proxy" not in FakeClient.last_kwargs



def test_batch_emits_each_completed_result_for_live_updates():
    from unittest.mock import patch

    endpoints = [
        parse_proxy("192.0.2.10:8080"),
        parse_proxy("192.0.2.11:8080"),
        parse_proxy("192.0.2.12:8080"),
    ]
    live = []

    class InstantClient(FakeClient):
        async def get(self, url):
            return FakeResponse({"ip": "8.8.8.8"})

    with patch("ipverity.services.proxy_checker.httpx.AsyncClient", InstantClient):
        results = asyncio.run(check_proxy_batch(
            endpoints,
            concurrency=2,
            result_callback=lambda result, done, total: live.append(
                (result["status"], done, total)
            ),
        ))

    assert len(results) == 3
    assert len(live) == 3
    assert sorted(item[1] for item in live) == [1, 2, 3]
    assert all(item[0] == "working" and item[2] == 3 for item in live)


def test_live_result_callback_failure_does_not_abort_batch():
    from unittest.mock import patch

    endpoints = [parse_proxy("192.0.2.10:8080"), parse_proxy("192.0.2.11:8080")]

    class InstantClient(FakeClient):
        async def get(self, url):
            return FakeResponse({"ip": "8.8.8.8"})

    def broken_callback(result, done, total):
        raise RuntimeError("UI callback failure")

    with patch("ipverity.services.proxy_checker.httpx.AsyncClient", InstantClient):
        results = asyncio.run(check_proxy_batch(endpoints, result_callback=broken_callback))

    assert len(results) == 2
    assert all(item["status"] == "working" for item in results)


def test_batch_cancel_exception_retains_only_completed_results_and_count():
    import threading
    from unittest.mock import patch
    from ipverity.services.proxy_checker import BatchCheckCancelled

    endpoints = [parse_proxy(f"192.0.2.{i}:8080") for i in (20, 21, 22)]
    event = threading.Event()

    class QuickClient(FakeClient):
        async def get(self, url):
            return FakeResponse({"ip": "8.8.4.4"})

    def cancel_after_first(result, done, total):
        if done == 1:
            event.set()

    async def run():
        with pytest.raises(BatchCheckCancelled) as caught:
            await check_proxy_batch(
                endpoints, concurrency=1, cancel_event=event,
                result_callback=cancel_after_first,
            )
        exc = caught.value
        assert exc.completed_count == 1
        assert exc.total == 3
        assert [item for item in exc.completed_results if item is not None][0]["exit_ip"] == "8.8.4.4"

    with patch("ipverity.services.proxy_checker.httpx.AsyncClient", QuickClient):
        asyncio.run(run())

def test_batch_worker_pool_never_exceeds_configured_concurrency():
    from unittest.mock import patch

    endpoints = [parse_proxy(f"192.0.2.{10 + (i % 200)}:8080") for i in range(40)]
    active = 0
    peak_active = 0

    class TrackingClient(FakeClient):
        async def get(self, url):
            nonlocal active, peak_active
            active += 1
            peak_active = max(peak_active, active)
            try:
                await asyncio.sleep(0.01)
                return FakeResponse({"ip": "8.8.8.8"})
            finally:
                active -= 1

    with patch("ipverity.services.proxy_checker.httpx.AsyncClient", TrackingClient):
        results = asyncio.run(check_proxy_batch(endpoints, concurrency=4))

    assert len(results) == len(endpoints)
    assert all(item["status"] == "working" for item in results)
    assert peak_active == 4

def test_batch_throttles_progress_but_keeps_every_live_result():
    from unittest.mock import patch

    endpoints = [parse_proxy(f"192.0.2.{10 + (i % 200)}:8080") for i in range(50)]
    progress = []
    live = []

    class InstantClient(FakeClient):
        async def get(self, url):
            return FakeResponse({"ip": "8.8.8.8"})

    with patch("ipverity.services.proxy_checker.httpx.AsyncClient", InstantClient):
        results = asyncio.run(check_proxy_batch(
            endpoints,
            concurrency=10,
            progress_callback=lambda done, total: progress.append((done, total)),
            result_callback=lambda result, done, total: live.append(done),
        ))

    assert len(results) == 50
    assert len(live) == 50
    assert sorted(live) == list(range(1, 51))
    assert progress[-1] == (50, 50)
    assert len(progress) < len(results)
    assert len(progress) <= 6



def test_batch_retries_transient_connection_failure_once():
    from unittest.mock import patch

    endpoint = parse_proxy("192.0.2.10:8080")
    attempts = 0

    class FlakyClient(FakeClient):
        async def get(self, url):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise httpx.ConnectError("temporary network failure")
            return FakeResponse({"ip": "8.8.8.8"})

    with patch("ipverity.services.proxy_checker.httpx.AsyncClient", FlakyClient):
        results = asyncio.run(check_proxy_batch([endpoint], retry_attempts=1))

    assert attempts == 2
    assert results[0]["status"] == "working"
    assert results[0]["retry_count"] == 1


def test_batch_retries_transient_read_failure():
    from unittest.mock import patch

    endpoint = parse_proxy("192.0.2.10:8080")
    attempts = 0

    class FlakyClient(FakeClient):
        async def get(self, url):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise httpx.ReadError("temporary socket reset")
            return FakeResponse({"ip": "8.8.8.8"})

    with patch("ipverity.services.proxy_checker.httpx.AsyncClient", FlakyClient):
        results = asyncio.run(check_proxy_batch([endpoint], retry_attempts=1))

    assert attempts == 2
    assert results[0]["status"] == "working"
    assert results[0]["retry_count"] == 1


def test_batch_does_not_retry_authentication_failures():
    from unittest.mock import patch

    endpoint = parse_proxy("192.0.2.10:8080")
    attempts = 0

    class AuthClient(FakeClient):
        async def get(self, url):
            nonlocal attempts
            attempts += 1
            response = FakeResponse({})
            response.status_code = 407
            return response

    with patch("ipverity.services.proxy_checker.httpx.AsyncClient", AuthClient):
        results = asyncio.run(check_proxy_batch([endpoint], retry_attempts=2))

    assert attempts == 1
    assert results[0]["error_code"] == "authentication_required"
    assert results[0]["retry_count"] == 0


def test_batch_rejects_more_than_two_retry_attempts():
    with pytest.raises(ValueError, match="Retry attempts"):
        asyncio.run(check_proxy_batch([], retry_attempts=3))


def test_connect_timeout_can_be_configured_independently(monkeypatch):
    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", FakeClient)
    result = asyncio.run(check_proxy(
        parse_proxy("192.0.2.10:8080"), timeout=8.0, connect_timeout=1.0
    ))
    assert result["status"] == "working"
    assert FakeClient.last_kwargs["timeout"].read == 8.0
    assert FakeClient.last_kwargs["timeout"].connect == 1.0


def test_connect_timeout_is_capped_by_total_timeout(monkeypatch):
    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", FakeClient)
    asyncio.run(check_proxy(
        parse_proxy("192.0.2.10:8080"), timeout=1.0, connect_timeout=5.0
    ))
    assert FakeClient.last_kwargs["timeout"].connect == 1.0


@pytest.mark.parametrize("connect_timeout", [float("nan"), float("inf"), -float("inf"), True, False, "2"])
def test_non_finite_or_non_numeric_connect_timeout_is_rejected_without_network(monkeypatch, connect_timeout):
    def fail_client(**kwargs):
        raise AssertionError("network client must not be created")
    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", fail_client)

    result = asyncio.run(check_proxy(
        parse_proxy("192.0.2.10:8080"), connect_timeout=connect_timeout
    ))

    assert result["error_code"] == "invalid_timeout"
    assert result["latency_ms"] is None


def test_invalid_connect_timeout_is_rejected_without_network(monkeypatch):
    def fail_client(**kwargs):
        raise AssertionError("network client must not be created")
    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", fail_client)
    result = asyncio.run(check_proxy(
        parse_proxy("192.0.2.10:8080"), connect_timeout=0
    ))
    assert result["error_code"] == "invalid_timeout"
    assert result["latency_ms"] is None


def test_proxy_batch_summary_reports_retry_totals_and_recoveries():
    from ipverity.services.proxy_checker import summarize_proxy_results

    summary = summarize_proxy_results([
        {"status": "working", "retry_count": 1, "protocol": "http"},
        {"status": "failed", "retry_count": 2, "protocol": "socks5"},
        {"status": "working", "protocol": "http"},
    ])

    assert summary["retried_proxies"] == 2
    assert summary["total_retries"] == 3
    assert summary["recovered_by_retry"] == 1


def test_proxy_quality_score_rewards_fast_low_risk_first_attempt():
    from ipverity.services.proxy_checker import calculate_proxy_quality

    result = calculate_proxy_quality({
        "status": "working", "latency_ms": 120, "retry_count": 0, "risk_score": 0,
    })

    assert result["quality_score"] == 100
    assert result["quality_label"] == "Excellent connection"


def test_proxy_quality_score_penalizes_latency_retries_and_risk():
    from ipverity.services.proxy_checker import calculate_proxy_quality

    result = calculate_proxy_quality({
        "status": "working", "latency_ms": 2500, "retry_count": 2, "risk_score": 80,
    })

    assert result["quality_score"] == 31
    assert result["quality_label"] == "Poor connection"


def test_failed_proxy_has_zero_quality_score():
    from ipverity.services.proxy_checker import calculate_proxy_quality

    result = calculate_proxy_quality({
        "status": "failed", "latency_ms": 10, "retry_count": 0,
    })

    assert result["quality_score"] == 0
    assert result["quality_label"] == "Failed"



def test_rank_proxy_results_orders_working_proxies_before_failures():
    from ipverity.services.proxy_checker import rank_proxy_results

    source = [
        {"proxy": "slow:80", "status": "working", "latency_ms": 2500, "retry_count": 1},
        {"proxy": "failed:80", "status": "failed", "latency_ms": 20},
        {"proxy": "fast:80", "status": "working", "latency_ms": 120},
    ]
    ranked = rank_proxy_results(source)

    assert [item["proxy"] for item in ranked] == ["fast:80", "slow:80", "failed:80"]
    assert [item["quality_rank"] for item in ranked] == [1, 2, 3]
    assert ranked[0]["quality_label"] == "Excellent connection"
    assert ranked[-1]["quality_label"] == "Failed"
    assert "quality_rank" not in source[0]


def test_rank_proxy_results_uses_risk_and_retry_penalties():
    from ipverity.services.proxy_checker import rank_proxy_results

    ranked = rank_proxy_results([
        {"status": "working", "latency_ms": 100, "retry_count": 0, "risk_score": 0},
        {"status": "working", "latency_ms": 100, "retry_count": 2, "risk_score": 80},
    ])

    assert ranked[0]["quality_score"] == 100
    assert ranked[1]["quality_score"] == 56
    assert ranked[1]["quality_label"] == "Fair connection"


def test_working_proxy_results_returns_only_copied_working_rows():
    from ipverity.services.proxy_checker import working_proxy_results

    source = [
        {"proxy": "one.example:8080", "status": "working", "quality_score": 95},
        {"proxy": "two.example:8080", "status": "failed"},
        {"proxy": "three.example:8080", "status": "WORKING", "username": "private"},
        None,
    ]
    selected = working_proxy_results(source)

    assert [item["proxy"] for item in selected] == [
        "one.example:8080", "three.example:8080",
    ]
    assert selected[0] is not source[0]
    selected[0]["status"] = "changed"
    assert source[0]["status"] == "working"


def test_quality_proxy_results_exports_only_working_rows_at_threshold():
    from ipverity.services.proxy_checker import quality_proxy_results

    source = [
        {"proxy": "excellent:80", "status": "working", "quality_score": 96},
        {"proxy": "good:80", "status": "working", "quality_score": 75},
        {"proxy": "fair:80", "status": "working", "quality_score": 74},
        {"proxy": "failed:80", "status": "failed", "quality_score": 100},
        {"proxy": "unknown:80", "status": "working", "quality_score": None},
    ]
    selected = quality_proxy_results(source, minimum_score=75)

    assert [item["proxy"] for item in selected] == ["excellent:80", "good:80"]
    assert selected[0] is not source[0]


def test_quality_proxy_results_rejects_invalid_threshold():
    import pytest
    from ipverity.services.proxy_checker import quality_proxy_results

    with pytest.raises(ValueError):
        quality_proxy_results([], minimum_score=101)



def test_failed_proxy_results_returns_only_copied_failed_rows():
    from ipverity.services.proxy_checker import failed_proxy_results

    source = [
        {"proxy": "one.example:8080", "status": "failed", "error_code": "timeout"},
        {"proxy": "two.example:8080", "status": "working"},
        {"proxy": "three.example:8080", "status": "FAILED", "username": "private"},
        None,
    ]
    selected = failed_proxy_results(source)
    assert [item["proxy"] for item in selected] == ["one.example:8080", "three.example:8080"]

def test_batch_cancellation_interrupts_retry_backoff_without_completing_proxy():
    import threading
    from unittest.mock import patch
    from ipverity.services.proxy_checker import BatchCheckCancelled

    endpoint = parse_proxy("192.0.2.10:8080")
    event = threading.Event()
    attempts = 0

    class FlakyClient(FakeClient):
        async def get(self, url):
            nonlocal attempts
            attempts += 1
            raise httpx.ConnectError("temporary network failure")

    async def run():
        async def cancel_during_backoff():
            await asyncio.sleep(0.05)
            event.set()

        cancel_task = asyncio.create_task(cancel_during_backoff())
        try:
            with pytest.raises(BatchCheckCancelled) as caught:
                await check_proxy_batch(
                    [endpoint], concurrency=1, retry_attempts=2, cancel_event=event
                )
            assert caught.value.completed_count == 0
            assert caught.value.completed_results == [None]
            assert attempts == 1
        finally:
            await cancel_task

    with patch("ipverity.services.proxy_checker.httpx.AsyncClient", FlakyClient):
        asyncio.run(run())



@pytest.mark.parametrize(
    ("risk_score", "maximum", "expected"),
    [
        (15, 20, True),
        (20, 20, True),
        (21, 20, False),
        (None, 20, False),
        ("unknown", 20, False),
        (True, 20, False),
        (-1, 20, False),
        (101, 20, False),
        (None, 100, True),
        (75, 100, True),
    ],
)
def test_proxy_risk_filter_does_not_treat_missing_intelligence_as_zero(
    risk_score, maximum, expected,
):
    from ipverity.services.proxy_checker import proxy_risk_matches_filter

    assert proxy_risk_matches_filter(risk_score, maximum) is expected


@pytest.mark.parametrize("maximum", [True, False, -1, 101, 20.5, "20"])
def test_proxy_risk_filter_rejects_invalid_threshold(maximum):
    from ipverity.services.proxy_checker import proxy_risk_matches_filter

    with pytest.raises(ValueError, match="Maximum risk"):
        proxy_risk_matches_filter(10, maximum)


def test_timeout_stops_fallback_and_is_slow_not_hard_failure(monkeypatch):
    from ipverity.services import proxy_checker as service

    async def timeout_endpoint(endpoint, *, test_url, timeout, connect_timeout):
        return {
            "status": "failed",
            "error_code": "timeout",
            "latency_ms": 1000,
            "proxy": endpoint.masked,
        }

    monkeypatch.setattr(service, "_check_proxy_endpoint", timeout_endpoint)
    result = asyncio.run(service.check_proxy(parse_proxy("192.0.2.10:8080")))

    assert result["status"] == "slow"
    assert result["error_code"] == "timeout"
    assert "unverified" in result["slow_reason"].casefold()
    assert result["endpoint_attempt_count"] == 2


def test_proxy_batch_summary_separates_slow_unverified_from_hard_failures():
    from ipverity.services.proxy_checker import summarize_proxy_results

    summary = summarize_proxy_results([
        {"status": "working", "protocol": "http"},
        {"status": "slow", "error_code": "timeout", "protocol": "socks5"},
        {"status": "failed", "error_code": "authentication_required", "protocol": "http"},
    ])

    assert summary["working"] == 1
    assert summary["slow"] == 1
    assert summary["failed"] == 1
    assert summary["failure_counts"] == {"authentication": 1}


def test_slow_proxy_quality_is_not_labelled_failed():
    from ipverity.services.proxy_checker import calculate_proxy_quality

    result = calculate_proxy_quality({"status": "slow", "error_code": "timeout"})

    assert result["quality_score"] == 0
    assert result["quality_label"] == "Slow / unverified"


def test_proxy_checker_uses_alternate_endpoint_after_first_timeout(monkeypatch):
    from ipverity.services import proxy_checker as service

    calls = []

    async def timeout_then_working(endpoint, *, test_url, timeout, connect_timeout):
        calls.append(test_url)
        if len(calls) == 1:
            return {"status": "failed", "error_code": "timeout", "latency_ms": 1000}
        return {"status": "working", "exit_ip": "198.51.100.10", "latency_ms": 1200}

    monkeypatch.setattr(service, "_check_proxy_endpoint", timeout_then_working)
    result = asyncio.run(service.check_proxy(parse_proxy("192.0.2.10:8080")))

    assert result["status"] == "working"
    assert result["exit_ip"] == "198.51.100.10"
    assert result["endpoint_attempt_count"] == 2
    assert len(calls) == 2
