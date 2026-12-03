from concurrent.futures import ThreadPoolExecutor
import threading
import time
from unittest.mock import Mock

from ipverity.services import provider_http


def test_provider_requests_are_globally_bounded(monkeypatch):
    lock = threading.Lock()
    active = 0
    maximum = 0

    class Response:
        status_code = 200
        headers = {}

    def fake_get(url, **kwargs):
        nonlocal active, maximum
        with lock:
            active += 1
            maximum = max(maximum, active)
        time.sleep(0.01)
        with lock:
            active -= 1
        return Response()

    monkeypatch.setattr(provider_http.httpx, "get", fake_get)
    with ThreadPoolExecutor(max_workers=16) as pool:
        list(pool.map(lambda index: provider_http.provider_get(f"https://example.test/{index}"), range(32)))

    assert maximum <= 8
    assert maximum > 1


def test_provider_http_retries_429_once_and_respects_bounded_delay(monkeypatch):
    limited = Mock(status_code=429, headers={"Retry-After": "20"})
    ok = Mock(status_code=200, headers={})
    responses = iter([limited, ok])
    calls = []

    monkeypatch.setattr(provider_http.httpx, "get", lambda url, **kwargs: (calls.append(url), next(responses))[1])
    delays = []
    monkeypatch.setattr(provider_http.time, "sleep", delays.append)

    response = provider_http.provider_get("https://example.test", timeout=1)

    assert response is ok
    assert len(calls) == 2
    assert delays == [1.0]


def test_provider_http_does_not_retry_permanent_client_errors(monkeypatch):
    response = Mock(status_code=403, headers={})
    calls = []
    monkeypatch.setattr(provider_http.httpx, "get", lambda *args, **kwargs: (calls.append(1), response)[1])

    assert provider_http.provider_get("https://example.test").status_code == 403
    assert calls == [1]
