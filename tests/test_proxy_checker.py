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

    def json(self):
        return self.payload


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


def test_timeout_is_classified(monkeypatch):
    class TimeoutClient(FakeClient):
        async def get(self, url):
            raise httpx.ReadTimeout("timeout")
    monkeypatch.setattr("ipverity.services.proxy_checker.httpx.AsyncClient", TimeoutClient)
    result = asyncio.run(check_proxy(parse_proxy("192.0.2.10:8080")))
    assert result["error_code"] == "timeout"


def test_batch_rejects_excessive_concurrency():
    with pytest.raises(ValueError, match="Concurrency"):
        asyncio.run(check_proxy_batch([], concurrency=101))


def test_batch_rejects_more_than_5000():
    endpoints = [parse_proxy("192.0.2.10:8080")] * 5001
    with pytest.raises(ValueError, match="5,000"):
        asyncio.run(check_proxy_batch(endpoints))
