from __future__ import annotations

import httpx
import pytest

from ipverity.services import optional_providers


@pytest.mark.parametrize("provider_id", ["bigdatacloud", "greynoise", "virustotal", "otx", "ipdb", "ipinfo", "ipdata", "ipregistry", "ipgeolocation", "ip2location", "ip2proxy", "ipstack", "scamalytics"])
def test_provider_key_connection_uses_provider_authentication(provider_id, monkeypatch):
    calls = {}

    class Response:
        status_code = 200

        def json(self):
            if provider_id == "bigdatacloud":
                return {"ip": "8.8.8.8", "asn": "AS15169"}
            if provider_id == "greynoise":
                return {"ip": "8.8.8.8", "noise": False}
            if provider_id == "virustotal":
                return {"data": {"id": "8.8.8.8", "type": "ip_address"}}
            if provider_id == "otx":
                return {"pulse_info": {"count": 0}}
            if provider_id == "ipdb":
                return {"ip": "8.8.8.8", "networkType": "residential"}
            if provider_id in {"ipinfo", "ipdata", "ipgeolocation", "ip2location", "ipstack"}:
                return {"ip": "8.8.8.8", "country": "US", "country_code": "US"}
            if provider_id == "ipregistry":
                return {"ip": "8.8.8.8", "location": {}, "connection": {}}
            if provider_id == "ip2proxy":
                return {"ip": "8.8.8.8", "isProxy": False, "proxyType": "DCH"}
            if provider_id == "scamalytics":
                return {"scamalytics": {"status": "ok", "mode": "test", "ip": "8.8.8.8"}}
            return {"ip": "8.8.8.8"}

    def fake_get(url, **kwargs):
        calls.update({"url": url, **kwargs})
        return Response()

    monkeypatch.setattr(optional_providers.httpx, "get", fake_get)
    result = optional_providers.test_provider_key(provider_id, "test-user|local-secret" if provider_id == "scamalytics" else "local-secret")
    assert result["status"] == "connected"
    assert result["test_ip"] == "8.8.8.8"
    assert "local-secret" not in str(result)
    assert calls["timeout"] == 8.0


def test_provider_key_rejected_on_auth_error(monkeypatch):
    class Response:
        status_code = 403

    monkeypatch.setattr(optional_providers.httpx, "get", lambda *a, **k: Response())
    with pytest.raises(optional_providers.ProviderConnectionError, match="rejected"):
        optional_providers.test_provider_key("virustotal", "bad-key")


def test_provider_key_rate_limit_is_not_connected(monkeypatch):
    class Response:
        status_code = 429

    monkeypatch.setattr(optional_providers.httpx, "get", lambda *a, **k: Response())
    with pytest.raises(optional_providers.ProviderConnectionError, match="rate limit"):
        optional_providers.test_provider_key("otx", "test-key")


def test_unverified_provider_is_not_claimed_as_integrated():
    with pytest.raises(ValueError, match="verified API integration"):
        optional_providers.test_provider_key("ipvoid", "some-key")


def test_empty_key_is_rejected():
    with pytest.raises(ValueError, match="Enter the provider API key"):
        optional_providers.test_provider_key("greynoise", "")



def test_scamalytics_requires_username_and_api_key_pair():
    with pytest.raises(ValueError, match="username|API-key"):
        optional_providers.test_provider_key("scamalytics", "only-a-key")


def test_scamalytics_uses_test_mode_and_username_path(monkeypatch):
    calls = {}

    class Response:
        status_code = 200

        def json(self):
            return {"scamalytics": {"status": "ok", "mode": "test", "ip": "8.8.8.8"}}

    def fake_get(url, **kwargs):
        calls.update({"url": url, **kwargs})
        return Response()

    monkeypatch.setattr(optional_providers.httpx, "get", fake_get)
    result = optional_providers.test_provider_key("scamalytics", "account-name|secret-key")
    assert result["status"] == "connected"
    assert calls["url"].endswith("/account-name")
    assert calls["params"]["key"] == "secret-key"
    assert calls["params"]["test"] == "1"
