from __future__ import annotations

import httpx
import pytest

from ipverity.services import optional_providers


@pytest.mark.parametrize("provider_id", ["bigdatacloud", "greynoise", "virustotal", "otx", "ipdb", "ipinfo", "ipdata", "ipregistry", "ipgeolocation", "ip2location", "ip2proxy", "ipstack", "scamalytics", "vpndetection", "maxmind", "dbip", "crowdsec", "ipqualityscore", "proxycheck", "abuseipdb"])
def test_provider_key_connection_uses_provider_authentication(provider_id, monkeypatch):
    calls = {}

    class Response:
        status_code = 200

        def json(self):
            if provider_id == "bigdatacloud":
                return {"ip": "8.8.8.8", "asn": "AS15169"}
            if provider_id == "vpndetection":
                return {"ip": "8.8.8.8", "vpn": False}
            if provider_id == "maxmind":
                return {"country": {"iso_code": "US"}}
            if provider_id == "dbip":
                return {"apiKey": "local-secret", "status": "active"}
            if provider_id == "crowdsec":
                return {"ip": "8.8.8.8", "ip_range_score": 0}
            if provider_id == "ipqualityscore":
                return {"success": True, "fraud_score": 0}
            if provider_id == "proxycheck":
                return {"status": "ok", "8.8.8.8": {"proxy": "no"}}
            if provider_id == "abuseipdb":
                return {"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 0}}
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
    credential = "test-user|local-secret" if provider_id == "scamalytics" else "12345|local-secret" if provider_id == "maxmind" else "local-secret"
    result = optional_providers.test_provider_key(provider_id, credential)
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


def test_maxmind_uses_account_id_and_license_key_basic_auth(monkeypatch):
    calls = {}

    class Response:
        status_code = 200
        def json(self):
            return {"country": {"iso_code": "US"}}

    def fake_get(url, **kwargs):
        calls.update({"url": url, **kwargs})
        return Response()

    monkeypatch.setattr(optional_providers.httpx, "get", fake_get)
    optional_providers.test_provider_key("maxmind", "12345|license-secret")
    assert calls["auth"] == ("12345", "license-secret")


def test_custom_provider_uses_selected_authentication_and_requires_https_json(monkeypatch):
    calls = {}

    class Response:
        status_code = 200
        def json(self):
            return {"ok": True}

    def fake_get(url, **kwargs):
        calls.update({"url": url, **kwargs})
        return Response()

    monkeypatch.setattr(optional_providers.httpx, "get", fake_get)
    result = optional_providers.test_custom_provider_key("https://api.example.test/health", "secret", "x-api-key")
    assert result["status"] == "connected"
    assert calls["headers"]["x-api-key"] == "secret"
    with pytest.raises(ValueError, match="HTTPS"):
        optional_providers.test_custom_provider_key("http://api.example.test/health", "secret")
