from unittest.mock import Mock

import httpx
import pytest

from ipverity.services.ip_lookup import IPLookupError, lookup_ip


def response(payload):
    mock = Mock()
    mock.raise_for_status.return_value = None
    mock.json.return_value = payload
    return mock


def test_lookup_normalizes_provider_response(monkeypatch):
    payload = {
        "success": True,
        "ip": "8.8.8.8",
        "type": "IPv4",
        "country": "United States",
        "region": "Virginia",
        "city": "Ashburn",
        "continent": "North America",
        "timezone": {"id": "America/New_York"},
        "connection": {"isp": "Example ISP", "org": "Example Org", "asn": 15169},
        "security": {"proxy": False, "vpn": False, "tor": False},
    }
    monkeypatch.setattr("ipverity.services.ip_lookup.httpx.get", lambda *a, **k: response(payload))

    result = lookup_ip("8.8.8.8")

    assert result["ip"] == "8.8.8.8"
    assert result["isp"] == "Example ISP"
    assert result["asn"] == 15169
    assert result["timezone"] == "America/New_York"
    assert result["is_proxy"] is False
    assert result["source"] == "ipwho.is"
    assert result["checked_at"]


def test_lookup_rejects_provider_failure(monkeypatch):
    monkeypatch.setattr(
        "ipverity.services.ip_lookup.httpx.get",
        lambda *a, **k: response({"success": False, "message": "Invalid IP"}),
    )
    with pytest.raises(IPLookupError, match="Invalid IP"):
        lookup_ip("8.8.8.8")


def test_lookup_rejects_malformed_security_fields(monkeypatch):
    monkeypatch.setattr(
        "ipverity.services.ip_lookup.httpx.get",
        lambda *a, **k: response({"success": True, "connection": {}, "security": "unexpected"}),
    )
    with pytest.raises(IPLookupError, match="malformed"):
        lookup_ip("8.8.8.8")


def test_lookup_wraps_network_errors(monkeypatch):
    def fail(*args, **kwargs):
        raise httpx.TimeoutException("timed out")
    monkeypatch.setattr("ipverity.services.ip_lookup.httpx.get", fail)
    with pytest.raises(IPLookupError, match="request failed"):
        lookup_ip("8.8.8.8")


def test_lookup_does_not_call_provider_for_private_ip(monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("Provider must not be called for private IPs")
    monkeypatch.setattr("ipverity.services.ip_lookup.httpx.get", unexpected)
    with pytest.raises(ValueError):
        lookup_ip("192.168.1.1")
