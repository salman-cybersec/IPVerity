from __future__ import annotations

import pytest

from ipverity.services import ffraud


class FakeResponse:
    def __init__(self, payload):
        self._payload = payload
    def raise_for_status(self):
        return None
    def json(self):
        return self._payload


def test_public_ip_lookup_normalizes_and_labels_provider(monkeypatch):
    def fake_request(method, url, **kwargs):
        assert method == "GET"
        assert url.endswith("/public/ip/8.8.8.8")
        return FakeResponse({"success": True, "fraud_score": 3, "risk": "low", "proxy": False})
    monkeypatch.setattr(ffraud.httpx, "request", fake_request)
    result = ffraud.lookup_ip("8.8.8.8")
    assert result["provider"] == "FFraud"
    assert result["status"] == "available"
    assert result["fraud_score"] == 3
    assert result["is_proxy"] is False


def test_private_ip_is_rejected():
    with pytest.raises(ValueError, match="globally routable"):
        ffraud.lookup_ip("192.168.1.1")


def test_invalid_score_is_rejected(monkeypatch):
    monkeypatch.setattr(ffraud.httpx, "request", lambda *a, **k: FakeResponse({
        "success": True, "ip": "8.8.8.8", "fraud_score": 101
    }))
    with pytest.raises(ffraud.FFraudError, match="invalid fraud score"):
        ffraud.lookup_ip("8.8.8.8")


def test_email_lookup_uses_public_endpoint_without_key(monkeypatch):
    def fake_request(method, url, **kwargs):
        assert method == "POST"
        assert url.endswith("/public/email/check")
        assert kwargs["json"] == {"email": "user@example.org"}
        return FakeResponse({"email": "user@example.org", "is_disposable": False})
    monkeypatch.setattr(ffraud.httpx, "request", fake_request)
    result = ffraud.lookup_email("user@example.org")
    assert result["provider"] == "FFraud"
    assert result["is_disposable"] is False


def test_batch_requires_key():
    with pytest.raises(ValueError, match="API key is required"):
        ffraud.lookup_ip_batch(["8.8.8.8"], api_key="")


def test_ip_response_normalizes_short_provider_field_names(monkeypatch):
    monkeypatch.setattr(ffraud.httpx, "request", lambda *a, **k: FakeResponse({
        "success": True,
        "fraud_score": 72,
        "proxy": True,
        "vpn": False,
        "tor": False,
        "relay": True,
        "hosting": False,
        "residential_proxy": True,
        "lat": 31.418,
        "lon": 73.079,
        "org": "Example Network",
    }))
    result = ffraud.lookup_ip("8.8.8.8")
    assert result["is_proxy"] is True
    assert result["is_vpn"] is False
    assert result["is_tor"] is False
    assert result["is_relay"] is True
    assert result["is_hosting"] is False
    assert result["is_residential_proxy"] is True
    assert result["latitude"] == 31.418
    assert result["longitude"] == 73.079
    assert result["organization"] == "Example Network"


def test_ip_response_does_not_overwrite_canonical_fields_with_aliases(monkeypatch):
    monkeypatch.setattr(ffraud.httpx, "request", lambda *a, **k: FakeResponse({
        "success": True,
        "is_proxy": False,
        "proxy": True,
    }))
    result = ffraud.lookup_ip("8.8.8.8")
    assert result["is_proxy"] is False
