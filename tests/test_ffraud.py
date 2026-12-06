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
