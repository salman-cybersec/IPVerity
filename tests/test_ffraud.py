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


def test_email_validation_rejects_malformed_addresses():
    for value in ("", "missing-at.example.com", "two@@example.com",
                  ".leading@example.com", "a..b@example.com", "user@-bad.example",
                  "user@localhost", "user name@example.com"):
        with pytest.raises(ValueError):
            ffraud.validate_email_address(value)


def test_email_validation_normalizes_idna_domain():
    assert ffraud.validate_email_address(" User@Exämple.org ") == "User@xn--exmple-cua.org"


def test_email_domain_check_reports_mx_and_disposable_status(monkeypatch):
    class DNSResponse(FakeResponse):
        def raise_for_status(self):
            return None

    def fake_get(url, **kwargs):
        assert url == "https://cloudflare-dns.com/dns-query"
        assert kwargs["params"]["type"] == "MX"
        return DNSResponse({
            "Status": 0,
            "Answer": [{"name": "example.com", "type": 15, "TTL": 300, "data": "10 mx.example.com"}],
        })

    monkeypatch.setattr(ffraud.httpx, "get", fake_get)
    result = ffraud.check_email_domain("user@mailinator.com")
    assert result["email_domain"] == "mailinator.com"
    assert result["is_disposable_domain"] is True
    assert result["mx_status"] == "available"
    assert result["mx_record_count"] == 1


def test_email_domain_check_reports_null_mx(monkeypatch):
    class DNSResponse(FakeResponse):
        def raise_for_status(self):
            return None

    monkeypatch.setattr(ffraud.httpx, "get", lambda *a, **k: DNSResponse({
        "Status": 0,
        "Answer": [{"name": "example.org", "type": 15, "TTL": 300, "data": "0 ."}],
    }))
    result = ffraud.check_email_domain("user@example.org")
    assert result["mx_status"] == "null_mx"


def test_email_domain_dns_failure_is_unknown_not_invalid(monkeypatch):
    def fail(*args, **kwargs):
        raise ffraud.httpx.ConnectError("offline")
    monkeypatch.setattr(ffraud.httpx, "get", fail)
    result = ffraud.check_email_domain("user@example.org")
    assert result["mx_status"] == "dns_unavailable"
    assert result["is_disposable_domain"] is False
