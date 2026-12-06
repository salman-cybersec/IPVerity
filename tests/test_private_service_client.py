from __future__ import annotations

import pytest

from ipverity.services import private_service


def test_service_url_requires_https(monkeypatch):
    monkeypatch.setenv("IPVERITY_SERVICE_URL", "http://example.com")
    with pytest.raises(private_service.PrivateServiceError, match="HTTPS"):
        private_service.service_base_url()


def test_localhost_http_is_allowed_for_development(monkeypatch):
    monkeypatch.setenv("IPVERITY_SERVICE_URL", "http://127.0.0.1:8080/")
    assert private_service.service_base_url() == "http://127.0.0.1:8080"


def test_missing_service_url_is_disabled(monkeypatch):
    monkeypatch.delenv("IPVERITY_SERVICE_URL", raising=False)
    assert private_service.service_base_url() is None


def test_service_url_rejects_embedded_credentials(monkeypatch):
    monkeypatch.setenv("IPVERITY_SERVICE_URL", "https://user:pass@example.com")
    with pytest.raises(private_service.PrivateServiceError):
        private_service.service_base_url()


def test_support_message_validation():
    with pytest.raises(ValueError):
        private_service.send_support_email("  ", device_token="token")



def test_central_ffraud_batch_rejects_private_ip():
    with pytest.raises(ValueError, match="public"):
        private_service.lookup_central_ffraud_batch(
            ["127.0.0.1"], device_token="device-token"
        )


def test_central_ffraud_batch_validates_matching_response(monkeypatch):
    def fake_request(method, path, *, token=None, payload=None, timeout=12.0):
        assert method == "POST"
        assert path == "/v1/ffraud/batch"
        assert token == "device-token"
        assert payload == {"ips": ["8.8.8.8", "1.1.1.1"]}
        return {"results": [
            {"ip": "8.8.8.8", "status": "available"},
            {"ip": "1.1.1.1", "status": "available"},
        ]}

    monkeypatch.setattr(private_service, "_request", fake_request)
    rows = private_service.lookup_central_ffraud_batch(
        ["8.8.8.8", "1.1.1.1"], device_token="device-token"
    )
    assert [row["ip"] for row in rows] == ["8.8.8.8", "1.1.1.1"]
