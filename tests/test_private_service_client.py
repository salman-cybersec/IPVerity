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
