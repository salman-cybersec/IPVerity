from __future__ import annotations

import hashlib

import pytest
from email.message import EmailMessage

from fastapi.testclient import TestClient

from backend import app as service


def _client(tmp_path, monkeypatch):
    service._rate_events.clear()
    monkeypatch.setattr(service, "DB_PATH", tmp_path / "service.sqlite3")
    monkeypatch.setenv("IPVERITY_ENROLLMENT_CODE", "enroll-code-for-tests-long-enough")
    return TestClient(service.app)


def _enroll(client):
    response = client.post(
        "/v1/devices/enroll",
        json={"enrollment_code": "enroll-code-for-tests-long-enough", "device_label": "Test PC"},
    )
    assert response.status_code == 200
    return response.json()["device_token"]


def test_health_is_public():
    with TestClient(service.app) as client:
        assert client.get("/health").json()["status"] == "ok"


def test_device_enrollment_returns_token_and_stores_only_hash(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    token = _enroll(client)
    digest = hashlib.sha256(token.encode()).hexdigest()
    with service._db() as connection:
        row = connection.execute("SELECT token_hash FROM devices").fetchone()
    assert row[0] == digest
    assert token not in row[0]


def test_wrong_enrollment_code_rejected(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    response = client.post(
        "/v1/devices/enroll",
        json={"enrollment_code": "wrong-enrollment-code-000000000", "device_label": "PC"},
    )
    assert response.status_code == 403


def test_support_email_requires_explicit_consent(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    token = _enroll(client)
    response = client.post(
        "/v1/support/messages",
        headers={"Authorization": f"Bearer {token}"},
        json={"message": "Need help with reports", "consent_to_email": False},
    )
    assert response.status_code == 400


def test_support_email_sends_using_server_secrets(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    token = _enroll(client)
    monkeypatch.setenv("IPVERITY_SMTP_USERNAME", "ipverityofficial@gmail.com")
    monkeypatch.setenv("IPVERITY_SMTP_APP_PASSWORD", "app-password")
    monkeypatch.setenv("IPVERITY_SUPPORT_RECIPIENT", "cypherXsamii@gmail.com")
    sent = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            sent["connection"] = (host, port, timeout)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def ehlo(self):
            pass

        def starttls(self):
            pass

        def login(self, username, password):
            sent["login"] = (username, password)

        def send_message(self, message: EmailMessage):
            sent["message"] = message

    monkeypatch.setattr(service.smtplib, "SMTP", FakeSMTP)
    response = client.post(
        "/v1/support/messages",
        headers={"Authorization": f"Bearer {token}"},
        json={"message": "Please help with scan export", "consent_to_email": True},
    )
    assert response.status_code == 200
    assert sent["login"] == ("ipverityofficial@gmail.com", "app-password")
    assert sent["message"]["To"] == "cypherXsamii@gmail.com"


def test_ffraud_lookup_uses_private_server_key(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    token = _enroll(client)
    monkeypatch.setenv("IPVERITY_FFRAUD_API_KEY", "private-ffraud-key")
    observed = {}

    class FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return {"ip": "8.8.8.8", "fraud_score": 7, "is_proxy": False}

    def fake_post(url, **kwargs):
        observed["url"] = url
        observed.update(kwargs)
        return FakeResponse()

    monkeypatch.setattr(service.httpx, "post", fake_post)
    response = client.post(
        "/v1/ffraud/ip",
        headers={"Authorization": f"Bearer {token}"},
        json={"ip": "8.8.8.8"},
    )
    assert response.status_code == 200
    assert observed["headers"]["X-API-Key"] == "private-ffraud-key"
    assert response.json()["fraud_score"] == 7
    assert "api_key" not in response.json()


def test_private_routes_require_device_token(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    response = client.post(
        "/v1/ffraud/ip",
        json={"ip": "8.8.8.8"},
    )
    assert response.status_code == 401


def test_ffraud_batch_requires_device_and_valid_public_ips(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    token = _enroll(client)
    response = client.post(
        "/v1/ffraud/batch",
        headers={"Authorization": f"Bearer {token}"},
        json={"ips": ["8.8.8.8", "1.1.1.1"]},
    )
    # Provider configuration is intentionally absent in this test environment.
    assert response.status_code == 503
    invalid = client.post(
        "/v1/ffraud/batch",
        headers={"Authorization": f"Bearer {token}"},
        json={"ips": ["127.0.0.1"]},
    )
    assert invalid.status_code == 422


def test_ffraud_batch_normalizes_results_and_keeps_key_private(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    token = _enroll(client)
    monkeypatch.setenv("IPVERITY_FFRAUD_API_KEY", "server-only-key")

    class FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return {"results": [
                {"ip": "8.8.8.8", "fraud_score": 9, "api_key": "should-not-return"},
                {"ip": "1.1.1.1", "fraud_score": 4},
            ]}

    def fake_post(url, **kwargs):
        assert url.endswith("/v1/ip/batch")
        assert kwargs["headers"]["X-API-Key"] == "server-only-key"
        return FakeResponse()

    monkeypatch.setattr(service.httpx, "post", fake_post)
    response = client.post(
        "/v1/ffraud/batch",
        headers={"Authorization": f"Bearer {token}"},
        json={"ips": ["8.8.8.8", "1.1.1.1"]},
    )
    assert response.status_code == 200
    rows = response.json()["results"]
    assert [row["ip"] for row in rows] == ["8.8.8.8", "1.1.1.1"]
    assert all("api_key" not in row for row in rows)



def test_device_enrollment_is_rate_limited(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    service._rate_events.clear()
    payload = {
        "enrollment_code": "enroll-code-for-tests-long-enough",
        "device_label": "Rate Limit Test",
    }
    statuses = [
        client.post("/v1/devices/enroll", json=payload).status_code
        for _ in range(6)
    ]
    assert statuses == [200, 200, 200, 200, 200, 429]



def test_shared_news_requires_enrolled_device(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    response = client.get("/v1/news")
    assert response.status_code == 401


def test_shared_news_returns_central_cache_for_enrolled_device(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    token = _enroll(client)
    expected = {
        "items": [{
            "title": "Security advisory",
            "url": "https://example.com/advisory",
            "summary": "Patch available",
            "published": "2026-12-06T00:00:00+00:00",
            "source": "Test Source",
        }],
        "sources": [{"name": "Test Source", "status": "available", "items": 1}],
        "checked_at": "2026-12-06T00:00:00+00:00",
        "refresh_interval_seconds": 900,
        "notice": "News articles are informational and are not used as malicious-IP evidence.",
    }
    monkeypatch.setattr("backend.app.get_news", lambda: expected)
    response = client.get(
        "/v1/news",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 200
    assert response.json() == expected


def test_support_email_has_per_device_hourly_limit(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    token = _enroll(client)
    monkeypatch.setenv("IPVERITY_SMTP_USERNAME", "ipverityofficial@gmail.com")
    monkeypatch.setenv("IPVERITY_SMTP_APP_PASSWORD", "test-app-password")
    monkeypatch.setenv("IPVERITY_SUPPORT_RECIPIENT", "cypherXSamii@gmail.com")

    class FakeSMTP:
        def __init__(self, *args, **kwargs):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def ehlo(self):
            pass
        def starttls(self):
            pass
        def login(self, *args):
            pass
        def send_message(self, message):
            pass

    monkeypatch.setattr(service.smtplib, "SMTP", FakeSMTP)
    headers = {"Authorization": f"Bearer {token}"}
    payload = {"message": "Please help with my scan.", "consent_to_email": True}
    statuses = [
        client.post("/v1/support/messages", headers=headers, json=payload).status_code
        for _ in range(11)
    ]
    assert statuses == [200] * 10 + [429]



@pytest.mark.parametrize("close_reason", ["ai_resolved", "human_required", "customer_inactive", "customer_closed"])
def test_closed_support_ticket_sends_one_complete_transcript_email(tmp_path, monkeypatch, close_reason):
    client = _client(tmp_path, monkeypatch)
    token = _enroll(client)
    monkeypatch.setenv("IPVERITY_SMTP_USERNAME", "ipverityofficial@gmail.com")
    monkeypatch.setenv("IPVERITY_SMTP_APP_PASSWORD", "test-app-password")
    monkeypatch.setenv("IPVERITY_SUPPORT_RECIPIENT", "cypherXSamii@gmail.com")
    sent = []

    class FakeSMTP:
        def __init__(self, *args, **kwargs):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def ehlo(self):
            pass
        def starttls(self):
            pass
        def login(self, *args):
            pass
        def send_message(self, message):
            sent.append(message)

    monkeypatch.setattr(service.smtplib, "SMTP", FakeSMTP)
    payload = {
        "ticket_id": "IPV-SUP-20261206-ABCDEF12",
        "installation_id": "stable_installation_123",
        "full_name": "Test Customer",
        "email": "customer@gmail.com",
        "phone": "+923001234567",
        "opened_at": "2026-12-06T10:00:00+00:00",
        "closed_at": "2026-12-06T10:15:00+00:00",
        "close_reason": close_reason,
        "consent_to_email": True,
        "messages": [
            {"role": "user", "content": "My report is not exporting.", "created_at": "10:01"},
            {"role": "assistant", "content": "Please retry the PDF export.", "created_at": "10:02"},
        ],
    }
    headers = {"Authorization": f"Bearer {token}"}
    first = client.post("/v1/support/tickets/close", headers=headers, json=payload)
    second = client.post("/v1/support/tickets/close", headers=headers, json=payload)

    assert first.status_code == 200
    assert first.json()["status"] == "sent"
    assert second.status_code == 200
    assert second.json()["status"] == "already_sent"
    assert len(sent) == 1
    body = sent[0].get_content()
    assert "IPV-SUP-20261206-ABCDEF12" in body
    assert "customer@gmail.com" in body
    assert "stable_installation_123" in body
    assert "My report is not exporting." in body
    assert "Please retry the PDF export." in body
    assert sent[0]["To"] == "cypherXSamii@gmail.com"


def test_closed_support_ticket_requires_explicit_email_consent(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    token = _enroll(client)
    response = client.post(
        "/v1/support/tickets/close",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "ticket_id": "IPV-SUP-20261206-ABCDEF12",
            "full_name": "Test Customer",
            "email": "customer@gmail.com",
            "phone": "+923001234567",
            "opened_at": "open",
            "closed_at": "close",
            "close_reason": "customer_closed",
            "messages": [],
            "consent_to_email": False,
        },
    )
    assert response.status_code == 400


def test_closed_support_ticket_rejects_non_gmail_contact(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    token = _enroll(client)
    response = client.post(
        "/v1/support/tickets/close",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "ticket_id": "IPV-SUP-20261206-ABCDEF12",
            "full_name": "Test Customer",
            "email": "customer@yahoo.com",
            "phone": "+923001234567",
            "opened_at": "open",
            "closed_at": "close",
            "close_reason": "customer_closed",
            "messages": [],
            "consent_to_email": True,
        },
    )
    assert response.status_code == 422

def test_failed_ticket_email_can_be_retried_without_duplicate_after_success(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    token = _enroll(client)
    monkeypatch.setenv("IPVERITY_SMTP_USERNAME", "ipverityofficial@gmail.com")
    monkeypatch.setenv("IPVERITY_SMTP_APP_PASSWORD", "test-app-password")
    monkeypatch.setenv("IPVERITY_SUPPORT_RECIPIENT", "cypherXsamii@gmail.com")
    sent = []
    state = {"fail": True}

    class FakeSMTP:
        def __init__(self, *args, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def ehlo(self): pass
        def starttls(self): pass
        def login(self, *args): pass
        def send_message(self, message):
            if state["fail"]:
                raise service.smtplib.SMTPException("temporary test failure")
            sent.append(message)

    monkeypatch.setattr(service.smtplib, "SMTP", FakeSMTP)
    headers = {"Authorization": f"Bearer {token}"}
    payload = {
        "ticket_id": "IPV-SUP-20261206-RETRY123",
        "full_name": "Test Customer",
        "email": "customer@gmail.com",
        "phone": "+923001234567",
        "opened_at": "2026-12-06T10:00:00+00:00",
        "closed_at": "2026-12-06T10:15:00+00:00",
        "close_reason": "ai_resolved",
        "consent_to_email": True,
        "messages": [{"role": "user", "content": "It is fixed now.", "created_at": "10:15"}],
    }
    failed = client.post("/v1/support/tickets/close", headers=headers, json=payload)
    assert failed.status_code == 502
    with service._db() as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM support_email_deliveries WHERE ticket_id=?",
            (payload["ticket_id"],),
        ).fetchone()[0]
    assert count == 0
    state["fail"] = False
    retried = client.post("/v1/support/tickets/close", headers=headers, json=payload)
    duplicate = client.post("/v1/support/tickets/close", headers=headers, json=payload)
    assert retried.status_code == 200
    assert retried.json()["status"] == "sent"
    assert duplicate.status_code == 200
    assert duplicate.json()["status"] == "already_sent"
    assert len(sent) == 1

def test_closed_support_ticket_accepts_full_urdu_transcript_within_limit(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    token = _enroll(client)
    monkeypatch.setenv("IPVERITY_SMTP_USERNAME", "ipverityofficial@gmail.com")
    monkeypatch.setenv("IPVERITY_SMTP_APP_PASSWORD", "test-app-password")
    monkeypatch.setenv("IPVERITY_SUPPORT_RECIPIENT", "cypherXSamii@gmail.com")
    sent = []

    class FakeSMTP:
        def __init__(self, *args, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def ehlo(self): pass
        def starttls(self): pass
        def login(self, *args): pass
        def send_message(self, message): sent.append(message)

    monkeypatch.setattr(service.smtplib, "SMTP", FakeSMTP)
    urdu_text = "مسئلہ حل کرنے کی کوشش جاری ہے۔" * 100
    payload = {
        "ticket_id": "IPV-SUP-20261206-URDU1234",
        "full_name": "Urdu Customer",
        "email": "customer@gmail.com",
        "phone": "+923001234567",
        "opened_at": "2026-12-06T10:00:00+00:00",
        "closed_at": "2026-12-06T10:15:00+00:00",
        "close_reason": "customer_closed",
        "consent_to_email": True,
        "messages": [
            {"role": "user", "content": urdu_text, "created_at": "10:01"},
            {"role": "assistant", "content": urdu_text, "created_at": "10:02"},
            {"role": "user", "content": urdu_text, "created_at": "10:03"},
            {"role": "assistant", "content": urdu_text, "created_at": "10:04"},
        ],
    }
    response = client.post(
        "/v1/support/tickets/close",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    assert response.status_code == 200
    assert len(sent) == 1
    assert sent[0].get_content().count("مسئلہ حل کرنے کی کوشش جاری ہے۔") >= 4

