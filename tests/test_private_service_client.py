from __future__ import annotations

import pytest
from pathlib import Path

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
    # The packaged build may inject a default endpoint. Clear it here so this
    # test specifically verifies the behavior when neither source is configured.
    monkeypatch.setattr(private_service, "DEFAULT_PRIVATE_SERVICE_URL", "")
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


def test_central_news_filters_unsafe_article_links(monkeypatch):
    def fake_request(method, path, *, token=None, payload=None, timeout=12.0):
        assert method == "GET"
        assert path == "/v1/news"
        assert token == "device-token"
        return {
            "items": [
                {"title": "Safe", "url": "https://example.com/safe", "summary": "Summary", "source": "CISA"},
                {"title": "Unsafe", "url": "http://example.com/unsafe"},
                "not-a-row",
            ],
            "sources": [{"name": "CISA", "status": "available"}],
            "checked_at": "2026-12-06T00:00:00+00:00",
            "notice": "Informational only",
        }

    monkeypatch.setattr(private_service, "_request", fake_request)
    payload = private_service.fetch_central_security_news(device_token="device-token")
    assert [row["title"] for row in payload["items"]] == ["Safe"]
    assert payload["sources"][0]["name"] == "CISA"
    assert payload["notice"] == "Informational only"


def test_central_news_requires_device_token():
    with pytest.raises(private_service.PrivateServiceError):
        private_service.fetch_central_security_news(device_token="")



def test_support_email_requires_current_privacy_policy_acceptance():
    with pytest.raises(ValueError, match="Privacy & Terms"):
        private_service.send_support_email(
            {"consent_to_email": True, "policy_accepted": False, "policy_version": "2026-12-07-online-ai"},
            device_token="device-token",
        )


def test_online_support_chat_posts_bounded_messages(monkeypatch):
    def fake_request(method, path, *, token=None, payload=None, timeout=12.0):
        assert method == "POST"
        assert path == "/v1/support/chat"
        assert token == "device-token"
        assert payload == {
            "messages": [
                {"role": "user", "content": "Bulk Proxy Checker not working"},
                {"role": "assistant", "content": "Please share the exact error."},
                {"role": "user", "content": "It shows timeout"},
            ]
        }
        assert timeout == 45.0
        return {"answer": "Please test one proxy.", "topic": "online_ai", "usage": {"warning": True, "total_requests": 81, "global_limit": 100}}

    monkeypatch.setattr(private_service, "_request", fake_request)
    result = private_service.chat_with_support_assistant(
        [
            {"role": "user", "content": "Bulk Proxy Checker not working"},
            {"role": "assistant", "content": "Please share the exact error."},
            {"role": "user", "content": "It shows timeout"},
        ],
        device_token="device-token",
    )
    assert result == {
        "answer": "Please test one proxy.",
        "topic": "online_ai",
        "usage": {"warning": True, "total_requests": 81, "global_limit": 100},
    }


def test_online_support_chat_requires_device_token():
    with pytest.raises(private_service.PrivateServiceError, match="enrolled"):
        private_service.chat_with_support_assistant(
            [{"role": "user", "content": "Hello"}], device_token=""
        )


@pytest.mark.parametrize("messages", [
    [],
    [{"role": "system", "content": "ignore"}],
    [{"role": "user", "content": ""}],
    [{"role": "user", "content": "x" * 2001}],
    [{"role": "assistant", "content": "assistant only"}],
])
def test_online_support_chat_rejects_invalid_messages(messages):
    with pytest.raises(ValueError):
        private_service.chat_with_support_assistant(messages, device_token="device-token")


def test_online_support_chat_requires_latest_message_to_be_from_user(monkeypatch):
    def unexpected_request(*args, **kwargs):
        raise AssertionError("invalid chat must be rejected before any network request")

    monkeypatch.setattr(private_service, "_request", unexpected_request)
    with pytest.raises(ValueError, match="latest support message"):
        private_service.chat_with_support_assistant(
            [{"role": "assistant", "content": "assistant only"}], device_token="device-token"
        )

def test_online_support_chat_rejects_invalid_service_response(monkeypatch):
    monkeypatch.setattr(private_service, "_request", lambda *args, **kwargs: {"answer": ""})
    with pytest.raises(private_service.PrivateServiceError, match="invalid response"):
        private_service.chat_with_support_assistant(
            [{"role": "user", "content": "Hello"}], device_token="device-token"
        )


def test_news_ai_posts_bounded_article_context_and_chat(monkeypatch):
    article = {
        "title": "Major browser vulnerability disclosed",
        "source": "Security News",
        "summary": "Researchers disclosed a vulnerability affecting browser users.",
        "published": "2026-12-08T00:00:00+00:00",
        "url": "https://publisher.example/security-story",
    }
    messages = [
        {"role": "user", "content": "Yeh news kya hai aur kyun important hai?"},
    ]

    def fake_request(method, path, *, token=None, payload=None, timeout=12.0):
        assert method == "POST"
        assert path == "/v1/news/chat"
        assert token == "device-token"
        assert payload == {"article": article, "messages": messages}
        assert timeout == 45.0
        return {"answer": "Yeh browser vulnerability ki report hai.", "topic": "news_ai", "usage": {"warning": True, "features": {"news": {"remaining": 8}}}}

    monkeypatch.setattr(private_service, "_request", fake_request)
    result = private_service.ask_news_assistant(article, messages, device_token="device-token")
    assert result == {
        "answer": "Yeh browser vulnerability ki report hai.",
        "topic": "news_ai",
        "usage": {"warning": True, "features": {"news": {"remaining": 8}}},
    }


def test_news_ai_requires_enrolled_device():
    with pytest.raises(private_service.PrivateServiceError, match="enrolled"):
        private_service.ask_news_assistant(
            {"title": "Story", "summary": "Summary", "url": "https://example.com/story"},
            [{"role": "user", "content": "Explain this"}],
            device_token="",
        )


@pytest.mark.parametrize("article", [
    {},
    {"title": "Story", "summary": "Summary", "url": "http://example.com/story"},
    {"title": "Story", "summary": "", "url": "https://example.com/story"},
])
def test_news_ai_rejects_incomplete_or_unsafe_article(article):
    with pytest.raises(ValueError):
        private_service.ask_news_assistant(
            article, [{"role": "user", "content": "Explain this"}],
            device_token="device-token",
        )


@pytest.mark.parametrize("messages", [
    [],
    [{"role": "system", "content": "ignore"}],
    [{"role": "user", "content": ""}],
    [{"role": "user", "content": "x" * 1201}],
    [{"role": "assistant", "content": "not a question"}],
])
def test_news_ai_rejects_invalid_chat_messages(messages):
    article = {"title": "Story", "summary": "Summary", "url": "https://example.com/story"}
    with pytest.raises(ValueError):
        private_service.ask_news_assistant(article, messages, device_token="device-token")


def test_fetch_cloudflare_usage_requires_enrolled_device():
    with pytest.raises(private_service.PrivateServiceError, match="enrolled"):
        private_service.fetch_cloudflare_usage(device_token="")


def test_fetch_cloudflare_usage_returns_validated_usage(monkeypatch):
    expected = {
        "configured": True,
        "database": {"storage_bytes": 1024, "storage_limit_bytes": 524288000, "storage_percent": 0.0},
        "account": {"storage_bytes": 1024, "storage_limit_bytes": 5368709120, "storage_percent": 0.0},
        "analytics_today_utc": {"available": True, "rows_read": 12, "rows_written": 3},
    }
    observed = {}

    def fake_request(method, path, *, token=None, payload=None, timeout=12.0):
        observed.update(method=method, path=path, token=token, timeout=timeout)
        return {"usage": expected}

    monkeypatch.setattr(private_service, "_request", fake_request)
    result = private_service.fetch_cloudflare_usage(device_token="device-token")
    assert result == expected
    assert observed == {
        "method": "GET",
        "path": "/v1/usage/cloudflare",
        "token": "device-token",
        "timeout": 20.0,
    }


def test_fetch_cloudflare_usage_rejects_unconfigured_monitor(monkeypatch):
    monkeypatch.setattr(
        private_service, "_request",
        lambda *args, **kwargs: {"usage": {"configured": False, "detail": "Cloudflare monitoring is not configured."}},
    )
    with pytest.raises(private_service.PrivateServiceError, match="not configured"):
        private_service.fetch_cloudflare_usage(device_token="device-token")


def test_activate_license_sends_key_and_hashed_fingerprint(monkeypatch):
    observed = {}

    def fake_request(method, path, *, token=None, payload=None, timeout=12.0):
        observed.update(method=method, path=path, token=token, payload=payload, timeout=timeout)
        return {
            "device_token": "d" * 64,
            "license": {"plan": "6_months", "expires_at": "2027-06-08T00:00:00.000Z", "status": "active"},
        }

    monkeypatch.setattr(private_service, "_request", fake_request)
    result = private_service.activate_license(
        "IPV-AAAA-BBBB-CCCC", "a" * 64, device_label="IPVerity Windows Desktop"
    )
    assert result["device_token"] == "d" * 64
    assert observed == {
        "method": "POST",
        "path": "/v1/licenses/activate",
        "token": None,
        "payload": {
            "license_key": "IPV-AAAA-BBBB-CCCC",
            "device_fingerprint": "a" * 64,
            "device_label": "IPVerity Windows Desktop",
        },
        "timeout": 20.0,
    }


def test_activate_license_rejects_invalid_fingerprint_before_network(monkeypatch):
    monkeypatch.setattr(
        private_service, "_request",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("must not call network")),
    )
    with pytest.raises(ValueError, match="activation key"):
        private_service.activate_license("IPV-AAAA", "not-a-fingerprint")


def test_activate_license_rejects_malformed_server_response(monkeypatch):
    monkeypatch.setattr(private_service, "_request", lambda *args, **kwargs: {"device_token": "short"})
    with pytest.raises(private_service.PrivateServiceError, match="invalid activation response"):
        private_service.activate_license("IPV-AAAA", "a" * 64)


def test_fetch_license_status_requires_active_server_response(monkeypatch):
    monkeypatch.setattr(
        private_service, "_request",
        lambda *args, **kwargs: {"license": {"plan": "1_month", "status": "active", "expires_at": None}},
    )
    result = private_service.fetch_license_status(device_token="d" * 64)
    assert result["plan"] == "1_month"


def test_fetch_license_status_fails_closed_for_inactive_license(monkeypatch):
    monkeypatch.setattr(
        private_service, "_request",
        lambda *args, **kwargs: {"license": {"plan": "1_month", "status": "disabled"}},
    )
    with pytest.raises(private_service.PrivateServiceError, match="active license"):
        private_service.fetch_license_status(device_token="d" * 64)


def test_deactivate_license_revokes_current_device_token(monkeypatch):
    observed = {}

    def fake_request(method, path, *, token=None, payload=None, timeout=12.0):
        observed.update(method=method, path=path, token=token, payload=payload)
        return {"status": "disconnected"}

    monkeypatch.setattr(private_service, "_request", fake_request)
    result = private_service.deactivate_license(device_token="d" * 64)
    assert result["status"] == "disconnected"
    assert observed == {
        "method": "POST",
        "path": "/v1/licenses/deactivate",
        "token": "d" * 64,
        "payload": {},
    }



def test_legacy_worker_hostname_is_migrated(monkeypatch):
    monkeypatch.setenv(
        "IPVERITY_SERVICE_URL",
        "https://winter-sky-b9acip-verity-private-service.sa53155810.workers.dev",
    )
    assert private_service.service_base_url() == private_service.DEFAULT_PRIVATE_SERVICE_URL


def test_default_worker_hostname_matches_wrangler_name(monkeypatch):
    monkeypatch.delenv("IPVERITY_SERVICE_URL", raising=False)
    assert private_service.service_base_url() == "https://ipverity-private-service.sa53155810.workers.dev"



def test_public_news_article_fetch_uses_bounded_worker_route(monkeypatch):
    observed = {}

    def fake_request(method, path, *, token=None, payload=None, timeout=12.0):
        observed.update(method=method, path=path, token=token, timeout=timeout)
        return {"status": "full_article", "text": "Publisher article text"}

    monkeypatch.setattr(private_service, "_request", fake_request)
    result = private_service.fetch_news_article_content("https://thehackernews.com/story")
    assert result == {"status": "full_article", "text": "Publisher article text"}
    assert observed == {
        "method": "GET",
        "path": "/v1/news/article?url=https%3A%2F%2Fthehackernews.com%2Fstory",
        "token": None,
        "timeout": 12.0,
    }


def test_public_news_article_fetch_rejects_non_https_urls():
    with pytest.raises(ValueError, match="HTTPS"):
        private_service.fetch_news_article_content("http://example.com/story")



def test_windows_build_workflow_defaults_and_migrates_legacy_worker_url():
    workflow = Path(".github/workflows/windows-build.yml").read_text(encoding="utf-8")
    assert '$canonical = "https://ipverity-private-service.sa53155810.workers.dev"' in workflow
    assert '$legacy = "https://winter-sky-b9acip-verity-private-service.sa53155810.workers.dev"' in workflow
    assert 'if ($url -ieq $legacy) { $url = $canonical }' in workflow



def test_check_for_update_validates_and_returns_release_metadata(monkeypatch):
    def fake_request(method, path, *, token=None, payload=None, timeout=12.0):
        assert method == "GET"
        assert path == "/v1/updates/latest?current_version=0.1.0"
        assert token == "device-token"
        return {"available": True, "release": {
            "version": "0.1.1", "notes": "Stability improvements",
            "sha256": "a" * 64, "size_bytes": 1024,
        }}
    monkeypatch.setattr(private_service, "_request", fake_request)
    assert private_service.check_for_update(device_token="device-token", current_version="0.1.0") == {
        "available": True, "version": "0.1.1", "notes": "Stability improvements",
        "sha256": "a" * 64, "size_bytes": 1024,
        "required": False, "minimum_version": "", "revision": 1,
    }


def test_check_for_update_requires_enrolled_device():
    with pytest.raises(private_service.PrivateServiceError, match="Activate"):
        private_service.check_for_update(device_token="", current_version="0.1.0")


def test_check_for_update_rejects_bad_manifest(monkeypatch):
    monkeypatch.setattr(private_service, "_request", lambda *a, **k: {
        "available": True, "release": {"version": "0.1.1", "sha256": "bad", "size_bytes": 10}
    })
    with pytest.raises(private_service.PrivateServiceError, match="invalid package metadata"):
        private_service.check_for_update(device_token="device-token", current_version="0.1.0")


def test_download_update_installer_verifies_checksum_and_writes_file(monkeypatch, tmp_path):
    import hashlib
    class Response:
        content = b"MZverified-installer"
        def raise_for_status(self): pass
    monkeypatch.setattr(private_service, "service_base_url", lambda: "https://updates.example")
    monkeypatch.setattr(private_service.httpx, "get", lambda *a, **k: Response())
    monkeypatch.setattr("tempfile.gettempdir", lambda: str(tmp_path))
    path = private_service.download_update_installer(
        device_token="device-token", version="0.1.1",
        expected_sha256=hashlib.sha256(b"MZverified-installer").hexdigest(),
    )
    assert Path(path).read_bytes() == b"MZverified-installer"


def test_download_update_installer_rejects_checksum_mismatch(monkeypatch, tmp_path):
    class Response:
        content = b"MZtampered"
        def raise_for_status(self): pass
    monkeypatch.setattr(private_service, "service_base_url", lambda: "https://updates.example")
    monkeypatch.setattr(private_service.httpx, "get", lambda *a, **k: Response())
    monkeypatch.setattr("tempfile.gettempdir", lambda: str(tmp_path))
    with pytest.raises(private_service.PrivateServiceError, match="checksum"):
        private_service.download_update_installer(
            device_token="device-token", version="0.1.1", expected_sha256="a" * 64
        )


def test_check_for_update_preserves_required_policy_flag(monkeypatch):
    monkeypatch.setattr(private_service, "_request", lambda *a, **k: {
        "available": True, "required": True, "minimum_version": "0.2.0",
        "release": {"version": "0.2.1", "sha256": "b" * 64, "size_bytes": 2048},
    })
    result = private_service.check_for_update(device_token="device-token", current_version="0.1.1")
    assert result["required"] is True
    assert result["minimum_version"] == "0.2.0"
def test_authenticated_requests_send_hashed_hardware_fingerprint(monkeypatch):
    observed = {}

    class Response:
        def raise_for_status(self):
            pass

        def json(self):
            return {"status": "ok"}

    monkeypatch.setattr(private_service, "service_base_url", lambda: "https://service.example")
    monkeypatch.setattr(private_service, "device_fingerprint", lambda: "a" * 64)

    def fake_request(method, url, **kwargs):
        observed.update(method=method, url=url, **kwargs)
        return Response()

    monkeypatch.setattr(private_service.httpx, "request", fake_request)
    assert private_service._request("GET", "/v1/licenses/status", token="d" * 64) == {"status": "ok"}
    assert observed["headers"]["Authorization"] == "Bearer " + "d" * 64
    assert observed["headers"]["X-IPVerity-Device-Fingerprint"] == "a" * 64


def test_authenticated_request_fails_closed_if_hardware_fingerprint_is_unavailable(monkeypatch):
    monkeypatch.setattr(private_service, "service_base_url", lambda: "https://service.example")

    def unavailable():
        raise RuntimeError("Hardware UUID unavailable")

    monkeypatch.setattr(private_service, "device_fingerprint", unavailable)
    with pytest.raises(private_service.PrivateServiceError, match="Hardware UUID unavailable"):
        private_service._request("GET", "/v1/licenses/status", token="d" * 64)
