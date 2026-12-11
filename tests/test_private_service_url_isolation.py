from pathlib import Path

import ipverity.services.private_service as private_service


def test_explicit_service_url_overrides_process_environment(monkeypatch):
    monkeypatch.setenv("IPVERITY_SERVICE_URL", "https://environment.example")
    assert private_service.service_base_url("https://worker-a.example") == "https://worker-a.example"


def test_service_base_url_keeps_environment_fallback(monkeypatch):
    monkeypatch.setenv("IPVERITY_SERVICE_URL", "https://environment.example")
    assert private_service.service_base_url() == "https://environment.example"


def test_request_uses_explicit_service_url_without_mutating_environment(monkeypatch):
    captured = {}

    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            return {"ok": True}

    def fake_request(method, url, **kwargs):
        captured["url"] = url
        return Response()

    monkeypatch.setenv("IPVERITY_SERVICE_URL", "https://environment.example")
    monkeypatch.setattr(private_service.httpx, "request", fake_request)

    result = private_service._request(
        "GET", "/v1/news", service_url="https://worker-b.example"
    )

    assert result == {"ok": True}
    assert captured["url"] == "https://worker-b.example/v1/news"
    assert private_service.service_base_url() == "https://environment.example"


def test_lookup_and_news_workers_receive_service_url_without_environment_writes():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    lookup = source.split("class LookupWorker", 1)[1].split("class ", 1)[0]
    news = source.split("class NewsFeedWorker", 1)[1].split("class ", 1)[0]

    assert "load_preferences()" not in lookup
    assert "os.environ[" not in lookup
    assert "lookup_central_ffraud(self.address, device_token=device_token, service_url=self.service_url)" in lookup
    assert "os.environ[" not in news
    assert "service_url=self.service_url" in news

    assert source.count('self.preferences.get("private_service_url")') >= 3
