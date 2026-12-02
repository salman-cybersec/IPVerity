import pytest

from ipverity.services.ip_lookup import normalize_ip


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("8.8.8.8", "8.8.8.8"),
        (" 1.1.1.1 ", "1.1.1.1"),
        ("2606:4700:4700::1111", "2606:4700:4700::1111"),
    ],
)
def test_normalize_public_ip(value, expected):
    assert normalize_ip(value) == expected


@pytest.mark.parametrize("value", ["", "not-an-ip", "192.168.1.1", "127.0.0.1", "::1"])
def test_reject_invalid_or_non_global_ip(value):
    with pytest.raises(ValueError):
        normalize_ip(value)


def test_lookup_requests_and_returns_capital(monkeypatch):
    from ipverity.services import ip_lookup

    captured = {}

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "success": True,
                "ip": "8.8.8.8",
                "capital": "Washington, D.C.",
                "connection": {"isp": "Example ISP", "org": "Example"},
                "security": {},
                "timezone": {"id": "America/Los_Angeles"},
            }

    def fake_get(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return FakeResponse()

    monkeypatch.setattr(ip_lookup.httpx, "get", fake_get)
    result = ip_lookup.lookup_ip("8.8.8.8")

    assert "capital" in captured["params"]["fields"].split(",")
    assert result["capital"] == "Washington, D.C."

@pytest.mark.parametrize(
    ("field", "bad_value"),
    [
        ("connection", []),
        ("connection", ""),
        ("connection", 0),
        ("security", []),
        ("security", ""),
        ("security", 0),
    ],
)
def test_lookup_rejects_malformed_empty_nested_objects(monkeypatch, field, bad_value):
    from ipverity.services import ip_lookup

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"success": True, field: bad_value}

    monkeypatch.setattr(ip_lookup.httpx, "get", lambda *args, **kwargs: FakeResponse())

    with pytest.raises(ip_lookup.IPLookupError, match="malformed network or security"):
        ip_lookup.lookup_ip("8.8.8.8")


def test_lookup_accepts_missing_optional_nested_objects(monkeypatch):
    from ipverity.services import ip_lookup

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"success": True, "ip": "8.8.8.8"}

    monkeypatch.setattr(ip_lookup.httpx, "get", lambda *args, **kwargs: FakeResponse())

    result = ip_lookup.lookup_ip("8.8.8.8")
    assert result["isp"] is None
    assert result["is_proxy"] is None

@pytest.mark.parametrize("reported_ip", ["1.1.1.1", "not-an-ip", 123, "192.168.1.1"])
def test_lookup_rejects_provider_response_for_wrong_or_invalid_ip(monkeypatch, reported_ip):
    from ipverity.services import ip_lookup

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"success": True, "ip": reported_ip}

    monkeypatch.setattr(ip_lookup.httpx, "get", lambda *args, **kwargs: FakeResponse())

    with pytest.raises(ip_lookup.IPLookupError, match="Provider returned|does not match"):
        ip_lookup.lookup_ip("8.8.8.8")


def test_lookup_allows_provider_response_without_echoed_ip(monkeypatch):
    from ipverity.services import ip_lookup

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"success": True}

    monkeypatch.setattr(ip_lookup.httpx, "get", lambda *args, **kwargs: FakeResponse())

    assert ip_lookup.lookup_ip("8.8.8.8")["ip"] == "8.8.8.8"

