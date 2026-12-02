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



@pytest.mark.parametrize("flag", ["proxy", "vpn", "tor", "relay", "hosting"])
@pytest.mark.parametrize("bad_value", ["false", 0, 1, [], {}])
def test_lookup_rejects_non_boolean_security_flags(monkeypatch, flag, bad_value):
    from ipverity.services import ip_lookup

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"success": True, "security": {flag: bad_value}}

    monkeypatch.setattr(ip_lookup.httpx, "get", lambda *args, **kwargs: FakeResponse())

    with pytest.raises(ip_lookup.IPLookupError, match="invalid security flag"):
        ip_lookup.lookup_ip("8.8.8.8")


@pytest.mark.parametrize(
    ("field", "bad_value", "message"),
    [
        ("latitude", True, "latitude"),
        ("latitude", "37.7", "latitude"),
        ("latitude", 91, "latitude"),
        ("latitude", float("nan"), "latitude"),
        ("longitude", False, "longitude"),
        ("longitude", "122.4", "longitude"),
        ("longitude", 181, "longitude"),
        ("longitude", float("inf"), "longitude"),
    ],
)
def test_lookup_rejects_invalid_coordinates(monkeypatch, field, bad_value, message):
    from ipverity.services import ip_lookup

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"success": True, field: bad_value}

    monkeypatch.setattr(ip_lookup.httpx, "get", lambda *args, **kwargs: FakeResponse())

    with pytest.raises(ip_lookup.IPLookupError, match=message):
        ip_lookup.lookup_ip("8.8.8.8")


@pytest.mark.parametrize("timeout", [True, False, 0, -1, float("inf"), float("nan"), "10", None])
def test_lookup_rejects_invalid_timeout(monkeypatch, timeout):
    from ipverity.services import ip_lookup

    request = __import__("unittest.mock", fromlist=["Mock"]).Mock()
    monkeypatch.setattr(ip_lookup.httpx, "get", request)

    with pytest.raises(ValueError, match="finite positive number"):
        ip_lookup.lookup_ip("8.8.8.8", timeout=timeout)

    request.assert_not_called()


def test_lookup_accepts_valid_security_flags_and_coordinates(monkeypatch):
    from ipverity.services import ip_lookup

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "success": True,
                "latitude": 37.7,
                "longitude": -122.4,
                "security": {"proxy": False, "vpn": True, "tor": None},
            }

    monkeypatch.setattr(ip_lookup.httpx, "get", lambda *args, **kwargs: FakeResponse())
    result = ip_lookup.lookup_ip("8.8.8.8")

    assert result["latitude"] == 37.7
    assert result["longitude"] == -122.4
    assert result["is_proxy"] is False
    assert result["is_vpn"] is True
    assert result["is_tor"] is None


@pytest.mark.parametrize(
    ("payload_field", "bad_value", "message"),
    [
        ("timezone", [], "timezone"),
        ("timezone", 42, "timezone"),
        ("flag", "not-an-object", "country flag"),
        ("flag", {"emoji": []}, "country flag"),
        ("country", 123, "country"),
        ("city", {}, "city"),
        ("postal", 12345, "postal"),
    ],
)
def test_lookup_rejects_malformed_display_fields(monkeypatch, payload_field, bad_value, message):
    from ipverity.services import ip_lookup

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"success": True, payload_field: bad_value}

    monkeypatch.setattr(ip_lookup.httpx, "get", lambda *args, **kwargs: FakeResponse())

    with pytest.raises(ip_lookup.IPLookupError, match=message):
        ip_lookup.lookup_ip("8.8.8.8")


@pytest.mark.parametrize("bad_value", [True, [], {}, 3.14])
def test_lookup_rejects_malformed_asn(monkeypatch, bad_value):
    from ipverity.services import ip_lookup

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"success": True, "connection": {"asn": bad_value}}

    monkeypatch.setattr(ip_lookup.httpx, "get", lambda *args, **kwargs: FakeResponse())

    with pytest.raises(ip_lookup.IPLookupError, match="invalid ASN"):
        ip_lookup.lookup_ip("8.8.8.8")


@pytest.mark.parametrize("asn", ["AS15169", "15169", 15169, None, ""])
def test_lookup_accepts_valid_optional_asn_identifiers(monkeypatch, asn):
    from ipverity.services import ip_lookup

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"success": True, "connection": {"asn": asn}}

    monkeypatch.setattr(ip_lookup.httpx, "get", lambda *args, **kwargs: FakeResponse())
    assert ip_lookup.lookup_ip("8.8.8.8")["asn"] == asn


@pytest.mark.parametrize("asn", ["AS", "AS-15169", "not-an-asn", "15169 AS", "  "])
def test_lookup_rejects_malformed_asn_identifiers(monkeypatch, asn):
    from ipverity.services import ip_lookup

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"success": True, "connection": {"asn": asn}}

    monkeypatch.setattr(ip_lookup.httpx, "get", lambda *args, **kwargs: FakeResponse())
    with pytest.raises(ip_lookup.IPLookupError, match="invalid ASN"):
        ip_lookup.lookup_ip("8.8.8.8")


def test_lookup_accepts_valid_timezone_flag_and_network_metadata(monkeypatch):
    from ipverity.services import ip_lookup

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "success": True,
                "country": "United States",
                "city": "Mountain View",
                "postal": "94043",
                "flag": {"emoji": "🇺🇸"},
                "timezone": {"id": "America/Los_Angeles"},
                "connection": {"isp": "Example ISP", "asn": 15169},
            }

    monkeypatch.setattr(ip_lookup.httpx, "get", lambda *args, **kwargs: FakeResponse())
    result = ip_lookup.lookup_ip("8.8.8.8")

    assert result["country"] == "United States"
    assert result["city"] == "Mountain View"
    assert result["flag"] == "🇺🇸"
    assert result["timezone"] == "America/Los_Angeles"
    assert result["asn_number"] == 15169


def test_lookup_returns_canonical_requested_ipv6(monkeypatch):
    from ipverity.services import ip_lookup

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "success": True,
                "ip": "2606:4700:4700:0:0:0:0:1111",
            }

    monkeypatch.setattr(ip_lookup.httpx, "get", lambda *args, **kwargs: FakeResponse())

    result = ip_lookup.lookup_ip("2606:4700:4700::1111")
    assert result["ip"] == "2606:4700:4700::1111"
