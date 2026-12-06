import httpx
import pytest

from ipverity.services import proxycheck


class FakeResponse:
    def __init__(self, payload, status_code=200):
        self.payload = payload
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            request = httpx.Request("GET", "https://proxycheck.io/v3/8.8.8.8")
            response = httpx.Response(self.status_code, request=request)
            raise httpx.HTTPStatusError("HTTP error", request=request, response=response)

    def json(self):
        return self.payload


def sample_payload(ip="8.8.8.8"):
    return {
        "status": "ok",
        ip: {
            "network": {
                "asn": "AS15169", "provider": "Google LLC",
                "organisation": "Google", "type": "Hosting",
                "hostname": "dns.google", "range": "8.8.8.0/24",
            },
            "location": {
                "country": "United States", "country_iso_code": "US",
                "region": "California", "city": "Mountain View",
                "latitude": 37.4056, "longitude": -122.0775,
            },
            "detections": {
                "proxy": False, "vpn": False, "tor": False,
                "hosting": True, "scraper": False, "compromised": False,
                "anonymous": False, "confidence": 98,
            },
            "risk_score": 33,
            "operator": None,
            "detection_history": {},
            "attack_history": {},
        },
    }


def test_proxycheck_maps_real_v3_response_to_normalized_fields(monkeypatch):
    calls = []
    def fake_get(url, **kwargs):
        calls.append((url, kwargs))
        return FakeResponse(sample_payload())
    monkeypatch.setattr(proxycheck.httpx, "get", fake_get)

    result = proxycheck.lookup_ip("8.8.8.8")
    assert result["status"] == "available"
    assert result["is_proxy"] is False
    assert result["is_vpn"] is False
    assert result["is_hosting"] is True
    assert result["risk_score"] == 33
    assert result["confidence"] == 98
    assert result["asn"] == "AS15169"
    assert result["isp"] == "Google LLC"
    assert result["latitude"] == 37.4056
    assert "key" not in calls[0][1]["params"]
    assert calls[0][1]["params"]["tag"] == "0"
    assert calls[0][0] == "https://proxycheck.io/v3/8.8.8.8"


def test_proxycheck_key_is_sent_only_in_query_parameters(monkeypatch):
    captured = {}
    def fake_get(url, **kwargs):
        captured.update(kwargs)
        return FakeResponse(sample_payload())
    monkeypatch.setattr(proxycheck.httpx, "get", fake_get)

    proxycheck.lookup_ip("8.8.8.8", api_key="private-test-key")
    assert captured["params"]["key"] == "private-test-key"
    assert "private-test-key" not in captured["headers"].get("User-Agent", "")


def test_proxycheck_warning_with_valid_ip_data_is_still_available(monkeypatch):
    payload = sample_payload()
    payload["status"] = "warning"
    payload["message"] = "Approaching daily query limit"
    monkeypatch.setattr(proxycheck.httpx, "get", lambda *a, **k: FakeResponse(payload))

    result = proxycheck.lookup_ip("8.8.8.8")
    assert result["status"] == "available"
    assert result["warning"] == "Approaching daily query limit"


@pytest.mark.parametrize("value", ["127.0.0.1", "192.168.1.1", "not-an-ip"])
def test_proxycheck_rejects_non_public_or_invalid_ip(value):
    with pytest.raises(ValueError):
        proxycheck.lookup_ip(value)


def test_proxycheck_rejects_mismatched_ip_response(monkeypatch):
    monkeypatch.setattr(proxycheck.httpx, "get", lambda *a, **k: FakeResponse(sample_payload("1.1.1.1")))
    result = proxycheck.lookup_ip("8.8.8.8")
    assert result["status"] == "error"
    assert result["error_code"] == "missing_or_mismatched_ip"


def test_proxycheck_handles_quota_denial(monkeypatch):
    monkeypatch.setattr(proxycheck.httpx, "get", lambda *a, **k: FakeResponse({
        "status": "denied", "message": "100 queries exhausted"
    }))
    result = proxycheck.lookup_ip("8.8.8.8")
    assert result["status"] == "rate_limited"


def test_proxycheck_rejects_malformed_detection_flags(monkeypatch):
    payload = sample_payload()
    payload["8.8.8.8"]["detections"]["proxy"] = "yes"
    monkeypatch.setattr(proxycheck.httpx, "get", lambda *a, **k: FakeResponse(payload))
    result = proxycheck.lookup_ip("8.8.8.8")
    assert result["status"] == "error"
    assert result["error_code"] == "invalid_provider_fields"


def test_proxycheck_api_key_verification_uses_a_real_authenticated_request(monkeypatch):
    calls = []
    def fake_get(url, **kwargs):
        calls.append((url, kwargs))
        return FakeResponse(sample_payload())
    monkeypatch.setattr(proxycheck.httpx, "get", fake_get)
    result = proxycheck.verify_api_key("private-test-key")
    assert result["status"] == "available"
    assert calls[0][1]["params"]["key"] == "private-test-key"



def test_proxycheck_batch_uses_authenticated_post_and_normalizes_rows(monkeypatch):
    captured = {}
    payload = sample_payload()
    payload["1.1.1.1"] = sample_payload("1.1.1.1")["1.1.1.1"]

    def fake_post(url, **kwargs):
        captured.update({"url": url, **kwargs})
        return FakeResponse(payload)

    monkeypatch.setattr(proxycheck.httpx, "post", fake_post)
    results = proxycheck.lookup_ip_batch(
        ["8.8.8.8", "1.1.1.1", "8.8.8.8"], api_key="batch-key"
    )

    assert [row["ip"] for row in results] == ["8.8.8.8", "1.1.1.1"]
    assert all(row["status"] == "available" for row in results)
    assert results[0]["risk_score"] == 33
    assert captured["url"] == "https://proxycheck.io/v3/"
    assert captured["params"]["key"] == "batch-key"
    assert captured["data"]["ips"] == "8.8.8.8,1.1.1.1"


def test_proxycheck_batch_requires_key_and_limits_to_1000():
    with pytest.raises(ValueError, match="API key"):
        proxycheck.lookup_ip_batch(["8.8.8.8"], api_key="")
    with pytest.raises(ValueError, match="1,000"):
        proxycheck.lookup_ip_batch(
            [f"8.8.{i // 256}.{i % 256}" for i in range(1001)],
            api_key="batch-key",
        )


def test_proxycheck_batch_keeps_per_ip_missing_result_isolated(monkeypatch):
    payload = sample_payload()
    monkeypatch.setattr(proxycheck.httpx, "post", lambda *a, **k: FakeResponse(payload))
    results = proxycheck.lookup_ip_batch(
        ["8.8.8.8", "1.1.1.1"], api_key="batch-key"
    )
    assert results[0]["status"] == "available"
    assert results[1]["status"] == "error"
    assert results[1]["error_code"] == "missing_or_mismatched_ip"
