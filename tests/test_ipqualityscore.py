from unittest.mock import Mock

from ipverity.services.ipqualityscore import lookup_ipqualityscore


def test_ipqs_maps_real_provider_fraud_and_proxy_fields(monkeypatch):
    response = Mock(status_code=200)
    response.json.return_value = {"success": True, "IP": "8.8.8.8", "fraud_score": 12,
        "proxy": False, "vpn": False, "tor": False, "ISP": "Google LLC", "ASN": 15169,
        "country_code": "US", "city": "Mountain View", "recent_abuse": False}
    request = Mock(return_value=response)
    monkeypatch.setattr("ipverity.services.ipqualityscore.httpx.get", request)
    result = lookup_ipqualityscore("8.8.8.8", api_key="private-test-key")
    assert result["status"] == "available"
    assert result["fraud_score"] == 12
    assert result["is_proxy"] is False
    assert result["is_vpn"] is False
    assert result["isp"] == "Google LLC"
    assert result["asn"] == 15169
    assert "private-test-key" not in repr(result)
    assert "private-test-key" in request.call_args.args[0]


def test_ipqs_without_key_is_explicitly_not_configured():
    result = lookup_ipqualityscore("8.8.8.8", api_key=None)
    assert result["status"] == "not_configured"


def test_ipqs_rejects_non_global_ip_before_request(monkeypatch):
    request = Mock()
    monkeypatch.setattr("ipverity.services.ipqualityscore.httpx.get", request)
    try:
        lookup_ipqualityscore("127.0.0.1", api_key="secret")
    except ValueError as exc:
        assert "public IP" in str(exc)
    else:
        raise AssertionError("non-public address was accepted")
    request.assert_not_called()


def test_ipqs_provider_failure_is_not_reported_as_zero_score(monkeypatch):
    response = Mock(status_code=200)
    response.json.return_value = {"success": False, "message": "Insufficient credits"}
    monkeypatch.setattr("ipverity.services.ipqualityscore.httpx.get", lambda *a, **k: response)
    result = lookup_ipqualityscore("8.8.8.8", api_key="secret")
    assert result["status"] == "error"
    assert result.get("fraud_score") is None
