from unittest.mock import Mock

import pytest

from ipverity.services.abuseipdb import lookup_abuseipdb


def test_abuseipdb_is_not_configured_without_key(monkeypatch):
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    result = lookup_abuseipdb("8.8.8.8")
    assert result["status"] == "not_configured"
    assert result["provider"] == "AbuseIPDB"
    assert result["evidence_count"] is None


def test_abuseipdb_returns_provider_attributed_evidence(monkeypatch):
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    response = Mock(status_code=200)
    response.json.return_value = {"data": {
        "ipAddress": "8.8.8.8",
        "abuseConfidenceScore": 12,
        "totalReports": 4,
        "lastReportedAt": "2026-11-20T10:00:00+00:00",
    }}
    request = Mock(return_value=response)
    monkeypatch.setattr("ipverity.services.abuseipdb.httpx.get", request)

    result = lookup_abuseipdb("8.8.8.8", api_key="test-secret")

    assert result["status"] == "available"
    assert result["evidence_count"] == 4
    assert result["abuse_confidence_score"] == 12
    assert result["last_reported_at"] == "2026-11-20T10:00:00+00:00"
    assert result["source_url"] == "https://docs.abuseipdb.com/"
    assert request.call_args.kwargs["headers"]["Key"] == "test-secret"
    assert "test-secret" not in repr(result)


def test_abuseipdb_rate_limit_is_explicit(monkeypatch):
    response = Mock(status_code=429)
    monkeypatch.setattr("ipverity.services.abuseipdb.httpx.get", lambda *a, **k: response)
    result = lookup_abuseipdb("8.8.8.8", api_key="test-secret")
    assert result["status"] == "rate_limited"
    assert result["error_code"] == "rate_limit"


def test_abuseipdb_rejects_non_global_ip_before_request(monkeypatch):
    request = Mock()
    monkeypatch.setattr("ipverity.services.abuseipdb.httpx.get", request)
    with pytest.raises(ValueError, match="globally routable"):
        lookup_abuseipdb("127.0.0.1", api_key="test-secret")
    request.assert_not_called()


def test_abuseipdb_rejects_mismatched_ip(monkeypatch):
    response = Mock(status_code=200)
    response.json.return_value = {"data": {
        "ipAddress": "1.1.1.1",
        "abuseConfidenceScore": 0,
        "totalReports": 0,
    }}
    monkeypatch.setattr("ipverity.services.abuseipdb.httpx.get", lambda *a, **k: response)
    result = lookup_abuseipdb("8.8.8.8", api_key="test-secret")
    assert result["status"] == "error"
    assert result["error_code"] == "ip_mismatch"


def test_abuseipdb_validates_max_age(monkeypatch):
    request = Mock()
    monkeypatch.setattr("ipverity.services.abuseipdb.httpx.get", request)
    with pytest.raises(ValueError, match="between 1 and 365"):
        lookup_abuseipdb("8.8.8.8", api_key="test-secret", max_age_days=500)
    request.assert_not_called()


@pytest.mark.parametrize("returned_ip", ["", "not-an-ip", "127.0.0.1", 1234, False])
def test_abuseipdb_rejects_invalid_returned_ip(monkeypatch, returned_ip):
    response = Mock(status_code=200)
    response.json.return_value = {"data": {
        "ipAddress": returned_ip,
        "abuseConfidenceScore": 0,
        "totalReports": 0,
    }}
    monkeypatch.setattr("ipverity.services.abuseipdb.httpx.get", lambda *a, **k: response)

    result = lookup_abuseipdb("8.8.8.8", api_key="test-secret")

    assert result["status"] == "error"
    assert result["error_code"] == "invalid_response_ip"


def test_abuseipdb_allows_provider_to_omit_returned_ip(monkeypatch):
    response = Mock(status_code=200)
    response.json.return_value = {"data": {
        "abuseConfidenceScore": 0,
        "totalReports": 0,
    }}
    monkeypatch.setattr("ipverity.services.abuseipdb.httpx.get", lambda *a, **k: response)

    result = lookup_abuseipdb("8.8.8.8", api_key="test-secret")

    assert result["status"] == "available"
    assert result["ip"] == "8.8.8.8"


@pytest.mark.parametrize("reports", ["bad", {"item": "bad"}, [None, "bad"]])
def test_abuseipdb_rejects_malformed_reports_collection(monkeypatch, reports):
    response = Mock(status_code=200)
    response.json.return_value = {"data": {"reports": reports}}
    monkeypatch.setattr("ipverity.services.abuseipdb.httpx.get", lambda *a, **k: response)

    result = lookup_abuseipdb("8.8.8.8", api_key="test-secret")

    assert result["status"] == "error"
    assert result["error_code"] == "invalid_reports"


def test_abuseipdb_rejects_malformed_report_categories(monkeypatch):
    response = Mock(status_code=200)
    response.json.return_value = {"data": {"reports": [{"categories": "18"}]}}
    monkeypatch.setattr("ipverity.services.abuseipdb.httpx.get", lambda *a, **k: response)

    result = lookup_abuseipdb("8.8.8.8", api_key="test-secret")

    assert result["status"] == "error"
    assert result["error_code"] == "invalid_report_categories"


@pytest.mark.parametrize("last_reported_at", [123, False, {}])
def test_abuseipdb_rejects_malformed_last_reported_at(monkeypatch, last_reported_at):
    response = Mock(status_code=200)
    response.json.return_value = {"data": {"lastReportedAt": last_reported_at}}
    monkeypatch.setattr("ipverity.services.abuseipdb.httpx.get", lambda *a, **k: response)

    result = lookup_abuseipdb("8.8.8.8", api_key="test-secret")

    assert result["status"] == "error"
    assert result["error_code"] == "invalid_last_reported_at"


@pytest.mark.parametrize("last_reported_at", ["yesterday", "2026-99-99T00:00:00Z", ""])
def test_abuseipdb_rejects_unparseable_last_reported_at(monkeypatch, last_reported_at):
    response = Mock(status_code=200)
    response.json.return_value = {"data": {"lastReportedAt": last_reported_at}}
    monkeypatch.setattr("ipverity.services.abuseipdb.httpx.get", lambda *a, **k: response)

    result = lookup_abuseipdb("8.8.8.8", api_key="test-secret")

    assert result["status"] == "error"
    assert result["error_code"] == "invalid_last_reported_at"


@pytest.mark.parametrize("reported_at", ["not-a-date", 123, False])
def test_abuseipdb_rejects_malformed_individual_report_timestamp(monkeypatch, reported_at):
    response = Mock(status_code=200)
    response.json.return_value = {"data": {"reports": [{"reportedAt": reported_at}]}}
    monkeypatch.setattr("ipverity.services.abuseipdb.httpx.get", lambda *a, **k: response)

    result = lookup_abuseipdb("8.8.8.8", api_key="test-secret")

    assert result["status"] == "error"
    assert result["error_code"] == "invalid_reported_at"


@pytest.mark.parametrize("categories", [[True], [None], [{}]])
def test_abuseipdb_rejects_invalid_category_values(monkeypatch, categories):
    response = Mock(status_code=200)
    response.json.return_value = {"data": {"reports": [{"categories": categories}]}}
    monkeypatch.setattr("ipverity.services.abuseipdb.httpx.get", lambda *a, **k: response)

    result = lookup_abuseipdb("8.8.8.8", api_key="test-secret")

    assert result["status"] == "error"
    assert result["error_code"] == "invalid_report_categories"


def test_abuseipdb_accepts_valid_iso_report_timestamps(monkeypatch):
    response = Mock(status_code=200)
    response.json.return_value = {"data": {
        "lastReportedAt": "2026-11-20T10:00:00+00:00",
        "reports": [{"reportedAt": "2026-11-20T10:00:00Z", "categories": [18]}],
    }}
    monkeypatch.setattr("ipverity.services.abuseipdb.httpx.get", lambda *a, **k: response)

    result = lookup_abuseipdb("8.8.8.8", api_key="test-secret")

    assert result["status"] == "available"
    assert result["categories"] == ["18"]


def test_abuseipdb_normalizes_mixed_category_ids_before_sorting(monkeypatch):
    response = Mock(status_code=200)
    response.json.return_value = {"data": {"reports": [
        {"categories": [18, "7", 3]},
        {"categories": ["18", 7]},
    ]}}
    monkeypatch.setattr("ipverity.services.abuseipdb.httpx.get", lambda *a, **k: response)

    result = lookup_abuseipdb("8.8.8.8", api_key="test-secret")

    assert result["status"] == "available"
    assert result["categories"] == ["18", "3", "7"]


@pytest.mark.parametrize("max_age_days", [True, False, 1.5, "90", 0, 366])
def test_abuseipdb_rejects_invalid_max_age_types_and_values(monkeypatch, max_age_days):
    request = Mock()
    monkeypatch.setattr("ipverity.services.abuseipdb.httpx.get", request)

    with pytest.raises(ValueError, match="integer between 1 and 365"):
        lookup_abuseipdb("8.8.8.8", api_key="test-secret", max_age_days=max_age_days)

    request.assert_not_called()


@pytest.mark.parametrize("timeout", [True, False, 0, -1, float("inf"), float("nan"), "10", None])
def test_abuseipdb_rejects_invalid_timeout(monkeypatch, timeout):
    request = Mock()
    monkeypatch.setattr("ipverity.services.abuseipdb.httpx.get", request)

    with pytest.raises(ValueError, match="finite positive number"):
        lookup_abuseipdb("8.8.8.8", api_key="test-secret", timeout=timeout)

    request.assert_not_called()


def test_abuseipdb_accepts_positive_fractional_timeout(monkeypatch):
    response = Mock(status_code=200)
    response.json.return_value = {"data": {"abuseConfidenceScore": 0, "totalReports": 0}}
    request = Mock(return_value=response)
    monkeypatch.setattr("ipverity.services.abuseipdb.httpx.get", request)

    result = lookup_abuseipdb("8.8.8.8", api_key="test-secret", timeout=2.5)

    assert result["status"] == "available"
    assert request.call_args.kwargs["timeout"] == 2.5
