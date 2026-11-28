from unittest.mock import Mock

import pytest

from ipverity.services.ip_lookup import IPLookupError
from ipverity.services.multi_source_lookup import lookup_ip_multi_source


def test_multi_source_lookup_reports_provider_agreement(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    monkeypatch.setattr(service, "lookup_ip", lambda ip, timeout: {
        "ip": ip, "version": "IPv4", "country": "United States",
        "region": "Virginia", "city": "Ashburn", "isp": "Example ISP",
        "asn": "AS15169", "is_proxy": False, "is_vpn": False,
        "is_tor": False, "source": "ipwho.is",
    })
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "ip": "8.8.8.8", "country_name": "United States",
        "region": "Virginia", "city": "Ashburn", "org": "Example ISP",
        "asn": "AS15169", "network": "8.8.8.0/24",
    }
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    result = lookup_ip_multi_source("8.8.8.8")

    assert result["provider_count"] == 2
    assert result["source"] == "ipwho.is + ipapi.co"
    assert result["source_differences"] == "No differences in shared fields"
    assert "ipapi.co: Available" in result["provider_status"]
    # Missing primary-provider fields are filled from the second live source.
    assert result["region"] == "Virginia"
    assert result["asn"] == "AS15169"
    assert result["network"] == "8.8.8.0/24"
    assert result["isp"] == "Example ISP"
    assert result["is_proxy"] is False


def test_multi_source_lookup_reports_conflicting_fields(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    monkeypatch.setattr(service, "lookup_ip", lambda ip, timeout: {
        "ip": ip, "country": "United States", "city": "Ashburn",
        "isp": "Provider One", "source": "ipwho.is",
    })
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "ip": "8.8.8.8", "country_name": "United States",
        "city": "Reston", "org": "Provider Two",
    }
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    result = lookup_ip_multi_source("8.8.8.8")

    assert "city:" in result["source_differences"]
    assert "isp:" in result["source_differences"]


def test_multi_source_lookup_survives_secondary_provider_failure(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    monkeypatch.setattr(service, "lookup_ip", lambda ip, timeout: {
        "ip": ip, "country": "United States", "source": "ipwho.is",
    })
    def fail(*args, **kwargs):
        raise RuntimeError("provider unavailable")
    monkeypatch.setattr(service.httpx, "get", fail)

    result = lookup_ip_multi_source("8.8.8.8")

    assert result["provider_count"] == 1
    assert "ipapi.co: Unavailable" in result["provider_status"]
    assert "provider unavailable" in result["provider_errors"]


def test_multi_source_lookup_fails_when_all_providers_fail(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    def fail(*args, **kwargs):
        raise IPLookupError("offline")
    monkeypatch.setattr(service, "lookup_ip", fail)
    monkeypatch.setattr(service.httpx, "get", fail)

    with pytest.raises(IPLookupError, match="All IP intelligence providers failed"):
        lookup_ip_multi_source("8.8.8.8")
