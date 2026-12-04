from unittest.mock import Mock

import pytest

from ipverity.services.ip_lookup import IPLookupError
from ipverity.services.multi_source_lookup import lookup_ip_multi_source


def test_ipapi_retries_once_after_rate_limit(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    limited = Mock(status_code=429, headers={"Retry-After": "0"})
    ok = Mock(status_code=200, headers={})
    ok.raise_for_status.return_value = None
    ok.json.return_value = {"ip": "8.8.8.8", "country_name": "United States"}
    responses = iter([limited, ok])
    calls = []

    def fake_get(url, **kwargs):
        calls.append(url)
        return next(responses)

    monkeypatch.setattr(service.httpx, "get", fake_get)
    monkeypatch.setattr(service.time, "sleep", lambda delay: None)

    result = service._lookup_ipapi("8.8.8.8", 5)

    assert result["country"] == "United States"
    assert len(calls) == 2


def test_rate_limit_retry_does_not_retry_more_than_once(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    responses = iter([
        Mock(status_code=503, headers={"Retry-After": "0"}),
        Mock(status_code=503, headers={"Retry-After": "0"}),
    ])
    calls = []

    def fake_get(url, **kwargs):
        calls.append(url)
        return next(responses)

    monkeypatch.setattr(service.httpx, "get", fake_get)
    monkeypatch.setattr(service.time, "sleep", lambda delay: None)

    response = service._get_with_rate_limit_retry("https://example.test", timeout=1)

    assert response.status_code == 503
    assert len(calls) == 2


def test_rdap_parser_extracts_network_owner_range_and_registration_events(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "name": "Example Public Network",
        "handle": "NET-8-8-8-0-1",
        "type": "DIRECT ALLOCATION",
        "startAddress": "8.8.8.0",
        "endAddress": "8.8.8.255",
        "parentHandle": "NET-PARENT",
        "cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}],
        "events": [
            {"eventAction": " Registration ", "eventDate": "2000-03-14T00:00:00Z"},
            {"eventAction": " Last Changed ", "eventDate": "2025-01-01T00:00:00Z"},
        ],
        "entities": [{
            "roles": ["registrant"],
            "vcardArray": ["vcard", [["org", {}, "text", "Example Network Owner"]]],
        }],
        "port43": "whois.example.net",
    }
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    result = service._lookup_rdap("8.8.8.8", 5)

    assert result["rdap_status"] == "Available"
    assert result["network_name"] == "Example Public Network"
    assert result["network_owner"] == "Example Network Owner"
    assert result["rdap_cidr"] == "8.8.8.0/24"
    assert result["rdap_ip_range"] == "8.8.8.0 – 8.8.8.255"
    assert result["allocation_date"] == "2000-03-14T00:00:00Z"
    assert result["last_network_update"] == "2025-01-01T00:00:00Z"


def test_rdap_normalizes_expanded_ipv6_address_ranges(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "startAddress": "2001:4860:4860:0:0:0:0:0",
        "endAddress": "2001:4860:4860:0:ffff:ffff:ffff:ffff",
    }
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    result = service._lookup_rdap("2001:4860:4860::8888", 5)

    assert result["network_start_address"] == "2001:4860:4860::"
    assert result["network_end_address"] == "2001:4860:4860:0:ffff:ffff:ffff:ffff"
    assert result["rdap_ip_range"] == "2001:4860:4860:: – 2001:4860:4860:0:ffff:ffff:ffff:ffff"


def test_rdap_skips_private_addresses_without_external_request(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    def unexpected_request(*args, **kwargs):
        raise AssertionError("Private IPs must not be sent to external RDAP services")

    monkeypatch.setattr(service.httpx, "get", unexpected_request)
    assert service._lookup_rdap("192.168.1.10", 5) == {
        "rdap_status": "Skipped — non-public IP address"
    }


def test_rdap_rejects_a_network_range_that_does_not_contain_the_ip(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "startAddress": "1.1.1.0",
        "endAddress": "1.1.1.255",
    }
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    with pytest.raises(IPLookupError, match="does not contain"):
        service._lookup_rdap("8.8.8.8", 5)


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
    monkeypatch.setattr(service, "_lookup_rdap", lambda ip, timeout: {
        "rdap_status": "Available", "rdap_cidr": "8.8.8.0/24"
    })

    result = lookup_ip_multi_source("8.8.8.8")

    assert result["provider_count"] == 2
    assert result["source"] == "IPVerity consolidated intelligence"
    assert result["source_differences"] == "No differences in shared fields"
    assert "Check B: Available" in result["provider_status"]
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
    monkeypatch.setattr(service, "_lookup_rdap", fail)

    result = lookup_ip_multi_source("8.8.8.8")

    assert result["provider_count"] == 1
    assert "Check B: Unavailable" in result["provider_status"]
    assert "supporting lookup(s) did not return data" in result["provider_errors"]


def test_ipinfo_is_used_as_no_token_fallback_when_primary_sources_fail(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    def fail_primary(*args, **kwargs):
        raise RuntimeError("primary source unavailable")

    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "ip": "8.8.8.8",
                "city": "Mountain View",
                "region": "California",
                "country": "US",
                "loc": "37.4056,-122.0775",
                "org": "AS15169 Google LLC",
                "hostname": "dns.google",
                "timezone": "America/Los_Angeles",
            }

    monkeypatch.setattr(service, "lookup_ip", fail_primary)
    monkeypatch.setattr(service, "_lookup_ipapi", fail_primary)
    monkeypatch.setattr(service, "_lookup_rdap", fail_primary)
    monkeypatch.setattr(service, "_get_with_rate_limit_retry", lambda *args, **kwargs: Response())

    result = lookup_ip_multi_source("8.8.8.8")

    assert result["provider_count"] == 1
    assert result["provider_results"]["ipinfo.io"]["country"] == "US"
    assert result["country"] == "US"
    assert result["city"] == "Mountain View"
    assert result["asn"] == "AS15169"
    assert "IPinfo fallback: Available" in result["provider_status"]
    assert "0 of 2 primary IP intelligence providers" in result["verification_coverage"]
    assert "IPinfo fallback supplied additional baseline details" in result["verification_coverage"]


def test_multi_source_lookup_fails_when_all_providers_and_ipinfo_fail(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    def fail(*args, **kwargs):
        raise IPLookupError("offline")
    monkeypatch.setattr(service, "lookup_ip", fail)
    monkeypatch.setattr(service.httpx, "get", fail)
    monkeypatch.setattr(service, "_lookup_rdap", fail)

    with pytest.raises(IPLookupError, match="All IP intelligence providers failed"):
        lookup_ip_multi_source("8.8.8.8")



def test_rdap_rejects_cidr_that_does_not_contain_requested_ip(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "cidr0_cidrs": [{"v4prefix": "1.1.1.0", "length": 24}],
    }
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    with pytest.raises(IPLookupError, match="CIDR data that does not contain"):
        service._lookup_rdap("8.8.8.8", 5)


@pytest.mark.parametrize("cidr", [
    {"v4prefix": "8.8.8.0", "length": 33},
    {"v4prefix": "8.8.8.0", "length": True},
    {"v6prefix": "2001:4860::", "length": 32},
    {"v4prefix": "not-an-ip", "length": 24},
])
def test_rdap_rejects_invalid_or_wrong_family_cidr(monkeypatch, cidr):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"cidr0_cidrs": [cidr]}
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    with pytest.raises(IPLookupError):
        service._lookup_rdap("8.8.8.8", 5)


def test_rdap_rejects_incomplete_address_range(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"startAddress": "8.8.8.0"}
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    with pytest.raises(IPLookupError, match="incomplete IP range"):
        service._lookup_rdap("8.8.8.8", 5)


def test_rdap_rejects_reversed_address_range(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "startAddress": "8.8.8.255",
        "endAddress": "8.8.8.0",
    }
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    with pytest.raises(IPLookupError, match="invalid IP range"):
        service._lookup_rdap("8.8.8.8", 5)



def test_provider_comparison_normalizes_equivalent_asn_network_and_coordinates():
    from ipverity.services.multi_source_lookup import _comparison_value

    assert _comparison_value("AS15169", "asn") == _comparison_value(15169, "asn")
    assert _comparison_value("8.8.8.0/24", "network") == _comparison_value(
        "8.8.8.0/255.255.255.0", "network"
    )
    assert _comparison_value(37.422, "latitude") == _comparison_value(
        "37.4220000", "latitude"
    )
    assert _comparison_value("IPv4", "version") == _comparison_value("4", "version")


@pytest.mark.parametrize(
    ("requested_ip", "reported_version"),
    [("8.8.8.8", "IPv6"), ("2001:4860:4860::8888", 4), ("8.8.8.8", True), ("8.8.8.8", 5)],
)
def test_multi_source_lookup_rejects_ipwho_version_mismatch_or_invalid_version(
    monkeypatch, requested_ip, reported_version
):
    from ipverity.services import multi_source_lookup as service

    monkeypatch.setattr(service, "lookup_ip", lambda ip, timeout: {
        "ip": ip, "version": reported_version, "country": "Example"
    })
    monkeypatch.setattr(service, "_lookup_ipapi", lambda ip, timeout: {})
    monkeypatch.setattr(service, "_lookup_rdap", lambda ip, timeout: {
        "rdap_status": "Available"
    })

    result = lookup_ip_multi_source(requested_ip)

    assert result["provider_count"] == 1
    assert "supporting lookup(s) did not return data" in result["provider_errors"]


def test_ipwho_result_uses_canonical_requested_ip(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    monkeypatch.setattr(service, "lookup_ip", lambda ip, timeout: {
        "ip": "2001:4860:4860:0:0:0:0:8888", "version": "IPv6"
    })
    monkeypatch.setattr(service, "_lookup_ipapi", lambda ip, timeout: {})
    monkeypatch.setattr(service, "_lookup_rdap", lambda ip, timeout: {
        "rdap_status": "Available"
    })

    result = lookup_ip_multi_source("2001:4860:4860::8888")

    assert result["ip"] == "2001:4860:4860::8888"
    assert result["provider_results"]["ipwho.is"]["version"] == "IPv6"


def test_multi_source_lookup_rejects_ipwho_result_for_a_different_ip(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    monkeypatch.setattr(service, "lookup_ip", lambda ip, timeout: {
        "ip": "1.1.1.1", "country": "Australia", "source": "ipwho.is",
    })
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "ip": "8.8.8.8", "country_name": "United States",
    }
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)
    monkeypatch.setattr(service, "_lookup_rdap", lambda ip, timeout: {
        "rdap_status": "Available",
    })

    result = lookup_ip_multi_source("8.8.8.8")

    assert result["provider_count"] == 1
    assert result["source"] == "IPVerity consolidated intelligence"
    assert "supporting lookup(s) did not return data" in result["provider_errors"]
    assert result["country"] == "United States"


def test_multi_source_lookup_does_not_flag_equivalent_provider_values(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    monkeypatch.setattr(service, "lookup_ip", lambda ip, timeout: {
        "ip": ip, "asn": "AS15169", "latitude": 37.422,
        "network": "8.8.8.0/24", "version": "IPv4",
    })
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "ip": "8.8.8.8", "asn": 15169, "latitude": 37.422,
        "network": "8.8.8.0/255.255.255.0", "version": 4,
    }
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)
    monkeypatch.setattr(service, "_lookup_rdap", lambda ip, timeout: {
        "rdap_status": "Available",
    })

    result = lookup_ip_multi_source("8.8.8.8")

    assert result["source_differences"] == "No differences in shared fields"



def test_ipapi_accepts_equivalent_ipv6_address_notation(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "ip": "2001:4860:4860:0:0:0:0:8888",
        "country_name": "United States",
    }
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    result = service._lookup_ipapi("2001:4860:4860::8888", 5)

    assert result["ip"] == "2001:4860:4860::8888"


def test_ipapi_rejects_invalid_or_mismatched_returned_ip(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    for returned_ip in ("1.1.1.1", "not-an-ip"):
        response = Mock()
        response.raise_for_status.return_value = None
        response.json.return_value = {"ip": returned_ip}
        monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

        with pytest.raises(IPLookupError, match="different or invalid IP"):
            service._lookup_ipapi("8.8.8.8", 5)



def test_single_provider_is_not_reported_as_provider_agreement(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    monkeypatch.setattr(service, "lookup_ip", lambda ip, timeout: {
        "ip": ip, "country": "United States", "city": None,
        "is_proxy": False, "source": "ipwho.is",
    })

    def fail(*args, **kwargs):
        raise RuntimeError("secondary source unavailable")

    monkeypatch.setattr(service.httpx, "get", fail)
    monkeypatch.setattr(service, "_lookup_rdap", fail)

    result = lookup_ip_multi_source("8.8.8.8")

    assert result["provider_count"] == 1
    assert result["comparison_status"].startswith("Not comparable")
    assert result["source_differences"].startswith("Not comparable")
    assert result["provider_field_coverage"]["ipwho.is"]["available_count"] == 2
    assert result["provider_field_coverage"]["ipwho.is"]["total_fields"] > 2
    assert "missing_fields" in result["provider_field_coverage"]["ipwho.is"]
    assert "1 of 2 primary IP intelligence providers" in result["verification_coverage"]


def test_two_providers_report_field_level_coverage_without_inventing_missing_flags(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    monkeypatch.setattr(service, "lookup_ip", lambda ip, timeout: {
        "ip": ip, "country": "United States", "is_proxy": False,
    })
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "ip": "8.8.8.8", "country_name": "United States",
    }
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)
    monkeypatch.setattr(service, "_lookup_rdap", lambda ip, timeout: {
        "rdap_status": "Available",
    })

    result = lookup_ip_multi_source("8.8.8.8")

    assert result["comparison_status"] == "Providers agree on shared fields"
    assert result["provider_field_coverage"]["ipwho.is"]["available_count"] == 2
    assert result["provider_field_coverage"]["ipapi.co"]["available_count"] == 1
    assert result["provider_field_coverage"]["ipapi.co"]["coverage_percent"] < 100
    assert result["is_proxy"] is False
    assert "is_proxy" in result["provider_field_coverage"]["ipapi.co"]["missing_fields"]


@pytest.mark.parametrize(
    ("field", "bad_value", "message"),
    [
        ("country_name", 123, "country_name"),
        ("region", [], "region"),
        ("city", {}, "city"),
        ("postal", 94043, "postal"),
        ("timezone", False, "timezone"),
        ("org", [], "org"),
        ("latitude", True, "latitude"),
        ("latitude", "37.4", "latitude"),
        ("latitude", 91, "latitude"),
        ("longitude", float("nan"), "longitude"),
        ("longitude", 181, "longitude"),
        ("asn", True, "ASN"),
        ("asn", [], "ASN"),
        ("version", True, "IP version"),
        ("version", 5, "IP version"),
    ],
)
def test_ipapi_rejects_malformed_provider_fields(monkeypatch, field, bad_value, message):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"ip": "8.8.8.8", field: bad_value}
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    with pytest.raises(IPLookupError, match=message):
        service._lookup_ipapi("8.8.8.8", 5)


@pytest.mark.parametrize(
    "network",
    ["not-a-network", "1.1.1.0/24", "2001:4860::/32"],
)
def test_ipapi_rejects_invalid_or_non_containing_network(monkeypatch, network):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"ip": "8.8.8.8", "network": network}
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    with pytest.raises(IPLookupError, match="network range"):
        service._lookup_ipapi("8.8.8.8", 5)


def test_ipapi_accepts_valid_provider_metadata_and_network(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "ip": "8.8.8.8",
        "country_name": "United States",
        "region": "California",
        "city": "Mountain View",
        "postal": "94043",
        "latitude": 37.4,
        "longitude": -122.1,
        "timezone": "America/Los_Angeles",
        "network": "8.8.8.0/24",
        "org": "Example ISP",
        "asn": "AS15169",
        "version": 4,
    }
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    result = service._lookup_ipapi("8.8.8.8", 5)

    assert result["country"] == "United States"
    assert result["network"] == "8.8.8.0/24"
    assert result["asn"] == "AS15169"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("name", []),
        ("handle", 123),
        ("type", {}),
        ("parentHandle", False),
        ("port43", ["whois"]),
        ("startAddress", 134744064),
        ("endAddress", 134744319),
    ],
)
def test_rdap_rejects_invalid_metadata_and_address_types(monkeypatch, field, value):
    from ipverity.services import multi_source_lookup as service

    payload = {"startAddress": "8.8.8.0", "endAddress": "8.8.8.255", field: value}
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = payload
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    with pytest.raises(IPLookupError):
        service._lookup_rdap("8.8.8.8", 5)


@pytest.mark.parametrize(
    "cidrs",
    [
        ["not-an-object"],
        [{"v4prefix": 123, "length": 24}],
        [{"v4prefix": "8.8.8.0", "v6prefix": "2001:4860::", "length": 24}],
        [{"v4prefix": "8.8.8.0", "length": "24"}],
    ],
)
def test_rdap_rejects_malformed_cidr_entries(monkeypatch, cidrs):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"cidr0_cidrs": cidrs}
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    with pytest.raises(IPLookupError):
        service._lookup_rdap("8.8.8.8", 5)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("entities", "not-a-list"),
        ("entities", [None]),
        ("entities", [{"roles": "registrant"}]),
        ("entities", [{"roles": [None]}]),
        ("entities", [{"vcardArray": ["vcard", "not-a-list"]}]),
        ("events", "not-a-list"),
        ("events", [None]),
        ("events", [{"eventAction": ["registration"]}]),
        ("events", [{"eventDate": 123}]),
    ],
)
def test_rdap_rejects_malformed_entities_and_events(monkeypatch, field, value):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {field: value}
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    with pytest.raises(IPLookupError):
        service._lookup_rdap("8.8.8.8", 5)


def test_rdap_accepts_optional_missing_metadata_and_collections(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"startAddress": "8.8.8.0", "endAddress": "8.8.8.255"}
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    result = service._lookup_rdap("8.8.8.8", 5)

    assert result["rdap_status"] == "Available"
    assert result["network_name"] is None
    assert result["network_owner"] is None


@pytest.mark.parametrize(
    "vcard",
    [
        ["vcard", [["org", {}, "text", 123]]],
        ["vcard", [["fn", {}, "text", {"name": "owner"}]]],
        ["vcard", [["org", {}, "text", ["valid", 123]]]],
        ["wrong", [["org", {}, "text", "Example Owner"]]],
        ["vcard", [["org", {}, "text"]]],
    ],
)
def test_rdap_rejects_malformed_owner_vcard_values(monkeypatch, vcard):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"entities": [{"vcardArray": vcard}]}
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    with pytest.raises(IPLookupError):
        service._lookup_rdap("8.8.8.8", 5)


def test_rdap_accepts_structured_string_owner_vcard(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "entities": [{
            "roles": ["registrant"],
            "vcardArray": ["vcard", [["org", {}, "text", ["Example", "Network"]]]],
        }]
    }
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    result = service._lookup_rdap("8.8.8.8", 5)

    assert result["network_owner"] == "Example Network"


@pytest.mark.parametrize("timeout", [0, -1, True, False, float("nan"), float("inf"), -float("inf"), "5", None])
def test_multi_source_lookup_rejects_invalid_timeout(timeout):
    with pytest.raises(ValueError, match="finite positive"):
        lookup_ip_multi_source("8.8.8.8", timeout=timeout)


@pytest.mark.parametrize("timeout", [0.1, 1, 10.5])
def test_multi_source_lookup_accepts_positive_numeric_timeout(monkeypatch, timeout):
    from ipverity.services import multi_source_lookup as service

    monkeypatch.setattr(service, "lookup_ip", lambda ip, timeout: {
        "ip": ip, "country": "United States", "source": "ipwho.is"
    })
    monkeypatch.setattr(service, "_lookup_ipapi", lambda ip, timeout: {})
    monkeypatch.setattr(service, "_lookup_rdap", lambda ip, timeout: {
        "rdap_status": "Available"
    })

    result = lookup_ip_multi_source("8.8.8.8", timeout=timeout)

    assert result["ip"] == "8.8.8.8"
    assert result["provider_count"] == 2
    assert result["source"] == "IPVerity consolidated intelligence"


@pytest.mark.parametrize("event_date", [
    "not-a-date",
    "2025-13-01T00:00:00Z",
    "2025-01-01T00:00:00",
    123,
])
def test_rdap_rejects_invalid_or_timezone_naive_event_dates(monkeypatch, event_date):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "events": [{"eventAction": "registration", "eventDate": event_date}]
    }
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    with pytest.raises(IPLookupError, match="event date|without a timezone"):
        service._lookup_rdap("8.8.8.8", 5)


def test_rdap_accepts_timezone_aware_event_date_without_changing_source_value(monkeypatch):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "events": [{"eventAction": "registration", "eventDate": "2025-01-01T00:00:00+05:00"}]
    }
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    result = service._lookup_rdap("8.8.8.8", 5)

    assert result["allocation_date"] == "2025-01-01T00:00:00+05:00"


@pytest.mark.parametrize(
    ("requested_ip", "reported_version"),
    [("8.8.8.8", "IPv6"), ("2001:4860:4860::8888", 4)],
)
def test_ipapi_rejects_version_that_does_not_match_requested_ip(monkeypatch, requested_ip, reported_version):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"ip": requested_ip, "version": reported_version}
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    with pytest.raises(IPLookupError, match="IP version that does not match"):
        service._lookup_ipapi(requested_ip, 5)


@pytest.mark.parametrize("asn", ["AS15169", "15169", 15169, None, ""])
def test_ipapi_accepts_valid_optional_asn_values(monkeypatch, asn):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"ip": "8.8.8.8", "asn": asn}
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    assert service._lookup_ipapi("8.8.8.8", 5)["asn"] == asn


@pytest.mark.parametrize("asn", [True, False, 15169.0, "AS", "AS-15169", "not-an-asn", "15169 AS", "  "])
def test_ipapi_rejects_malformed_asn_values(monkeypatch, asn):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"ip": "8.8.8.8", "asn": asn}
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    with pytest.raises(IPLookupError, match="invalid ASN"):
        service._lookup_ipapi("8.8.8.8", 5)


@pytest.mark.parametrize(
    ("requested_ip", "provider_network", "expected_network"),
    [
        ("8.8.8.8", "8.8.8.7/24", "8.8.8.0/24"),
        ("2001:4860:4860::8888", "2001:4860:4860:0:0:0:0:0/64", "2001:4860:4860::/64"),
    ],
)
def test_ipapi_normalizes_network_ranges(
    monkeypatch, requested_ip, provider_network, expected_network
):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"ip": requested_ip, "network": provider_network}
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    result = service._lookup_ipapi(requested_ip, 5)

    assert result["network"] == expected_network


@pytest.mark.parametrize(
    ("requested_ip", "provider_version", "expected_version"),
    [
        ("8.8.8.8", 4, "IPv4"),
        ("8.8.8.8", "4", "IPv4"),
        ("8.8.8.8", "IPv4", "IPv4"),
        ("2001:4860:4860::8888", 6, "IPv6"),
        ("2001:4860:4860::8888", "6", "IPv6"),
        ("2001:4860:4860::8888", "IPv6", "IPv6"),
    ],
)
def test_ipapi_normalizes_valid_ip_version_labels(
    monkeypatch, requested_ip, provider_version, expected_version
):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"ip": requested_ip, "version": provider_version}
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    result = service._lookup_ipapi(requested_ip, 5)

    assert result["version"] == expected_version


@pytest.mark.parametrize("returned_ip", [None, ""])
def test_ipapi_uses_requested_ip_when_provider_omits_address(monkeypatch, returned_ip):
    from ipverity.services import multi_source_lookup as service

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"ip": returned_ip, "country_name": "United States"}
    monkeypatch.setattr(service.httpx, "get", lambda *args, **kwargs: response)

    result = service._lookup_ipapi("8.8.8.8", 5)

    assert result["ip"] == "8.8.8.8"
