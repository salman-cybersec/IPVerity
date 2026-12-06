from __future__ import annotations

import pytest

from ipverity.services import provider_enrichment as adapters


def test_greynoise_normalizes_verified_ip(monkeypatch):
    def fake_get(url, **kwargs):
        return {"ip": "8.8.8.8", "noise": True, "riot": False,
                "classification": "malicious", "name": "Example"}
    monkeypatch.setattr(adapters, "_get", fake_get)
    result = adapters.lookup_optional_provider("greynoise", "8.8.8.8", "local-key")
    assert result["status"] == "available"
    assert result["noise"] is True
    assert result["classification"] == "malicious"


def test_greynoise_rejects_mismatched_ip(monkeypatch):
    monkeypatch.setattr(adapters, "_get", lambda *a, **k: {"ip": "1.1.1.1"})
    assert adapters.lookup_optional_provider("greynoise", "8.8.8.8", "key") is None


def test_virustotal_extracts_analysis_stats(monkeypatch):
    monkeypatch.setattr(adapters, "_get", lambda *a, **k: {
        "data": {"attributes": {
            "last_analysis_stats": {"malicious": 2, "suspicious": 1},
            "reputation": -4, "country": "US", "asn": 15169,
        }}
    })
    result = adapters.lookup_optional_provider("virustotal", "8.8.8.8", "key")
    assert result["malicious"] == 2
    assert result["suspicious"] == 1
    assert result["asn"] == 15169


def test_ip2proxy_maps_proxy_flag(monkeypatch):
    monkeypatch.setattr(adapters, "_get", lambda *a, **k: {
        "isProxy": "1", "proxyType": "VPN", "countryCode": "US"
    })
    result = adapters.lookup_optional_provider("ip2proxy", "8.8.8.8", "key")
    assert result["is_proxy"] is True
    assert result["proxy_type"] == "VPN"


@pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.1", "192.168.1.1", "not-an-ip"])
def test_private_or_invalid_addresses_are_never_sent_to_optional_providers(monkeypatch, address):
    def forbidden(*args, **kwargs):
        raise AssertionError("private/invalid address must not be sent")
    monkeypatch.setattr(adapters, "_get", forbidden)
    assert adapters.lookup_optional_provider("greynoise", address, "key") is None


def test_scamalytics_requires_username_and_key():
    assert adapters.lookup_optional_provider("scamalytics", "8.8.8.8", "only-a-key") is None


def test_batch_runs_only_configured_supported_providers(monkeypatch):
    calls = []
    def fake(provider_id, address, credential, *, timeout):
        calls.append((provider_id, address, credential))
        return {"provider": provider_id, "status": "available"}
    monkeypatch.setattr(adapters, "lookup_optional_provider", fake)
    result = adapters.lookup_optional_provider_batch(
        ["8.8.8.8", "8.8.4.4"],
        {"greynoise": "local-secret", "unsupported": "ignored"},
    )
    assert set(result) == {"8.8.8.8", "8.8.4.4"}
    assert len(calls) == 2
    assert all(item[0] == "greynoise" for item in calls)
