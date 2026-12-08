import pytest

import ipverity.services.proxy_intelligence as intelligence
from ipverity.services.proxy_intelligence import (
    _classify_proxy_type,
    enrich_proxy_results,
)


@pytest.fixture(autouse=True)
def clear_intelligence_cache():
    intelligence._intelligence_cache.clear()
    yield
    intelligence._intelligence_cache.clear()


def test_bulk_proxy_type_classification_prioritizes_residential_proxy():
    assert _classify_proxy_type({
        "is_proxy": True,
        "is_residential_proxy": True,
        "is_hosting": False,
    }) == "Residential proxy"


def test_bulk_proxy_type_classification_distinguishes_network_types():
    assert _classify_proxy_type({"is_tor": True, "is_proxy": True}) == "Tor"
    assert _classify_proxy_type({"is_vpn": True, "is_proxy": True}) == "VPN"
    assert _classify_proxy_type({"is_proxy": True, "is_hosting": True}) == "Datacenter proxy"
    assert _classify_proxy_type({"is_proxy": True}) == "Proxy"
    assert _classify_proxy_type({}) == "Not detected"


def test_bulk_enrichment_uses_iplogs_residential_signal_and_scores_it(monkeypatch):
    monkeypatch.setattr(
        intelligence, "lookup_ip_multi_source",
        lambda address, *, timeout: {
            "ip": address, "country": "United States", "is_proxy": False,
            "is_residential_proxy": None, "source": "test",
        },
    )
    monkeypatch.setattr(intelligence, "_lookup_iplogs_batch", lambda addresses, cancel_event=None: {
        address: {
            "status": "available", "is_proxy": True,
            "is_residential_proxy": True, "proxy_type": "Residential proxy",
        }
        for address in addresses
    })
    monkeypatch.setattr(intelligence, "lookup_public_reputation_batch", lambda *a, **k: {})
    monkeypatch.setattr(intelligence, "lookup_vpn_proxy_evidence_batch", lambda *a, **k: {})

    result = intelligence.enrich_proxy_results([
        {"status": "working", "exit_ip": "8.8.8.8"}
    ])[0]

    assert result["status"] == "working"
    assert result["proxy_type"] == "Residential proxy"
    assert result["is_proxy"] is True
    assert result["is_residential_proxy"] is True
    assert result["risk_score"] > 0
    assert result["iplogs_status"] == "available"


def test_bulk_iplogs_failure_does_not_mark_ip_as_clean(monkeypatch):
    import ipverity.services.proxy_intelligence as intelligence

    monkeypatch.setattr(
        intelligence, "lookup_ip_multi_source",
        lambda address, *, timeout: {"ip": address, "source": "test"},
    )
    monkeypatch.setattr(
        intelligence, "_lookup_iplogs_batch",
        lambda addresses, cancel_event=None: {},
    )
    monkeypatch.setattr(intelligence, "lookup_public_reputation_batch", lambda *a, **k: {})
    monkeypatch.setattr(intelligence, "lookup_vpn_proxy_evidence_batch", lambda *a, **k: {})

    result = intelligence.enrich_proxy_results([
        {"status": "working", "exit_ip": "8.8.4.4"}
    ])[0]

    assert result["status"] == "working"
    assert result["risk_assessment_status"] == "unrated"
    assert result["proxy_type"] == "Not detected"
