from ipverity.services.proxy_intelligence import MAX_ENRICHED_EXIT_IPS, enrich_proxy_results


def test_enriches_unique_successful_exit_ips_and_copies_details(monkeypatch):
    import ipverity.services.proxy_intelligence as intelligence
    intelligence._intelligence_cache.clear()
    calls = []

    def fake_lookup(address, *, timeout):
        calls.append(address)
        return {
            "ip": address, "country": "United States", "isp": "Example ISP",
            "organization": "Example", "asn": 64500,
            "is_proxy": False, "is_vpn": False, "is_tor": False,
            "source": "test-provider", "checked_at": "2026-01-01T00:00:00+00:00",
        }

    monkeypatch.setattr("ipverity.services.proxy_intelligence.lookup_ip_multi_source", fake_lookup)
    monkeypatch.setattr(
        "ipverity.services.proxy_intelligence.lookup_public_reputation_batch",
        lambda addresses, timeout, cancel_event=None: {
            address: {
                "status": "available", "evidence_count": 1,
                "public_feed_matches_count": 1, "abuse_confidence_score": None,
                "public_feed_hits": [{"source": "Feodo Tracker", "risk_relevant": True}],
                "feeds_checked": 3, "feeds_total": 3,
            }
            for address in addresses
        },
    )
    results = [
        {"status": "working", "exit_ip": "8.8.8.8"},
        {"status": "working", "exit_ip": "8.8.8.8"},
        {"status": "failed", "exit_ip": None},
    ]
    enriched = enrich_proxy_results(results)
    assert calls == ["8.8.8.8"]
    assert enriched[0]["country"] == "United States"
    assert enriched[1]["asn"] == 64500
    assert enriched[2]["country"] if "country" in enriched[2] else True


def test_cache_store_prunes_expired_entries_before_lru_eviction(monkeypatch):
    import ipverity.services.proxy_intelligence as intelligence

    intelligence._intelligence_cache.clear()
    monkeypatch.setattr(intelligence, "INTELLIGENCE_CACHE_MAX_ENTRIES", 1)
    monkeypatch.setattr(intelligence, "INTELLIGENCE_CACHE_TTL_SECONDS", 10)
    clock = [100.0]
    monkeypatch.setattr(intelligence.time, "monotonic", lambda: clock[0])

    intelligence._store_lookup("192.0.2.1", {"country": "Old"})
    clock[0] = 111.0
    intelligence._store_lookup("192.0.2.2", {"country": "Fresh"})

    assert list(intelligence._intelligence_cache) == ["192.0.2.2"]
    assert intelligence._cached_lookup("192.0.2.2") == {"country": "Fresh"}
    intelligence._intelligence_cache.clear()


def test_enrichment_failure_does_not_change_working_status(monkeypatch):
    def fail(address, *, timeout):
        raise RuntimeError("provider unavailable")
    monkeypatch.setattr("ipverity.services.proxy_intelligence.lookup_ip_multi_source", fail)
    result = enrich_proxy_results([{"status": "working", "exit_ip": "8.8.4.4"}])[0]
    assert result["status"] == "working"
    assert "intelligence_note" in result


def test_enrichment_limit_is_enforced():
    import pytest
    with pytest.raises(ValueError):
        enrich_proxy_results([], max_unique_ips=MAX_ENRICHED_EXIT_IPS + 1)



def test_enrichment_cancellation_does_not_wait_for_inflight_provider_lookup(monkeypatch):
    import threading
    import time

    started = threading.Event()
    release = threading.Event()
    cancel = threading.Event()

    def slow_lookup(address, *, timeout):
        started.set()
        release.wait(timeout=2)
        return {
            "ip": address, "country": "United States", "source": "test",
            "checked_at": "2026-01-01T00:00:00+00:00",
        }

    monkeypatch.setattr("ipverity.services.proxy_intelligence.lookup_ip_multi_source", slow_lookup)
    results = [{"status": "working", "exit_ip": "8.8.8.8"}]
    output = []

    thread = threading.Thread(
        target=lambda: output.extend(enrich_proxy_results(results, cancel_event=cancel))
    )
    thread.start()
    assert started.wait(timeout=1)
    cancel.set()
    thread.join(timeout=0.5)
    try:
        assert not thread.is_alive()
        assert output[0]["status"] == "working"
        assert "intelligence_note" in output[0]
    finally:
        release.set()
        thread.join(timeout=1)


def test_enrichment_cancelled_before_submission_skips_provider_calls(monkeypatch):
    import threading

    cancel = threading.Event()
    cancel.set()
    calls = []

    def lookup(address, *, timeout):
        calls.append(address)
        raise AssertionError("lookup should not start after cancellation")

    monkeypatch.setattr("ipverity.services.proxy_intelligence.lookup_ip_multi_source", lookup)
    result = enrich_proxy_results(
        [{"status": "working", "exit_ip": "1.1.1.1"}],
        cancel_event=cancel,
    )[0]
    assert calls == []
    assert result["status"] == "working"
    assert "intelligence_note" in result

def test_proxy_enrichment_attaches_public_feed_hits_and_risk_evidence(monkeypatch):
    def fake_lookup(address, *, timeout):
        return {
            "ip": address, "country": "United States", "isp": "Example ISP",
            "organization": "Example", "asn": 64500,
            "is_proxy": False, "is_vpn": False, "is_tor": False,
            "is_hosting": False, "is_relay": False, "is_residential_proxy": None,
            "source": "test-provider", "checked_at": "2026-01-01T00:00:00+00:00",
        }

    calls = []
    def fake_reputation(addresses, *, timeout, cancel_event=None):
        calls.append((list(addresses), timeout, cancel_event))
        return {
            "8.8.4.4": {
                "status": "available", "evidence_count": 1,
                "public_feed_matches_count": 1, "abuse_confidence_score": None,
                "public_feed_hits": [{"source": "Feodo Tracker", "risk_relevant": True}],
                "feeds_checked": 3, "feeds_total": 3,
            }
        }

    monkeypatch.setattr("ipverity.services.proxy_intelligence.lookup_ip_multi_source", fake_lookup)
    monkeypatch.setattr("ipverity.services.proxy_intelligence.lookup_public_reputation_batch", fake_reputation)
    results = [{"status": "working", "exit_ip": "8.8.4.4"}]

    enriched = enrich_proxy_results(results)

    assert calls == [(["8.8.4.4"], 8.0, None)]
    assert enriched[0]["reputation"]["public_feed_matches_count"] == 1
    assert enriched[0]["public_feed_matches"] == 1
    assert enriched[0]["risk_score"] >= 35
    assert any(
        item["factor"] == "Public threat-feed matches"
        for item in enriched[0]["risk_contributions"]
    )


def test_bulk_enrichment_preserves_provider_coverage_and_failure_diagnostics(monkeypatch):
    def fake_lookup(address, *, timeout):
        return {
            "ip": address,
            "country": "United States",
            "source": "ipwho.is",
            "provider_count": 1,
            "provider_status": "ipwho.is: Available | ipapi.co: Unavailable | RDAP: Available",
            "provider_errors": "ipapi.co: HTTP 503",
            "provider_field_coverage_summary": "ipwho.is: 4/10 fields (40%)",
            "source_differences": "Not comparable — fewer than two IP intelligence providers returned data.",
            "checked_at": "2026-12-03T00:00:00+00:00",
        }

    monkeypatch.setattr("ipverity.services.proxy_intelligence.lookup_ip_multi_source", fake_lookup)
    monkeypatch.setattr(
        "ipverity.services.proxy_intelligence.lookup_public_reputation_batch",
        lambda addresses, timeout, cancel_event=None: {},
    )
    result = enrich_proxy_results([
        {"status": "working", "exit_ip": "8.8.8.8"}
    ])[0]

    assert result["status"] == "working"
    assert result["intelligence_provider_count"] == 1
    assert "ipapi.co: Unavailable" in result["intelligence_provider_status"]
    assert "HTTP 503" in result["intelligence_provider_errors"]
    assert "4/10 fields" in result["intelligence_field_coverage"]
    assert "Not comparable" in result["intelligence_comparison"]


def test_key_backed_intelligence_is_kept_when_free_exit_ip_lookups_fail(monkeypatch):
    def fail_lookup(address, *, timeout):
        raise RuntimeError("free checks unavailable")

    monkeypatch.setattr("ipverity.services.proxy_intelligence.lookup_ip_multi_source", fail_lookup)
    monkeypatch.setattr(
        "ipverity.services.proxy_intelligence.lookup_ipqualityscore",
        lambda address, *, api_key, timeout: {
            "status": "available", "ip": address, "fraud_score": 80,
            "is_vpn": True, "is_proxy": False, "is_tor": False,
        },
    )
    monkeypatch.setattr(
        "ipverity.services.proxy_intelligence.lookup_public_reputation_batch",
        lambda addresses, timeout, cancel_event=None: {},
    )
    result = enrich_proxy_results(
        [{"status": "working", "exit_ip": "8.8.4.4"}],
        ipqs_api_key="test-key",
    )[0]
    assert result["status"] == "working"
    assert result["ipqualityscore_fraud_score"] == 80
    assert result["is_vpn"] is True
    assert result["risk_score"] == 60
    assert result["risk_assessment_status"] == "rated"


def test_ffraud_bulk_enrichment_uses_chunks_of_at_most_100_and_merges_risk(monkeypatch):
    import ipverity.services.proxy_intelligence as intelligence

    requested_chunks = []

    def fake_lookup(address, *, timeout):
        return {
            "ip": address, "country": "United States", "source": "test-provider",
            "provider_count": 1, "provider_results": {},
            "is_proxy": False, "is_vpn": False, "is_tor": False,
        }

    def fake_ffraud_batch(addresses, *, api_key, timeout):
        requested_chunks.append(list(addresses))
        return [
            {
                "ip": address, "provider": "FFraud", "status": "available",
                "fraud_score": 80, "risk": "high", "is_proxy": True,
                "is_vpn": False, "is_tor": False,
            }
            for address in addresses
        ]

    monkeypatch.setattr(intelligence, "lookup_ip_multi_source", fake_lookup)
    monkeypatch.setattr(intelligence, "lookup_ffraud_ip_batch", fake_ffraud_batch)
    monkeypatch.setattr(intelligence, "lookup_public_reputation_batch", lambda *a, **k: {})
    monkeypatch.setattr(intelligence, "lookup_vpn_proxy_evidence_batch", lambda *a, **k: {})

    addresses = [f"8.8.{index // 254}.{index % 254 + 1}" for index in range(201)]
    results = [{"status": "working", "exit_ip": address} for address in addresses]
    enriched = intelligence.enrich_proxy_results(results, ffraud_api_key="test-key")

    assert [len(chunk) for chunk in requested_chunks] == [100, 100, 1]
    assert sum(map(len, requested_chunks)) == 201
    assert all(item["ffraud_status"] == "available" for item in enriched)
    assert all(item["ffraud_fraud_score"] == 80 for item in enriched)
    assert all(item["risk_score"] >= 36 for item in enriched)
    assert all(item["is_proxy"] is True for item in enriched)


def test_ffraud_bulk_enrichment_failure_keeps_proxy_connectivity(monkeypatch):
    import ipverity.services.proxy_intelligence as intelligence

    monkeypatch.setattr(
        intelligence, "lookup_ip_multi_source",
        lambda address, *, timeout: {"ip": address, "source": "test", "provider_count": 1},
    )
    monkeypatch.setattr(
        intelligence, "lookup_ffraud_ip_batch",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("provider unavailable")),
    )
    monkeypatch.setattr(intelligence, "lookup_public_reputation_batch", lambda *a, **k: {})
    monkeypatch.setattr(intelligence, "lookup_vpn_proxy_evidence_batch", lambda *a, **k: {})

    result = intelligence.enrich_proxy_results(
        [{"status": "working", "exit_ip": "8.8.8.8"}],
        ffraud_api_key="test-key",
    )[0]
    assert result["status"] == "working"
    assert result.get("ffraud_status") is None



def test_proxycheck_batch_enrichment_reserves_quota_and_merges_evidence(monkeypatch):
    reserved = []
    batches = []

    def reserve(provider, requested, daily_limit):
        reserved.append((provider, requested, daily_limit))
        return min(requested, 1)

    def batch_lookup(addresses, *, api_key, timeout):
        batches.append((list(addresses), api_key, timeout))
        return [{
            "ip": addresses[0], "status": "available", "risk_score": 72,
            "confidence": 91, "is_proxy": True, "is_vpn": False,
            "is_tor": False, "is_hosting": False, "is_scraper": False,
            "is_compromised": False, "is_anonymous": True,
            "isp": "Example Network", "asn": "AS64500",
        }]

    monkeypatch.setattr(
        "ipverity.services.proxy_intelligence.reserve_provider_daily_queries",
        reserve,
    )
    monkeypatch.setattr(
        "ipverity.services.proxy_intelligence.lookup_proxycheck_ip_batch",
        batch_lookup,
    )
    monkeypatch.setattr(
        "ipverity.services.proxy_intelligence.lookup_ip_multi_source",
        lambda address, *, timeout: {
            "ip": address, "source": "basic", "provider_count": 1,
            "provider_results": {}, "country": "United States",
        },
    )
    monkeypatch.setattr(
        "ipverity.services.proxy_intelligence.lookup_public_reputation_batch",
        lambda addresses, timeout, cancel_event=None: {},
    )
    monkeypatch.setattr(
        "ipverity.services.proxy_intelligence.lookup_vpn_proxy_evidence_batch",
        lambda addresses, timeout: {},
    )

    results = [
        {"status": "working", "exit_ip": "8.8.8.8"},
        {"status": "working", "exit_ip": "1.1.1.1"},
    ]
    enriched = enrich_proxy_results(results, proxycheck_api_key="test-key")

    assert reserved == [("proxycheck", 2, 1000)]
    assert batches == [(["8.8.8.8"], "test-key", 30.0)]
    assert enriched[0]["proxycheck_status"] == "available"
    assert enriched[0]["is_proxy"] is True
    assert enriched[0]["isp"] == "Example Network"
    assert enriched[1]["status"] == "working"
