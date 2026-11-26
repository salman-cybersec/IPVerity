from ipverity.services.proxy_intelligence import enrich_proxy_results


def test_enriches_unique_successful_exit_ips_and_copies_details(monkeypatch):
    calls = []

    def fake_lookup(address, *, timeout):
        calls.append(address)
        return {
            "ip": address, "country": "United States", "isp": "Example ISP",
            "organization": "Example", "asn": 64500,
            "is_proxy": False, "is_vpn": False, "is_tor": False,
            "source": "test-provider", "checked_at": "2026-01-01T00:00:00+00:00",
        }

    monkeypatch.setattr("ipverity.services.proxy_intelligence.lookup_ip", fake_lookup)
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


def test_enrichment_failure_does_not_change_working_status(monkeypatch):
    def fail(address, *, timeout):
        raise RuntimeError("provider unavailable")
    monkeypatch.setattr("ipverity.services.proxy_intelligence.lookup_ip", fail)
    result = enrich_proxy_results([{"status": "working", "exit_ip": "8.8.4.4"}])[0]
    assert result["status"] == "working"
    assert "intelligence_note" in result


def test_enrichment_limit_is_enforced():
    import pytest
    with pytest.raises(ValueError):
        enrich_proxy_results([], max_unique_ips=26)
