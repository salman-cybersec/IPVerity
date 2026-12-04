import ipaddress

from ipverity.services.vpn_sources import _parse_network_feed, lookup_vpn_proxy_evidence_batch


def test_parse_network_feed_handles_ipv4_ipv6_and_comments():
    parsed = _parse_network_feed("# comment\n10.0.0.0/8\n2001:db8::/32\nnot-a-cidr\n", "VPN")
    assert (4, 8, int(ipaddress.ip_address("10.0.0.0"))) in parsed
    assert (6, 32, int(ipaddress.ip_address("2001:db8::"))) in parsed
    assert len(parsed) == 2


def test_batch_matches_public_vpn_and_proxy_ranges(monkeypatch):
    import ipverity.services.vpn_sources as service
    feeds = {
        "X4BNet VPN IPv4": {(4, 24, int(ipaddress.ip_address("203.0.113.0"))): "VPN"},
        "X4BNet VPN IPv6": {(6, 32, int(ipaddress.ip_address("2001:db8::"))): "VPN"},
        "FireHOL anonymous networks": {(4, 24, int(ipaddress.ip_address("198.51.100.0"))): "Proxy / anonymizer"},
    }
    monkeypatch.setattr(service, "_load_feed", lambda name, url, category, timeout: feeds[name])
    result = lookup_vpn_proxy_evidence_batch(["203.0.113.8", "198.51.100.9", "2001:db8::1", "8.8.8.8"])
    assert result["203.0.113.8"]["is_vpn"] is True
    assert result["203.0.113.8"]["matches"][0]["source"] == "X4BNet VPN IPv4"
    assert result["198.51.100.9"]["is_proxy"] is True
    assert result["2001:db8::1"]["is_vpn"] is True
    assert result["8.8.8.8"]["matches"] == []


def test_all_feed_failures_are_not_reported_as_clean(monkeypatch):
    import ipverity.services.vpn_sources as service
    def fail(*args, **kwargs):
        raise OSError("offline")
    monkeypatch.setattr(service, "_load_feed", fail)
    result = lookup_vpn_proxy_evidence_batch(["8.8.8.8"])["8.8.8.8"]
    assert result["status"] == "unavailable"
    assert result["is_vpn"] is None
    assert result["is_proxy"] is None
