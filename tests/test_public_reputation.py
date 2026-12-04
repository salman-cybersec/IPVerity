from ipverity.services.public_reputation import _parse_feed, lookup_public_reputation, lookup_public_reputation_batch


def test_parse_feodo_tracker_csv_and_first_seen():
    body = "# comment\nfirst_seen,dst_ip,dst_port,c2_status\n2026-12-01 10:00:00,8.8.8.8,443,online\n"
    addresses, first_seen = _parse_feed("Feodo Tracker", body)
    assert addresses == {"8.8.8.8"}
    assert first_seen["8.8.8.8"] == "2026-12-01 10:00:00"


def test_parse_blocklist_de_ignores_comments_and_invalid_lines():
    addresses, first_seen = _parse_feed("Blocklist.de", "# comment\n1.1.1.1\nnot-an-ip\n")
    assert addresses == {"1.1.1.1"}
    assert first_seen == {}


def test_public_reputation_returns_attributed_hits(monkeypatch):
    import ipverity.services.public_reputation as module

    def fake_load(name, url, timeout):
        return ({"8.8.8.8"} if name == "Feodo Tracker" else {"1.1.1.1"}), {}

    monkeypatch.setattr(module, "_load_feed", fake_load)
    result = lookup_public_reputation("8.8.8.8")
    assert result["status"] == "available"
    assert result["evidence_count"] == 1
    assert result["public_feed_hits"][0]["source"] == "Feodo Tracker"
    assert result["abuse_confidence_score"] is None

def test_parse_dshield_history_and_label():
    body = (
        "# threat intel data\n"
        "date\tlastseen\tinet_ntoa(ip)\ttype\tcountry\n"
        "2024-01-02\t2026-12-02\t8.8.8.8\tminer\tUS\n"
    )
    addresses, history = _parse_feed("SANS DShield Threat Intelligence", body)
    assert addresses == {"8.8.8.8"}
    assert history["8.8.8.8"] == "2024-01-02|2026-12-02|miner|US"

def test_public_reputation_batch_fetches_each_feed_once_for_many_ips(monkeypatch):
    import ipverity.services.public_reputation as module

    calls = []

    def fake_load(name, url, timeout):
        calls.append(name)
        if name == "Feodo Tracker":
            return {"8.8.8.8"}, {}
        if name == "SANS DShield Threat Intelligence":
            return {"1.1.1.1"}, {"1.1.1.1": "2026-12-01|2026-12-02|miner|US"}
        return set(), {}

    monkeypatch.setattr(module, "_load_feed", fake_load)
    results = lookup_public_reputation_batch(["8.8.8.8", "1.1.1.1", "8.8.8.8"])

    assert set(results) == {"8.8.8.8", "1.1.1.1"}
    assert sorted(calls) == sorted(module.FEEDS)
    assert results["8.8.8.8"]["public_feed_hits"][0]["source"] == "Feodo Tracker"
    assert results["1.1.1.1"]["public_feed_hits"][0]["risk_relevant"] is True
    assert results["1.1.1.1"]["public_feed_hits"][0]["last_seen"] == "2026-12-02"
    assert results["1.1.1.1"]["last_reported_at"] == "2026-12-02"


def test_public_reputation_batch_returns_immediately_when_cancelled(monkeypatch):
    import threading
    import ipverity.services.public_reputation as module

    called = []
    monkeypatch.setattr(
        module, "_load_feed",
        lambda *args, **kwargs: called.append(args) or ({"8.8.8.8"}, {}),
    )
    event = threading.Event()
    event.set()

    assert lookup_public_reputation_batch(["8.8.8.8"], cancel_event=event) == {}
    assert called == []


def test_tor_exit_feed_sets_positive_tor_evidence(monkeypatch):
    import ipverity.services.public_reputation as module

    def fake_load(name, url, timeout):
        return ({"8.8.8.8"} if name == "Tor Project Exit Nodes" else set()), {}

    monkeypatch.setattr(module, "_load_feed", fake_load)
    result = lookup_public_reputation("8.8.8.8")

    assert result["is_tor"] is True
    assert "Tor exit node" in result["categories"]
    assert any(hit["source"] == "Tor Project Exit Nodes" for hit in result["public_feed_hits"])


def test_tor_exit_feed_non_match_is_unknown_not_false(monkeypatch):
    import ipverity.services.public_reputation as module

    monkeypatch.setattr(module, "_load_feed", lambda name, url, timeout: (set(), {}))
    result = lookup_public_reputation("8.8.8.8")

    assert result["is_tor"] is None


def test_parse_feodo_tracker_csv_with_commented_first_seen_utc_header():
    body = (
        "# Feodo Tracker IP Blocklist\n"
        "# first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware\n"
        "2026-12-03 10:00:00,203.0.113.45,443,online,2026-12-03 11:00:00,ExampleBot\n"
    )
    addresses, first_seen = _parse_feed("Feodo Tracker", body)
    assert addresses == {"203.0.113.45"}
    assert first_seen["203.0.113.45"] == "2026-12-03 10:00:00"
