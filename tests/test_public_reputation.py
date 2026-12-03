from ipverity.services.public_reputation import _parse_feed, lookup_public_reputation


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
        "# threat intel data\\n"
        "# Columns\\n"
        "date\\tlastseen\\tinet_ntoa(ip)\\ttype\\tcountry\\n"
        "2024-01-02\\t2026-12-02\\t8.8.8.8\\tminer\\tUS\\n"
    )
    addresses, history = _parse_feed("SANS DShield Threat Intelligence", body)
    assert addresses == {"8.8.8.8"}
    assert history["8.8.8.8"] == "2024-01-02|2026-12-02|miner|US"
