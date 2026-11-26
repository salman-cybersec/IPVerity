from ipverity.storage import dashboard_snapshot, save_lookup, save_proxy_checks


def test_dashboard_snapshot_counts_and_merges_recent_activity(tmp_path):
    db = tmp_path / "dashboard.sqlite3"
    save_lookup({
        "ip": "8.8.8.8",
        "checked_at": "2026-10-01T10:00:00+00:00",
        "source": "unit-test",
    }, db)
    save_proxy_checks([
        {"proxy": "http://192.0.2.10:8080", "status": "working", "risk_score": 12, "risk_level": "low"},
        {"proxy": "socks5://192.0.2.11:1080", "status": "failed", "risk_score": 75, "risk_level": "high"},
        {"proxy": "http://192.0.2.12:8080", "status": "failed"},
    ], db)

    snapshot = dashboard_snapshot(db)
    assert snapshot["ip_lookups"] == 1
    assert snapshot["proxy_checks"] == 3
    assert snapshot["working"] == 1
    assert snapshot["failed"] == 2
    assert snapshot["risk"] == {"low": 1, "medium": 0, "high": 1, "unknown": 1}
    assert len(snapshot["recent_activity"]) == 4
    assert {item["type"] for item in snapshot["recent_activity"]} == {"IP lookup", "Proxy check"}


def test_empty_dashboard_snapshot_has_zero_metrics(tmp_path):
    snapshot = dashboard_snapshot(tmp_path / "empty.sqlite3")
    assert snapshot["ip_lookups"] == 0
    assert snapshot["proxy_checks"] == 0
    assert snapshot["working"] == 0
    assert snapshot["failed"] == 0
    assert snapshot["recent_activity"] == []
