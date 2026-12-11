from datetime import datetime, timezone

from ipverity.app import build_dashboard_investigation_index


def test_dashboard_investigation_index_reuses_lookup_records_without_copying():
    older = {
        "ip": "192.0.2.10",
        "checked_at": "2026-12-01T10:00:00+00:00",
        "risk_score": 20,
    }
    newer = {
        "ip": "192.0.2.10",
        "checked_at": "2026-12-02T10:00:00+00:00",
        "risk_score": 35,
    }
    ipv6 = {
        "ip": "2001:db8::10",
        "checked_at": "2026-12-03T10:00:00+00:00",
        "risk_score": 10,
    }
    invalid = {"ip": "not-an-ip", "checked_at": "2026-12-04T10:00:00+00:00"}

    index = build_dashboard_investigation_index([newer, invalid, older, ipv6])

    assert [record for _checked, record in index["192.0.2.10"]] == [older, newer]
    assert index["192.0.2.10"][0][1] is older
    assert index["192.0.2.10"][1][1] is newer
    assert index["2001:db8::10"][0][1] is ipv6
    assert "not-an-ip" not in index
    assert index["192.0.2.10"][0][0] == datetime(2026, 12, 1, 10, tzinfo=timezone.utc)
