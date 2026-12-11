from ipverity.app import build_dashboard_table_render_rows


def test_dashboard_table_rows_are_prepared_for_worker_rendering():
    snapshot = {
        "recent_activity": [{
            "time": "2026-12-11T10:00:00Z",
            "type": "IP lookup",
            "target": "8.8.8.8",
            "status": "Complete",
            "detail": "Saved lookup",
        }],
    }
    analytics = {
        "network": {
            "countries": [{"name": "Pakistan", "count": 3}],
            "asns": [{"name": "AS17557", "count": 2}],
            "network_owners": [{"name": "PTCL", "count": 2}],
        },
        "security": {
            "events": [{
                "checked_at": "2026-12-11T10:00:00Z",
                "ip": "8.8.8.8",
                "risk_score": 72,
                "risk_level": "High",
                "network_signals": "Hosting",
                "reputation": "Community reports",
            }],
        },
        "risk_changes": {
            "events": [{
                "ip": "8.8.8.8",
                "first_score": 20,
                "latest_score": 72,
                "change": 52,
                "direction": "Increased",
                "latest_level": "High",
                "samples": 4,
                "latest_checked": "2026-12-11T10:00:00Z",
            }],
        },
    }

    prepared = build_dashboard_table_render_rows(snapshot, analytics)

    assert prepared["countries"] == [["Pakistan", "3"]]
    assert prepared["asns"] == [["AS17557", "2"]]
    assert prepared["network_owners"] == [["PTCL", "2"]]
    assert prepared["security_events"] == [[
        "2026-12-11T10:00:00Z", "8.8.8.8", "72/100",
        "High", "Hosting", "Community reports",
    ]]
    assert prepared["risk_changes"] == [[
        "8.8.8.8", "20/100", "72/100", "+52",
        "Increased", "High", "4", "2026-12-11T10:00:00Z",
    ]]
    assert prepared["recent_activity"] == [[
        "2026-12-11T10:00:00Z", "IP lookup", "8.8.8.8",
        "Complete", "Saved lookup",
    ]]


def test_dashboard_table_row_preparation_handles_empty_and_partial_payloads():
    prepared = build_dashboard_table_render_rows(
        {"recent_activity": [None, {"target": "1.1.1.1"}]},
        {"network": {}, "security": {"events": [None]}, "risk_changes": {"events": [None]}},
    )

    assert prepared == {
        "countries": [],
        "asns": [],
        "network_owners": [],
        "security_events": [],
        "risk_changes": [],
        "recent_activity": [[None, None, "1.1.1.1", None, None]],
    }


def test_dashboard_dict_rows_reuses_valid_lists_and_filters_malformed_entries():
    from ipverity.app import _dashboard_dict_rows

    rows = [{"ip": "8.8.8.8"}, {"ip": "1.1.1.1"}]
    assert _dashboard_dict_rows(rows) is rows
    assert _dashboard_dict_rows([rows[0], None, "invalid", rows[1]]) == rows
    assert _dashboard_dict_rows(None) == []
