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


def test_proxy_quality_analytics_groups_daily_country_asn_and_network(tmp_path):
    from datetime import datetime, timezone
    from ipverity.storage import initialize_database, proxy_quality_analytics
    import json
    import sqlite3

    database = tmp_path / "proxy-quality.sqlite3"
    initialize_database(database)
    records = [
        ("2026-11-26T08:00:00+00:00", "working", "US", "AS15169", "Google", "No provider risk flags"),
        ("2026-11-26T09:00:00+00:00", "failed", "US", "AS15169", "Google", "High"),
        ("2026-11-27T08:00:00+00:00", "working", "PK", "AS17557", "PTCL", "Elevated"),
    ]
    with sqlite3.connect(database) as connection:
        connection.executemany(
            "INSERT INTO proxy_checks (checked_at, proxy, status, result_json) VALUES (?, ?, ?, ?)",
            [
                (when, f"proxy-{index}", status, json.dumps({
                    "proxy": f"proxy-{index}", "status": status,
                    "country": country, "asn": asn, "isp": network, "risk_level": risk_level,
                }))
                for index, (when, status, country, asn, network, risk_level) in enumerate(records)
            ],
        )

    report = proxy_quality_analytics(
        database, period="30d",
        now=datetime(2026, 11, 27, 12, 0, tzinfo=timezone.utc),
    )
    assert report["totals"] == {
        "total": 3, "working": 2, "failed": 1, "unknown": 0,
        "risk_clear": 1, "risk_low": 0, "risk_elevated": 1, "risk_high": 1, "risk_unrated": 0,
        "working_percent": 66.7, "failed_percent": 33.3, "unknown_percent": 0.0,
        "risk_clear_percent": 33.3, "risk_low_percent": 0.0,
        "risk_elevated_percent": 33.3, "risk_high_percent": 33.3, "risk_unrated_percent": 0.0,
    }
    assert [(row["date"], row["total"], row["working_percent"]) for row in report["daily"]] == [
        ("2026-11-26", 2, 50.0),
        ("2026-11-27", 1, 100.0),
    ]
    assert [(row["working_percent"], row["failed_percent"], row["unknown_percent"]) for row in report["daily"]] == [
        (50.0, 50.0, 0.0),
        (100.0, 0.0, 0.0),
    ]
    assert [(row["risk_clear_percent"], row["risk_high_percent"], row["risk_elevated_percent"]) for row in report["daily"]] == [
        (50.0, 50.0, 0.0),
        (0.0, 0.0, 100.0),
    ]
    assert report["totals"]["failed_percent"] == 33.3
    assert report["networks"][0]["risk_high_percent"] == 50.0
    assert [(row["risk_clear"], row["risk_low"], row["risk_elevated"], row["risk_high"], row["risk_unrated"]) for row in report["daily"]] == [
        (1, 0, 0, 1, 0),
        (0, 0, 1, 0, 0),
    ]
    assert [(row["country"], row["asn"], row["network"], row["total"]) for row in report["networks"]] == [
        ("US", "AS15169", "Google", 2),
        ("PK", "AS17557", "PTCL", 1),
    ]
    assert [(row["country"], row["total"], row["working_percent"]) for row in report["countries"]] == [
        ("PK", 1, 100.0), ("US", 2, 50.0),
    ]
    assert [(row["asn"], row["total"], row["working_percent"]) for row in report["asns"]] == [
        ("AS17557", 1, 100.0), ("AS15169", 2, 50.0),
    ]
    assert [(row["network"], row["total"], row["working_percent"]) for row in report["providers"]] == [
        ("PTCL", 1, 100.0), ("Google", 2, 50.0),
    ]
    assert [(row["risk_clear"], row["risk_low"], row["risk_elevated"], row["risk_high"]) for row in report["networks"]] == [
        (1, 0, 0, 1),
        (0, 0, 1, 0),
    ]


def test_proxy_quality_analytics_skips_damaged_rows_and_rejects_bad_period(tmp_path):
    import sqlite3
    import pytest
    from ipverity.storage import initialize_database, proxy_quality_analytics

    database = tmp_path / "proxy-quality-damaged.sqlite3"
    initialize_database(database)
    with sqlite3.connect(database) as connection:
        connection.execute(
            "INSERT INTO proxy_checks (checked_at, proxy, status, result_json) VALUES (?, ?, ?, ?)",
            ("2026-11-27T08:00:00+00:00", "broken", "working", "{invalid"),
        )
    report = proxy_quality_analytics(database)
    assert report["totals"]["total"] == 0
    assert all(
        report["totals"][f"{field}_percent"] == 0.0
        for field in (
            "working", "failed", "unknown", "risk_clear", "risk_low",
            "risk_elevated", "risk_high", "risk_unrated",
        )
    )
    assert report["daily"] == []
    assert report["networks"] == []
    with pytest.raises(ValueError, match="period must be"):
        proxy_quality_analytics(database, period="90d")


def test_proxy_quality_analytics_maps_risk_score_boundaries(tmp_path):
    import json
    import sqlite3
    from ipverity.storage import initialize_database, proxy_quality_analytics

    database = tmp_path / "proxy-risk-boundaries.sqlite3"
    initialize_database(database)
    scores = [(0, "clear"), (30, "low"), (35, "elevated"), (70, "high")]
    with sqlite3.connect(database) as connection:
        connection.executemany(
            "INSERT INTO proxy_checks (checked_at, proxy, status, result_json) VALUES (?, ?, ?, ?)",
            [
                (
                    f"2026-11-27T0{index}:00:00+00:00",
                    f"proxy-{index}",
                    "working",
                    json.dumps({"status": "working", "risk_score": score}),
                )
                for index, (score, _) in enumerate(scores)
            ],
        )

    report = proxy_quality_analytics(database, period="all")
    assert {
        band: report["totals"][f"risk_{band}"]
        for band in ("clear", "low", "elevated", "high", "unrated")
    } == {
        "clear": 1, "low": 1, "elevated": 1, "high": 1, "unrated": 0,
    }

def test_dashboard_snapshot_counts_risk_across_all_proxy_records(tmp_path):
    import json
    import sqlite3
    from ipverity.storage import initialize_database, dashboard_snapshot

    database = tmp_path / "dashboard-over-one-thousand.sqlite3"
    initialize_database(database)
    rows = []
    for index in range(1005):
        level = "high" if index % 3 == 0 else "low"
        rows.append((
            f"2026-12-{(index % 9) + 1:02d}T12:00:00+00:00",
            f"http://192.0.2.{index % 250 + 1}:8080",
            "working",
            json.dumps({
                "proxy": f"http://192.0.2.{index % 250 + 1}:8080",
                "status": "working",
                "risk_level": level,
            }),
        ))
    with sqlite3.connect(database) as connection:
        connection.executemany(
            "INSERT INTO proxy_checks (checked_at, proxy, status, result_json) VALUES (?, ?, ?, ?)",
            rows,
        )

    snapshot = dashboard_snapshot(database)
    assert snapshot["proxy_checks"] == 1005
    assert snapshot["risk"] == {"low": 670, "medium": 0, "high": 335, "unknown": 0}
    assert len(snapshot["recent_activity"]) == 10
