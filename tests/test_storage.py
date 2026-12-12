import json
import sqlite3
from datetime import datetime

from ipverity.storage import all_proxy_history, delete_lookup_history_record, initialize_database, recent_lookups, recent_proxy_checks, reserve_provider_daily_queries, save_lookup, save_proxy_checks, search_lookup_history, search_proxy_history


def test_lookup_history_is_persisted_locally(tmp_path):
    result = {
        "ip": "8.8.8.8",
        "checked_at": "2026-01-01T00:00:00+00:00",
        "source": "test-provider",
    }
    db = tmp_path / "test.sqlite3"
    save_lookup(result, db)
    assert recent_lookups(path=db) == [result]


def test_proxy_history_persists_only_allowlisted_masked_fields(tmp_path):
    db = tmp_path / "test.sqlite3"
    results = [{
        "proxy": "http://user:****@192.0.2.10:8080",
        "protocol": "http",
        "status": "working",
        "exit_ip": "8.8.8.8",
        "risk_score": 12,
        "risk_level": "low",
        "input_format": "host:port:user:pass",
        "risk_reasons": ["test reason"],
        "username": "user",
        "password": "super-secret",
        "raw_proxy_url": "http://user:super-secret@192.0.2.10:8080",
    }]

    assert save_proxy_checks(results, db) == 1
    saved = recent_proxy_checks(path=db)
    assert len(saved) == 1
    assert saved[0]["proxy"] == "http://***:***@192.0.2.10:8080"
    assert saved[0]["exit_ip"] == "8.8.8.8"
    assert saved[0]["input_format"] == "host:port:user:pass"
    assert "username" not in saved[0]
    assert "password" not in saved[0]
    assert "raw_proxy_url" not in saved[0]

    with sqlite3.connect(db) as connection:
        raw_database = " ".join(row[0] for row in connection.execute(
            "SELECT result_json FROM proxy_checks"
        ))
    assert "super-secret" not in raw_database




def test_proxy_history_uses_one_authoritative_timezone_aware_utc_timestamp(tmp_path):
    db = tmp_path / "proxy-timezone.sqlite3"
    proxy = "http://192.0.2.30:8080"
    assert save_proxy_checks([{
        "proxy": proxy, "status": "working", "checked_at": "2020-01-01T00:00:00",
    }], db) == 1

    saved = recent_proxy_checks(path=db)
    assert len(saved) == 1
    assert saved[0]["checked_at"] == saved[0]["history_checked_at"]
    parsed = datetime.fromisoformat(saved[0]["checked_at"])
    assert parsed.tzinfo is not None
    assert parsed.utcoffset().total_seconds() == 0
    assert parsed.year != 2020

def test_proxy_history_deduplicates_within_save_but_keeps_separate_runs(tmp_path):
    db = tmp_path / "proxy-dedup.sqlite3"
    proxy = "http://192.0.2.10:8080"
    first_run = [
        {"proxy": proxy, "status": "failed", "risk_score": 0},
        {"proxy": proxy, "status": "working", "risk_score": 92},
    ]

    assert save_proxy_checks(first_run, db) == 1
    saved = recent_proxy_checks(path=db)
    assert len(saved) == 1
    assert saved[0]["status"] == "working"
    assert saved[0]["risk_score"] == 92

    assert save_proxy_checks([{"proxy": proxy, "status": "failed", "risk_score": 0}], db) == 1
    history = recent_proxy_checks(limit=10, path=db)
    assert len(history) == 2
    assert [item["status"] for item in history] == ["failed", "working"]


def test_proxy_history_masks_untrusted_raw_credentials_and_skips_malformed_ids(tmp_path):
    db = tmp_path / "proxy-credentials.sqlite3"
    raw = "socks5://alice:top-secret@gateway.example.net:1080"

    assert save_proxy_checks([
        {"proxy": raw, "status": "working"},
        {"proxy": "not a valid proxy identifier", "status": "failed"},
    ], db) == 1
    saved = recent_proxy_checks(path=db)
    assert len(saved) == 1
    assert saved[0]["proxy"] == "socks5://***:***@gateway.example.net:1080"

    with sqlite3.connect(db) as connection:
        raw_database = " ".join(row[0] for row in connection.execute(
            "SELECT proxy, result_json FROM proxy_checks"
        ))
    assert "alice" not in raw_database
    assert "top-secret" not in raw_database

def test_proxy_history_skips_invalid_records_and_bounds_limit(tmp_path):
    db = tmp_path / "test.sqlite3"
    assert save_proxy_checks([{"status": "working"}, {"proxy": "", "status": "failed"}], db) == 0
    assert recent_proxy_checks(0, db) == []



def test_lookup_history_skips_malformed_records(tmp_path):
    db = tmp_path / "test.sqlite3"
    save_lookup({
        "ip": "8.8.8.8",
        "checked_at": "2026-01-01T00:00:00+00:00",
        "source": "valid-provider",
    }, db)
    with sqlite3.connect(db) as connection:
        connection.execute(
            "INSERT INTO ip_lookups (ip, checked_at, source, result_json) VALUES (?, ?, ?, ?)",
            ("192.0.2.1", "2026-01-02T00:00:00+00:00", "damaged", "{invalid-json"),
        )
        connection.execute(
            "INSERT INTO ip_lookups (ip, checked_at, source, result_json) VALUES (?, ?, ?, ?)",
            ("192.0.2.2", "2026-01-03T00:00:00+00:00", "wrong-shape", "[]"),
        )

    assert recent_lookups(path=db) == [{
        "ip": "8.8.8.8",
        "checked_at": "2026-01-01T00:00:00+00:00",
        "source": "valid-provider",
    }]


def test_lookup_history_zero_or_negative_limit_returns_empty(tmp_path):
    db = tmp_path / "test.sqlite3"
    save_lookup({
        "ip": "8.8.8.8",
        "checked_at": "2026-01-01T00:00:00+00:00",
        "source": "test-provider",
    }, db)

    assert recent_lookups(0, db) == []
    assert recent_lookups(-5, db) == []


def test_dashboard_snapshot_skips_non_object_and_malformed_history_rows(tmp_path):
    import json
    import sqlite3

    from ipverity.storage import dashboard_snapshot, initialize_database, save_lookup, save_proxy_checks

    database = tmp_path / "dashboard-damaged.sqlite3"
    initialize_database(database)
    save_lookup(
        {"ip": "8.8.8.8", "checked_at": "2026-11-27T10:00:00+00:00", "source": "test"},
        database,
    )
    save_proxy_checks(
        [{"proxy": "http://127.0.0.1:8080", "status": "working", "risk_score": 10}],
        database,
    )
    with sqlite3.connect(database) as connection:
        connection.execute(
            "INSERT INTO ip_lookups (ip, checked_at, source, result_json) VALUES (?, ?, ?, ?)",
            ("0.0.0.0", "2026-11-27T11:00:00+00:00", "damaged", json.dumps(["not", "an", "object"])),
        )
        connection.execute(
            "INSERT INTO proxy_checks (checked_at, proxy, status, result_json) VALUES (?, ?, ?, ?)",
            ("2026-11-27T11:00:00+00:00", "masked", "failed", json.dumps(["bad", "shape"])),
        )
        connection.execute(
            "INSERT INTO ip_lookups (ip, checked_at, source, result_json) VALUES (?, ?, ?, ?)",
            ("0.0.0.1", "2026-11-27T12:00:00+00:00", "damaged", "{broken"),
        )
    snapshot = dashboard_snapshot(database)
    # Dashboard totals count every stored row, while the activity feed skips
    # malformed payloads so one damaged record cannot break the overview.
    assert snapshot["ip_lookups"] == 3
    assert snapshot["proxy_checks"] == 2
    assert snapshot["working"] == 1
    assert snapshot["failed"] == 1
    assert snapshot["working"] + snapshot["failed"] <= snapshot["proxy_checks"]
    assert len(snapshot["recent_activity"]) == 2
    assert {item["type"] for item in snapshot["recent_activity"]} == {"IP lookup", "Proxy check"}

 
def test_dashboard_snapshot_filters_metrics_and_activity_by_selected_period(tmp_path):
    from datetime import datetime, timezone

    from ipverity.storage import dashboard_snapshot, initialize_database

    database = tmp_path / "dashboard-periods.sqlite3"
    initialize_database(database)
    with sqlite3.connect(database) as connection:
        connection.executemany(
            "INSERT INTO ip_lookups (ip, checked_at, source, result_json) VALUES (?, ?, ?, ?)",
            [
                ("8.8.8.8", "2026-11-25T10:00:00+00:00", "recent", json.dumps({
                    "ip": "8.8.8.8", "checked_at": "2026-11-25T10:00:00+00:00", "source": "recent",
                })),
                ("1.1.1.1", "2026-11-10T10:00:00+00:00", "older", json.dumps({
                    "ip": "1.1.1.1", "checked_at": "2026-11-10T10:00:00+00:00", "source": "older",
                })),
            ],
        )
        connection.executemany(
            "INSERT INTO proxy_checks (checked_at, proxy, status, result_json) VALUES (?, ?, ?, ?)",
            [
                ("2026-11-25T11:00:00+00:00", "recent-proxy", "working", json.dumps({
                    "proxy": "recent-proxy", "status": "working", "risk_level": "low",
                })),
                ("2026-11-10T11:00:00+00:00", "older-proxy", "failed", json.dumps({
                    "proxy": "older-proxy", "status": "failed", "risk_level": "high",
                })),
            ],
        )

    fixed_now = datetime(2026, 11, 27, 12, 0, tzinfo=timezone.utc)
    weekly = dashboard_snapshot(database, period="7d", now=fixed_now)
    monthly = dashboard_snapshot(database, period="30d", now=fixed_now)
    all_time = dashboard_snapshot(database, period="all", now=fixed_now)

    assert (weekly["ip_lookups"], weekly["proxy_checks"], weekly["working"], weekly["failed"]) == (1, 1, 1, 0)
    assert weekly["risk"] == {"low": 1, "medium": 0, "high": 0, "unknown": 0}
    assert len(weekly["recent_activity"]) == 2
    assert (monthly["ip_lookups"], monthly["proxy_checks"]) == (2, 2)
    assert (all_time["ip_lookups"], all_time["proxy_checks"], all_time["failed"]) == (2, 2, 1)


def test_dashboard_snapshot_rejects_unknown_period(tmp_path):
    import pytest

    from ipverity.storage import dashboard_snapshot

    with pytest.raises(ValueError, match="period must be"):
        dashboard_snapshot(tmp_path / "dashboard-invalid-period.sqlite3", period="90d")


def test_investigation_case_notes_persist_and_update_per_ip(tmp_path):
    from ipverity.storage import get_investigation_case, save_investigation_case

    db = tmp_path / "cases.sqlite3"
    created = save_investigation_case("8.8.8.8", "Investigating", "Check ASN ownership", db)
    assert created["ip"] == "8.8.8.8"
    assert created["status"] == "Investigating"
    assert get_investigation_case("8.8.8.8", db) == created

    updated = save_investigation_case("8.8.8.8", "Resolved", "Validated as expected infrastructure", db)
    assert updated["status"] == "Resolved"
    assert get_investigation_case("8.8.8.8", db) == updated
    assert get_investigation_case("1.1.1.1", db) is None


def test_investigation_case_rejects_invalid_ip_status_and_oversized_notes(tmp_path):
    import pytest
    from ipverity.storage import save_investigation_case

    db = tmp_path / "cases.sqlite3"
    with pytest.raises(ValueError):
        save_investigation_case("not-an-ip", "New", "notes", db)
    with pytest.raises(ValueError):
        save_investigation_case("8.8.8.8", "Unknown", "notes", db)
    with pytest.raises(ValueError):
        save_investigation_case("8.8.8.8", "New", "x" * 10001, db)


def test_proxy_history_pages_are_newest_first_without_overlap(tmp_path):
    db = tmp_path / "proxy-pages.sqlite3"
    proxies = [f"http://192.0.2.{index}:8080" for index in range(1, 8)]
    assert save_proxy_checks([{"proxy": proxy, "status": "working"} for proxy in proxies], db) == 7

    first_page = recent_proxy_checks(limit=3, path=db)
    second_page = recent_proxy_checks(limit=3, path=db, offset=3)
    final_page = recent_proxy_checks(limit=3, path=db, offset=6)

    assert [row["proxy"] for row in first_page] == [
        "http://192.0.2.7:8080", "http://192.0.2.6:8080", "http://192.0.2.5:8080",
    ]
    assert {row["proxy"] for row in first_page}.isdisjoint(row["proxy"] for row in second_page)
    assert len(final_page) == 1
    assert recent_proxy_checks(limit=3, path=db, offset=-10) == first_page


def test_lookup_history_pages_are_newest_first_and_bounded(tmp_path):
    db = tmp_path / "lookup-pages.sqlite3"
    for index in range(1, 8):
        save_lookup({
            "ip": f"192.0.2.{index}", "checked_at": f"2026-12-0{index}T00:00:00+00:00",
            "source": "test",
        }, db)
    first = recent_lookups(limit=3, path=db)
    second = recent_lookups(limit=3, path=db, offset=3)
    last = recent_lookups(limit=3, path=db, offset=6)
    assert [row["ip"] for row in first] == ["192.0.2.7", "192.0.2.6", "192.0.2.5"]
    assert {row["ip"] for row in first}.isdisjoint(row["ip"] for row in second)
    assert [row["ip"] for row in last] == ["192.0.2.1"]
    assert recent_lookups(limit=3, path=db, offset=-5) == first


def test_lookup_history_search_and_date_filters_apply_before_pagination(tmp_path):
    from ipverity.storage import search_lookup_history

    db = tmp_path / "lookup-filter-pages.sqlite3"
    records = [
        {"ip": "192.0.2.1", "checked_at": "2026-12-01T08:00:00+00:00", "source": "alpha", "isp": "North Network"},
        {"ip": "192.0.2.2", "checked_at": "2026-12-02T08:00:00+00:00", "source": "beta", "isp": "North Network"},
        {"ip": "192.0.2.3", "checked_at": "2026-12-03T08:00:00+00:00", "source": "alpha", "isp": "South Network"},
        {"ip": "192.0.2.4", "checked_at": "2026-12-04T08:00:00+00:00", "source": "alpha", "isp": "North Network"},
    ]
    for record in records:
        save_lookup(record, db)

    first, total = search_lookup_history(query="NORTH NETWORK", start_date="2026-12-01", end_date="2026-12-04", limit=2, path=db)
    second, second_total = search_lookup_history(query="north network", start_date="2026-12-01", end_date="2026-12-04", limit=2, offset=2, path=db)
    assert total == second_total == 3
    assert [row["ip"] for row in first] == ["192.0.2.4", "192.0.2.2"]
    assert [row["ip"] for row in second] == ["192.0.2.1"]

    dated, dated_total = search_lookup_history(start_date="2026-12-02", end_date="2026-12-03", limit=10, path=db)
    assert dated_total == 2
    assert {row["ip"] for row in dated} == {"192.0.2.2", "192.0.2.3"}


def test_lookup_history_search_uses_literal_query_and_rejects_invalid_date_range(tmp_path):
    from ipverity.storage import search_lookup_history

    db = tmp_path / "lookup-filter-safety.sqlite3"
    save_lookup({"ip": "192.0.2.10", "checked_at": "2026-12-01T00:00:00+00:00", "source": "alpha_100%"}, db)
    matched, total = search_lookup_history(query="100%", path=db)
    assert total == 1
    assert matched[0]["ip"] == "192.0.2.10"
    invalid, invalid_total = search_lookup_history(start_date="2026-12-02", end_date="2026-12-01", path=db)
    assert invalid == []
    assert invalid_total == 0


def test_all_lookup_history_exports_every_matching_page_in_newest_first_order(tmp_path, monkeypatch):
    from ipverity.storage import all_lookup_history

    def reject_offset_pagination(*_args, **_kwargs):
        raise AssertionError("all_lookup_history must not use COUNT/OFFSET search pagination")

    monkeypatch.setattr("ipverity.storage.search_lookup_history", reject_offset_pagination)

    db = tmp_path / "all-lookup-history.sqlite3"
    for index in range(1007):
        save_lookup({
            "ip": f"192.0.2.{index % 250 + 1}",
            "checked_at": f"2026-12-01T00:{index % 60:02d}:00+00:00",
            "source": "bulk-export" if index % 3 else "other",
        }, db)

    matching = all_lookup_history(query="bulk-export", path=db, batch_size=137)
    assert len(matching) == 671
    assert all("bulk-export" in row["source"] for row in matching)
    assert matching[0]["checked_at"] >= matching[-1]["checked_at"]


def test_all_lookup_history_respects_date_filters_across_pages(tmp_path):
    from ipverity.storage import all_lookup_history

    db = tmp_path / "all-lookup-date-export.sqlite3"
    for day in range(1, 8):
        save_lookup({
            "ip": f"198.51.100.{day}",
            "checked_at": f"2026-12-{day:02d}T12:00:00+00:00",
            "source": "test",
        }, db)
    matching = all_lookup_history(
        start_date="2026-12-03", end_date="2026-12-05", path=db, batch_size=2,
    )
    assert [row["ip"] for row in matching] == [
        "198.51.100.5", "198.51.100.4", "198.51.100.3",
    ]


def test_proxy_history_search_filters_across_pages_and_date_range(tmp_path):
    db = tmp_path / "proxy-search.sqlite3"
    initialize_database(db)
    with sqlite3.connect(db) as connection:
        for index in range(1, 71):
            day = (index % 5) + 1
            result = {
                "proxy": f"http://192.0.2.{index}:8080",
                "status": "working" if index % 2 else "failed",
                "country": "Testland" if index % 3 == 0 else "Otherland",
                "isp": "Example Network",
            }
            connection.execute(
                "INSERT INTO proxy_checks (checked_at, proxy, status, result_json) VALUES (?, ?, ?, ?)",
                (f"2026-12-0{day}T12:00:00+00:00", result["proxy"], result["status"], json.dumps(result)),
            )

    first, total = search_proxy_history(
        query="testland", start_date="2026-12-02", end_date="2026-12-05",
        limit=4, offset=0, path=db,
    )
    second, _ = search_proxy_history(
        query="testland", start_date="2026-12-02", end_date="2026-12-05",
        limit=4, offset=4, path=db,
    )
    assert total > 4
    assert len(first) == 4
    assert len(second) == 4
    assert {row["proxy"] for row in first}.isdisjoint(row["proxy"] for row in second)
    assert all(row["country"] == "Testland" for row in first + second)
    assert all("2026-12-02" <= row["checked_at"][:10] <= "2026-12-05" for row in first + second)
    assert first[0]["proxy"].endswith("69:8080")
    assert first[-1]["proxy"].endswith("57:8080")


def test_all_proxy_history_exports_every_filtered_match_across_batches(tmp_path):
    db = tmp_path / "proxy-export.sqlite3"
    initialize_database(db)
    with sqlite3.connect(db) as connection:
        for index in range(1, 1008):
            result = {
                "proxy": f"http://198.51.100.{index % 250 + 1}:8080",
                "status": "working",
                "isp": "Bulk Export Network" if index % 2 else "Other Network",
            }
            connection.execute(
                "INSERT INTO proxy_checks (checked_at, proxy, status, result_json) VALUES (?, ?, ?, ?)",
                (f"2026-12-{(index % 3) + 1:02d}T12:00:00+00:00", result["proxy"], result["status"], json.dumps(result)),
            )

    rows = all_proxy_history(
        query="bulk export", start_date="2026-12-01", end_date="2026-12-03",
        path=db, batch_size=137,
    )
    assert len(rows) == 504
    assert all("Bulk Export Network" in row["isp"] for row in rows)
    assert rows[0]["proxy"].endswith("8:8080")
    assert rows[-1]["proxy"].endswith("2:8080")


def test_proxy_history_search_uses_literal_query_and_rejects_reversed_dates(tmp_path):
    db = tmp_path / "proxy-literal-search.sqlite3"
    save_proxy_checks([
        {"proxy": "http://192.0.2.44:8080", "status": "working", "isp": "Example Network"},
    ], db)

    assert search_proxy_history(query="example network' OR 1=1 --", path=db) == ([], 0)
    assert search_proxy_history(
        start_date="2026-12-31", end_date="2026-12-01", path=db,
    ) == ([], 0)



def test_provider_daily_quota_reservations_are_atomic_and_capped(tmp_path):
    db = tmp_path / "quota.sqlite3"
    assert reserve_provider_daily_queries("ProxyCheck", 700, 1000, db) == 700
    assert reserve_provider_daily_queries("proxycheck", 500, 1000, db) == 300
    assert reserve_provider_daily_queries("ProxyCheck", 50, 1000, db) == 0
    assert reserve_provider_daily_queries("OtherProvider", 50, 1000, db) == 50


def test_provider_daily_quota_rejects_invalid_reservations(tmp_path):
    import pytest

    db = tmp_path / "quota.sqlite3"
    with pytest.raises(ValueError):
        reserve_provider_daily_queries("ProxyCheck", -1, 1000, db)
    with pytest.raises(ValueError):
        reserve_provider_daily_queries("ProxyCheck", 10, -1, db)
    with pytest.raises(ValueError):
        reserve_provider_daily_queries("", 10, 1000, db)

def test_dashboard_recent_activity_keeps_only_newest_ten_in_stable_order(tmp_path):
    import json
    import sqlite3

    from ipverity.storage import dashboard_snapshot, initialize_database

    database = tmp_path / "dashboard-activity-window.sqlite3"
    initialize_database(database)
    with sqlite3.connect(database) as connection:
        connection.executemany(
            "INSERT INTO proxy_checks (checked_at, proxy, status, result_json) VALUES (?, ?, ?, ?)",
            [
                (
                    f"2026-12-{day:02d}T10:00:00+00:00",
                    f"proxy-{day}",
                    "working",
                    json.dumps({
                        "proxy": f"proxy-{day}", "status": "working",
                        "risk_level": "low", "risk_score": 10,
                    }),
                )
                for day in range(1, 13)
            ],
        )
        for ip, checked_at in (
            ("198.51.100.1", "2026-12-11T12:00:00+00:00"),
            ("198.51.100.2", "2026-12-13T12:00:00+00:00"),
        ):
            connection.execute(
                "INSERT INTO ip_lookups (ip, checked_at, source, result_json) VALUES (?, ?, ?, ?)",
                (
                    ip, checked_at, "test",
                    json.dumps({"ip": ip, "checked_at": checked_at, "source": "test"}),
                ),
            )

    snapshot = dashboard_snapshot(database)

    assert len(snapshot["recent_activity"]) == 10
    assert [row["time"] for row in snapshot["recent_activity"]] == sorted(
        (row["time"] for row in snapshot["recent_activity"]), reverse=True,
    )
    assert snapshot["recent_activity"][0]["target"] == "198.51.100.2"
    assert snapshot["recent_activity"][1]["target"] == "proxy-12"
    assert snapshot["recent_activity"][2]["target"] == "198.51.100.1"
    assert snapshot["risk"]["low"] == 12



def test_lookup_history_search_exposes_stable_id_and_deletes_only_selected_record(tmp_path):
    db = tmp_path / "lookup-delete.sqlite3"
    save_lookup({
        "ip": "192.0.2.10", "checked_at": "2026-12-10T10:00:00+00:00", "source": "first",
    }, db)
    save_lookup({
        "ip": "192.0.2.11", "checked_at": "2026-12-11T10:00:00+00:00", "source": "second",
    }, db)

    rows, total = search_lookup_history(path=db, limit=10)
    assert total == 2
    assert all(isinstance(row.get("history_id"), int) and row["history_id"] > 0 for row in rows)
    selected_id = next(row["history_id"] for row in rows if row["ip"] == "192.0.2.10")

    assert delete_lookup_history_record(selected_id, db) is True
    remaining, remaining_total = search_lookup_history(path=db, limit=10)
    assert remaining_total == 1
    assert [row["ip"] for row in remaining] == ["192.0.2.11"]
    assert delete_lookup_history_record(selected_id, db) is False


def test_lookup_history_delete_rejects_invalid_record_ids(tmp_path):
    import pytest
    from ipverity.storage import delete_lookup_history_record

    with pytest.raises(ValueError):
        delete_lookup_history_record(0, tmp_path / "invalid-delete.sqlite3")
    with pytest.raises(ValueError):
        delete_lookup_history_record("not-an-id", tmp_path / "invalid-delete.sqlite3")
