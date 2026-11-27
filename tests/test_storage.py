import json
import sqlite3

from ipverity.storage import recent_lookups, recent_proxy_checks, save_lookup, save_proxy_checks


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
        "risk_reasons": ["test reason"],
        "username": "user",
        "password": "super-secret",
        "raw_proxy_url": "http://user:super-secret@192.0.2.10:8080",
    }]

    assert save_proxy_checks(results, db) == 1
    saved = recent_proxy_checks(path=db)
    assert len(saved) == 1
    assert saved[0]["proxy"] == "http://user:****@192.0.2.10:8080"
    assert saved[0]["exit_ip"] == "8.8.8.8"
    assert "username" not in saved[0]
    assert "password" not in saved[0]
    assert "raw_proxy_url" not in saved[0]

    with sqlite3.connect(db) as connection:
        raw_database = " ".join(row[0] for row in connection.execute(
            "SELECT result_json FROM proxy_checks"
        ))
    assert "super-secret" not in raw_database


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
    assert snapshot["ip_lookups"] == 2
    assert snapshot["proxy_checks"] == 2
    assert snapshot["working"] == 1
    assert snapshot["failed"] == 1
    assert len(snapshot["recent_activity"]) == 2
    assert {item["type"] for item in snapshot["recent_activity"]} == {"IP lookup", "Proxy check"}
