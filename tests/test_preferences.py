from ipverity.preferences import load_preferences, save_preferences, validate_preferences
from ipverity.storage import clear_history, dashboard_snapshot, recent_lookups, recent_proxy_checks, save_lookup, save_proxy_checks


def test_preferences_default_and_round_trip(tmp_path):
    path = tmp_path / "preferences.json"
    assert load_preferences(path) == {"lookup_timeout": 8, "proxy_concurrency": 100, "theme": "Light"}
    saved = save_preferences({"lookup_timeout": 25, "proxy_concurrency": 45, "theme": "Light"}, path)
    assert saved == {"lookup_timeout": 25, "proxy_concurrency": 45, "theme": "Light"}
    assert load_preferences(path) == saved


def test_preferences_are_bounded_and_ignore_unknown_fields():
    assert validate_preferences({
        "lookup_timeout": 999,
        "proxy_concurrency": 0,
        "api_key": "must-not-persist",
    }) == {"lookup_timeout": 60, "proxy_concurrency": 1, "theme": "Light"}


def test_proxy_concurrency_can_use_full_checker_limit():
    assert validate_preferences({"proxy_concurrency": 250})["proxy_concurrency"] == 250
    assert validate_preferences({"proxy_concurrency": 999})["proxy_concurrency"] == 250


def test_corrupt_preferences_fall_back_to_defaults(tmp_path):
    path = tmp_path / "preferences.json"
    path.write_text("{broken", encoding="utf-8")
    assert load_preferences(path) == {"lookup_timeout": 8, "proxy_concurrency": 100, "theme": "Light"}


def test_clear_history_preserves_empty_dashboard(tmp_path):
    db = tmp_path / "history.sqlite3"
    save_lookup({"ip": "8.8.8.8", "checked_at": "2026-01-01T00:00:00Z", "source": "test"}, db)
    save_proxy_checks([{"proxy": "http://192.0.2.1:8080", "status": "working"}], db)
    clear_history(db)
    assert recent_lookups(path=db) == []
    assert recent_proxy_checks(path=db) == []
    assert dashboard_snapshot(db)["proxy_checks"] == 0
