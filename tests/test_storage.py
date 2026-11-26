import json

from ipverity.storage import recent_lookups, save_lookup


def test_lookup_history_is_persisted_locally(tmp_path):
    result = {
        "ip": "8.8.8.8",
        "checked_at": "2026-01-01T00:00:00+00:00",
        "source": "test-provider",
    }
    db = tmp_path / "test.sqlite3"
    save_lookup(result, db)
    assert recent_lookups(path=db) == [result]
