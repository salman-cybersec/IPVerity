from ipverity.preferences import load_preferences, save_preferences, validate_preferences
from ipverity.storage import clear_history, dashboard_snapshot, recent_lookups, recent_proxy_checks, save_lookup, save_proxy_checks


def test_preferences_default_and_round_trip(tmp_path):
    path = tmp_path / "preferences.json"
    assert load_preferences(path) == {"lookup_timeout": 8, "proxy_concurrency": 150, "theme": "Light", "private_service_url": "", "support_email_consent": False, "custom_provider_name": "", "custom_provider_url": "", "custom_provider_auth": "Bearer", "policy_accepted_version": "", "update_checks_enabled": True, "notifications_enabled": True, "notification_sound_enabled": True}
    saved = save_preferences({"lookup_timeout": 25, "proxy_concurrency": 45, "theme": "Light", "private_service_url": "", "support_email_consent": False, "custom_provider_name": "", "custom_provider_url": "", "custom_provider_auth": "Bearer"}, path)
    assert saved == {"lookup_timeout": 25, "proxy_concurrency": 45, "theme": "Light", "private_service_url": "", "support_email_consent": False, "custom_provider_name": "", "custom_provider_url": "", "custom_provider_auth": "Bearer", "policy_accepted_version": "", "update_checks_enabled": True, "notifications_enabled": True, "notification_sound_enabled": True}
    assert load_preferences(path) == saved


def test_preferences_are_bounded_and_ignore_unknown_fields():
    assert validate_preferences({
        "lookup_timeout": 999,
        "proxy_concurrency": 0,
        "api_key": "must-not-persist",
    }) == {"lookup_timeout": 60, "proxy_concurrency": 1, "theme": "Light", "private_service_url": "", "support_email_consent": False, "custom_provider_name": "", "custom_provider_url": "", "custom_provider_auth": "Bearer", "policy_accepted_version": "", "update_checks_enabled": True, "notifications_enabled": True, "notification_sound_enabled": True}


def test_proxy_concurrency_can_use_full_checker_limit():
    assert validate_preferences({"proxy_concurrency": 250})["proxy_concurrency"] == 250
    assert validate_preferences({"proxy_concurrency": 999})["proxy_concurrency"] == 250


def test_corrupt_preferences_fall_back_to_defaults(tmp_path):
    path = tmp_path / "preferences.json"
    path.write_text("{broken", encoding="utf-8")
    assert load_preferences(path) == {"lookup_timeout": 8, "proxy_concurrency": 150, "theme": "Light", "private_service_url": "", "support_email_consent": False, "custom_provider_name": "", "custom_provider_url": "", "custom_provider_auth": "Bearer", "policy_accepted_version": "", "update_checks_enabled": True, "notifications_enabled": True, "notification_sound_enabled": True}


def test_clear_history_preserves_empty_dashboard(tmp_path):
    db = tmp_path / "history.sqlite3"
    save_lookup({"ip": "8.8.8.8", "checked_at": "2026-01-01T00:00:00Z", "source": "test"}, db)
    save_proxy_checks([{"proxy": "http://192.0.2.1:8080", "status": "working"}], db)
    clear_history(db)
    assert recent_lookups(path=db) == []
    assert recent_proxy_checks(path=db) == []
    assert dashboard_snapshot(db)["proxy_checks"] == 0



def test_private_service_url_is_persisted_but_not_secret_data(tmp_path):
    path = tmp_path / "preferences.json"
    saved = save_preferences({
        "private_service_url": "https://service.example.com/",
        "api_key": "must-not-persist",
    }, path)
    assert saved["private_service_url"] == "https://service.example.com"
    assert "api_key" not in path.read_text(encoding="utf-8")
    assert load_preferences(path)["private_service_url"] == "https://service.example.com"


def test_support_email_consent_is_persisted_and_defaults_off(tmp_path):
    path = tmp_path / "preferences.json"
    assert load_preferences(path)["support_email_consent"] is False
    saved = save_preferences({"support_email_consent": True}, path)
    assert saved["support_email_consent"] is True
    assert load_preferences(path)["support_email_consent"] is True


def test_custom_provider_metadata_persists_without_any_api_secret(tmp_path):
    path = tmp_path / "preferences.json"
    saved = save_preferences({
        "custom_provider_name": "Threat API",
        "custom_provider_url": "https://api.example.test/health",
        "custom_provider_auth": "x-api-key",
        "custom_api_key": "must-not-persist",
    }, path)
    assert saved["custom_provider_name"] == "Threat API"
    assert saved["custom_provider_url"] == "https://api.example.test/health"
    assert saved["custom_provider_auth"] == "x-api-key"
    assert "must-not-persist" not in path.read_text(encoding="utf-8")


def test_policy_acceptance_version_survives_preference_round_trip(tmp_path):
    path = tmp_path / "preferences.json"
    saved = save_preferences({"policy_accepted_version": "2026-12-09-policy-v1"}, path)
    assert saved["policy_accepted_version"] == "2026-12-09-policy-v1"
    assert load_preferences(path)["policy_accepted_version"] == "2026-12-09-policy-v1"


def test_policy_acceptance_version_is_bounded_and_unknown_fields_stay_private():
    safe = validate_preferences({
        "policy_accepted_version": "x" * 200,
        "activation_key": "must-not-persist",
    })
    assert safe["policy_accepted_version"] == "x" * 80
    assert "activation_key" not in safe


def test_update_and_notification_preferences_default_enabled_and_round_trip(tmp_path):
    from ipverity.preferences import load_preferences, save_preferences

    path = tmp_path / "preferences.json"
    saved = save_preferences({
        "update_checks_enabled": False,
        "notifications_enabled": False,
        "notification_sound_enabled": False,
    }, path)
    assert saved["update_checks_enabled"] is False
    assert saved["notifications_enabled"] is False
    assert saved["notification_sound_enabled"] is False
    loaded = load_preferences(path)
    assert loaded["update_checks_enabled"] is False
    assert loaded["notifications_enabled"] is False
    assert loaded["notification_sound_enabled"] is False


def test_update_and_notification_preferences_default_to_enabled():
    from ipverity.preferences import validate_preferences

    value = validate_preferences({})
    assert value["update_checks_enabled"] is True
    assert value["notifications_enabled"] is True
    assert value["notification_sound_enabled"] is True
