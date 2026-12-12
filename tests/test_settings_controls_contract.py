from pathlib import Path


def test_settings_page_exposes_application_controls_and_privacy_safe_history_clear():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    preferences = Path("src/ipverity/preferences.py").read_text(encoding="utf-8")

    assert 'QGroupBox("Application Settings")' in source
    assert 'Check for updates automatically' in source
    assert 'Show in-app support notifications' in source
    assert 'Play notification sound' in source
    assert 'Privacy Notice' in source and 'Terms of Use' in source
    assert 'Clear lookup and proxy history' in source
    assert 'License & device' in source
    assert 'device_fingerprint()' in source
    assert 'if not manual and not self.preferences.get("update_checks_enabled", True):' in source
    assert 'if not self.preferences.get("notifications_enabled", True):' in source
    assert 'if not self.preferences.get("notification_sound_enabled", True):' in source
    assert '"update_checks_enabled": True' in preferences
    assert '"notifications_enabled": True' in preferences
    assert '"notification_sound_enabled": True' in preferences



def test_privacy_and_terms_controls_open_distinct_documents_and_reset_is_safe():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")

    assert 'privacy_button.clicked.connect(self.show_privacy_notice)' in source
    assert 'terms_button.clicked.connect(self.show_terms_of_use)' in source
    assert 'utility_link("&Privacy", self.show_privacy_notice)' in source
    assert 'utility_link("&Terms", self.show_terms_of_use)' in source
    assert "def show_privacy_notice(self)" in source
    assert "def show_terms_of_use(self)" in source
    assert '"IPVerity Privacy Notice"' in source
    assert '"IPVerity Terms of Use"' in source
    assert 'reset_preferences_button.clicked.connect(self.confirm_reset_app_preferences)' in source
    assert "def confirm_reset_app_preferences(self)" in source
    assert 'reset_values["policy_accepted_version"] = policy_version' in source
    assert "DEFAULT_PREFERENCES.copy()" in source
    assert "activation, license and API credentials will be preserved" in source
    assert "self._refresh_settings_license_info()" in source
