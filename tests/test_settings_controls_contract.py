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
    assert 'if not self.preferences.get("update_checks_enabled", True):' in source
    assert 'if not self.preferences.get("notifications_enabled", True):' in source
    assert 'if not self.preferences.get("notification_sound_enabled", True):' in source
    assert '"update_checks_enabled": True' in preferences
    assert '"notifications_enabled": True' in preferences
    assert '"notification_sound_enabled": True' in preferences
