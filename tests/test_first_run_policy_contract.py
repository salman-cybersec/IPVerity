from pathlib import Path


def _method(source: str, name: str, next_name: str) -> str:
    return source.split(f"def {name}(", 1)[1].split(
        f"def {next_name}(", 1
    )[0]


def test_first_launch_does_not_start_online_services_before_consent():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    constructor = source.split("class MainWindow", 1)[1].split(
        "def _policy_is_accepted", 1
    )[0]
    assert "self._build_ui()" in constructor
    assert "if self._policy_is_accepted():" in constructor
    assert "self._start_policy_services()" in constructor
    assert "self._refresh_license_status()" not in constructor
    assert "self.start_news_refresh()" not in constructor
    assert "self._schedule_daily_license_check()" not in constructor


def test_policy_services_start_once_only_after_current_consent():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    services = _method(source, "_start_policy_services", "_check_for_updates")
    assert "not self._policy_is_accepted()" in services
    assert '"_policy_services_started"' in services
    assert "self._refresh_license_status()" in services
    assert "self._update_check_timer.start()" in services
    assert "self._support_email_retry_timer.start()" in services
    assert "self._news_timer.start()" in services
    assert "self.start_news_refresh()" in services


def test_policy_acceptance_is_required_for_protected_controls():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    gate = _method(source, "_apply_access_gate", "_handle_main_tab_changed")
    assert "policy_accepted = self._policy_is_accepted()" in gate
    assert "allowed = index == 11 or (" in gate
    assert "policy_accepted" in gate
    assert "self.activation_key_input.setEnabled(policy_accepted)" in gate
    assert "policy_accepted and self._license_active" in gate


def test_declining_policy_keeps_protected_features_locked():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    dialog = _method(source, "_show_first_run_policy", "accept_first_run_policy")
    rejected = dialog.split("else:", 1)[1]
    assert "self._apply_access_gate()" in rejected
    assert "self.main_tabs.setCurrentIndex(11)" in rejected
    assert "Online services and protected features remain unavailable." in rejected


def test_accepting_policy_persists_version_before_starting_online_services():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    dialog = _method(source, "_show_first_run_policy", "accept_first_run_policy")
    save = dialog.index('self.preferences["policy_accepted_version"]')
    persist = dialog.index("self.preferences = save_preferences(self.preferences)")
    start = dialog.index("self._start_policy_services()")
    assert save < persist < start


def test_all_automatic_outbound_services_require_current_policy_acceptance():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    guarded = (
        "_check_for_updates",
        "_schedule_daily_license_check",
        "_run_daily_license_check",
        "_refresh_license_status",
        "_deliver_pending_support_emails",
        "start_news_refresh",
        "_start_online_support_request",
        "connect_activation_key",
    )
    for name in guarded:
        body = source.split(f"def {name}(", 1)[1].split("\n    def ", 1)[0]
        assert "not self._policy_is_accepted()" in body, name


def test_privacy_notice_describes_local_and_external_data_flows():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    policy = _method(source, "_policy_html", "_show_first_run_policy")
    for detail in (
        "stored locally",
        "submitted IP addresses",
        "proxy endpoints",
        "Email validation",
        "Cloudflare Workers AI",
        "device fingerprint",
        "authorized purposes",
    ):
        assert detail in policy
    assert "Privacy or Terms links beneath the main header" in source
