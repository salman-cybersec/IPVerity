from pathlib import Path


APP_SOURCE = Path("src/ipverity/app.py").read_text(encoding="utf-8")


def test_application_shell_has_branded_header_footer_and_version():
    build_ui = APP_SOURCE.split("def _build_ui", 1)[1].split(
        "def _build_dashboard_tab", 1
    )[0]
    assert 'header_frame.setObjectName("appHeader")' in build_ui
    assert 'footer.setObjectName("appFooter")' in build_ui
    assert "CypherX Samii Company" in build_ui
    assert "Version {APP_VERSION}" in build_ui
    assert 'footer_meta.setObjectName("footerLabel")' in build_ui


def test_navigation_and_utility_links_follow_selected_theme():
    build_ui = APP_SOURCE.split("def _build_ui", 1)[1].split(
        "def _build_dashboard_tab", 1
    )[0]
    apply_theme = APP_SOURCE.split("def apply_theme", 1)[1].split(
        "def ", 1
    )[0]
    assert "self._navigation_buttons: list[QToolButton]" in build_ui
    assert "self._utility_links: list[QPushButton]" in build_ui
    assert 'link.setObjectName("utilityLink")' in build_ui
    assert 'for button in getattr(self, "_navigation_buttons", [])' in apply_theme
    assert 'for link in getattr(self, "_utility_links", [])' in apply_theme
    assert "QPushButton#utilityLink" in apply_theme
    assert "QToolButton:hover" in apply_theme


def test_lookup_form_has_accessible_input_and_public_ip_validation():
    lookup_ui = APP_SOURCE.split("def _build_lookup_tab", 1)[1].split(
        "def _build_proxy_detector_tab", 1
    )[0]
    lookup = APP_SOURCE.split("def start_lookup", 1)[1].split(
        "def ", 1
    )[0]
    assert "setClearButtonEnabled(True)" in lookup_ui
    assert "setAccessibleName" in lookup_ui
    assert "lookup_input_panel" in lookup_ui
    assert "ipaddress.ip_address(address)" in lookup
    assert "parsed_address.is_global" in lookup
    assert "parsed_address.compressed" in lookup
    assert "if not self.lookup_button.isEnabled()" in lookup


def test_bulk_proxy_input_count_is_visible_and_updates_without_starting_checks():
    proxy_ui = APP_SOURCE.split("def _build_proxy_tab", 1)[1].split(
        "def _build_auth_proxy_tab", 1
    )[0]
    summary = APP_SOURCE.split("def _update_proxy_input_summary", 1)[1].split(
        "def start_proxy_check", 1
    )[0]
    assert "self.proxy_input_summary = QLabel" in proxy_ui
    assert "self.proxy_input.textChanged.connect(self._update_proxy_input_summary)" in proxy_ui
    assert "count_proxy_batch_entries(raw)" in summary
    assert "supported maximum is 5,000" in summary
    assert "batch and service limits are checked before starting" in summary


def test_lookup_validation_happens_before_any_background_worker_is_started():
    lookup = APP_SOURCE.split("def start_lookup", 1)[1].split(
        "def ", 1
    )[0]
    assert lookup.index("ipaddress.ip_address(address)") < lookup.index("self._start_thread(")
    assert lookup.index("parsed_address.is_global") < lookup.index("self._start_thread(")


def test_bulk_proxy_export_actions_scroll_instead_of_overflowing_the_run_controls():
    proxy_ui = APP_SOURCE.split("def _build_proxy_tab", 1)[1].split(
        "def _build_auth_proxy_tab", 1
    )[0]
    assert "export_actions = (" in proxy_ui
    assert "controls.removeWidget(action_widget)" in proxy_ui
    assert "actions_scroll.setWidgetResizable(False)" in proxy_ui
    assert "ScrollBarAsNeeded" in proxy_ui
    assert 'actions_heading = QLabel("Export & copy results")' in proxy_ui
    assert "layout.addWidget(actions_panel)" in proxy_ui
