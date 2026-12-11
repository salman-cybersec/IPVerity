from pathlib import Path


APP_SOURCE = Path("src/ipverity/app.py").read_text(encoding="utf-8")


def test_application_shell_has_branded_header_footer_and_version():
    build_ui = APP_SOURCE.split("def _build_ui", 1)[1].split(
        "def _build_dashboard_tab", 1
    )[0]
    assert 'header_frame.setObjectName("appHeader")' in build_ui
    assert 'footer.setObjectName("appFooter")' in build_ui
    assert "CypherX Samii Company" in build_ui
    assert "IPVerity {APP_VERSION}" in build_ui
    assert 'footer_meta.setObjectName("footerLabel")' in build_ui
    assert 'app_shell.setObjectName("appShell")' in build_ui
    assert "root_layout.addWidget(app_shell, 1)" in build_ui
    assert "root_layout.addWidget(footer)" in build_ui
    assert "footer_layout.addLayout(utility_row)" in build_ui
    assert build_ui.index("root_layout.addWidget(app_shell, 1)") < build_ui.index("root_layout.addWidget(footer)")
    assert "root_layout.addLayout(utility_row)" not in build_ui
    assert "All rights reserved." in build_ui
    assert "+92 339 3817860" in build_ui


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
    assert "self.lookup_copy_button.setEnabled(False)" in lookup
    error_handler = APP_SOURCE.split("def show_error", 1)[1].split("def ", 1)[0]
    assert "self.lookup_copy_button.setEnabled(bool(self._last_lookup_result))" in error_handler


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
    assert "hard maximum 5,000" in summary
    assert "plan and service limits are checked before starting" in summary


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
    assert "actions_layout = QGridLayout(actions_widget)" in proxy_ui
    assert "index // 3, index % 3" in proxy_ui
    assert 'actions_heading = QLabel("Export & copy results")' in proxy_ui
    assert "layout.addWidget(actions_panel)" in proxy_ui


def test_footer_links_open_dedicated_company_and_policy_pages():
    build_ui = APP_SOURCE.split("def _build_ui", 1)[1].split(
        "def _build_dashboard_tab", 1
    )[0]
    pages = APP_SOURCE.split("def _open_footer_info_page", 1)[1].split(
        "def show_about", 1
    )[0]
    for page in ("About", "Privacy", "Terms", "Contact", "User Guide"):
        assert f'_open_footer_info_page("{page}")' in build_ui
        assert f'"{page}"' in pages
    assert "setMarkdown(privacy_markdown)" in pages
    assert "setMarkdown(terms_markdown)" in pages
    assert "guide_editor.toHtml()" in pages
    assert "cypherXSamii@gmail.com" in pages
    assert "wa.me/923393817860" in pages


def test_latest_ip_lookup_can_copy_a_consolidated_user_facing_summary():
    lookup_ui = APP_SOURCE.split("def _build_lookup_tab", 1)[1].split(
        "def _build_proxy_detector_tab", 1
    )[0]
    copy_method = APP_SOURCE.split("def _copy_latest_lookup_summary", 1)[1].split(
        "def export_ip_lookup_csv_report", 1
    )[0]
    assert 'QPushButton("Copy result")' in lookup_ui
    assert "self.lookup_copy_button.clicked.connect(self._copy_latest_lookup_summary)" in lookup_ui
    assert "self.lookup_copy_button.setEnabled(True)" in APP_SOURCE
    assert "QApplication.clipboard().setText" in copy_method
    assert "IPVerity risk score" in copy_method
    assert "Residential proxy detected" in copy_method
    assert "risk_evidence_notes" in copy_method
    assert "provider payloads" in copy_method
