    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert 'tabs.addTab(self._scroll_page(self._build_lookup_tab()), "IP Lookup")' in source
    worker = source.split("class LookupWorker", 1)[1].split("class IPQualityScoreTestWorker", 1)[0]
    assert '"is_residential_proxy"' in worker
    assert 'result["is_proxy"] = True' in worker
    assert 'result["proxy_type"] = iplogs.get("proxy_type")' in worker
    detector = source.split("def show_proxy_detector_result", 1)[1].split("def _build_history_tab", 1)[0]
    assert "Matched signal" not in detector
    assert "iplogs.com" not in detector


def test_activation_key_is_last_settings_section_and_connect_remove_are_wired():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    settings = source.split("def _build_settings_tab", 1)[1].split("def _provider_credential", 1)[0]
    assert 'QGroupBox("Activation Key")' in settings
    assert 'QPushButton("Connect")' in settings
    assert 'QPushButton("Remove")' in settings
    assert settings.index('QGroupBox("Activation Key")') > settings.index('Cloudflare Infrastructure Monitor')
    assert "self.activation_connect_button.clicked.connect(self.connect_activation_key)" in settings
    assert "self.activation_remove_button.clicked.connect(self.remove_activation_key)" in settings


def test_unlicensed_app_keeps_navigation_news_help_and_activation_reachable():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "def _apply_access_gate(self)" in source
    assert "tabs.setEnabled(True)" in source
    assert "allowed = self._license_active or index in {1, 11} or index == settings_index" in source
    assert "self.activation_key_input.setEnabled(True)" in source
    assert "self.activation_connect_button.setEnabled(True)" in source
    assert "self.support_quick_button.setEnabled(self._license_active)" in source
    assert "Activation required to run this feature." in source
    assert "self._refresh_license_status()" in source


def test_first_run_legal_page_and_help_centre_are_present():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "def _show_first_run_policy(self)" in source
    assert "area.width() * 0.88" in source
    assert "area.height() * 0.88" in source
    assert "Agree & Continue" in source
    assert "def _policy_html(self)" in source
    assert "def _build_help_tab(self)" in source
    assert "def _export_help_pdf(self)" in source
    assert 'tabs.addTab(self.help_page_widget, "Help")' in source


def test_news_full_report_fetches_allowlisted_publisher_text():
    app = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    service = Path("src/ipverity/services/private_service.py").read_text(encoding="utf-8")
    assert "class NewsArticleContentWorker(QThread)" in app
    assert "dialog.start_article_fetch()" in app
    assert 'path === "/v1/news/article"' in worker
    assert "fetchOfficialArticleText(articleUrl, env)" in worker
    assert "def fetch_news_article_content(article_url: str" in service


def test_news_listing_renders_optional_thumbnails_and_full_report_has_fixed_actions():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    listing = source.split("def _render_security_news", 1)[1].split("def _open_news_article", 1)[0]
    worker = source.split("class NewsFeedWorker", 1)[1].split("class FFraudEmailWorker", 1)[0]
    assert "image_data" in listing
    assert "IMAGE UNAVAILABLE" in listing
    assert "base64.b64decode(image_data, validate=True)" in listing
    assert "KeepAspectRatioByExpanding" in listing
    assert 'entry["image_data"] = base64.b64encode(data).decode("ascii")' in worker
    dialog = source.split("class NewsArticleDialog", 1)[1].split("class _DraggableAssistantButton", 1)[0]
    assert "Back to Security News" in dialog
    assert "Open Original Site" in dialog
    assert "Ask AI" in dialog
    assert "original.scaled(" in dialog


def test_custom_report_builder_supports_selected_pdf_and_csv_sections():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "def _collect_custom_report_sections" in source
    assert "all_lookup_history()" in source
    assert "all_proxy_history()" in source
    assert "def export_custom_report" in source
    assert "Build PDF Report" in source
    assert "Export CSV Data" in source


def test_grouped_navigation_retires_daily_proxy_and_help_tabs():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "class HoverMenuButton(QToolButton)" in source
    assert 'add_group_nav("IP Lookup"' in source
    assert 'add_group_nav("Bulk Proxy"' in source
    assert 'add_group_nav("Email Validator"' in source
    assert 'self.main_tabs.tabBar().setTabVisible(5, False)' in source
    assert 'self.main_tabs.tabBar().setTabVisible(11, False)' in source


def test_bulk_email_checker_supports_import_domain_filter_and_copy():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "class BulkEmailCheckWorker(QObject)" in source
    assert "def _build_bulk_email_tab(self)" in source