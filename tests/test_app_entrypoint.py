import ast
from pathlib import Path


def test_desktop_entry_point_is_declared():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    module = ast.parse(source)
    functions = {node.name for node in module.body if isinstance(node, ast.FunctionDef)}
    assert "main" in functions


def test_application_metadata_and_about_dialog_are_available():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert 'setApplicationName("IPVerity")' in source
    assert "from ipverity.build_config import APP_VERSION" in source
    assert 'setOrganizationName("CypherX Samii Company")' in source
    assert 'setApplicationVersion(APP_VERSION)' in source
    assert 'utility_link("&About", self.show_about)' in source
    assert 'utility_link("&User Guide", self._show_user_guide_dialog)' in source
    assert "def show_about(self)" in source
    assert "Lookup history and preferences are stored locally" in source


def test_window_has_original_brand_icon():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "def _create_window_icon()" in source
    assert "self.setWindowIcon(_create_window_icon())" in source



def test_ip_lookup_result_sections_use_readable_two_column_tables():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    renderer = source.split("def _add_result_section", 1)[1].split("def show_result", 1)[0]
    assert 'QTableWidget(len(rows), 2)' in renderer
    assert '["INTELLIGENCE FIELD", "OBSERVED VALUE"]' in renderer
    assert "QHeaderView.ResizeMode.Stretch" in renderer
    assert '"Detected" if value else "Not detected"' in renderer
    assert "table.setWordWrap(True)" in renderer


def test_lookup_result_includes_community_reputation_evidence_and_report_samples():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "def _add_community_reputation_evidence" in source
    evidence = source.split("def _add_community_reputation_evidence", 1)[1].split("def show_result", 1)[0]
    assert '"Abuse confidence score"' in evidence
    assert '"Community report count"' in evidence
    assert '"INDIVIDUAL COMMUNITY REPORT SAMPLES"' in evidence
    assert '"REPORTER COUNTRY"' in evidence
    assert "Reporter identifiers are intentionally excluded." in evidence
    assert "user-submitted allegations" in evidence
    assert "ABUSE_CATEGORIES.get" in evidence
    assert 'self._add_community_reputation_evidence(reputation)' in source


def test_lookup_history_filter_search_and_inclusive_date_range():
    from ipverity.app import filter_lookup_history

    rows = [
        {"ip": "8.8.8.8", "isp": "Google", "checked_at": "2026-11-01T10:00:00Z"},
        {"ip": "1.1.1.1", "isp": "Cloudflare", "checked_at": "2026-11-15T10:00:00Z"},
        {"ip": "9.9.9.9", "isp": "Quad9", "checked_at": "2026-11-30T10:00:00Z"},
    ]

    result = filter_lookup_history(rows, "cloudflare", "2026-11-01", "2026-11-30")
    assert [item["ip"] for item in result] == ["1.1.1.1"]


def test_lookup_history_filter_rejects_reversed_dates_and_excludes_missing_dates():
    from ipverity.app import filter_lookup_history

    rows = [
        {"ip": "8.8.8.8", "checked_at": "2026-11-10T10:00:00Z"},
        {"ip": "1.1.1.1"},
    ]

    assert filter_lookup_history(rows, start_date="2026-11-20", end_date="2026-11-01") == []
    assert filter_lookup_history(rows, start_date="2026-11-01", end_date="2026-11-20") == [rows[0]]


def test_dashboard_is_first_workspace_and_home_and_proxy_analytics_are_separate():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert 'tabs.addTab(self._scroll_page(self._build_dashboard_tab()), "Dashboard")' in source
    assert source.index('tabs.addTab(self._scroll_page(self._build_dashboard_tab()), "Dashboard")') < source.index('tabs.addTab(self._scroll_page(self._build_lookup_tab()), "IP Lookup")')
    assert "self.refresh_dashboard()" in source
    assert 'tabs.addTab(self._scroll_page(self._build_lookup_tab()), "IP Lookup")' in source
    assert 'tabs.addTab(self._scroll_page(self._build_history_tab()), "Previous Lookups")' in source
    assert 'tabs.addTab(self._scroll_page(self._build_proxy_quality_tab()), "Daily Proxy Connectivity & Exit-IP Risk")' in source
    assert 'tabs.addTab(self._scroll_page(self._build_network_analysis_tab()), "Country / ASN / Network")' in source
    assert 'tabs.addTab(self._scroll_page(self._build_reports_tab()), "Reports")' in source
    assert 'tabs.addTab(self._build_lookup_tab(), "IP Lookup")' not in source
    home = source.split("def _build_lookup_tab", 1)[1].split("def _build_history_tab", 1)[0]
    assert "self.ip_input = QLineEdit()" in home
    assert "self.lookup_button = QPushButton" in home
    assert "Export lookup CSV" not in home
    assert "Export lookup PDF" not in home


def test_daily_proxy_analytics_includes_percentages_and_custom_trend_chart():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "class ProxyQualityTrendWidget(QWidget)" in source
    assert "self.quality_trend = ProxyQualityTrendWidget()" in source
    assert "self.quality_trend.set_rows(daily)" in source
    assert '"Working %", "Failed %", "Unknown %"' in source
    assert 'f"{item[\'risk_elevated_percent\']:.1f}%"' in source


def test_network_analytics_offers_independent_country_asn_and_isp_rankings():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    network_tab = source.split("def _build_network_analysis_tab", 1)[1].split("def _build_reports_tab", 1)[0]
    assert 'addItem("Country ranking", "country")' in network_tab
    assert 'addItem("ASN ranking", "asn")' in network_tab
    assert 'addItem("Network / ISP ranking", "provider")' in network_tab
    refresh = source.split("def refresh_proxy_analytics", 1)[1].split("def export_proxy_quality_analytics", 1)[0]
    assert 'network["countries"]' in refresh
    assert 'network["asns"]' in refresh
    assert 'network["providers"]' in refresh


def test_network_analytics_compares_working_failed_ratios_and_sample_size():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    network_tab = source.split("def _build_network_analysis_tab", 1)[1].split("def _build_reports_tab", 1)[0]
    assert 'QTableWidget(0, 14)' in network_tab
    assert '"Working Ratio", "Failed Ratio", "Sample Note"' in network_tab
    refresh = source.split("def refresh_proxy_analytics", 1)[1].split("def export_proxy_quality_analytics", 1)[0]
    assert "item['failed_percent']" in refresh
    assert 'Small sample (<5)' in refresh
    assert "Best observed group (5+ checks)" in refresh


def test_daily_proxy_analytics_exposes_csv_export_action():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert 'QPushButton("Export analytics CSV")' in source
    assert "def export_proxy_quality_analytics(self)" in source
    worker = source.split("class _ReportExportWorker", 1)[1].split("class _ProxyAnalyticsWorker", 1)[0]
    assert "export_proxy_quality_analytics_csv(report, self.path)" in worker


def test_daily_proxy_analytics_exposes_pdf_export_action():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert 'QPushButton("Export analytics PDF")' in source
    assert "def export_proxy_quality_analytics_pdf(self)" in source
    worker = source.split("class _ReportExportWorker", 1)[1].split("class _ProxyAnalyticsWorker", 1)[0]
    assert "export_proxy_quality_analytics_pdf(report, self.path, period=period)" in worker



def test_all_workspaces_use_full_page_scroll_areas_and_dark_soc_theme():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "def _scroll_page(self, page: QWidget) -> QScrollArea" in source
    assert "area.setWidgetResizable(True)" in source
    assert "QScrollBar:vertical" in source
    assert "#0b1220" in source
    assert "#00c7f4" in source


def test_ip_lookup_renders_full_intelligence_and_abuse_report_evidence():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert '"IP QUALITY OVERVIEW"' in source
    assert '"GEOLOCATION"' in source
    assert '"ISP, COMPANY & ASN"' in source
    assert '"PRIVACY & ANONYMIZATION DETECTION"' in source
    assert "self.abuse_reports_table = QTableWidget(0, 5)" not in source
    assert "reporter_id" not in source
    assert '"Checks completed": result.get("provider_count")' in source
    assert '"Evidence consistency": result.get("comparison_status")' in source
    assert '"Coverage summary": result.get("provider_field_coverage_summary")' in source
    assert "self.result_layout.takeAt(0)" in source


def test_bulk_proxy_checker_and_authenticated_proxy_extractor_are_separate():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    bulk = source.split("def _build_proxy_tab", 1)[1].split("def _build_auth_proxy_tab", 1)[0]
    auth = source.split("def _build_auth_proxy_tab", 1)[1].split("@staticmethod", 1)[0]
    assert 'tabs.addTab(self._scroll_page(self._build_auth_proxy_tab()), "Auth Proxy Extractor")' in source
    assert "self.proxy_input = QTextEdit()" in bulk
    assert "Authenticated proxy entry" not in bulk
    assert "self.auth_proxy_host = QLineEdit()" in auth
    assert "self.auth_proxy_username = QLineEdit()" in auth
    assert "self.auth_proxy_password = QLineEdit()" in auth
    assert "self.auth_proxy_input = QTextEdit()" in auth
    assert "self.auth_proxy_table = QTableWidget(0, 8)" in auth
    assert "self.auth_proxy_protocol_filter" in auth
    assert "self.auth_proxy_country_filter" in auth
    assert "self.auth_proxy_max_risk" in auth
    assert 'QPushButton("Export CSV")' in auth
    assert 'QPushButton("Export PDF")' in auth
    assert "def export_auth_proxy_csv(self)" in source
    assert "def export_auth_proxy_pdf(self)" in source
    assert "def start_auth_proxy_check(self)" in source
    start_method = source.split("def start_auth_proxy_check", 1)[1].split("def update_auth_proxy_progress", 1)[0]
    assert "self._auth_proxy_results = []" in start_method
    assert "self.auth_proxy_table.setRowCount(0)" in start_method
    assert "self.auth_proxy_export.setEnabled(False)" in start_method
    assert "self.auth_proxy_pdf.setEnabled(False)" in start_method
    assert "def apply_auth_proxy_filters(self)" in source
    add_method = source.split("def add_authenticated_proxy", 1)[1].split("def start_proxy_check", 1)[0]
    assert "self.auth_proxy_input.setPlainText" in add_method
    assert "self.proxy_input.setPlainText" not in add_method
    assert "Any protocol" in source
    assert "Any IP version" in source
    assert "Any country" in source
    assert "Any format" in source


def test_help_contact_remains_available_outside_api_integrations_settings():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "cypherxsamii@gmail.com" in source
    settings = source.split("def _build_settings_tab", 1)[1].split("def _provider_credential", 1)[0]
    assert "Application settings" not in settings
    assert "FFraud" not in settings


def test_provider_favicons_load_only_when_settings_is_opened():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    navigation = source.split("def _handle_main_tab_changed", 1)[1].split(
        "def _show_license_navigation_notice", 1
    )[0]
    dispatch = source.split("def _dispatch_queued_navigation_change", 1)[1].split(
        "def _show_license_navigation_notice", 1
    )[0]
    assert "self.main_tabs.currentChanged.connect(self._handle_main_tab_changed)" in source
    assert "self._queue_navigation_change(index)" in navigation
    assert "self._maybe_load_provider_logos(index)" in dispatch
    loader = source.split("def _maybe_load_provider_logos", 1)[1].split("def _apply_provider_logos", 1)[0]
    assert "if page_index != 12" in loader
    assert "self._provider_logo_worker.start()" in loader


def test_settings_page_is_a_guided_15_provider_api_integration_grid():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    from ipverity.provider_settings import PROVIDER_ORDER
    assert len(PROVIDER_ORDER) == 15
    assert "QGridLayout" in source
    assert "Validate & Connect" in source
    assert "Change API Key" in source
    assert "Disconnect" in source
    assert "Other API" in source





def test_cancelled_proxy_results_are_quality_ranked_after_resume_merge():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    handler = source.split("def show_proxy_cancelled_with_results", 1)[1].split(
        "def show_proxy_error", 1
    )[0]
    merge = handler.index("self._proxy_results = [*self._proxy_resume_base_results, *self._proxy_results]")
    ranking = handler.index("self._proxy_results = rank_proxy_results(self._proxy_results)")
    assert ranking > merge

def test_proxy_resume_error_restores_snapshot_without_duplicate_live_results():
    from ipverity.app import restore_proxy_resume_snapshot

    original = [{"proxy": "http://first.example:8080", "status": "working"}]
    live_partial = [*original, {"proxy": "http://second.example:8080", "status": "failed"}]
    pending = ["http://second.example:8080", "http://third.example:8080"]

    restored, retry = restore_proxy_resume_snapshot(
        live_partial, original, pending,
    )

    assert restored == original
    assert restored is not original
    assert retry == pending
    assert live_partial != restored


def test_proxy_initial_run_error_keeps_available_live_results():
    from ipverity.app import restore_proxy_resume_snapshot

    current = [{"proxy": "http://first.example:8080", "status": "working"}]
    restored, pending = restore_proxy_resume_snapshot(current, [], [])

    assert restored is current
    assert pending == []


def test_proxy_batch_worker_cancel_before_parse_preserves_all_pending_endpoints(monkeypatch):
    import ipverity.app as app

    endpoints = ["http://one.example:8080", "http://two.example:8080"]
    parse_errors = [(3, "invalid proxy")]
    monkeypatch.setattr(
        app, "parse_proxy_batch_detailed",
        lambda raw, **kwargs: (endpoints, parse_errors, 0),
    )
    monkeypatch.setattr(app, "filter_proxy_endpoints", lambda values, **kwargs: values)

    worker = app.ProxyBatchWorker("input", 2)
    worker.cancel()
    cancelled = []
    worker.cancelled_with_results.connect(
        lambda results, errors, pending: cancelled.append((results, errors, pending))
    )
    worker.run()

    assert cancelled == [([], parse_errors, endpoints)]

def test_proxy_batch_worker_preserves_multiple_input_lines(monkeypatch):
    import ipverity.app as app

    captured = {}

    def fake_parse(text, **kwargs):
        captured["text"] = text
        return [], []

    async def fake_check(endpoints, **kwargs):
        return []

    monkeypatch.setattr(app, "parse_proxy_batch_detailed", lambda text, **kwargs: (*fake_parse(text, **kwargs), 0))
    monkeypatch.setattr(app, "check_proxy_batch", fake_check)
    monkeypatch.setattr(app, "enrich_proxy_results", lambda results, **kwargs: results)

    worker = app.ProxyBatchWorker("192.0.2.10:8080\n192.0.2.11:8080", 2)
    completed = []
    worker.finished.connect(lambda results, errors: completed.append((results, errors)))
    worker.run()

    assert captured["text"] == "192.0.2.10:8080\n192.0.2.11:8080"
    assert completed == [([], [])]

def test_proxy_batch_worker_checks_imported_entries_instead_of_dropping_them(monkeypatch):
    import ipverity.app as app

    parse_errors = [(2, "Invalid proxy entry")]
    endpoint = object()
    checked_batches = []
    monkeypatch.setattr(
        app,
        "parse_proxy_batch_detailed",
        lambda text, **kwargs: ([endpoint], parse_errors, 0),
    )
    monkeypatch.setattr(
        app,
        "filter_proxy_endpoints",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("Import filters must not remove entries before checking")
        ),
    )

    async def fake_check_proxy_batch(endpoints, **kwargs):
        checked_batches.append(list(endpoints))
        return [{
            "proxy": "192.0.2.10:8080",
            "status": "failed",
            "error_code": "timeout",
        }]

    monkeypatch.setattr(app, "check_proxy_batch", fake_check_proxy_batch)

    worker = app.ProxyBatchWorker(
        "invalid\n192.0.2.10:8080", 2, enrich_exit_ips=False,
    )
    completed = []
    worker.finished.connect(lambda results, errors: completed.append((results, errors)))
    worker.run()

    assert checked_batches == [[endpoint]]
    assert len(completed) == 1
    results, errors = completed[0]
    assert errors == parse_errors
    assert [item["status"] for item in results] == ["failed", "failed"]
    assert results[0]["proxy"] == "192.0.2.10:8080"
    assert results[1]["proxy"] == "Invalid input (line 2)"

def test_ip_lookup_renders_provider_coverage_and_field_comparison_tables():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    renderer = source.split("def _add_provider_comparison", 1)[1].split("def show_result", 1)[0]
    assert 'QGroupBox("IPVERITY EVIDENCE VERIFICATION")' in renderer
    assert '["CHECK GROUP", "FIELDS AVAILABLE", "COVERAGE"]' in renderer
    assert '["FIELD", "CHECK A", "CHECK B", "COMPARISON"]' in renderer
    assert '"Values differ"' in renderer
    assert '"Partial data"' in renderer
    assert '"Not available"' in renderer
    assert "missing values are not treated as negative findings" in renderer
    assert '"IPVERITY EVIDENCE COVERAGE"' in source
    assert '"Checks completed": result.get("provider_count")' in source


def test_provider_comparison_does_not_expose_raw_provider_names_in_ui():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    renderer = source.split("def _add_provider_comparison", 1)[1].split("def show_result", 1)[0]
    assert 'label = f"Check {\'A\' if row == 0 else \'B\'}"' in renderer
    assert '"ipwho.is"' not in renderer
    assert '"ipapi.co"' not in renderer

def test_ip_lookup_renders_visual_risk_scorecard_with_severity_and_evidence():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    renderer = source.split("def _add_risk_scorecard", 1)[1].split("def show_result", 1)[0]
    assert 'QGroupBox("IPVERITY RISK SCORECARD")' in renderer
    assert 'QProgressBar()' in renderer
    assert '"no indicators": "No weighted risk indicators detected — not a fraud-score verdict"' in renderer
    assert '"good": "Low observed risk indicators"' in renderer
    assert '"normal": "Review the available evidence"' in renderer
    assert '"critical": "Elevated risk indicators detected"' in renderer
    assert '"ASSESSMENT FINDINGS"' in renderer
    assert '"Evidence limitations: "' in renderer
    assert "0 <= score <= 100" in renderer
    assert "self._add_risk_scorecard(result)" in source


def test_risk_scorecard_does_not_treat_invalid_score_as_a_real_score():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    renderer = source.split("def _add_risk_scorecard", 1)[1].split("def show_result", 1)[0]
    assert 'result.get("risk_assessment_status") == "rated"' in renderer
    assert 'valid_score = (' in renderer
    assert 'score_label = QLabel(f"{score}/100" if valid_score else "Not scored")' in renderer
    assert 'progress.setValue(score if valid_score else 0)' in renderer



def test_risk_scorecard_renders_factor_contribution_table_and_cap_note():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    renderer = source.split("def _add_risk_scorecard", 1)[1].split("def show_result", 1)[0]
    assert '"RISK FACTOR CONTRIBUTIONS"' in renderer
    assert '["RISK FACTOR", "WEIGHTED POINTS", "OBSERVED EVIDENCE"]' in renderer
    assert 'result.get("risk_contributions")' in renderer
    assert 'result.get("risk_uncapped_points")' in renderer
    assert "Missing or unavailable checks do not count as clean evidence." in renderer


def test_risk_scorecard_does_not_display_untrusted_contribution_points():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    renderer = source.split("def _add_risk_scorecard", 1)[1].split("def show_result", 1)[0]
    assert 'isinstance(points, int) and not isinstance(points, bool) and points > 0' in renderer
    assert '"Not quantified"' in renderer


def test_ip_risk_trend_compares_earliest_and_latest_valid_scores_per_ip():
    from ipverity.app import summarize_ip_risk_trends

    rows = [
        {"ip": "8.8.8.8", "checked_at": "2026-11-28T12:00:00+00:00", "risk_score": 72, "risk_level": "High"},
        {"ip": "1.1.1.1", "checked_at": "2026-11-28T11:00:00+00:00", "risk_score": 20, "risk_level": "Low"},
        {"ip": "8.8.8.8", "checked_at": "2026-11-20T12:00:00+00:00", "risk_score": 30, "risk_level": "Low"},
        {"ip": "8.8.8.8", "checked_at": "2026-11-24T12:00:00+00:00", "risk_score": 50, "risk_level": "Medium"},
        {"ip": "1.1.1.1", "checked_at": "2026-11-20T11:00:00+00:00", "risk_score": 20, "risk_level": "Low"},
    ]

    trends = summarize_ip_risk_trends(rows)
    assert len(trends) == 2
    google = next(item for item in trends if item["ip"] == "8.8.8.8")
    assert google["first_score"] == 30
    assert google["latest_score"] == 72
    assert google["change"] == 42
    assert google["direction"] == "Increased"
    assert google["samples"] == 3
    unchanged = next(item for item in trends if item["ip"] == "1.1.1.1")
    assert unchanged["change"] == 0
    assert unchanged["direction"] == "Unchanged"


def test_ip_risk_trend_excludes_single_sample_and_invalid_scores():
    from ipverity.app import summarize_ip_risk_trends

    rows = [
        {"ip": "8.8.8.8", "checked_at": "2026-11-28T12:00:00Z", "risk_score": 40},
        {"ip": "8.8.8.8", "checked_at": "2026-11-27T12:00:00Z", "risk_score": True},
        {"ip": "1.1.1.1", "checked_at": "2026-11-28T12:00:00Z", "risk_score": 120},
        {"ip": "9.9.9.9", "checked_at": "2026-11-28T12:00:00Z", "risk_score": 10},
    ]
    assert summarize_ip_risk_trends(rows) == []


def test_previous_lookups_workspace_renders_per_ip_risk_trend_table():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    history = source.split("def _build_history_tab", 1)[1].split("def _build_proxy_tab", 1)[0]
    worker = source.split("class _HistoryRefreshWorker", 1)[1].split("class _ProxyAnalyticsWorker", 1)[0]
    assert "def summarize_ip_risk_trends" in source
    assert '"IP RISK SCORE HISTORY & TREND"' in history
    assert "self.lookup_risk_trend_table = QTableWidget(0, 8)" in history
    assert "summarize_ip_risk_trends(recent_lookups(500))" in worker
    assert '"Earlier score"' in history
    assert '"Latest score"' in history
    assert '"Direction"' in history


def test_dashboard_ip_risk_summary_uses_only_valid_scores_and_daily_averages():
    from ipverity.app import summarize_dashboard_ip_risk

    rows = [
        {"ip": "8.8.8.8", "checked_at": "2026-11-27T10:00:00+00:00", "risk_score": 10, "risk_level": "Low"},
        {"ip": "1.1.1.1", "checked_at": "2026-11-27T11:00:00+00:00", "risk_score": 30, "risk_level": "Guarded"},
        {"ip": "8.8.4.4", "checked_at": "2026-11-28T10:00:00+00:00", "risk_score": 85, "risk_level": "Critical"},
        {"ip": "invalid", "checked_at": "2026-11-28T11:00:00+00:00", "risk_score": True, "risk_level": "Critical"},
        {"ip": "invalid", "checked_at": "not-a-date", "risk_score": 50, "risk_level": "Elevated"},
    ]

    summary = summarize_dashboard_ip_risk(rows)

    assert summary["daily"] == [
        {"date": "2026-11-27", "average": 20.0, "samples": 2},
        {"date": "2026-11-28", "average": 85.0, "samples": 1},
    ]
    assert summary["distribution"] == {
        "Low": 1, "Guarded": 1, "Elevated": 0, "High": 0, "Critical": 1,
    }
    assert summary["scored_lookups"] == 3


def test_dashboard_risk_trend_widget_and_distribution_are_present():
    from ipverity.app import RiskTrendChart

    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert issubclass(RiskTrendChart, __import__("PySide6.QtWidgets", fromlist=["QWidget"]).QWidget)
    assert 'self.dashboard_ip_trend = RiskTrendChart()' in source
    assert 'self.dashboard_ip_distribution: dict[str, tuple[QLabel, QProgressBar]]' in source
    helper = source.split("def prepare_dashboard_refresh_payload", 1)[1].split("def summarize_dashboard_ip_comparison", 1)[0]
    assert '"ip_risk": summarize_dashboard_ip_risk(rows)' in helper
    assert 'if period in {"7d", "30d"}' in helper


def test_dashboard_network_intelligence_summary_ranks_observed_fields_only():
    from ipverity.app import summarize_dashboard_network_intelligence

    rows = [
        {"ip": "8.8.8.8", "country": "United States", "asn": "AS15169", "network_owner": "Google LLC", "version": 4, "rdap_status": "Available", "provider_count": 2},
        {"ip": "8.8.4.4", "country": "United States", "asn": "AS15169", "network_owner": "Google LLC", "version": "IPv4", "rdap_status": "Available", "provider_count": 2},
        {"ip": "1.1.1.1", "country": "Australia", "asn": "AS13335", "organization": "Cloudflare", "version": 4, "rdap_status": "Unavailable", "provider_count": 1},
        {"ip": "2001:4860:4860::8888", "country": None, "asn": None, "version": 6},
        {"ip": "", "country": "Must not count"},
    ]

    summary = summarize_dashboard_network_intelligence(rows)

    assert summary["lookups"] == 4
    assert summary["countries"] == [
        {"name": "United States", "count": 2},
        {"name": "Australia", "count": 1},
    ]
    assert summary["asns"] == [
        {"name": "AS15169", "count": 2},
        {"name": "AS13335", "count": 1},
    ]
    assert summary["network_owners"] == [
        {"name": "Google LLC", "count": 2},
        {"name": "Cloudflare", "count": 1},
    ]
    assert summary["unique_countries"] == 2
    assert summary["unique_asns"] == 2
    assert summary["ipv4"] == 3
    assert summary["ipv6"] == 1
    assert summary["rdap_available"] == 2
    assert summary["multi_provider_verified"] == 2


def test_dashboard_network_intelligence_widgets_are_connected_to_saved_lookup_data():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "def summarize_dashboard_network_intelligence" in source
    assert 'self.dashboard_country_table = QTableWidget(0, 2)' in source
    assert 'self.dashboard_asn_table = QTableWidget(0, 2)' in source
    assert 'self.dashboard_owner_table = QTableWidget(0, 2)' in source
    helper = source.split("def prepare_dashboard_refresh_payload", 1)[1].split("def summarize_dashboard_ip_comparison", 1)[0]
    assert '"network": summarize_dashboard_network_intelligence(rows)' in helper
    assert '"Network intelligence overview"' in source


def test_dashboard_security_events_aggregate_only_valid_saved_evidence():
    from ipverity.app import summarize_dashboard_security_events

    rows = [
        {
            "ip": "8.8.8.8", "checked_at": "2026-11-28T10:00:00Z",
            "risk_score": 91, "risk_level": "Critical", "is_tor": True,
            "is_vpn": False, "is_hosting": True,
            "reputation": {"status": "available", "evidence_count": 4, "abuse_confidence_score": 88},
        },
        {
            "ip": "1.1.1.1", "checked_at": "2026-11-28T09:00:00Z",
            "risk_score": 65, "risk_level": "High", "is_proxy": True,
            "reputation": {"status": "not_configured", "evidence_count": None, "abuse_confidence_score": None},
        },
        {"ip": "9.9.9.9", "risk_score": True, "is_vpn": True},
        {"ip": "not-an-ip", "risk_score": 100, "is_tor": True},
        {"ip": "4.4.4.4", "risk_score": 10, "reputation": {"status": "available", "evidence_count": 0, "abuse_confidence_score": 0}},
    ]

    summary = summarize_dashboard_security_events(rows)
    assert summary["high_risk"] == 2
    assert summary["critical"] == 1
    assert summary["reputation_supported"] == 1
    assert summary["suspicious_network"] == 3
    assert [event["ip"] for event in summary["events"]] == ["8.8.8.8", "1.1.1.1", "9.9.9.9"]
    assert summary["events"][0]["network_signals"] == "Tor, Hosting"
    assert summary["events"][0]["reputation"] == "88/100 · 4 reports"


def test_dashboard_security_events_workspace_is_connected_to_selected_period_history():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "def summarize_dashboard_security_events" in source
    assert 'self.dashboard_security_events = QTableWidget(0, 6)' in source
    assert "self.dashboard_security_metrics" in source
    helper = source.split("def prepare_dashboard_refresh_payload", 1)[1].split("def summarize_dashboard_ip_comparison", 1)[0]
    assert '"security": summarize_dashboard_security_events(rows)' in helper
    assert '"OBSERVED NETWORK SIGNALS"' in source
    assert "community reports are observations, not proof of malicious activity" in source


def test_dashboard_risk_changes_compare_valid_observations_per_ip():
    from ipverity.app import summarize_dashboard_risk_changes

    rows = [
        {"ip": "8.8.8.8", "checked_at": "2026-11-28T12:00:00+00:00", "risk_score": 72, "risk_level": "High"},
        {"ip": "1.1.1.1", "checked_at": "2026-11-28T11:00:00+00:00", "risk_score": 20, "risk_level": "Low"},
        {"ip": "8.8.8.8", "checked_at": "2026-11-20T12:00:00+00:00", "risk_score": 30, "risk_level": "Low"},
        {"ip": "8.8.8.8", "checked_at": "2026-11-24T12:00:00+00:00", "risk_score": 50, "risk_level": "Medium"},
        {"ip": "1.1.1.1", "checked_at": "2026-11-20T11:00:00+00:00", "risk_score": 20, "risk_level": "Low"},
        {"ip": "bad-ip", "checked_at": "2026-11-28T12:00:00Z", "risk_score": 100},
        {"ip": "9.9.9.9", "checked_at": "bad-date", "risk_score": 50},
        {"ip": "9.9.9.9", "checked_at": "2026-11-28T12:00:00Z", "risk_score": True},
    ]

    summary = summarize_dashboard_risk_changes(rows)
    assert summary["tracked_ips"] == 2
    assert summary["increased"] == 1
    assert summary["decreased"] == 0
    assert summary["unchanged"] == 1
    assert summary["events"][0]["ip"] == "8.8.8.8"
    assert summary["events"][0]["first_score"] == 30
    assert summary["events"][0]["latest_score"] == 72
    assert summary["events"][0]["change"] == 42
    assert summary["events"][0]["samples"] == 3
    assert summary["events"][1]["direction"] == "Unchanged"


def test_dashboard_risk_change_timeline_is_connected_to_selected_history():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "def summarize_dashboard_risk_changes" in source
    assert 'self.dashboard_risk_changes = QTableWidget(0, 8)' in source
    assert "self.dashboard_change_metrics" in source
    helper = source.split("def prepare_dashboard_refresh_payload", 1)[1].split("def summarize_dashboard_ip_comparison", 1)[0]
    assert '"risk_changes": summarize_dashboard_risk_changes(rows)' in helper
    assert "At least two observations are required." in source


def test_dashboard_ip_investigation_filters_and_orders_selected_ip_history():
    from ipverity.app import summarize_dashboard_ip_investigation

    rows = [
        {"ip": "8.8.8.8", "checked_at": "2026-11-20T12:00:00Z", "risk_score": 22, "risk_level": "Guarded"},
        {"ip": "1.1.1.1", "checked_at": "2026-11-28T12:00:00Z", "risk_score": 12},
        {"ip": "8.8.8.8", "checked_at": "2026-11-28T12:00:00Z", "risk_score": 71, "risk_level": "High",
         "country": "United States", "reputation": {"status": "available", "evidence_count": 3, "abuse_confidence_score": 75}},
        {"ip": "8.8.8.8", "checked_at": "bad-date", "risk_score": 99},
        {"ip": "invalid", "checked_at": "2026-11-29T12:00:00Z", "risk_score": 100},
    ]

    result = summarize_dashboard_ip_investigation(rows, "8.8.8.8")
    assert result["ip"] == "8.8.8.8"
    assert len(result["history"]) == 2
    assert result["latest"]["country"] == "United States"
    assert result["risk_change"] == {
        "first_score": 22, "latest_score": 71, "change": 49,
        "direction": "Increased", "first_checked": "2026-11-20T12:00:00Z",
        "latest_checked": "2026-11-28T12:00:00Z", "observations": 2,
    }


def test_dashboard_ip_investigation_handles_invalid_or_unscored_history():
    from ipverity.app import summarize_dashboard_ip_investigation

    rows = [
        {"ip": "8.8.8.8", "checked_at": "2026-11-28T12:00:00Z", "risk_score": True},
        {"ip": "8.8.8.8", "checked_at": "2026-11-27T12:00:00Z", "risk_score": 101},
    ]
    result = summarize_dashboard_ip_investigation(rows, "8.8.8.8")
    assert result["latest"]["risk_score"] is True
    assert result["risk_change"] is None
    assert summarize_dashboard_ip_investigation(rows, "not-an-ip") == {
        "ip": None, "latest": None, "history": [], "risk_change": None,
    }


def test_dashboard_ip_investigation_workspace_is_connected_to_saved_lookup_history():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert '"IP investigation drill-down"' in source
    assert "self.dashboard_investigation_ip = QComboBox()" in source
    assert "self.dashboard_investigation_details = QTableWidget(0, 2)" in source
    assert "self.dashboard_investigation_history = QTableWidget(0, 7)" in source
    assert "self._refresh_dashboard_investigation_choices()" in source
    assert "summarize_dashboard_ip_investigation(" in source
    assert "self.dashboard_investigation_ip.currentIndexChanged.connect(self.refresh_dashboard_ip_investigation)" in source


def test_dashboard_ip_comparison_uses_latest_valid_observation_per_ip():
    from ipverity.app import summarize_dashboard_ip_comparison

    rows = [
        {"ip": "8.8.8.8", "checked_at": "2026-11-20T12:00:00Z", "risk_score": 20, "country": "US"},
        {"ip": "1.1.1.1", "checked_at": "2026-11-21T12:00:00Z", "risk_score": 30, "country": "AU"},
        {"ip": "8.8.8.8", "checked_at": "2026-11-28T12:00:00Z", "risk_score": 80, "country": "US"},
        {"ip": "1.1.1.1", "checked_at": "bad-date", "risk_score": 99, "country": "Invalid"},
        {"ip": "invalid", "checked_at": "2026-11-29T12:00:00Z", "risk_score": 99},
    ]
    result = summarize_dashboard_ip_comparison(rows, "8.8.8.8", "1.1.1.1")
    assert result["first"]["risk_score"] == 80
    assert result["first"]["country"] == "US"
    assert result["second"]["risk_score"] == 30
    assert result["second"]["country"] == "AU"
    assert result["first_ip"] == "8.8.8.8"
    assert result["second_ip"] == "1.1.1.1"


def test_dashboard_ip_comparison_rejects_same_or_invalid_ip_pair():
    from ipverity.app import summarize_dashboard_ip_comparison

    same = summarize_dashboard_ip_comparison([], "8.8.8.8", "8.8.8.8")
    assert same["first_ip"] == same["second_ip"] == "8.8.8.8"
    assert same["first"] is None and same["second"] is None
    invalid = summarize_dashboard_ip_comparison([], "bad", "1.1.1.1")
    assert invalid == {"first_ip": None, "second_ip": None, "first": None, "second": None}


def test_dashboard_ip_comparison_workspace_is_connected_to_saved_history():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert '"IP intelligence comparison"' in source
    assert "self.dashboard_compare_first = QComboBox()" in source
    assert "self.dashboard_compare_second = QComboBox()" in source
    assert "self.dashboard_comparison_table = QTableWidget(0, 4)" in source
    assert "self.refresh_dashboard_ip_comparison()" in source
    assert "summarize_dashboard_ip_comparison(" in source



def test_dashboard_investigation_export_payload_reuses_prepared_index():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    start = source.index("    def _dashboard_investigation_export_payload(")
    end = source.index("    def _start_report_export(", start)
    method = source[start:end]

    assert 'getattr(self, "_dashboard_investigation_index", None)' in method
    assert "build_dashboard_investigation_index(rows)" in method
    assert "rows, str(selected_ip), index," in method
    assert "rows, str(first_ip), str(second_ip), index," in method
    assert "self._dashboard_investigation_index = index" in method


def test_dashboard_investigation_export_buttons_and_handlers_are_connected():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "self.dashboard_investigation_csv_button = QPushButton" in source
    assert "self.dashboard_investigation_pdf_button = QPushButton" in source
    assert "self.export_dashboard_investigation_csv" in source
    assert "self.export_dashboard_investigation_pdf" in source
    worker = source.split("class _ReportExportWorker", 1)[1].split("class _ProxyAnalyticsWorker", 1)[0]
    assert "export_dashboard_investigation_csv(" in worker
    assert "export_dashboard_investigation_pdf(" in worker
    assert 'self.payload["investigation"]' in worker
    assert 'self.payload.get("case")' in worker



def test_dashboard_ip_investigation_does_not_mutate_saved_lookup_rows():
    from ipverity.app import summarize_dashboard_ip_investigation

    rows = [
        {"ip": "8.8.8.8", "checked_at": "2026-11-20T12:00:00Z", "risk_score": 20},
        {"ip": "8.8.8.8", "checked_at": "2026-11-28T12:00:00Z", "risk_score": 70},
    ]
    original = [dict(row) for row in rows]
    summarize_dashboard_ip_investigation(rows, "8.8.8.8")
    assert rows == original
    assert all("_investigation_sort" not in row for row in rows)


def test_dashboard_investigation_case_notes_workspace_is_connected():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert 'QLabel("Investigation case notes")' in source
    assert 'self.dashboard_case_notes = QTextEdit()' in source
    assert 'self._dashboard_selected_case = None' in source
    assert 'self._dashboard_selected_case = result' in source
    assert 'case_text = f' in source
    assert 'Case: Not created' in source
    assert 'self.dashboard_case_status = QComboBox()' in source
    assert 'save_case_button.clicked.connect(self.save_dashboard_investigation_case)' in source
    case_worker = source.split('class _InvestigationCaseWorker', 1)[1].split('class _LookupHistorySaveWorker', 1)[0]
    assert 'get_investigation_case(self.ip)' in case_worker
    assert 'save_investigation_case(self.ip, self.status, self.notes)' in case_worker
    investigation_refresh = source.split(
        "def refresh_dashboard_ip_investigation", 1
    )[1].split("def _start_dashboard_investigation_worker", 1)[0]
    assert "self._refresh_dashboard_case_notes(selected_ip)" in investigation_refresh
    assert 'Stored locally on this computer.' in source


def test_dashboard_investigation_exports_include_selected_ip_case_notes():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class _ReportExportWorker", 1)[1].split("class _ProxyAnalyticsWorker", 1)[0]
    assert 'get_investigation_case(str(self.payload["investigation"]["ip"]))' in worker
    assert '"load_case": True' in source
    assert "export_dashboard_investigation_csv(" in worker
    assert "export_dashboard_investigation_pdf(" in worker
    assert 'self.payload.get("case")' in worker



def test_ip_quality_lookup_uses_requested_quality_bands():
    from ipverity.app import ip_quality_band

    assert ip_quality_band(0)[0] == "No indicators"
    assert ip_quality_band(1)[0] == "Good"
    assert ip_quality_band(20)[0] == "Good"
    assert ip_quality_band(21)[0] == "Normal"
    assert ip_quality_band(50)[0] == "Normal"
    assert ip_quality_band(51)[0] == "Critical"
    assert ip_quality_band(100)[0] == "Critical"
    assert ip_quality_band(None)[0] == "Not scored"


def test_lookup_button_is_reenabled_after_successful_result():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    renderer = source.split("def show_result", 1)[1].split("def export_ip_lookup_csv_report", 1)[0]
    assert "self.lookup_button.setEnabled(True)" in renderer


def test_community_report_table_does_not_claim_unavailable_reporter_identity():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    renderer = source.split("def _add_community_reputation_evidence", 1)[1].split("def _add_provider_comparison", 1)[0]
    assert "REPORTER IDENTITY" in renderer
    assert "Identity unavailable; only country-level attribution is shown" in renderer
    assert '"not_configured": "Not configured"' in renderer
    assert "Not configured — API key required" not in renderer


def test_windows_workflow_builds_a_real_installer_not_a_portable_zip():
    workflow = Path(".github/workflows/windows-build.yml").read_text(encoding="utf-8")
    installer = Path("installer/IPVerity.iss").read_text(encoding="utf-8")
    assert "Install Inno Setup" in workflow
    assert "Build Windows installer" in workflow
    assert "IPVerity-Setup-Windows-x64.exe" in workflow
    assert "IPVerity-Windows-Installer-x64" in workflow
    assert "IPVerity-Windows-x64.zip" not in workflow
    assert "{autoprograms}" in installer
    assert "{autodesktop}" in installer
    assert "uninsneveruninstall" in installer


def test_animated_globe_supports_slow_idle_and_full_range_mouse_rotation():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    globe = source.split("class AnimatedGlobeWidget", 1)[1].split("class MainWindow", 1)[0]
    assert "self._timer.setInterval(80)" in globe
    assert "self._timer.timeout.connect(self._advance)" in globe
    assert "self._timer.stop()" in globe
    assert "self._timer.start()" in globe
    assert "self.underMouse()" in globe
    assert "self._drag_position is not None" in globe
    init = globe.split("def enterEvent", 1)[0]
    assert "self._timer.start()" not in init
    assert "self._rotation_y = (self._rotation_y + 0.009)" in globe
    assert "def _rotate_by_drag(self, delta_x: int, delta_y: int)" in globe
    assert "delta_x * 0.009" in globe
    assert "delta_y * 0.009" in globe
    assert "mousePressEvent" in globe
    assert "mouseMoveEvent" in globe
    assert "mouseReleaseEvent" in globe
    assert 'QColor("#ffffff")' in globe
    assert 'country_fill = QColor("#d0d0d0")' in globe
    assert "for country in COUNTRY_DATA" in globe
    assert "application.setQuitOnLastWindowClosed(True)" in source


def test_proxy_history_search_filters_and_full_export_are_connected():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    history = source.split("def _build_history_tab", 1)[1].split("def _build_proxy_tab", 1)[0]
    worker = source.split("class _HistoryRefreshWorker", 1)[1].split("class _ProxyAnalyticsWorker", 1)[0]
    assert 'self.proxy_history_search = QLineEdit()' in history
    assert 'self.proxy_history_date_filter = QCheckBox("Date range")' in history
    assert 'export_proxy_history.clicked.connect(self.export_proxy_history_csv)' in history
    assert "search_proxy_history(" in worker
    assert "proxy_total" in worker
    assert "def export_proxy_history_csv" in source
    export_worker = source.split("class _HistoryExportWorker", 1)[1].split(
        "class _ProxyAnalyticsWorker", 1
    )[0]
    assert "all_proxy_history(" in export_worker
    assert "write_proxy_csv(" in export_worker
    export_handler = source.split("def export_proxy_history_csv", 1)[1].split(
        "def _start_history_export", 1
    )[0]
    assert "_start_history_export(" in export_handler
    assert "all_proxy_history(" not in export_handler


def test_bulk_proxy_checker_defaults_to_speed_first_preset():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    controls = source.split("self.proxy_speed_preset = QComboBox()", 1)[1].split("self.proxy_enrich_exit_ips", 1)[0]
    assert 'self.proxy_speed_preset.setCurrentText("Quick")' in controls
    assert 'self.apply_proxy_speed_preset("Quick")' in source
    assert '"Quick": {"concurrency": 150, "timeout": 8.0, "connect_timeout": 4.0, "retry_attempts": 1}' in source


def test_proxy_batch_worker_format_filter_does_not_drop_mixed_supported_inputs(monkeypatch):
    import ipverity.app as app

    raw = "\n".join([
        "192.0.2.10:8080",
        "192.0.2.10:8080:username:password",
        "username:password@192.0.2.11:8080",
        "http://username:password@192.0.2.12:8080",
        "socks4://username:password@proxy.example.net:1080",
        "socks5://username:password@proxy.example.net:1080",
        "https://proxy.example.net:443",
        "[2001:4860:4860::1]:1080",
    ])
    captured = {}

    def fake_parse(text, **kwargs):
        captured["text"] = text
        captured["kwargs"] = kwargs
        return [], [], 0

    async def fake_check(endpoints, **kwargs):
        return []

    monkeypatch.setattr(app, "parse_proxy_batch_detailed", fake_parse)
    monkeypatch.setattr(app, "check_proxy_batch", fake_check)
    monkeypatch.setattr(app, "enrich_proxy_results", lambda results: results)

    worker = app.ProxyBatchWorker(raw, 8, format_filter="URI")
    completed = []
    worker.finished.connect(lambda results, errors: completed.append((results, errors)))
    worker.run()

    assert captured["text"] == raw
    assert completed == [([], [])]


def test_bulk_proxy_checker_defaults_to_connectivity_only_for_speed():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    controls = source.split('self.proxy_enrich_exit_ips = QCheckBox("Enrich exit IPs")', 1)[1].split(
        "controls.addWidget(self.proxy_enrich_exit_ips)", 1
    )[0]
    assert "self.proxy_enrich_exit_ips.setChecked(True)" in controls
    assert "Adds available country, city, ISP, ASN" in controls
    assert "Unavailable fields remain Unknown." in controls


def test_proxy_result_filters_compare_original_input_format():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    live = source.split("def _proxy_result_matches_current_filters", 1)[1].split(
        "def _append_proxy_table_rows", 1
    )[0]
    full = source.split("def apply_proxy_filters", 1)[1].split(
        "def reset_proxy_filters", 1
    )[0]
    assert 'result.get("input_format", "Unknown") != format_filter' in live
    assert 'result.get("input_format", "Unknown") != format_filter' in full


def test_bulk_proxy_filter_widgets_are_created_before_first_use():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    builder = source.split("def _build_proxy_tab", 1)[1].split("def _build_auth_proxy_tab", 1)[0]
    for name in ("proxy_risk_filter", "proxy_min_quality_filter", "proxy_max_latency_filter", "proxy_sort_filter"):
        creation = builder.index(f"self.{name} = ")
        first_use = builder.index(f"self.{name}.", creation + 1)
        assert creation < first_use
    assert "filter_row.addWidget(self.proxy_risk_filter)" in builder
    assert "filter_row.addWidget(self.proxy_ip_version_filter)" in builder
    assert "filter_row.addWidget(self.proxy_country_filter)" in builder
    assert "filter_row.addWidget(self.proxy_isp_filter)" in builder


def test_proxy_failed_pdf_button_is_created_before_it_is_used_during_tab_build():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    builder = source.split("def _build_proxy_tab", 1)[1].split("def ", 1)[0]
    create = builder.index('self.proxy_failed_pdf_button = QPushButton("Export Failed PDF")')
    first_use = builder.index("self.proxy_failed_pdf_button.")
    assert create < first_use


def test_bulk_proxy_checker_shows_invalid_lines_instead_of_dropping_them():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class ProxyBatchWorker", 1)[1].split("class MainWindow", 1)[0]
    assert '"error_code": "invalid_format"' in worker
    assert '"failure_category": "invalid_input"' in worker
    assert '"proxy": f"Invalid input (line {line_number})"' in worker


def test_bulk_proxy_checker_has_original_format_clipboard_export():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert 'QPushButton("Copy Working Proxies")' in source
    assert "def copy_working_proxies_to_clipboard(self)" in source
    assert "QApplication.clipboard().setText" in source
    assert "def _working_proxy_source_lines(self)" in source
    assert 'line_number = item.get("source_line_number")' in source
    assert "source_lines[line_number - 1]" in source


def test_ip_quality_zero_is_not_called_excellent_or_ipqs_score():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert 'return "No indicators", "#64748b"' in source
    assert "IPVERITY CONSOLIDATED RISK ESTIMATE" in source
    assert "IPQualityScore Fraud Score" not in source

def test_proxy_failure_diagnostics_survive_full_filter_rebuilds():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    live = source.split("def _append_proxy_table_rows", 1)[1].split(
        "def _append_proxy_table_row", 1
    )[0]
    filtered = source.split("def apply_proxy_filters", 1)[1].split(
        "def reset_proxy_filters", 1
    )[0]
    for renderer in (live, filtered):
        assert 'str(result.get("failure_category") or "—").replace("_", " ").title()' in renderer
        assert 'cell.setToolTip(result.get("recommendation") or "")' in renderer
        assert 'Endpoint attempts: {attempted}' in renderer

def test_bulk_proxy_checker_keeps_invalid_rows_when_no_valid_endpoint_exists(monkeypatch):
    import ipverity.app as app

    parse_errors = [(1, "Invalid proxy entry"), (2, "Missing port")]
    monkeypatch.setattr(
        app, "parse_proxy_batch_detailed",
        lambda text, **kwargs: ([], parse_errors, 0),
    )
    monkeypatch.setattr(
        app, "check_proxy_batch",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("No valid endpoints should be sent to the checker")
        ),
    )

    worker = app.ProxyBatchWorker("invalid\nmissing-port", 2)
    completed = []
    worker.finished.connect(lambda results, errors: completed.append((results, errors)))
    worker.run()

    assert len(completed) == 1
    results, errors = completed[0]
    assert errors == parse_errors
    assert len(results) == 2
    assert all(item["status"] == "failed" for item in results)
    assert [item["proxy"] for item in results] == [
        "Invalid input (line 1)", "Invalid input (line 2)",
    ]

def test_new_proxy_import_preserves_selected_filters_and_refreshes_options():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    start = source.split("def start_proxy_check", 1)[1].split(
        "def apply_proxy_speed_preset", 1
    )[0]
    finish = source.split("def show_proxy_results", 1)[1].split(
        "def export_proxy_csv", 1
    )[0]
    assert "self.reset_proxy_filters()" not in start
    assert "self.refresh_proxy_failure_filter_options()" in start
    assert "self.proxy_format_filter.setCurrentIndex(self.proxy_run_format_filter.currentIndex())" not in finish
    assert "self.proxy_country_filter.setCurrentText(selected_country)" not in finish

def test_bulk_proxy_checker_uses_one_post_scan_filter_bar_without_prefilter_controls():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    builder = source.split("def _build_proxy_tab", 1)[1].split("def _build_auth_proxy_tab", 1)[0]
    start = source.split("def start_proxy_check", 1)[1].split("def apply_proxy_speed_preset", 1)[0]
    assert "precheck_filters" not in builder
    assert "self.proxy_run_protocol_filter" not in start
    assert "self.proxy_run_ip_version_filter" not in start
    assert "self.proxy_run_format_filter" not in start
    assert "self.reset_proxy_filters()" not in start
    assert "self.refresh_proxy_failure_filter_options()" in start

def test_bulk_proxy_summary_reports_imported_valid_invalid_and_duplicate_counts():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    finish = source.split("def show_proxy_results", 1)[1].split(
        "def export_proxy_csv", 1
    )[0]
    start = source.split("def start_proxy_check", 1)[1].split(
        "def apply_proxy_speed_preset", 1
    )[0]
    assert "imported_count = len(results)" in finish
    assert "checked_valid_count = max(0, len(results) - invalid_count)" in finish
    assert "Imported entries: {imported_count}" in finish
    assert "Checked valid entries: {checked_valid_count}" in finish
    assert "if not resume:" in start
    assert "self._proxy_duplicate_count = 0" in start

def test_proxy_detector_workspace_uses_consolidated_evidence_without_unknown_rows():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert 'tabs.addTab(self._scroll_page(self._build_proxy_detector_tab()), "Proxy Detector")' in source
    detector = source.split("def _build_proxy_detector_tab", 1)[1].split(
        "def _build_history_tab", 1
    )[0]
    assert "def start_proxy_detector" in detector
    assert "LookupWorker(" in detector
    assert "proxycheck_api_key" in detector
    assert "Only indicators supported by returned evidence are shown." in detector
    assert '"DETECTION", "RESULT", "PROXY TYPE"' in detector
    result_view = source.split("def show_proxy_detector_result", 1)[1].split(
        "def _build_history_tab", 1
    )[0]
    assert 'if isinstance(value, bool):' in result_view
    assert '"Insufficient verified evidence"' in result_view
    assert '"IPQualityScore fraud score"' not in result_view
    assert "IPVerity risk score" in result_view
    assert "PUBLIC EVIDENCE" not in result_view
    assert 'str(hit.get("source"))' not in result_view
    assert 'proxy_type = "Residential proxy"' in result_view


def test_adspower_export_uses_original_source_line_and_supports_txt_download():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    builder = source.split("def _build_proxy_tab", 1)[1].split("def _build_auth_proxy_tab", 1)[0]
    export = source.split("def _working_proxy_source_lines", 1)[1].split(
        "def export_quality_proxy_csv", 1
    )[0]
    assert 'QPushButton("Export Working TXT")' in builder
    assert "self._proxy_source_lines = raw.splitlines()" in source
    assert 'line_number = item.get("source_line_number")' in export
    assert "source_lines[line_number - 1]" in export
    assert "def export_working_proxies_adspower" in export
    assert 'Text files (*.txt)' in export
    assert 'ipverity-working-proxies.txt' in export

def test_bulk_proxy_table_displays_public_threat_feed_matches_and_sources():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    builder = source.split("def _build_proxy_tab", 1)[1].split("def _build_auth_proxy_tab", 1)[0]
    live = source.split("def _append_proxy_table_rows", 1)[1].split("def _append_proxy_table_row", 1)[0]
    assert "QTableWidget(0, 14)" in builder
    assert '"Proxy Type"' in source
    assert "self.proxy_type_filter" in source
    assert '"Public evidence"' in builder
    assert 'result.get("public_feed_matches")' in live
    assert 'result.get("vpn_proxy_evidence")' in live
    assert "consolidated risk estimate already includes validated reputation signals" in live

def test_bulk_proxy_checker_keeps_duplicate_input_rows_for_individual_results():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class ProxyBatchWorker", 1)[1].split("class ProxyQualityTrendWidget", 1)[0]
    assert "parse_proxy_batch_detailed(" in worker
    assert 'default_scheme=self.default_scheme' in worker
    assert "preserve_duplicates=True" in worker
    assert "Duplicate entries included: {duplicates}" in source
    assert "Duplicates skipped:" not in source


def test_coordinate_map_url_accepts_valid_ip_geolocation_and_rejects_invalid_values():
    import math
    from ipverity.app import coordinate_map_url

    assert coordinate_map_url(31.418, 73.079) == (
        "https://www.google.com/maps?q=31.418000,73.079000"
    )
    assert coordinate_map_url(-90, -180) == (
        "https://www.google.com/maps?q=-90.000000,-180.000000"
    )
    assert coordinate_map_url(True, 10) is None
    assert coordinate_map_url(91, 10) is None
    assert coordinate_map_url(10, 181) is None
    assert coordinate_map_url(float("nan"), 10) is None
    assert coordinate_map_url(10, float("inf")) is None


def test_lookup_report_explains_ip_location_is_not_live_gps():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "APPROXIMATE IP LOCATION" in source
    assert "not the device's live GPS location" in source
    assert "Open approximate coordinates in Google Maps" not in source
    assert "class LocationMapWorker(QThread)" in source
    assert "_ClickableMapLabel(map_url)" in source
    assert "tile.openstreetmap.org" in source
    assert "© OpenStreetMap contributors" in source


def test_proxycheck_provider_is_integrated_with_secure_settings_and_lookup():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    catalogue = Path("src/ipverity/provider_settings.py").read_text(encoding="utf-8")
    assert "get_proxycheck_key()" in source
    assert "save_proxycheck_key(" in source
    assert "delete_proxycheck_key()" in source
    assert "verify_proxycheck_api_key(" in source
    assert "lookup_proxycheck_ip" in source
    assert '"proxycheck": {' in catalogue
    assert '"name": "ProxyCheck.io"' in catalogue
    assert "https://proxycheck.io/api/" in catalogue


def test_bulk_proxy_checker_has_live_filters_and_no_provider_branding_or_plan_copy():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    bulk = source.split("def _build_proxy_tab", 1)[1].split("def _build_terms_tab", 1)[0]
    assert 'QComboBox()' in bulk
    assert 'self.proxy_isp_filter' in bulk
    assert 'self.proxy_output_format' in bulk
    assert 'self.proxy_status_filter.addItems(["All statuses", "Working", "Slow", "Failed"])' in bulk
    assert 'self.proxy_ip_version_filter.addItems(["Any IP version", "IPv4", "IPv6"])' in bulk
    assert 'self.proxy_risk_filter.setRange(0, 100)' in bulk
    assert "FFraud" not in bulk
    assert "5,000" not in bulk
    assert "5000" not in bulk
    assert "Use IPQualityScore API" not in bulk


def test_bulk_proxy_result_filters_apply_country_isp_and_max_score_live():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    filters = source.split("def apply_proxy_filters", 1)[1].split("def reset_proxy_filters", 1)[0]
    assert 'isp_filter = self.proxy_isp_filter.currentText()' in filters
    assert 'result_isp.casefold()' in filters
    assert 'proxy_risk_matches_filter(risk, max_risk)' in filters
    assert 'proxy_ip_version_matches_filter(proxy_ip_version, ip_version_filter)' in filters
    assert 'self._proxy_filtered_results = filtered' in filters


def test_visible_copy_and_reports_do_not_expose_provider_branding():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "Source: FFraud" not in source
    assert "FFraud's documented email intelligence endpoint" not in source
    assert "INDEPENDENT FRAUD INTELLIGENCE" not in source
    assert "free FFraud key" not in source

 
 
def test_ip_lookup_tab_is_named_and_residential_proxy_is_merged_into_shared_detection():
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
    gate = source.split("def _apply_access_gate(self)", 1)[1].split("def _handle_main_tab_changed", 1)[0]
    assert "allowed = index == 11 or (" in gate
    assert "policy_accepted" in gate
    assert "self.activation_key_input.setEnabled(policy_accepted)" in gate
    assert "self.activation_connect_button.setEnabled(policy_accepted)" in gate
    assert "policy_accepted and self._license_active" in gate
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
    assert "Qt.AspectRatioMode.KeepAspectRatio," in listing
    assert "ThreadPoolExecutor(max_workers=4)" in worker
    assert "executor.map(fetch_image, entries)" in worker
    assert 'entry["image_data"] = image_data' in worker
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


def test_floating_support_assistant_has_a_subtle_accessible_pulse_animation():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    button = source.split("class _DraggableAssistantButton", 1)[1].split("def _create_fallback_window_icon", 1)[0]
    assert "QGraphicsDropShadowEffect(self)" in button
    assert 'QPropertyAnimation(self._pulse_effect, b"blurRadius", self)' in button
    assert "self._pulse_animation.setLoopCount(-1)" in button
    assert "self._pulse_animation.start()" in button


def test_dashboard_globe_animation_pauses_while_dashboard_is_hidden():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    globe = source.split("class AnimatedGlobeWidget", 1)[1].split("class MainWindow", 1)[0]
    assert "def showEvent(self, event)" in globe
    assert "def hideEvent(self, event)" in globe
    assert "if self._drag_position is None and not self.underMouse():" in globe
    assert "if not self.isVisible() or self.underMouse() or self._drag_position is not None:" in globe
    assert "self._timer.stop()" in globe


def test_dashboard_refresh_normalizes_missing_or_invalid_storage_shapes():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    refresh = source.split("def _apply_dashboard_refresh", 1)[1].split("def _refresh_dashboard_investigation_choices", 1)[0]
    assert 'if not isinstance(snapshot, dict):' in refresh
    assert 'risk_summary = snapshot.get("risk")' in refresh
    assert 'lookup_rows = _dashboard_dict_rows(lookup_rows)' in refresh
    assert 'def _dashboard_dict_rows(value: object)' in source
    assert 'dashboard_analytics.get("ip_risk")' in refresh
    assert 'if column == 11:' not in refresh


def test_dashboard_refresh_analytics_are_prepared_before_ui_delivery():
    from datetime import datetime, timedelta, timezone
    from ipverity.app import prepare_dashboard_refresh_payload

    now = datetime.now(timezone.utc)
    rows = [
        {"ip": "8.8.8.8", "checked_at": (now - timedelta(days=2)).isoformat(),
         "risk_score": 25, "risk_level": "Guarded"},
        {"ip": "1.1.1.1", "checked_at": (now - timedelta(days=60)).isoformat(),
         "risk_score": 90, "risk_level": "Critical"},
        {"ip": "invalid", "checked_at": now.isoformat(), "risk_score": 99},
        {"ip": "9.9.9.9", "checked_at": "not-a-date", "risk_score": 99},
    ]

    period, snapshot, filtered = prepare_dashboard_refresh_payload(
        "7d", {"ip_lookups": 4, "recent_activity": []}, rows,
    )

    assert period == "7d"
    assert [row["ip"] for row in filtered] == ["8.8.8.8", "invalid"]
    assert snapshot["_dashboard_analytics"]["ip_risk"]["scored_lookups"] == 2
    assert snapshot["_dashboard_analytics"]["network"]["lookups"] == 2
    assert "security" in snapshot["_dashboard_analytics"]
    assert "risk_changes" in snapshot["_dashboard_analytics"]


def test_dashboard_refresh_analytics_reject_invalid_snapshot_shape():
    import pytest
    from ipverity.app import prepare_dashboard_refresh_payload

    with pytest.raises(ValueError, match="invalid summary"):
        prepare_dashboard_refresh_payload("all", None, [])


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
    assert "def import_bulk_emails(self)" in source
    assert "def start_bulk_email_check(self)" in source
    assert "def copy_bulk_email_results(self, status: str)" in source
    assert "def export_bulk_email_csv(self)" in source


def test_unlicensed_settings_only_leave_activation_controls_enabled():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "Settings remains navigable; activation controls need consent" in source
    assert "control.setEnabled(False)" in source
    assert "self.activation_key_input.setEnabled(policy_accepted)" in source
    assert "self.activation_connect_button.setEnabled(policy_accepted)" in source
    assert "self.activation_remove_button.setEnabled(" in source


def test_worker_auth_failures_are_not_mislabeled_as_revoked_activation_tokens():
    source = Path("src/ipverity/services/private_service.py").read_text(encoding="utf-8")
    assert 'elif path == "/v1/licenses/activate":' in source
    assert "deploy the current backend/cloudflare/worker.js" in source
    assert 'elif status == 404:' in source


def test_news_feed_preserves_long_article_text_and_publisher_image():
    feed = Path("src/ipverity/services/news_feed.py").read_text(encoding="utf-8")
    service = Path("src/ipverity/services/private_service.py").read_text(encoding="utf-8")
    assert '"full_text": _text(article_text or summary, 6000)' in feed
    assert '"image": str(item.get("image", ""))' in service
    assert 'data = response.read(2_000_001)' in Path("src/ipverity/app.py").read_text(encoding="utf-8")


def test_globe_uses_public_domain_country_boundaries_and_labels():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    data = Path("src/ipverity/world_countries.py").read_text(encoding="utf-8")
    assert "from ipverity.world_countries import COUNTRY_DATA" in source
    assert "for country in COUNTRY_DATA" in source
    assert 'country_edge = QColor("#505967")' in source
    assert "QPen(country_edge, 0.9)" in source
    assert "placed_label_rects" in source
    assert "painter.drawText(label_rect, Qt.AlignmentFlag.AlignCenter, name)" in source
    assert "Natural Earth" in data


def test_navigation_user_guide_link_opens_compact_dialog():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert 'utility_link("&User Guide", self._show_user_guide_dialog)' in source
    assert "def _show_user_guide_dialog(self)" in source
    assert "Export Guide with Screenshots (PDF)" in source


def test_private_service_migrates_legacy_worker_hostname():
    config = Path("src/ipverity/build_config.py").read_text(encoding="utf-8")
    service = Path("src/ipverity/services/private_service.py").read_text(encoding="utf-8")
    assert "https://ipverity-private-service.sa53155810.workers.dev" in config
    assert "winter-sky-b9acip-verity-private-service.sa53155810.workers.dev" in service
    assert "value = DEFAULT_PRIVATE_SERVICE_URL.rstrip(\"/\")" in service


def test_public_silent_device_enrollment_is_no_longer_used_by_desktop():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    status = source.split("def _refresh_support_connection_status", 1)[1].split("def _close_support_ticket_as_resolved", 1)[0]
    assert "enroll_private_device(" not in status
    assert "Enter an owner-issued activation key" in source


def test_license_revalidation_is_scheduled_for_next_utc_midnight_not_every_minute():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "self._license_check_timer.setSingleShot(True)" in source
    assert "self._schedule_daily_license_check()" in source
    assert "def _run_daily_license_check(self)" in source
    assert "datetime.now(timezone.utc)" in source
    assert "hour=0, minute=0, second=0, microsecond=0" in source
    assert "self._license_check_timer.setInterval(60 * 1000)" not in source


def test_owner_license_manager_supports_browser_generation_and_custom_trials():
    worker = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    schema = Path("backend/cloudflare/schema.sql").read_text(encoding="utf-8")
    assert 'path === "/owner/licenses"' in worker
    assert 'path === "/v1/admin/licenses"' in worker
    assert 'plan === "trial"' in worker
    assert "trial_days" in worker
    assert "duration_days INTEGER" in worker
    assert "'trial'" in schema


def test_support_chat_transcript_uses_distinct_readable_user_and_assistant_bubbles():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    renderer = source.split("def _append_support_message", 1)[1].split(
        "def _load_support_history", 1
    )[0]
    assert 'is_user = role == "user"' in renderer
    assert 'align = "right" if is_user else "left"' in renderer
    assert 'bubble_bg = "#ffffff"' in renderer
    assert 'border = "#000000"' in renderer
    assert 'accent = "#000000"' in renderer
    assert 'border-radius:13px' in renderer
    assert "html.escape(str(content))" in renderer
    assert "html.escape(stamp)" in renderer
    assert 'replace("\\n", "<br>")' in renderer


def test_location_map_worker_is_owned_and_cleaned_up_by_main_window():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    usage = source.split("def show_result", 1)[1].split(
        'self._add_result_section("ISP, COMPANY & ASN"', 1
    )[0]
    shutdown = source.split("def closeEvent", 1)[1].split(
        "def _close_when_background_workers_done", 1
    )[0]
    registry = source.split("def _shutdown_background_workers", 1)[1].split(
        "def _stop_background_timers_for_shutdown", 1
    )[0]

    assert "LocationMapWorker(latitude, longitude, self)" in usage
    assert "worker.loaded.connect(apply_map_image)" in usage
    assert "worker.failed.connect(apply_map_error)" in usage
    assert "worker.finished.connect(" in usage
    assert 'setattr(self, "_location_map_worker", None)' in usage
    assert "worker.finished.connect(worker.deleteLater)" in usage
    assert '"_location_map_worker"' in registry
    assert "worker.requestInterruption()" in shutdown
    assert "worker.finished.connect(self._close_when_background_workers_done)" in shutdown


def test_location_map_worker_skips_failed_tiles_and_honors_shutdown_interrupts():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class LocationMapWorker", 1)[1].split(
        "def filter_lookup_history", 1
    )[0]

    assert "self.isInterruptionRequested()" in worker
    assert "tile_deadline = time.monotonic() + 8.0" in worker
    assert "timeout=min(2.0, remaining_seconds)" in worker
    assert "response.read(2_000_001)" in worker
    assert "if len(tile_data) > 2_000_000" in worker
    assert "A single unavailable tile must not discard the other map tiles." in worker
    assert "if loaded_tiles == 0" in worker


def test_dashboard_table_render_batches_yield_to_the_qt_event_loop():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    renderer = source.split("def _start_dashboard_table_render", 1)[1].split(
        "def _render_dashboard_table_chunk", 1
    )[0]
    chunk = source.split("def _render_dashboard_table_chunk", 1)[1].split(
        "def _apply_dashboard_refresh", 1
    )[0]

    assert "timer.setInterval(16)" in renderer
    assert "timer.timeout.connect(self._render_dashboard_table_chunk)" in renderer
    assert "remaining_cells = 240" in chunk
    assert "table.setUpdatesEnabled(False)" in renderer
    assert "table.setUpdatesEnabled(True)" in chunk


def test_dashboard_investigation_table_render_batches_yield_to_the_qt_event_loop():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    renderer = source.split("def _start_dashboard_investigation_table_render", 1)[1].split(
        "def _render_dashboard_investigation_table_chunk", 1
    )[0]
    chunk = source.split("def _render_dashboard_investigation_table_chunk", 1)[1].split(
        "def refresh_dashboard_ip_investigation", 1
    )[0]

    assert "timer.setInterval(16)" in renderer
    assert "timer.timeout.connect(self._render_dashboard_investigation_table_chunk)" in renderer
    assert "remaining_cells = 240" in chunk
    assert "table.setUpdatesEnabled(False)" in renderer
    assert "table.setUpdatesEnabled(True)" in chunk


def test_dashboard_investigation_index_normalizes_and_sorts_saved_observations():
    from ipverity.app import (
        build_dashboard_investigation_index,
        summarize_dashboard_ip_comparison,
        summarize_dashboard_ip_investigation,
    )

    rows = [
        {"ip": "8.8.8.8", "checked_at": "2026-12-02T10:00:00Z", "risk_score": 20},
        {"ip": "2001:4860:4860::8888", "checked_at": "2026-12-01T10:00:00Z", "risk_score": 10},
        {"ip": "8.8.8.8", "checked_at": "2026-12-03T10:00:00Z", "risk_score": 35},
        {"ip": "not-an-ip", "checked_at": "2026-12-04T10:00:00Z"},
        {"ip": "8.8.8.8", "checked_at": "not-a-timestamp"},
    ]

    index = build_dashboard_investigation_index(rows)
    assert set(index) == {"8.8.8.8", "2001:4860:4860::8888"}
    assert [record["risk_score"] for _, record in index["8.8.8.8"]] == [20, 35]

    investigation = summarize_dashboard_ip_investigation(rows, "8.8.8.8", index)
    assert [record["risk_score"] for record in investigation["history"]] == [20, 35]
    assert investigation["latest"]["risk_score"] == 35
    assert investigation["risk_change"]["change"] == 15

    comparison = summarize_dashboard_ip_comparison(
        rows, "8.8.8.8", "2001:4860:4860::8888", index
    )
    assert comparison["first"]["risk_score"] == 35
    assert comparison["second"]["risk_score"] == 10


def test_dashboard_investigation_choices_are_prepared_with_constant_time_positions():
    from ipverity.app import build_dashboard_investigation_choices, prepare_dashboard_refresh_payload

    rows = [
        {"ip": "8.8.8.8", "checked_at": "2026-12-01T10:00:00Z"},
        {"ip": "1.1.1.1", "checked_at": "2026-12-03T10:00:00Z"},
        {"ip": "8.8.8.8", "checked_at": "2026-12-04T10:00:00Z"},
        {"ip": "9.9.9.9", "checked_at": "2026-12-02T10:00:00Z"},
    ]

    _period, prepared, _rows = prepare_dashboard_refresh_payload(
        "all", {"recent_activity": [], "risk": {}}, rows,
    )
    choices = prepared["_dashboard_investigation_choices"]
    positions = prepared["_dashboard_investigation_choice_positions"]

    assert choices == ["8.8.8.8", "1.1.1.1", "9.9.9.9"]
    assert positions == {address: offset for offset, address in enumerate(choices)}
    assert all(choices[positions[address]] == address for address in choices)
    assert prepared["_dashboard_investigation_choices_revision"] == hash(tuple(choices))

    # The fallback helper must preserve the same ordering and index contract.
    fallback_choices, fallback_positions = build_dashboard_investigation_choices(
        prepared["_dashboard_investigation_index"]
    )
    assert fallback_choices == choices
    assert fallback_positions == positions


def test_dashboard_investigation_selectors_skip_unchanged_qt_item_rebuilds():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    start = source.index("    def _refresh_dashboard_investigation_choices(")
    end = source.index("    def _start_dashboard_investigation_table_render(", start)
    method = source[start:end]

    assert 'selector.property("_ipverity_choices_revision") == revision' in method
    assert 'selector.setProperty("_ipverity_choices_revision", revision)' in method
    assert "populate_selector(self.dashboard_investigation_ip)" in method
    assert "populate_selector(selector)" in method
    assert 'prepared_snapshot["_dashboard_investigation_choices_revision"] = hash(tuple(choices))' in source


def test_dashboard_refresh_prepares_investigation_index_off_ui_thread():
    from ipverity.app import prepare_dashboard_refresh_payload

    snapshot = {"recent_activity": [], "risk": {}}
    rows = [
        {"ip": "1.1.1.1", "checked_at": "2026-12-01T00:00:00Z"},
        {"ip": "1.1.1.1", "checked_at": "2026-12-02T00:00:00Z"},
    ]

    _period, prepared, _rows = prepare_dashboard_refresh_payload("all", snapshot, rows)
    index = prepared["_dashboard_investigation_index"]
    assert list(index) == ["1.1.1.1"]
    assert len(index["1.1.1.1"]) == 2


def test_dashboard_case_note_load_reuses_inflight_worker_for_same_ip():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    start = source.index("    def _refresh_dashboard_case_notes(")
    end = source.index("    def _investigation_case_succeeded(", start)
    method = source[start:end]

    assert 'getattr(current, "operation", None) == "load"' in method
    assert 'getattr(current, "ip", None) == str(ip)' in method
    assert "worker.dashboard_generation = generation" in method
    assert "if is_new_worker:" in method
    assert "worker.start()" in method
    assert method.count("worker.finished.connect(") == 2  # cleanup and deleteLater, each wired once


def test_dashboard_investigation_history_rows_are_prepared_for_selected_ip_only():
    from ipverity.app import (
        build_dashboard_investigation_history_rows,
        prepare_dashboard_refresh_payload,
    )

    rows = [
        {
            "ip": "8.8.8.8", "checked_at": "2026-12-02T10:00:00Z",
            "risk_score": 20, "risk_level": "Guarded", "country": "US",
            "reputation": {"status": "checked", "abuse_confidence_score": 12},
            "provider_count": 3,
        },
        {
            "ip": "8.8.8.8", "checked_at": "2026-12-03T10:00:00Z",
            "risk_score": 35, "risk_level": "Elevated", "country": "US",
            "reputation": {"status": "not_checked"},
        },
    ]
    _period, snapshot, _filtered = prepare_dashboard_refresh_payload(
        "all", {"recent_activity": [], "risk": {}}, rows,
    )

    assert "_dashboard_investigation_history_rows" not in snapshot
    selected_rows = build_dashboard_investigation_history_rows({
        "8.8.8.8": snapshot["_dashboard_investigation_index"]["8.8.8.8"],
    })["8.8.8.8"]
    assert selected_rows[0][0] == "2026-12-03T10:00:00Z"
    assert selected_rows[0][1] == "35/100"
    assert selected_rows[1][1] == "20/100"
    assert selected_rows[1][5] == "Checked · 12%"
    assert selected_rows[0][5] == "Not Checked"


def test_dashboard_investigation_summaries_are_prepared_for_selected_ip_only():
    from ipverity.app import (
        build_dashboard_investigation_summaries,
        prepare_dashboard_refresh_payload,
    )

    rows = [
        {
            "ip": "1.1.1.1", "checked_at": "2026-12-01T10:00:00Z",
            "risk_score": 22, "risk_level": "Guarded",
        },
        {
            "ip": "1.1.1.1", "checked_at": "2026-12-02T10:00:00Z",
            "risk_score": 48, "risk_level": "Elevated",
        },
        {
            "ip": "2001:4860:4860::8888", "checked_at": "2026-12-03T10:00:00Z",
            "risk_score": 10, "risk_level": "Low",
        },
    ]
    _period, snapshot, _filtered = prepare_dashboard_refresh_payload(
        "all", {"recent_activity": [], "risk": {}}, rows,
    )

    assert "_dashboard_investigation_summaries" not in snapshot
    selected_index = {
        "1.1.1.1": snapshot["_dashboard_investigation_index"]["1.1.1.1"],
        "2001:4860:4860::8888": snapshot["_dashboard_investigation_index"]["2001:4860:4860::8888"],
    }
    summaries = build_dashboard_investigation_summaries(selected_index)
    assert summaries["1.1.1.1"]["latest"]["risk_score"] == 48
    assert summaries["1.1.1.1"]["risk_change"]["change"] == 26
    assert summaries["2001:4860:4860::8888"]["latest"]["risk_score"] == 10


def test_dashboard_cached_investigation_summaries_share_index_records_without_mutating_default_results():
    from ipverity.app import (
        build_dashboard_investigation_summaries,
        build_dashboard_investigation_index,
        summarize_dashboard_ip_investigation,
    )

    rows = [{
        "ip": "203.0.113.8",
        "checked_at": "2026-12-04T12:00:00Z",
        "risk_score": 35,
        "risk_level": "Elevated",
    }]
    index = build_dashboard_investigation_index(rows)
    cached = build_dashboard_investigation_summaries(index)["203.0.113.8"]
    default = summarize_dashboard_ip_investigation(rows, "203.0.113.8", index)

    indexed_record = index["203.0.113.8"][0][1]
    assert cached["latest"] is indexed_record
    assert cached["history"][0] is indexed_record
    assert default["latest"] == indexed_record
    assert default["latest"] is not indexed_record
    default["latest"]["risk_score"] = 99
    assert indexed_record["risk_score"] == 35
    assert cached["latest"]["risk_score"] == 35



def test_navigation_and_utility_links_follow_the_active_theme():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    build_ui = source.split("def _build_ui", 1)[1].split("def _show_user_guide_dialog", 1)[0]
    theme = source.split("def apply_theme", 1)[1].split("def _build_support_tab", 1)[0]
    assert 'button.setObjectName("mainNavigationButton")' in build_ui
    assert 'link.setObjectName("utilityLink")' in build_ui
    assert 'self.findChildren(QToolButton, "mainNavigationButton")' in theme
    assert 'self.findChildren(QPushButton, "utilityLink")' in theme
    assert '#14243a' in theme and '#f8fafc' in theme
    assert '#21c9f3' in theme and '#b91c1c' in theme



def test_main_window_shows_cypherx_company_version_and_support_footer():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    build_ui = source.split("def _build_ui", 1)[1].split(
        "def _show_user_guide_dialog", 1
    )[0]
    assert 'footer.setObjectName("appFooter")' in build_ui
    assert "CypherX Samii Company" in build_ui
    assert "IPVerity {APP_VERSION}" in build_ui
    assert "cypherXSamii@gmail.com" in build_ui
    assert "+92 339 3817860" in build_ui
    assert "root_layout.addWidget(footer)" in build_ui


def test_lookup_normalizes_public_ipv4_and_ipv6_addresses():
    from ipverity.app import _normalize_public_lookup_ip

    assert _normalize_public_lookup_ip(" 8.8.8.8 ") == "8.8.8.8"
    assert _normalize_public_lookup_ip("2001:4860:4860:0:0:0:0:8888") == "2001:4860:4860::8888"


def test_lookup_rejects_invalid_and_non_global_addresses():
    from ipverity.app import _normalize_public_lookup_ip

    for value in ("", "not-an-ip", "192.168.1.1", "127.0.0.1", "169.254.1.1",
                  "10.0.0.1", "224.0.0.1", "240.0.0.1", "2001:db8::1"):
        try:
            _normalize_public_lookup_ip(value)
        except ValueError:
            pass
        else:
            raise AssertionError(f"Expected {value!r} to be rejected")


def test_lookup_ui_has_accessible_input_and_consolidated_copy_action():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    lookup_ui = source.split("def _build_lookup_tab", 1)[1].split(
        "def _build_proxy_detector_tab", 1
    )[0]
    start_lookup = source.split("def start_lookup", 1)[1].split(
        "def _add_result_section", 1
    )[0]
    copy_summary = source.split("def _copy_latest_lookup_summary", 1)[1].split(
        "def _reset_lookup_history_page", 1
    )[0]
    assert "setClearButtonEnabled(True)" in lookup_ui
    assert 'setAccessibleName("Public IPv4 or IPv6 address")' in lookup_ui
    assert 'QPushButton("Copy result")' in lookup_ui
    assert "_normalize_public_lookup_ip(self.ip_input.text())" in start_lookup
    assert "if not self.lookup_button.isEnabled()" in start_lookup
    assert "self.lookup_copy_button.setEnabled(True)" in source
    assert "provider_results" not in copy_summary
    assert "QApplication.clipboard().setText" in copy_summary


def test_bulk_proxy_entry_count_ignores_blank_and_comment_lines():
    from ipverity.services.plan_limits import count_proxy_batch_entries

    assert count_proxy_batch_entries(
        "192.0.2.1:8080\n\n  # sample comment\n192.0.2.2:8080\n"
    ) == 2


def test_bulk_proxy_ui_shows_live_entry_count_and_scrollable_export_actions():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    proxy_ui = source.split("def _build_proxy_tab", 1)[1].split(
        "def _build_terms_tab", 1
    )[0]
    summary = source.split("def _update_proxy_input_summary", 1)[1].split(
        "def start_proxy_check", 1
    )[0]

    assert 'setAccessibleName("Authorized proxy endpoints, one per line")' in proxy_ui
    assert "self.proxy_input_summary = QLabel" in proxy_ui
    assert "self.proxy_input.textChanged.connect(self._update_proxy_input_summary)" in proxy_ui
    assert "count_proxy_batch_entries(raw)" in summary
    assert "hard maximum 5,000" in summary
    assert "plan and service limits are checked before starting" in summary
    assert "actions_widget = QWidget()" in proxy_ui
    assert "actions_layout = QGridLayout(actions_widget)" in proxy_ui
    assert "controls.removeWidget(action_widget)" not in proxy_ui
    assert "actions_layout.addWidget(self.proxy_export_button, 0, 0)" in proxy_ui
    assert "actions_layout.addWidget(self.proxy_pdf_button, 3, 1)" in proxy_ui
    assert "export_scroll = QScrollArea()" in proxy_ui
    assert "setWidgetResizable(True)" in proxy_ui
    assert "setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)" in proxy_ui
    assert "export_scroll.setWidget(actions_panel)" in proxy_ui


def test_email_validator_uses_strict_validation_mx_checks_and_single_result_export():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class FFraudEmailWorker", 1)[1].split(
        "class ProviderLogoWorker", 1
    )[0]
    page = source.split("def _build_email_validator_tab", 1)[1].split(
        "def _build_reports_tab", 1
    )[0]
    assert "validate_email_address" in worker or "validate_email_address" in source
    assert "check_email_domain" in worker
    assert 'QPushButton("Export result CSV")' in page
    assert "export_ffraud_email_result" in source
    assert '"email_csv"' in source
