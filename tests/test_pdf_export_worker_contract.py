from pathlib import Path


def test_pdf_report_generation_is_dispatched_to_a_background_worker():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class _ReportExportWorker", 1)[1].split(
        "class _ProxyAnalyticsWorker", 1
    )[0]

    assert "class _ReportExportWorker(QThread)" in source
    assert "export_dashboard_investigation_pdf(" in worker
    assert "export_dashboard_investigation_csv(" in worker
    assert "proxy_quality_analytics(period=period)" in worker
    assert "export_proxy_quality_analytics_pdf(" in worker
    assert "export_proxy_quality_analytics_csv(" in worker
    assert "_write_custom_report_file(" in worker
    assert "export_ip_lookup_pdf(" in worker
    assert "write_proxy_pdf(" in worker
    assert "export_ip_lookup_csv(" in worker
    assert "failure_summary_csv" in worker
    assert "proxy_txt" in worker
    assert "self.succeeded.emit(self.export_kind" in worker
    assert "self.failed.emit(self.export_kind" in worker
    assert "QMessageBox" not in worker
    assert ".setText(" not in worker


def test_major_pdf_export_handlers_do_not_build_reports_on_the_ui_thread():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    handlers = (
        ("def export_dashboard_investigation_pdf", "def _build_proxy_quality_tab"),
        ("def export_dashboard_investigation_csv", "def export_dashboard_investigation_pdf"),
        ("def export_custom_report", "def refresh_proxy_analytics"),
        ("def export_proxy_quality_analytics", "def export_proxy_quality_analytics_pdf"),
        ("def export_proxy_quality_analytics_pdf", "def start_cloudflare_usage_refresh"),
        ("def export_auth_proxy_pdf", "def show_auth_proxy_cancelled"),
        ("def export_ip_lookup_pdf_report", "def show_error"),
        ("def export_ip_lookup_csv_report", "def export_ip_lookup_pdf_report"),
        ("def export_working_proxies_adspower", "def export_quality_proxy_csv"),
        ("def export_proxy_failure_summary_csv", "def export_proxy_pdf"),
        ("def export_quality_proxy_pdf", "def export_failed_proxy_pdf"),
        ("def export_failed_proxy_pdf", "def export_failed_proxy_csv"),
        ("def export_proxy_pdf", "def refresh_proxy_failure_filter_options"),
    )
    for start, end in handlers:
        body = source.split(start, 1)[1].split(end, 1)[0]
        assert "_start_report_export(" in body
        assert "write_proxy_pdf(" not in body
        assert "export_ip_lookup_pdf(" not in body
        assert "export_dashboard_investigation_pdf(" not in body
        assert "export_dashboard_investigation_csv(" not in body
        assert "_collect_custom_report_sections(" not in body
        assert "export_proxy_quality_analytics_pdf(" not in body


def test_pdf_export_worker_is_tracked_and_ui_callbacks_stay_on_main_window():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    starter = source.split("def _start_report_export", 1)[1].split(
        "def _finish_report_export", 1
    )[0]
    callbacks = source.split("def _report_export_succeeded", 1)[1].split(
        "def _report_export_failed", 1
    )[0]

    assert "_ReportExportWorker(" in starter
    assert "worker.finished.connect" in starter
    assert "worker.start()" in starter
    assert "worker.succeeded.connect" in starter
    assert "worker.failed.connect" in starter
    assert "self.statusBar().showMessage" in callbacks


def test_user_guide_pdf_composition_runs_in_worker_after_ui_screenshot_capture():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class _ReportExportWorker", 1)[1].split(
        "class _InvestigationCaseWorker", 1
    )[0]
    handler = source.split("def _export_help_pdf", 1)[1].split(
        "def _position_support_button", 1
    )[0]

    assert 'self.export_kind == "guide_pdf"' in worker
    assert 'doc.build(self.payload["story"])' in worker
    assert "with atomic_pdf_path(self.path)" in worker
    assert 'self._start_report_export(' in handler
    assert "page_widget.grab()" in handler
    assert "document.build(story)" not in handler
    assert '"temporary_dir": str(temporary_dir)' in handler
    assert "self.main_tabs.setCurrentIndex(original_tab)" in handler
