from pathlib import Path


def test_pdf_report_generation_is_dispatched_to_a_background_worker():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class _PdfExportWorker", 1)[1].split(
        "class _ProxyAnalyticsWorker", 1
    )[0]

    assert "class _PdfExportWorker(QThread)" in source
    assert "export_dashboard_investigation_pdf(" in worker
    assert "proxy_quality_analytics(period=period)" in worker
    assert "export_proxy_quality_analytics_pdf(" in worker
    assert "export_ip_lookup_pdf(" in worker
    assert "write_proxy_pdf(" in worker
    assert "self.succeeded.emit(self.export_kind" in worker
    assert "self.failed.emit(self.export_kind" in worker
    assert "QMessageBox" not in worker
    assert ".setText(" not in worker


def test_major_pdf_export_handlers_do_not_build_reports_on_the_ui_thread():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    handlers = (
        ("def export_dashboard_investigation_pdf", "def _build_proxy_quality_tab"),
        ("def export_proxy_quality_analytics_pdf", "def start_cloudflare_usage_refresh"),
        ("def export_auth_proxy_pdf", "def show_auth_proxy_cancelled"),
        ("def export_ip_lookup_pdf_report", "def show_error"),
        ("def export_quality_proxy_pdf", "def export_failed_proxy_pdf"),
        ("def export_failed_proxy_pdf", "def export_failed_proxy_csv"),
        ("def export_proxy_pdf", "def refresh_proxy_failure_filter_options"),
    )
    for start, end in handlers:
        body = source.split(start, 1)[1].split(end, 1)[0]
        assert "_start_pdf_export(" in body
        assert "write_proxy_pdf(" not in body
        assert "export_ip_lookup_pdf(" not in body
        assert "export_dashboard_investigation_pdf(" not in body
        assert "export_proxy_quality_analytics_pdf(" not in body


def test_pdf_export_worker_is_tracked_and_ui_callbacks_stay_on_main_window():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    starter = source.split("def _start_pdf_export", 1)[1].split(
        "def _finish_pdf_export", 1
    )[0]
    callbacks = source.split("def _pdf_export_succeeded", 1)[1].split(
        "def _pdf_export_failed", 1
    )[0]

    assert "_PdfExportWorker(" in starter
    assert "worker.finished.connect" in starter
    assert "worker.start()" in starter
    assert "worker.succeeded.connect" in starter
    assert "worker.failed.connect" in starter
    assert "self.statusBar().showMessage" in callbacks
