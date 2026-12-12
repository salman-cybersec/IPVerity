from pathlib import Path


def test_complete_history_exports_run_database_reads_and_writes_in_worker():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class _HistoryExportWorker", 1)[1].split(
        "class _ProxyAnalyticsWorker", 1
    )[0]
    lookup_handler = source.split("def export_lookup_history_csv", 1)[1].split(
        "def export_proxy_history_csv", 1
    )[0]
    proxy_handler = source.split("def export_proxy_history_csv", 1)[1].split(
        "def _start_history_export", 1
    )[0]

    assert "all_lookup_history(" in worker
    assert "export_ip_lookup_history_csv(" in worker
    assert "all_proxy_history(" in worker
    assert "write_proxy_csv(" in worker
    assert "all_lookup_history(" not in lookup_handler
    assert "all_proxy_history(" not in proxy_handler
    assert "_start_history_export(" in lookup_handler
    assert "_start_history_export(" in proxy_handler


def test_history_export_worker_reports_empty_success_and_failure_without_widget_access():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class _HistoryExportWorker", 1)[1].split(
        "class _ProxyAnalyticsWorker", 1
    )[0]

    assert "self.empty.emit(self.export_kind)" in worker
    assert "self.succeeded.emit(self.export_kind, int(count))" in worker
    assert "self.failed.emit(self.export_kind, str(exc)[:240])" in worker
    assert "QMessageBox" not in worker
    assert ".setText(" not in worker


def test_history_export_worker_is_parented_and_prevents_duplicate_exports():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    starter = source.split("def _start_history_export", 1)[1].split(
        "def _finish_history_export", 1
    )[0]

    assert "current.isRunning()" in starter
    assert "_HistoryExportWorker(" in starter
    assert "end_date, path, self" in starter
    assert "worker.start()" in starter
    assert "worker.finished.connect" in starter


def test_lookup_history_pdf_export_is_run_by_history_worker():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class _HistoryExportWorker", 1)[1].split(
        "def _write_custom_report_file", 1
    )[0]
    assert 'self.export_kind == "lookup_pdf"' in worker
    assert "export_ip_lookup_history_pdf(rows, self.path)" in worker
