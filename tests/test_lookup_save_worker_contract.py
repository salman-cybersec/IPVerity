from pathlib import Path


def test_lookup_history_persistence_uses_a_background_worker():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class _LookupHistorySaveWorker", 1)[1].split(
        "class _ProxyHistorySaveWorker", 1
    )[0]
    starter = source.split("def _start_lookup_history_save", 1)[1].split(
        "def _lookup_history_save_succeeded", 1
    )[0]
    success = source.split("def _lookup_history_save_succeeded", 1)[1].split(
        "def _lookup_history_save_failed", 1
    )[0]

    assert "class _LookupHistorySaveWorker(QThread)" in source
    assert "save_lookup(self.result)" in worker
    assert "worker.start()" in starter
    assert "worker.finished.connect" in starter
    assert "self.refresh_dashboard()" in success
    assert "self.refresh_history()" in success


def test_lookup_result_handlers_do_not_write_to_sqlite_on_the_ui_thread():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    for start, end in (
        ("def show_proxy_detector_result", "def _build_proxy_detector_result"),
        ("def show_result", "def show_error"),
    ):
        body = source.split(start, 1)[1].split(end, 1)[0]
        assert "_start_lookup_history_save(result)" in body
        assert "save_lookup(" not in body


def test_bulk_email_csv_export_uses_the_tracked_report_worker():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class _ReportExportWorker", 1)[1].split(
        "class _LookupHistorySaveWorker", 1
    )[0]
    handler = source.split("def export_bulk_email_csv", 1)[1].split(
        "def _build_email_validator_tab", 1
    )[0]

    assert 'self.export_kind == "email_csv"' in worker
    assert '"Email", "Domain", "Result", "Detail"' in worker
    assert '_start_report_export(' in handler
    assert 'with open(' not in handler
