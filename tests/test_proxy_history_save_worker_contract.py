from pathlib import Path


def test_proxy_history_persistence_runs_in_a_child_worker():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class _ProxyHistorySaveWorker", 1)[1].split(
        "class _ProxyAnalyticsWorker", 1
    )[0]
    assert "class _ProxyHistorySaveWorker(QThread)" in source
    assert "save_proxy_checks(self.results)" in worker
    assert "self.succeeded.emit" in worker
    assert "self.failed.emit" in worker
    assert "QMessageBox" not in worker
    assert ".setText(" not in worker


def test_all_completed_proxy_batch_paths_dispatch_history_save_asynchronously():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    handlers = (
        ("def show_auth_proxy_results", "def export_auth_proxy_csv"),
        ("def show_proxy_cancelled_with_results", "def show_proxy_error"),
        ("def show_proxy_results", "def export_proxy_csv"),
    )
    for start, end in handlers:
        body = source.split(start, 1)[1].split(end, 1)[0]
        assert "_start_proxy_history_save(" in body
        assert "save_proxy_checks(" not in body


def test_proxy_history_save_worker_is_tracked_and_refreshes_saved_views_after_success():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    starter = source.split("def _start_proxy_history_save", 1)[1].split(
        "def _proxy_history_save_succeeded", 1
    )[0]
    success = source.split("def _proxy_history_save_succeeded", 1)[1].split(
        "def _proxy_history_save_failed", 1
    )[0]
    shutdown = source.split("def _shutdown_background_workers", 1)[1].split(
        "def _stop_background_timers_for_shutdown", 1
    )[0]

    assert "_ProxyHistorySaveWorker(" in starter
    assert "worker.start()" in starter
    assert "worker.finished.connect" in starter
    assert "self.refresh_dashboard()" in success
    assert "self.refresh_history()" in success
    assert "self.refresh_proxy_analytics()" in success
    assert "self.findChildren(QThread)" in shutdown
