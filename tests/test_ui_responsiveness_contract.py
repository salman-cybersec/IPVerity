from pathlib import Path


def test_dashboard_and_proxy_analytics_reads_run_in_background_workers():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    dashboard_request = source.split("def refresh_dashboard", 1)[1].split(
        "def _dashboard_refresh_failed", 1
    )[0]
    proxy_request = source.split("def refresh_proxy_analytics", 1)[1].split(
        "def _proxy_analytics_failed", 1
    )[0]

    assert "_DashboardRefreshWorker(" in dashboard_request
    assert "dashboard_snapshot(" not in dashboard_request
    assert "recent_lookups(" not in dashboard_request
    assert "_ProxyAnalyticsWorker(" in proxy_request
    assert "proxy_quality_analytics(" not in proxy_request


def test_dashboard_worker_reads_storage_off_the_ui_thread():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class _DashboardRefreshWorker", 1)[1].split(
        "class _ProxyAnalyticsWorker", 1
    )[0]
    assert "class _DashboardRefreshWorker(QThread)" in source
    assert "dashboard_snapshot(period=self.period)" in worker
    assert "lookup_rows = all_lookup_history(start_date=start_date)" in worker
    assert 'if self.period in {"7d", "30d"}:' in worker
    assert "prepare_dashboard_refresh_payload(self.period, snapshot, lookup_rows)" in worker
    assert "self.succeeded.emit(" in worker


def test_proxy_analytics_worker_reads_both_periods_off_the_ui_thread():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class _ProxyAnalyticsWorker", 1)[1].split(
        "class _SupportChatWorker", 1
    )[0]
    assert "class _ProxyAnalyticsWorker(QThread)" in source
    assert "proxy_quality_analytics(period=self.quality_period)" in worker
    assert "proxy_quality_analytics(period=self.network_period)" in worker


def test_background_workers_are_accounted_for_during_window_close():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    close_event = source.split("def closeEvent", 1)[1].split(
        "def _close_when_background_workers_done", 1
    )[0]
    close_wait = source.split("def _close_when_background_workers_done", 1)[1].split(
        "def _close_after_support_email_worker", 1
    )[0]
    worker_registry = source.split("def _shutdown_background_workers", 1)[1].split(
        "def _stop_background_timers_for_shutdown", 1
    )[0]
    assert "_shutdown_background_workers()" in close_event
    assert "_shutdown_background_workers()" in close_wait
    assert '"_dashboard_refresh_worker"' in worker_registry
    assert '"_proxy_analytics_worker"' in worker_registry
    assert "worker.isRunning()" in worker_registry


def test_background_refresh_workers_report_errors_without_touching_widgets():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    dashboard_worker = source.split("class _DashboardRefreshWorker", 1)[1].split(
        "class _ProxyAnalyticsWorker", 1
    )[0]
    proxy_worker = source.split("class _ProxyAnalyticsWorker", 1)[1].split(
        "class _SupportChatWorker", 1
    )[0]
    assert "self.failed.emit(str(exc)[:240])" in dashboard_worker
    assert "self.failed.emit(str(exc)[:240])" in proxy_worker
    assert "self.quality_summary" not in dashboard_worker
    assert "self.quality_summary" not in proxy_worker
