from pathlib import Path

def test_shutdown_stops_periodic_timers_before_waiting_for_workers():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    stop_timers = source.split("def _stop_background_timers_for_shutdown", 1)[1].split(
        "def closeEvent", 1
    )[0]
    close_event = source.split("def closeEvent", 1)[1].split(
        "def _close_when_background_workers_done", 1
    )[0]
    for timer_name in ("_support_email_retry_timer", "_update_check_timer", "_license_check_timer", "_news_timer"):
        assert timer_name in stop_timers
    assert "_stop_background_timers_for_shutdown()" in close_event

def test_shutdown_discovers_all_child_qthreads_not_only_named_workers():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    shutdown = source.split("def _shutdown_background_workers", 1)[1].split(
        "def _stop_background_timers_for_shutdown", 1
    )[0]
    assert "self.findChildren(QThread)" in shutdown
    assert "candidates.extend(self.findChildren(QThread))" in shutdown
    assert "candidates.extend(getattr(self, \"_news_article_workers\", []))" in shutdown


def test_shutdown_stops_all_child_qtimers_and_known_unparented_timers():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    stop_timers = source.split("def _stop_background_timers_for_shutdown", 1)[1].split(
        "def closeEvent", 1
    )[0]
    assert "self.findChildren(QTimer)" in stop_timers
    assert "timer.stop()" in stop_timers
    for timer_name in (
        "_timer", "_proxy_live_timer", "_proxy_filter_timer",
        "_support_email_retry_timer", "_update_check_timer",
        "_license_check_timer", "_news_timer",
    ):
        assert timer_name in stop_timers

def test_navigation_signal_only_queues_work_and_latest_tab_wins():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    handler = source.split("def _handle_main_tab_changed", 1)[1].split(
        "def _queue_navigation_change", 1
    )[0]
    queue = source.split("def _queue_navigation_change", 1)[1].split(
        "def _dispatch_queued_navigation_change", 1
    )[0]
    dispatch = source.split("def _dispatch_queued_navigation_change", 1)[1].split(
        "def _show_license_navigation_notice", 1
    )[0]
    assert "self._queue_navigation_change(index)" in handler
    assert "QTimer.singleShot(0, self._dispatch_queued_navigation_change)" in queue
    assert "_pending_navigation_index = int(index)" in queue
    assert "_navigation_dispatch_scheduled" in queue
    assert "tabs.currentIndex() != index" in dispatch
    assert "self._maybe_load_provider_logos(index)" in dispatch


def test_navigation_and_refresh_callbacks_are_ignored_during_shutdown():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    queue = source.split("def _queue_navigation_change", 1)[1].split(
        "def _dispatch_queued_navigation_change", 1
    )[0]
    dashboard = source.split("def refresh_dashboard(self)", 1)[1].split(
        "def _dashboard_refresh_failed", 1
    )[0]
    proxy = source.split("def refresh_proxy_analytics(self)", 1)[1].split(
        "def _proxy_analytics_failed", 1
    )[0]
    assert 'getattr(self, "_is_shutting_down", False)' in queue
    assert 'getattr(self, "_is_shutting_down", False)' in dashboard
    assert 'getattr(self, "_is_shutting_down", False)' in proxy
