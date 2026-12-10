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
