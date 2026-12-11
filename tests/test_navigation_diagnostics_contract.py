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


def test_all_background_worker_entrypoints_refuse_new_work_during_shutdown():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    guarded_methods = {
        "_check_for_updates": "worker = self._update_check_worker",
        "_start_update_download": "token = get_private_device_token()",
        "_schedule_daily_license_check": "now = datetime.now(timezone.utc)",
        "_run_daily_license_check": "self._refresh_license_status()",
        "_refresh_license_status": 'worker = getattr(self, "_license_status_worker", None)',
        "_deliver_pending_support_emails": "if self._support_email_thread",
        "_start_online_support_request": 'ticket_id = getattr(self, "current_support_ticket_id", None)',
        "start_news_refresh": "if self._news_thread is not None",
        "_start_thread": "thread = QThread(self)",
    }
    for method, first_work in guarded_methods.items():
        body = source.split(f"def {method}(", 1)[1].split("\n    def ", 1)[0]
        shutdown_guard = 'getattr(self, "_is_shutting_down", False)'
        combined_policy_guard = "not self._policy_is_accepted() or getattr(self, \"_is_shutting_down\", False)"
        assert shutdown_guard in body, method
        assert combined_policy_guard in body or f'if {shutdown_guard}:' in body, method
        guard_position = body.find(combined_policy_guard)
        if guard_position < 0:
            guard_position = body.find(f'if {shutdown_guard}:')
        assert guard_position < body.index(first_work), method


def test_support_outbox_does_not_restart_after_shutdown():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    clear_worker = source.split("def _clear_support_email_worker", 1)[1].split(
        "def _auto_close_inactive_support_ticket", 1
    )[0]
    assert 'not getattr(self, "_is_shutting_down", False)' in clear_worker


def test_location_map_worker_is_not_started_during_shutdown():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    location = source.split("def show_result", 1)[1].split(
        'self._add_result_section("ISP, COMPANY & ASN"', 1
    )[0]
    assert 'getattr(self, "_is_shutting_down", False)' in location
    assert location.index('getattr(self, "_is_shutting_down", False)') < location.index("worker.start()")


def test_generic_worker_registry_tracks_concurrent_tasks_independently():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    init = source.split("class MainWindow", 1)[1].split("def _check_for_updates", 1)[0]
    start = source.split("def _start_thread", 1)[1].split(
        "def _release_background_task", 1
    )[0]
    release = source.split("def _release_background_task", 1)[1].split(
        "def _clear_worker_reference", 1
    )[0]
    shutdown = source.split("def _shutdown_background_workers", 1)[1].split(
        "def _stop_background_timers_for_shutdown", 1
    )[0]
    assert "self._background_tasks: dict[int, tuple[QThread, QObject]] = {}" in init
    assert "self._background_tasks[id(thread)] = (thread, worker)" in start
    assert "self._release_background_task(task_thread, task_worker)" in start
    assert "self._background_tasks.pop(id(thread), None)" in release
    assert "if getattr(self, \"_thread\", None) is thread:" in release
    assert "if getattr(self, \"_worker\", None) is worker:" in release
    assert "thread for thread, _worker in getattr(self, \"_background_tasks\", {}).values()" in shutdown


def test_generic_worker_startup_keeps_shutdown_guard_before_registration():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    start = source.split("def _start_thread", 1)[1].split(
        "def _release_background_task", 1
    )[0]
    guard = 'if getattr(self, "_is_shutting_down", False):'
    assert guard in start
    assert start.index(guard) < start.index("self._background_tasks[id(thread)] = (thread, worker)")


def test_crash_logging_captures_python_thread_and_unraisable_exceptions():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    logging_setup = source.split("def _configure_crash_logging", 1)[1].split(
        "def main", 1
    )[0]
    assert "threading.excepthook" in logging_setup
    assert "previous_thread_hook(args)" in logging_setup
    assert "sys.unraisablehook" in logging_setup
    assert "previous_unraisable_hook(args)" in logging_setup
    assert "exc_info=(args.exc_type, args.exc_value, args.exc_traceback)" in logging_setup


def test_crash_logging_captures_qt_runtime_messages_with_context():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    logging_setup = source.split("def _configure_crash_logging", 1)[1].split(
        "def main", 1
    )[0]
    assert "qInstallMessageHandler(_log_qt_message)" in logging_setup
    assert "logger.warning" in logging_setup
    assert "logger.error" in logging_setup
    assert "logger.critical" in logging_setup
    assert "context.file" in logging_setup or 'getattr(context, "file", None)' in logging_setup


def test_crash_logging_hooks_are_installed_only_once():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    logging_setup = source.split("def _configure_crash_logging", 1)[1].split(
        "def main", 1
    )[0]
    assert 'getattr(sys.excepthook, "_ipverity_wrapped", False)' in logging_setup
    assert 'getattr(previous_thread_hook, "_ipverity_wrapped", False)' in logging_setup
    assert 'getattr(previous_unraisable_hook, "_ipverity_wrapped", False)' in logging_setup


def test_generic_worker_execution_is_guarded_and_thread_always_quits():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    guard = source.split("class _WorkerExecutionGuard", 1)[1].split(
        "class _DashboardRefreshWorker", 1
    )[0]
    start = source.split("def _start_thread", 1)[1].split(
        "def _release_background_task", 1
    )[0]
    assert "run_method()" in guard
    assert "except BaseException as exc:" in guard
    assert 'getattr(self.worker, "failed", None)' in guard
    assert "self.thread.quit()" in guard
    assert "execution_guard = _WorkerExecutionGuard(worker, thread)" in start
    assert "thread.started.connect(execution_guard.run)" in start
    assert "thread.finished.connect(execution_guard.deleteLater)" in start


def test_generic_worker_guard_reports_unexpected_failures_to_existing_signal():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    guard = source.split("class _WorkerExecutionGuard", 1)[1].split(
        "class _DashboardRefreshWorker", 1
    )[0]
    assert "failed.emit(str(exc)[:240])" in guard
    assert 'logging.getLogger("ipverity.worker").exception' in guard
