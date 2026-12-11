from pathlib import Path


def test_history_refresh_database_queries_run_in_worker():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    request = source.split("def refresh_history", 1)[1].split(
        "def _start_history_refresh_worker", 1
    )[0]
    worker = source.split("class _HistoryRefreshWorker", 1)[1].split(
        "class _ProxyAnalyticsWorker", 1
    )[0]

    assert "_HistoryRefreshWorker(" not in request
    assert "search_lookup_history(" not in request
    assert "search_proxy_history(" not in request
    assert "recent_lookups(" not in request
    assert "search_lookup_history(" in worker
    assert "search_proxy_history(" in worker
    assert "recent_lookups(500)" in worker
    assert "self.succeeded.emit({" in worker


def test_history_refresh_coalesces_new_requests_while_worker_runs():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    request = source.split("def refresh_history", 1)[1].split(
        "def _start_history_refresh_worker", 1
    )[0]
    finish = source.split("def _finish_history_refresh", 1)[1].split(
        "def _history_refresh_failed", 1
    )[0]

    assert "worker.isRunning()" in request
    assert "self._history_refresh_request = request" in request
    assert "self._history_refresh_pending = True" in request
    assert "self._start_history_refresh_worker(request)" in finish


def test_history_worker_results_are_ignored_when_stale():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    apply_result = source.split("def _apply_history_refresh", 1)[1].split(
        "def previous_lookup_history_page", 1
    )[0]

    assert 'payload.get("generation") != self._history_refresh_generation' in apply_result
    assert "return" in apply_result


def test_history_worker_is_included_in_safe_shutdown_tracking():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    registry = source.split("def _shutdown_background_workers", 1)[1].split(
        "def _stop_background_timers_for_shutdown", 1
    )[0]

    assert '"_history_refresh_worker"' in registry
    assert "self.findChildren(QThread)" in registry
