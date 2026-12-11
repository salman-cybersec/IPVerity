from pathlib import Path


def test_location_map_workers_are_owned_and_discovered_during_shutdown():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class LocationMapWorker", 1)[1].split(
        "def filter_lookup_history", 1
    )[0]
    startup = source.split("def show_result", 1)[1].split(
        'self._add_result_section("ISP, COMPANY & ASN"', 1
    )[0]
    shutdown = source.split("def _shutdown_background_workers", 1)[1].split(
        "def _stop_background_timers_for_shutdown", 1
    )[0]

    assert "def __init__(self, latitude: float, longitude: float, parent=None)" in worker
    assert "super().__init__(parent)" in worker
    assert "LocationMapWorker(latitude, longitude, self)" in startup
    assert "worker.finished.connect(worker.deleteLater)" in startup
    assert "self.findChildren(QThread)" in shutdown
    assert "worker.finished.connect(" in startup
    assert "worker.start()" in startup
    assert 'setattr(self, "_location_map_worker", None)' in startup


def test_location_map_callbacks_ignore_result_widgets_already_destroyed():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    startup = source.split("worker = LocationMapWorker", 1)[1].split(
        'self._add_result_section("ISP, COMPANY & ASN"', 1
    )[0]

    assert "def apply_map_image(" in startup
    assert "def apply_map_error(" in startup
    assert "except RuntimeError:" in startup
    assert "target.set_map_image(image)" in startup
    assert "target.setText(" in startup


def test_clear_history_database_deletion_runs_in_tracked_background_worker():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class _ClearHistoryWorker", 1)[1].split(
        "class _InvestigationCaseWorker", 1
    )[0]
    handler = source.split("def confirm_clear_history", 1)[1].split(
        "def _build_lookup_tab", 1
    )[0]

    assert "clear_history()" in worker
    assert "self.finished.emit()" in worker
    assert "self.failed.emit(" in worker
    assert "_ClearHistoryWorker()" in handler
    assert "self._start_thread(" in handler
    assert "self._history_clear_succeeded" in handler
    assert "self._history_clear_failed" in handler
    assert "self._history_clear_in_progress" in handler
    assert "clear_history()" not in handler


def test_history_clear_success_refreshes_existing_history_and_analytics_views():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    handler = source.split("def _history_clear_succeeded", 1)[1].split(
        "def _history_clear_failed", 1
    )[0]

    assert "self.refresh_history()" in handler
    assert "self.refresh_proxy_analytics()" in handler
    assert "Local lookup and proxy history cleared." in handler


def test_location_map_tile_requests_have_a_bounded_total_deadline():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class LocationMapWorker", 1)[1].split(
        "def filter_lookup_history", 1
    )[0]

    assert "tile_deadline = time.monotonic() + 8.0" in worker
    assert "remaining_seconds = tile_deadline - time.monotonic()" in worker
    assert "if remaining_seconds <= 0:" in worker
    assert "timeout=min(2.0, remaining_seconds)" in worker
    assert "self.isInterruptionRequested()" in worker
