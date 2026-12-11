from pathlib import Path


def test_location_map_worker_is_window_owned_and_shutdown_discoverable():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    startup = source.split("worker = LocationMapWorker", 1)[1].split(
        "self._add_result_section", 1
    )[0]
    shutdown = source.split("def _shutdown_background_workers", 1)[1].split(
        "def _stop_background_timers_for_shutdown", 1
    )[0]
    worker = source.split("class LocationMapWorker", 1)[1].split(
        "class ProviderLogoWorker", 1
    )[0]

    assert "LocationMapWorker(latitude, longitude, self)" in source
    assert "self._location_map_worker = worker" in startup
    assert "worker.finished.connect(worker.deleteLater)" in startup
    assert "findChildren(QThread)" in shutdown
    assert "super().__init__(parent)" in worker


def test_location_map_callbacks_tolerate_replaced_or_deleted_result_widgets():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    startup = source.split("worker = LocationMapWorker", 1)[1].split(
        "self._add_result_section", 1
    )[0]

    assert "def apply_map_image(" in startup
    assert "target.set_map_image(image)" in startup
    assert "def apply_map_error(" in startup
    assert "except RuntimeError:" in startup
    assert 'getattr(self, "_is_shutting_down", False)' in source
    assert "if getattr(self, \"_location_map_worker\", None) is current" in startup
