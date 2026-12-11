from pathlib import Path


def test_location_map_workers_are_owned_and_discovered_during_shutdown():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class LocationMapWorker", 1)[1].split(
        "def filter_lookup_history", 1
    )[0]
    startup = source.split("worker = LocationMapWorker", 1)[1].split(
        'self._add_result_section("ISP, COMPANY & ASN"', 1
    )[0]
    shutdown = source.split("def _shutdown_background_workers", 1)[1].split(
        "def _stop_background_timers_for_shutdown", 1
    )[0]

    assert "def __init__(self, latitude: float, longitude: float, parent=None)" in worker
    assert "super().__init__(parent)" in worker
    assert "worker = LocationMapWorker(latitude, longitude, self)" in startup
    assert "worker.finished.connect(worker.deleteLater)" in startup
    assert "self.findChildren(QThread)" in shutdown
    assert "worker.finished.connect(" in startup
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
