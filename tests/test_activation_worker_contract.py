from pathlib import Path


def test_activation_network_request_runs_in_a_background_worker():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class _ActivationWorker", 1)[1].split(
        "class _LicenseStatusWorker", 1
    )[0]
    assert "class _ActivationWorker(QThread)" in source
    assert "activate_private_license(" in worker
    assert "save_private_device_token(token)" in worker
    assert "self.succeeded.emit(license_info)" in worker
    assert "self.failed.emit(str(exc)[:200])" in worker


def test_activation_button_handler_never_performs_network_validation_on_ui_thread():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    handler = source.split("def connect_activation_key", 1)[1].split(
        "def _activation_succeeded", 1
    )[0]
    assert "_ActivationWorker(key, self)" in handler
    assert "worker.start()" in handler
    assert "activate_private_license(" not in handler
    assert "device_fingerprint(" not in handler
    assert "QApplication.processEvents()" not in handler
    assert "worker.succeeded.connect(self._activation_succeeded)" in handler
    assert "worker.failed.connect(self._activation_failed)" in handler
    assert "worker.finished.connect(self._activation_worker_finished)" in handler
