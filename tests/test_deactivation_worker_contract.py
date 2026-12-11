from pathlib import Path


def test_activation_removal_service_calls_run_in_background_worker():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class _DeactivationWorker", 1)[1].split(
        "class _LicenseStatusWorker", 1
    )[0]
    assert "class _DeactivationWorker(QThread)" in source
    assert "get_private_device_token()" in worker
    assert "deactivate_private_license(device_token=token)" in worker
    assert "delete_private_device_token()" in worker
    assert "self.succeeded.emit()" in worker
    assert "self.failed.emit(str(exc)[:200])" in worker


def test_activation_removal_handler_only_starts_background_worker():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    handler = source.split("def remove_activation_key", 1)[1].split(
        "def _deactivation_succeeded", 1
    )[0]
    assert "_DeactivationWorker(self)" in handler
    assert "worker.start()" in handler
    assert "get_private_device_token(" not in handler
    assert "deactivate_private_license(" not in handler
    assert "delete_private_device_token(" not in handler
    assert "worker.succeeded.connect(self._deactivation_succeeded)" in handler
    assert "worker.failed.connect(self._deactivation_failed)" in handler
    assert "worker.finished.connect(self._deactivation_worker_finished)" in handler
