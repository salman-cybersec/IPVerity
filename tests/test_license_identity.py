from __future__ import annotations

import re

from ipverity.services import license_identity


def test_device_fingerprint_is_sha256_of_namespaced_machine_identity(monkeypatch):
    monkeypatch.setattr(license_identity, "_machine_identity", lambda: "windows-machine-guid:example")
    value = license_identity.device_fingerprint()
    assert re.fullmatch(r"[a-f0-9]{64}", value)
    assert value == license_identity.device_fingerprint()


def test_device_fingerprint_does_not_return_raw_machine_identifier(monkeypatch):
    monkeypatch.setattr(license_identity, "_machine_identity", lambda: "windows-machine-guid:secret-machine-guid")
    value = license_identity.device_fingerprint()
    assert "secret-machine-guid" not in value
