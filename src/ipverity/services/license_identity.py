"""Stable per-installation machine fingerprint for single-PC license binding."""
from __future__ import annotations

import hashlib
import platform
from pathlib import Path


def _machine_identity() -> str:
    """Read an OS installation identifier; never expose the raw value to the server."""
    if platform.system() == "Windows":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Cryptography",
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            ) as key:
                value, _ = winreg.QueryValueEx(key, "MachineGuid")
                if isinstance(value, str) and value.strip():
                    return "windows-machine-guid:" + value.strip().lower()
        except (OSError, ImportError):
            pass

    for candidate in (Path("/etc/machine-id"), Path("/var/lib/dbus/machine-id")):
        try:
            value = candidate.read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if value:
            return platform.system().lower() + "-machine-id:" + value.lower()

    raise RuntimeError(
        "IPVerity could not read this PC's stable machine identifier. "
        "Check Windows MachineGuid access and try again."
    )


def device_fingerprint() -> str:
    """Return a SHA-256 fingerprint; the underlying OS identifier is never transmitted."""
    identity = _machine_identity()
    return hashlib.sha256(("IPVerity-license-v1:" + identity).encode("utf-8")).hexdigest()
