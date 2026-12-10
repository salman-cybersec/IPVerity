"""Stable hardware-based fingerprint for single-PC license binding."""
from __future__ import annotations

import hashlib
from functools import lru_cache
import platform
import re
import subprocess
from pathlib import Path


@lru_cache(maxsize=1)
def _machine_identity() -> str:
    """Read a hardware UUID that survives a Windows reinstall when hardware is unchanged."""
    if platform.system() == "Windows":
        command = "(Get-CimInstance -ClassName Win32_ComputerSystemProduct).UUID"
        try:
            result = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            system_uuid = result.stdout.strip().lower()
        except (OSError, subprocess.SubprocessError):
            system_uuid = ""
        invalid_uuids = {
            "00000000-0000-0000-0000-000000000000",
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
        }
        if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", system_uuid) and system_uuid not in invalid_uuids:
            return "windows-system-uuid:" + system_uuid
        raise RuntimeError(
            "IPVerity could not read this PC's hardware UUID. "
            "The license cannot be safely bound to this device; contact support."
        )

    for candidate in (Path("/etc/machine-id"), Path("/var/lib/dbus/machine-id")):
        try:
            value = candidate.read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if value:
            return platform.system().lower() + "-machine-id:" + value.lower()

    raise RuntimeError("IPVerity could not read a stable hardware identifier for this PC.")


def device_fingerprint() -> str:
    """Return a SHA-256 fingerprint; the raw hardware identifier is never transmitted."""
    identity = _machine_identity()
    return hashlib.sha256(("IPVerity-license-v1:" + identity).encode("utf-8")).hexdigest()
