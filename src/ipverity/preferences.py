"""Validated local application preferences (no secrets)."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

DEFAULT_PREFERENCES = {"lookup_timeout": 8, "proxy_concurrency": 150, "theme": "Light", "private_service_url": "", "support_email_consent": False, "custom_provider_name": "", "custom_provider_url": "", "custom_provider_auth": "Bearer", "policy_accepted_version": "", "update_checks_enabled": True, "notifications_enabled": True, "notification_sound_enabled": True}


def preferences_path() -> Path:
    base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / ".local" / "share"))
    directory = base / "IPVerity"
    directory.mkdir(parents=True, exist_ok=True)
    return directory / "preferences.json"


def validate_preferences(value: dict[str, Any] | None) -> dict[str, Any]:
    source = value if isinstance(value, dict) else {}
    try:
        timeout = int(source.get("lookup_timeout", DEFAULT_PREFERENCES["lookup_timeout"]))
    except (TypeError, ValueError):
        timeout = DEFAULT_PREFERENCES["lookup_timeout"]
    try:
        concurrency = int(source.get("proxy_concurrency", DEFAULT_PREFERENCES["proxy_concurrency"]))
    except (TypeError, ValueError):
        concurrency = DEFAULT_PREFERENCES["proxy_concurrency"]
    theme = source.get("theme", DEFAULT_PREFERENCES["theme"])
    if theme not in {"Light", "Dark"}:
        theme = DEFAULT_PREFERENCES["theme"]
    return {
        "lookup_timeout": max(3, min(timeout, 60)),
        "proxy_concurrency": max(1, min(concurrency, 250)),
        "theme": theme,
        "private_service_url": str(source.get("private_service_url", "")).strip().rstrip("/")[:240],
        "support_email_consent": bool(source.get("support_email_consent", False)),
        "custom_provider_name": str(source.get("custom_provider_name", "")).strip()[:80],
        "custom_provider_url": str(source.get("custom_provider_url", "")).strip()[:500],
        "custom_provider_auth": source.get("custom_provider_auth") if source.get("custom_provider_auth") in {"Bearer", "x-api-key", "Key", "Query parameter"} else "Bearer",
        # Consent is not a secret, but it must survive validation and round trips.
        "policy_accepted_version": str(source.get("policy_accepted_version", "")).strip()[:80],\n        "update_checks_enabled": bool(source.get("update_checks_enabled", True)),\n        "notifications_enabled": bool(source.get("notifications_enabled", True)),\n        "notification_sound_enabled": bool(source.get("notification_sound_enabled", True)),
    }


def load_preferences(path: Path | None = None) -> dict[str, int]:
    target = path or preferences_path()
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return DEFAULT_PREFERENCES.copy()
    return validate_preferences(payload)


def save_preferences(value: dict[str, Any], path: Path | None = None) -> dict[str, Any]:
    target = path or preferences_path()
    safe = validate_preferences(value)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_suffix(target.suffix + ".tmp")
    temporary.write_text(json.dumps(safe, indent=2) + "\n", encoding="utf-8")
    temporary.replace(target)
    return safe
