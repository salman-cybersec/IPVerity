"""Application plan limits for bulk proxy batches."""

from __future__ import annotations

FREE_PLAN_MAX_PROXY_BATCH_ENTRIES = 100
KEY_CONFIGURED_MAX_PROXY_BATCH_ENTRIES = 5000


def has_supported_api_key(*keys: str | None) -> bool:
    """Return whether at least one supported provider credential is configured."""
    return any(isinstance(key, str) and bool(key.strip()) for key in keys)


def count_proxy_batch_entries(raw: str) -> int:
    """Count non-empty, non-comment proxy input lines."""
    if not isinstance(raw, str):
        raise ValueError("proxy batch input must be text")
    return sum(
        1 for line in raw.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )


def proxy_batch_limit(*, has_api_key: bool) -> int:
    """Return the per-run cap for the current local configuration."""
    if not isinstance(has_api_key, bool):
        raise ValueError("has_api_key must be a boolean")
    return (
        KEY_CONFIGURED_MAX_PROXY_BATCH_ENTRIES
        if has_api_key
        else FREE_PLAN_MAX_PROXY_BATCH_ENTRIES
    )
