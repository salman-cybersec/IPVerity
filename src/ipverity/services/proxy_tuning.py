"""Automatic batch-size-aware settings for proxy connectivity checks."""

from __future__ import annotations


def recommend_proxy_settings(entry_count: int) -> dict[str, int | float]:
    """Return bounded defaults without exposing tuning controls to end users.

    Large batches prioritize throughput. Timeouts are deliberately bounded and
    the checker must continue to classify timeouts as Slow/Unverified rather
    than confirmed dead proxies.
    """
    if isinstance(entry_count, bool) or not isinstance(entry_count, int) or entry_count < 0:
        raise ValueError("entry_count must be a non-negative integer.")
    if entry_count <= 50:
        return {"concurrency": 40, "timeout": 8.0, "connect_timeout": 4.0, "retry_attempts": 1}
    if entry_count <= 250:
        return {"concurrency": 80, "timeout": 7.0, "connect_timeout": 3.5, "retry_attempts": 1}
    if entry_count <= 1000:
        return {"concurrency": 150, "timeout": 6.0, "connect_timeout": 3.0, "retry_attempts": 1}
    return {"concurrency": 250, "timeout": 5.0, "connect_timeout": 2.5, "retry_attempts": 0}
