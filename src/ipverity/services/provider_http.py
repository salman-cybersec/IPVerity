"""Shared, bounded HTTP access for public IP intelligence providers."""

from __future__ import annotations

import threading
import time
from typing import Any

import httpx

# Keep aggregate provider traffic bounded across simultaneous bulk IP lookups.
_PROVIDER_REQUEST_SLOTS = threading.BoundedSemaphore(8)
_RETRYABLE_STATUSES = {429, 503}


def provider_get(url: str, **kwargs: Any) -> httpx.Response:
    """Make a provider request with a global concurrency cap and one bounded retry."""
    with _PROVIDER_REQUEST_SLOTS:
        for attempt in range(2):
            response = httpx.get(url, **kwargs)
            if getattr(response, "status_code", 200) not in _RETRYABLE_STATUSES or attempt:
                return response
            retry_after = getattr(response, "headers", {}).get("Retry-After", "")
            try:
                delay = float(retry_after)
            except (TypeError, ValueError):
                delay = 0.25
            time.sleep(max(0.0, min(delay, 1.0)))
        return response
