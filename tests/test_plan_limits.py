import pytest

from ipverity.services.plan_limits import (
    FREE_PLAN_MAX_PROXY_BATCH_ENTRIES,
    KEY_CONFIGURED_MAX_PROXY_BATCH_ENTRIES,
    count_proxy_batch_entries,
    proxy_batch_limit,
)


def test_free_plan_allows_exactly_100_entries_per_batch():
    assert proxy_batch_limit(has_api_key=False) == 100
    assert FREE_PLAN_MAX_PROXY_BATCH_ENTRIES == 100


def test_configured_intelligence_key_uses_existing_extended_batch_cap():
    assert proxy_batch_limit(has_api_key=True) == 5000
    assert KEY_CONFIGURED_MAX_PROXY_BATCH_ENTRIES == 5000


def test_count_proxy_batch_entries_ignores_blank_and_comment_lines():
    raw = "\n".join([
        "# proxies owned by my lab",
        "192.0.2.10:8080",
        "",
        "socks5://proxy.example.net:1080",
        "   # ignore this too",
        "user:pass@proxy.example.net:8081",
    ])
    assert count_proxy_batch_entries(raw) == 3


@pytest.mark.parametrize("value", [None, 1, b"192.0.2.1:8080", [], {}])
def test_count_proxy_batch_entries_rejects_non_text(value):
    with pytest.raises(ValueError, match="must be text"):
        count_proxy_batch_entries(value)


@pytest.mark.parametrize("value", [None, 1, "true", [], {}])
def test_proxy_batch_limit_rejects_non_boolean_key_state(value):
    with pytest.raises(ValueError, match="must be a boolean"):
        proxy_batch_limit(has_api_key=value)
