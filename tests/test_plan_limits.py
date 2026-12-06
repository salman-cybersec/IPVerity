import pytest

from ipverity.services.plan_limits import (
    FREE_PLAN_MAX_PROXY_BATCH_ENTRIES,
    KEY_CONFIGURED_MAX_PROXY_BATCH_ENTRIES,
    count_proxy_batch_entries,
    has_supported_api_key,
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


@pytest.mark.parametrize(
    "provider,credential",
    [
        ("FFraud free-tier key", "ffraud-free-key"),
        ("IPQualityScore key", "ipqs-key"),
        ("ProxyCheck.io key", "proxycheck-key"),
        ("AbuseIPDB key", "abuseipdb-key"),
    ],
)
def test_any_supported_provider_key_enables_extended_batch(provider, credential):
    assert has_supported_api_key(credential), provider
    assert proxy_batch_limit(has_api_key=has_supported_api_key(credential)) == 5000


def test_no_provider_key_keeps_free_batch_at_100_with_unlimited_repeats():
    assert has_supported_api_key(None, "", "   ") is False
    assert proxy_batch_limit(has_api_key=False) == 100
    # The limit function is per batch only; it stores no cumulative usage.
    assert [proxy_batch_limit(has_api_key=False) for _ in range(10)] == [100] * 10
