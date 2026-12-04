import pytest

from ipverity.services.proxy_tuning import recommend_proxy_settings


@pytest.mark.parametrize(
    ("count", "expected_concurrency"),
    [(0, 40), (50, 40), (51, 80), (250, 80), (251, 150), (1000, 150), (1001, 250), (5000, 250)],
)
def test_recommend_proxy_settings_scales_with_batch_size(count, expected_concurrency):
    settings = recommend_proxy_settings(count)
    assert settings["concurrency"] == expected_concurrency
    assert 1 <= settings["concurrency"] <= 250
    assert 0.2 <= settings["connect_timeout"] <= settings["timeout"] <= 30
    assert 0 <= settings["retry_attempts"] <= 2


@pytest.mark.parametrize("value", [-1, 1.5, True, "50", None])
def test_recommend_proxy_settings_rejects_invalid_counts(value):
    with pytest.raises(ValueError):
        recommend_proxy_settings(value)
