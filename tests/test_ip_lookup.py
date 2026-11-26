import pytest

from ipverity.services.ip_lookup import normalize_ip


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("8.8.8.8", "8.8.8.8"),
        (" 1.1.1.1 ", "1.1.1.1"),
        ("2606:4700:4700::1111", "2606:4700:4700::1111"),
    ],
)
def test_normalize_public_ip(value, expected):
    assert normalize_ip(value) == expected


@pytest.mark.parametrize("value", ["", "not-an-ip", "192.168.1.1", "127.0.0.1", "::1"])
def test_reject_invalid_or_non_global_ip(value):
    with pytest.raises(ValueError):
        normalize_ip(value)
