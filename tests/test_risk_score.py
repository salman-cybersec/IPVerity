import pytest

from ipverity.services.risk_score import calculate_risk


def test_clean_address_has_zero_score():
    result = calculate_risk({"is_tor": False, "is_proxy": False, "is_vpn": False})
    assert result["risk_score"] == 0
    assert result["risk_level"] == "No provider risk flags"
    assert result["risk_reasons"]


def test_tor_proxy_vpn_signals_are_explained():
    result = calculate_risk({"is_tor": True, "is_proxy": True, "is_vpn": True})
    assert result["risk_score"] == 90
    assert result["risk_level"] == "High"
    assert len(result["risk_reasons"]) == 3


def test_hosting_indicator_adds_points():
    result = calculate_risk({"isp": "Example Cloud Hosting", "organization": "Example"})
    assert result["risk_score"] == 15
    assert result["risk_level"] == "Low"


def test_score_is_capped_at_100():
    result = calculate_risk({
        "is_tor": True, "is_proxy": True, "is_vpn": True,
        "isp": "Global VPS Hosting",
    })
    assert result["risk_score"] == 100


@pytest.mark.parametrize("value", [None, False, 0, "true"])
def test_only_boolean_true_counts_as_provider_flag(value):
    result = calculate_risk({"is_tor": value})
    assert result["risk_score"] == 0
