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


def test_abuseipdb_reports_contribute_to_score_with_unverified_report_note():
    result = calculate_risk(
        {"is_proxy": False, "is_vpn": False, "is_tor": False},
        {
            "status": "available",
            "abuse_confidence_score": 80,
            "evidence_count": 4,
            "last_reported_at": "2026-11-20T10:00:00+00:00",
        },
    )
    assert result["risk_score"] == 28
    assert any("community reports" in item for item in result["risk_reasons"])
    assert any("not independently guaranteed" in item for item in result["risk_evidence_notes"])
    assert "not an official IPQualityScore score" in result["risk_disclaimer"]


def test_no_abuse_reports_do_not_reduce_score_or_claim_ip_is_safe():
    result = calculate_risk(
        {"is_proxy": True},
        {"status": "available", "abuse_confidence_score": 0, "evidence_count": 0},
    )
    assert result["risk_score"] == 30
    assert any("does not prove the IP is safe" in item for item in result["risk_evidence_notes"])


def test_conflicting_provider_proxy_flags_are_explicitly_noted():
    result = calculate_risk({
        "provider_results": {
            "provider-a": {"is_proxy": True},
            "provider-b": {"is_proxy": False},
        }
    })
    assert any("Conflicting provider evidence for is proxy" in item for item in result["risk_evidence_notes"])


def test_unavailable_abuse_source_is_not_scored_as_clean():
    result = calculate_risk(
        {},
        {"status": "unavailable", "error_code": "timeout"},
    )
    assert result["risk_score"] == 0
    assert any("not treated as clean" in item for item in result["risk_evidence_notes"])
