import pytest

from ipverity.services.risk_score import calculate_risk


def test_clean_address_has_zero_score():
    result = calculate_risk({"is_tor": False, "is_proxy": False, "is_vpn": False})
    assert result["risk_score"] == 0
    assert result["risk_level"] == "Low"
    assert result["risk_reasons"]


def test_tor_proxy_vpn_signals_are_explained():
    result = calculate_risk({"is_tor": True, "is_proxy": True, "is_vpn": True})
    assert result["risk_score"] == 62
    assert result["risk_level"] == "High"
    assert len(result["risk_reasons"]) == 3


def test_organization_name_alone_does_not_create_fraud_risk_points():
    result = calculate_risk({"isp": "Example Cloud Hosting", "organization": "Example VPS"})
    assert result["risk_score"] == 0
    assert result["risk_assessment_status"] == "unrated"
    assert result["risk_level"] == "Unknown"


def test_score_is_capped_at_100():
    result = calculate_risk({
        "is_tor": True, "is_proxy": True, "is_vpn": True,
        "isp": "Global VPS Hosting",
    })
    assert result["risk_score"] == 62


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
            "last_reported_at": "2026-11-27T00:00:00+00:00",
        },
    )
    assert result["risk_score"] == 31
    assert any("community abuse reports" in item.casefold() for item in result["risk_reasons"])
    assert any("user-submitted allegations" in item for item in result["risk_evidence_notes"])
    assert "not proof" in result["risk_disclaimer"]


def test_no_abuse_reports_do_not_reduce_score_or_claim_ip_is_safe():
    result = calculate_risk(
        {"is_proxy": True},
        {"status": "available", "abuse_confidence_score": 0, "evidence_count": 0},
    )
    assert result["risk_score"] == 20
    assert any("does not prove the IP is safe" in item for item in result["risk_evidence_notes"])


def test_conflicting_provider_proxy_flags_are_explicitly_noted():
    result = calculate_risk({
        "provider_results": {
            "provider-a": {"is_proxy": True},
            "provider-b": {"is_proxy": False},
        }
    })
    assert any("Conflicting indicators" in item for item in result["risk_evidence_notes"])


def test_unavailable_abuse_source_is_not_scored_as_clean():
    result = calculate_risk(
        {},
        {"status": "unavailable", "error_code": "timeout"},
    )
    assert result["risk_score"] == 0
    assert any("missing data was not treated as a clean reputation" in item for item in result["risk_evidence_notes"])


@pytest.mark.parametrize(
    "status",
    ["unavailable", "error", "rate_limited", "not_configured"],
)
def test_report_count_without_successful_reputation_response_is_unrated(status):
    result = calculate_risk(
        {},
        {"status": status, "evidence_count": 12, "abuse_confidence_score": 90},
    )
    assert result["risk_assessment_status"] == "unrated"
    assert result["risk_level"] == "Unknown"


def test_successful_zero_report_reputation_response_is_observed_but_not_proof_of_safety():
    result = calculate_risk(
        {},
        {"status": "available", "evidence_count": 0, "abuse_confidence_score": 0},
    )
    assert result["risk_assessment_status"] == "rated"
    assert result["risk_score"] == 0
    assert result["risk_level"] == "Low"
    assert any("does not prove the IP is safe" in item for item in result["risk_evidence_notes"])


def test_report_count_with_missing_confidence_score_does_not_rate_ip():
    result = calculate_risk(
        {},
        {"status": "available", "evidence_count": 12, "abuse_confidence_score": None},
    )
    assert result["risk_assessment_status"] == "unrated"
    assert result["risk_level"] == "Unknown"

 
def test_risk_score_uses_combined_provider_flags_not_only_primary_result():
    result = calculate_risk({
        "is_proxy": False,
        "provider_results": {
            "one": {"is_proxy": True},
            "two": {"is_proxy": True},
            "three": {"is_proxy": False},
        },
    })
    assert result["risk_score"] == 24
    assert any("Proxy infrastructure" in item for item in result["risk_reasons"])


def test_fraud_and_phishing_categories_are_included_in_final_assessment():
    result = calculate_risk(
        {},
        {
            "status": "available",
            "abuse_confidence_score": 80,
            "evidence_count": 5,
            "last_reported_at": "2026-11-26T10:00:00+00:00",
            "categories": ["3", "7"],
        },
    )
    assert "fraudulent transactions" in result["risk_summary"]
    assert "phishing" in result["risk_summary"]
    assert result["risk_score"] > 0



@pytest.mark.parametrize("count", [True, False, "4", -1, None])
def test_malformed_report_counts_do_not_contribute_to_score(count):
    result = calculate_risk(
        {},
        {"status": "available", "abuse_confidence_score": 90, "evidence_count": count},
    )
    assert result["risk_score"] == 0
    assert any("incomplete" in item.casefold() for item in result["risk_evidence_notes"])


@pytest.mark.parametrize("categories", ["7", 7, True, None, {"7": "phishing"}])
def test_malformed_category_payloads_do_not_crash_or_create_findings(categories):
    result = calculate_risk(
        {},
        {
            "status": "available",
            "abuse_confidence_score": 50,
            "evidence_count": 2,
            "categories": categories,
        },
    )
    assert result["risk_score"] > 0
    assert "phishing" not in result["risk_summary"]


def test_categories_from_unavailable_source_are_not_presented_as_verified_findings():
    result = calculate_risk(
        {},
        {"status": "unavailable", "categories": ["7"], "evidence_count": 3},
    )
    assert "phishing" not in result["risk_summary"]
    assert result["risk_score"] == 0


def test_boolean_abuse_confidence_is_not_accepted_as_numeric_score():
    result = calculate_risk(
        {},
        {"status": "available", "abuse_confidence_score": True, "evidence_count": 3},
    )
    assert result["risk_score"] == 0
    assert any("incomplete" in item.casefold() for item in result["risk_evidence_notes"])



@pytest.mark.parametrize("status", ["unavailable", "error", "rate_limited", "not_configured"])
def test_unavailable_reputation_does_not_claim_report_count_in_summary(status):
    result = calculate_risk(
        {},
        {"status": status, "evidence_count": 12, "categories": ["7"]},
    )
    assert "12 community abuse reports" not in result["risk_summary"]
    assert "phishing" not in result["risk_summary"]



@pytest.mark.parametrize(
    "evidence",
    [
        {"evidence_count": 0, "abuse_confidence_score": 80},
        {"evidence_count": "5", "abuse_confidence_score": 80},
        {"evidence_count": 5, "abuse_confidence_score": True},
        {"evidence_count": 5, "abuse_confidence_score": 101},
    ],
)
def test_categories_are_not_claimed_without_valid_reputation_evidence(evidence):
    result = calculate_risk(
        {},
        {"status": "available", "categories": ["7"], **evidence},
    )
    assert "phishing" not in result["risk_summary"]
    assert not any("Reported activity includes" in item for item in result["risk_reasons"])


def test_risk_contributions_explain_each_weighted_factor_without_changing_score():
    result = calculate_risk(
        {
            "provider_results": {
                "one": {"is_tor": True, "is_proxy": True},
                "two": {"is_tor": True, "is_proxy": False},
            },
            "isp": "Example Cloud Hosting",
        },
        {
            "status": "available",
            "abuse_confidence_score": 80,
            "evidence_count": 4,
            "last_reported_at": "2026-11-27T00:00:00+00:00",
        },
    )
    contributions = {item["factor"]: item for item in result["risk_contributions"]}
    assert result["risk_score"] == min(100, result["risk_uncapped_points"])
    assert contributions["Tor exit activity"]["points"] == 36
    assert "2 positive" in contributions["Tor exit activity"]["evidence"]
    assert "conflicting negative" in contributions["Proxy infrastructure"]["evidence"]
    assert contributions["Community abuse reputation"]["points"] > 0
    assert "Confidence 80/100" in contributions["Community abuse reputation"]["evidence"]


def test_unavailable_reputation_and_missing_flags_create_no_risk_contributions():
    result = calculate_risk(
        {"is_proxy": None},
        {"status": "not_configured", "evidence_count": 10},
    )
    assert result["risk_score"] == 0
    assert result["risk_contributions"] == []
    assert result["risk_uncapped_points"] == 0


def test_risk_contributions_preserve_weighted_points_before_score_cap():
    result = calculate_risk({
        "is_tor": True,
        "is_proxy": True,
        "is_residential_proxy": True,
        "is_vpn": True,
        "is_hosting": True,
        "is_relay": True,
    })
    assert result["risk_uncapped_points"] == sum(
        item["points"] for item in result["risk_contributions"]
    )
    assert result["risk_score"] == 100
    assert result["risk_uncapped_points"] >= 100

def test_network_provider_name_context_does_not_create_risk_points():
    result = calculate_risk({"isp": "Example VPN Provider", "is_vpn": False})
    assert result["risk_score"] == 0
    assert not any("provider-name risk context" in item["factor"] for item in result["risk_contributions"])


def test_multiple_provider_name_keywords_do_not_create_risk_points():
    result = calculate_risk({"isp": "Bulletproof anonymous VPN proxy network"})
    assert result["risk_score"] == 0
    assert result["risk_level"] == "Unknown"

@pytest.mark.parametrize(
    "provider_results",
    [
        {"provider-a": None},
        {"provider-a": "malformed"},
        {"provider-a": []},
    ],
)
def test_malformed_provider_map_does_not_hide_top_level_risk_flags(provider_results):
    result = calculate_risk({
        "is_proxy": True,
        "provider_results": provider_results,
    })
    assert result["risk_score"] == 20
    assert any("Proxy infrastructure" in item for item in result["risk_reasons"])

@pytest.mark.parametrize(
    ("age_days", "expected"),
    [
        (0, 1.0),
        (7, 1.0),
        (7.01, 0.85),
        (30, 0.85),
        (30.01, 0.65),
        (90, 0.65),
        (90.01, 0.4),
        (180, 0.4),
        (180.01, 0.2),
        (365, 0.2),
        (-2, 1.0),
    ],
)
def test_report_recency_factor_boundaries_are_deterministic(age_days, expected):
    from datetime import datetime, timedelta, timezone
    from ipverity.services.risk_score import _report_recency_factor

    now = datetime(2026, 12, 2, tzinfo=timezone.utc)
    reported_at = now - timedelta(days=age_days)
    assert _report_recency_factor(reported_at.isoformat(), now=now) == expected


@pytest.mark.parametrize("value", [None, "", "not-a-date"])
def test_invalid_report_timestamp_uses_neutral_recency_fallback(value):
    from datetime import datetime, timezone
    from ipverity.services.risk_score import _report_recency_factor

    assert _report_recency_factor(
        value,
        now=datetime(2026, 12, 2, tzinfo=timezone.utc),
    ) == 0.65



def test_missing_intelligence_is_unrated_not_low_or_safe():
    result = calculate_risk({})
    assert result["risk_score"] == 0
    assert result["risk_level"] == "Unknown"
    assert result["risk_assessment_status"] == "unrated"
    assert "Insufficient reputation evidence" in result["risk_summary"]


def test_dshield_descriptive_match_does_not_add_risk_points():
    result = calculate_risk(
        {"ip": "8.8.8.8"},
        {"status": "available", "evidence_count": 1, "public_feed_hits": [
            {"source": "SANS DShield Threat Intelligence", "label": "mastodon", "risk_relevant": False}
        ]},
    )
    assert result["risk_score"] == 0


def test_confirmed_tor_exit_feed_match_contributes_tor_risk_points():
    result = calculate_risk({}, {"is_tor": True, "status": "available"})
    assert result["risk_score"] == 30
    assert "Tor exit activity" in result["risk_reasons"][0]


def test_missing_tor_exit_feed_match_does_not_claim_not_tor():
    result = calculate_risk({}, {"is_tor": None, "status": "available"})
    assert result["risk_score"] == 0
    assert result["risk_assessment_status"] == "unrated"


def test_ipqualityscore_fraud_score_contributes_only_when_provider_response_is_valid():
    result = calculate_risk({
        "provider_results": {
            "free-source-a": {"is_proxy": False},
            "free-source-b": {"is_proxy": False},
        },
        "ipqualityscore": {
            "status": "available",
            "fraud_score": 90,
            "is_vpn": True,
        },
    })
    assert result["risk_score"] == 66
    assert result["risk_assessment_status"] == "rated"
    contributions = {item["factor"]: item for item in result["risk_contributions"]}
    assert contributions["External fraud-risk signal"]["points"] == 54
    assert contributions["VPN infrastructure"]["points"] == 12


@pytest.mark.parametrize("fraud_score", [None, True, -1, 101, "90"])
def test_invalid_ipqualityscore_fraud_score_does_not_contribute(fraud_score):
    result = calculate_risk({
        "ipqualityscore": {"status": "available", "fraud_score": fraud_score},
    })
    assert result["risk_score"] == 0
    assert result["risk_assessment_status"] == "unrated"


def test_ipqualityscore_is_not_used_when_provider_response_is_unavailable():
    result = calculate_risk({
        "ipqualityscore": {"status": "unavailable", "fraud_score": 100},
    })
    assert result["risk_score"] == 0
    assert result["risk_assessment_status"] == "unrated"


def test_confirmed_malicious_public_feed_match_contributes_to_risk_score():
    result = calculate_risk({}, {
        "status": "available",
        "evidence_count": 1,
        "public_feed_hits": [
            {"source": "Feodo Tracker", "risk_relevant": True},
        ],
    })
    assert result["risk_score"] == 35
    assert result["risk_assessment_status"] == "rated"
    feed_contribution = next(
        item for item in result["risk_contributions"]
        if item["factor"] == "Public threat-feed matches"
    )
    assert "independent public threat-intelligence feed" in feed_contribution["evidence"]
    assert "Feodo Tracker" not in feed_contribution["evidence"]


def test_ffraud_fraud_score_contributes_as_independent_validated_signal():
    result = calculate_risk({
        "ffraud": {"status": "available", "fraud_score": 80},
    })
    assert result["risk_score"] == 36
    assert result["risk_assessment_status"] == "rated"
    contributions = {item["factor"]: item for item in result["risk_contributions"]}
    assert contributions["Independent fraud-risk signal"]["points"] == 36
    assert "80/100" in contributions["Independent fraud-risk signal"]["evidence"]


@pytest.mark.parametrize("fraud_score", [None, True, -1, 101, "80"])
def test_invalid_ffraud_fraud_score_does_not_create_a_risk_rating(fraud_score):
    result = calculate_risk({
        "ffraud": {"status": "available", "fraud_score": fraud_score},
    })
    assert result["risk_score"] == 0
    assert result["risk_assessment_status"] == "unrated"
    assert result["risk_level"] == "Unknown"


def test_ffraud_score_is_ignored_when_provider_status_is_unavailable():
    result = calculate_risk({
        "ffraud": {"status": "unavailable", "fraud_score": 100},
    })
    assert result["risk_score"] == 0
    assert result["risk_assessment_status"] == "unrated"


def test_ffraud_provider_flags_are_counted_as_independent_observations():
    result = calculate_risk({
        "provider_results": {
            "FFraud": {"is_proxy": True, "is_vpn": False},
            "free-source": {"is_proxy": False},
        },
    })
    assert result["risk_score"] == 20
    assert any("conflicting negative" in item["evidence"] for item in result["risk_contributions"] if item["factor"] == "Proxy infrastructure")


def test_proxycheck_risk_score_is_a_separate_validated_signal():
    result = calculate_risk({
        "proxycheck": {"status": "available", "risk_score": 80},
    })
    assert result["risk_score"] == 20
    assert result["risk_assessment_status"] == "rated"
    contribution = next(
        item for item in result["risk_contributions"]
        if item["factor"] == "Independent network-risk signal"
    )
    assert contribution["points"] == 20
    assert "80/100" in contribution["evidence"]


@pytest.mark.parametrize("score", [None, True, -1, 101, "90"])
def test_invalid_proxycheck_risk_score_does_not_contribute(score):
    result = calculate_risk({
        "proxycheck": {"status": "available", "risk_score": score},
    })
    assert result["risk_score"] == 0
    assert result["risk_assessment_status"] == "unrated"


def test_proxycheck_flags_can_rate_an_ip_without_a_numeric_risk_score():
    result = calculate_risk({
        "proxycheck": {"status": "available", "is_proxy": True},
        "provider_results": {"ProxyCheck.io": {"is_proxy": True}},
    })
    assert result["risk_score"] == 20
    assert result["risk_assessment_status"] == "rated"



def test_residential_proxy_signal_and_ffraud_score_combine_into_nonzero_risk():
    result = calculate_risk({
        "provider_results": {
            "iplogs.com": {
                "is_proxy": True,
                "is_residential_proxy": True,
            },
        },
        "ffraud": {
            "status": "available",
            "fraud_score": 80,
        },
    })

    assert result["risk_score"] == 81
    assert result["risk_assessment_status"] == "rated"
    factors = {item["factor"] for item in result["risk_contributions"]}
    assert "Proxy infrastructure" in factors
    assert "Residential proxy activity" in factors
    assert "Independent fraud-risk signal" in factors
