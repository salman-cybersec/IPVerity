"""Evidence-based consolidated IP reputation and fraud-risk scoring."""
from __future__ import annotations
from datetime import datetime, timezone
from typing import Any
import math

FLAG_WEIGHTS = {
    "is_tor": (30, "Tor exit activity"),
    "is_proxy": (20, "Proxy infrastructure"),
    "is_vpn": (12, "VPN infrastructure"),
    "is_residential_proxy": (25, "Residential proxy activity"),
    "is_hosting": (8, "Hosting or datacenter infrastructure"),
    "is_relay": (8, "Relay infrastructure"),
}
ABUSE_CATEGORIES = {
    "3": "fraudulent transactions",
    "7": "phishing",
    "8": "fraudulent VoIP activity",
    "9": "open proxy activity",
    "10": "web spam",
    "11": "email spam",
    "14": "port scanning",
    "15": "hacking activity",
    "16": "SQL injection attempts",
    "18": "brute-force attempts",
    "19": "malicious bot activity",
    "20": "compromised host activity",
    "21": "web application attacks",
}


def _all_observed_flags(result: dict[str, Any]) -> dict[str, list[bool]]:
    observed: dict[str, list[bool]] = {key: [] for key in FLAG_WEIGHTS}
    providers = result.get("provider_results")
    ipqs = result.get("ipqualityscore")
    valid_ipqs = isinstance(ipqs, dict) and ipqs.get("status") == "available"
    if isinstance(providers, dict) and providers:
        candidates = [value for value in providers.values() if isinstance(value, dict)]
        if not candidates and not valid_ipqs:
            # A malformed provider map must not hide valid top-level evidence.
            candidates = [result]
    elif valid_ipqs:
        # Top-level flags may already be copied from IPQS for display. Count
        # the original IPQS payload once rather than double-counting that copy.
        candidates = []
    else:
        candidates = [result]
    # IPQualityScore is an independent optional source. Include its actual
    # boolean observations even when free geolocation providers also returned.
    if valid_ipqs:
        candidates.append(ipqs)
    for candidate in candidates:
        for key in FLAG_WEIGHTS:
            value = candidate.get(key)
            if isinstance(value, bool):
                observed[key].append(value)
    return observed


def _report_recency_factor(
    last_reported_at: Any,
    *,
    now: datetime | None = None,
) -> float:
    """Return the age weight using an injectable UTC reference for deterministic scoring."""
    if not isinstance(last_reported_at, str) or not last_reported_at:
        return 0.65
    try:
        value = datetime.fromisoformat(last_reported_at.replace("Z", "+00:00"))
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        reference_time = now or datetime.now(timezone.utc)
        if reference_time.tzinfo is None:
            reference_time = reference_time.replace(tzinfo=timezone.utc)
        age_days = max(0.0, (reference_time.astimezone(timezone.utc) - value.astimezone(timezone.utc)).total_seconds() / 86400)
    except (TypeError, ValueError):
        return 0.65
    if age_days <= 7:
        return 1.0
    if age_days <= 30:
        return 0.85
    if age_days <= 90:
        return 0.65
    if age_days <= 180:
        return 0.4
    return 0.2


def _category_labels(reputation: dict[str, Any]) -> list[str]:
    """Return known category labels without trusting malformed provider payloads."""
    categories = reputation.get("categories")
    if not isinstance(categories, (list, tuple, set)):
        return []
    return sorted({
        ABUSE_CATEGORIES[str(item)]
        for item in categories
        if isinstance(item, (str, int)) and not isinstance(item, bool)
        and str(item) in ABUSE_CATEGORIES
    })


def calculate_risk(result: dict[str, Any], reputation: dict[str, Any] | None = None) -> dict[str, Any]:
    """Score observed reputation evidence on a 0-100 risk scale; missing data adds no safety credit."""
    reputation = reputation if isinstance(reputation, dict) else {}
    reasons: list[str] = []
    notes: list[str] = []
    components: dict[str, int] = {}
    contributions: list[dict[str, Any]] = []
    observations = _all_observed_flags(result)
    # The Tor Project exit list is a separate public source, not an IP API.
    # A positive match is valid Tor evidence; absence from the list is not a negative.
    if reputation.get("is_tor") is True:
        observations["is_tor"].append(True)
    reputation_count = reputation.get("evidence_count")
    reputation_score = reputation.get("abuse_confidence_score")
    valid_reputation_count = (
        isinstance(reputation_count, int)
        and not isinstance(reputation_count, bool)
        and reputation_count > 0
    )
    valid_reputation_score = (
        isinstance(reputation_score, int)
        and not isinstance(reputation_score, bool)
        and 0 <= reputation_score <= 100
    )
    # Categories are only attributable when the provider confirms a usable
    # report count and confidence score; a status string alone is not evidence.
    category_labels = (
        _category_labels(reputation)
        if reputation.get("status") == "available"
        and valid_reputation_count and valid_reputation_score
        else []
    )

    for key, (weight, label) in FLAG_WEIGHTS.items():
        values = observations[key]
        positives = sum(values)
        negatives = len(values) - positives
        if positives:
            # One positive signal contributes the base weight; independent
            # corroboration adds a small capped increment, not a full duplicate.
            points = min(weight + round(weight * 0.2 * (positives - 1)), round(weight * 1.4))
            components[label] = points
            evidence_text = f"{positives} positive provider indicator(s)"
            if negatives:
                evidence_text += f"; {negatives} provider indicator(s) returned a conflicting negative"
            contributions.append({"factor": label, "points": points, "evidence": evidence_text})
            reasons.append(f"{label} indicators were detected.")
        if positives and negatives:
            notes.append(f"Conflicting indicators were observed for {label.lower()}; confidence is reduced.")

    # The IPQualityScore fraud score is a provider-reported 0-100 fraud
    # signal (higher means more suspicious). Keep it separate from our own
    # weighted score and include it only after a validated successful response.
    ipqs = result.get("ipqualityscore")
    if isinstance(ipqs, dict) and ipqs.get("status") == "available":
        fraud_score = ipqs.get("fraud_score")
        if (
            isinstance(fraud_score, (int, float))
            and not isinstance(fraud_score, bool)
            and math.isfinite(fraud_score)
            and 0 <= fraud_score <= 100
        ):
            points = round(fraud_score * 0.60)
            if points:
                components["External fraud-risk signal"] = points
                contributions.append({
                    "factor": "External fraud-risk signal",
                    "points": points,
                    "evidence": f"Provider-reported fraud score {fraud_score}/100; weighted contribution {points}/60",
                })
                reasons.append("The available fraud-risk assessment returned an elevated fraud signal.")
            notes.append("The provider fraud score is an external signal and is not proof of wrongdoing.")
    # FFraud's validated fraud score is an independent provider signal.
    # Keep it distinct from IPQualityScore and apply a conservative weight.
    ffraud = result.get("ffraud")
    if isinstance(ffraud, dict) and ffraud.get("status") == "available":
        fraud_score = ffraud.get("fraud_score")
        if (
            isinstance(fraud_score, (int, float))
            and not isinstance(fraud_score, bool)
            and math.isfinite(fraud_score)
            and 0 <= fraud_score <= 100
        ):
            points = round(fraud_score * 0.45)
            if points:
                components["Independent fraud-risk signal"] = points
                contributions.append({
                    "factor": "Independent fraud-risk signal",
                    "points": points,
                    "evidence": f"Provider-reported fraud score {fraud_score}/100; weighted contribution {points}/45",
                })
                reasons.append("An independent fraud-intelligence provider returned a risk signal.")
            notes.append("The provider fraud score is an external signal, not proof of wrongdoing.")

    # ProxyCheck.io publishes its own 0-100 risk score. Treat it as one
    # independent signal with a conservative weight; never equate it with
    # IPVerity's consolidated score or use it as proof of wrongdoing.
    proxycheck = result.get("proxycheck")
    if isinstance(proxycheck, dict) and proxycheck.get("status") == "available":
        external_score = proxycheck.get("risk_score")
        if (
            isinstance(external_score, (int, float))
            and not isinstance(external_score, bool)
            and math.isfinite(external_score)
            and 0 <= external_score <= 100
        ):
            points = round(external_score * 0.25)
            if points:
                components["Independent network-risk signal"] = points
                contributions.append({
                    "factor": "Independent network-risk signal",
                    "points": points,
                    "evidence": f"Provider-reported network risk score {external_score}/100; weighted contribution {points}/25",
                })
                reasons.append("An independent network-risk assessment returned a risk signal.")
            notes.append("The external network-risk score is a provider assessment, not proof of abuse.")

    # ISP/organization text is descriptive metadata, not proof of proxy use or fraud.
    # Do not assign risk points from keyword matches in provider names.

    public_hits = reputation.get("public_feed_hits")
    if isinstance(public_hits, list) and public_hits:
        # A DShield descriptive label is not automatically malicious.
        # Only labels explicitly classified as risk-relevant add risk points.
        risk_hits = [
            hit for hit in public_hits if isinstance(hit, dict)
            and hit.get("risk_relevant", True)
        ]
        feed_points = min(70, 35 * len({
            str(hit.get("source") or hit.get("feed") or "")
            for hit in risk_hits if (hit.get("source") or hit.get("feed"))
        }))
        if feed_points:
            components["Public threat-feed matches"] = feed_points
            feed_count = len({
                str(hit.get("source") or hit.get("feed"))
                for hit in risk_hits if (hit.get("source") or hit.get("feed"))
            })
            contributions.append({
                "factor": "Public threat-feed matches",
                "points": feed_points,
                "evidence": (
                    f"Matched {feed_count} independent public threat-intelligence feed(s); "
                    "source identities are consolidated in IPVerity."
                ),
            })
            reasons.append("This IP appears in one or more public malicious-infrastructure feeds.")
            notes.append("Threat-feed matches indicate listed infrastructure, not proof of fraud by the current operator.")
    if reputation.get("status") == "available":
        abuse_score = reputation.get("abuse_confidence_score")
        count = reputation.get("evidence_count")
        valid_score = isinstance(abuse_score, int) and not isinstance(abuse_score, bool) and 0 <= abuse_score <= 100
        valid_count = isinstance(count, int) and not isinstance(count, bool) and count > 0
        if valid_score and valid_count:
            recency = _report_recency_factor(reputation.get("last_reported_at"))
            points = round(abuse_score * 0.45 * recency)
            if points:
                components["Community abuse reputation"] = points
                last_reported = reputation.get("last_reported_at")
                evidence_text = (
                    f"Confidence {abuse_score}/100 across {count} report(s); "
                    f"recency weighting {recency:.2f}"
                )
                if isinstance(last_reported, str) and last_reported:
                    evidence_text += f"; most recent report: {last_reported[:40]}"
                contributions.append({
                    "factor": "Community abuse reputation",
                    "points": points,
                    "evidence": evidence_text,
                })
                reasons.append("Community abuse reports indicate a history of potentially harmful activity.")
            if recency < 1:
                notes.append("Older reports have reduced influence on the score because reputation evidence loses relevance over time.")
            if category_labels:
                reasons.append("Reported activity includes " + ", ".join(category_labels) + ".")
            notes.append("Community reports are user-submitted allegations; they may be inaccurate, duplicated, or disputed and are not proof of current wrongdoing.")
        elif isinstance(count, int) and not isinstance(count, bool) and count == 0:
            notes.append("No community abuse reports were returned for the selected lookback period; this does not prove the IP is safe.")
        else:
            notes.append("Abuse reputation data was incomplete and did not contribute to the score.")
    elif reputation.get("status") in {"unavailable", "error", "rate_limited", "not_configured"}:
        notes.append("Abuse reputation evidence was unavailable or not configured; missing data was not treated as a clean reputation.")

    score = min(100, sum(components.values()))
    # A report count by itself is not enough to rate an IP: require a
    # successful reputation response and a validated confidence score.
    # A successful zero-report / zero-confidence response is still an
    # observed lookup, but it is not evidence that the address is safe.
    valid_reputation_observation = (
        reputation.get("status") == "available"
        and valid_reputation_score
        and (
            valid_reputation_count
            or (
                isinstance(reputation_count, int)
                and not isinstance(reputation_count, bool)
                and reputation_count == 0
            )
        )
    )
    valid_ipqs_observation = (
        isinstance(ipqs, dict)
        and ipqs.get("status") == "available"
        and isinstance(ipqs.get("fraud_score"), (int, float))
        and not isinstance(ipqs.get("fraud_score"), bool)
        and math.isfinite(ipqs.get("fraud_score"))
        and 0 <= ipqs.get("fraud_score") <= 100
    )
    valid_ffraud_observation = (
        isinstance(result.get("ffraud"), dict)
        and result["ffraud"].get("status") == "available"
        and isinstance(result["ffraud"].get("fraud_score"), (int, float))
        and not isinstance(result["ffraud"].get("fraud_score"), bool)
        and math.isfinite(result["ffraud"].get("fraud_score"))
        and 0 <= result["ffraud"].get("fraud_score") <= 100
    )
    proxycheck_data = result.get("proxycheck")
    valid_proxycheck_observation = (
        isinstance(proxycheck_data, dict)
        and proxycheck_data.get("status") == "available"
        and any(
            isinstance(proxycheck_data.get(field), bool)
            for field in ("is_proxy", "is_vpn", "is_tor", "is_hosting", "is_anonymous")
        )
        or (
            isinstance(proxycheck_data, dict)
            and proxycheck_data.get("status") == "available"
            and isinstance(proxycheck_data.get("risk_score"), (int, float))
            and not isinstance(proxycheck_data.get("risk_score"), bool)
            and math.isfinite(proxycheck_data.get("risk_score"))
            and 0 <= proxycheck_data.get("risk_score") <= 100
        )
    )
    valid_public_feed_observation = (
        isinstance(public_hits, list)
        and any(
            isinstance(hit, dict)
            and hit.get("risk_relevant", True)
            and isinstance(hit.get("source") or hit.get("feed"), str)
            and bool((hit.get("source") or hit.get("feed")).strip())
            for hit in public_hits
        )
    )
    has_observed_evidence = (
        any(observations.values())
        or valid_reputation_observation
        or valid_ipqs_observation
        or valid_ffraud_observation
        or valid_proxycheck_observation
        or valid_public_feed_observation
    )
    level = "Critical" if score >= 80 else "High" if score >= 60 else "Elevated" if score >= 40 else "Guarded" if score >= 20 else "Low" if has_observed_evidence else "Unknown"
    report_count = reputation.get("evidence_count")
    if category_labels:
        summary = "The IP has reputation concerns associated with " + ", ".join(category_labels) + "."
    elif components.get("Community abuse reputation", 0):
        summary = "The IP has community-reported abuse activity that warrants caution and further verification."
    elif score >= 60:
        summary = "Multiple high-risk network or anonymization indicators were detected. Treat this IP as high risk."
    elif score >= 40:
        summary = "Several risk indicators were detected. Additional verification is recommended before trusting this IP."
    elif score >= 20:
        summary = "Some reputation or network risk indicators were detected. Use appropriate caution."
    elif score > 0:
        summary = "Limited risk indicators were detected; the available evidence does not establish malicious activity."
    elif has_observed_evidence:
        summary = "No significant risk indicators were found in the available checks. This is not a guarantee that the IP is safe."
    else:
        summary = "Insufficient reputation evidence is available to classify this IP. Unknown does not mean safe or clean."
    if (
        reputation.get("status") == "available"
        and isinstance(report_count, int)
        and not isinstance(report_count, bool)
        and report_count > 0
        and not category_labels
    ):
        summary += f" {report_count} community abuse reports were present in the selected lookback period."
    if not reasons:
        reasons.append("No positive risk indicators were returned by the configured checks.")
    return {
        "risk_score": score,
        "risk_level": level,
        "risk_assessment_status": "rated" if has_observed_evidence else "unrated",
        "risk_contributions": contributions,
        "risk_uncapped_points": sum(components.values()),
        "risk_reasons": reasons,
        "risk_evidence_notes": notes,
        "risk_summary": summary,
        "risk_method": "IPVerity weighted evidence model (0-100 risk scale; public feeds, provider fraud signals, network flags and recency-adjusted community reputation)",
        "risk_disclaimer": "This is an automated risk assessment, not proof that an IP owner committed fraud or abuse. Use corroborating evidence before enforcement.",
    }
