"""Explainable heuristic risk scoring for IP intelligence results.

This score is a triage aid, not proof of malicious activity or identity.
"""
from __future__ import annotations
from typing import Any

HOSTING_TERMS = ("hosting", "cloud", "datacenter", "data center", "vps", "server", "colocation", "colo")



def _source_findings(result: dict[str, Any], reputation: dict[str, Any]) -> list[str]:
    """Build source-attributed findings for the consolidated IPVerity report."""
    findings: list[str] = []
    providers = result.get("provider_results")
    if isinstance(providers, dict):
        for name, data in providers.items():
            if not isinstance(data, dict):
                continue
            indicators = []
            for field, label in (
                ("is_proxy", "proxy"), ("is_vpn", "VPN"), ("is_tor", "Tor"),
                ("is_hosting", "hosting"), ("is_relay", "relay"),
                ("is_residential_proxy", "residential proxy"),
            ):
                if data.get(field) is True:
                    indicators.append(label + " detected")
                elif data.get(field) is False:
                    indicators.append(label + " not detected")
            detail = ", ".join(indicators) if indicators else "no proxy/anonymity flags supplied"
            network = data.get("isp") or data.get("asn") or data.get("network")
            if network:
                detail += f"; network: {network}"
            findings.append(f"{name}: {detail}.")
    if reputation:
        status = reputation.get("status", "not_checked")
        if status == "available":
            findings.append(
                f"AbuseIPDB: {reputation.get('evidence_count') if reputation.get('evidence_count') is not None else 'unknown'} "
                f"community reports; confidence {reputation.get('abuse_confidence_score') if reputation.get('abuse_confidence_score') is not None else 'not supplied'}/100; "
                f"last report {reputation.get('last_reported_at') or 'date unavailable'}. Community reports are unverified indicators, not proof."
            )
        else:
            findings.append(f"AbuseIPDB: {str(status).replace('_', ' ')}; no live reputation result was available.")
    return findings


def calculate_risk(result: dict[str, Any], reputation: dict[str, Any] | None = None) -> dict[str, Any]:
    """Calculate an explainable 0-100 risk score and preserve uncertainty."""
    score = 0
    reasons: list[str] = []
    notes: list[str] = []
    for field, points, explanation in (
        ("is_tor", 40, "Provider identifies the address as a Tor exit."),
        ("is_proxy", 30, "Provider identifies proxy infrastructure."),
        ("is_vpn", 20, "Provider identifies VPN infrastructure."),
    ):
        if result.get(field) is True:
            score += points
            reasons.append(explanation)

    organization = " ".join(str(result.get(key) or "") for key in ("isp", "organization")).casefold()
    if any(term in organization for term in HOSTING_TERMS):
        score += 15
        reasons.append("Network organization name contains a hosting/datacenter indicator.")

    # Community abuse reports contribute only when the API returns a valid
    # confidence score AND a positive report count. Missing data is not a clean bill.
    reputation = reputation if isinstance(reputation, dict) else {}
    if reputation.get("status") == "available":
        abuse_score = reputation.get("abuse_confidence_score")
        report_count = reputation.get("evidence_count")
        if isinstance(abuse_score, int) and not isinstance(abuse_score, bool) and 0 <= abuse_score <= 100:
            if isinstance(report_count, int) and report_count > 0:
                points = round(abuse_score * 0.35)
                score += points
                reasons.append(
                    f"AbuseIPDB confidence {abuse_score}/100 contributed {points} points "
                    f"from {report_count} community reports."
                )
                notes.append(
                    f"AbuseIPDB: {report_count} community reports; confidence {abuse_score}/100; "
                    f"last report {reputation.get('last_reported_at') or 'date unavailable'}."
                )
                notes.append(
                    "Report accuracy is not independently guaranteed. Reports can be mistaken, "
                    "outdated, duplicated, or disputed; corroborate before blocking."
                )
            elif report_count == 0:
                notes.append(
                    "AbuseIPDB returned zero reports in its selected lookback window; "
                    "this does not prove the IP is safe."
                )
            elif abuse_score > 0:
                notes.append(
                    f"AbuseIPDB confidence {abuse_score}/100 was returned without a report count; "
                    "no reputation points were added."
                )
    elif reputation.get("status") in {"unavailable", "error", "rate_limited"}:
        notes.append(
            f"AbuseIPDB evidence is {reputation.get('status')}; unavailable evidence is not treated as clean."
        )

    # Flag disagreements explicitly; don't silently choose one provider.
    provider_results = result.get("provider_results")
    if isinstance(provider_results, dict):
        for field in ("is_proxy", "is_vpn", "is_tor", "is_hosting"):
            values = {
                str(data[field]).casefold()
                for data in provider_results.values()
                if isinstance(data, dict) and data.get(field) is not None
            }
            if len(values) > 1:
                notes.append(
                    f"Conflicting provider evidence for {field.replace('_', ' ')}: "
                    f"{', '.join(sorted(values))}. Review the consolidated source findings before making a decision."
                )

    score = min(score, 100)
    level = "High" if score >= 70 else "Elevated" if score >= 35 else "Low" if score > 0 else "No provider risk flags"
    if not reasons:
        reasons.append("No configured risk indicators were reported by the lookup provider.")

    source_findings = _source_findings(result, reputation)

    return {
        "source_findings": source_findings,
        "risk_score": score,
        "risk_level": level,
        "risk_reasons": reasons,
        "risk_evidence_notes": notes,
        "risk_summary": (
            "Elevated risk indicators require review." if score >= 35
            else "No strong configured risk indicators were found; this is not a safety guarantee."
        ),
        "risk_method": "IPVerity explainable heuristic v2 (0-100 risk scale)",
        "risk_disclaimer": (
            "Internal triage estimate; not an official IPQualityScore score. "
            "Community reports are not proof of current malicious activity."
        ),
    }
