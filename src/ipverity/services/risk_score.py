"""Explainable heuristic risk scoring for IP intelligence results.

This score is a triage aid, not proof of malicious activity or identity.
"""

from __future__ import annotations

from typing import Any


HOSTING_TERMS = (
    "hosting", "cloud", "datacenter", "data center", "vps",
    "server", "colocation", "colo",
)


def calculate_risk(result: dict[str, Any]) -> dict[str, Any]:
    """Return a transparent 0-100 risk score and the signals behind it."""
    score = 0
    reasons: list[str] = []

    signals = (
        ("is_tor", 40, "Provider identifies the address as a Tor exit."),
        ("is_proxy", 30, "Provider identifies proxy infrastructure."),
        ("is_vpn", 20, "Provider identifies VPN infrastructure."),
    )
    for field, points, explanation in signals:
        if result.get(field) is True:
            score += points
            reasons.append(explanation)

    organization = " ".join(
        str(result.get(key) or "")
        for key in ("isp", "organization")
    ).casefold()
    if any(term in organization for term in HOSTING_TERMS):
        score += 15
        reasons.append("Network organization name contains a hosting/datacenter indicator.")

    score = min(score, 100)
    if score >= 70:
        level = "High"
    elif score >= 35:
        level = "Elevated"
    elif score > 0:
        level = "Low"
    else:
        level = "No provider risk flags"

    if not reasons:
        reasons.append("No configured risk indicators were reported by the lookup provider.")

    return {
        "risk_score": score,
        "risk_level": level,
        "risk_reasons": reasons,
        "risk_method": "IPVerity heuristic v1",
        "risk_disclaimer": "Heuristic triage only; not proof of abuse, user identity, or intent.",
    }
