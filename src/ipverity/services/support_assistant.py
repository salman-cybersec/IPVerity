"""Bounded, offline support assistant for IPVerity.

This is a deterministic product-help assistant, not a general-purpose AI model.
It only answers topics covered by this curated knowledge base and refuses
unrelated or unsupported questions instead of inventing instructions.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Any

SUPPORT_EMAIL = "cypherXsamii@gmail.com"
SUPPORT_WHATSAPP = "+923393817860"

_ARTICLES: tuple[tuple[str, tuple[str, ...], str], ...] = (
    (
        "proxy_scan",
        ("proxy", "bulk", "scan", "check", "working", "socks", "http", "port"),
        "Open **Bulk Proxy Checker**, paste or import your proxy list, and choose "
        "**Any format** to let IPVerity recognize supported HTTP, HTTPS, SOCKS4, "
        "SOCKS5, username/password, hostname, IPv4 and bracketed IPv6 formats. "
        "Start the scan to see connection status and available exit-IP intelligence "
        "in the results panel. Only test proxies you own or are authorized to use.",
    ),
    (
        "proxy_results",
        ("result", "results", "risk", "score", "fraud", "unknown", "unavailable", "confidence"),
        "IPVerity combines available provider responses and public reputation evidence "
        "into an explainable estimate. A missing provider response is **unavailable**, "
        "not a zero-risk result. A score is an indicator, not proof of malicious activity; "
        "review the evidence and source coverage before making a decision.",
    ),
    (
        "ip_lookup",
        ("ip", "lookup", "address", "ipv4", "ipv6", "location", "asn", "isp", "country"),
        "Use the IP lookup view and enter a valid public IPv4 or IPv6 address. IPVerity "
        "collects available network, ASN, approximate geolocation and reputation fields "
        "from supported sources. IP geolocation is approximate and must not be treated "
        "as a device's exact physical location.",
    ),
    (
        "ipqualityscore",
        ("ipqualityscore", "ipqs"),
        "IPQualityScore is optional. Add your own key in Settings and explicitly enable "
        "**Use IPQualityScore API** for a bulk run when you want to use that provider. "
        "Requests may consume account credits. The key is stored through the operating "
        "system credential manager; it is not automatically enabled.",
    ),
    (
        "ffraud",
        ("ffraud", "fraud api", "ffraud key"),
        "FFraud supports public lookups and additional authenticated features when a "
        "valid key is configured. In the current desktop build, provider credentials are "
        "stored in that PC's operating-system credential manager. Centralized key delivery "
        "across multiple PCs requires the separately deployed private IPVerity service; "
        "do not put API keys in a shared ZIP or send them in support chat.",
    ),
    (
        "proxycheck",
        ("proxycheck", "proxy check"),
        "ProxyCheck.io provides proxy/VPN/Tor/hosting indicators and related network "
        "evidence. Authenticated bulk enrichment requires a saved key and is subject "
        "to the provider's daily allowance. Provider outages do not change whether a "
        "proxy connection itself succeeded.",
    ),
    (
        "history",
        ("history", "save", "database", "local", "records", "case", "notes"),
        "IP lookup history, proxy scan history, investigation notes and preferences are "
        "stored locally on the computer running IPVerity. They are not automatically "
        "synchronized between PCs. Keep backups of the local IPVerity data folder if "
        "you need to preserve records when moving to another computer.",
    ),
    (
        "reports",
        ("report", "pdf", "csv", "export", "download"),
        "Use the relevant history or investigation screen's export controls to create "
        "available PDF or CSV reports. Reports contain saved observations; exporting "
        "does not perform a new live lookup. Check the selected IP and date range before "
        "sharing a report.",
    ),
    (
        "news",
        ("news", "rss", "security news", "feed", "refresh"),
        "The Security News view reads public RSS/Atom feeds and refreshes periodically "
        "when internet access is available. News is online content and can be shared "
        "across installations once the shared news service is deployed; local scan "
        "history remains on each PC.",
    ),
    (
        "install",
        ("install", "installation", "zip", "portable", "setup", "open", "launch", "start"),
        "For the current Windows portable build, extract the complete ZIP contents into "
        "one folder and run **IPVerity.exe** from that folder. Keep the accompanying "
        "_internal folder and other packaged files beside the executable. Do not run "
        "the EXE by itself after moving it out of the extracted folder.",
    ),
    (
        "troubleshooting",
        ("error", "crash", "not opening", "doesn't open", "does not open", "failed", "failure", "slow", "timeout"),
        "First confirm that the complete extracted application folder is intact and that "
        "internet access is available for online lookups. A provider timeout or quota "
        "error can make enrichment unavailable without meaning the proxy connection "
        "failed. If the issue continues, use Contact Support and include the exact "
        "error text, IPVerity version, and the step that triggered it. Never include "
        "API keys or proxy passwords.",
    ),
    (
        "privacy",
        ("privacy", "password", "credential", "api key", "secret", "security"),
        "IPVerity is designed to keep scan history and settings on the local PC. Provider "
        "keys are stored using the operating system credential manager. Never share API "
        "keys, Gmail App Passwords, proxy passwords, or private scan data in a support "
        "message. Central email delivery and shared services must keep credentials on "
        "the private backend, never inside the public desktop ZIP.",
    ),
)

_FALLBACK = (
    "I can only help with documented IPVerity features, settings, scans, reports, "
    "installation and troubleshooting. I don't have a verified answer for that question. "
    f"Please contact IPVerity Support on WhatsApp {SUPPORT_WHATSAPP} or email {SUPPORT_EMAIL}; do not include passwords, "
    "API keys or proxy credentials."
)


def _normalize(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    normalized = unicodedata.normalize("NFKC", value).casefold()
    return re.sub(r"[^a-z0-9]+", " ", normalized).strip()


def answer_support_question(question: str) -> dict[str, str | bool]:
    """Return a scoped answer with matched topic, or an explicit safe refusal."""
    normalized = _normalize(question)
    if not normalized:
        return {"answered": False, "topic": "unsupported", "answer": _FALLBACK}

    padded = f" {normalized} "
    matches: list[tuple[int, int, str, str]] = []
    for order, (topic, keywords, answer) in enumerate(_ARTICLES):
        score = 0
        for keyword in keywords:
            token = _normalize(keyword)
            if token and f" {token} " in padded:
                score += 1 + (len(token.split()) > 1)
        if score:
            matches.append((score, -order, topic, answer))

    if not matches:
        return {"answered": False, "topic": "unsupported", "answer": _FALLBACK}

    _, _, topic, answer = max(matches)
    return {"answered": True, "topic": topic, "answer": answer}



_HUMAN_SUPPORT_PHRASES = (
    "human support", "human agent", "talk to human", "speak to human",
    "real person", "live agent", "support representative", "customer service",
    "talk to someone", "speak to someone", "contact support team",
    "insan se baat", "kisi insan", "human se baat", "banday se baat",
    "support team se", "mujhe human", "agent se baat", "real banda",
)


def requires_human_support(question: str, result: dict[str, Any] | None = None) -> bool:
    """Escalate explicit human requests and questions outside the verified help scope."""
    normalized = f" {_normalize(question)} "
    explicit_request = any(f" {_normalize(phrase)} " in normalized for phrase in _HUMAN_SUPPORT_PHRASES)
    unsupported = isinstance(result, dict) and result.get("answered") is False
    return explicit_request or unsupported
