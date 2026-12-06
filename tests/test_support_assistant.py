from __future__ import annotations

from ipverity.services.support_assistant import answer_support_question


def test_answers_supported_ip_lookup_question():
    result = answer_support_question("How do I lookup an IPv6 address?")
    assert result["answered"] is True
    assert result["topic"] == "ip_lookup"
    assert "approximate" in result["answer"]


def test_answers_proxy_format_question():
    result = answer_support_question("Can bulk scan SOCKS5 and username password proxies?")
    assert result["answered"] is True
    assert result["topic"] == "proxy_scan"
    assert "Any format" in result["answer"]


def test_ipqualityscore_is_explicitly_opt_in():
    result = answer_support_question("How can I enable IPQualityScore?")
    assert result["answered"] is True
    assert result["topic"] == "ipqualityscore"
    assert "optional" in result["answer"]


def test_unrelated_question_is_refused_without_hallucinating():
    result = answer_support_question("Who will win the next cricket world cup?")
    assert result["answered"] is False
    assert result["topic"] == "unsupported"
    assert "only help with documented IPVerity features" in result["answer"]


def test_empty_question_is_refused():
    result = answer_support_question("   ")
    assert result["answered"] is False
    assert result["topic"] == "unsupported"


def test_non_string_question_is_safe():
    result = answer_support_question(None)  # type: ignore[arg-type]
    assert result["answered"] is False
