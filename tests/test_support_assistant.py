from __future__ import annotations

from ipverity.services.support_assistant import answer_support_question, requires_human_support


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



def test_explicit_english_human_request_triggers_escalation():
    result = answer_support_question("I want to talk to a human agent")
    assert requires_human_support("I want to talk to a human agent", result) is True


def test_explicit_roman_urdu_human_request_triggers_escalation():
    result = answer_support_question("Mujhe insan se baat karni hai")
    assert requires_human_support("Mujhe insan se baat karni hai", result) is True


def test_unsupported_question_triggers_human_escalation():
    result = answer_support_question("Can you recover my hacked social media account?")
    assert result["answered"] is False
    assert requires_human_support("Can you recover my hacked social media account?", result) is True


def test_supported_question_does_not_escalate_without_human_request():
    question = "How do I lookup an IPv6 address?"
    result = answer_support_question(question)
    assert result["answered"] is True
    assert requires_human_support(question, result) is False
