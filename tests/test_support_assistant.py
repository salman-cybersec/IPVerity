from __future__ import annotations

from ipverity.services.support_assistant import (
    answer_support_question, detect_support_language, requires_human_support,
    is_technical_problem_report, customer_says_issue_resolved,
    technical_diagnostic_prompt, get_verified_troubleshooting,
)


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
    assert "Tell me which IPVerity screen" in result["answer"]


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


def test_unrelated_question_does_not_force_human_escalation():
    question = "Who will win the next cricket world cup?"
    result = answer_support_question(question)
    assert result["answered"] is False
    assert requires_human_support(question, result) is False


def test_supported_question_does_not_escalate_without_human_request():
    question = "How do I lookup an IPv6 address?"
    result = answer_support_question(question)
    assert result["answered"] is True
    assert requires_human_support(question, result) is False



def test_roman_urdu_reply_matches_customer_language():
    question = "Mujhe IPv6 address lookup karna hai, kaise karun?"
    result = answer_support_question(question)
    assert result["language"] == "roman_urdu"
    assert "enter karein" in result["answer"]


def test_urdu_script_reply_matches_customer_language():
    question = "مجھے آئی پی ایڈریس کی معلومات کیسے دیکھنی ہیں؟"
    result = answer_support_question(question)
    assert result["language"] == "urdu"
    assert "IP Lookup view" in result["answer"]


def test_language_detector_defaults_to_english():
    assert detect_support_language("How do I export a report?") == "english"


def test_unsupported_roman_urdu_is_not_escalated_automatically():
    question = "Mujhe cricket ka score batao"
    result = answer_support_question(question)
    assert result["answered"] is False
    assert result["language"] == "roman_urdu"
    assert requires_human_support(question, result) is False



def test_technical_problem_starts_diagnosis_without_immediate_escalation():
    question = "IPVerity crashes when I open the scan report"
    assert is_technical_problem_report(question)
    assert requires_human_support(question, answer_support_question(question)) is False
    assert "exact error message" in technical_diagnostic_prompt("english")


def test_roman_urdu_technical_problem_is_detected():
    assert is_technical_problem_report("App open nahi ho rahi, error aa raha hai")


def test_customer_can_confirm_issue_is_resolved():
    assert customer_says_issue_resolved("Ab theek ho gaya, working now")
    assert not customer_says_issue_resolved("It is still not working")


def test_urdu_script_technical_problem_is_detected():
    assert is_technical_problem_report("ایپ کھل نہیں رہی، ایرر آ رہا ہے")



def test_known_provider_timeout_gets_verified_first_line_guidance():
    answer = get_verified_troubleshooting("The provider request timed out", "english")
    assert answer is not None
    assert "does not prove the proxy itself failed" in answer


def test_known_quota_error_gets_guidance_in_roman_urdu():
    answer = get_verified_troubleshooting("API quota limit aa gai", "roman_urdu")
    assert answer is not None
    assert "remaining allowance" in answer


def test_unknown_technical_details_are_not_guessed():
    assert get_verified_troubleshooting("The application shows an unknown Qt exception", "english") is None



def test_bulk_proxy_issue_gets_specific_steps_instead_of_generic_repeated_reply():
    question = "I have an issue in Bulk Proxy Checker, it is not resolved"
    assert is_technical_problem_report(question)
    answer = get_verified_troubleshooting("Bulk Proxy Checker already checked but not resolved", "english")
    assert answer is not None
    assert "test one proxy only" in answer
    assert "connection failed" in answer


def test_bulk_proxy_followup_is_localized_to_roman_urdu():
    answer = get_verified_troubleshooting("Bulk Proxy Checker ka issue abhi solve nahi hua", "roman_urdu")
    assert answer is not None
    assert "sirf 1 proxy test karein" in answer



def test_dashboard_email_validator_and_extractor_have_product_guidance():
    assert answer_support_question("How do I use the dashboard map?")["topic"] == "dashboard"
    assert answer_support_question("How can I validate an email address?")["topic"] == "email_validator"
    assert answer_support_question("How do I use Auth Proxy Extractor?")["topic"] == "proxy_extractor"



def test_customer_can_request_contact_details_before_twenty_replies():
    assert requires_human_support("Please share your contact details")
    assert requires_human_support("Can I have your WhatsApp number?")
    assert requires_human_support("Give me your email address")
    assert requires_human_support("Mujhe WhatsApp number do")


def test_roman_urdu_request_for_human_contact_is_detected():
    assert requires_human_support("mujhe human contact do")


def test_human_contact_reply_contains_direct_contact_and_keeps_ticket_open():
    from ipverity.services.support_assistant import human_contact_message

    answer = human_contact_message("roman_urdu")
    assert "+923393817860" in answer
    assert "cypherXSamii@gmail.com" in answer
    assert "ticket open" in answer

def test_bare_yes_no_or_acknowledgement_never_marks_ticket_resolved():
    for message in ("yes", "no", "ok", "okay", "haan", "nahi", "theek"):
        assert customer_says_issue_resolved(message) is False


def test_explicit_resolution_statement_still_marks_ticket_resolved():
    for message in ("It is fixed now", "The issue is resolved", "Ab theek ho gaya"):
        assert customer_says_issue_resolved(message) is True
