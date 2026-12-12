from pathlib import Path


def test_support_smtp_configuration_is_validated_and_configurable():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    assert "async function sendSupportSmtp(rawMessage, env)" in source
    assert "IPVERITY_SMTP_HOST" in source
    assert "IPVERITY_SMTP_PORT" in source
    assert "IPVERITY_SMTP_USERNAME" in source
    assert "IPVERITY_SMTP_FROM" in source
    assert "IPVERITY_SUPPORT_RECIPIENT" in source
    assert "sender.toLowerCase() !== username.toLowerCase()" in source
    assert "Support SMTP currently requires implicit TLS on port 465." in source
    assert "async function sendGmailSmtp" not in source


def test_support_contact_email_accepts_valid_non_gmail_addresses():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    delivery = source.split("async function sendSupportTranscript", 1)[1].split(
        "const SUPPORT_AI_SYSTEM_PROMPT", 1
    )[0]
    assert "if (!validSupportEmail(payload.email))" in delivery
    assert "A valid Gmail address is required." not in delivery
