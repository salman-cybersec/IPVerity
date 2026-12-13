from pathlib import Path


def test_support_transcript_delivery_recovers_stale_worker_reservations():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    delivery = source.split("async function sendSupportTranscript", 1)[1].split(
        "const SUPPORT_AI_SYSTEM_PROMPT", 1
    )[0]

    assert "SELECT device_hash, status, created_at FROM support_email_deliveries" in delivery
    assert "Date.now() - previousAttempt >= 10 * 60 * 1000" in delivery
    assert "UPDATE support_email_deliveries SET created_at=?" in delivery
    assert "AND status='sending' AND created_at=?" in delivery
    assert "INSERT OR IGNORE INTO support_email_deliveries" in delivery
    assert "if (!reclaimed.meta?.changes)" in delivery
    assert "if (!inserted.meta?.changes)" in delivery
    assert 'if (existing.status === "sent") return { status: "already_sent"' in delivery


def test_smtp_envelope_recipient_matches_configured_support_recipient():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    smtp = source.split("async function sendSupportSmtp", 1)[1].split(
        "function base64UrlUtf8", 1
    )[0]
    assert 'const recipient = String(env.IPVERITY_SUPPORT_RECIPIENT || "cypherxsamii@gmail.com").trim();' in smtp
    assert 'await command("RCPT TO:<" + recipient + ">", [250, 251]);' in smtp
    assert 'RCPT TO:<cypherxsamii@gmail.com>' not in smtp
