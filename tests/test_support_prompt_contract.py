from pathlib import Path


def test_online_support_keeps_messages_in_current_ticket_without_repeated_confirmation():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    prompt = source.split("const SUPPORT_AI_SYSTEM_PROMPT =", 1)[1].split(
        "\n\nfunction redactSupportSecrets", 1
    )[0]

    assert "Continue the existing conversation in the current open ticket for every customer message." in prompt
    assert "Do not ask after each reply whether they want a new chat, a new ticket, or to continue." in prompt
    assert "Do not show or request a Yes/No confirmation for starting another chat or creating a ticket." in prompt
    assert "Only a customer action on the explicit Start new support ticket button creates a new ticket." in prompt
    assert "Never treat a bare Yes or No as a request to create/close a ticket." in prompt
    assert "Do not repeatedly ask whether the issue is resolved after every answer." in prompt
    assert "Never append a routine \"Was this helpful?\"" in prompt
    assert "Do not present Yes/No choices or buttons as a standard ending." in prompt
    assert "a bare \"yes\", \"no\", \"ok\", or similar short reply is never proof of resolution" in prompt


def test_support_assistant_responds_contextually_and_never_prompts_continue_chat():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    prompt = source.split("const SUPPORT_AI_SYSTEM_PROMPT =", 1)[1].split(
        "\n\nfunction redactSupportSecrets", 1
    )[0]
    assert "professional in-product customer support representative" in prompt
    assert "answer it directly" in prompt
    assert "Use the full recent conversation as context" in prompt
    assert "Never tell the customer to click \"Continue Chat\"" in prompt
