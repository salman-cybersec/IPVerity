from __future__ import annotations

import pytest

from backend.support_sessions import (
    append_ticket_message, close_ticket, create_ticket, initialize_support_schema,
    mark_ticket_email_sent, save_verified_customer,
)


def _customer(tmp_path):
    db = tmp_path / "support.sqlite3"
    initialize_support_schema(db)
    customer = save_verified_customer(
        db, installation_id="install-" + "x" * 40,
        full_name="Test Customer", email="customer@gmail.com",
        phone="+923001234567", verified_at=1_800_000_000,
    )
    return db, customer


def test_verified_profile_is_reused_for_same_installation(tmp_path):
    db, first = _customer(tmp_path)
    second = save_verified_customer(
        db, installation_id="install-" + "x" * 40,
        full_name="Updated Name", email="customer@gmail.com",
        phone="+923001234567", verified_at=1_800_000_001,
    )
    assert first["customer_id"] == second["customer_id"]
    assert second["full_name"] == "Updated Name"


def test_each_support_session_gets_a_distinct_ticket(tmp_path):
    db, customer = _customer(tmp_path)
    first = create_ticket(db, customer_id=customer["customer_id"])
    second = create_ticket(db, customer_id=customer["customer_id"])
    assert first.startswith("IPV-SUP-")
    assert second.startswith("IPV-SUP-")
    assert first != second


def test_ticket_close_returns_customer_and_complete_transcript_once(tmp_path):
    db, customer = _customer(tmp_path)
    ticket = create_ticket(db, customer_id=customer["customer_id"])
    append_ticket_message(db, ticket_id=ticket, role="user", content="My scan is stuck.")
    append_ticket_message(db, ticket_id=ticket, role="assistant", content="Please restart the scan.")
    closed = close_ticket(db, ticket_id=ticket, reason="ai_resolved")
    assert closed is not None
    assert closed["email"] == "customer@gmail.com"
    assert closed["phone"] == "+923001234567"
    assert [item["role"] for item in closed["messages"]] == ["user", "assistant"]
    assert close_ticket(db, ticket_id=ticket, reason="customer_closed") is None


def test_closed_ticket_rejects_new_messages_and_email_is_idempotent(tmp_path):
    db, customer = _customer(tmp_path)
    ticket = create_ticket(db, customer_id=customer["customer_id"])
    close_ticket(db, ticket_id=ticket, reason="customer_inactive")
    with pytest.raises(ValueError):
        append_ticket_message(db, ticket_id=ticket, role="user", content="Late reply")
    assert mark_ticket_email_sent(db, ticket_id=ticket) is True
    assert mark_ticket_email_sent(db, ticket_id=ticket) is False
