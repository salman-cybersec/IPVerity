from pathlib import Path

import pytest

from ipverity.services.support_history import recent_support_messages, save_support_message


def test_support_messages_are_saved_and_returned_oldest_first(tmp_path: Path):
    database = tmp_path / "ipverity.sqlite3"
    first = save_support_message("user", "How do I scan an IP?", path=database)
    second = save_support_message(
        "assistant", "Open Home and enter the IP.", topic="ip_lookup", path=database
    )

    rows = recent_support_messages(path=database)

    assert [row["id"] for row in rows] == [first, second]
    assert [row["role"] for row in rows] == ["user", "assistant"]
    assert rows[1]["topic"] == "ip_lookup"


def test_support_history_is_bounded(tmp_path: Path):
    database = tmp_path / "ipverity.sqlite3"
    for index in range(4):
        save_support_message("user", f"Question {index}", path=database)

    rows = recent_support_messages(limit=2, path=database)

    assert [row["content"] for row in rows] == ["Question 2", "Question 3"]


@pytest.mark.parametrize("role", ["system", "admin", "", None])
def test_invalid_support_role_is_rejected(tmp_path: Path, role):
    with pytest.raises(ValueError):
        save_support_message(role, "test", path=tmp_path / "ipverity.sqlite3")


@pytest.mark.parametrize("content", ["", "  ", None])
def test_empty_support_message_is_rejected(tmp_path: Path, content):
    with pytest.raises(ValueError):
        save_support_message("user", content, path=tmp_path / "ipverity.sqlite3")


def test_oversized_support_message_is_rejected(tmp_path: Path):
    with pytest.raises(ValueError):
        save_support_message("user", "x" * 8001, path=tmp_path / "ipverity.sqlite3")


def test_support_customer_profile_persists_once_per_installation(tmp_path: Path):
    from ipverity.services.support_history import get_support_customer, save_support_customer

    database = tmp_path / "ipverity.sqlite3"
    first = save_support_customer("Test Customer", "customer.one@gmail.com", "+923001234567", path=database)
    loaded = get_support_customer(path=database)
    updated = save_support_customer("Test Customer Updated", "customer.two@gmail.com", "+923009876543", path=database)

    assert loaded == first
    assert updated["installation_id"] == first["installation_id"]
    assert updated["email_status"] == "unverified"
    assert updated["email"] == "customer.two@gmail.com"


@pytest.mark.parametrize("email", ["invalid", "user@", "@gmail.com", "a b@gmail.com"])
def test_support_customer_rejects_invalid_email_without_otp(tmp_path: Path, email):
    from ipverity.services.support_history import save_support_customer

    with pytest.raises(ValueError, match="valid email"):
        save_support_customer("Test Customer", email, "+923001234567", path=tmp_path / "ipverity.sqlite3")


def test_support_customer_rejects_invalid_phone(tmp_path: Path):
    from ipverity.services.support_history import save_support_customer

    with pytest.raises(ValueError, match="phone"):
        save_support_customer("Test Customer", "customer.one@gmail.com", "123", path=tmp_path / "ipverity.sqlite3")


@pytest.mark.parametrize("email", ["demo@gmail.com", "test@gmail.com", "example@gmail.com", "sample@gmail.com", "yourname@gmail.com"])
def test_support_customer_rejects_demo_email_addresses(tmp_path: Path, email):
    from ipverity.services.support_history import save_support_customer

    with pytest.raises(ValueError, match="demo or sample"):
        save_support_customer("Test Customer", email, "+923001234567", path=tmp_path / "ipverity.sqlite3")


def test_local_support_tickets_are_unique(tmp_path: Path):
    from ipverity.services.support_history import create_local_support_ticket

    database = tmp_path / "ipverity.sqlite3"
    first = create_local_support_ticket(path=database)
    second = create_local_support_ticket(path=database)

    assert first.startswith("IPV-SUP-")
    assert second.startswith("IPV-SUP-")
    assert first != second


@pytest.mark.parametrize("email", ["customer@outlook.com", "customer@yahoo.com"])
def test_support_customer_requires_gmail_address(tmp_path: Path, email):
    from ipverity.services.support_history import save_support_customer

    with pytest.raises(ValueError, match="Gmail"):
        save_support_customer("Test Customer", email, "+923001234567", path=tmp_path / "ipverity.sqlite3")



def test_support_messages_are_scoped_to_ticket_and_legacy_rows_migrate(tmp_path: Path):
    import sqlite3
    from ipverity.services.support_history import create_local_support_ticket

    database = tmp_path / "ipverity.sqlite3"
    # Simulate an older installation created before ticket_id existed.
    with sqlite3.connect(database) as connection:
        connection.execute(
            """CREATE TABLE support_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('user', 'assistant')),
                topic TEXT NOT NULL DEFAULT '',
                content TEXT NOT NULL
            )"""
        )
        connection.execute(
            "INSERT INTO support_messages(created_at, role, topic, content) VALUES (?, ?, ?, ?)",
            ("2026-01-01T00:00:00+00:00", "user", "", "Old legacy message"),
        )

    first_ticket = create_local_support_ticket(path=database)
    second_ticket = create_local_support_ticket(path=database)
    save_support_message("user", "First ticket question", ticket_id=first_ticket, path=database)
    save_support_message("assistant", "First ticket answer", ticket_id=first_ticket, path=database)
    save_support_message("user", "Second ticket question", ticket_id=second_ticket, path=database)

    first_rows = recent_support_messages(ticket_id=first_ticket, path=database)
    second_rows = recent_support_messages(ticket_id=second_ticket, path=database)

    assert [row["content"] for row in first_rows] == [
        "First ticket question", "First ticket answer"
    ]
    assert [row["content"] for row in second_rows] == ["Second ticket question"]
    assert all(row["ticket_id"] == first_ticket for row in first_rows)
    with sqlite3.connect(database) as connection:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(support_messages)")}
    assert "ticket_id" in columns



def test_local_support_ticket_closes_once_with_reason(tmp_path: Path):
    import sqlite3
    from ipverity.services.support_history import close_local_support_ticket, create_local_support_ticket

    database = tmp_path / "ipverity.sqlite3"
    ticket_id = create_local_support_ticket(path=database)

    assert close_local_support_ticket(ticket_id, "customer_inactive", path=database) is True
    assert close_local_support_ticket(ticket_id, "customer_inactive", path=database) is False
    with sqlite3.connect(database) as connection:
        closed_at, reason = connection.execute(
            "SELECT closed_at, close_reason FROM local_support_tickets WHERE ticket_id = ?",
            (ticket_id,),
        ).fetchone()
    assert closed_at
    assert reason == "customer_inactive"



def test_support_email_outbox_persists_policy_accepted_transcript_and_marks_delivery_once(tmp_path: Path):
    from ipverity.services.support_history import (
        mark_support_email_delivery,
        pending_support_email_deliveries,
        queue_support_email_delivery,
    )

    database = tmp_path / "ipverity.sqlite3"
    ticket_id = "IPV-SUP-20261206-1234ABCD"
    payload = {
        "ticket_id": ticket_id,
        "full_name": "Test Customer",
        "email": "customer@gmail.com",
        "consent_to_email": True,
        "policy_accepted": True,
        "policy_version": "2026-12-07-online-ai",
        "messages": [{"role": "user", "content": "Need help"}],
    }

    assert queue_support_email_delivery(ticket_id, payload, path=database) is True
    assert queue_support_email_delivery(ticket_id, payload, path=database) is False
    pending = pending_support_email_deliveries(path=database)
    assert len(pending) == 1
    assert pending[0]["payload"] == payload

    mark_support_email_delivery(ticket_id, sent=False, error="offline", path=database)
    assert len(pending_support_email_deliveries(path=database)) == 1
    mark_support_email_delivery(ticket_id, sent=True, path=database)
    assert pending_support_email_deliveries(path=database) == []


def test_support_email_outbox_rejects_missing_policy_acceptance(tmp_path: Path):
    from ipverity.services.support_history import queue_support_email_delivery

    with pytest.raises(ValueError, match="Privacy & Terms"):
        queue_support_email_delivery(
            "IPV-SUP-20261206-1234ABCD",
            {"consent_to_email": True, "policy_accepted": False, "policy_version": "2026-12-07-online-ai"},
            path=tmp_path / "ipverity.sqlite3",
        )



def test_active_local_support_ticket_is_reused_until_closed(tmp_path: Path):
    from ipverity.services.support_history import (
        close_local_support_ticket,
        get_or_create_local_support_ticket,
    )

    database = tmp_path / "ipverity.sqlite3"
    first = get_or_create_local_support_ticket(path=database)
    assert get_or_create_local_support_ticket(path=database) == first
    assert close_local_support_ticket(first, "customer_closed", path=database) is True
    second = get_or_create_local_support_ticket(path=database)
    assert second != first

@pytest.mark.parametrize(
    "close_reason",
    ["ai_resolved", "human_required", "customer_inactive", "customer_closed"],
)
def test_every_ticket_close_reason_is_recorded_once(tmp_path: Path, close_reason: str):
    from ipverity.services.support_history import (
        close_local_support_ticket, create_local_support_ticket, get_local_support_ticket,
    )

    database = tmp_path / "ipverity.sqlite3"
    ticket_id = create_local_support_ticket(path=database)

    assert close_local_support_ticket(ticket_id, close_reason, path=database) is True
    assert close_local_support_ticket(ticket_id, close_reason, path=database) is False
    ticket = get_local_support_ticket(ticket_id, path=database)
    assert ticket is not None
    assert ticket["closed_at"]
    assert ticket["close_reason"] == close_reason

def test_local_support_ticket_history_lists_open_and_closed_newest_first(tmp_path: Path):
    from ipverity.services.support_history import (
        close_local_support_ticket, create_local_support_ticket, list_local_support_tickets,
        save_support_message, recent_support_messages,
    )

    database = tmp_path / "ipverity.sqlite3"
    older = create_local_support_ticket(path=database)
    save_support_message("user", "Older ticket transcript", ticket_id=older, path=database)
    assert close_local_support_ticket(older, "ai_resolved", path=database)
    newer = create_local_support_ticket(path=database)
    save_support_message("assistant", "New active conversation", ticket_id=newer, path=database)

    tickets = list_local_support_tickets(path=database)
    assert [item["ticket_id"] for item in tickets] == [newer, older]
    assert tickets[0]["closed_at"] is None
    assert tickets[1]["close_reason"] == "ai_resolved"
    assert [row["content"] for row in recent_support_messages(ticket_id=older, path=database)] == [
        "Older ticket transcript"
    ]
    assert [row["content"] for row in recent_support_messages(ticket_id=newer, path=database)] == [
        "New active conversation"
    ]


def test_local_support_ticket_history_is_bounded(tmp_path: Path):
    from ipverity.services.support_history import create_local_support_ticket, list_local_support_tickets

    database = tmp_path / "ipverity.sqlite3"
    tickets = [create_local_support_ticket(path=database) for _ in range(4)]
    assert len(list_local_support_tickets(limit=2, path=database)) == 2

def test_support_tickets_are_bound_to_saved_installation_identity(tmp_path: Path):
    import sqlite3
    from ipverity.services.support_history import (
        create_local_support_ticket, get_or_create_local_support_ticket,
        get_local_support_ticket, save_support_customer,
    )

    database = tmp_path / "ipverity.sqlite3"
    profile = save_support_customer(
        "Test Customer", "customer@gmail.com", "+923001234567", path=database
    )
    active = get_or_create_local_support_ticket(path=database)
    assert get_or_create_local_support_ticket(path=database) == active
    record = get_local_support_ticket(active, path=database)
    assert record is not None
    assert record["installation_id"] == profile["installation_id"]

    other = create_local_support_ticket(installation_id="another-installation", path=database)
    assert other != active
    assert get_local_support_ticket(other, path=database)["installation_id"] == "another-installation"
    assert get_or_create_local_support_ticket(path=database) == active


def test_existing_ticket_table_gets_installation_id_migration(tmp_path: Path):
    import sqlite3
    from ipverity.services.support_history import list_local_support_tickets, create_local_support_ticket

    database = tmp_path / "ipverity.sqlite3"
    with sqlite3.connect(database) as connection:
        connection.execute(
            "CREATE TABLE local_support_tickets (ticket_id TEXT PRIMARY KEY, opened_at TEXT NOT NULL, "
            "closed_at TEXT, close_reason TEXT)"
        )
        connection.execute(
            "INSERT INTO local_support_tickets(ticket_id, opened_at) VALUES ('OLD-TICKET', '2026-01-01T00:00:00+00:00')"
        )
    assert list_local_support_tickets(path=database)[0]["ticket_id"] == "OLD-TICKET"
    new_ticket = create_local_support_ticket(installation_id="install-123", path=database)
    assert list_local_support_tickets(path=database)[0]["installation_id"] == "install-123"
    with sqlite3.connect(database) as connection:
        cols = {row[1] for row in connection.execute("PRAGMA table_info(local_support_tickets)")}
    assert "installation_id" in cols

def test_existing_open_ticket_is_attached_when_customer_profile_is_added(tmp_path: Path):
    from ipverity.services.support_history import (
        create_local_support_ticket, get_or_create_local_support_ticket,
        get_local_support_ticket, save_support_customer, save_support_message,
        recent_support_messages,
    )

    database = tmp_path / "ipverity.sqlite3"
    old_ticket = create_local_support_ticket(path=database)
    save_support_message("user", "I already started a support chat", ticket_id=old_ticket, path=database)
    profile = save_support_customer(
        "Existing Customer", "existing@gmail.com", "+923001112233", path=database
    )

    restored = get_or_create_local_support_ticket(path=database)
    assert restored == old_ticket
    ticket = get_local_support_ticket(restored, path=database)
    assert ticket["installation_id"] == profile["installation_id"]
    assert recent_support_messages(ticket_id=restored, path=database)[0]["content"] == (
        "I already started a support chat"
    )

def test_support_email_outbox_keeps_large_multilingual_transcript(tmp_path: Path):
    from ipverity.services.support_history import (
        queue_support_email_delivery, pending_support_email_deliveries,
    )

    database = tmp_path / "ipverity.sqlite3"
    ticket_id = "IPV-SUP-20261206-URDU1234"
    urdu_text = "مسئلہ حل کرنے کی کوشش جاری ہے۔" * 100
    payload = {
        "ticket_id": ticket_id,
        "consent_to_email": True,
        "policy_accepted": True,
        "policy_version": "2026-12-07-online-ai",
        "messages": [
            {"role": role, "content": urdu_text, "created_at": str(index)}
            for index, role in enumerate(["user", "assistant", "user", "assistant"])
        ],
    }
    assert queue_support_email_delivery(ticket_id, payload, path=database) is True
    pending = pending_support_email_deliveries(path=database)
    assert pending[0]["payload"] == payload

