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
