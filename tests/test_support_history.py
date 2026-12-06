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
