"""Per-device local persistence for the IPVerity support conversation."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from typing import Any

from ipverity.storage import database_path


_ALLOWED_ROLES = {"user", "assistant"}
_MAX_MESSAGE_LENGTH = 8000


def _ensure_table(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE IF NOT EXISTS support_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('user', 'assistant')),
            topic TEXT NOT NULL DEFAULT '',
            content TEXT NOT NULL
        )"""
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_support_messages_created_at "
        "ON support_messages(created_at DESC, id DESC)"
    )


def save_support_message(
    role: str,
    content: str,
    *,
    topic: str = "",
    path=None,
) -> int:
    """Save one bounded chat message in this device's local IPVerity database."""
    if role not in _ALLOWED_ROLES:
        raise ValueError("role must be 'user' or 'assistant'")
    if not isinstance(content, str) or not content.strip():
        raise ValueError("message content must not be empty")
    if len(content) > _MAX_MESSAGE_LENGTH:
        raise ValueError(f"message content must be at most {_MAX_MESSAGE_LENGTH} characters")
    safe_topic = topic.strip()[:80] if isinstance(topic, str) else ""
    target = path or database_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    created_at = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(target) as connection:
        _ensure_table(connection)
        cursor = connection.execute(
            "INSERT INTO support_messages(created_at, role, topic, content) VALUES (?, ?, ?, ?)",
            (created_at, role, safe_topic, content.strip()),
        )
        return int(cursor.lastrowid)


def recent_support_messages(*, limit: int = 100, path=None) -> list[dict[str, Any]]:
    """Return the newest bounded page in chronological order for the chat UI."""
    bounded_limit = max(1, min(int(limit), 500))
    target = path or database_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(target) as connection:
        _ensure_table(connection)
        rows = connection.execute(
            "SELECT id, created_at, role, topic, content FROM support_messages "
            "ORDER BY id DESC LIMIT ?",
            (bounded_limit,),
        ).fetchall()
    return [
        {"id": row[0], "created_at": row[1], "role": row[2], "topic": row[3], "content": row[4]}
        for row in reversed(rows)
    ]
