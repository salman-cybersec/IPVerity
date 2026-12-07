"""Per-device local persistence for the IPVerity support conversation."""

from __future__ import annotations

import sqlite3
import json
import re
import secrets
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
            content TEXT NOT NULL,
            ticket_id TEXT
        )"""
    )
    columns = {row[1] for row in connection.execute("PRAGMA table_info(support_messages)")}
    if "ticket_id" not in columns:
        connection.execute("ALTER TABLE support_messages ADD COLUMN ticket_id TEXT")
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_support_messages_created_at "
        "ON support_messages(created_at DESC, id DESC)"
    )


def save_support_message(
    role: str,
    content: str,
    *,
    topic: str = "",
    ticket_id: str | None = None,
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
            "INSERT INTO support_messages(created_at, role, topic, content, ticket_id) VALUES (?, ?, ?, ?, ?)",
            (created_at, role, safe_topic, content.strip(), str(ticket_id)[:64] if ticket_id else None),
        )
        return int(cursor.lastrowid)


def recent_support_messages(*, limit: int = 100, ticket_id: str | None = None, path=None) -> list[dict[str, Any]]:
    """Return the newest bounded page in chronological order for the chat UI."""
    bounded_limit = max(1, min(int(limit), 500))
    target = path or database_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(target) as connection:
        _ensure_table(connection)
        if ticket_id:
            rows = connection.execute(
                "SELECT id, created_at, role, topic, content, ticket_id FROM support_messages "
                "WHERE ticket_id = ? ORDER BY id DESC LIMIT ?",
                (ticket_id, bounded_limit),
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT id, created_at, role, topic, content, ticket_id FROM support_messages "
                "ORDER BY id DESC LIMIT ?",
                (bounded_limit,),
            ).fetchall()
    return [
        {"id": row[0], "created_at": row[1], "role": row[2], "topic": row[3], "content": row[4], "ticket_id": row[5]}
        for row in reversed(rows)
    ]


def _ensure_ticket_table(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE IF NOT EXISTS local_support_tickets (
            ticket_id TEXT PRIMARY KEY,
            opened_at TEXT NOT NULL,
            closed_at TEXT,
            close_reason TEXT,
            installation_id TEXT
        )"""
    )
    columns = {row[1] for row in connection.execute("PRAGMA table_info(local_support_tickets)")}
    if "installation_id" not in columns:
        connection.execute("ALTER TABLE local_support_tickets ADD COLUMN installation_id TEXT")


def _saved_installation_id(connection: sqlite3.Connection) -> str | None:
    exists = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='support_customer'"
    ).fetchone()
    if not exists:
        return None
    row = connection.execute("SELECT installation_id FROM support_customer WHERE id=1").fetchone()
    return str(row[0]) if row and row[0] else None


def create_local_support_ticket(*, installation_id: str | None = None, path=None) -> str:
    """Create a unique ticket linked to the saved local customer installation."""
    target = path or database_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    ticket_id = f"IPV-SUP-{now:%Y%m%d}-{secrets.token_hex(4).upper()}"
    with sqlite3.connect(target) as connection:
        _ensure_ticket_table(connection)
        stable_id = installation_id or _saved_installation_id(connection)
        connection.execute(
            "INSERT INTO local_support_tickets(ticket_id, opened_at, installation_id) VALUES (?, ?, ?)",
            (ticket_id, now.isoformat(), stable_id),
        )
    return ticket_id


def get_or_create_local_support_ticket(*, path=None) -> str:
    """Reuse the current open ticket for this saved customer installation."""
    target = path or database_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(target) as connection:
        _ensure_ticket_table(connection)
        installation_id = _saved_installation_id(connection)
        if installation_id:
            row = connection.execute(
                "SELECT ticket_id FROM local_support_tickets "
                "WHERE closed_at IS NULL AND installation_id = ? ORDER BY opened_at DESC LIMIT 1",
                (installation_id,),
            ).fetchone()
            if not row:
                # Upgrade path: attach the most recent pre-profile open ticket
                # instead of abandoning its existing conversation.
                legacy = connection.execute(
                    "SELECT ticket_id FROM local_support_tickets "
                    "WHERE closed_at IS NULL AND installation_id IS NULL ORDER BY opened_at DESC LIMIT 1"
                ).fetchone()
                if legacy:
                    connection.execute(
                        "UPDATE local_support_tickets SET installation_id = ? WHERE ticket_id = ?",
                        (installation_id, legacy[0]),
                    )
                    row = legacy
        else:
            row = connection.execute(
                "SELECT ticket_id FROM local_support_tickets "
                "WHERE closed_at IS NULL AND installation_id IS NULL ORDER BY opened_at DESC LIMIT 1"
            ).fetchone()
    return str(row[0]) if row else create_local_support_ticket(installation_id=installation_id, path=target)



def list_local_support_tickets(*, limit: int = 50, path=None) -> list[dict[str, str | None]]:
    """Return recent tickets newest first for the local support history picker."""
    bounded_limit = max(1, min(int(limit), 200))
    target = path or database_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(target) as connection:
        connection.row_factory = sqlite3.Row
        _ensure_ticket_table(connection)
        rows = connection.execute(
            "SELECT ticket_id, opened_at, closed_at, close_reason, installation_id "
            "FROM local_support_tickets ORDER BY opened_at DESC LIMIT ?",
            (bounded_limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def close_local_support_ticket(ticket_id: str, reason: str, *, path=None) -> bool:
    """Close an open local support ticket once and record its close reason."""
    allowed_reasons = {"ai_resolved", "human_required", "customer_inactive", "customer_closed"}
    if reason not in allowed_reasons:
        raise ValueError("Unsupported support ticket close reason.")
    target = path or database_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    closed_at = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(target) as connection:
        _ensure_ticket_table(connection)
        cursor = connection.execute(
            """UPDATE local_support_tickets
               SET closed_at = ?, close_reason = ?
               WHERE ticket_id = ? AND closed_at IS NULL""",
            (closed_at, reason, ticket_id),
        )
        return cursor.rowcount == 1


def get_local_support_ticket(ticket_id: str, *, path=None) -> dict[str, str] | None:
    target = path or database_path()
    with sqlite3.connect(target) as connection:
        connection.row_factory = sqlite3.Row
        _ensure_ticket_table(connection)
        row = connection.execute(
            "SELECT ticket_id, opened_at, closed_at, close_reason, installation_id "
            "FROM local_support_tickets WHERE ticket_id=?",
            (ticket_id,),
        ).fetchone()
    return dict(row) if row else None


def queue_support_email_delivery(ticket_id: str, payload: dict[str, Any], *, path=None) -> bool:
    """Persist a policy-disclosed transcript for delivery/retry without losing it offline."""
    if (
        not isinstance(payload, dict)
        or payload.get("consent_to_email") is not True
        or payload.get("policy_accepted") is not True
        or payload.get("policy_version") != "2026-12-07-online-ai"
    ):
        raise ValueError("Current Privacy & Terms policy acceptance is required for support transcript delivery.")
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if len(encoded.encode("utf-8")) > 60000:
        raise ValueError("Support transcript is too large to queue.")
    target = path or database_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(target) as connection:
        connection.execute(
            """CREATE TABLE IF NOT EXISTS support_email_outbox (
                ticket_id TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'sent')),
                last_error TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                sent_at TEXT
            )"""
        )
        cursor = connection.execute(
            """INSERT OR IGNORE INTO support_email_outbox
               (ticket_id, payload_json, status, created_at)
               VALUES (?, ?, 'pending', ?)""",
            (ticket_id, encoded, datetime.now(timezone.utc).isoformat()),
        )
        return cursor.rowcount == 1


def pending_support_email_deliveries(*, limit: int = 20, path=None) -> list[dict[str, Any]]:
    target = path or database_path()
    with sqlite3.connect(target) as connection:
        connection.execute(
            """CREATE TABLE IF NOT EXISTS support_email_outbox (
                ticket_id TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'sent')),
                last_error TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                sent_at TEXT
            )"""
        )
        rows = connection.execute(
            "SELECT ticket_id, payload_json FROM support_email_outbox WHERE status='pending' ORDER BY created_at LIMIT ?",
            (max(1, min(int(limit), 100)),),
        ).fetchall()
    pending = []
    for ticket_id, payload_json in rows:
        try:
            payload = json.loads(payload_json)
        except (TypeError, json.JSONDecodeError):
            continue
        if isinstance(payload, dict):
            pending.append({"ticket_id": ticket_id, "payload": payload})
    return pending


def mark_support_email_delivery(ticket_id: str, *, sent: bool, error: str = "", path=None) -> None:
    target = path or database_path()
    with sqlite3.connect(target) as connection:
        connection.execute(
            """CREATE TABLE IF NOT EXISTS support_email_outbox (
                ticket_id TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'sent')),
                last_error TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                sent_at TEXT
            )"""
        )
        if sent:
            connection.execute(
                "UPDATE support_email_outbox SET status='sent', last_error='', sent_at=? WHERE ticket_id=?",
                (datetime.now(timezone.utc).isoformat(), ticket_id),
            )
        else:
            connection.execute(
                "UPDATE support_email_outbox SET last_error=? WHERE ticket_id=? AND status='pending'",
                (str(error)[:240], ticket_id),
            )


def get_support_customer(*, path=None) -> dict[str, str] | None:
    """Return the saved contact profile and stable random installation ID."""
    target = path or database_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(target) as connection:
        connection.row_factory = sqlite3.Row
        _ensure_customer_tables(connection)
        row = connection.execute(
            "SELECT installation_id, full_name, email, phone, email_status FROM support_customer WHERE id=1"
        ).fetchone()
    return dict(row) if row else None


def save_support_customer(full_name: str, email: str, phone: str, *, path=None) -> dict[str, str]:
    """Validate and persist the user's contact profile; email ownership is NOT verified."""
    name = str(full_name or "").strip()
    address = str(email or "").strip()
    contact = str(phone or "").strip()
    if not 2 <= len(name) <= 100 or any(ord(ch) < 32 for ch in name):
        raise ValueError("Enter your full name (2–100 characters).")
    pattern = r"[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?(?:\.[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)+"
    local_part, separator, domain = address.rpartition("@")
    local_part = local_part.casefold()
    if not separator or domain.casefold() != "gmail.com":
        raise ValueError("Enter a valid email address. A Gmail address ending in @gmail.com is required.")
    placeholder_names = {"test", "demo", "example", "sample", "user", "yourname", "name", "email"}
    if local_part in placeholder_names or local_part.startswith(("test.", "demo.", "sample.", "example.")):
        raise ValueError("Enter your real Gmail address, not a demo or sample address.")
    if len(address) > 254 or not re.fullmatch(pattern, address, re.IGNORECASE):
        raise ValueError("Enter a valid email address. Email ownership is not verified.")
    digits = re.sub(r"\D", "", contact)
    if not 7 <= len(digits) <= 15 or len(contact) > 24:
        raise ValueError("Enter a valid phone or WhatsApp number with country code.")
    target = path or database_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(target) as connection:
        _ensure_customer_tables(connection)
        row = connection.execute("SELECT installation_id FROM support_customer WHERE id=1").fetchone()
        installation_id = row[0] if row else secrets.token_urlsafe(32)
        connection.execute(
            """INSERT INTO support_customer(id, installation_id, full_name, email, phone, email_status)
               VALUES(1, ?, ?, ?, ?, 'unverified')
               ON CONFLICT(id) DO UPDATE SET full_name=excluded.full_name,
                 email=excluded.email, phone=excluded.phone, email_status='unverified'""",
            (installation_id, name, address, contact),
        )
    return {"installation_id": installation_id, "full_name": name, "email": address,
            "phone": contact, "email_status": "unverified"}


def _ensure_customer_tables(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE IF NOT EXISTS support_customer (
            id INTEGER PRIMARY KEY CHECK(id=1),
            installation_id TEXT NOT NULL UNIQUE,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT NOT NULL,
            email_status TEXT NOT NULL DEFAULT 'unverified'
                CHECK(email_status IN ('unverified'))
        )"""
    )
