"""Persistent support customer, ticket and transcript storage.

The API layer validates email syntax (without OTP or ownership verification) before calling
save_support_customer(). This module never sends email itself.
"""
from __future__ import annotations

import hashlib
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any


def _connect(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_support_schema(db_path: str | Path) -> None:
    with _connect(db_path) as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS support_customers (
                customer_id TEXT PRIMARY KEY,
                installation_hash TEXT NOT NULL UNIQUE,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL,
                email_normalized TEXT NOT NULL,
                phone TEXT NOT NULL,
                email_validated_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS support_tickets (
                ticket_id TEXT PRIMARY KEY,
                customer_id TEXT NOT NULL REFERENCES support_customers(customer_id),
                status TEXT NOT NULL CHECK(status IN ('open', 'closed')),
                opened_at INTEGER NOT NULL,
                closed_at INTEGER,
                close_reason TEXT,
                email_sent_at INTEGER,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS support_ticket_messages (
                message_id INTEGER PRIMARY KEY AUTOINCREMENT,
                ticket_id TEXT NOT NULL REFERENCES support_tickets(ticket_id),
                role TEXT NOT NULL CHECK(role IN ('user', 'assistant', 'system')),
                content TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_support_tickets_customer
                ON support_tickets(customer_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_support_messages_ticket
                ON support_ticket_messages(ticket_id, message_id);
            """
        )
        columns = {row["name"] for row in db.execute("PRAGMA table_info(support_customers)")}
        if "email_verified_at" in columns and "email_validated_at" not in columns:
            db.execute("ALTER TABLE support_customers RENAME COLUMN email_verified_at TO email_validated_at")


def installation_digest(installation_id: str) -> str:
    value = installation_id.strip()
    if len(value) < 32 or len(value) > 128:
        raise ValueError("A valid installation identifier is required.")
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def save_support_customer(
    db_path: str | Path, *, installation_id: str, full_name: str,
    email: str, phone: str, validated_at: int | None = None,
) -> dict[str, Any]:
    """Create/update a customer after syntax validation; ownership remains unverified."""
    name = " ".join(full_name.split())
    address = email.strip()
    normalized = address.casefold()
    contact = phone.strip()
    if not name or len(name) > 120:
        raise ValueError("Full name is required (maximum 120 characters).")
    parts = normalized.split("@")
    if len(normalized) > 254 or len(parts) != 2 or not parts[0] or "." not in parts[1] or parts[1].startswith(".") or parts[1].endswith(".") or ".." in normalized or any(ch.isspace() for ch in normalized):
        raise ValueError("Enter a valid email address. Email ownership is not verified.")
    if not contact or len(contact) > 32:
        raise ValueError("A phone or WhatsApp number is required.")
    digest = installation_digest(installation_id)
    now = int(time.time())
    validated = int(validated_at or now)
    customer_id = secrets.token_urlsafe(18)
    with _connect(db_path) as db:
        existing = db.execute(
            "SELECT customer_id FROM support_customers WHERE installation_hash=?",
            (digest,),
        ).fetchone()
        if existing:
            customer_id = str(existing["customer_id"])
            db.execute(
                """UPDATE support_customers SET full_name=?, email=?, email_normalized=?,
                   phone=?, email_validated_at=?, updated_at=? WHERE customer_id=?""",
                (name, address, normalized, contact, validated, now, customer_id),
            )
        else:
            db.execute(
                """INSERT INTO support_customers
                   (customer_id, installation_hash, full_name, email, email_normalized,
                    phone, email_validated_at, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (customer_id, digest, name, address, normalized, contact, validated, now, now),
            )
    return {"customer_id": customer_id, "full_name": name, "email": address, "phone": contact}


def create_ticket(db_path: str | Path, *, customer_id: str) -> str:
    now = int(time.time())
    ticket_id = f"IPV-SUP-{time.strftime('%Y%m%d', time.gmtime(now))}-{secrets.token_hex(4).upper()}"
    with _connect(db_path) as db:
        exists = db.execute(
            "SELECT 1 FROM support_customers WHERE customer_id=?", (customer_id,)
        ).fetchone()
        if not exists:
            raise ValueError("Support customer was not found.")
        db.execute(
            """INSERT INTO support_tickets(ticket_id, customer_id, status, opened_at, created_at)
               VALUES (?, ?, 'open', ?, ?)""",
            (ticket_id, customer_id, now, now),
        )
    return ticket_id


def append_ticket_message(
    db_path: str | Path, *, ticket_id: str, role: str, content: str,
) -> None:
    text = content.strip()
    if role not in {"user", "assistant", "system"}:
        raise ValueError("Unsupported support message role.")
    if not text or len(text) > 8000:
        raise ValueError("Support message must contain 1–8,000 characters.")
    with _connect(db_path) as db:
        row = db.execute(
            "SELECT status FROM support_tickets WHERE ticket_id=?", (ticket_id,)
        ).fetchone()
        if not row or row["status"] != "open":
            raise ValueError("Support ticket is not open.")
        db.execute(
            "INSERT INTO support_ticket_messages(ticket_id, role, content, created_at) VALUES (?, ?, ?, ?)",
            (ticket_id, role, text, int(time.time())),
        )


def close_ticket(
    db_path: str | Path, *, ticket_id: str, reason: str,
) -> dict[str, Any] | None:
    """Close once and return the full customer + transcript snapshot once.

    A None result means it was already closed; callers must not send another email.
    """
    allowed = {"ai_resolved", "human_required", "customer_inactive", "customer_closed"}
    if reason not in allowed:
        raise ValueError("Unsupported ticket close reason.")
    now = int(time.time())
    with _connect(db_path) as db:
        db.execute("BEGIN IMMEDIATE")
        ticket = db.execute(
            """SELECT t.ticket_id, t.status, t.opened_at, c.full_name, c.email, c.phone
               FROM support_tickets t JOIN support_customers c ON c.customer_id=t.customer_id
               WHERE t.ticket_id=?""",
            (ticket_id,),
        ).fetchone()
        if not ticket or ticket["status"] != "open":
            return None
        db.execute(
            "UPDATE support_tickets SET status='closed', closed_at=?, close_reason=? WHERE ticket_id=? AND status='open'",
            (now, reason, ticket_id),
        )
        messages = db.execute(
            """SELECT role, content, created_at FROM support_ticket_messages
               WHERE ticket_id=? ORDER BY message_id""",
            (ticket_id,),
        ).fetchall()
        return {
            "ticket_id": ticket_id,
            "full_name": ticket["full_name"],
            "email": ticket["email"],
            "phone": ticket["phone"],
            "opened_at": ticket["opened_at"],
            "closed_at": now,
            "close_reason": reason,
            "messages": [dict(row) for row in messages],
        }


def mark_ticket_email_sent(db_path: str | Path, *, ticket_id: str) -> bool:
    """Mark delivery after provider success; false prevents duplicate delivery."""
    with _connect(db_path) as db:
        cursor = db.execute(
            """UPDATE support_tickets SET email_sent_at=?
               WHERE ticket_id=? AND status='closed' AND email_sent_at IS NULL""",
            (int(time.time()), ticket_id),
        )
        return cursor.rowcount == 1
