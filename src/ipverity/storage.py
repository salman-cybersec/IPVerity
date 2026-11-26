"""Local SQLite storage for lookup history."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any


def database_path() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / ".local" / "share")
    directory = Path(base) / "IPVerity"
    directory.mkdir(parents=True, exist_ok=True)
    return directory / "ipverity.sqlite3"


def initialize_database(path: Path | None = None) -> Path:
    target = path or database_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(target) as connection:
        connection.execute(
            """CREATE TABLE IF NOT EXISTS ip_lookups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                checked_at TEXT NOT NULL,
                source TEXT NOT NULL,
                result_json TEXT NOT NULL
            )"""
        )
        connection.execute("CREATE INDEX IF NOT EXISTS idx_ip_lookups_checked_at ON ip_lookups(checked_at DESC)")
    return target


def save_lookup(result: dict[str, Any], path: Path | None = None) -> None:
    target = initialize_database(path)
    with sqlite3.connect(target) as connection:
        connection.execute(
            "INSERT INTO ip_lookups (ip, checked_at, source, result_json) VALUES (?, ?, ?, ?)",
            (result["ip"], result["checked_at"], result["source"], json.dumps(result)),
        )


def recent_lookups(limit: int = 20, path: Path | None = None) -> list[dict[str, Any]]:
    target = initialize_database(path)
    with sqlite3.connect(target) as connection:
        rows = connection.execute(
            "SELECT result_json FROM ip_lookups ORDER BY id DESC LIMIT ?",
            (max(1, min(int(limit), 500)),),
        ).fetchall()
    return [json.loads(row[0]) for row in rows]
