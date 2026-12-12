"""Local SQLite storage for IP lookup and proxy check history."""

from __future__ import annotations

import heapq
import ipaddress
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ipverity.services.proxy_parser import parse_proxy


_PROXY_HISTORY_FIELDS = (
    "proxy", "protocol", "input_format", "status", "exit_ip", "latency_ms", "error_code",
    "country", "region", "city", "isp", "organization", "asn",
    "is_proxy", "is_vpn", "is_tor", "intelligence_source",
    "intelligence_checked_at", "risk_score", "risk_level", "risk_reasons",
    "intelligence_note",
)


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
        connection.execute(
            """CREATE TABLE IF NOT EXISTS proxy_checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                checked_at TEXT NOT NULL,
                proxy TEXT NOT NULL,
                status TEXT NOT NULL,
                result_json TEXT NOT NULL
            )"""
        )
        connection.execute("CREATE INDEX IF NOT EXISTS idx_proxy_checks_checked_at ON proxy_checks(checked_at DESC)")
        connection.execute(
            """CREATE TABLE IF NOT EXISTS provider_daily_usage (
                provider TEXT NOT NULL,
                usage_date TEXT NOT NULL,
                query_count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (provider, usage_date)
            )"""
        )
        connection.execute(
            """CREATE TABLE IF NOT EXISTS investigation_cases (
                ip TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                notes TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )"""
        )
    return target


def save_lookup(result: dict[str, Any], path: Path | None = None) -> None:
    target = initialize_database(path)
    with sqlite3.connect(target) as connection:
        connection.execute(
            "INSERT INTO ip_lookups (ip, checked_at, source, result_json) VALUES (?, ?, ?, ?)",
            (result["ip"], result["checked_at"], result["source"], json.dumps(result)),
        )


def recent_lookups(
    limit: int = 20, path: Path | None = None, *, offset: int = 0,
) -> list[dict[str, Any]]:
    """Return a bounded page of valid lookup records, newest first."""
    bounded_limit = max(0, min(int(limit), 1000))
    bounded_offset = max(0, min(int(offset), 1_000_000))
    if bounded_limit == 0:
        return []
    target = initialize_database(path)
    with sqlite3.connect(target) as connection:
        rows = connection.execute(
            "SELECT result_json FROM ip_lookups ORDER BY id DESC LIMIT ? OFFSET ?",
            (bounded_limit, bounded_offset),
        ).fetchall()
    results: list[dict[str, Any]] = []
    for (raw_json,) in rows:
        try:
            item = json.loads(raw_json)
        except (TypeError, json.JSONDecodeError):
            continue
        if isinstance(item, dict):
            results.append(item)
    return results


def search_lookup_history(
    query: str = "", start_date: str | None = None, end_date: str | None = None,
    limit: int = 25, offset: int = 0, path: Path | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Return a filtered lookup-history page and total match count from SQLite."""
    bounded_limit = max(0, min(int(limit), 1000))
    bounded_offset = max(0, min(int(offset), 1_000_000))
    normalized_query = str(query or "").strip().casefold()
    if start_date is not None and end_date is not None and start_date > end_date:
        return [], 0
    clauses = ["json_valid(result_json) = 1", "substr(result_json, 1, 1) = '{'"]
    parameters: list[Any] = []
    if normalized_query:
        clauses.append("instr(lower(result_json), ?) > 0")
        parameters.append(normalized_query)
    if start_date is not None:
        clauses.append("substr(checked_at, 1, 10) >= ?")
        parameters.append(start_date)
    if end_date is not None:
        clauses.append("substr(checked_at, 1, 10) <= ?")
        parameters.append(end_date)
    where = " AND ".join(clauses)
    target = initialize_database(path)
    with sqlite3.connect(target) as connection:
        total = connection.execute(
            f"SELECT COUNT(*) FROM ip_lookups WHERE {where}", parameters,
        ).fetchone()[0]
        rows = connection.execute(
            f"SELECT id, result_json FROM ip_lookups WHERE {where} ORDER BY id DESC LIMIT ? OFFSET ?",
            (*parameters, bounded_limit, bounded_offset),
        ).fetchall() if bounded_limit else []
    results: list[dict[str, Any]] = []
    for history_id, raw_json in rows:
        try:
            item = json.loads(raw_json)
        except (TypeError, json.JSONDecodeError):
            continue
        if isinstance(item, dict):
            item["history_id"] = int(history_id)
            results.append(item)
    return results, int(total)


def delete_lookup_history_record(history_id: int, path: Path | None = None) -> bool:
    """Delete exactly one saved IP lookup by its SQLite history ID."""
    try:
        record_id = int(history_id)
    except (TypeError, ValueError) as exc:
        raise ValueError("History record ID must be an integer.") from exc
    if record_id <= 0:
        raise ValueError("History record ID must be positive.")
    target = initialize_database(path)
    with sqlite3.connect(target) as connection:
        cursor = connection.execute("DELETE FROM ip_lookups WHERE id = ?", (record_id,))
        return cursor.rowcount == 1


def all_lookup_history(
    query: str = "", start_date: str | None = None, end_date: str | None = None,
    path: Path | None = None, batch_size: int = 1000,
) -> list[dict[str, Any]]:
    """Load all matching lookup records with bounded keyset pages.

    Unlike offset pagination, each page resumes from the last SQLite row ID.
    This avoids repeating COUNT(*) and rescanning increasingly large offsets
    while keeping memory use bounded at the database-fetch layer.
    """
    bounded_batch = max(1, min(int(batch_size), 1000))
    normalized_query = str(query or "").strip().casefold()
    if start_date is not None and end_date is not None and start_date > end_date:
        return []

    clauses = ["json_valid(result_json) = 1", "substr(result_json, 1, 1) = '{'"]
    parameters: list[Any] = []
    if normalized_query:
        clauses.append("instr(lower(result_json), ?) > 0")
        parameters.append(normalized_query)
    if start_date is not None:
        clauses.append("substr(checked_at, 1, 10) >= ?")
        parameters.append(start_date)
    if end_date is not None:
        clauses.append("substr(checked_at, 1, 10) <= ?")
        parameters.append(end_date)

    target = initialize_database(path)
    results: list[dict[str, Any]] = []
    last_id: int | None = None
    with sqlite3.connect(target) as connection:
        while True:
            page_clauses = list(clauses)
            page_parameters = list(parameters)
            if last_id is not None:
                page_clauses.append("id < ?")
                page_parameters.append(last_id)
            page_parameters.append(bounded_batch)
            rows = connection.execute(
                f"SELECT id, result_json FROM ip_lookups WHERE {' AND '.join(page_clauses)} "
                "ORDER BY id DESC LIMIT ?",
                page_parameters,
            ).fetchall()
            if not rows:
                break
            last_id = int(rows[-1][0])
            for _row_id, raw_json in rows:
                try:
                    item = json.loads(raw_json)
                except (TypeError, json.JSONDecodeError):
                    continue
                if isinstance(item, dict):
                    results.append(item)
            if len(rows) < bounded_batch:
                break
    return results


def save_proxy_checks(results: list[dict[str, Any]], path: Path | None = None) -> int:
    """Persist sanitized proxy results; only masked proxy identifiers are stored."""
    target = initialize_database(path)
    checked_at = datetime.now(timezone.utc).isoformat()
    # Collapse duplicate masked identifiers within this save operation only.
    # Separate calls remain separate historical snapshots for trend analysis.
    latest_by_proxy: dict[str, tuple[str, str, str, str]] = {}
    for result in results:
        safe = {key: result.get(key) for key in _PROXY_HISTORY_FIELDS if key in result}
        proxy = safe.get("proxy")
        status = safe.get("status")
        if not isinstance(proxy, str) or not proxy or not isinstance(status, str):
            continue
        try:
            # Re-parse at the persistence boundary: never trust a caller's
            # display string to have already had credentials masked.
            masked_proxy = parse_proxy(proxy).masked
        except ValueError:
            # Malformed identifiers are not safe or useful history keys.
            continue
        safe["proxy"] = masked_proxy
        # The database timestamp is authoritative and always timezone-aware UTC.
        safe["checked_at"] = checked_at
        latest_by_proxy[masked_proxy] = (
            checked_at, masked_proxy, status, json.dumps(safe, ensure_ascii=False)
        )
    records = list(latest_by_proxy.values())
    if not records:
        return 0
    with sqlite3.connect(target) as connection:
        connection.executemany(
            "INSERT INTO proxy_checks (checked_at, proxy, status, result_json) VALUES (?, ?, ?, ?)",
            records,
        )
    return len(records)


def recent_proxy_checks(
    limit: int = 100, path: Path | None = None, *, offset: int = 0,
) -> list[dict[str, Any]]:
    """Return a bounded page of newest proxy history rows without loading older pages."""
    target = initialize_database(path)
    bounded_limit = max(1, min(int(limit), 1000))
    bounded_offset = max(0, min(int(offset), 1_000_000))
    with sqlite3.connect(target) as connection:
        rows = connection.execute(
            "SELECT result_json, checked_at FROM proxy_checks ORDER BY id DESC LIMIT ? OFFSET ?",
            (bounded_limit, bounded_offset),
        ).fetchall()
    history: list[dict[str, Any]] = []
    for result_json, checked_at in rows:
        result = json.loads(result_json)
        # Use the indexed UTC timestamp for both display and export fields.
        result["checked_at"] = checked_at
        result["history_checked_at"] = checked_at
        history.append(result)
    return history


def search_proxy_history(query: str = "", start_date: str | None = None, end_date: str | None = None, limit: int = 25, offset: int = 0, path: Path | None = None) -> tuple[list[dict[str, Any]], int]:
    """Return a filtered proxy-history page and total match count from SQLite."""
    bounded_limit = max(0, min(int(limit), 1000))
    bounded_offset = max(0, min(int(offset), 1_000_000))
    normalized_query = str(query or "").strip().casefold()
    if start_date is not None and end_date is not None and start_date > end_date:
        return [], 0
    clauses = ["json_valid(result_json) = 1", "substr(result_json, 1, 1) = '{'"]
    parameters: list[Any] = []
    if normalized_query:
        clauses.append("instr(lower(result_json), ?) > 0")
        parameters.append(normalized_query)
    if start_date is not None:
        clauses.append("substr(checked_at, 1, 10) >= ?")
        parameters.append(start_date)
    if end_date is not None:
        clauses.append("substr(checked_at, 1, 10) <= ?")
        parameters.append(end_date)
    where = " AND ".join(clauses)
    target = initialize_database(path)
    with sqlite3.connect(target) as connection:
        total = connection.execute(
            f"SELECT COUNT(*) FROM proxy_checks WHERE {where}", parameters,
        ).fetchone()[0]
        rows = connection.execute(
            f"SELECT result_json, checked_at FROM proxy_checks WHERE {where} ORDER BY id DESC LIMIT ? OFFSET ?",
            (*parameters, bounded_limit, bounded_offset),
        ).fetchall() if bounded_limit else []
    history: list[dict[str, Any]] = []
    for raw_json, checked_at in rows:
        try:
            item = json.loads(raw_json)
        except (TypeError, json.JSONDecodeError):
            continue
        if isinstance(item, dict):
            item["checked_at"] = checked_at
            item["history_checked_at"] = checked_at
            history.append(item)
    return history, int(total)


def all_proxy_history(query: str = "", start_date: str | None = None, end_date: str | None = None, path: Path | None = None, batch_size: int = 1000) -> list[dict[str, Any]]:
    """Load all matching proxy-history records in bounded database pages."""
    batch = max(1, min(int(batch_size), 1000))
    records: list[dict[str, Any]] = []
    offset = 0
    while True:
        page, total = search_proxy_history(query, start_date, end_date, batch, offset, path)
        if not page:
            break
        records.extend(page)
        offset += len(page)
        if offset >= total:
            break
    return records


def clear_history(path: Path | None = None) -> None:
    """Delete saved lookup and proxy history while preserving database schema."""
    target = initialize_database(path)
    with sqlite3.connect(target) as connection:
        connection.execute("DELETE FROM ip_lookups")
        connection.execute("DELETE FROM proxy_checks")
        connection.execute("DELETE FROM sqlite_sequence WHERE name IN ('ip_lookups', 'proxy_checks')")


def proxy_quality_analytics(
    path: Path | None = None,
    period: str = "30d",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Summarize saved proxy quality by day and by country/ASN/network."""
    if period not in {"7d", "30d", "all"}:
        raise ValueError("period must be one of: 7d, 30d, all")
    reference_time = now or datetime.now(timezone.utc)
    if reference_time.tzinfo is None:
        reference_time = reference_time.replace(tzinfo=timezone.utc)
    cutoff = None if period == "all" else (
        reference_time - timedelta(days=7 if period == "7d" else 30)
    ).astimezone(timezone.utc).isoformat()
    target = initialize_database(path)
    with sqlite3.connect(target) as connection:
        if cutoff is None:
            rows = connection.execute(
                "SELECT result_json, checked_at FROM proxy_checks ORDER BY id DESC"
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT result_json, checked_at FROM proxy_checks "
                "WHERE julianday(checked_at) >= julianday(?) ORDER BY id DESC",
                (cutoff,),
            ).fetchall()

    daily: dict[str, dict[str, Any]] = {}
    networks: dict[tuple[str, str, str], dict[str, Any]] = {}
    countries: dict[str, dict[str, Any]] = {}
    asns: dict[str, dict[str, Any]] = {}
    providers: dict[str, dict[str, Any]] = {}
    risk_bands = ("clear", "low", "elevated", "high", "unrated")
    totals = {
        "total": 0, "working": 0, "failed": 0, "unknown": 0,
        **{f"risk_{band}": 0 for band in risk_bands},
    }
    for raw_json, checked_at in rows:
        try:
            item = json.loads(raw_json)
        except (TypeError, json.JSONDecodeError):
            continue
        if not isinstance(item, dict):
            continue
        day = str(checked_at or "")[:10]
        if not day:
            continue
        status = str(item.get("status") or "").casefold()
        status_key = status if status in {"working", "failed"} else "unknown"
        totals["total"] += 1
        totals[status_key] += 1

        raw_level = str(item.get("risk_level") or "").strip().casefold()
        level_aliases = {
            "no provider risk flags": "clear",
            "no risk flags": "clear",
            "elevated": "elevated",
            "medium": "elevated",
        }
        risk_level = level_aliases.get(raw_level, raw_level)
        if risk_level not in {"clear", "low", "elevated", "high"}:
            try:
                score = int(item.get("risk_score"))
            except (TypeError, ValueError):
                risk_level = "unrated"
            else:
                risk_level = (
                    "high" if score >= 70 else
                    "elevated" if score >= 35 else
                    "low" if score > 0 else
                    "clear"
                )
        risk_key = f"risk_{risk_level}"
        totals[risk_key] += 1
        bucket = daily.setdefault(day, {
            "date": day, "total": 0, "working": 0, "failed": 0, "unknown": 0,
            **{f"risk_{band}": 0 for band in risk_bands},
        })
        bucket[risk_key] += 1
        bucket["total"] += 1
        bucket[status_key] += 1

        country = str(item.get("country") or "Unknown")
        asn = str(item.get("asn") or "Unknown")
        network = str(item.get("isp") or item.get("organization") or "Unknown")
        key = (country, asn, network)
        group = networks.setdefault(key, {
            "country": country, "asn": asn, "network": network,
            "total": 0, "working": 0, "failed": 0, "unknown": 0,
            **{f"risk_{band}": 0 for band in risk_bands},
        })
        group["total"] += 1
        group[status_key] += 1
        group[risk_key] += 1
        for collection, identity, field in (
            (countries, country, "country"),
            (asns, asn, "asn"),
            (providers, network, "network"),
        ):
            independent = collection.setdefault(identity, {
                field: identity, "total": 0, "working": 0, "failed": 0, "unknown": 0,
                **{f"risk_{band}": 0 for band in risk_bands},
            })
            independent["total"] += 1
            independent[status_key] += 1
            independent[risk_key] += 1

    percentage_fields = ("working", "failed", "unknown", *(f"risk_{band}" for band in risk_bands))
    def add_percentages(record: dict[str, Any]) -> None:
        denominator = record["total"]
        for field in percentage_fields:
            record[f"{field}_percent"] = (
                round(record[field] * 100 / denominator, 1) if denominator else 0.0
            )

    for bucket in daily.values():
        add_percentages(bucket)
    network_rows = list(networks.values())
    for group in network_rows:
        add_percentages(group)
    network_rows.sort(key=lambda item: (-item["total"], item["country"], item["asn"]))
    def ranked_groups(collection: dict[str, dict[str, Any]], field: str) -> list[dict[str, Any]]:
        result = list(collection.values())
        for item in result:
            add_percentages(item)
        result.sort(key=lambda item: (-item["working_percent"], -item["total"], str(item[field]).casefold()))
        return result[:100]
    add_percentages(totals)
    return {
        "period": period,
        "totals": totals,
        "daily": sorted(daily.values(), key=lambda item: item["date"]),
        "networks": network_rows[:100],
        "countries": ranked_groups(countries, "country"),
        "asns": ranked_groups(asns, "asn"),
        "providers": ranked_groups(providers, "network"),
    }


def dashboard_snapshot(
    path: Path | None = None,
    period: str = "all",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Return dashboard metrics for the last 7 days, 30 days, or all time."""
    if period not in {"7d", "30d", "all"}:
        raise ValueError("period must be one of: 7d, 30d, all")
    cutoff = None
    if period != "all":
        reference_time = now or datetime.now(timezone.utc)
        if reference_time.tzinfo is None:
            reference_time = reference_time.replace(tzinfo=timezone.utc)
        cutoff = (reference_time - timedelta(days=7 if period == "7d" else 30)).astimezone(timezone.utc).isoformat()
    target = initialize_database(path)
    risk = {"low": 0, "medium": 0, "high": 0, "unknown": 0}
    activity_heap: list[tuple[str, int, dict[str, Any]]] = []
    activity_sequence = 0

    def retain_activity(item: dict[str, Any]) -> None:
        nonlocal activity_sequence
        timestamp = str(item.get("time", ""))
        entry = (timestamp, -activity_sequence, item)
        activity_sequence += 1
        if len(activity_heap) < 10:
            heapq.heappush(activity_heap, entry)
        elif entry[:2] > activity_heap[0][:2]:
            heapq.heapreplace(activity_heap, entry)

    with sqlite3.connect(target) as connection:
        if cutoff is None:
            where_sql = ""
            params: tuple[str, ...] = ()
        else:
            where_sql = " WHERE julianday(checked_at) >= julianday(?)"
            params = (cutoff,)
        metrics = connection.execute(
            f"""SELECT
                    (SELECT COUNT(*) FROM ip_lookups{where_sql}),
                    proxy_metrics.proxy_total,
                    proxy_metrics.working,
                    proxy_metrics.failed
                FROM (
                    SELECT COUNT(*) AS proxy_total,
                           COALESCE(SUM(CASE WHEN lower(status) = 'working' THEN 1 ELSE 0 END), 0) AS working,
                           COALESCE(SUM(CASE WHEN lower(status) = 'failed' THEN 1 ELSE 0 END), 0) AS failed
                    FROM proxy_checks{where_sql}
                ) AS proxy_metrics""",
            (*params, *params),
        ).fetchone()
        ip_total, proxy_total, working, failed = (int(value or 0) for value in metrics)

        # Consume the cursor while its SQLite connection is open. This streams
        # every matching record without materializing the full history in RAM.
        proxy_rows = connection.execute(
            f"SELECT result_json, checked_at FROM proxy_checks{where_sql} ORDER BY id DESC",
            params,
        )
        for raw_json, checked_at in proxy_rows:
            try:
                item = json.loads(raw_json)
            except (TypeError, json.JSONDecodeError):
                continue
            if not isinstance(item, dict):
                continue
            level = str(item.get("risk_level") or "").casefold()
            if level not in {"low", "medium", "high"}:
                try:
                    score = int(item.get("risk_score"))
                except (TypeError, ValueError):
                    level = "unknown"
                else:
                    level = "low" if score <= 30 else "medium" if score <= 69 else "high"
            risk[level] += 1
            retain_activity({
                "time": checked_at, "type": "Proxy check",
                "target": item.get("proxy", "Proxy"), "status": item.get("status", "unknown"),
                "detail": item.get("exit_ip") or item.get("error_code") or "—",
            })

        lookup_rows = connection.execute(
            f"SELECT result_json FROM ip_lookups{where_sql} ORDER BY id DESC LIMIT 10",
            params,
        ).fetchall()

    for (raw_json,) in lookup_rows:
        try:
            item = json.loads(raw_json)
        except (TypeError, json.JSONDecodeError):
            continue
        if not isinstance(item, dict):
            continue
        retain_activity({
            "time": item.get("checked_at", ""), "type": "IP lookup",
            "target": item.get("ip", "IP address"), "status": "Completed",
            "detail": item.get("source", "—"),
        })
    recent_activity = [entry[2] for entry in sorted(activity_heap, key=lambda entry: entry[:2], reverse=True)]
    return {
        "period": period,
        "ip_lookups": int(ip_total),
        "proxy_checks": int(proxy_total),
        "working": int(working),
        "failed": int(failed),
        "risk": risk,
        "recent_activity": recent_activity,
    }


_INVESTIGATION_CASE_STATUSES = {
    "New", "Investigating", "Escalated", "Resolved", "False Positive",
}


def save_investigation_case(
    ip: str, status: str, notes: str, path: Path | None = None,
) -> dict[str, str]:
    """Persist a user's local case status and notes for a validated IP address."""
    try:
        normalized_ip = str(ipaddress.ip_address(str(ip).strip()))
    except ValueError as exc:
        raise ValueError("A valid IPv4 or IPv6 address is required.") from exc
    if status not in _INVESTIGATION_CASE_STATUSES:
        raise ValueError("Choose a valid investigation case status.")
    if not isinstance(notes, str):
        raise TypeError("Investigation notes must be text.")
    if len(notes) > 10000:
        raise ValueError("Investigation notes cannot exceed 10,000 characters.")
    updated_at = datetime.now(timezone.utc).isoformat()
    target = initialize_database(path)
    with sqlite3.connect(target) as connection:
        connection.execute(
            """INSERT INTO investigation_cases (ip, status, notes, updated_at)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(ip) DO UPDATE SET
                   status = excluded.status,
                   notes = excluded.notes,
                   updated_at = excluded.updated_at""",
            (normalized_ip, status, notes, updated_at),
        )
    return {"ip": normalized_ip, "status": status, "notes": notes, "updated_at": updated_at}


def get_investigation_case(ip: str, path: Path | None = None) -> dict[str, str] | None:
    """Return a locally saved case record for a validated IP, if one exists."""
    try:
        normalized_ip = str(ipaddress.ip_address(str(ip).strip()))
    except ValueError as exc:
        raise ValueError("A valid IPv4 or IPv6 address is required.") from exc
    target = initialize_database(path)
    with sqlite3.connect(target) as connection:
        row = connection.execute(
            "SELECT ip, status, notes, updated_at FROM investigation_cases WHERE ip = ?",
            (normalized_ip,),
        ).fetchone()
    if row is None:
        return None
    return {"ip": row[0], "status": row[1], "notes": row[2], "updated_at": row[3]}



def reserve_provider_daily_queries(
    provider: str, requested: int, daily_limit: int, path: Path | None = None,
) -> int:
    """Atomically reserve provider query quota for the current UTC day.

    Reservations are not refunded after a request: providers may count timed-out
    requests, and refunding would risk exceeding their published daily allowance.
    """
    if not isinstance(provider, str) or not provider.strip():
        raise ValueError("Provider name is required.")
    if isinstance(requested, bool) or not isinstance(requested, int) or requested < 0:
        raise ValueError("Requested query count must be a non-negative integer.")
    if isinstance(daily_limit, bool) or not isinstance(daily_limit, int) or daily_limit < 0:
        raise ValueError("Daily query limit must be a non-negative integer.")
    if requested == 0 or daily_limit == 0:
        return 0
    usage_date = datetime.now(timezone.utc).date().isoformat()
    target = initialize_database(path)
    with sqlite3.connect(target, timeout=15) as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            "SELECT query_count FROM provider_daily_usage WHERE provider = ? AND usage_date = ?",
            (provider.strip().casefold(), usage_date),
        ).fetchone()
        used = int(row[0]) if row else 0
        allowed = max(0, min(requested, daily_limit - used))
        if allowed:
            connection.execute(
                """INSERT INTO provider_daily_usage (provider, usage_date, query_count)
                   VALUES (?, ?, ?)
                   ON CONFLICT(provider, usage_date)
                   DO UPDATE SET query_count = query_count + excluded.query_count""",
                (provider.strip().casefold(), usage_date, allowed),
            )
        return allowed
