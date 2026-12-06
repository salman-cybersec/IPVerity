"""Small, bounded RSS/Atom reader for cybersecurity news headlines."""

from __future__ import annotations

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html import unescape
from urllib.error import URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen
import re
import xml.etree.ElementTree as ET


FEEDS = (
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
)
MAX_FEED_BYTES = 1_000_000


def _text(value: str | None, limit: int = 360) -> str:
    if not value:
        return ""
    value = re.sub(r"<[^>]*>", " ", value)
    value = re.sub(r"\s+", " ", unescape(value)).strip()
    return value[:limit]


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].casefold()


def _child_text(element: ET.Element, *names: str) -> str:
    wanted = {name.casefold() for name in names}
    for child in element.iter():
        if child is element:
            continue
        if _local_name(child.tag) in wanted:
            value = "".join(child.itertext()).strip()
            if value:
                return value
    return ""


def _entry_link(entry: ET.Element) -> str:
    for child in entry:
        if _local_name(child.tag) == "link":
            href = child.attrib.get("href") or child.text or ""
            if href.strip():
                return href.strip()
    return ""


def _date(value: str) -> str:
    if not value:
        return ""
    try:
        parsed = parsedate_to_datetime(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc).isoformat()
        except (TypeError, ValueError, OverflowError):
            return value[:80]


def parse_feed(xml_data: bytes, source: str, limit: int = 15) -> list[dict[str, str]]:
    root = ET.fromstring(xml_data)
    entries = [node for node in root.iter() if _local_name(node.tag) in {"item", "entry"}]
    output = []
    for entry in entries[:max(0, limit)]:
        title = _text(_child_text(entry, "title"), 180)
        link = _entry_link(entry) or _child_text(entry, "link")
        parsed = urlparse(link)
        if not title or parsed.scheme != "https" or not parsed.netloc:
            continue
        summary = _child_text(entry, "description", "summary", "content")
        date = _child_text(entry, "pubdate", "published", "updated", "date")
        output.append({
            "title": title,
            "url": link,
            "summary": _text(summary),
            "published": _date(date),
            "source": source,
        })
    return output


def fetch_security_news(*, timeout: float = 7.0, max_items: int = 30) -> dict:
    if not 1 <= max_items <= 100:
        raise ValueError("max_items must be between 1 and 100.")
    items: list[dict[str, str]] = []
    sources: list[dict[str, str]] = []
    seen: set[str] = set()
    for name, url in FEEDS:
        try:
            request = Request(url, headers={"User-Agent": "IPVerity/0.1 security-news-reader"})
            with urlopen(request, timeout=timeout) as response:
                data = response.read(MAX_FEED_BYTES + 1)
            if len(data) > MAX_FEED_BYTES:
                raise ValueError("Feed exceeded the 1 MB safety limit.")
            parsed = parse_feed(data, name, limit=max_items)
            added = 0
            for item in parsed:
                if item["url"] in seen:
                    continue
                seen.add(item["url"])
                items.append(item)
                added += 1
            sources.append({"name": name, "status": "available", "items": str(added)})
        except Exception as exc:
            sources.append({"name": name, "status": "unavailable", "error": str(exc)[:140]})
    items.sort(key=lambda item: item.get("published", ""), reverse=True)
    return {
        "items": items[:max_items],
        "sources": sources,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }
