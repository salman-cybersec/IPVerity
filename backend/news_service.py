"""Shared cybersecurity news aggregation for all enrolled IPVerity desktops.

The API caches public RSS/Atom headlines centrally. It never turns article mentions
into malicious-IP indicators; news is informational only.
"""
from __future__ import annotations

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html import unescape
import re
import threading
import time
from urllib.parse import urlparse
from urllib.request import Request, urlopen
import xml.etree.ElementTree as ET

FEEDS = (
    ("The Hacker News", "https://thehackernews.com/feeds/posts/default"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
    ("CISA News", "https://www.cisa.gov/news.xml"),
    ("CISA ICS Advisories", "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/"),
)
REFRESH_SECONDS = 15 * 60
MAX_FEED_BYTES = 1_000_000
_lock = threading.Lock()
_cache: dict = {"items": [], "sources": [], "checked_at": None}
_last_refresh = 0.0


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].casefold()


def _clean(value: str | None, limit: int) -> str:
    if not value:
        return ""
    value = re.sub(r"<[^>]*>", " ", value)
    return re.sub(r"\s+", " ", unescape(value)).strip()[:limit]


def _entry_link(entry: ET.Element) -> str:
    for child in entry:
        if _local_name(child.tag) == "link":
            value = child.attrib.get("href") or child.text or ""
            if value.strip():
                return value.strip()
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
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc).isoformat()
        except (TypeError, ValueError, OverflowError):
            return ""


def _article_image(entry: ET.Element) -> str:
    # Prefer publisher-provided media/enclosure images; fall back to an image
    # embedded in the RSS content/description. Keep only HTTPS image URLs.
    for node in entry.iter():
        name = _local_name(node.tag)
        candidate = ""
        if name in {"thumbnail", "content"}:
            candidate = node.attrib.get("url", "")
        elif name == "enclosure" and "image" in node.attrib.get("type", "").casefold():
            candidate = node.attrib.get("url", "")
        if candidate:
            parsed = urlparse(candidate)
            if parsed.scheme == "https" and parsed.netloc:
                return candidate
    for node in entry.iter():
        if _local_name(node.tag) in {"description", "summary", "encoded", "content"}:
            match = re.search(r'<img[^>]+src=["\\']([^"\\']+)["\\']', "".join(node.itertext()), re.I)
            if match:
                candidate = match.group(1)
                parsed = urlparse(candidate)
                if parsed.scheme == "https" and parsed.netloc:
                    return candidate
    return ""


def _category(title: str, summary: str, source: str) -> str:
    text = f"{title} {summary} {source}".casefold()
    if any(word in text for word in ("zero-day", "zero day", "breach", "ransomware", "hacked", "hack ", "hacking", "vulnerability", "malware", "phishing", "exploit", "cyber")):
        return "Security"
    if any(word in text for word in ("ip address", "vpn", "proxy", "asn", "network", "dns", "routing")):
        return "IP & Networking"
    if any(word in text for word in ("artificial intelligence", " ai ", "machine learning", "chatgpt", "model release")):
        return "AI"
    if any(word in text for word in ("google", "microsoft", "apple", "windows", "android", "software", "app", "browser", "cloud")):
        return "Software & Platforms"
    return "Technology"


def _image_url(entry: ET.Element) -> str:
    for node in entry.iter():
        name = _local_name(node.tag)
        candidate = ""
        if name in {"thumbnail", "content"}:
            candidate = node.attrib.get("url", "")
        elif name == "enclosure" and "image" in node.attrib.get("type", "").casefold():
            candidate = node.attrib.get("url", "")
        if candidate:
            parsed = urlparse(candidate)
            if parsed.scheme == "https" and parsed.netloc:
                return candidate
    for node in entry.iter():
        if _local_name(node.tag) in {"description", "summary", "encoded", "content"}:
            raw = "".join(node.itertext())
            match = re.search(r"<img[^>]+src=[\"']([^\"']+)[\"']", raw, re.I)
            if match:
                candidate = match.group(1)
                parsed = urlparse(candidate)
                if parsed.scheme == "https" and parsed.netloc:
                    return candidate
    return ""


def _news_category(title: str, summary: str, source: str) -> str:
    value = f"{title} {summary} {source}".casefold()
    if any(x in value for x in ("zero-day", "zero day", "breach", "ransomware", "hacked", "hacking", "vulnerability", "malware", "phishing", "exploit", "cyber")):
        return "Security"
    if any(x in value for x in ("ip address", "vpn", "proxy", "asn", "network", "dns", "routing")):
        return "IP & Networking"
    if any(x in value for x in ("artificial intelligence", "machine learning", "chatgpt", " ai ")):
        return "AI"
    if any(x in value for x in ("google", "microsoft", "apple", "windows", "android", "software", "browser", "cloud")):
        return "Software & Platforms"
    return "Technology"


def _parse(xml_data: bytes, source: str, limit: int = 20) -> list[dict[str, str]]:
    root = ET.fromstring(xml_data)
    entries = [node for node in root.iter() if _local_name(node.tag) in {"item", "entry"}]
    rows = []
    for entry in entries[:limit]:
        title = _clean(next(("".join(node.itertext()) for node in entry.iter()
                             if _local_name(node.tag) == "title"), ""), 180)
        link = _entry_link(entry)
        parsed = urlparse(link)
        if not title or parsed.scheme != "https" or not parsed.hostname:
            continue
        summary = next(("".join(node.itertext()) for node in entry.iter()
                        if _local_name(node.tag) in {"description", "summary", "content"}), "")
        date = next(("".join(node.itertext()) for node in entry.iter()
                     if _local_name(node.tag) in {"pubdate", "published", "updated", "date"}), "")
        rows.append({
            "title": title,
            "url": link,
            "summary": _clean(summary, 360),
            "published": _date(date),
            "source": source,
            "image": _image_url(entry),
            "category": _news_category(title, summary, source),
            "breaking": any(word in f"{title} {summary}".casefold() for word in ("breaking", "zero-day", "actively exploited", "mass breach", "ransomware attack")),\n            "image": _article_image(entry),\n            "category": _category(title, _text(summary, 500), source),
        })
    return rows


def refresh_news(*, force: bool = False, timeout: float = 7.0) -> dict:
    """Refresh shared headlines; preserve the last successful cache on feed outages."""
    global _cache, _last_refresh
    now = time.monotonic()
    with _lock:
        if not force and _cache["checked_at"] and now - _last_refresh < REFRESH_SECONDS:
            return dict(_cache)
        items: list[dict[str, str]] = []
        sources: list[dict[str, str]] = []
        seen: set[str] = set()
        for name, url in FEEDS:
            try:
                request = Request(url, headers={"User-Agent": "IPVerity/0.3 cybersecurity-news"})
                with urlopen(request, timeout=timeout) as response:
                    data = response.read(MAX_FEED_BYTES + 1)
                if len(data) > MAX_FEED_BYTES:
                    raise ValueError("Feed exceeded the 1 MB safety limit.")
                parsed_rows = _parse(data, name)
                added = 0
                for row in parsed_rows:
                    if row["url"] not in seen:
                        seen.add(row["url"])
                        items.append(row)
                        added += 1
                sources.append({"name": name, "status": "available", "items": added})
            except Exception:
                sources.append({"name": name, "status": "unavailable", "items": 0})
        items.sort(key=lambda row: row.get("published", ""), reverse=True)
        # Keep previous articles if every feed fails, but expose the latest check time.
        if items:
            _cache = {
                "items": items[:100],
                "sources": sources,
                "checked_at": datetime.now(timezone.utc).isoformat(),
            }
        elif not _cache["items"]:
            _cache = {
                "items": [],
                "sources": sources,
                "checked_at": datetime.now(timezone.utc).isoformat(),
            }
        else:
            _cache = {
                **_cache,
                "sources": sources,
                "checked_at": datetime.now(timezone.utc).isoformat(),
            }
        _last_refresh = now
        return dict(_cache)


def get_news(*, force: bool = False) -> dict:
    """Return a defensive copy of the centrally cached news payload."""
    result = refresh_news(force=force)
    return {
        "items": [dict(item) for item in result.get("items", [])],
        "sources": [dict(item) for item in result.get("sources", [])],
        "checked_at": result.get("checked_at"),
        "refresh_interval_seconds": REFRESH_SECONDS,
        "notice": "News articles are informational and are not used as malicious-IP evidence.",
    }\n    ("Google News · Cybersecurity", "https://news.google.com/rss/search?q=cybersecurity+OR+hacking+OR+data+breach&hl=en-US&gl=US&ceid=US:en"),
    ("Google News · Technology", "https://news.google.com/rss/search?q=technology+OR+software+OR+Google+OR+Microsoft&hl=en-US&gl=US&ceid=US:en"),
    ("Google News · IP & Networking", "https://news.google.com/rss/search?q=IP+address+OR+network+security+OR+VPN+OR+cloud&hl=en-US&gl=US&ceid=US:en"),
    ("Google News · AI & Online Services", "https://news.google.com/rss/search?q=artificial+intelligence+OR+online+services+OR+internet&hl=en-US&gl=US&ceid=US:en"),
