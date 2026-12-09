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
    ("Google News · Cybersecurity", "https://news.google.com/rss/search?q=cybersecurity+OR+hacking+OR+data+breach&hl=en-US&gl=US&ceid=US:en"),
    ("Google News · Technology", "https://news.google.com/rss/search?q=technology+OR+software+OR+Google+OR+Microsoft&hl=en-US&gl=US&ceid=US:en"),
    ("Google News · IP & Networking", "https://news.google.com/rss/search?q=IP+address+OR+network+security+OR+VPN+OR+cloud&hl=en-US&gl=US&ceid=US:en"),
    ("Google News · AI & Online Services", "https://news.google.com/rss/search?q=artificial+intelligence+OR+online+services+OR+internet&hl=en-US&gl=US&ceid=US:en"),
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
            match = re.search(r"""<img[^>]+src=["']([^"']+)["']""", "".join(node.itertext()), re.I)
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
            match = re.search(r"""<img[^>]+src=["']([^"']+)["']""", "".join(node.itertext()), re.I)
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
        summary = _child_text(entry, "description", "summary")
        article_text = _child_text(entry, "content", "encoded", "description", "summary")
        date = _child_text(entry, "pubdate", "published", "updated", "date")
        output.append({
            "title": title,
            "url": link,
            "summary": _text(summary or article_text, 600),
            "full_text": _text(article_text or summary, 6000),
            "published": _date(date),
            "source": source,
            "image": _image_url(entry) or (
                "https://www.google.com/s2/favicons?domain=" + parsed.hostname + "&sz=128"
            ),
            "category": _news_category(title, summary, source),
            "breaking": any(word in f"{title} {summary}".casefold() for word in ("breaking", "zero-day", "actively exploited", "mass breach", "ransomware attack"))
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
