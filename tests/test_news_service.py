from __future__ import annotations

from backend import news_service


def test_shared_news_parser_sanitizes_and_accepts_https_only():
    xml = b"""<rss><channel>
      <item><title>Security <b>advisory</b></title>
        <link>https://example.com/advisory</link>
        <description><![CDATA[<p>Patch now &amp; update.</p>]]></description>
        <pubDate>Sun, 06 Dec 2026 10:00:00 GMT</pubDate>
      </item>
      <item><title>Unsafe</title><link>http://example.com/no</link></item>
    </channel></rss>"""
    rows = news_service._parse(xml, "Test")
    assert len(rows) == 1
    assert rows[0]["title"] == "Security advisory"
    assert rows[0]["url"] == "https://example.com/advisory"
    assert rows[0]["summary"] == "Patch now & update."


def test_shared_news_cache_retains_previous_articles_on_total_feed_failure(monkeypatch):
    news_service._cache = {
        "items": [{"title": "Previously cached", "url": "https://example.com/old"}],
        "sources": [],
        "checked_at": "2026-12-06T00:00:00+00:00",
    }
    news_service._last_refresh = 0.0

    def fail(*args, **kwargs):
        raise OSError("feed unavailable")

    monkeypatch.setattr(news_service, "FEEDS", (("Broken", "https://broken.example/feed"),))
    monkeypatch.setattr(news_service, "urlopen", fail)
    result = news_service.refresh_news(force=True)
    assert result["items"][0]["title"] == "Previously cached"
    assert result["sources"] == [{"name": "Broken", "status": "unavailable", "items": 0}]


def test_shared_news_public_payload_disclaims_ioc_usage(monkeypatch):
    news_service._cache = {
        "items": [{"title": "Headline", "url": "https://example.com/a"}],
        "sources": [],
        "checked_at": "2026-12-06T00:00:00+00:00",
    }
    monkeypatch.setattr(news_service, "refresh_news", lambda force=False: news_service._cache)
    payload = news_service.get_news()
    assert payload["refresh_interval_seconds"] == 900
    assert "not used as malicious-IP evidence" in payload["notice"]
