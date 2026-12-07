from ipverity.services.news_feed import parse_feed, fetch_security_news


def test_parse_rss_feed_sanitizes_summary_and_requires_https_links():
    xml = b"""<?xml version="1.0"?><rss><channel>
      <item><title>Critical <b>security</b> update</title>
        <link>https://example.com/advisory</link>
        <description><![CDATA[<p>Patch &amp; mitigate <b>now</b>.</p>]]></description>
        <pubDate>Sun, 06 Dec 2026 10:00:00 GMT</pubDate>
      </item>
      <item><title>Unsafe link</title><link>http://example.com/no</link></item>
    </channel></rss>"""
    rows = parse_feed(xml, "Test Source")
    assert len(rows) == 1
    assert rows[0]["title"] == "Critical security update"
    assert rows[0]["summary"] == "Patch & mitigate now ."
    assert rows[0]["url"] == "https://example.com/advisory"
    assert rows[0]["source"] == "Test Source"


def test_parse_atom_feed_reads_link_href_and_iso_date():
    xml = b"""<feed xmlns="http://www.w3.org/2005/Atom">
      <entry><title>New advisory</title>
        <link href="https://example.com/atom"/>
        <summary>Short update</summary>
        <updated>2026-12-06T10:00:00Z</updated>
      </entry>
    </feed>"""
    rows = parse_feed(xml, "Atom Source")
    assert rows[0]["url"] == "https://example.com/atom"
    assert rows[0]["summary"] == "Short update"
    assert rows[0]["published"].startswith("2026-12-06T10:00:00")


def test_fetch_news_isolates_feed_failures_and_deduplicates(monkeypatch):
    import ipverity.services.news_feed as news

    class Response:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def read(self, size):
            return b"""<rss><channel><item><title>One story</title>
            <link>https://example.com/story</link></item></channel></rss>"""

    calls = []
    def fake_open(request, timeout):
        calls.append(request.full_url)
        if "feedburner" in request.full_url:
            raise OSError("temporary feed outage")
        return Response()

    monkeypatch.setattr(news, "FEEDS", (
        ("First", "https://first.example/feed"),
        ("Second", "https://feeds.feedburner.com/test"),
        ("Third", "https://third.example/feed"),
    ))
    monkeypatch.setattr(news, "urlopen", fake_open)
    result = fetch_security_news()
    assert len(calls) == 3
    assert len(result["items"]) == 1
    assert result["items"][0]["title"] == "One story"
    assert [item["status"] for item in result["sources"]] == [
        "available", "unavailable", "available"
    ]


def test_fetch_news_rejects_unbounded_item_limit():
    import pytest
    with pytest.raises(ValueError):
        fetch_security_news(max_items=101)


def test_parse_feed_preserves_publisher_thumbnail_and_news_category():
    xml = b"""<?xml version="1.0"?><rss xmlns:media="http://search.yahoo.com/mrss/">
      <channel><item>
        <title>Breaking: Major ransomware data breach reported</title>
        <link>https://publisher.example/story</link>
        <description>Security researchers investigate the incident.</description>
        <media:thumbnail url="https://publisher.example/images/original.jpg"/>
      </item></channel>
    </rss>"""
    rows = parse_feed(xml, "Publisher")
    assert rows[0]["image"] == "https://publisher.example/images/original.jpg"
    assert rows[0]["category"] == "Security"
    assert rows[0]["breaking"] is True
