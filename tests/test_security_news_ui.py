from pathlib import Path


def test_security_news_search_filters_headlines_publishers_and_summaries():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    news_tab = source.split("def _build_news_tab", 1)[1].split("def _build_dashboard_tab", 1)[0]
    assert 'self.news_search_input = QLineEdit()' in news_tab
    assert 'self.news_search_input.textChanged.connect(self._filter_security_news)' in source
    renderer = source.split("def _render_security_news", 1)[1].split("def _open_news_article", 1)[0]
    assert '("title", "summary", "source", "category")' in renderer
    assert "headlines shown" in renderer


def test_security_news_refresh_timestamp_and_empty_filter_state_are_preserved():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    show = source.split("def show_security_news", 1)[1].split("def _filter_security_news", 1)[0]
    assert 'self._news_checked_at = str(payload.get("checked_at", ""))' in show
    renderer = source.split("def _render_security_news", 1)[1].split("def _open_news_article", 1)[0]
    assert "No headlines match this search and category" in renderer
    assert "Updated " in renderer


def test_security_news_thumbnail_decode_is_bounded_and_preserves_full_image():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    renderer = source.split("def _render_security_news", 1)[1].split("def _open_news_article", 1)[0]
    assert "len(image_data) <= 2_666_668" in renderer
    assert "Qt.AspectRatioMode.KeepAspectRatio," in renderer


def test_security_news_refresh_and_article_loading_remain_off_ui_thread():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    refresh = source.split("def start_news_refresh", 1)[1].split("def _clear_news_thread", 1)[0]
    assert "QThread(self)" in refresh
    assert "worker.moveToThread(thread)" in refresh
    assert "thread.started.connect(worker.run)" in refresh
    article = source.split("class NewsArticleContentWorker", 1)[1].split("class NewsFeedWorker", 1)[0]
    assert "fetch_news_article_content(self.article_url, timeout=12.0)" in article
