from pathlib import Path


def test_news_thumbnail_fetches_are_bounded_and_concurrent():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class NewsFeedWorker", 1)[1].split(
        "class FFraudEmailWorker", 1
    )[0]
    attach = worker.split("def _attach_original_images", 1)[1].split(
        "def run", 1
    )[0]
    assert 'payload.get("items", [])[:12]' in attach
    assert "ThreadPoolExecutor(max_workers=4)" in attach
    assert "executor.map(fetch_image, entries)" in attach
    assert "timeout=3.0" in attach
    assert "response.read(2_000_001)" in attach
    assert "len(data) <= 2_000_000" in attach
    assert 'content_type.startswith("image/")' in attach
    assert 'entry["image_data"] = image_data' in attach


def test_news_thumbnail_failures_do_not_discard_feed_entries():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class NewsFeedWorker", 1)[1].split(
        "class FFraudEmailWorker", 1
    )[0]
    attach = worker.split("def _attach_original_images", 1)[1].split(
        "def run", 1
    )[0]
    assert "return entry, None" in attach
    assert "if image_data is not None:" in attach
    assert "if not entries:" in attach
