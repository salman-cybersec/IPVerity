from pathlib import Path


def test_bulk_email_results_render_in_bounded_batches():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    render = source.split("def render_bulk_email_results", 1)[1].split(
        "def _render_bulk_email_results_chunk", 1
    )[0]
    chunk = source.split("def _render_bulk_email_results_chunk", 1)[1].split(
        "def copy_bulk_email_results", 1
    )[0]
    shutdown = source.split("def _stop_background_timers_for_shutdown", 1)[1].split(
        "def closeEvent", 1
    )[0]

    assert "table.setUpdatesEnabled(False)" in render
    assert "table.setRowCount(len(self._bulk_email_render_rows))" in render
    assert "timer.start()" in render
    assert "stop = min(start + 50, len(rows))" in chunk
    assert "table.setItem(" in chunk
    assert "table.setUpdatesEnabled(True)" in chunk
    assert '"_bulk_email_render_timer"' in shutdown


def test_bulk_email_render_refresh_stops_previous_queue_before_replacing_rows():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    render = source.split("def render_bulk_email_results", 1)[1].split(
        "def _render_bulk_email_results_chunk", 1
    )[0]

    assert 'timer = getattr(self, "_bulk_email_render_timer", None)' in render
    assert "timer.stop()" in render
    assert "self._bulk_email_render_rows =" in render
    assert "self._bulk_email_render_index = 0" in render
