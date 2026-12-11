from pathlib import Path


def test_history_table_rows_are_rendered_incrementally_in_bounded_batches():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    renderer = source.split("def _render_history_table_chunk", 1)[1].split(
        "def _apply_history_refresh", 1
    )[0]
    apply_result = source.split("def _apply_history_refresh", 1)[1].split(
        "def previous_lookup_history_page", 1
    )[0]

    assert "remaining = 50" in renderer
    assert "stop = min(start + remaining, len(rows))" in renderer
    assert "table.setItem(" in renderer
    assert "timer.start()" in source.split("def _start_history_table_render", 1)[1].split(
        "def _render_history_table_chunk", 1
    )[0]
    assert "self._start_history_table_render([" in apply_result
    assert "trend_render_rows" in apply_result
    assert "proxy_render_rows" in apply_result


def test_history_render_timer_is_stopped_on_shutdown_and_replaced_safely():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    shutdown = source.split("def _stop_background_timers_for_shutdown", 1)[1].split(
        "def closeEvent", 1
    )[0]
    starter = source.split("def _start_history_table_render", 1)[1].split(
        "def _render_history_table_chunk", 1
    )[0]

    assert '"_history_render_timer"' in shutdown
    assert "previous_timer.stop()" in starter
    assert "table.setUpdatesEnabled(True)" in starter
    assert "table.setSortingEnabled(True)" in starter
