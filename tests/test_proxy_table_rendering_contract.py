from pathlib import Path


def test_proxy_filter_rebuild_schedules_incremental_rendering():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    apply_filters = source.split("def apply_proxy_filters", 1)[1].split(
        "def _render_proxy_filter_chunk", 1
    )[0]

    assert "self._proxy_render_timer.stop()" in apply_filters
    assert "self._proxy_render_queue = filtered" in apply_filters
    assert "self._proxy_render_timer.start()" in apply_filters
    assert "for row_index, result in enumerate(filtered)" not in apply_filters


def test_proxy_table_renderer_limits_each_ui_batch_and_yields():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    renderer = source.split("def _render_proxy_filter_chunk", 1)[1].split(
        "def reset_proxy_filters", 1
    )[0]

    assert "stop = min(start + 50, len(queue))" in renderer
    assert "for row_index in range(start, stop)" in renderer
    assert "self._proxy_render_timer.start()" in renderer
    assert "self._proxy_render_index = stop" in renderer


def test_proxy_render_timer_is_stopped_during_window_shutdown():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    shutdown = source.split("def _stop_background_timers_for_shutdown", 1)[1].split(
        "def closeEvent", 1
    )[0]

    assert '"_proxy_render_timer"' in shutdown
