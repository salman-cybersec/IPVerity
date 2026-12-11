from pathlib import Path


def test_proxy_quality_and_network_analytics_tables_render_in_bounded_batches():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    starter = source.split("def _start_proxy_analytics_table_render", 1)[1].split(
        "def _render_proxy_analytics_table_chunk", 1
    )[0]
    renderer = source.split("def _render_proxy_analytics_table_chunk", 1)[1].split(
        "def _apply_proxy_analytics", 1
    )[0]
    apply_result = source.split("def _apply_proxy_analytics", 1)[1].split(
        "def export_proxy_quality_analytics", 1
    )[0]
    shutdown = source.split("def _stop_background_timers_for_shutdown", 1)[1].split(
        "def closeEvent", 1
    )[0]

    assert "table.setUpdatesEnabled(False)" in starter
    assert "table.setRowCount(len(rows))" in starter
    assert "timer.start()" in starter
    assert "remaining = 50" in renderer
    assert "stop = min(start + remaining, len(rows))" in renderer
    assert "table.setItem(" in renderer
    assert "self._start_proxy_analytics_table_render([" in apply_result
    assert "(self.quality_daily_table, daily_render_rows)" in apply_result
    assert "(self.network_table, network_render_rows)" in apply_result
    assert '"_proxy_analytics_render_timer"' in shutdown
