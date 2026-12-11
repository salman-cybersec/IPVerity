from pathlib import Path


def test_selected_ip_investigation_details_and_timeline_render_incrementally():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    starter = source.split("def _start_dashboard_investigation_table_render", 1)[1].split(
        "def _render_dashboard_investigation_table_chunk", 1
    )[0]
    renderer = source.split("def _render_dashboard_investigation_table_chunk", 1)[1].split(
        "def refresh_dashboard_ip_investigation", 1
    )[0]
    handler = source.split("def refresh_dashboard_ip_investigation", 1)[1].split(
        "def _refresh_dashboard_case_notes", 1
    )[0]
    shutdown = source.split("def _stop_background_timers_for_shutdown", 1)[1].split(
        "def closeEvent", 1
    )[0]

    assert "table.setUpdatesEnabled(False)" in starter
    assert "table.setRowCount(len(rows))" in starter
    assert "remaining_cells = 240" in renderer
    assert "while column_index < len(row_values) and remaining_cells > 0" in renderer
    assert 'task["column"] = column_index' in renderer
    assert "table.setItem(" in renderer
    assert "detail_render_rows" in handler
    assert "history_render_rows" in handler
    assert "self._start_dashboard_investigation_table_render([" in handler
    assert '"_dashboard_investigation_render_timer"' in shutdown
