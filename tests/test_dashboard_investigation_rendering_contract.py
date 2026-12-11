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

    
def test_selected_ip_timeline_is_prepared_in_a_single_background_worker():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class _DashboardInvestigationWorker", 1)[1].split(
        "class _HistoryRefreshWorker", 1
    )[0]
    selection = source.split("def refresh_dashboard_ip_investigation", 1)[1].split(
        "def _refresh_dashboard_case_notes", 1
    )[0]
    payload = source.split("def prepare_dashboard_refresh_payload", 1)[1].split(
        "def build_dashboard_table_render_rows", 1
    )[0]

    assert "copy_records=False" in worker
    assert "build_dashboard_investigation_history_rows({" in worker
    assert "self.ip: observations" in worker
    assert "_dashboard_investigation_pending = (generation, ip, index)" in selection
    assert "_dashboard_investigation_generation" in selection
    assert "generation != getattr(self, \"_dashboard_investigation_generation\", -1)" in selection
    assert "_dashboard_investigation_summaries" not in payload
    assert "_dashboard_investigation_history_rows" not in payload

