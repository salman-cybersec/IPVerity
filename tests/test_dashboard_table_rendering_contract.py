from pathlib import Path


def test_dashboard_large_tables_render_in_bounded_event_loop_batches():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    starter = source.split("def _start_dashboard_table_render", 1)[1].split(
        "def _render_dashboard_table_chunk", 1
    )[0]
    renderer = source.split("def _render_dashboard_table_chunk", 1)[1].split(
        "def _apply_dashboard_refresh", 1
    )[0]
    apply_result = source.split("def _apply_dashboard_refresh", 1)[1].split(
        "def _refresh_dashboard_investigation_choices", 1
    )[0]
    shutdown = source.split("def _stop_background_timers_for_shutdown", 1)[1].split(
        "def closeEvent", 1
    )[0]

    assert "table.setUpdatesEnabled(False)" in starter
    assert "table.setRowCount(len(rows))" in starter
    assert "timer.start()" in starter
    assert "remaining_cells = 240" in renderer
    assert "while column_index < len(row_values) and remaining_cells > 0" in renderer
    assert 'task["column"] = column_index' in renderer
    assert "table.setItem(" in renderer
    assert "table.setSortingEnabled(task[\"sorting_enabled\"])" in renderer
    assert 'prepared_table_rows = snapshot.get("_dashboard_table_render_rows")' in apply_result
    assert "dashboard_render_tasks: list[tuple[QTableWidget, list[list[Any]]]]" in apply_result
    assert "self._start_dashboard_table_render(dashboard_render_tasks)" in apply_result
    assert '"_dashboard_render_timer"' in shutdown


def test_dashboard_incremental_render_preserves_activity_detail_tooltips():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    renderer = source.split("def _render_dashboard_table_chunk", 1)[1].split(
        "def _apply_dashboard_refresh", 1
    )[0]
    assert "table is getattr(self, \"dashboard_activity\", None)" in renderer
    assert "cell.setToolTip(str(value))" in renderer

def test_dashboard_refresh_reads_security_and_risk_change_tooltip_summaries():
    source = (
        Path(__file__).resolve().parents[1] / "src" / "ipverity" / "app.py"
    ).read_text(encoding="utf-8")
    refresh = source.split("def _apply_dashboard_refresh", 1)[1].split(
        "def _refresh_dashboard_investigation_choices", 1
    )[0]

    assert 'security_summary = dashboard_analytics.get("security")' in refresh
    assert 'change_summary = dashboard_analytics.get("risk_changes")' in refresh
    assert 'if not isinstance(security_summary, dict):' in refresh
    assert 'if not isinstance(change_summary, dict):' in refresh
    assert 'event_rows = security_summary.get("events", [])' in refresh
    assert 'change_rows = change_summary.get("events", [])' in refresh



def test_dashboard_refresh_loads_complete_lookup_history_for_selected_period():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class _DashboardRefreshWorker", 1)[1].split(
        "class _HistoryRefreshWorker", 1
    )[0]

    assert "lookup_rows = all_lookup_history(start_date=start_date)" in worker
    assert 'if self.period in {"7d", "30d"}:' in worker
    assert 'days = 7 if self.period == "7d" else 30' in worker
    assert "recent_lookups(limit=500)" not in worker
    assert "prepare_dashboard_refresh_payload(self.period, snapshot, lookup_rows)" in worker
