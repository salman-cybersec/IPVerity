from pathlib import Path


def test_investigation_case_database_operations_run_in_background_worker():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    worker = source.split("class _InvestigationCaseWorker", 1)[1].split(
        "class _LookupHistorySaveWorker", 1
    )[0]
    loader = source.split("def _refresh_dashboard_case_notes", 1)[1].split(
        "def _investigation_case_succeeded", 1
    )[0]
    saver = source.split("def save_dashboard_investigation_case", 1)[1].split(
        "def refresh_dashboard_ip_comparison", 1
    )[0]

    assert "get_investigation_case(self.ip)" in worker
    assert "save_investigation_case(self.ip, self.status, self.notes)" in worker
    assert '_InvestigationCaseWorker("load"' in loader
    assert '_InvestigationCaseWorker(' in saver
    assert "worker.start()" in loader
    assert "worker.start()" in saver
    assert "get_investigation_case(" not in loader
    assert "save_investigation_case(" not in saver


def test_case_load_responses_are_ignored_after_selection_changes():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    callback = source.split("def _investigation_case_succeeded", 1)[1].split(
        "def _investigation_case_failed", 1
    )[0]

    assert "generation != getattr(self, \"_dashboard_case_load_generation\", -1)" in callback
    assert "self.dashboard_investigation_ip.currentData()" in callback
    assert "self.dashboard_case_notes.blockSignals(True)" in callback


def test_case_workers_are_finished_and_tracked_for_safe_shutdown():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    loader = source.split("def _refresh_dashboard_case_notes", 1)[1].split(
        "def _investigation_case_succeeded", 1
    )[0]
    assert "worker.finished.connect" in loader
    assert "worker.deleteLater" in loader
    assert "self.findChildren(QThread)" in source
