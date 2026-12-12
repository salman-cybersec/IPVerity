from pathlib import Path


def test_lookup_history_supports_confirmed_single_record_delete():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    storage = Path("src/ipverity/storage.py").read_text(encoding="utf-8")
    handler = source.split("def delete_selected_lookup_history", 1)[1].split(
        "def _reset_proxy_history_page", 1
    )[0]
    worker = source.split("class _DeleteLookupHistoryWorker", 1)[1].split(
        "class _InvestigationCaseWorker", 1
    )[0]

    assert "setColumnHidden(6, True)" in source
    assert 'result.get("history_id")' in source
    assert "QMessageBox.StandardButton.Yes" in handler
    assert "_DeleteLookupHistoryWorker(history_id, self)" in handler
    assert "delete_lookup_history_record(self.history_id)" in worker
    assert "DELETE FROM ip_lookups WHERE id = ?" in storage
    assert "DELETE FROM proxy_checks" not in storage.split(
        "def delete_lookup_history_record", 1
    )[1].split("def all_lookup_history", 1)[0]
