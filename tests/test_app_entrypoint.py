import ast
from pathlib import Path


def test_desktop_entry_point_is_declared():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    module = ast.parse(source)
    functions = {node.name for node in module.body if isinstance(node, ast.FunctionDef)}
    assert "main" in functions


def test_application_metadata_and_about_dialog_are_available():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert 'setApplicationName("IPVerity")' in source
    assert 'setOrganizationName("CypherX Samii")' in source
    assert 'setApplicationVersion("0.1.0")' in source
    assert 'addAction("About IPVerity")' in source
    assert "def show_about(self)" in source
    assert "Lookup history and preferences are stored locally" in source


def test_window_has_original_brand_icon():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "def _create_window_icon()" in source
    assert "self.setWindowIcon(_create_window_icon())" in source



def test_lookup_history_filter_search_and_inclusive_date_range():
    from ipverity.app import filter_lookup_history

    rows = [
        {"ip": "8.8.8.8", "isp": "Google", "checked_at": "2026-11-01T10:00:00Z"},
        {"ip": "1.1.1.1", "isp": "Cloudflare", "checked_at": "2026-11-15T10:00:00Z"},
        {"ip": "9.9.9.9", "isp": "Quad9", "checked_at": "2026-11-30T10:00:00Z"},
    ]

    result = filter_lookup_history(rows, "cloudflare", "2026-11-01", "2026-11-30")
    assert [item["ip"] for item in result] == ["1.1.1.1"]


def test_lookup_history_filter_rejects_reversed_dates_and_excludes_missing_dates():
    from ipverity.app import filter_lookup_history

    rows = [
        {"ip": "8.8.8.8", "checked_at": "2026-11-10T10:00:00Z"},
        {"ip": "1.1.1.1"},
    ]

    assert filter_lookup_history(rows, start_date="2026-11-20", end_date="2026-11-01") == []
    assert filter_lookup_history(rows, start_date="2026-11-01", end_date="2026-11-20") == [rows[0]]
