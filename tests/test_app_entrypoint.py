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
