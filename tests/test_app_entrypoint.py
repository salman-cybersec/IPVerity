import ast
from pathlib import Path


def test_desktop_entry_point_is_declared():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    module = ast.parse(source)
    functions = {node.name for node in module.body if isinstance(node, ast.FunctionDef)}
    assert "main" in functions
