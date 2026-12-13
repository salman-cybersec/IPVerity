import ast
from pathlib import Path


def test_proxy_tab_actions_layout_is_initialized_before_first_use():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    module = ast.parse(source)
    method = next(
        node
        for cls in module.body
        if isinstance(cls, ast.ClassDef)
        for node in cls.body
        if isinstance(node, ast.FunctionDef) and node.name == "_build_proxy_tab"
    )

    first_assignment = None
    first_load = None
    for index, node in enumerate(method.body):
        for child in ast.walk(node):
            if not isinstance(child, ast.Name) or child.id != "actions_layout":
                continue
            if isinstance(child.ctx, ast.Store) and first_assignment is None:
                first_assignment = (index, node)
            elif isinstance(child.ctx, ast.Load) and first_load is None:
                first_load = (index, node)

    assert first_assignment is not None, "actions_layout must be initialized"
    assert first_load is not None, "proxy actions must use actions_layout"
    assert first_assignment[0] < first_load[0], (
        "actions_layout must be initialized before any proxy action is added"
    )

    assignment = first_assignment[1]
    assert isinstance(assignment, ast.Assign)
    assert isinstance(assignment.value, ast.Call)
    assert isinstance(assignment.value.func, ast.Name)
    assert assignment.value.func.id == "QGridLayout"
    assert any(
        isinstance(target, ast.Name) and target.id == "actions_layout"
        for target in assignment.targets
    )
