from pathlib import Path


def test_pyinstaller_spec_and_windows_workflow_are_present():
    spec = Path("IPVerity.spec").read_text(encoding="utf-8")
    workflow = Path(".github/workflows/windows-build.yml").read_text(encoding="utf-8")
    assert 'name="IPVerity"' in spec
    assert "console=False" in spec
    assert "workflow_dispatch:" in workflow
    assert "pyinstaller --clean --noconfirm IPVerity.spec" in workflow
    assert "IPVerity-Windows-x64.zip" in workflow
