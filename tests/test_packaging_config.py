from pathlib import Path


def test_pyinstaller_spec_and_windows_workflow_are_present():
    spec = Path("IPVerity.spec").read_text(encoding="utf-8")
    workflow = Path(".github/workflows/windows-build.yml").read_text(encoding="utf-8")
    version_info = Path("packaging/version_info.txt").read_text(encoding="utf-8")

    assert 'name="IPVerity"' in spec
    assert "console=False" in spec
    assert "icon=str(icon_file)" in spec
    assert "scripts/create_icon.py" in workflow
    assert 'version=str(version_file)' in spec
    assert "CompanyName" in version_info
    assert "CypherX Samii" in version_info
    assert "ProductName" in version_info
    assert "0, 1, 0, 0" in version_info
    assert "workflow_dispatch:" in workflow
    assert "pyinstaller --clean --noconfirm IPVerity.spec" in workflow
    assert "IPVerity-Windows-x64.zip" in workflow


def test_version_metadata_matches_project_version():
    project = Path("pyproject.toml").read_text(encoding="utf-8")
    version_info = Path("packaging/version_info.txt").read_text(encoding="utf-8")

    assert 'version = "0.1.0"' in project
    assert "FileVersion', '0.1.0.0'" in version_info
    assert "ProductVersion', '0.1.0.0'" in version_info


def test_windows_installer_configuration_is_included():
    workflow = Path(".github/workflows/windows-build.yml").read_text(encoding="utf-8")
    installer = Path("installer/IPVerity.iss").read_text(encoding="utf-8")
    readme = Path("README.md").read_text(encoding="utf-8")

    assert "choco install innosetup" in workflow
    assert "IPVerity-Setup-Windows-x64.exe" in workflow
    assert "PrivilegesRequired=lowest" in installer
    assert "DefaultDirName={localappdata}" in installer
    assert "Tasks: desktopicon" in installer
    assert "SetupIconFile=" in installer
    icon_script = Path("scripts/create_icon.py").read_text(encoding="utf-8")
    assert "ipverity.ico" in icon_script
    assert "unsigned" in readme.lower()
