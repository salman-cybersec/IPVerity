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
    assert "IPVerity-Setup-Windows-x64.exe" in workflow
    assert "IPVerity-Windows-x64.zip" not in workflow


def test_version_metadata_matches_project_version():
    project = Path("pyproject.toml").read_text(encoding="utf-8")
    version_info = Path("packaging/version_info.txt").read_text(encoding="utf-8")

    assert 'version = "0.1.0"' in project
    assert "FileVersion', '0.1.0.0'" in version_info
    assert "ProductVersion', '0.1.0.0'" in version_info


def test_windows_workflow_builds_and_uploads_installer_only():
    workflow = Path(".github/workflows/windows-build.yml").read_text(encoding="utf-8")
    installer = Path("installer/IPVerity.iss").read_text(encoding="utf-8")

    assert "Install Inno Setup" in workflow
    assert "Build Windows installer" in workflow
    assert "IPVerity-Setup-Windows-x64.exe" in workflow
    assert "IPVerity-Windows-Installer-x64" in workflow
    assert "IPVerity-Windows-x64.zip" not in workflow
    assert "Create portable ZIP" not in workflow
    assert "Uninstallable=yes" in installer
    assert "UsePreviousAppDir=yes" in installer
    assert "uninsneveruninstall" in installer
    assert "{autoprograms}" in installer
    assert "{autodesktop}" in installer
    assert "Flags: postinstall nowait skipifsilent" in installer



def test_windows_icon_generator_embeds_multiple_standard_sizes():
    source = Path("scripts/create_icon.py").read_text(encoding="utf-8")
    assert "sizes = (16, 24, 32, 48, 64, 128, 256)" in source
    assert "def _write_multisize_ico" in source
    assert "len(sizes)" in source
    assert "QBuffer" in source
