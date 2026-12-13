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
    assert "0, 1, 4, 0" in version_info
    assert "workflow_dispatch:" in workflow
    assert "pyinstaller --clean --noconfirm IPVerity.spec" in workflow
    assert "IPVerity-Setup-Windows-x64.exe" in workflow
    assert "IPVerity-Windows-x64.zip" not in workflow


def test_version_metadata_matches_project_version():
    project = Path("pyproject.toml").read_text(encoding="utf-8")
    version_info = Path("packaging/version_info.txt").read_text(encoding="utf-8")

    import tomllib
    version = tomllib.loads(project)["project"]["version"]
    parts = tuple(int(part) for part in version.split(".")) + (0,)
    assert f'version = "{version}"' in project
    assert f"FileVersion', '{version}.0'" in version_info
    assert f"ProductVersion', '{version}.0'" in version_info
    assert f"filevers={parts}" in version_info
    assert f"prodvers={parts}" in version_info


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



def test_windows_publisher_is_cypherx_samii_company():
    installer = Path("installer/IPVerity.iss").read_text(encoding="utf-8")
    version_info = Path("packaging/version_info.txt").read_text(encoding="utf-8")
    app = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert '#define MyAppPublisher "CypherX Samii Company"' in installer
    assert "StringStruct('CompanyName', 'CypherX Samii Company')" in version_info
    assert "<td>CypherX Samii Company</td>" in app
    assert 'setOrganizationName("CypherX Samii Company")' in app


def test_private_updater_is_integrated_with_client_and_worker():
    app = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    client = Path("src/ipverity/services/private_service.py").read_text(encoding="utf-8")
    worker = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    wrangler = Path("backend/cloudflare/wrangler.toml").read_text(encoding="utf-8")
    assert "_check_for_updates" in app
    assert "download_update_installer" in app
    assert "/v1/updates/latest" in client
    assert "/v1/updates/download" in client
    assert "/v1/admin/updates/publish" in worker
    assert "authenticate(request, env)" in worker
    assert 'binding = "UPDATES"' not in wrangler
    assert "GITHUB_RELEASE_TOKEN" in worker
    assert "env.UPDATES" not in worker
