from pathlib import Path


def test_private_update_release_endpoints_and_storage_binding():
    worker = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    config = Path("backend/cloudflare/wrangler.toml").read_text(encoding="utf-8")
    schema = Path("backend/cloudflare/schema.sql").read_text(encoding="utf-8")
    owner_page = worker[worker.index("function ownerLicensePage"):worker.index("async function adminAuthorized")]
    assert 'path === "/v1/admin/updates/publish"' in worker
    assert 'path === "/v1/updates/latest"' in worker
    assert 'path === "/v1/updates/download"' in worker
    assert "authenticate(request, env)" in worker
    assert "GITHUB_RELEASE_TOKEN" in worker
    assert "assetResponse.body" in worker
    assert 'binding = "UPDATES"' not in config
    assert "CREATE TABLE IF NOT EXISTS app_releases" in schema
    assert "Software Update Publisher" in owner_page
    assert "CypherX Samii Company" in owner_page


def test_update_bootstrap_version_is_consistent_across_build_metadata():
    config = Path("src/ipverity/build_config.py").read_text(encoding="utf-8")
    project = Path("pyproject.toml").read_text(encoding="utf-8")
    installer = Path("installer/IPVerity.iss").read_text(encoding="utf-8")
    version_info = Path("packaging/version_info.txt").read_text(encoding="utf-8")
    workflow = Path(".github/workflows/windows-build.yml").read_text(encoding="utf-8")
    import tomllib
    version = tomllib.loads(project)["project"]["version"]
    assert f'APP_VERSION = "{version}"' in config
    assert f'version = "{version}"' in project
    assert f'#define MyAppVersion "{version}"' in installer
    assert f"FileVersion', '{version}.0'" in version_info
    assert f"ProductVersion', '{version}.0'" in version_info
    assert "APP_VERSION" in workflow
    assert 'CompanyName -ne "CypherX Samii Company"' in workflow


def test_minimum_update_policy_is_owner_managed_and_enforced():
    worker = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    owner = worker[worker.index('if (request.method === "GET" && path === "/v1/admin/updates")'):worker.index('if (path.startsWith("/v1/admin/licenses")')]
    latest = worker[worker.index('if (request.method === "GET" && path === "/v1/updates/latest")'):worker.index('if (request.method === "GET" && path === "/v1/updates/download")')]
    assert "app_update_policy" in worker
    assert 'path === "/v1/admin/updates/policy"' in owner
    assert "minimum_version" in owner
    assert "The live release must be equal to or newer" in owner
    assert "belowMinimum" in latest
    assert "required: belowMinimum" in latest
    assert "Minimum required version" in worker


def test_worker_deploy_does_not_require_r2():
    workflow = Path(".github/workflows/deploy-cloudflare-worker.yml").read_text(encoding="utf-8")
    assert "Ensure private update R2 bucket exists" not in workflow
    assert "r2/buckets" not in workflow
    assert "Deploy Worker and bindings" in workflow


def test_customer_and_owner_documentation_matches_private_updater_behavior():
    readme = Path("README.md").read_text(encoding="utf-8")
    guide = Path("docs/USER-GUIDE.md").read_text(encoding="utf-8")
    assert "Automatic in-app update checking and installation are a separate feature" not in readme
    assert "every ten minutes" in readme
    assert "one-time manual upgrade to updater-enabled version 0.1.1" in readme
    assert "Software updates" in guide
    assert "SHA-256" in guide



def test_manual_update_check_is_available_when_automatic_checks_are_disabled():
    app = Path("src/ipverity/app.py").read_text(encoding="utf-8")

    assert 'QPushButton("Check for updates now")' in app
    assert "self.check_updates_button.clicked.connect(self.check_for_updates_manually)" in app
    assert "def check_for_updates_manually(self)" in app
    assert "self._check_for_updates(manual=True)" in app
    assert "if not manual and not self.preferences.get(\"update_checks_enabled\", True):" in app
    assert "def _manual_update_check_failed(self, message: str)" in app
    assert "You are using the latest available version (" in app
    assert "self.check_updates_button.setEnabled(False)" in app
    assert "self.check_updates_button.setEnabled(True)" in app



def test_customer_release_history_is_authenticated_and_bounded():
    worker = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    service = Path("src/ipverity/services/private_service.py").read_text(encoding="utf-8")
    app = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert 'path === "/v1/updates/releases"' in worker
    history = worker[worker.index('path === "/v1/updates/releases"'):worker.index('path === "/v1/updates/latest"')]
    assert "authenticate(request, env)" in history
    assert "LIMIT 20" in history
    assert "fetch_update_history" in service
    assert "len(releases) > 20" in service
    assert 'QPushButton("View release history")' in app
    assert "class _UpdateHistoryWorker(QThread)" in app
    assert "show_update_release_history" in app
    assert '"_update_history_worker"' in app



def test_update_download_failure_offers_retry_and_preserves_installed_version():
    app = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "def _handle_update_download_failure(self, message: str)" in app
    assert "Would you like to retry the download?" in app
    assert "self._start_update_download(version, checksum)" in app
    assert "No installer was launched." in app


def test_verified_update_package_is_saved_atomically_and_retry_safely():
    service = Path("src/ipverity/services/private_service.py").read_text(encoding="utf-8")
    download = service[service.index("def download_update_installer"): ]
    assert 'target_dir = Path(tempfile.gettempdir()) / "IPVerity" / "updates"' in download
    assert 'temporary = target.with_name(target.name + ".part")' in download
    assert "os.fsync(handle.fileno())" in download
    assert "os.replace(temporary, target)" in download
    assert "temporary.unlink(missing_ok=True)" in download



def test_windows_update_waits_for_app_exit_and_verifies_installer_before_restart():
    app = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    launcher = app[app.index("def _launch_downloaded_update"):app.index("def _shutdown_background_workers")]
    assert "Start-Sleep -Seconds 2;" in launcher
    assert launcher.index("Start-Sleep -Seconds 2;") < launcher.index("Start-Process -FilePath " + '" + installer')
    assert "$setup.WaitForExit();" in launcher
    assert "$setup.ExitCode -ne 0" in launcher
    assert ".VersionInfo.ProductVersion" in launcher
    assert "Installed version verification failed" in launcher
    assert "update-install.log" in launcher
    assert "SUCCESS expected=" in launcher
    assert "FAILED expected=" in launcher



def test_same_version_incremental_update_revision_contract():
    worker = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    service = Path("src/ipverity/services/private_service.py").read_text(encoding="utf-8")
    app = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    config = Path("src/ipverity/build_config.py").read_text(encoding="utf-8")
    assert "ADD COLUMN revision INTEGER NOT NULL DEFAULT 1" in worker
    assert "current_revision" in worker
    assert "sameVersionRevisionIsNewer" in worker
    assert "revision=excluded.revision" in worker
    assert 'id="releaseRevision"' in worker
    assert "&revision=" in worker
    assert "APP_UPDATE_REVISION = 1" in config
    assert "current_revision=APP_UPDATE_REVISION" in app
    assert "update_identity = version + \":\" + str(revision)" in app
    assert "current_revision: int = 0" in service
