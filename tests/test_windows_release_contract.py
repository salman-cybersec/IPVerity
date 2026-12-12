from pathlib import Path


def test_windows_release_is_tagged_and_publishes_both_packages():
    workflow = Path(".github/workflows/windows-build.yml").read_text(encoding="utf-8")
    assert 'tags: ["ipverity-v*"]' in workflow
    assert "contents: write" in workflow
    assert "Validate release tag matches application version" in workflow
    assert "Publish installer and portable package to GitHub Release" in workflow
    assert "dist/IPVerity-Setup-Windows-x64.exe" in workflow
    assert "dist/IPVerity-Windows-Portable-x64.zip" in workflow
    assert "softprops/action-gh-release@v2" in workflow


def test_release_tag_must_match_pyproject_version():
    workflow = Path(".github/workflows/windows-build.yml").read_text(encoding="utf-8")
    assert "pyproject.toml" in workflow
    assert '$expectedTag = "ipverity-v$version"' in workflow
    assert 'github.ref_name' in workflow
