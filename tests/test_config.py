import sys

import pytest

from gemini_local_mcp import config
from gemini_local_mcp.config import parse_settings, require_external_control_plane


def sample(root):
    return {"host": "127.0.0.1", "port": 18792, "public_url": "https://validation.example.invalid",
            "workspaces": [{"id": "project", "path": str(root), "access": "read_write", "terminal": True}]}


def test_validation_scope_is_explicitly_bound_to_selected_directory(tmp_path):
    settings = parse_settings(sample(tmp_path))
    assert len(settings.workspaces) == 1
    assert settings.workspaces[0].path == tmp_path


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.0.2.10", "localhost"])
def test_public_bind_refused(tmp_path, host):
    data = sample(tmp_path)
    data["host"] = host
    with pytest.raises(ValueError):
        parse_settings(data)


@pytest.mark.parametrize("url", ["http://example.com", "https://a:b@example.com", "https://example.com/mcp", "https://example.com?q=1", "https://example.com:8443"])
def test_bad_public_origin_refused(tmp_path, url):
    data = sample(tmp_path)
    data["public_url"] = url
    with pytest.raises(ValueError):
        parse_settings(data)


def test_add_second_readonly_grant_without_widening_first(tmp_path):
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()
    data = sample(first)
    data["workspaces"].append({"id": "reference", "path": str(second), "access": "read_only", "terminal": False})
    settings = parse_settings(data)
    assert settings.workspace("project", write=True).path == first
    assert settings.workspace("reference").path == second
    with pytest.raises(PermissionError):
        settings.workspace("reference", write=True)
    with pytest.raises(PermissionError):
        settings.workspace("not-granted")


def test_overlapping_grants_refused(tmp_path):
    child = tmp_path / "child"
    child.mkdir()
    data = sample(tmp_path)
    data["workspaces"].append({"id": "child", "path": str(child), "access": "read_only", "terminal": False})
    with pytest.raises(ValueError):
        parse_settings(data)


def test_symlink_root_refused(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    with pytest.raises(ValueError):
        parse_settings(sample(link))


def test_readonly_terminal_refused(tmp_path):
    data = sample(tmp_path)
    data["workspaces"][0]["access"] = "read_only"
    with pytest.raises(ValueError):
        parse_settings(data)



def test_control_plane_rejects_both_directions_and_equal_paths(tmp_path):
    grant = tmp_path / "approved"
    grant.mkdir()
    child = grant / "state"
    child.mkdir()
    sibling = tmp_path / "control"
    sibling.mkdir()
    settings = parse_settings(sample(grant))
    require_external_control_plane(settings, sibling, sibling / "config.json")
    for control in [tmp_path, grant, child, child / "auth.json"]:
        with pytest.raises(ValueError, match="outside"):
            require_external_control_plane(settings, control)


@pytest.mark.parametrize("relative", [".ssh", ".aws", ".gnupg", ".config/gcloud", "Library/LaunchAgents"])
def test_credential_tree_ancestors_descendants_and_resolved_aliases_are_refused(tmp_path, monkeypatch, relative):
    home = tmp_path / "home"
    protected = home / relative
    child = protected / "child"
    child.mkdir(parents=True)
    monkeypatch.setattr(config.Path, "home", classmethod(lambda cls: home))
    for path in (protected, child, protected.parent):
        with pytest.raises(ValueError, match="protected|system or home"):
            parse_settings(sample(path))
    approved = home / "projects"
    approved.mkdir()
    assert parse_settings(sample(approved)).workspaces[0].path == approved

    protected.rename(tmp_path / "moved")
    protected.symlink_to(tmp_path / "moved", target_is_directory=True)
    with pytest.raises(ValueError, match="protected"):
        parse_settings(sample(tmp_path / "moved"))


@pytest.mark.parametrize("platform, exists, permitted", [
    ("linux", True, True), ("win32", True, True), ("darwin", False, True), ("darwin", True, False),
])
def test_seatbelt_preflight_errors_are_explicit_without_blocking_config(
        tmp_path, monkeypatch, platform, exists, permitted):
    launcher = tmp_path / "sandbox-exec"
    if exists:
        launcher.touch(mode=0o700 if permitted else 0o600)
    assert parse_settings(sample(tmp_path)).workspaces
    with monkeypatch.context() as patch:
        patch.setattr(config, "SEATBELT_EXECUTABLE", launcher)
        patch.setattr(sys, "platform", platform)
        with pytest.raises(RuntimeError, match="macOS Seatbelt.*sandbox-exec"):
            config.require_macos_seatbelt()
