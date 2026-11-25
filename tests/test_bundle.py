import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tarfile

import pytest


PROJECT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("export_bundle", PROJECT / "scripts/export_bundle.py")
export_bundle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(export_bundle)


def _project(root: Path) -> Path:
    project = root / "checkout"
    (project / "src/gemini_local_mcp").mkdir(parents=True)
    (project / "tests").mkdir()
    (project / "scripts").mkdir()
    (project / "docs").mkdir()
    for name in set(export_bundle.ROOT_FILES) - {"config.example.json"}:
        (project / name).write_text(f"test content for {name}\n{project}\n{Path.home()}\n", encoding="utf-8")
    (project / "config.example.json").write_text(json.dumps({
        "host": "127.0.0.1", "port": 18792, "public_url": "https://private.example",
        "workspaces": [{"id": "private-id", "path": str(project), "access": "read_write", "terminal": True}],
    }), encoding="utf-8")
    for name in export_bundle.SCRIPT_FILES:
        (project / name).write_text("# approved script\n", encoding="utf-8")
    (project / "src/gemini_local_mcp/server.py").write_text("# source\n", encoding="utf-8")
    (project / "src/gemini_local_mcp/bootstrap.py").write_text("# new source module\n", encoding="utf-8")
    (project / "tests/test_sample.py").write_text("# test\n", encoding="utf-8")
    (project / "tests/helper.py").write_text("# not a test module\n", encoding="utf-8")
    (project / "docs/guide.md").write_text(f"docs at {project}\n", encoding="utf-8")
    (project / ".local").mkdir()
    (project / ".local/receipt.json").write_text('{"secret":"do not export"}', encoding="utf-8")
    (project / ".venv").mkdir()
    (project / ".venv/credential.json").write_text("private", encoding="utf-8")
    (project / "config.local.json").write_text('{"private":true}', encoding="utf-8")
    return project


def test_export_is_explicit_portable_and_manifested(tmp_path):
    project = _project(tmp_path)

    result = export_bundle.export_bundle(project)

    archive = Path(result["archive"])
    assert archive.parent == project / "dist"
    assert result["sha256"] == hashlib.sha256(archive.read_bytes()).hexdigest()
    with tarfile.open(archive, "r:gz") as tar:
        names = set(tar.getnames())
        assert result["members"] == len(names)
        assert "MANIFEST.sha256" in names
        assert set(export_bundle.ROOT_FILES) <= names
        assert {"src/gemini_local_mcp/bootstrap.py", "scripts/local_validate.py", "scripts/prepare_remote.py",
                "tests/test_sample.py", "docs/guide.md", "config.example.json"} <= names
        assert not any(".local" in name or ".venv" in name or "config.local" in name or "receipt" in name
                       for name in names)
        assert "tests/helper.py" not in names
        contents = {name: tar.extractfile(name).read() for name in names}
        manifest = contents["MANIFEST.sha256"].decode("ascii")
        for line in manifest.splitlines():
            digest, name = line.split("  ", 1)
            assert hashlib.sha256(contents[name]).hexdigest() == digest
        config = json.loads(contents["config.example.json"])
        assert config["public_url"] == "https://mcp.example.invalid"
        assert config["workspaces"][0]["id"] == "demo-project"
        assert config["workspaces"][0]["path"] == "/absolute/path/to/approved-project"
        assert config["workspaces"][0]["terminal"] is False
        assert config["workspaces"][0]["access"] == "read_only"
        all_text = b"\n".join(contents.values())
        assert str(project).encode() not in all_text
        assert str(Path.home()).encode() not in all_text
        assert b"do not export" not in all_text
        assert b"credential" not in all_text


def test_export_refuses_symlinks_in_whitelisted_trees(tmp_path):
    project = _project(tmp_path)
    external = tmp_path / "outside.py"
    external.write_text("private", encoding="utf-8")
    (project / "src/gemini_local_mcp/leak.py").symlink_to(external)

    with pytest.raises(ValueError, match="symbolic link"):
        export_bundle.export_bundle(project)

    assert not (project / "dist/gemini-web-mcp-source.tar.gz").exists()


def test_current_worktree_export_payload_does_not_contain_current_machine_paths():
    payload = export_bundle._collect(PROJECT.resolve())
    all_text = b"\n".join(payload.values())

    assert str(PROJECT.resolve()).encode() not in all_text
    assert str(Path.home()).encode() not in all_text


def test_export_refuses_special_files_in_whitelisted_trees(tmp_path):
    project = _project(tmp_path)
    fifo = project / "tests/test_pipe.py"
    os.mkfifo(fifo)

    with pytest.raises(ValueError, match="non-regular"):
        export_bundle.export_bundle(project)

    assert not (project / "dist/gemini-web-mcp-source.tar.gz").exists()


def test_export_refuses_overwrite_and_output_outside_ignored_dist(tmp_path):
    project = _project(tmp_path)
    outside = tmp_path / "bundle.tar.gz"
    with pytest.raises(ValueError, match="dist"):
        export_bundle.export_bundle(project, outside)

    archive = Path(export_bundle.export_bundle(project)["archive"])
    with pytest.raises(FileExistsError, match="replace"):
        export_bundle.export_bundle(project)
    assert archive.exists()


@pytest.mark.parametrize("relative", ["README.en.md", "src/gemini_local_mcp/server.py"])
def test_export_refuses_hardlinks_to_external_content(tmp_path, relative):
    project = _project(tmp_path)
    external = tmp_path / "outside"
    external.write_text("SYNTHETIC PRIVATE LINK TARGET")
    source = project / relative
    source.unlink()
    os.link(external, source)
    with pytest.raises(ValueError, match="hard-linked"):
        export_bundle.export_bundle(project)
    assert not (project / "dist").exists()


def test_export_refuses_symlinked_parent_directory(tmp_path):
    project = _project(tmp_path)
    external = tmp_path / "other-scripts"
    (project / "scripts").rename(external)
    (project / "scripts").symlink_to(external, target_is_directory=True)
    with pytest.raises(ValueError, match="symbolic link"):
        export_bundle.export_bundle(project)
