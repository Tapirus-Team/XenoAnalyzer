"""MCP and skill installers."""

from __future__ import annotations

import hashlib
import json
import subprocess
import zipfile
from pathlib import Path

import pytest

from xenoanalyzer import install
from xenoanalyzer.errors import XaError


def _repo_with_skill(tmp_path: Path, declared: str = "xenoanalyzer") -> Path:
    repo = tmp_path / "repo"
    skill = repo / "skills" / "xenoanalyzer"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        f"---\nname: {declared}\ndescription: test skill\n---\n",
        encoding="utf-8",
    )
    return repo


def _repo_with_tern_plugin(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    plugin = repo / "tern-plugin"
    plugin.mkdir(parents=True)
    (plugin / "plugin.toml").write_text(
        "schema = 1\n"
        'id = "xenoanalyzer-harness"\n'
        'name = "XenoAnalyzer Harness"\n'
        'version = "0.1.0"\n'
        'host = "host.luau"\n'
        'window = "window.luau"\n',
        encoding="utf-8",
    )
    (plugin / "host.luau").write_text("-- host\n", encoding="utf-8")
    (plugin / "window.luau").write_text("-- window\n", encoding="utf-8")
    return repo


def test_mcp_merge_preserves_other_servers(tmp_path):
    repo = tmp_path / "repo"
    python = tmp_path / "python.exe"
    path = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"other": {"command": "other"}}})
    path.write_text(original, encoding="utf-8")

    result = install.install_mcp(path, python=python, repo=repo)

    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["mcpServers"]["other"] == {"command": "other"}
    assert data["mcpServers"]["xenoanalyzer"] == {
        "type": "stdio",
        "command": str(python),
        "args": ["-m", "xenoanalyzer.mcp_server"],
        "env": {"XA_HOME": str(repo)},
        "timeout": install.MCP_TIMEOUT_MS,
    }
    assert result["other_servers"] == ["other"]
    assert result["warning"] is None
    assert result["backup"] is not None
    assert Path(result["backup"]).read_text(encoding="utf-8") == original
    assert not path.read_bytes().startswith(b"\xef\xbb\xbf")


def test_mcp_dry_run_does_not_write(tmp_path):
    path = tmp_path / "mcp.json"
    result = install.install_mcp(
        path, python=tmp_path / "python.exe", repo=tmp_path, dry_run=True
    )

    assert result["dry_run"] is True
    assert result["entry"]["args"] == ["-m", "xenoanalyzer.mcp_server"]
    assert not path.exists()


def test_mcp_warns_on_uvx_interpreter(tmp_path):
    python = tmp_path / "uv" / "cache" / "archive-v0" / "hash" / "python.exe"

    result = install.install_mcp(
        tmp_path / "mcp.json", python=python, repo=tmp_path, dry_run=True
    )

    assert result["warning"] is not None
    assert "ephemeral" in result["warning"]


def test_mcp_rejects_invalid_json(tmp_path):
    path = tmp_path / "mcp.json"
    path.write_text("{not json", encoding="utf-8")

    with pytest.raises(XaError):
        install.install_mcp(path, python=tmp_path / "python.exe", repo=tmp_path)


def test_skills_install_and_force(tmp_path):
    repo = _repo_with_skill(tmp_path)
    target = tmp_path / "installed"

    result = install.install_skills(repo, target)

    assert result["ok"] is True
    assert (target / "xenoanalyzer" / "SKILL.md").is_file()
    assert result["installed"][0]["action"] == "installed"
    with pytest.raises(XaError):
        install.install_skills(repo, target)
    assert install.install_skills(repo, target, force=True)["ok"] is True


def test_skills_check_reports_legacy(tmp_path):
    repo = _repo_with_skill(tmp_path)
    target = tmp_path / "installed"
    (target / "xenoanalyzer-old").mkdir(parents=True)
    (target / "xanalyzer").mkdir(parents=True)

    result = install.install_skills(repo, target, check=True)

    assert result["ok"] is False
    assert result["legacy"] == ["xanalyzer", "xenoanalyzer-old"]


def test_skills_dry_run_creates_nothing(tmp_path):
    repo = _repo_with_skill(tmp_path)
    target = tmp_path / "installed"

    result = install.install_skills(repo, target, dry_run=True)

    assert result["ok"] is True
    assert result["installed"][0]["action"] == "would-install"
    assert not target.exists()


def _tools_bundle(root: Path) -> Path:
    bin_dir = root / "bin"
    bin_dir.mkdir(parents=True)
    for name in (
        "mashbox-decomp.exe",
        "xa-emu.exe",
        "rust_ASC.exe",
        "vmp-unpack.exe",
        "unthemidator.exe",
        "apkparser.exe",
        "capa_cli.exe",
        "droidsaw.exe",
    ):
        (bin_dir / name).write_bytes(b"MZ")
    for name in ("catalog.json", "catalog_32.json"):
        (bin_dir / name).write_text("{}", encoding="utf-8")
    (bin_dir / "modules").mkdir()
    (bin_dir / "vmp-unpack" / "catalog").mkdir(parents=True)
    (bin_dir / "vmp-unpack" / "catalog" / "catalog.json").write_text("{}", encoding="utf-8")
    (bin_dir / "vmp-unpack" / "catalog" / "ntdll.dll").write_bytes(b"MZ")
    (bin_dir / "capa-rules").mkdir()
    (bin_dir / "capa-rules" / "sample.yml").write_text("rule: x\n", encoding="utf-8")
    (bin_dir / "flirt-sigs").mkdir()
    (bin_dir / "flirt-sigs" / "sample.sig").write_bytes(b"sig")
    return bin_dir


def test_install_tools_copies_bundle(tmp_path):
    bin_dir = _tools_bundle(tmp_path / "bundle")
    repo = tmp_path / "repo"

    result = install.install_tools(bin_dir, repo)

    assert result["ok"] is True
    assert (repo / "bin" / "mashbox-decomp.exe").is_file()
    assert (repo / "bin" / "capa_cli.exe").is_file()
    assert (repo / "bin" / "droidsaw.exe").is_file()
    assert (repo / "bin" / "apkparser.exe").is_file()
    assert (repo / "bin" / "capa-rules" / "sample.yml").is_file()
    assert (repo / "bin" / "flirt-sigs" / "sample.sig").is_file()
    assert (repo / "bin" / "vmp-unpack" / "catalog" / "ntdll.dll").is_file()
    assert install.inspect_tools(repo)["ok"] is True


def test_tools_bundle_url_is_github_release_asset():
    assert install.TOOLS_BUNDLE_URL == (
        "https://github.com/Tapirus-Team/XenoAnalyzer/releases/download/"
        f"{install.TOOLS_BUNDLE_TAG}/{install.TOOLS_BUNDLE_FILE}"
    )
    assert len(install.TOOLS_BUNDLE_SHA256) == 64
    repo = Path(__file__).resolve().parents[1]
    assert not (repo / "vendor" / install.TOOLS_BUNDLE_FILE).exists()


def test_install_tools_downloads_bundle(tmp_path):
    bin_dir = _tools_bundle(tmp_path / "bundle")
    archive = tmp_path / "tools.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        for path in bin_dir.rglob("*"):
            if path.is_file():
                bundle.write(path, path.relative_to(bin_dir.parent).as_posix())
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    repo = tmp_path / "repo"

    result = install.install_tools(
        None,
        repo,
        url=archive.as_uri(),
        sha256=digest,
    )

    assert result["ok"] is True
    assert result["source"] == archive.as_uri()
    assert (repo / "bin" / "mashbox-decomp.exe").is_file()


def test_install_tools_rejects_bad_bundle_sha(tmp_path):
    bin_dir = _tools_bundle(tmp_path / "bundle")
    archive = tmp_path / "tools.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        for path in bin_dir.rglob("*"):
            if path.is_file():
                bundle.write(path, path.relative_to(bin_dir.parent).as_posix())

    with pytest.raises(XaError):
        install.install_tools(None, tmp_path / "repo", url=archive.as_uri(), sha256="0" * 64)


def test_install_tools_requires_sha_for_custom_url(tmp_path):
    with pytest.raises(XaError):
        install.install_tools(None, tmp_path / "repo", url="https://example.invalid/tools.zip")


def test_install_tools_copies_tvm_source(tmp_path, monkeypatch):
    bin_dir = _tools_bundle(tmp_path / "bundle")
    source = bin_dir.parent / "tvm-recover"
    source.mkdir()
    (source / "requirements.txt").write_text("", encoding="utf-8")
    calls = []
    monkeypatch.setattr(
        install,
        "install_tvm_venv",
        lambda repo, **kwargs: calls.append(repo) or {"ok": True, "status": "installed"},
    )

    result = install.install_tools(bin_dir, tmp_path / "repo")

    assert result["tvm"]["status"] == "installed"
    assert (tmp_path / "repo" / "3rdparty" / "tvm-recover" / "requirements.txt").is_file()
    assert calls


def test_install_tools_from_same_root_keeps_binaries(tmp_path):
    repo = tmp_path / "repo"
    bin_dir = _tools_bundle(repo)

    result = install.install_tools(repo, repo)

    assert result["ok"] is True
    assert result["installed"] == []
    assert (bin_dir / "mashbox-decomp.exe").is_file()


def test_install_tools_dry_run_uses_bundle_tvm_source(tmp_path, monkeypatch):
    bin_dir = _tools_bundle(tmp_path / "bundle")
    source = bin_dir.parent / "tvm-recover"
    source.mkdir()
    (source / "requirements.txt").write_text("", encoding="utf-8")
    monkeypatch.setattr(install.shutil, "which", lambda name: "uv")
    repo = tmp_path / "repo"

    result = install.install_tools(bin_dir, repo, dry_run=True)

    assert result["tvm"]["status"] == "would-install"
    assert not (repo / "3rdparty" / "tvm-recover").exists()
    assert not (repo / "bin").exists()


def test_install_tools_reuses_existing_tvm_source(tmp_path, monkeypatch):
    bin_dir = _tools_bundle(tmp_path / "bundle")
    source = bin_dir.parent / "tvm-recover"
    source.mkdir()
    (source / "requirements.txt").write_text("", encoding="utf-8")
    dest = tmp_path / "repo" / "3rdparty" / "tvm-recover"
    dest.mkdir(parents=True)
    (dest / "requirements.txt").write_text("", encoding="utf-8")
    (dest / "marker.txt").write_text("keep", encoding="utf-8")
    calls = []
    monkeypatch.setattr(
        install,
        "install_tvm_venv",
        lambda repo, **kwargs: calls.append(kwargs["source"])
        or {"ok": True, "status": "ready"},
    )

    result = install.install_tools(bin_dir, tmp_path / "repo")

    assert result["tvm"]["status"] == "ready"
    assert (dest / "marker.txt").read_text(encoding="utf-8") == "keep"
    assert calls == [dest]
    assert {row["name"]: row["action"] for row in result["installed"]}["tvm-recover"] == "reused"


def test_install_tvm_venv_runs_uv(tmp_path, monkeypatch):
    source = tmp_path / "3rdparty" / "tvm-recover"
    source.mkdir(parents=True)
    (source / "requirements.txt").write_text("", encoding="utf-8")
    calls = []
    created = tmp_path / ".venvs" / "tvm" / "Scripts"

    def fake_run(argv, **kwargs):
        calls.append(argv)
        if argv[1:3] == ["venv", "--python"]:
            created.mkdir(parents=True)
            (created / "python.exe").write_bytes(b"MZ")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(install.shutil, "which", lambda name: "uv")
    monkeypatch.setattr(install.subprocess, "run", fake_run)

    result = install.install_tvm_venv(tmp_path)

    assert result["status"] == "installed"
    assert calls[0][1:4] == ["venv", "--python", install.TVM_PYTHON]
    assert calls[1][1:3] == ["pip", "install"]


def test_install_tools_requires_required_binaries(tmp_path):
    bin_dir = tmp_path / "bundle" / "bin"
    bin_dir.mkdir(parents=True)
    (bin_dir / "mashbox-decomp.exe").write_bytes(b"MZ")

    with pytest.raises(XaError):
        install.install_tools(bin_dir, tmp_path / "repo")


def test_install_tools_check_reports_missing(tmp_path):
    bin_dir = _tools_bundle(tmp_path / "bundle")
    result = install.install_tools(bin_dir, tmp_path / "repo", check=True)

    assert result["ok"] is False
    assert "mashbox-decomp.exe" in result["missing_required"]
    assert result["source"] == str(bin_dir.parent)


def test_toolchain_uses_custom_vmp_catalog(tmp_path, monkeypatch):
    from xenoanalyzer.config import Settings
    from xenoanalyzer.toolchain import Toolchain

    custom = tmp_path / "custom"
    catalog = custom / "vmp-unpack" / "catalog"
    catalog.mkdir(parents=True)
    (custom / "vmp-unpack.exe").write_bytes(b"MZ")
    (catalog / "catalog.json").write_text("{}", encoding="utf-8")
    (catalog / "ntdll.dll").write_bytes(b"MZ")
    monkeypatch.setenv("XA_VMP_UNPACK", str(custom / "vmp-unpack.exe"))
    monkeypatch.setenv("XA_HOME", str(tmp_path / "home"))

    report = Toolchain(Settings.load()).probe()

    assert report["features"]["pe_unpack_vmp"] is True


def test_toolchain_uses_bundled_vmp_catalog(tmp_path, monkeypatch):
    from xenoanalyzer.config import Settings
    from xenoanalyzer.toolchain import Toolchain

    bin_dir = tmp_path / "bin"
    catalog = bin_dir / "vmp-unpack" / "catalog"
    catalog.mkdir(parents=True)
    (bin_dir / "vmp-unpack.exe").write_bytes(b"MZ")
    (catalog / "catalog.json").write_text("{}", encoding="utf-8")
    (catalog / "ntdll.dll").write_bytes(b"MZ")
    monkeypatch.setenv("XA_HOME", str(tmp_path))

    report = Toolchain(Settings.load()).probe()

    assert report["features"]["pe_unpack_vmp"] is True


def test_skills_install_all_bundled_skills(tmp_path):
    repo = _repo_with_skill(tmp_path)
    extra = repo / "skills" / "vmprotect_devirt"
    (extra / "references").mkdir(parents=True)
    (extra / "SKILL.md").write_text(
        "---\nname: vmprotect_devirt\ndescription: test devirt\n---\n",
        encoding="utf-8",
    )
    (extra / "vmp_discover.py").write_text("print('x')\n", encoding="utf-8")
    (extra / "references" / "discovery.md").write_text("ref\n", encoding="utf-8")
    target = tmp_path / "installed"

    result = install.install_skills(repo, target)

    assert result["ok"] is True
    assert {row["name"] for row in result["installed"]} == {
        "xenoanalyzer",
        "vmprotect_devirt",
    }
    assert (target / "xenoanalyzer" / "SKILL.md").is_file()
    assert (target / "vmprotect_devirt" / "SKILL.md").is_file()
    assert (target / "vmprotect_devirt" / "references" / "discovery.md").is_file()
    checked = install.install_skills(repo, target, check=True)
    assert checked["ok"] is True
    assert {row["name"] for row in checked["skills"]} == {
        "xenoanalyzer",
        "vmprotect_devirt",
    }


def test_skills_reject_bad_frontmatter(tmp_path):
    repo = _repo_with_skill(tmp_path, declared="other")
    target = tmp_path / "installed"

    with pytest.raises(XaError):
        install.install_skills(repo, target)
    result = install.install_skills(repo, target, check=True)
    assert result["ok"] is False
    assert result["skills"][0]["valid"] is False


def test_skills_use_bundled_data_when_repo_has_none(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    prefix = tmp_path / "prefix"
    bundled = prefix / "share" / "xenoanalyzer" / "skills" / "xenoanalyzer"
    bundled.mkdir(parents=True)
    (bundled / "SKILL.md").write_text(
        "---\nname: xenoanalyzer\ndescription: test skill\n---\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(install.sysconfig, "get_path", lambda name: str(prefix))

    target = tmp_path / "installed"
    result = install.install_skills(repo, target)

    assert result["ok"] is True
    assert (target / "xenoanalyzer" / "SKILL.md").is_file()


def test_cli_install_mcp_dry_run(tmp_path, capsys):
    from xenoanalyzer.cli import main

    path = tmp_path / "mcp.json"
    code = main(["install", "mcp", "--path", str(path), "--dry-run", "--json"])

    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["dry_run"] is True
    assert payload["entry"]["args"] == ["-m", "xenoanalyzer.mcp_server"]
    assert not path.exists()


def test_install_tern_plugin_copies_and_force(tmp_path):
    repo = _repo_with_tern_plugin(tmp_path)
    target = tmp_path / "tern-plugins"

    result = install.install_tern_plugin(repo, target)

    assert result["ok"] is True
    assert result["plugin_id"] == "xenoanalyzer-harness"
    assert (target / "xenoanalyzer-harness" / "plugin.toml").is_file()
    assert (target / "xenoanalyzer-harness" / "window.luau").is_file()
    assert result["installed"][0]["action"] == "installed"
    with pytest.raises(XaError):
        install.install_tern_plugin(repo, target)
    assert install.install_tern_plugin(repo, target, force=True)["ok"] is True


def test_install_tern_plugin_check_reports_installed_and_linked(tmp_path):
    repo = _repo_with_tern_plugin(tmp_path)
    target = tmp_path / "tern-plugins"
    assert install.install_tern_plugin(repo, target, check=True)["installed"] is False

    install.install_tern_plugin(repo, target)
    checked = install.install_tern_plugin(repo, target, check=True)
    assert checked["ok"] is True
    assert checked["installed"] is True
    assert checked["linked"] is False

    linked_target = tmp_path / "linked-plugins"
    linked_target.mkdir()
    (linked_target / "xenoanalyzer-harness.path").write_text(
        str(repo / "tern-plugin"), encoding="utf-8"
    )
    linked = install.install_tern_plugin(repo, linked_target, check=True)
    assert linked["installed"] is True
    assert linked["linked"] is True
    assert linked["link_target"] == str(repo / "tern-plugin")


def test_install_tern_plugin_dry_run_creates_nothing(tmp_path):
    repo = _repo_with_tern_plugin(tmp_path)
    target = tmp_path / "tern-plugins"

    result = install.install_tern_plugin(repo, target, dry_run=True)

    assert result["ok"] is True
    assert result["action"] == "would-install"
    assert not target.exists()


def test_cli_install_tern_dry_run(tmp_path, capsys, monkeypatch):
    from xenoanalyzer.cli import main

    repo = _repo_with_tern_plugin(tmp_path)
    target = tmp_path / "tern-plugins"
    monkeypatch.setenv("XA_HOME", str(repo))
    code = main(["install", "tern", "--path", str(target), "--dry-run", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["dry_run"] is True
    assert payload["plugin_id"] == "xenoanalyzer-harness"
    assert not target.exists()


def test_install_tern_plugin_uses_bundled_data_when_repo_has_none(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    prefix = tmp_path / "prefix"
    bundled = prefix / "share" / "xenoanalyzer" / "tern-plugin"
    bundled.mkdir(parents=True)
    (bundled / "plugin.toml").write_text(
        "schema = 1\n"
        'id = "xenoanalyzer-harness"\n'
        'name = "XenoAnalyzer Harness"\n'
        'version = "0.1.0"\n'
        'host = "host.luau"\n'
        'window = "window.luau"\n',
        encoding="utf-8",
    )
    (bundled / "host.luau").write_text("-- host\n", encoding="utf-8")
    (bundled / "window.luau").write_text("-- window\n", encoding="utf-8")
    monkeypatch.setattr(install.sysconfig, "get_path", lambda name: str(prefix))

    target = tmp_path / "tern-plugins"
    result = install.install_tern_plugin(repo, target)

    assert result["ok"] is True
    assert (target / "xenoanalyzer-harness" / "plugin.toml").is_file()


def test_cli_install_mcp_python_override(tmp_path, capsys):
    from xenoanalyzer.cli import main

    python = tmp_path / "python.exe"
    path = tmp_path / "mcp.json"
    code = main(
        [
            "install",
            "mcp",
            "--path",
            str(path),
            "--python",
            str(python),
            "--dry-run",
            "--json",
        ]
    )

    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["entry"]["command"] == str(python)
