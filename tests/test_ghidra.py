from __future__ import annotations

import hashlib
import json
import os
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from xenoanalyzer import decompile
from xenoanalyzer.config import Settings
from xenoanalyzer.errors import GateError, ToolError, XaError
from xenoanalyzer.tools import ghidra
from xenoanalyzer.util import ToolRun, read_json

INVENTORY = {
    "backend": "ghidra",
    "entry": "0x401000",
    "total": 7,
    "threads": 4,
    "workers": 4,
    "elapsed_ms": 123,
    "functions": [
        {"address": "0x401000", "name": "entry", "size": 10},
        {"address": "0x401010", "name": "FUN_00401010", "size": 5},
    ],
    "decompiled": [
        {
            "address": "0x401000",
            "name": "entry",
            "size": 10,
            "state": "ok",
            "truncated": False,
            "text": "int entry(void)\r\n{\r\n  return 0;\r\n}",
        }
    ],
    "unresolved": [{"address": "0x401010", "error": "bad instruction"}],
}

SUMMARY = "INFO  XaDecompileParallel.java> xa-ghidra: 1/1 decompiled, 123 ms, threads=4, workers=4 -> {path}\n"


def _fake_run(monkeypatch, *, inventory: dict | None = INVENTORY, stdout: str | None = None):
    calls: list[list[str]] = []

    def run(argv, **kwargs):
        argv = [str(item) for item in argv]
        calls.append(argv)
        if inventory is not None:
            out_dir = Path(argv[-3])
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "inventory.json").write_text(json.dumps(inventory), encoding="utf-8")
        return ToolRun(
            argv=argv,
            cwd=str(kwargs.get("cwd")),
            exit_code=0,
            stdout=stdout if stdout is not None else SUMMARY.format(path=argv[-3]),
        )

    monkeypatch.setattr(ghidra, "run_process", run)
    return calls


def _session(tmp_path, **kwargs):
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    script = tmp_path / "scripts" / "ghidra" / "XaDecompileParallel.java"
    script.parent.mkdir(parents=True)
    script.write_text("class XaDecompileParallel {}\n", encoding="utf-8")
    return ghidra.GhidraSession(
        sample,
        tmp_path / "proj",
        launcher=tmp_path / "ghidra" / "support" / "analyzeHeadless.bat",
        script=script,
        out_dir=tmp_path / "out",
        **kwargs,
    )


def test_require_gates_missing_install(tmp_path):
    with pytest.raises(GateError) as exc:
        ghidra.require(None, tmp_path)
    assert exc.value.code == "native.ghidra_missing"
    assert exc.value.result == "not_run"

    with pytest.raises(GateError) as exc:
        ghidra.require(tmp_path / "nowhere", tmp_path)
    assert exc.value.code == "native.ghidra_missing"


def test_require_gates_incomplete_install(tmp_path):
    install = tmp_path / "ghidra"
    install.mkdir()
    with pytest.raises(GateError) as exc:
        ghidra.require(install, tmp_path)
    assert exc.value.code == "native.ghidra_missing"


def test_require_uses_bundled_script(tmp_path, monkeypatch):
    install = tmp_path / "ghidra"
    launcher = ghidra.launcher(install)
    launcher.parent.mkdir(parents=True)
    launcher.write_text("", encoding="utf-8")
    prefix = tmp_path / "prefix"
    bundled = prefix / "share" / "xenoanalyzer" / ghidra.SCRIPT_REL
    bundled.parent.mkdir(parents=True)
    bundled.write_text("class XaDecompileParallel {}\n", encoding="utf-8")
    monkeypatch.setattr(ghidra.sysconfig, "get_path", lambda name: str(prefix))

    exe, script = ghidra.require(install, tmp_path / "repo")

    assert exe == launcher
    assert script == bundled


def test_require_gates_missing_script(tmp_path):
    install = tmp_path / "ghidra"
    launcher = ghidra.launcher(install)
    launcher.parent.mkdir(parents=True)
    launcher.write_text("", encoding="utf-8")
    with pytest.raises(GateError) as exc:
        ghidra.require(install, tmp_path)
    assert exc.value.code == "native.ghidra_script"


def test_run_imports_then_reuses_project(tmp_path, monkeypatch):
    calls = _fake_run(monkeypatch)
    session = _session(tmp_path, limit=8, threads=0)
    info = session.run()

    first = calls[0]
    assert "-import" in first and str(session.binary) in first
    assert "-process" not in first
    assert first[-3:] == [str(session.out_dir), "8", "0"]
    assert info["functions"] == 7
    assert info["decompiled"] == 1
    assert info["workers"] == 4
    assert info["cached"] is False

    (session.project_dir / f"{ghidra.PROJECT_NAME}.gpr").write_text("", encoding="utf-8")
    info = session.run()
    second = calls[1]
    assert "-process" in second and "-noanalysis" in second
    assert second[second.index("-process") + 1] == session.binary.name
    assert "-import" not in second
    assert info["cached"] is True


def test_run_requires_inventory(tmp_path, monkeypatch):
    _fake_run(monkeypatch, inventory=None)
    session = _session(tmp_path)
    with pytest.raises(ToolError) as exc:
        session.run()
    assert exc.value.code == "ghidra.inventory"


def test_run_requires_summary_line(tmp_path, monkeypatch):
    _fake_run(monkeypatch, stdout="nothing here\n")
    session = _session(tmp_path)
    with pytest.raises(ToolError) as exc:
        session.run()
    assert exc.value.code == "ghidra.inventory"


def test_request_serves_inventory(tmp_path):
    session = _session(tmp_path)
    session.inventory = INVENTORY
    session.info = {"backend": "ghidra", "functions": 7}

    assert session.request("info")["functions"] == 7
    listing = session.request("functions", {"limit": 1})
    assert listing["total"] == 7
    assert listing["functions"] == [{"address": "0x401000", "name": "entry", "size": 10}]

    body = session.request("decompile", {"address": "0X401000"})
    assert body["state"] == "ok"

    with pytest.raises(XaError) as exc:
        session.request("decompile", {"address": "0x401010"})
    assert exc.value.code == "ghidra.decompile"

    with pytest.raises(XaError) as exc:
        session.request("decompile", {"address": "0x999999"})
    assert exc.value.code == "ghidra.address"

    with pytest.raises(XaError) as exc:
        session.request("xrefs", {"address": "0x401000"})
    assert exc.value.code == "ghidra.op"


def test_write_inventory_marks_backend_and_normalizes(tmp_path):
    path = tmp_path / "inventory.json"
    out = ghidra.write_inventory(path, INVENTORY, oep="0x401005")
    assert read_json(path)["backend"] == "ghidra"
    assert out["oep"] == "0x401005"
    assert out["priorities"] == ["0x401005", "0x401000"]
    assert "\r" not in out["decompiled"][0]["text"]


def test_backend_for_dispatch():
    assert decompile.backend_for({"format": "PE", "arch": "x86-64", "bits": 64}) == "fast-decomp"
    assert decompile.backend_for({"format": "ELF", "arch": "x86-64", "bits": 64}) == "fast-decomp"
    assert decompile.backend_for({"format": "PE", "arch": "x86", "bits": 32}) == "ghidra"

    with pytest.raises(GateError) as exc:
        decompile.backend_for({"format": "PE", "arch": "aarch64", "bits": 64})
    assert exc.value.code == "native.arch"

    with pytest.raises(GateError) as exc:
        decompile.backend_for({"format": "APK", "arch": "arm64", "bits": 64})
    assert exc.value.code == "native.format"


# -- install discovery and bootstrap ------------------------------------


def _fake_install(root: Path) -> Path:
    launcher = ghidra.launcher(root)
    launcher.parent.mkdir(parents=True)
    launcher.write_text("echo launcher", encoding="utf-8")
    return root


def _fake_zip(path: Path, *, roots: tuple[str, ...] = ("ghidra_12.1.2_PUBLIC",)) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for root in roots:
            zf.writestr(f"{root}/support/analyzeHeadless.bat", "echo launcher")
            zf.writestr(f"{root}/Ghidra/application.properties", "application.version=12.1.2\n")
    return path


def test_settings_prefers_ghidra_env(tmp_path, monkeypatch):
    install = _fake_install(tmp_path / "system-ghidra")
    monkeypatch.delenv("XA_GHIDRA", raising=False)
    monkeypatch.delenv("GHIDRA_INSTALL_DIR", raising=False)
    monkeypatch.setenv("GHIDRA_HOME", str(install))
    assert Settings.load().ghidra == install

    monkeypatch.setenv("XA_GHIDRA", str(install))
    monkeypatch.delenv("GHIDRA_HOME")
    assert Settings.load().ghidra == install


def test_resolve_uses_env_install(tmp_path, monkeypatch):
    install = _fake_install(tmp_path / "system-ghidra")
    settings = SimpleNamespace(repo=tmp_path, ghidra=install)

    def explode(*_args, **_kwargs):
        raise AssertionError("must not download when an env install exists")

    monkeypatch.setattr(ghidra, "install", explode)
    assert ghidra.resolve(settings) == install


def test_resolve_uses_package_local_copy(tmp_path, monkeypatch):
    _fake_install(tmp_path / "tools" / "ghidra")
    settings = SimpleNamespace(repo=tmp_path, ghidra=None)

    def explode(*_args, **_kwargs):
        raise AssertionError("local copy must win over a download")

    monkeypatch.setattr(ghidra, "install", explode)
    assert ghidra.resolve(settings) == tmp_path / "tools" / "ghidra"


def test_resolve_downloads_into_tools(tmp_path, monkeypatch):
    archive = _fake_zip(tmp_path / "release.zip")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    monkeypatch.setattr(ghidra, "GHIDRA_SHA256", digest)
    monkeypatch.setattr(ghidra, "_log", lambda _msg: None)
    monkeypatch.setattr(ghidra, "_fetch", lambda url, dest, *, log: Path(dest).write_bytes(archive.read_bytes()))

    settings = SimpleNamespace(repo=tmp_path, ghidra=None)
    install = ghidra.resolve(settings)
    assert install == tmp_path / "tools" / "ghidra"
    assert ghidra.launcher(install).read_text(encoding="utf-8") == "echo launcher"
    assert ghidra.version(install) == "12.1.2"


def test_install_rejects_wrong_hash(tmp_path, monkeypatch):
    archive = _fake_zip(tmp_path / "release.zip")
    monkeypatch.setattr(ghidra, "GHIDRA_SHA256", "0" * 64)
    monkeypatch.setattr(ghidra, "_log", lambda _msg: None)
    monkeypatch.setattr(ghidra, "_fetch", lambda url, dest, *, log: Path(dest).write_bytes(archive.read_bytes()))

    with pytest.raises(ToolError) as exc:
        ghidra.install(tmp_path)
    assert exc.value.code == "ghidra.download"
    assert not (tmp_path / "tools" / "ghidra").exists()


def test_resolve_offline_raises_gate(tmp_path, monkeypatch):
    monkeypatch.setattr(ghidra, "_log", lambda _msg: None)

    def offline(_url, _dest, *, log):
        raise ToolError("no network", code="ghidra.download")

    monkeypatch.setattr(ghidra, "_fetch", offline)
    settings = SimpleNamespace(repo=tmp_path, ghidra=None)
    with pytest.raises(GateError) as exc:
        ghidra.resolve(settings)
    assert exc.value.code == "native.ghidra_missing"
    assert "no network" in exc.value.message


def test_extract_requires_single_root(tmp_path):
    archive = _fake_zip(tmp_path / "bad.zip", roots=("a", "b"))
    with pytest.raises(ToolError) as exc:
        ghidra._extract(archive, tmp_path / "out")
    assert exc.value.code == "ghidra.download"


def test_install_rejects_incomplete_tree(tmp_path, monkeypatch):
    archive = tmp_path / "partial.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("ghidra_12.1.2_PUBLIC/support/analyzeHeadless.bat", "echo launcher")
    monkeypatch.setattr(ghidra, "GHIDRA_SHA256", hashlib.sha256(archive.read_bytes()).hexdigest())
    monkeypatch.setattr(ghidra, "_log", lambda _msg: None)
    monkeypatch.setattr(ghidra, "_fetch", lambda url, dest, *, log: Path(dest).write_bytes(archive.read_bytes()))

    with pytest.raises(ToolError) as exc:
        ghidra.install(tmp_path)
    assert exc.value.code == "ghidra.download"
    assert "not a complete Ghidra install" in exc.value.message


def _java_exe(root: Path) -> Path:
    exe = root / "bin" / ghidra.JAVA_NAME
    exe.parent.mkdir(parents=True)
    exe.write_text("", encoding="utf-8")
    return exe


def test_resolve_java_uses_env_jdk(monkeypatch, tmp_path):
    exe = _java_exe(tmp_path / "jdk")
    settings = SimpleNamespace(repo=tmp_path)
    monkeypatch.setattr(ghidra, "java_exe", lambda: exe)
    monkeypatch.setattr(ghidra, "java_major", lambda _exe: 25)

    def explode(*_args, **_kwargs):
        raise AssertionError("must not download when a JDK 21+ is on JAVA_HOME/PATH")

    monkeypatch.setattr(ghidra, "_unpack_release", explode)
    assert ghidra.resolve_java(settings) == exe


def test_find_java_skips_old_jdk(monkeypatch, tmp_path):
    old = _java_exe(tmp_path / "old")
    local = _java_exe(tmp_path / "tools" / "jdk")
    settings = SimpleNamespace(repo=tmp_path)
    monkeypatch.setattr(ghidra, "java_exe", lambda: old)
    monkeypatch.setattr(ghidra, "java_major", lambda exe: 17 if exe == old else 21)
    assert ghidra.find_java(settings) == local


def test_resolve_java_downloads_when_missing(monkeypatch, tmp_path):
    settings = SimpleNamespace(repo=tmp_path)
    monkeypatch.setattr(ghidra, "java_exe", lambda: None)
    monkeypatch.setattr(ghidra, "java_major", lambda _exe: 21)

    def unpack(_url, _digest, _filename, dest, *, log):
        _java_exe(dest)

    monkeypatch.setattr(ghidra, "_unpack_release", unpack)
    exe = ghidra.resolve_java(settings)
    assert exe == tmp_path / "tools" / "jdk" / "bin" / ghidra.JAVA_NAME


def test_resolve_java_offline_raises_gate(monkeypatch, tmp_path):
    settings = SimpleNamespace(repo=tmp_path)
    monkeypatch.setattr(ghidra, "java_exe", lambda: None)

    def offline(*_args, **_kwargs):
        raise ToolError("no network", code="ghidra.java")

    monkeypatch.setattr(ghidra, "_unpack_release", offline)
    with pytest.raises(GateError) as exc:
        ghidra.resolve_java(settings)
    assert exc.value.code == "native.ghidra_java"
    assert exc.value.result == "not_run"


def test_session_sets_java_home(tmp_path, monkeypatch):
    seen: dict = {}
    monkeypatch.setattr(ghidra, "java_major", lambda _exe: 21)

    def run(argv, **kwargs):
        seen.update(kwargs)
        out = Path(argv[-3])
        out.mkdir(parents=True, exist_ok=True)
        (out / "inventory.json").write_text(json.dumps(INVENTORY), encoding="utf-8")
        return ToolRun(
            argv=[str(item) for item in argv],
            cwd=str(kwargs.get("cwd")),
            exit_code=0,
            stdout=SUMMARY.format(path=out),
        )

    monkeypatch.setattr(ghidra, "run_process", run)
    java = _java_exe(tmp_path / "jdk")
    session = _session(tmp_path, java=java)
    session.run()
    assert seen["env"]["JAVA_HOME"] == str(tmp_path / "jdk")
    assert seen["env"]["PATH"].split(os.pathsep)[0] == str(java.parent)


def test_session_compiles_script_per_jdk(tmp_path, monkeypatch):
    monkeypatch.setattr(ghidra, "java_major", lambda _exe: 21)
    calls = _fake_run(monkeypatch)
    java = _java_exe(tmp_path / "jdk")
    session = _session(tmp_path, java=java)
    session.run()

    argv = calls[0]
    script_dir = Path(argv[argv.index("-scriptPath") + 1])
    assert script_dir == session.out_dir / "script-jdk21"
    assert (script_dir / "XaDecompileParallel.java").read_text(encoding="utf-8") == (
        "class XaDecompileParallel {}\n"
    )


def test_session_uses_shared_script_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(ghidra, "java_major", lambda _exe: 25)
    calls = _fake_run(monkeypatch)
    java = _java_exe(tmp_path / "jdk")
    cache = tmp_path / "tools" / "ghidra-scripts"
    session = _session(tmp_path, java=java, script_dir=cache)
    session.run()

    argv = calls[0]
    assert Path(argv[argv.index("-scriptPath") + 1]) == cache / "jdk25"


def test_script_copy_keeps_mtime_when_unchanged(tmp_path, monkeypatch):
    monkeypatch.setattr(ghidra, "java_major", lambda _exe: 21)
    java = _java_exe(tmp_path / "jdk")
    session = _session(tmp_path, java=java, script_dir=tmp_path / "tools" / "ghidra-scripts")
    first = session._script_path()
    before = first.stat().st_mtime_ns
    second = session._script_path()
    assert second == first
    assert second.stat().st_mtime_ns == before  # unchanged source keeps Ghidra's cache


def test_log_writes_stderr(capsys):
    ghidra._log("ghidra: downloading")
    out, err = capsys.readouterr()
    assert out == ""
    assert "downloading" in err
