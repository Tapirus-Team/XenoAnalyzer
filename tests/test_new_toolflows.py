"""capa-rs, mashbox-decomp, and droidsaw/apkparser flows with faked subprocesses."""

from __future__ import annotations

import json
import zipfile
from types import SimpleNamespace

import pytest
from conftest import FakeToolchain, pe_gnu_marker

from xenoanalyzer import decompile, pipeline, report, triage
from xenoanalyzer.cli import main
from xenoanalyzer.config import Settings
from xenoanalyzer.errors import GateError, ToolError, XaError
from xenoanalyzer.registry import Registry
from xenoanalyzer.runtime import WorkflowRuntime
from xenoanalyzer.stages import STAGE_APK_AUDIT, STAGE_CAPABILITIES
from xenoanalyzer.tools import apkaudit, capa, mashbox
from xenoanalyzer.util import ToolRun, write_json
from xenoanalyzer.workspace import Workspace

MANIFEST_XML = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.audit" android:versionName="1.0" android:versionCode="3">
  <uses-permission android:name="android.permission.INTERNET"/>
  <application android:label="audit"/>
</manifest>
"""


def _apk(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "sample.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", MANIFEST_XML)
        archive.writestr("classes.dex", b"dex\n035\0" + b"\0" * 32)
    return path


def _apk_workspace(tmp_path):
    ws = Workspace.create(_apk(tmp_path), tmp_path / "ws")
    parsed = triage.run(ws)
    assert parsed["recommended_route"] == "apk"
    return ws


# -- capa ----------------------------------------------------------------
def test_capa_build_argv_and_parse_output(tmp_path):
    out = tmp_path / "capa.json"
    argv = capa.build_argv(
        "capa_cli",
        "sample.exe",
        "rules",
        out,
        signatures_dir="sigs",
        verbose=True,
    )
    assert argv == [
        "capa_cli",
        "--rules-path",
        "rules",
        "--output",
        str(out),
        "--signatures",
        "sigs",
        "--verbose",
        "sample.exe",
    ]
    write_json(
        out,
        {
            "properties": {
                "pdb_guid": "ABCD",
                "pdb_age": 3,
                "pdb_filename": "sample.pdb",
                "flirt_enabled": True,
            },
            "security_checks": [{"name": "executable_tls", "passed": True}],
            "attacks": [{"technique": "T1055", "tactic": "Defense Evasion"}],
            "mbc": [{"objective": "Process Injection"}],
            "capability_namespaces": {"memory": 2},
            "tags": ["pe"],
            "features_count": 4,
        },
    )
    parsed = capa.parse_output(out)
    assert parsed["features_count"] == 4
    assert parsed["pdb"] == {"guid": "ABCD", "age": 3, "filename": "sample.pdb"}
    assert parsed["attacks"][0]["technique"] == "T1055"
    assert parsed["security_checks"][0]["name"] == "executable_tls"


def test_capa_stage_ok_and_report(tmp_path, monkeypatch):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    triage.run(ws)
    rules = tmp_path / "rules"
    rules.mkdir()
    settings = SimpleNamespace(
        capa=tmp_path / "capa_cli.exe",
        capa_rules=rules,
        capa_sigs=None,
        timeout_sec=30,
        repo=tmp_path,
    )
    tc = FakeToolchain(features={"capabilities": True}, settings=settings)

    def fake_run(exe, sample, rules_dir, out_json, **kwargs):
        write_json(
            out_json,
            {
                "properties": {
                    "pdb_guid": "GUID-1",
                    "pdb_age": 2,
                    "pdb_filename": "marker.pdb",
                    "flirt_enabled": True,
                },
                "security_checks": [{"name": "executable_tls", "passed": True}],
                "attacks": [{"technique": "T1055", "tactic": "Defense Evasion"}],
                "mbc": [{"objective": "Process Injection"}],
                "capability_namespaces": {"memory": 2, "file": 1},
                "tags": ["pe"],
                "features_count": 3,
            },
        )
        assert kwargs["signatures_dir"] is None
        return ToolRun(argv=["capa_cli"], cwd=str(ws.root), exit_code=0)

    monkeypatch.setattr(capa, "run", fake_run)
    registry = Registry.load(include_entry_points=False, include_toml=False)
    runtime = WorkflowRuntime(Settings.load(), registry=registry, toolchain=tc)
    result = runtime.run_stage(ws, STAGE_CAPABILITIES, {})
    assert result["ok"] is True
    record = ws.latest(STAGE_CAPABILITIES)
    assert record["status"] == "ok"
    assert record["verification"]["result"] == "pass"
    assert record["data"]["capabilities"] == 3
    assert record["data"]["attacks"] == 1
    assert record["data"]["security_checks"] == 1
    assert record["data"]["pdb"]["filename"] == "marker.pdb"
    assert record["data"]["flirt_enabled"] is True

    built = report.build(ws, registry=registry)
    assert built["ok"] is True, built["problems"]
    text = ws.artifact_path(report.REPORT_REL).read_text(encoding="utf-8")
    section = text.split("## 5. Capabilities & security checks")[1].split("## 6. Emulation")[0]
    assert "T1055" in section
    assert "executable_tls" in section
    assert "marker.pdb" in section
    assert "memory: 2" in section


def test_capa_exit_zero_without_json_is_failed(tmp_path, monkeypatch):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    triage.run(ws)
    settings = SimpleNamespace(
        capa=tmp_path / "capa_cli.exe",
        capa_rules=tmp_path,
        capa_sigs=None,
        timeout_sec=30,
        repo=tmp_path,
    )
    tc = FakeToolchain(features={"capabilities": True}, settings=settings)

    def fake_run(exe, sample, rules_dir, out_json, **kwargs):
        return ToolRun(
            argv=["capa_cli"],
            cwd=str(ws.root),
            exit_code=0,
            stdout=(
                'SMDAError(ParseError(Malformed("Failed to read name at offset 0xe481c: '
                'bad input invalid utf8")))'
                "\nTime taken (seconds): 821.6125ms"
            ),
            stderr="stderr detail: parser aborted",
        )

    monkeypatch.setattr(capa, "run", fake_run)
    registry = Registry.load(include_entry_points=False, include_toml=False)
    runtime = WorkflowRuntime(Settings.load(), registry=registry, toolchain=tc)
    result = runtime.run_stage(ws, STAGE_CAPABILITIES, {})
    assert result["ok"] is False
    record = ws.latest(STAGE_CAPABILITIES)
    assert record["status"] == "failed"
    assert record["verification"]["result"] == "fail"
    assert record["error"]["code"] == "capa.failed"
    message = record["error"]["message"]
    assert "SMDAError" in message
    assert "invalid utf8" in message
    assert "Time taken" in message
    assert "stderr detail: parser aborted" in message
    assert "capa wrote no output file" in message
    assert message in record["verification"]["detail"]


def test_capa_unavailable_and_format_gates(tmp_path):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    triage.run(ws)
    tc = FakeToolchain(features={"capabilities": False})
    registry = Registry.load(include_entry_points=False, include_toml=False)
    runtime = WorkflowRuntime(Settings.load(), registry=registry, toolchain=tc)
    result = runtime.run_stage(ws, STAGE_CAPABILITIES, {})
    assert result["status"] == "not_run"
    assert result["gate"] == "capa.unavailable"
    assert result["code"] == "capa.unavailable"
    record = ws.latest(STAGE_CAPABILITIES)
    assert record["status"] == "not_run"
    assert record["verification"]["result"] == "not_run"

    blob = tmp_path / "blob.bin"
    blob.write_bytes(b"\x00\x01\x02hello")
    ws2 = Workspace.create(blob, tmp_path / "ws2")
    triage.run(ws2)
    runtime2 = WorkflowRuntime(Settings.load(), registry=registry, toolchain=tc)
    result2 = runtime2.run_stage(ws2, STAGE_CAPABILITIES, {})
    assert result2["status"] == "not_run"
    assert result2["gate"] == "capa.format"


def test_capa_classify_failure_kinds():
    kind, hint = capa.classify_failure(
        "SMDAError(ParseError(Malformed(\"bad input invalid utf8\")))", 1
    )
    assert kind == "packed_or_malformed_pe"
    assert "--skip-capabilities" in hint
    assert capa.classify_failure("packed binary unsupported", 1)[0] == "packed_or_malformed_pe"
    assert capa.classify_failure("operation timed out", 1)[0] == "timeout"
    assert "timeout=<sec>" in capa.classify_failure("timeout", 1)[1]
    assert capa.classify_failure("rule yaml parse error", 1)[0] == "rules_error"
    assert "XA_CAPA_RULES" in capa.classify_failure("rule directory bad", 1)[1]
    kind, hint = capa.classify_failure("some odd tool failure", 1)
    assert kind == "tool_error"
    assert "logs/capabilities.log" in hint


def test_capa_failure_kind_and_next_hint_in_manifest_and_report(tmp_path, monkeypatch):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    triage.run(ws)
    settings = SimpleNamespace(
        capa=tmp_path / "capa_cli.exe",
        capa_rules=tmp_path,
        capa_sigs=None,
        timeout_sec=30,
        repo=tmp_path,
    )
    tc = FakeToolchain(features={"capabilities": True}, settings=settings)

    def fake_run(exe, sample, rules_dir, out_json, **kwargs):
        return ToolRun(
            argv=["capa_cli"],
            cwd=str(ws.root),
            exit_code=1,
            stdout="SMDAError(ParseError(Malformed(\"bad input invalid utf8\")))",
        )

    monkeypatch.setattr(capa, "run", fake_run)
    registry = Registry.load(include_entry_points=False, include_toml=False)
    runtime = WorkflowRuntime(Settings.load(), registry=registry, toolchain=tc)
    result = runtime.run_stage(ws, STAGE_CAPABILITIES, {})
    assert result["ok"] is False
    assert result["status"] == "failed"
    assert result["failure_kind"] == "packed_or_malformed_pe"
    assert "--skip-capabilities" in result["next_hint"]
    record = ws.latest(STAGE_CAPABILITIES)
    assert record["status"] == "failed"
    assert record["verification"]["result"] == "fail"
    assert record["data"]["failure_kind"] == "packed_or_malformed_pe"
    assert "--skip-capabilities" in record["data"]["next_hint"]
    assert record["error"]["failure_kind"] == "packed_or_malformed_pe"
    assert record["error"]["next_hint"] == record["data"]["next_hint"]

    built = report.build(ws, registry=registry)
    assert built["ok"] is True, built["problems"]
    text = ws.artifact_path(report.REPORT_REL).read_text(encoding="utf-8")
    section = text.split("## 5. Capabilities & security checks")[1].split("## 6. Emulation")[0]
    assert "failure_kind: packed_or_malformed_pe" in section
    assert "next_hint:" in section
    assert "--skip-capabilities" in section


def test_skip_capabilities_stage_gate_and_cli(tmp_path, capsys):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    triage.run(ws)
    registry = Registry.load(include_entry_points=False, include_toml=False)
    runtime = WorkflowRuntime(Settings.load(), registry=registry, toolchain=FakeToolchain())
    result = runtime.run_stage(ws, STAGE_CAPABILITIES, {"skip": True})
    assert result["ok"] is False
    assert result["status"] == "not_run"
    assert result["gate"] == "capa.skipped"
    assert result["code"] == "capa.skipped"
    record = ws.latest(STAGE_CAPABILITIES)
    assert record["status"] == "not_run"
    assert record["verification"]["gate"] == "capa.skipped"
    assert record["verification"]["result"] == "not_run"

    ws2 = Workspace.create(pe_gnu_marker(), tmp_path / "ws2")
    triage.run(ws2)
    code = main(
        [
            "stage",
            "capabilities",
            "--ws",
            str(ws2.root),
            "--param",
            "skip=true",
            "--json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert code in (0, 1)
    assert payload["status"] == "not_run"
    assert payload["gate"] == "capa.skipped"
    assert (
        Workspace.open(ws2.root).latest(STAGE_CAPABILITIES)["verification"]["result"]
        == "not_run"
    )


def test_skip_capabilities_pipeline_records_not_run(tmp_path):
    result = pipeline.run(
        pe_gnu_marker(),
        profile="native",
        ws_root=tmp_path,
        skip_capabilities=True,
    )
    assert result["exit_code"] == 0, result
    assert result["stopped_at"] is None
    assert "capabilities" in result["stages_run"]
    ws = Workspace.open(result["ws"])
    record = ws.latest(STAGE_CAPABILITIES)
    assert record is not None
    assert record["status"] == "not_run"
    assert record["verification"]["gate"] == "capa.skipped"
    assert record["verification"]["result"] == "not_run"
    assert ws.latest("report")["verification"]["result"] == "pass"


def test_unknown_stage_error_lists_known_stages_and_suggestion(tmp_path):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    registry = Registry.load(include_entry_points=False, include_toml=False)
    runtime = WorkflowRuntime(Settings.load(), registry=registry)
    with pytest.raises(XaError) as excinfo:
        runtime.run_stage(ws, "capa", {})
    message = str(excinfo.value)
    assert "unknown stage 'capa'" in message
    assert "capabilities" in message
    assert "did you mean 'capabilities'?" in message


# -- mashbox-decomp ------------------------------------------------------
def test_mashbox_backend_selection_is_default():
    registry = Registry.load(include_entry_points=False, include_toml=False)
    pe_x64 = {"format": "PE", "arch": "x86-64", "bits": 64}
    pe_x86 = {"format": "PE", "arch": "x86", "bits": 32}
    elf_x64 = {"format": "ELF", "arch": "x86-64", "bits": 64}
    elf_x86 = {"format": "ELF", "arch": "x86", "bits": 32}
    elf_arm = {"format": "ELF", "arch": "aarch64", "bits": 64}
    macho_arm = {"format": "Mach-O", "arch": "aarch64", "bits": 64}

    available = FakeToolchain(features={"native_decompile": True})
    names = {
        b.name for b in registry.backends("decompile")
    }
    assert names == {"mashbox-decomp"}
    for facts in (pe_x64, pe_x86, elf_x64, elf_x86, elf_arm, macho_arm):
        assert registry.select_backend("decompile", facts, available).name == "mashbox-decomp"

    missing = FakeToolchain(features={"native_decompile": False})
    with pytest.raises(GateError) as exc:
        registry.select_backend("decompile", pe_x64, missing)
    assert exc.value.code == "decompile.mashbox-decomp_unavailable"
    assert exc.value.result == "not_run"

    explicit = registry.select_backend(
        "decompile", pe_x86, available, requested="mashbox-decomp"
    )
    assert explicit.name == "mashbox-decomp"
    for removed in ("ghidra", "fast-decomp"):
        with pytest.raises(XaError) as exc:
            registry.select_backend(
                "decompile", pe_x64, available, requested=removed
            )
        assert exc.value.code == "decompile.unknown_backend"
    with pytest.raises(GateError) as exc:
        registry.select_backend(
            "decompile", {"format": "PE", "arch": "arm", "bits": 16}, available
        )
    assert exc.value.code == "decompile.unsupported"


def test_mashbox_session_ops_and_sandbox(tmp_path):
    root = tmp_path / "ws"
    root.mkdir()
    session = mashbox.MashboxSession(
        tmp_path / "bin.exe",
        tmp_path / "proj",
        exe=tmp_path / "mashbox.exe",
        workspace_root=root,
    )
    assert session.backend_name == "mashbox-decomp"
    for op in ("deobf", "slice", "sig_info", "diff", "decompile_tree"):
        assert op in session.allowed_ops
    with pytest.raises(XaError) as exc:
        session.request("frobnicate", {})
    assert exc.value.code == "bad-param"
    with pytest.raises(ToolError) as exc:
        session.request("deobf", {"function": "0x401000", "mba": True})
    assert exc.value.code == "mashbox.closed"
    with pytest.raises(ToolError) as exc:
        session.request("slice", {"function": "0x401000", "direction": "forward"})
    assert exc.value.code == "mashbox.closed"
    with pytest.raises(ToolError) as exc:
        session.request("sig_info", {"path": "artifacts/sig.json"})
    assert exc.value.code == "mashbox.closed"
    with pytest.raises(XaError) as exc:
        session.request(
            "inspect_container", {"path": "a.apk", "extract_dir": "../escape"}
        )
    assert exc.value.code == "path.escape"
    with pytest.raises(ToolError) as exc:
        session.request(
            "inspect_container", {"path": "a.apk", "extract_dir": "artifacts/extract"}
        )
    assert exc.value.code == "mashbox.closed"


def test_mashbox_project_rel_is_stable():
    sample = pe_gnu_marker()
    assert mashbox.project_rel(sample) == "artifacts/decompile/pe-gnu-marker.mbproj"


# -- apk:audit -----------------------------------------------------------
def test_droidsaw_runs_and_normalizes(tmp_path, monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append([str(item) for item in argv])
        cmd = argv[1]
        if cmd == "info":
            payload = {"info": {"package": "com.audit", "version_name": "1.0"}}
        elif cmd == "manifest":
            payload = {
                "manifest": {
                    "package": "com.audit",
                    "permissions": ["android.permission.INTERNET"],
                }
            }
        elif cmd == "signing":
            payload = {
                "signing": {
                    "v1_present": True,
                    "v2_present": True,
                    "v3_present": False,
                    "v1_subject": "CN=Audit",
                }
            }
        elif cmd == "audit":
            payload = {
                "findings": [
                    {"title": "exported component", "severity": "high"},
                    {"title": "debuggable", "severity": "low"},
                ],
                "taint_flows": [{"source": "intent", "sink": "webview"}],
            }
        elif argv[2] == "elf":
            payload = {"libs": ["libfoo.so", "libbar.so"]}
        else:
            payload = {"files": ["res/layout/main.xml"]}
        return ToolRun(
            argv=[str(item) for item in argv],
            cwd=str(kwargs.get("cwd")),
            exit_code=1 if cmd == "audit" else 0,
            stdout=json.dumps(payload),
        )

    monkeypatch.setattr(apkaudit, "run_process", fake_run)
    out_dir = tmp_path / "audit-out"
    result = apkaudit.run_droidsaw("droidsaw.exe", tmp_path / "a.apk", out_dir)
    assert result["backend"] == "droidsaw"
    assert result["manifest"]["package"] == "com.audit"
    assert result["summary_counts"]["findings"] == 2
    assert result["summary_counts"]["high_or_critical"] == 1
    assert result["summary_counts"]["elf_libs"] == 2
    assert result["summary_counts"]["signing_schemes"] == ["v1", "v2"]
    assert result["taint_flows"][0]["sink"] == "webview"
    for name in (
        "info.json",
        "audit.json",
        "elf.json",
        "resources.json",
        "manifest.json",
        "signing.json",
    ):
        assert (out_dir / name).is_file()
    assert calls[1][:5] == ["droidsaw.exe", "audit", str(tmp_path / "a.apk"), "--mode=basic"][:5]

    def bad_run(argv, **kwargs):
        return ToolRun(argv=[str(i) for i in argv], cwd=".", exit_code=2, stdout="")

    monkeypatch.setattr(apkaudit, "run_process", bad_run)
    with pytest.raises(ToolError) as exc:
        apkaudit.run_droidsaw("droidsaw.exe", tmp_path / "a.apk", tmp_path / "bad")
    assert exc.value.code == "droidsaw.failed"


def test_apkparser_stdout_parsing_and_adapter(tmp_path, monkeypatch):
    stdout = (
        "kind: apk\n"
        "is_apk: true\n"
        "files: 4 entries\n"
        "manifest:\n"
        "  package: com.poc\n"
        "  versionCode: 7\n"
        "  versionName: 1.2\n"
        "  minSdkVersion: 21\n"
        "  targetSdkVersion: 33\n"
        "  uses-permission: 2 item(s)\n"
        "    - android.permission.INTERNET\n"
        "    - android.permission.CAMERA\n"
        "signature:\n"
        "  v1 (JAR): true\n"
        "  v2: true\n"
        "  v3: false\n"
        "  v1 entry: META-INF/CERT.RSA\n"
        "  v1 cert rsa SHA-256: deadbeef\n"
    )
    parsed = apkaudit.parse_apkparser_stdout(stdout)
    assert parsed["kind"] == "apk"
    assert parsed["is_apk"] is True
    assert parsed["files"] == 4
    assert parsed["manifest"]["package"] == "com.poc"
    assert parsed["manifest"]["versionCode"] == "7"
    assert parsed["manifest"]["versionName"] == "1.2"
    assert parsed["manifest"]["minSdkVersion"] == "21"
    assert parsed["manifest"]["targetSdkVersion"] == "33"
    assert parsed["manifest"]["uses-permission"] == [
        "android.permission.INTERNET",
        "android.permission.CAMERA",
    ]
    assert parsed["signature"]["v1 (JAR)"] is True
    assert parsed["signature"]["v2"] is True
    assert parsed["signature"]["v3"] is False
    assert parsed["signature"]["v1 entry"] == "META-INF/CERT.RSA"
    assert parsed["signature"]["v1 cert rsa SHA-256"] == "deadbeef"
    assert parsed["signing_schemes"] == ["v1", "v2"]

    captured = {}

    def fake_run(argv, **kwargs):
        captured["argv"] = [str(item) for item in argv]
        return ToolRun(argv=captured["argv"], cwd=str(kwargs.get("cwd")), exit_code=0, stdout=stdout)

    monkeypatch.setattr(apkaudit, "run_process", fake_run)
    normalized = apkaudit.run_apkparser("apkparser.exe", tmp_path / "a.apk")
    assert captured["argv"] == [
        "apkparser.exe",
        str(tmp_path / "a.apk"),
        "--axml",
        "true",
        "--signature",
        "true",
        "--fingerprints",
        "--verbose",
    ]
    assert normalized["backend"] == "apkparser"
    assert normalized["elf_libs"] is None
    assert normalized["resources"] is None
    assert normalized["findings"] == []
    assert normalized["taint_flows"] == []
    assert normalized["summary_counts"]["signing_schemes"] == ["v1", "v2"]
    assert "droidsaw" in normalized["notes"][0]


def test_apk_audit_backend_selection_and_gates(tmp_path, monkeypatch):
    ws = _apk_workspace(tmp_path)
    registry = Registry.load(include_entry_points=False, include_toml=False)
    called = []

    def fake_droidsaw(exe, apk, out_dir, **kwargs):
        called.append("droidsaw")
        return {
            "backend": "droidsaw",
            "manifest": {"package": "com.audit"},
            "signing": {"v2": True},
            "elf_libs": ["libx.so"],
            "resources": None,
            "findings": [{"title": "risk", "severity": "high"}],
            "taint_flows": [],
            "summary_counts": {
                "findings": 1,
                "high_or_critical": 1,
                "elf_libs": 1,
                "signing_schemes": ["v2"],
            },
        }

    def fake_apkparser(exe, apk, **kwargs):
        called.append("apkparser")
        return {
            "backend": "apkparser",
            "manifest": {"package": "com.audit"},
            "signing": {"v1 (JAR)": True},
            "elf_libs": None,
            "resources": None,
            "findings": [],
            "taint_flows": [],
            "summary_counts": {
                "findings": 0,
                "high_or_critical": 0,
                "elf_libs": 0,
                "signing_schemes": ["v1"],
            },
            "notes": ["apkparser fallback"],
        }

    monkeypatch.setattr(apkaudit, "run_droidsaw", fake_droidsaw)
    monkeypatch.setattr(apkaudit, "run_apkparser", fake_apkparser)
    settings = SimpleNamespace(droidsaw="droidsaw.exe", apkparser="apkparser.exe", timeout_sec=30, repo=None)

    tc_both = FakeToolchain(
        features={
            "apk_audit_droidsaw": True,
            "apk_audit_apkparser": True,
            "apk_audit": True,
        },
        settings=settings,
    )
    runtime = WorkflowRuntime(Settings.load(), registry=registry, toolchain=tc_both)
    result = runtime.run_stage(ws, STAGE_APK_AUDIT, {})
    assert result["ok"] is True
    assert called == ["droidsaw"]
    record = ws.latest(STAGE_APK_AUDIT)
    assert record["backend"] == "droidsaw"
    assert record["data"]["backend"] == "droidsaw"
    assert record["verification"]["gate"] == "apk.audit"
    artifact = json.loads((ws.root / "artifacts/apk/audit.json").read_text(encoding="utf-8"))
    assert artifact["backend"] == "droidsaw"
    assert artifact["summary_counts"]["findings"] == 1

    tc_parser = FakeToolchain(
        features={
            "apk_audit_droidsaw": False,
            "apk_audit_apkparser": True,
            "apk_audit": True,
        },
        settings=settings,
    )
    ws2 = _apk_workspace(tmp_path / "second")
    runtime2 = WorkflowRuntime(Settings.load(), registry=registry, toolchain=tc_parser)
    result2 = runtime2.run_stage(ws2, STAGE_APK_AUDIT, {})
    assert result2["ok"] is True
    assert called[-1] == "apkparser"
    assert ws2.latest(STAGE_APK_AUDIT)["backend"] == "apkparser"

    tc_none = FakeToolchain(
        features={
            "apk_audit_droidsaw": False,
            "apk_audit_apkparser": False,
            "apk_audit": False,
        },
        settings=settings,
    )
    ws3 = _apk_workspace(tmp_path / "third")
    runtime3 = WorkflowRuntime(Settings.load(), registry=registry, toolchain=tc_none)
    result3 = runtime3.run_stage(ws3, STAGE_APK_AUDIT, {})
    assert result3["status"] == "not_run"
    assert result3["gate"] == "apk.audit_unavailable"
    assert result3["code"] == "apk.audit_unavailable"
    record3 = ws3.latest(STAGE_APK_AUDIT)
    assert record3["status"] == "not_run"
    assert record3["verification"]["result"] == "not_run"
