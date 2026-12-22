"""Declarative registry, entry point plugins, and TOML [[toolflows]]."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from conftest import pe_gnu_marker

from xenoanalyzer import pipeline, report
from xenoanalyzer.config import Settings
from xenoanalyzer.errors import XaError
from xenoanalyzer.registry import Registry, ToolflowPlugin
from xenoanalyzer.runtime import WorkflowRuntime
from xenoanalyzer.toolchain import Toolchain
from xenoanalyzer.util import sha256_file
from xenoanalyzer.workspace import Workspace

PLUGIN_SCRIPT = """
import argparse, json, pathlib
p = argparse.ArgumentParser()
p.add_argument("--out")
p.add_argument("--sample")
a = p.parse_args()
target = pathlib.Path(a.out)
target.parent.mkdir(parents=True, exist_ok=True)
target.write_text(json.dumps({"summary": "demo scan ok", "sample": pathlib.Path(a.sample).name}), encoding="utf-8")
"""


def _settings(raw_toml: dict) -> Settings:
    base = Settings.load()
    return Settings(
        repo=base.repo,
        workspaces=base.workspaces,
        timeout_sec=30,
        unpack_timeout_sec=60,
        devirt_verify_timeout_sec=60,
        raw_toml=raw_toml,
    )


def _demo_toml(tmp_path: Path, *, extra_flow: dict | None = None, script_token: str = "{artifact}") -> dict:
    script = tmp_path / "emit.py"
    script.write_text(PLUGIN_SCRIPT, encoding="utf-8")
    flows = [
        {
            "id": "demo:scan",
            "tool": "demo-tool",
            "argv": ["{exe}", str(script), "--out", script_token, "--sample", "{sample}"],
            "artifact": "artifacts/demo/scan.json",
            "gate": "demo.scan",
            "routes": ["native-x64"],
            "after": "strings",
            "report_title": "Demo scan",
            "description": "demo toml stage",
            "skill_ref": "skills/xenoanalyzer/SKILL.md",
        },
        {
            "id": "demo:host",
            "tool": "demo-tool",
            "argv": ["{exe}", str(script), "--out", "{artifact}", "--sample", "{sample}"],
            "artifact": "artifacts/demo/host.json",
            "gate": "demo.host",
            "requires_host_exec": True,
            "report_title": "Demo host",
        },
        {
            "id": "demo:escape",
            "tool": "demo-tool",
            "argv": ["{exe}", str(script), "--out", "{artifact}", "--sample", "{sample}"],
            "artifact": "artifacts/../../escape.json",
            "gate": "demo.escape",
        },
    ]
    if extra_flow:
        flows.append(extra_flow)
    return {
        "tools": {"demo-tool": {"path": sys.executable, "probe_args": ["--version"]}},
        "toolflows": flows,
    }


def test_builtin_plugin_discovery_and_conflicts():
    registry = Registry.load(include_entry_points=False, include_toml=False)
    names = [plugin.name for plugin in registry.plugins()]
    assert names[:4] == ["core", "unpack", "devirt", "decompile"]
    assert {"mashbox", "emulate", "apk", "apkaudit", "capa", "yara"} <= set(names)
    stage_ids = {spec.id for spec in registry.stages()}
    assert {"triage", "strings", "capabilities", "apk:audit", "yara:validate"} <= stage_ids
    assert set(registry.backend_domains()) >= {"decompile", "unpack", "emulate", "apk_audit"}
    assert "core" in {plugin.name for plugin in registry.plugins()}

    duplicate = ToolflowPlugin(
        name="duplicate-stage",
        version="1.0",
        stages=(registry.stage("triage"),),
    )
    with pytest.raises(XaError) as exc:
        registry.register(duplicate)
    assert exc.value.code == "plugin.conflict"

    duplicate_plugin = ToolflowPlugin(name="core", version="1.0")
    with pytest.raises(XaError) as exc:
        registry.register(duplicate_plugin)
    assert exc.value.code == "plugin.conflict"


def test_entry_point_plugin_loading_isolates_failures(monkeypatch):
    good = ToolflowPlugin(name="ep-good", version="2.0", description="loaded from entry point")

    class FakeEP:
        def __init__(self, name, loader):
            self.name = name
            self._loader = loader

        def load(self):
            return self._loader

    def good_loader():
        return good

    def bad_loader():
        raise RuntimeError("boom plugin")

    import importlib.metadata

    monkeypatch.setattr(
        importlib.metadata,
        "entry_points",
        lambda **kwargs: [FakeEP("good-ep", good_loader), FakeEP("bad-ep", bad_loader)],
    )
    registry = Registry.load(include_entry_points=True, include_toml=False)
    assert "ep-good" in {plugin.name for plugin in registry.plugins()}
    assert any(
        error["source"] == "bad-ep" and "boom plugin" in error["error"]
        for error in registry.plugin_errors
    )


def test_toml_toolflow_runs_in_pipeline_without_code_changes(tmp_path):
    settings = _settings(_demo_toml(tmp_path))
    registry = Registry.load(settings, include_entry_points=False)
    assert registry.plugin_errors == []
    assert registry.stage("demo:scan") is not None
    assert registry.tool("demo-tool") is not None
    assert registry.skill_ref("SKILL") is not None
    assert any(section.id == "toml:demo:scan" for section in registry.report_sections())

    toolchain = Toolchain(settings, registry=registry)
    runtime = WorkflowRuntime(settings, registry=registry, toolchain=toolchain)
    result = pipeline.run(
        pe_gnu_marker(),
        profile="auto",
        ws_root=tmp_path / "ws",
        runtime=runtime,
    )

    assert result["exit_code"] == 0, result
    assert result["stopped_at"] is None
    stages_run = result["stages_run"]
    assert stages_run[:3] == ["triage", "decompile:open", "strings"]
    assert "demo:scan" in stages_run
    assert stages_run.index("strings") < stages_run.index("demo:scan")
    assert stages_run.index("demo:scan") < stages_run.index("yara:suggest")
    ws = Workspace.open(result["ws"])
    record = ws.latest("demo:scan")
    assert record["status"] == "ok"
    assert record["verification"]["gate"] == "demo.scan"
    assert record["verification"]["result"] == "pass"
    assert record["summary"] == "demo scan ok"
    artifact = record["artifacts"][0]
    assert artifact["path"] == "artifacts/demo/scan.json"
    assert artifact["sha256"] == sha256_file(ws.root / "artifacts/demo/scan.json")
    assert ws.latest("report")["verification"]["result"] == "pass"
    text = ws.artifact_path(report.REPORT_REL).read_text(encoding="utf-8")
    assert "Demo scan" in text
    assert "demo scan ok" in text
    assert "loaded plugins" in text and "toml-toolflows 1" in text


def test_toml_toolflow_rejects_path_escape(tmp_path):
    settings = _settings(_demo_toml(tmp_path))
    registry = Registry.load(settings, include_entry_points=False)
    toolchain = Toolchain(settings, registry=registry)
    runtime = WorkflowRuntime(settings, registry=registry, toolchain=toolchain)
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    result = runtime.run_stage(ws, "demo:escape", {})
    assert result["ok"] is False
    assert result["status"] == "failed"
    record = ws.latest("demo:escape")
    assert record["error"]["code"] == "path.escape"
    assert not (ws.root.parent / "escape.json").exists()


def test_toml_toolflow_rejects_forbidden_template_token(tmp_path):
    script = tmp_path / "emit.py"
    script.write_text(PLUGIN_SCRIPT, encoding="utf-8")
    raw = {
        "tools": {"demo-tool": {"path": sys.executable}},
        "toolflows": [
            {
                "id": "demo:bad",
                "tool": "demo-tool",
                "argv": ["{exe}", str(script), "--out", "{evil}"],
                "artifact": "artifacts/demo/bad.json",
                "gate": "demo.bad",
            }
        ],
    }
    registry = Registry.load(_settings(raw), include_entry_points=False)
    assert registry.stage("demo:bad") is None
    assert any(
        error["source"] == "config/xenoanalyzer.toml"
        and "unsupported template token" in error["error"]
        and "evil" in error["error"]
        for error in registry.plugin_errors
    )


def test_toml_toolflow_host_exec_gate(tmp_path):
    settings = _settings(_demo_toml(tmp_path))
    registry = Registry.load(settings, include_entry_points=False)
    toolchain = Toolchain(settings, registry=registry)
    runtime = WorkflowRuntime(settings, registry=registry, toolchain=toolchain)
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")

    refused = runtime.run_stage(ws, "demo:host", {})
    assert refused["ok"] is False
    assert refused["status"] == "not_run"
    assert refused["code"] == "plugin.host_exec_denied"
    record = ws.latest("demo:host")
    assert record["status"] == "not_run"
    assert record["verification"]["gate"] == "demo.host.host_exec"
    assert record["verification"]["result"] == "not_run"

    allowed = runtime.run_stage(ws, "demo:host", {}, allow_host_exec=True)
    assert allowed["ok"] is True
    assert allowed["status"] == "ok"
    assert ws.latest("demo:host")["status"] == "ok"
    assert (ws.root / "artifacts/demo/host.json").is_file()
