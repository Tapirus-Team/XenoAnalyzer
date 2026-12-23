"""WorkflowRuntime, HarnessSession, drivers, transcripts and skill bundles."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import pe_gnu_marker

from xenoanalyzer import report
from xenoanalyzer.cli import main
from xenoanalyzer.config import Settings
from xenoanalyzer.errors import XaError
from xenoanalyzer.harness import (
    DeterministicDriver,
    HarnessDecision,
    HarnessSession,
    ScriptedDriver,
    create_driver,
    list_drivers,
    register_driver,
)
from xenoanalyzer.registry import Registry, SkillRefSpec, ToolflowPlugin
from xenoanalyzer.runtime import WorkflowRuntime
from xenoanalyzer.workspace import Workspace


def _runtime(settings=None, registry=None):
    return WorkflowRuntime(settings or Settings.load(), registry=registry)


def test_deterministic_driver_full_run_and_transcript(tmp_path):
    runtime = _runtime()
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    driver = DeterministicDriver(profile="auto", registry=runtime.registry)
    session = HarnessSession(runtime, driver, ws=ws, session_id="sess-det")
    result = session.run()

    assert result["ok"] is True, result
    assert result["stopped_at"] is None
    assert result["session_id"] == "sess-det"
    assert result["driver"] == "deterministic"
    assert result["stages_run"][0] == "triage"
    assert "decompile:open" in result["stages_run"]
    assert "strings" in result["stages_run"]
    assert "capabilities" in result["stages_run"]
    assert "yara:validate" in result["stages_run"]
    assert result["report"] == "reports/report.md"
    assert result["transcript"] == "artifacts/harness/sess-det/transcript.jsonl"

    manifest = Workspace.open(ws.root).manifest
    assert manifest["harness"] == {
        "mode": "internal",
        "driver": "deterministic",
        "last_session": "sess-det",
    }
    assert "core" in {plugin["name"] for plugin in manifest["plugins"]}

    transcript = ws.root / result["transcript"]
    events = [json.loads(line) for line in transcript.read_text(encoding="utf-8").splitlines()]
    kinds = [event["kind"] for event in events]
    assert kinds[0] == "session.start"
    assert "driver.decision" in kinds
    assert "action.result" in kinds
    assert kinds[-1] == "session.end"
    assert [event["seq"] for event in events] == list(range(1, len(events) + 1))
    summary = json.loads(
        (ws.root / "artifacts/harness/sess-det/summary.json").read_text(encoding="utf-8")
    )
    assert summary["session_id"] == "sess-det"
    assert summary["exit_code"] == 0
    assert ws.latest(report.STAGE_REPORT)["verification"]["result"] == "pass"


def test_harness_session_releases_resident_sessions(tmp_path):
    runtime = _runtime()
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")

    class Resident:
        def __init__(self):
            self.closed = False

        def close(self):
            self.closed = True

    resident = Resident()
    runtime.sessions.acquire(
        ws, backend="mashbox-decomp", opener=lambda _ws, _backend: (resident, {})
    )
    result = HarnessSession(
        runtime, ScriptedDriver([]), ws=ws, session_id="sess-cleanup"
    ).run()
    assert result["ok"] is True
    assert resident.closed is True


def test_scripted_driver_runs_custom_actions(tmp_path):
    runtime = _runtime()
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    driver = ScriptedDriver(
        [
            {"action": "stage.run", "params": {"stage": "triage"}},
            {"action": "stage.run", "params": {"stage": "strings"}},
            {"action": "report.build", "params": {}},
        ]
    )
    result = HarnessSession(runtime, driver, ws=ws, session_id="sess-script").run()

    assert result["ok"] is True, result
    assert result["stages_run"] == ["triage", "strings", "report"]
    assert result["stopped_at"] is None
    assert result["note"] == "script complete"
    ws = Workspace.open(ws.root)
    assert ws.latest("triage")["status"] == "ok"
    assert ws.latest("strings")["status"] == "ok"
    assert ws.latest("report")["verification"]["result"] == "pass"

    with pytest.raises(XaError) as exc:
        ScriptedDriver([{"params": {}}])
    assert exc.value.code == "harness.script"
    with pytest.raises(XaError):
        ScriptedDriver("not a list")


def test_custom_registered_driver_plugin(tmp_path):
    class TriageOnlyDriver:
        name = "triage-only"

        def decide(self, state):
            if state.step == 0:
                return HarnessDecision(
                    kind="invoke",
                    action="stage.run",
                    params={"stage": "triage"},
                    reason="triage first",
                )
            return HarnessDecision(kind="stop", stopped_at=None, reason="custom done")

    register_driver("triage-only", TriageOnlyDriver)
    assert "triage-only" in {row["name"] for row in list_drivers()}
    driver = create_driver("triage-only")
    runtime = _runtime()
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    result = HarnessSession(runtime, driver, ws=ws, session_id="sess-custom").run()

    assert result["ok"] is True
    assert result["driver"] == "triage-only"
    assert result["stages_run"] == ["triage"]
    assert result["stopped_at"] is None
    assert result["note"] == "custom done"
    assert Workspace.open(ws.root).latest("triage") is not None

    with pytest.raises(XaError) as exc:
        create_driver("missing-driver")
    assert exc.value.code == "harness.driver"


def test_skill_bundle_route_filter_and_plugin_refs(tmp_path, capsys):
    runtime = _runtime()
    bundle = runtime.load_skill_bundle(route="native-x64", include_entry=True)
    names = [ref["name"] for ref in bundle["references"]]
    assert names == ["analysis", "capabilities", "native-decompile", "report", "triage", "yara"]
    assert all(ref["content"] for ref in bundle["references"])
    assert bundle["entry"] is not None and "name: xenoanalyzer" in bundle["entry"]

    ref_file = tmp_path / "custom-skill.md"
    ref_file.write_text("custom plugin reference", encoding="utf-8")
    registry = Registry.load(include_entry_points=False, include_toml=False)
    registry.register(
        ToolflowPlugin(
            name="custom-skill-plugin",
            version="1.0",
            skill_refs=(
                SkillRefSpec(
                    name="custom-ref",
                    path=ref_file,
                    summary="plugin skill",
                    routes=("native-x64",),
                ),
            ),
        )
    )
    custom_runtime = WorkflowRuntime(Settings.load(), registry=registry)
    custom = custom_runtime.load_skill_bundle(route="native-x64")
    by_name = {ref["name"]: ref for ref in custom["references"]}
    assert "custom-ref" in by_name
    assert by_name["custom-ref"]["content"] == "custom plugin reference"

    index = runtime.load_skill_bundle()
    assert {ref["name"] for ref in index["references"]} >= {
        "triage",
        "analysis",
        "report",
        "capabilities",
        "apk",
    }

    code = main(["skill", "--route", "native-x64", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert {ref["name"] for ref in payload["references"]} == set(names)


def test_bundled_devirt_skills_list_and_selective_load(capsys):
    runtime = _runtime()
    bundle = runtime.load_skill_bundle()
    skills = {item["name"]: item for item in bundle["skills"]}
    expected = {
        "xenoanalyzer",
        "vmprotect_devirt",
        "virbox_devirt",
        "themida_devirt",
        "code_virtualizer_devirt",
    }
    assert expected <= set(skills)
    for name in expected:
        entry = skills[name]
        assert entry["description"]
        assert "requires" not in entry
        assert "available" not in entry
        if name != "xenoanalyzer":
            assert entry["references"]
            assert entry["scripts"]
        assert Path(entry["path"]).is_file()
    assert {ref["name"] for ref in skills["vmprotect_devirt"]["references"]} == {
        "architecture",
        "discovery",
        "rebuild-and-verify",
        "static-devirt",
        "unpack-and-dump",
    }
    assert {item["name"] for item in skills["vmprotect_devirt"]["scripts"]} == {
        "vmp312_check.py",
        "vmp_discover.py",
    }
    catalog = runtime.catalog(include_schemas=False)
    assert expected <= {item["name"] for item in catalog["skills"]}

    loaded = runtime.load_skill_bundle(skill="vmprotect_devirt")
    assert loaded["skill"]["name"] == "vmprotect_devirt"
    assert "VMProtect Devirtualization" in loaded["skill"]["content"]
    assert loaded["references"] == []
    assert "reference" not in loaded["skill"]

    ref = runtime.load_skill_bundle(
        skill="vmprotect_devirt", reference="discovery"
    )
    assert ref["skill"]["reference"]["name"] == "discovery"
    assert "VMProtect" in ref["skill"]["reference"]["content"]
    ref_md = runtime.load_skill_bundle(
        skill="virbox_devirt", reference="architecture.md"
    )
    assert ref_md["skill"]["reference"]["name"] == "architecture"
    assert "Virbox" in ref_md["skill"]["reference"]["content"]

    with pytest.raises(XaError) as unknown:
        runtime.load_skill_bundle(skill="missing_skill")
    assert unknown.value.code == "skill.not_found"
    with pytest.raises(XaError) as unknown_ref:
        runtime.load_skill_bundle(skill="vmprotect_devirt", reference="missing")
    assert unknown_ref.value.code == "skill.reference_not_found"
    with pytest.raises(XaError) as ref_only:
        runtime.load_skill_bundle(reference="discovery")
    assert ref_only.value.code == "skill.reference_requires_skill"

    code = main(["skill", "--list", "--json"])
    assert code == 0
    listed = json.loads(capsys.readouterr().out)
    assert expected <= {item["name"] for item in listed["skills"]}
    assert all("requires" not in item for item in listed["skills"])
    code = main(
        [
            "skill",
            "--skill",
            "themida_devirt",
            "--reference",
            "discovery",
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["skill"]["name"] == "themida_devirt"
    assert payload["skill"]["reference"]["name"] == "discovery"
    assert "Themida" in payload["skill"]["content"]
    assert "capabilities" not in payload
    assert "available" not in payload["skill"]


def test_harness_cli_scripted_round_trip(tmp_path, capsys):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    steps = tmp_path / "steps.json"
    steps.write_text(
        json.dumps(
            [
                {"action": "stage.run", "params": {"stage": "triage"}},
                {"action": "stage.run", "params": {"stage": "strings"}},
                {"action": "report.build", "params": {}},
            ]
        ),
        encoding="utf-8",
    )
    code = main(
        [
            "harness",
            "run",
            "--ws",
            str(ws.root),
            "--driver",
            "scripted",
            "--steps-file",
            str(steps),
            "--session-id",
            "cli-session",
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["session_id"] == "cli-session"
    assert payload["driver"] == "scripted"
    assert payload["stages_run"] == ["triage", "strings", "report"]
    assert payload["transcript"] == "artifacts/harness/cli-session/transcript.jsonl"
    assert (ws.root / payload["transcript"]).is_file()

    code = main(["harness", "transcript", "--ws", str(ws.root), "--json"])
    assert code == 0
    transcript = json.loads(capsys.readouterr().out)
    assert transcript["session_id"] == "cli-session"
    assert transcript["events"][0]["kind"] == "session.start"
    assert transcript["events"][-1]["kind"] == "session.end"

    code = main(["harness", "drivers", "--json"])
    assert code == 0
    drivers = json.loads(capsys.readouterr().out)
    assert {"deterministic", "scripted"} <= {row["name"] for row in drivers["drivers"]}


def test_harness_event_sink_and_safe_session_dir(tmp_path):
    runtime = _runtime()
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    seen = []
    session = HarnessSession(
        runtime,
        ScriptedDriver([{"action": "stage.run", "params": {"stage": "triage"}}]),
        ws=ws,
        session_id="custom/session id",
        event_sink=seen.append,
    )
    result = session.run()
    assert result["session_id"] == "custom/session id"
    assert session.session_dir_rel == "artifacts/harness/custom_session_id"
    assert (ws.root / "artifacts/harness/custom_session_id/transcript.jsonl").is_file()
    assert seen and seen[0].kind == "session.start"
    assert seen[-1].kind == "session.end"
    assert [event.seq for event in seen] == list(range(1, len(seen) + 1))


def test_runtime_invoke_and_catalog(tmp_path):
    runtime = _runtime()
    catalog = runtime.catalog(include_schemas=False)
    assert catalog["schema"] == 2
    action_names = {action["name"] for action in catalog["actions"]}
    assert {
        "catalog",
        "workspace.init",
        "workspace.status",
        "workspace.route",
        "stage.run",
        "query",
        "report.build",
        "skill.load",
    } <= action_names
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    status = runtime.invoke("workspace.status", {}, ws=ws)
    assert status["ok"] is True
    assert status["ws"] == str(ws.root)
    stage = runtime.invoke("stage.run", {"stage": "triage"}, ws=ws)
    assert stage["ok"] is True
    route = runtime.invoke("workspace.route", {}, ws=ws)
    assert route["next"]
    with pytest.raises(XaError) as exc:
        runtime.invoke("nope", {})
    assert exc.value.code == "action.unknown"
