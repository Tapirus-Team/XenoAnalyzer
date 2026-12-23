"""Tern UI state reduction, native views, session loop and plain fallback."""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

import pytest
from conftest import pe_gnu_marker
from tern_sdk import Capabilities, View, wire

from xenoanalyzer.errors import XaError
from xenoanalyzer.ui import (
    HarnessUiApp,
    UiCallbacks,
    UiLaunchOptions,
    UiState,
    read_workspace_preview,
    render_view,
)
from xenoanalyzer.workspace import Workspace


def _event(kind: str, data: dict, seq: int = 1) -> dict:
    return {
        "seq": seq,
        "ts": f"2026-01-01T00:00:{seq:02d}+00:00",
        "kind": kind,
        "data": data,
    }


def _synthetic_state() -> UiState:
    state = UiState()
    state.manifest = {
        "sample": {
            "original_name": "synthetic.exe",
            "format": "PE",
            "arch": "x86-64",
            "sha256": "abc",
        },
        "stages": [],
    }
    events = [
        _event(
            "session.start",
            {
                "session_id": "sess-ui",
                "driver": "agent",
                "profile": "auto",
            },
            1,
        ),
        _event(
            "agent.role_start",
            {
                "role": "orchestrator",
                "agent_id": "orchestrator",
                "depth": 0,
                "model": "mock-model",
                "task": "lead the investigation",
            },
            2,
        ),
        _event(
            "agent.delegation_start",
            {
                "call_id": "d1",
                "from_agent": "orchestrator",
                "to_agent": "static#1",
                "specialist": "static",
                "task": "inspect decode path",
                "parallel_batch_size": 2,
            },
            3,
        ),
        _event(
            "agent.delegation_start",
            {
                "call_id": "d2",
                "from_agent": "orchestrator",
                "to_agent": "dynamic#2",
                "specialist": "dynamic",
                "task": "confirm runtime behavior",
                "parallel_batch_size": 2,
            },
            4,
        ),
        _event(
            "agent.role_start",
            {
                "role": "static",
                "agent_id": "static#1",
                "parent_id": "orchestrator",
                "depth": 1,
                "model": "mock-model",
                "task": "inspect decode path",
            },
            5,
        ),
        _event(
            "agent.role_start",
            {
                "role": "dynamic",
                "agent_id": "dynamic#2",
                "parent_id": "orchestrator",
                "depth": 1,
                "model": "mock-model",
                "task": "confirm runtime behavior",
            },
            6,
        ),
        _event(
            "agent.tool_call",
            {
                "role": "static",
                "agent_id": "static#1",
                "tool": "read_artifact",
                "call_id": "tc1",
                "args": {"path": "artifacts/evidence.json"},
            },
            7,
        ),
        _event(
            "agent.tool_result",
            {
                "role": "static",
                "agent_id": "static#1",
                "tool": "read_artifact",
                "call_id": "tc1",
                "ok": True,
                "spill": "artifacts/harness/sess-ui/spills/0001-read_artifact.json",
                "truncated": True,
            },
            8,
        ),
        _event(
            "agent.notebook_update",
            {
                "role": "static",
                "agent_id": "static#1",
                "action": "add_finding",
                "item_id": "F-1",
                "summary": "decoder compares magic at 0x401010",
                "data": {
                    "ok": True,
                    "finding": {
                        "id": "F-1",
                        "summary": "decoder compares magic at 0x401010",
                        "category": "OBSERVED",
                        "confidence": "high",
                        "created_by": "static",
                        "addresses": ["0x401010"],
                        "evidence": [
                            {"kind": "artifact", "ref": "artifacts/evidence.json"}
                        ],
                        "verification": {
                            "status": "unverified",
                            "checked_by": None,
                            "note": None,
                            "checked_evidence": [],
                        },
                    },
                },
            },
            9,
        ),
        _event(
            "agent.notebook_update",
            {
                "role": "verifier",
                "agent_id": "verifier",
                "action": "verify_finding",
                "item_id": "F-1",
                "summary": "artifact checked",
                "data": {
                    "ok": True,
                    "finding": {
                        "id": "F-1",
                        "summary": "decoder compares magic at 0x401010",
                        "category": "OBSERVED",
                        "confidence": "high",
                        "created_by": "static",
                        "addresses": ["0x401010"],
                        "evidence": [
                            {"kind": "artifact", "ref": "artifacts/evidence.json"}
                        ],
                        "verification": {
                            "status": "confirmed",
                            "checked_by": "verifier",
                            "note": "artifact checked",
                            "checked_evidence": [
                                {"kind": "artifact", "ref": "artifacts/evidence.json"}
                            ],
                        },
                    },
                },
            },
            10,
        ),
        _event(
            "agent.comm",
            {
                "id": "M-1",
                "from": "static#1",
                "to": "dynamic#2",
                "topic": "request",
                "body": "please verify the emulation path",
                "reply_to": None,
                "ts": "2026-01-01T00:00:11+00:00",
            },
            11,
        ),
        _event(
            "agent.comm",
            {
                "id": "M-2",
                "from": "dynamic#2",
                "to": "static#1",
                "topic": "reply",
                "body": "emulation confirms the branch",
                "reply_to": "M-1",
                "ts": "2026-01-01T00:00:12+00:00",
            },
            12,
        ),
        _event(
            "agent.delegation_end",
            {
                "call_id": "d1",
                "from_agent": "orchestrator",
                "to_agent": "static#1",
                "specialist": "static",
                "ok": True,
                "stop_reason": "completed",
                "debrief": "static debrief",
                "findings_added": ["F-1"],
                "stages_run": ["decompile:open"],
                "steps": 3,
                "tool_calls": 2,
                "input_tokens": 100,
                "output_tokens": 40,
            },
            13,
        ),
        _event(
            "agent.delegation_end",
            {
                "call_id": "d2",
                "from_agent": "orchestrator",
                "to_agent": "dynamic#2",
                "specialist": "dynamic",
                "ok": True,
                "stop_reason": "completed",
                "debrief": "dynamic debrief",
                "findings_added": [],
                "stages_run": ["emu:run"],
                "steps": 2,
                "tool_calls": 1,
                "input_tokens": 80,
                "output_tokens": 30,
            },
            14,
        ),
        _event(
            "agent.role_end",
            {
                "role": "static",
                "agent_id": "static#1",
                "parent_id": "orchestrator",
                "depth": 1,
                "stop_reason": "completed",
                "steps": 3,
                "tool_calls": 2,
                "input_tokens": 100,
                "output_tokens": 40,
                "context_chars": 1200,
                "context_limit": 180000,
            },
            15,
        ),
        _event(
            "agent.role_end",
            {
                "role": "dynamic",
                "agent_id": "dynamic#2",
                "parent_id": "orchestrator",
                "depth": 1,
                "stop_reason": "completed",
                "steps": 2,
                "tool_calls": 1,
                "input_tokens": 80,
                "output_tokens": 30,
                "context_chars": 900,
                "context_limit": 180000,
            },
            16,
        ),
        _event(
            "agent.approval_request",
            {
                "request_id": "decode-d1",
                "kind": "decode_bytes",
                "message": "allow decode?",
                "target": "inline",
                "role": "static",
                "agent_id": "static#1",
                "tool": "decode_bytes",
            },
            17,
        ),
        _event(
            "agent.role_end",
            {
                "role": "orchestrator",
                "agent_id": "orchestrator",
                "parent_id": None,
                "depth": 0,
                "stop_reason": "completed",
                "steps": 2,
                "tool_calls": 2,
                "input_tokens": 40,
                "output_tokens": 20,
                "context_chars": 800,
                "context_limit": 180000,
            },
            18,
        ),
        _event(
            "session.end",
            {
                "stopped_at": None,
                "note": None,
                "exit_code": 0,
                "failed": False,
                "extra": {"route": "native-x64", "playbook": "native"},
            },
            19,
        ),
    ]
    for item in events:
        state.apply_event(item)
    state.route = "native-x64"
    state.playbook = "native"
    state.analysis_text = "# Analysis\n\nMechanism -> evidence -> limits."
    state.report_text = "# Report\n\nEvidence table."
    state.artifacts = [
        "artifacts/evidence.json",
        "artifacts/harness/sess-ui/notebook.json",
        "reports/report.md",
    ]
    return state


def _find_nodes(view: dict, kind: str) -> list:
    built = View.build(view)
    return [tree for tree in built.nodes().values() if tree.kind == kind]


def test_ui_state_replays_sample_workspace_and_synthetic_events():
    sample_ws = Path("workspaces/pe-gnu-marker-85f846ad")
    assert sample_ws.is_dir()
    replayed = UiState().load_workspace_session(
        sample_ws, "ses-20261222-173131-f5190d"
    )
    assert replayed.session_id == "ses-20261222-173131-f5190d"
    assert replayed.route == "native-x64"
    assert replayed.playbook == "native"
    assert len(replayed.bootstrap_stages) >= 4
    assert replayed.analysis_text or replayed.report_text is not None

    state = _synthetic_state()
    ordered = state.ordered_agents()
    assert [agent.agent_id for agent in ordered[:3]] == [
        "orchestrator",
        "static#1",
        "dynamic#2",
    ]
    assert state.agents["static#1"].parent_id == "orchestrator"
    assert state.agents["static#1"].depth == 1
    assert state.agents["static#1"].status == "done"
    assert state.agents["static#1"].findings_added == ["F-1"]
    assert state.agents["static#1"].stages_run == ["decompile:open"]
    assert len(state.findings()) == 1
    assert state.findings()[0]["verification"]["status"] == "confirmed"
    assert state.verified_findings() == 1
    assert state.unverified_findings() == 0
    assert state.pending_approvals["decode-d1"]["kind"] == "decode_bytes"
    assert len(state.comms) == 5
    assert sum(1 for entry in state.comms if entry.kind == "delegation") == 2
    assert sum(1 for entry in state.comms if entry.kind == "peer") == 2
    assert sum(1 for entry in state.comms if entry.kind == "verifier") == 1
    assert any(entry.reply_to == "M-1" for entry in state.comms)
    assert state.tools["tc1"].status == "done"
    assert state.tools["tc1"].spill == "artifacts/harness/sess-ui/spills/0001-read_artifact.json"

    mermaid = state.build_topology_mermaid()
    assert mermaid.startswith("flowchart LR")
    for needle in [
        "classDef running",
        "classDef ok",
        "classDef failed",
        "classDef pending",
        "sample",
        "playbook",
        "orchestrator",
        "static#1",
        "dynamic#2",
        "Blind Verifier",
        "reports/analysis.md",
        "-.->|request|",
        "-.->|reply|",
    ]:
        assert needle in mermaid, f"missing {needle} in mermaid:\n{mermaid}"


def test_dynamic_specialist_appears_when_delegated_without_static_placeholders():
    state = UiState()
    state.manifest = {"sample": {"original_name": "synthetic.exe"}, "stages": []}
    state.apply_event(
        _event(
            "session.start",
            {"session_id": "sess-dyn", "driver": "agent", "profile": "auto"},
            1,
        )
    )
    state.apply_event(
        _event(
            "agent.role_start",
            {
                "role": "orchestrator",
                "agent_id": "orchestrator",
                "depth": 0,
                "task": "lead",
            },
            2,
        )
    )
    state.apply_event(
        _event(
            "agent.delegation_start",
            {
                "call_id": "d-dyn",
                "from_agent": "orchestrator",
                "to_agent": "dynamic#1",
                "specialist": "dynamic",
                "task": "confirm emulation path",
                "parallel_batch_size": 1,
            },
            3,
        )
    )
    assert "dynamic#1" in state.agents
    assert state.agents["dynamic#1"].role == "dynamic"
    assert state.agents["dynamic#1"].status == "running"

    mermaid = state.build_topology_mermaid()
    assert "dynamic#1" in mermaid
    assert "dynamic (dynamic#1)" in mermaid
    assert "Blind Verifier" not in mermaid
    assert "reports/analysis.md" not in mermaid

    callbacks = UiCallbacks(state)
    view = render_view(state, Capabilities(), callbacks)
    agent_nodes = _find_nodes(view, "agent")
    dynamic = next(node for node in agent_nodes if node.props.get("name") == "dynamic#1")
    assert dynamic.props.get("agent") == "dynamic"
    assert dynamic.props.get("task") == "confirm emulation path"

    state.apply_event(
        _event(
            "agent.notebook_update",
            {
                "role": "verifier",
                "agent_id": "verifier",
                "action": "verify_finding",
                "item_id": "F-1",
                "summary": "checked",
                "data": {},
            },
            4,
        )
    )
    assert "Blind Verifier" in state.build_topology_mermaid()


def test_render_view_builds_all_tabs_and_overlays():
    state = _synthetic_state()
    callbacks = UiCallbacks(state)
    caps = Capabilities()
    for tab in ("cockpit", "comms", "notebook", "reports", "workspaces", "workflow"):
        state.active_tab = tab
        view = render_view(state, caps, callbacks)
        built = View.build(view)
        assert built.main is not None
        assert built.dock is not None
        if tab == "cockpit":
            assert _find_nodes(view, "md")
            assert _find_nodes(view, "trace")
            assert _find_nodes(view, "agent")
            assert any("flowchart LR" in str(node.props.get("text", "")) for node in _find_nodes(view, "md"))
        elif tab == "comms":
            assert _find_nodes(view, "message")
            assert _find_nodes(view, "tool")
        elif tab == "notebook":
            assert _find_nodes(view, "table")
            assert _find_nodes(view, "card")
        elif tab == "reports":
            assert _find_nodes(view, "doc")
            assert _find_nodes(view, "tabs")
        elif tab == "workspaces":
            assert _find_nodes(view, "table")
            assert _find_nodes(view, "input")
        elif tab == "workflow":
            assert _find_nodes(view, "checklist")
            assert _find_nodes(view, "kv")
            assert any(
                "flowchart LR" in str(node.props.get("text", ""))
                for node in _find_nodes(view, "md")
            )

    ask_tools = [
        node
        for node in _find_nodes(
            render_view(state, caps, callbacks) | {"layer": None},
            "tool",
        )
        if node.props.get("status") == "ask"
    ]
    assert ask_tools
    assert ask_tools[0].props.get("confirm") == "scopes"

    state.active_tab = "reports"
    no_doc_caps = Capabilities(kinds=tuple(k for k in wire.KINDS if k != "doc"))
    fallback_view = render_view(state, no_doc_caps, callbacks)
    assert _find_nodes(fallback_view, "md")
    assert not _find_nodes(fallback_view, "doc")

    state.active_tab = "workflow"
    workflow_view = render_view(state, caps, callbacks)
    checklist = _find_nodes(workflow_view, "checklist")[0]
    phases = checklist.props.get("phases")
    assert [phase["id"] for phase in phases] == [
        "bootstrap",
        "crew",
        "evidence",
        "reporting",
    ]
    items = {
        item["id"]: item
        for phase in phases
        for item in phase.get("items", [])
    }
    assert items["route"]["status"] == "done"
    assert "triage" not in items
    assert items["agent-orchestrator"]["status"] == "done"
    assert items["specialist-dynamic#2"]["status"] == "done"
    assert items["specialist-dynamic#2"]["note"] == "confirm runtime behavior"
    assert items["findings"]["status"] == "done"
    assert items["verifier"]["status"] == "done"
    assert items["report"]["status"] == "done"

    no_checklist_caps = Capabilities(
        kinds=tuple(k for k in wire.KINDS if k != "checklist")
    )
    workflow_fallback = render_view(state, no_checklist_caps, callbacks)
    assert not _find_nodes(workflow_fallback, "checklist")
    trace = _find_nodes(workflow_fallback, "trace")
    assert trace
    assert any("dynamic specialist" in str(line.get("title", "")) for line in trace[0].props.get("lines", []))

    state.launch_wizard_open = True
    wizard_view = render_view(state, caps, callbacks)
    overlays = _find_nodes(wizard_view, "overlay")
    assert any(node.props.get("modal") is True for node in overlays)
    state.launch_wizard_open = False
    state.inspector = {
        "title": "artifacts/evidence.json",
        "content": '{"proof": true}',
        "kind": "json",
        "path": "artifacts/evidence.json",
    }
    inspector_view = render_view(state, caps, callbacks)
    assert any(
        node.props.get("side") == "right"
        for node in _find_nodes(inspector_view, "overlay")
    )
    assert _find_nodes(inspector_view, "json")

    state.apply_event(
        _event(
            "agent.approval_request",
            {
                "request_id": "needs-human",
                "kind": "needs_human",
                "message": "choose a route",
                "options": ["native", "vmp", "stop"],
            },
            20,
        )
    )
    questions_view = render_view(state, caps, callbacks)
    assert any(
        node.props.get("variant") == "inline"
        for node in _find_nodes(questions_view, "questions")
    )


def test_read_workspace_preview_rejects_escape(tmp_path):
    ws = tmp_path / "ws"
    (ws / "artifacts").mkdir(parents=True)
    (ws / "artifacts" / "evidence.json").write_text('{"ok": true}', encoding="utf-8")
    (tmp_path / "secret.txt").write_text("secret", encoding="utf-8")

    assert json.loads(read_workspace_preview(ws, "artifacts/evidence.json")) == {
        "ok": True
    }
    with pytest.raises(XaError) as exc:
        read_workspace_preview(ws, "../secret.txt")
    assert exc.value.code == "path.escape"
    with pytest.raises(XaError) as exc:
        read_workspace_preview(ws, str((ws / "artifacts" / "evidence.json").resolve()))
    assert exc.value.code == "path.escape"


def test_ui_wire_escapes_non_ascii_tsp_json():
    from tern_sdk import wire

    from xenoanalyzer.ui.app import _ensure_ascii_wire

    _ensure_ascii_wire()
    body = wire.Outgoing("f", {"text": "agents…"}).body()
    assert body == b'{"text":"agents\\u2026"}'
    assert wire.Outgoing("f", {"text": "中文"}).body() == b'{"text":"\\u4e2d\\u6587"}'


def test_mouse_mode_requests_native_edit_feature(monkeypatch, tmp_path):
    import tern_sdk

    captured = []

    def fake_connect(**kwargs):
        captured.append(kwargs)
        return None

    monkeypatch.setattr(tern_sdk, "connect", fake_connect)
    app = HarnessUiApp(UiLaunchOptions(mouse=True, workspaces_root=str(tmp_path)))
    monkeypatch.setattr(app, "_run_plain", lambda: 0)
    assert app.run() == 0
    assert captured[-1]["features"] == ("edit",)

    plain = HarnessUiApp(UiLaunchOptions(mouse=False, workspaces_root=str(tmp_path)))
    monkeypatch.setattr(plain, "_run_plain", lambda: 0)
    assert plain.run() == 0
    assert captured[-1]["features"] == ()


def test_mouse_focus_and_native_edit_update_cursor_and_text():
    state = _synthetic_state()
    state.mouse = True
    state.active = True
    callbacks = UiCallbacks(state)
    view = render_view(state, Capabilities(), callbacks)
    built = View.build(view)
    steer = next(
        tree
        for tree in built.nodes().values()
        if tree.kind == "input" and tree.props.get("key") == "steer-input"
    )
    assert "focus" in steer.handlers
    assert "edit" in steer.handlers
    assert "action:clear" in steer.handlers

    focus_event = wire.decode_event(
        {"ev": "focus", "sf": "s1", "id": steer.id}
    )
    steer.handlers["focus"](focus_event)
    assert state.focused_field == "steer"

    edit_event = wire.decode_event(
        {
            "ev": "edit",
            "sf": "s1",
            "id": steer.id,
            "from": 0,
            "to": 0,
            "text": "hello",
            "cursor": 5,
            "len": 0,
        }
    )
    steer.handlers["edit"](edit_event)
    assert state.steer_draft == "hello"
    assert state.field_cursor["steer"] == 5

    replace_event = wire.decode_event(
        {
            "ev": "edit",
            "sf": "s1",
            "id": steer.id,
            "from": 0,
            "to": 5,
            "text": "hi",
            "cursor": 2,
            "len": 5,
        }
    )
    steer.handlers["edit"](replace_event)
    assert state.steer_draft == "hi"
    assert state.field_cursor["steer"] == 2

    state.field_cursor["steer"] = 1
    state.insert_field_text("steer", "X")
    assert state.steer_draft == "hXi"
    assert state.field_cursor["steer"] == 2
    state.backspace_field("steer")
    assert state.steer_draft == "hi"
    assert state.field_cursor["steer"] == 1

    stale = wire.decode_event(
        {
            "ev": "edit",
            "sf": "s1",
            "id": steer.id,
            "from": 0,
            "to": 0,
            "text": "!",
            "cursor": 1,
            "len": 99,
        }
    )
    steer.handlers["edit"](stale)
    assert state.steer_draft == "hi"

    state.clear_field("steer")
    emoji_event = wire.decode_event(
        {
            "ev": "edit",
            "sf": "s1",
            "id": steer.id,
            "from": 0,
            "to": 0,
            "text": "😀a",
            "cursor": 3,
            "len": 0,
        }
    )
    steer.handlers["edit"](emoji_event)
    assert state.steer_draft == "😀a"
    assert state.field_cursor["steer"] == 3
    whole_emoji = wire.decode_event(
        {
            "ev": "edit",
            "sf": "s1",
            "id": steer.id,
            "from": 0,
            "to": 2,
            "text": "x",
            "cursor": 1,
            "len": 3,
        }
    )
    steer.handlers["edit"](whole_emoji)
    assert state.steer_draft == "xa"
    assert state.field_cursor["steer"] == 1

    rerendered = View.build(render_view(state, Capabilities(), callbacks))
    updated = next(
        tree
        for tree in rerendered.nodes().values()
        if tree.kind == "input" and tree.props.get("key") == "steer-input"
    )
    assert updated.props.get("text") == "xa"
    assert updated.props.get("cursor") == 1


def test_render_emits_focus_ops_for_focused_input():
    class FakeSurface:
        closed = False

        def __init__(self):
            self._nodes = {}
            self.focus_calls = []

        def render(self, view):
            self._nodes = View.build(view).nodes()

        def focus(self, node_id):
            self.focus_calls.append(node_id)

    state = _synthetic_state()
    state.active = True
    app = HarnessUiApp(UiLaunchOptions(workspaces_root=str(Path.cwd() / "workspaces")))
    app.state = state
    app._callbacks = UiCallbacks(state, on_render=app._mark_dirty, on_control=app._send_control)
    surface = FakeSurface()

    state.focus_field("steer")
    app._render(surface, force=True)
    assert surface.focus_calls
    assert surface.focus_calls[-1] is not None
    assert surface.focus_calls[-1].endswith("steer-input")

    state.focused_field = None
    app._render(surface, force=True)
    assert surface.focus_calls[-1] is None


def test_plain_fallback_outputs_readable_summary(tmp_path, capsys, monkeypatch):
    from xenoanalyzer.cli import main

    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    monkeypatch.delenv("TMUX", raising=False)
    monkeypatch.delenv("STY", raising=False)
    monkeypatch.delenv("ZELLIJ", raising=False)
    code = main(
        [
            "harness",
            "ui",
            "--ws",
            str(ws.root),
            "--workspaces-root",
            str(tmp_path / "workspaces"),
            "--no-tty",
        ]
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "XenoAnalyzer Harness" in out
    assert "Cockpit" in out or "Workspaces" in out
    assert "\x1b" not in out


def test_cli_harness_ui_forwards_options(monkeypatch):
    from xenoanalyzer import ui
    from xenoanalyzer.cli import main

    captured = {}

    def fake_run_ui(options):
        captured["options"] = options
        return 0

    monkeypatch.setattr(ui, "run_ui", fake_run_ui)
    code = main(
        [
            "harness",
            "ui",
            "--ws",
            "ws-dir",
            "--session-id",
            "ses-1",
            "--driver",
            "agent",
            "--goal",
            "inspect sample",
            "--profile",
            "native",
            "--model",
            "mock-model",
            "--provider",
            "openai",
            "--base-url",
            "http://localhost",
            "--reasoning-effort",
            "high",
            "--max-tokens-budget",
            "1000",
            "--max-tool-calls",
            "200",
            "--max-wall-sec",
            "3600",
            "--max-steps",
            "80",
            "--no-bootstrap",
            "--no-verify",
            "--allow-host-exec",
            "--allow-decode-script",
            "--no-tty",
            "--mouse",
            "--workspaces-root",
            "ws-root",
        ]
    )
    assert code == 0
    options = captured["options"]
    assert options.ws == "ws-dir"
    assert options.session_id == "ses-1"
    assert options.driver == "agent"
    assert options.goal == "inspect sample"
    assert options.profile == "native"
    assert options.model == "mock-model"
    assert options.provider == "openai"
    assert options.base_url == "http://localhost"
    assert options.reasoning_effort == "high"
    assert options.max_tokens_budget == 1000
    assert options.max_tool_calls == 200
    assert options.max_wall_sec == 3600
    assert options.max_steps == 80
    assert options.bootstrap is False
    assert options.verify_findings is False
    assert options.allow_host_exec is True
    assert options.allow_decode_script is True
    assert options.no_tty is True
    assert options.mouse is True
    assert options.workspaces_root == "ws-root"


class FakeRustDriver:
    name = "agent"
    profile = "auto"
    instances: list[FakeRustDriver] = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.control_queue = kwargs.get("control_queue")
        self.controls: list[dict] = []
        self.interactive = kwargs.get("interactive")
        self.approval_seen = threading.Event()
        self.steer_seen = threading.Event()
        FakeRustDriver.instances.append(self)

    def run_session(self, session):
        assert self.interactive is True
        assert self.control_queue is not None
        session.append_event(
            "agent.role_start",
            {
                "role": "orchestrator",
                "agent_id": "orchestrator",
                "depth": 0,
                "model": "mock-model",
                "task": "lead",
            },
        )
        session.append_event(
            "agent.tool_call",
            {
                "role": "orchestrator",
                "agent_id": "orchestrator",
                "tool": "decode_bytes",
                "call_id": "d1",
                "args": {"input_hex": "6869"},
            },
        )
        session.append_event(
            "agent.approval_request",
            {
                "request_id": "decode-d1",
                "kind": "decode_bytes",
                "message": "allow decode?",
                "target": "inline",
                "role": "orchestrator",
                "agent_id": "orchestrator",
                "tool": "decode_bytes",
            },
        )
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            try:
                payload = self.control_queue.get(timeout=0.1)
            except Exception:
                continue
            if payload is None:
                break
            self.controls.append(payload)
            if payload.get("type") == "control.approval":
                self.approval_seen.set()
                session.append_event(
                    "agent.approval_resolved",
                    {
                        "request_id": payload.get("request_id"),
                        "decision": payload.get("decision"),
                        "scope": payload.get("scope"),
                    },
                )
                session.append_event(
                    "agent.tool_result",
                    {
                        "role": "orchestrator",
                        "agent_id": "orchestrator",
                        "tool": "decode_bytes",
                        "call_id": "d1",
                        "ok": True,
                    },
                )
                break
        while time.monotonic() < deadline and not self.steer_seen.is_set():
            try:
                payload = self.control_queue.get(timeout=0.1)
            except Exception:
                continue
            if payload is None:
                break
            self.controls.append(payload)
            if payload.get("type") == "control.steer":
                self.steer_seen.set()
                session.append_event(
                    "agent.comm",
                    {
                        "id": "M-steer",
                        "from": "human",
                        "to": "orchestrator",
                        "topic": "steer",
                        "body": payload.get("text", ""),
                    },
                )
        session.append_event(
            "agent.role_end",
            {
                "role": "orchestrator",
                "agent_id": "orchestrator",
                "depth": 0,
                "stop_reason": "completed",
                "steps": 1,
                "tool_calls": 1,
                "input_tokens": 10,
                "output_tokens": 5,
            },
        )
        return {
            "stages_run": ["triage"],
            "stopped_at": None,
            "note": None,
            "failed": False,
            "analysis_report": None,
            "notebook": None,
            "extra": {"route": "native-x64"},
        }


def _tsp_reply(payload: dict) -> bytes:
    return (
        b"\x1b_tsp;r;"
        + json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        + b"\x1b\\"
    )


def _tsp_event(payload: dict) -> bytes:
    return (
        b"\x1b_tsp;e;"
        + json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        + b"\x1b\\"
    )


def test_tern_session_drives_approval_steer_and_clean_quit(tmp_path):
    import tern_sdk

    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    FakeRustDriver.instances.clear()
    app = HarnessUiApp(
        UiLaunchOptions(
            ws=str(ws.root),
            autorun=True,
            workspaces_root=str(tmp_path / "workspaces"),
        ),
        driver_factory=lambda **kwargs: FakeRustDriver(**kwargs),
    )
    in_r, in_w = os.pipe()
    out_r, out_w = os.pipe()
    hello = {
        "r": "hello",
        "v": 1,
        "term": "tern",
        "ver": "1.0.1",
        "kinds": list(wire.KINDS),
        "features": ["blobs", "styles", "dock", "flow", "font", "scroll"],
        "apc": 65536,
        "credits": 100,
        "cols": 140,
        "cell": {"w": 8, "h": 17},
        "dark": True,
        "reduceMotion": True,
        "hour12": False,
    }
    os.write(in_w, _tsp_reply(hello))
    output = bytearray()
    output_lock = threading.Lock()
    stop_reader = threading.Event()

    def reader() -> None:
        while not stop_reader.is_set():
            try:
                chunk = os.read(out_r, 65536)
            except OSError:
                break
            if not chunk:
                break
            with output_lock:
                output.extend(chunk)

    reader_thread = threading.Thread(target=reader, daemon=True)
    reader_thread.start()
    session = tern_sdk.start(in_r, out_w, app="xenoanalyzer-harness-test", version="test")
    assert session is not None
    results: list[int] = []
    errors: list[BaseException] = []

    def run_app() -> None:
        try:
            results.append(app.run_with_session(session))
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    app_thread = threading.Thread(target=run_app, daemon=True)
    app_thread.start()

    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if "decode-d1" in app.state.pending_approvals and app._surface is not None:
            if any(
                tree.kind == "tool" and tree.props.get("status") == "ask"
                for tree in app._surface._nodes.values()
            ):
                break
        if errors:
            raise errors[0]
        time.sleep(0.02)
    assert "decode-d1" in app.state.pending_approvals
    assert app._surface is not None
    surface_id = app._surface.id
    approval_nodes = [
        tree
        for tree in app._surface._nodes.values()
        if tree.kind == "tool" and tree.props.get("status") == "ask"
    ]
    assert approval_nodes

    os.write(in_w, b"\t")
    while time.monotonic() < deadline and app.state.active_tab != "comms":
        time.sleep(0.02)
    assert app.state.active_tab == "comms"

    approval_id = approval_nodes[0].id
    os.write(
        in_w,
        _tsp_event(
            {
                "ev": "action",
                "sf": surface_id,
                "id": approval_id,
                "act": "allow",
                "value": "session",
            }
        ),
    )
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if app.state.approval_resolutions.get("decode-d1"):
            break
        if errors:
            raise errors[0]
        time.sleep(0.02)
    assert app.state.approval_resolutions["decode-d1"]["decision"] == "allow"
    assert app.state.approval_resolutions["decode-d1"]["scope"] == "session"

    os.write(in_w, b"/")
    os.write(in_w, b"focus on config")
    os.write(in_w, b"\r")
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if app.session_result is not None and not app._thread_alive():
            break
        if errors:
            raise errors[0]
        time.sleep(0.02)
    assert app.session_result is not None
    assert app.session_result["exit_code"] == 0
    os.write(in_w, b"q")
    app_thread.join(timeout=10.0)
    assert not app_thread.is_alive()
    if errors:
        raise errors[0]
    assert results == [0]
    driver = FakeRustDriver.instances[-1]
    assert any(
        payload.get("type") == "control.approval"
        and payload.get("request_id") == "decode-d1"
        and payload.get("decision") == "allow"
        and payload.get("scope") == "session"
        for payload in driver.controls
    )
    assert any(
        payload.get("type") == "control.steer"
        and payload.get("text") == "focus on config"
        for payload in driver.controls
    )
    with output_lock:
        raw_output = bytes(output)
    stop_reader.set()
    try:
        os.close(in_w)
        os.close(out_w)
    except OSError:
        pass
    reader_thread.join(timeout=2.0)
    assert b"\x1b_tsp;o;" in raw_output
    assert b"\x1b_tsp;f;" in raw_output


def test_freehand_ui_budget_events_topology_and_workflow():
    state = UiState()
    state.manifest = {"sample": {"original_name": "synthetic.exe"}, "stages": []}
    state.active = True
    state.apply_event(
        _event(
            "session.start",
            {"session_id": "sess-freehand", "driver": "agent", "profile": "auto"},
            1,
        )
    )
    state.apply_event(
        _event(
            "agent.role_start",
            {
                "role": "freehand",
                "agent_id": "freehand",
                "depth": 0,
                "model": "mock-model",
                "task": "lead freehand investigation",
                "budget_mode": "soft_only",
                "max_steps": 40,
                "max_tool_calls": 120,
            },
            2,
        )
    )
    mermaid_before = state.build_topology_mermaid()
    assert "Playbook:" not in mermaid_before
    assert "sample --> freehand" in mermaid_before

    state.apply_event(
        _event(
            "agent.budget_notice",
            {
                "agent_id": "freehand",
                "role": "freehand",
                "budget_mode": "soft_only",
                "dimension": "tool_calls",
                "milestone": 1,
                "steps": 2,
                "max_steps": 40,
                "tool_calls": 1,
                "max_tool_calls": 1,
                "input_tokens": 10,
                "output_tokens": 5,
                "max_input_tokens": 240000,
                "max_output_tokens": 32000,
                "elapsed_sec": 3,
                "max_wall_sec": 600,
                "message": "tool_calls 1/1",
            },
            3,
        )
    )
    state.apply_event(
        _event(
            "agent.loop_guard",
            {
                "agent_id": "freehand",
                "role": "freehand",
                "tool": "read_artifact",
                "code": "artifact.missing",
                "count": 3,
                "action": "steer",
            },
            4,
        )
    )
    state.apply_event(
        _event(
            "agent.route_updated",
            {"route": "native-x64", "playbook": "native"},
            5,
        )
    )
    state.apply_event(
        _event(
            "agent.message",
            {
                "agent_id": "freehand",
                "role": "freehand",
                "step": 3,
                "text": "mechanism -> evidence -> limits",
                "has_tool_calls": False,
            },
            6,
        )
    )
    state.apply_event(
        _event(
            "session.end",
            {
                "stopped_at": None,
                "note": None,
                "exit_code": 0,
                "failed": False,
                "extra": {
                    "route": "native-x64",
                    "playbook": "native",
                    "final_response": "mechanism -> evidence -> limits",
                },
            },
            7,
        )
    )

    assert state.route == "native-x64"
    assert state.playbook == "native"
    assert state.final_summary == "mechanism -> evidence -> limits"
    agent = state.agents["freehand"]
    assert agent.budget_mode == "soft_only"
    assert agent.max_steps == 40
    assert agent.soft_notices == 1
    assert agent.last_budget_notice == "tool_calls 1/1"
    budget_comms = [entry for entry in state.comms if entry.kind == "budget"]
    assert any(entry.topic == "soft budget · tool_calls" for entry in budget_comms)
    assert any(entry.topic == "loop guard · steer" for entry in budget_comms)
    assert state.notice is not None and state.notice["tone"] == "warning"

    mermaid_after = state.build_topology_mermaid()
    assert "Playbook: native" in mermaid_after
    assert "playbook --> freehand" in mermaid_after

    state.active_tab = "workflow"
    view = render_view(state, Capabilities(), UiCallbacks(state))
    checklist = _find_nodes(view, "checklist")[0]
    phases = checklist.props["phases"]
    assert phases[0]["title"] == "1 · FreeHand Stages & Route"
    assert phases[1]["title"] == "2 · Main Model (freehand)"
    items = {
        item["id"]: item
        for phase in phases
        for item in phase.get("items", [])
    }
    assert items["route"]["note"] == "Freehand: the main model chooses stages and tools on demand."
    assert items["agent-freehand"]["text"] == "Main Model (freehand) · freehand"
    assert items["main-summary"]["status"] == "done"

    state.active_tab = "cockpit"
    cockpit = render_view(state, Capabilities(), UiCallbacks(state))
    stats = _find_nodes(cockpit, "stats")[0].props["items"]
    step_item = next(item for item in stats if item["label"] == "Steps · Tools")
    assert "1 soft notice(s)" in step_item["sub"]
    assert step_item["tone"] == "warning"


def test_quick_start_at_picker_selects_sample_and_starts(tmp_path):
    from types import SimpleNamespace

    from tern_sdk import Key

    from xenoanalyzer.ui.app import HarnessUiApp, UiLaunchOptions
    from xenoanalyzer.ui.state import quick_picker_entries

    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    (tmp_path / "notes.txt").write_text("notes", encoding="utf-8")
    (tmp_path / "folder").mkdir()

    state = UiState()
    state.quick_picker_dir = str(tmp_path)
    captured: list[dict] = []
    callbacks = UiCallbacks(state, on_start=lambda options: captured.append(dict(options)))
    state.focus_field("quick")
    state.insert_field_text("quick", "分析 ")
    state.insert_field_text("quick", "@")
    assert state.quick_picker_open is True
    assert state.focused_field == "quick-picker"
    assert state.quick_draft == "分析 "
    entries = quick_picker_entries(str(tmp_path), "")
    assert entries[0]["name"] == "sample.exe"

    idle_state = UiState()
    idle = View.build(render_view(idle_state, Capabilities(), UiCallbacks(idle_state)))
    idle_keys = {
        tree.props.get("key")
        for tree in idle.nodes().values()
        if tree.props.get("key")
    }
    assert "quick-input" in idle_keys
    assert "quick-sample" in idle_keys
    assert "quick-profile" in idle_keys
    assert "quick-start-card" not in idle_keys
    assert "quick-start" not in idle_keys
    assert "quick-advanced" not in idle_keys
    idle_input = next(
        tree
        for tree in idle.nodes().values()
        if tree.props.get("key") == "quick-input"
    )
    assert idle_input.kind == "editor"
    assert idle_input.props.get("maxLines") == 6
    assert idle_input.props.get("sendable") is True
    assert "send" in idle_input.handlers
    idle_profile = next(
        tree
        for tree in idle.nodes().values()
        if tree.props.get("key") == "quick-profile"
    )
    idle_profile.handlers["change"](SimpleNamespace(value="vmp"))
    assert idle_state.launch_wizard["profile"] == "vmp"

    view = render_view(state, Capabilities(), callbacks)
    built = View.build(view)
    by_key = {
        tree.props.get("key"): tree
        for tree in built.nodes().values()
        if tree.props.get("key")
    }
    assert by_key["quick-picker"].kind == "overlay"
    assert by_key["quick-picker-list"].kind == "list"
    by_key["quick-picker-list"].handlers["select"](
        SimpleNamespace(item="quick-pick-0")
    )
    assert state.launch_wizard["sample"] == str(sample.resolve())
    assert state.quick_picker_open is False
    assert state.focused_field == "quick"

    state.quick_draft = "分析样本机制"
    callbacks.start_quick()
    assert captured and captured[-1]["sample"] == str(sample.resolve())
    assert captured[-1]["goal"] == "分析样本机制"

    app = HarnessUiApp(UiLaunchOptions(workspaces_root=str(tmp_path)))
    app.state.focus_field("quick")
    app._handle_input(Key(name="@", text="@"))
    assert app.state.quick_picker_open is True
    app._handle_input(Key(name="escape"))
    assert app.state.quick_picker_open is False
    assert app.state.focused_field == "quick"

    typed = quick_picker_entries(str(tmp_path), str(sample))
    assert [entry["path"] for entry in typed] == [str(sample.resolve())]
    app.state.open_quick_picker(str(sample))
    app._handle_input(Key(name="enter"))
    assert app.state.launch_wizard["sample"] == str(sample.resolve())
    assert app.state.quick_picker_open is False

    app.state.focus_field("quick")
    app.state.set_field_value("quick", "第一行")
    app._handle_input(Key(name="enter", shift=True))
    assert app.state.quick_draft == "第一行\n"
    app.state.set_field_value("quick", "分析样本")
    app._handle_input(Key(name="enter"))
    assert len(captured) == 1


def test_launch_wizard_mode_switches_link_defaults():
    from types import SimpleNamespace

    state = UiState()
    state.launch_wizard_open = True
    callbacks = UiCallbacks(state)
    view = render_view(state, Capabilities(), callbacks)
    built = View.build(view)

    def find_node(nodes, kind, key):
        return next(
            tree
            for tree in nodes.values()
            if tree.kind == kind and tree.props.get("key") == key
        )

    mode = find_node(built.nodes(), "select", "launch-mode")
    assert mode.props["value"] == "freehand"
    assert state.launch_wizard["bootstrap"] is False
    assert state.launch_wizard["verify_findings"] is False
    assert state.launch_wizard["auto_compact"] is False
    assert state.launch_wizard["hard_budget"] is False

    mode.handlers["change"](SimpleNamespace(value="crew"))
    assert state.launch_wizard["mode"] == "crew"
    assert state.launch_wizard["bootstrap"] is True
    assert state.launch_wizard["verify_findings"] is True
    assert state.launch_wizard["auto_compact"] is True

    rebuilt = View.build(render_view(state, Capabilities(), callbacks))
    sw = {
        tree.props.get("key"): tree
        for tree in rebuilt.nodes().values()
        if tree.kind == "switch"
    }
    assert sw["launch-bootstrap"].props["on"] is True
    assert sw["launch-verify"].props["on"] is True
    assert sw["launch-auto-compact"].props["on"] is True
    assert sw["launch-hard-budget"].props["on"] is False
    sw["launch-hard-budget"].handlers["change"](SimpleNamespace(value=True))
    assert state.launch_wizard["hard_budget"] is True

    mode_again = find_node(rebuilt.nodes(), "select", "launch-mode")
    mode_again.handlers["change"](SimpleNamespace(value="freehand"))
    assert state.launch_wizard["mode"] == "freehand"
    assert state.launch_wizard["bootstrap"] is False
    assert state.launch_wizard["verify_findings"] is False
    assert state.launch_wizard["auto_compact"] is False


def test_cli_harness_ui_forwards_freehand_budget_flags(monkeypatch):
    from xenoanalyzer import ui
    from xenoanalyzer.cli import main

    captured = {}

    def fake_run_ui(options):
        captured["options"] = options
        return 0

    monkeypatch.setattr(ui, "run_ui", fake_run_ui)
    assert main(["harness", "ui", "--ws", "ws-dir", "--no-tty"]) == 0
    options = captured["options"]
    assert options.mode == "freehand"
    assert options.bootstrap is None
    assert options.verify_findings is None
    assert options.hard_budget is False
    assert options.auto_compact is None

    assert (
        main(
            [
                "harness",
                "ui",
                "--ws",
                "ws-dir",
                "--mode",
                "crew",
                "--bootstrap",
                "--verify-findings",
                "--hard-budget",
                "--auto-compact",
                "--no-tty",
            ]
        )
        == 0
    )
    options = captured["options"]
    assert options.mode == "crew"
    assert options.bootstrap is True
    assert options.verify_findings is True
    assert options.hard_budget is True
    assert options.auto_compact is True


def test_ui_app_resolves_mode_defaults_and_prepares_session(tmp_path):
    from xenoanalyzer.ui.app import HarnessUiApp, UiLaunchOptions

    app = HarnessUiApp(UiLaunchOptions(workspaces_root=str(tmp_path)))
    lw = app.state.launch_wizard
    assert lw["mode"] == "freehand"
    assert lw["bootstrap"] is False
    assert lw["verify_findings"] is False
    assert lw["hard_budget"] is False
    assert lw["auto_compact"] is False
    assert app.state.mode == "freehand"

    crew_app = HarnessUiApp(
        UiLaunchOptions(workspaces_root=str(tmp_path), mode="crew")
    )
    crew_lw = crew_app.state.launch_wizard
    assert crew_lw["mode"] == "crew"
    assert crew_lw["bootstrap"] is True
    assert crew_lw["verify_findings"] is True
    assert crew_lw["auto_compact"] is True

    captured = {}

    def factory(**kwargs):
        captured.update(kwargs)

        class _Driver:
            name = "agent"

        return _Driver()

    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    app = HarnessUiApp(
        UiLaunchOptions(
            ws=str(ws.root),
            workspaces_root=str(tmp_path),
            hard_budget=True,
            auto_compact=False,
        ),
        driver_factory=factory,
    )
    opts = dict(app.state.launch_wizard)
    opts.update(
        {
            "mode": "freehand",
            "bootstrap": False,
            "verify_findings": False,
            "hard_budget": True,
            "auto_compact": False,
        }
    )
    rt = None
    try:
        _, rt, _, _, _ = app._prepare_session(opts, interactive=False)
        assert captured["mode"] == "freehand"
        assert captured["bootstrap"] is False
        assert captured["verify_findings"] is False
        assert captured["hard_budget"] is True
        assert captured["auto_compact"] is False
    finally:
        if rt is not None:
            rt.close()

    captured_resume = {}

    def resume_factory(**kwargs):
        captured_resume.update(kwargs)

        class _Driver:
            name = "agent"

        return _Driver()

    turns = tmp_path / "ui-turns.json"
    turns.write_text('[{"role":"user","content":"prior"}]', encoding="utf-8")
    resume_app = HarnessUiApp(
        UiLaunchOptions(
            ws=str(ws.root),
            workspaces_root=str(tmp_path),
            session_id="sess-resume",
            resume=True,
            messages=str(turns),
        ),
        driver_factory=resume_factory,
    )
    rt2 = None
    try:
        _, rt2, _, _, sid = resume_app._prepare_session(
            dict(resume_app.state.launch_wizard), interactive=False
        )
        assert sid == "sess-resume"
        assert captured_resume["resume"] is True
        assert captured_resume["messages"] == str(turns)
    finally:
        if rt2 is not None:
            rt2.close()


def test_workspaces_tab_replay_resume_run_new_and_preview(tmp_path):
    from types import SimpleNamespace

    ws = Workspace.create(pe_gnu_marker(), tmp_path / "workspaces")
    sdir = ws.root / "artifacts" / "harness" / "sess-recent"
    sdir.mkdir(parents=True, exist_ok=True)
    (sdir / "summary.json").write_text(
        json.dumps(
            {
                "session_id": "sess-recent",
                "driver": "agent",
                "stopped_at": None,
                "failed": False,
                "extra": {"findings": 0},
            }
        ),
        encoding="utf-8",
    )
    (sdir / "conversation.full.jsonl").write_text(
        "\n".join(
            [
                json.dumps({"User": "hello preview"}),
                json.dumps({"Assistant": {"content": "second preview", "tool_calls": []}}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    ws.set_harness_meta(last_session="sess-recent")

    state = UiState(workspaces_root=tmp_path / "workspaces")
    state.scan_workspaces()
    state.active_tab = "workspaces"
    state.selected_workspace = str(ws.root)
    state.selected_session = "sess-recent"
    calls = []
    callbacks = UiCallbacks(
        state,
        on_replay=lambda root, sid: calls.append(("replay", root, sid)),
        on_resume_workspace=lambda root, sid: calls.append(("resume", root, sid)),
        on_run_workspace=lambda root: calls.append(("run", root)),
    )
    view = render_view(state, Capabilities(), callbacks)
    built = View.build(view)
    by_key = {
        tree.props.get("key"): tree
        for tree in built.nodes().values()
        if tree.props.get("key")
    }
    assert by_key["workspace-actions"].kind == "row"
    assert by_key["ws-replay"].kind == "button"
    assert by_key["ws-resume"].kind == "button"
    assert by_key["ws-run-new"].kind == "button"
    assert by_key["ws-replay"].props.get("disabled") is False
    assert by_key["ws-resume"].props.get("disabled") is False
    assert by_key["session-preview"].kind == "col"
    assert any(
        "hello preview" in str(tree.props) for tree in built.nodes().values()
    )

    by_key["ws-replay"].handlers["action:click"](SimpleNamespace())
    by_key["ws-resume"].handlers["action:click"](SimpleNamespace())
    by_key["ws-run-new"].handlers["action:click"](SimpleNamespace())
    assert calls == [
        ("replay", ws.root, "sess-recent"),
        ("resume", ws.root, "sess-recent"),
        ("run", ws.root),
    ]

    from xenoanalyzer.ui.state import WorkspaceRow

    empty_ws = Workspace.create(pe_gnu_marker(), tmp_path / "workspaces-empty")
    empty_state = UiState()
    empty_state.workspaces = [
        WorkspaceRow(
            root=empty_ws.root,
            name=empty_ws.root.name,
            sample="sample.exe",
            format="PE",
            arch="x86-64",
            route=None,
            stage_count=0,
            last_session=None,
            session_status=None,
            findings_count=0,
            updated_at=0.0,
        )
    ]
    empty_state.selected_workspace = str(empty_ws.root)
    empty_state.selected_session = None
    empty_state.active_tab = "workspaces"
    empty_view = render_view(empty_state, Capabilities(), UiCallbacks(empty_state))
    empty_nodes = {
        tree.props.get("key"): tree
        for tree in View.build(empty_view).nodes().values()
        if tree.props.get("key")
    }
    assert empty_nodes["ws-replay"].props.get("disabled") is True
    assert empty_nodes["ws-resume"].props.get("disabled") is True
    assert "session-preview" not in empty_nodes

    app = HarnessUiApp(UiLaunchOptions(workspaces_root=str(tmp_path)))
    app.resume_workspace(ws.root, "sess-recent")
    assert app.state.launch_wizard_open is True
    assert app.state.launch_wizard["workspace"] == str(ws.root)
    assert app.state.launch_wizard["sample"] == ""
    assert app.state.launch_wizard["resume"] is True
    assert app.state.launch_wizard["session_id"] == "sess-recent"
    app.replay_session(ws.root, "sess-recent")
    assert app.state.active_tab == "overview"
    assert app.state.session_id == "sess-recent"


def test_launch_wizard_resume_session_messages_and_prepare_precedence(tmp_path):
    from types import SimpleNamespace

    from xenoanalyzer.ui.app import HarnessUiApp, UiLaunchOptions

    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    sdir = ws.root / "artifacts" / "harness" / "sess-ui"
    sdir.mkdir(parents=True, exist_ok=True)
    (sdir / "summary.json").write_text(
        json.dumps(
            {
                "session_id": "sess-ui",
                "driver": "agent",
                "stopped_at": None,
                "failed": False,
            }
        ),
        encoding="utf-8",
    )
    state = UiState()
    state.launch_wizard_open = True
    state.launch_wizard["workspace"] = str(ws.root)
    state.launch_wizard["session_id"] = "sess-ui"
    state.launch_wizard["resume"] = False
    state.launch_wizard["messages"] = ""
    callbacks = UiCallbacks(state)
    view = render_view(state, Capabilities(), callbacks)
    built = View.build(view)
    by_key = {
        tree.props.get("key"): tree
        for tree in built.nodes().values()
        if tree.props.get("key")
    }
    resume = by_key["launch-resume"]
    assert resume.kind == "switch"
    assert resume.props.get("on") is False
    resume.handlers["change"](SimpleNamespace(value=True))
    assert state.launch_wizard["resume"] is True

    session_select = by_key["launch-session-id"]
    assert session_select.kind == "select"
    assert session_select.props.get("value") == "sess-ui"
    option_values = [opt["value"] for opt in session_select.props["options"]]
    assert "" in option_values
    assert "sess-ui" in option_values
    session_select.handlers["change"](SimpleNamespace(value=""))
    assert state.launch_wizard["session_id"] == ""

    messages_input = by_key["launch-messages-input"]
    assert messages_input.kind == "input"
    payload = '[{"role":"user","content":"hi"}]'
    messages_input.handlers["edit"](
        SimpleNamespace(len=0, from_=0, to=0, text=payload, cursor=None)
    )
    assert state.launch_wizard["messages"] == payload

    ws.set_harness_meta(last_session="last-sid")
    captured = {}

    def factory(**kwargs):
        captured.clear()
        captured.update(kwargs)

        class _Driver:
            name = "agent"

        return _Driver()

    turns = tmp_path / "turns.json"
    turns.write_text('[{"role":"user","content":"prior"}]', encoding="utf-8")
    app = HarnessUiApp(
        UiLaunchOptions(
            ws=str(ws.root),
            workspaces_root=str(tmp_path),
            session_id="opt-sid",
            resume=True,
            messages=str(turns),
        ),
        driver_factory=factory,
    )
    assert app.state.launch_wizard["resume"] is True
    assert app.state.launch_wizard["session_id"] == "opt-sid"
    assert app.state.launch_wizard["messages"] == str(turns)

    rt = None
    try:
        _, rt, _, _, sid = app._prepare_session(
            {
                "workspace": str(ws.root),
                "session_id": "explicit-sid",
                "resume": True,
                "messages": "",
            },
            interactive=False,
        )
        assert sid == "explicit-sid"
        assert captured["resume"] is True
        assert captured["messages"] == str(turns)
    finally:
        if rt is not None:
            rt.close()

    rt = None
    try:
        _, rt, _, _, sid = app._prepare_session(
            {
                "workspace": str(ws.root),
                "session_id": "",
                "resume": True,
                "messages": "",
            },
            interactive=False,
        )
        assert sid == "opt-sid"
    finally:
        if rt is not None:
            rt.close()

    app2 = HarnessUiApp(
        UiLaunchOptions(
            ws=str(ws.root),
            workspaces_root=str(tmp_path),
            resume=True,
        ),
        driver_factory=factory,
    )
    rt = None
    try:
        _, rt, _, _, sid = app2._prepare_session(
            {
                "workspace": str(ws.root),
                "session_id": "",
                "resume": True,
                "messages": "",
            },
            interactive=False,
        )
        assert sid == "last-sid"
        assert captured["messages"] is None
    finally:
        if rt is not None:
            rt.close()

    ws_no_session = Workspace.create(pe_gnu_marker(), tmp_path / "ws2")
    app3 = HarnessUiApp(
        UiLaunchOptions(
            ws=str(ws_no_session.root),
            workspaces_root=str(tmp_path),
            resume=True,
        ),
        driver_factory=factory,
    )
    with pytest.raises(XaError) as excinfo:
        app3._prepare_session(
            {"workspace": str(ws_no_session.root), "resume": True},
            interactive=False,
        )
    assert excinfo.value.code == "bad-param"
