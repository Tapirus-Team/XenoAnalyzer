from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tern_sdk import Capabilities, ui

from ..errors import XaError
from .state import (
    _SPECIALIST_ROLES,
    AgentInfo,
    CommEntry,
    ToolInfo,
    UiState,
    WorkspaceRow,
    list_sessions,
    load_session_preview,
    quick_picker_entries,
    read_workspace_preview,
)

_TAB_IDS = ("cockpit", "comms", "notebook", "reports", "workspaces", "workflow")
_AGENT_STATUS = {
    "pending": "pending",
    "running": "running",
    "done": "done",
    "failed": "failed",
    "aborted": "aborted",
    "idle": "idle",
    "parked": "parked",
}
_TOOL_STATUS = {
    "pending": "pending",
    "running": "running",
    "done": "done",
    "error": "error",
    "cancelled": "cancelled",
    "ask": "ask",
}
_TRACE_STATUS = {
    "pending": "pending",
    "running": "running",
    "done": "done",
    "error": "error",
    "ok": "done",
    "failed": "error",
    "failed: error": "error",
}
_STATUS_TONE = {
    "confirmed": "success",
    "downgraded": "warning",
    "rejected": "error",
    "unverified": "pending",
}
_CATEGORY_TONE = {
    "OBSERVED": "success",
    "DERIVED": "info",
    "INFERRED": "warning",
    "UNKNOWN": "muted",
}
_CONF_TONE = {"high": "success", "medium": "warning", "low": "muted"}


def _fmt_duration(ms: float | None) -> str:
    if ms is None:
        return "-"
    value = max(float(ms), 0.0)
    if value < 1000:
        return f"{int(value)}ms"
    seconds = value / 1000.0
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes = int(seconds // 60)
    rest = int(seconds % 60)
    return f"{minutes}m {rest}s"


def _fmt_tokens(value: int) -> str:
    if value >= 1_000_000:
        return f"{value / 1_000_000:.1f}M"
    if value >= 1000:
        return f"{value / 1000:.1f}k"
    return str(value)


def _short_time(ts: str | None) -> str | None:
    if not ts:
        return None
    text = str(ts)
    if "T" in text:
        piece = text.split("T", 1)[1]
        return piece[:5]
    return text[:5]


def _elapsed_ms(agent: AgentInfo) -> float | None:
    if agent.took_ms is not None:
        return agent.took_ms
    if agent.started_at is not None:
        end = agent.ended_at or time.time()
        return max((end - agent.started_at) * 1000.0, 0.0)
    return None


def _file_uri(ws_root: Path | None, rel_path: str | None) -> str | None:
    if ws_root is None or not rel_path:
        return None
    try:
        path = (ws_root / rel_path).resolve()
        return path.as_uri()
    except (OSError, ValueError):
        return None


def _status_trace(status: str | None) -> str:
    return _TRACE_STATUS.get(str(status or "pending"), "pending")


def _tool_target(tool: ToolInfo) -> tuple[str, str]:
    args = tool.args or {}
    for key in ("path", "input_path", "stage", "domain", "op", "to", "command"):
        value = args.get(key)
        if isinstance(value, str) and value:
            if key in ("path", "input_path"):
                return value, "path"
            if key == "command":
                return value, "command"
            if key == "to":
                return value, "text"
            return value, "text"
    for value in args.values():
        if isinstance(value, str) and value:
            return value, "text"
    return tool.tool, "text"


def _tool_summary(tool: ToolInfo) -> dict[str, Any]:
    if tool.result is not None:
        return dict(tool.result)
    return {
        "ok": tool.ok if tool.ok is not None else tool.status != "error",
        "code": tool.code,
        "spill": tool.spill,
        "truncated": tool.truncated,
    }


@dataclass
class UiCallbacks:
    state: UiState
    on_render: Callable[[], None] | None = None
    on_control: Callable[[dict[str, Any]], None] | None = None
    on_refresh: Callable[[], None] | None = None
    on_start: Callable[[dict[str, Any]], None] | None = None
    on_replay: Callable[[Path, str | None], None] | None = None
    on_resume_workspace: Callable[[Path, str | None], None] | None = None
    on_run_workspace: Callable[[Path], None] | None = None
    on_comment: Callable[[str | None, str], None] | None = None
    on_quit: Callable[[], None] | None = None
    comment_seq: int = field(default=0)

    def changed(self) -> None:
        if self.on_render is not None:
            self.on_render()

    def send_control(self, payload: dict[str, Any]) -> None:
        if self.on_control is not None:
            self.on_control(payload)

    def refresh(self) -> None:
        if self.on_refresh is not None:
            self.on_refresh()
        else:
            self.state.refresh_outputs()
            self.state.scan_workspaces()
        self.changed()

    def open_wizard(self) -> None:
        self.state.launch_wizard_open = True
        self.state.quick_picker_open = False
        self.state.focus_field("launch-sample")
        self.changed()

    def close_wizard(self) -> None:
        self.state.launch_wizard_open = False
        self.state.focused_field = None
        self.changed()

    def focus_quick_start(self) -> None:
        if self.state.active:
            self.state.notice = {
                "text": "A session is running",
                "sub": "Stop it before starting a new analysis.",
                "tone": "warning",
            }
            self.changed()
            return
        self.state.launch_wizard_open = False
        self.state.quick_picker_open = False
        self.state.focus_field("quick")
        self.changed()

    def open_quick_picker(self, query: str = "") -> None:
        self.state.open_quick_picker(query)
        self.changed()

    def close_quick_picker(self) -> None:
        self.state.quick_picker_open = False
        self.state.quick_picker_query = ""
        self.state.quick_picker_selected = 0
        self.state.focus_field("quick")
        self.changed()

    def clear_quick_picker(self) -> None:
        self.state.set_field_value("quick-picker", "", cursor=0)
        self.changed()

    def move_quick_picker(self, delta: int) -> None:
        entries = quick_picker_entries(
            self.state.quick_picker_dir, self.state.quick_picker_query
        )
        if not entries:
            return
        self.state.quick_picker_selected = (
            self.state.quick_picker_selected + delta
        ) % len(entries)
        self.changed()

    def choose_quick_entry(self, entry: dict[str, Any]) -> None:
        path = str(entry.get("path") or "")
        if not path:
            return
        if entry.get("is_dir"):
            self.state.quick_picker_dir = path
            self.state.quick_picker_query = ""
            self.state.quick_picker_selected = 0
            self.state.focus_field("quick-picker")
            self.changed()
            return
        self.state.launch_wizard["sample"] = path
        self.state.quick_picker_dir = str(Path(path).parent)
        self.state.quick_picker_open = False
        self.state.quick_picker_query = ""
        self.state.quick_picker_selected = 0
        self.state.focus_field("quick")
        self.changed()

    def activate_quick_picker(self) -> None:
        entries = quick_picker_entries(
            self.state.quick_picker_dir, self.state.quick_picker_query
        )
        if not entries:
            return
        index = max(0, min(self.state.quick_picker_selected, len(entries) - 1))
        self.choose_quick_entry(entries[index])

    def remove_quick_sample(self) -> None:
        self.state.launch_wizard["sample"] = ""
        self.state.focus_field("quick")
        self.changed()

    def clear_quick(self) -> None:
        self.state.set_field_value("quick", "", cursor=0)
        self.changed()

    def start_quick(self) -> None:
        if self.state.active:
            self.focus_quick_start()
            return
        goal = self.state.quick_draft.strip()
        sample = str(self.state.launch_wizard.get("sample") or "").strip()
        if not sample and goal:
            first, _, rest = goal.partition(" ")
            candidate = Path(first).expanduser()
            if candidate.is_file():
                sample = str(candidate.resolve())
                goal = rest.strip()
        if not sample:
            self.state.notice = {
                "text": "Choose a sample first",
                "sub": "Type @ in the input to pick a file, or use Advanced.",
                "tone": "warning",
            }
            self.changed()
            return
        sample_path = Path(sample).expanduser()
        if not sample_path.is_file():
            self.state.notice = {
                "text": "Sample file not found",
                "sub": sample,
                "tone": "error",
            }
            self.changed()
            return
        options = dict(self.state.launch_wizard)
        options["sample"] = str(sample_path.resolve())
        options["goal"] = goal or "分析样本的实现机制、安全风险与检测特征"
        self.start_harness(options)
        self.state.quick_draft = ""
        self.changed()

    def start_harness(self, options: dict[str, Any]) -> None:
        self.state.launch_wizard = dict(options)
        self.state.launch_wizard_open = False
        self.state.focused_field = None
        if self.on_start is not None:
            self.on_start(dict(options))
        self.changed()

    def select_agent(self, agent_id: str) -> None:
        self.state.selected_agent = agent_id
        self.changed()

    def focus_field(self, field: str, event: Any = None) -> None:
        cursor = getattr(event, "cursor", None) if event is not None else None
        self.state.focus_field(field, cursor if isinstance(cursor, int) else None)
        self.changed()

    def edit_field(self, field: str, event: Any) -> None:
        if self.state.apply_field_edit(field, event):
            self.changed()

    def start_steer(self, agent_id: str) -> None:
        self.state.steer_target = agent_id
        self.state.focus_field("steer")
        self.changed()

    def send_steer(self, target: str | None, text: str) -> None:
        cleaned = text.strip()
        if not cleaned:
            return
        payload: dict[str, Any] = {"type": "control.steer", "text": cleaned}
        if target:
            payload["target_role"] = target
        self.send_control(payload)
        self.state.clear_field("steer")
        if self.state.focused_field == "steer":
            self.state.focused_field = None
        self.changed()

    def toggle_pause(self) -> None:
        if self.state.paused:
            self.state.paused = False
            self.send_control({"type": "control.resume"})
        else:
            self.state.paused = True
            self.send_control({"type": "control.pause"})
        self.changed()

    def cancel(self) -> None:
        self.state.paused = False
        self.send_control({"type": "control.cancel", "reason": "user"})
        self.changed()

    def answer_approval(
        self,
        request_id: str,
        decision: str,
        scope: str | None = None,
        choice: str | None = None,
    ) -> None:
        payload: dict[str, Any] = {
            "type": "control.approval",
            "request_id": request_id,
            "decision": decision,
        }
        if scope:
            payload["scope"] = scope
        if choice:
            payload["choice"] = choice
        self.state.pending_approvals.pop(request_id, None)
        self.state.approval_resolutions[request_id] = {
            "request_id": request_id,
            "decision": decision,
            "scope": scope,
            "choice": choice,
        }
        self.send_control(payload)
        self.changed()

    def inspect_text(
        self,
        title: str,
        content: str,
        *,
        kind: str = "code",
        lang: str | None = None,
        path: str | None = None,
    ) -> None:
        self.state.inspector = {
            "title": title,
            "content": content,
            "kind": kind,
            "lang": lang,
            "path": path,
        }
        self.changed()

    def inspect_file(self, rel_path: str) -> None:
        ws = self.state.ws_root
        if ws is None:
            return
        try:
            text = read_workspace_preview(ws, rel_path)
        except XaError as exc:
            self.state.notice = {"text": f"Cannot preview {rel_path}", "sub": exc.message, "tone": "error"}
            self.changed()
            return
        kind = "json" if rel_path.lower().endswith(".json") else (
            "markdown" if rel_path.lower().endswith((".md", ".markdown")) else "code"
        )
        self.inspect_text(rel_path, text, kind=kind, path=rel_path)

    def inspect_tool(self, tool: ToolInfo) -> None:
        if tool.spill:
            self.inspect_file(tool.spill)
            return
        self.inspect_text(
            f"{tool.tool} · {tool.call_id}",
            json.dumps(_tool_summary(tool), ensure_ascii=False, indent=2),
            kind="json",
        )

    def close_inspector(self) -> None:
        self.state.inspector = None
        self.changed()

    def replay_session(self, ws_root: Path, session_id: str | None) -> None:
        if self.on_replay is not None:
            self.on_replay(ws_root, session_id)
        else:
            self.state.load_workspace_session(ws_root, session_id)
        self.state.selected_workspace = str(ws_root)
        self.state.selected_session = session_id
        self.changed()

    def run_workspace(self, ws_root: Path) -> None:
        if self.on_run_workspace is not None:
            self.on_run_workspace(ws_root)
        else:
            self.state.launch_wizard = dict(self.state.launch_wizard)
            self.state.launch_wizard["workspace"] = str(ws_root)
            self.open_wizard()

    def resume_workspace(self, ws_root: Path, session_id: str | None = None) -> None:
        if self.on_resume_workspace is not None:
            self.on_resume_workspace(ws_root, session_id)
        else:
            self.state.launch_wizard = dict(self.state.launch_wizard)
            self.state.launch_wizard["workspace"] = str(ws_root)
            self.state.launch_wizard["sample"] = ""
            self.state.launch_wizard["resume"] = True
            self.state.launch_wizard["session_id"] = str(session_id or "")
            self.state.launch_wizard_open = True
            self.state.focused_field = None
        self.changed()

    def save_report_comment(
        self,
        quote: str,
        at: float | None,
        note: str,
        comment_id: str | None = None,
    ) -> None:
        if comment_id:
            for item in self.state.report_comments:
                if item.get("id") == comment_id:
                    item["note"] = note
                    break
        else:
            self.comment_seq += 1
            self.state.report_comments.append(
                {
                    "id": f"c{self.comment_seq}",
                    "quote": quote,
                    "at": int(at) if isinstance(at, (int, float)) else 0,
                    "note": note,
                }
            )
        if self.on_comment is not None:
            self.on_comment(note, comment_id or "new")
        self.changed()

    def remove_report_comment(self, comment_id: str) -> None:
        self.state.report_comments = [
            item for item in self.state.report_comments if item.get("id") != comment_id
        ]
        self.changed()

    def quit(self) -> None:
        if self.on_quit is not None:
            self.on_quit()
        else:
            raise SystemExit(0)


def _on_select_tab(callbacks: UiCallbacks):
    def handler(event: Any) -> None:
        item = getattr(event, "item", None)
        if isinstance(item, str) and item in _TAB_IDS:
            callbacks.state.active_tab = item
            callbacks.changed()

    return handler


def _build_head(state: UiState, callbacks: UiCallbacks) -> Any:
    ws_name = state.ws_root.name if state.ws_root else "no workspace"
    meta_parts = [
        ws_name,
        f"route {state.route or 'unknown'}",
        f"playbook {state.playbook or 'unknown'}",
        state.session_id or "no session",
    ]
    status = state.current_phase()
    if state.failed:
        status_tone = "error"
        status_label = "failed"
    elif state.active and state.paused:
        status_tone = "warning"
        status_label = "paused"
    elif state.active:
        status_tone = "accent"
        status_label = status
    elif state.stopped_at:
        status_tone = "warning"
        status_label = str(state.stopped_at)
    else:
        status_tone = "success" if state.session_id else "muted"
        status_label = "complete" if state.session_id else "idle"
    title = ui.text(
        [ui.span("XenoAnalyzer Harness", "title"), ui.span("   " + " · ".join(meta_parts), "muted")],
        key="title",
    )
    controls = ui.row(
        ui.button(
            "New",
            key="new",
            icon="plus",
            keys=["n"],
            on_click=lambda ev: callbacks.focus_quick_start(),
        ),
        ui.button(
            "Resume" if state.paused else "Pause",
            key="pause",
            icon="play" if state.paused else "pause",
            keys=["p"],
            variant="quiet",
            on_click=lambda ev: callbacks.toggle_pause(),
        ),
        ui.button(
            "Stop",
            key="stop",
            icon="square",
            keys=["x"],
            variant="quiet",
            on_click=lambda ev: callbacks.cancel(),
        ),
        ui.button(
            "Refresh",
            key="refresh",
            icon="repeat",
            keys=["r"],
            on_click=lambda ev: callbacks.refresh(),
        ),
        key="controls",
        gap="sm",
        align="center",
    )
    right = ui.row(
        ui.badge(status_label, tone=status_tone, key="phase-badge"),
        controls,
        key="head-end",
        gap="sm",
        align="center",
    )
    return ui.row(title, right, key="head", justify="between", align="center")


def _budget_limit(value: int) -> str:
    return "∞" if not value else str(value)


def _build_stats(state: UiState) -> Any:
    agents = state.ordered_agents()
    active_agents = sum(1 for a in agents if a.status in ("running", "pending"))
    primary = state.primary_agent()
    model = primary.model if primary and primary.model else (state.profile or "auto")
    steps = sum(a.steps for a in agents)
    tool_count = sum(max(a.tool_calls, state.count_agent_tools(a.agent_id)) for a in agents)
    tokens = sum(a.tokens for a in agents)
    soft_total = sum(a.soft_notices for a in agents)
    findings = len(state.findings())
    verified = state.verified_findings()
    unverified = state.unverified_findings()
    phase = state.current_phase()
    elapsed = None
    if state.started_at is not None:
        end = state.ended_at if state.ended_at is not None else time.time()
        elapsed = max((end - state.started_at) * 1000.0, 0.0)
    steps_sub = f"{_fmt_tokens(tokens)} tokens"
    if soft_total:
        steps_sub += f" · {soft_total} soft notice(s)"
    items = [
        {
            "label": "Agents",
            "value": f"{active_agents}/{len(agents)}",
            "sub": model,
            "tone": "accent" if active_agents else "muted",
        },
        {
            "label": "Steps · Tools",
            "value": f"{steps} · {tool_count}",
            "sub": steps_sub,
            "tone": "warning" if soft_total else None,
        },
        {
            "label": "Findings",
            "value": f"{verified}/{findings}",
            "sub": f"{unverified} unverified",
            "tone": "warning" if unverified else ("success" if findings else "muted"),
        },
        {
            "label": "Phase",
            "value": phase,
            "sub": _fmt_duration(elapsed) if elapsed is not None else "not started",
            "tone": "error" if state.failed else ("pending" if state.stopped_at else None),
        },
    ]
    return ui.stats(items, key="stats")


def _build_tabs(state: UiState, callbacks: UiCallbacks) -> Any:
    items = [
        {"id": "cockpit", "label": "Cockpit"},
        {"id": "comms", "label": "Comms"},
        {"id": "notebook", "label": "Evidence"},
        {"id": "reports", "label": "Reports"},
        {"id": "workspaces", "label": "Workspaces"},
        {"id": "workflow", "label": "Workflow"},
    ]
    return ui.tabs(
        items,
        active=state.active_tab,
        key="nav",
        on_select=_on_select_tab(callbacks),
    )


def _stage_trace(stages: list[dict[str, Any]]) -> Any:
    lines = []
    children = []
    for index, stage in enumerate(stages):
        stage_id = str(stage.get("id") or f"stage-{index}")
        status = str(stage.get("status") or "pending")
        result = stage.get("result") if isinstance(stage.get("result"), dict) else {}
        summary = str(stage.get("summary") or result.get("summary") or "")
        detail = summary or status
        line_id = f"stage-{index}"
        lines.append(
            {
                "id": line_id,
                "title": stage_id,
                "detail": detail,
                "status": _status_trace(status),
                "icon": "check" if status in ("ok", "done") else (
                    "x" if status in ("failed", "error") else "activity"
                ),
            }
        )
        artifact = result.get("artifact")
        extra = f"artifact: {artifact}" if artifact else json.dumps(result, ensure_ascii=False)
        children.append(
            ui.kv(
                [
                    ("Stage", stage_id),
                    ("Status", status),
                    ("Summary", summary or "-"),
                    ("Result", extra),
                ],
                key=line_id,
            )
        )
    if not lines:
        lines.append(
            {
                "id": "stage-none",
                "title": "Bootstrap",
                "detail": "No bootstrap stages recorded yet.",
                "status": "pending",
            }
        )
        children.append(
            ui.kv(
                [("Stage", "Bootstrap"), ("Status", "pending"), ("Summary", "No bootstrap stages recorded yet.")],
                key="stage-none",
            )
        )
    return ui.trace(
        lines,
        *children,
        variant="rail",
        title="Bootstrap stages",
        key="bootstrap-trace",
    )


def _agent_node(agent: AgentInfo, state: UiState, callbacks: UiCallbacks) -> Any:
    tools_count = max(agent.tool_calls, state.count_agent_tools(agent.agent_id))
    context_ratio = None
    if agent.context_limit > 0:
        context_ratio = min(agent.context_chars / agent.context_limit, 1.0)
    stats: dict[str, Any] = {
        "tools": tools_count,
        "requests": agent.steps,
        "tokens": agent.tokens,
    }
    if context_ratio is not None:
        stats["context"] = context_ratio
        stats.pop("tokens", None)
    if agent.status in ("running", "pending") and agent.started_at is not None:
        stats["age"] = max((time.time() - agent.started_at) * 1000.0, 0.0)
    elif agent.took_ms is not None:
        stats["took"] = agent.took_ms
    tool = None
    if agent.active_tool:
        age_ms = 0.0
        if agent.active_tool_started is not None:
            age_ms = max((time.time() - agent.active_tool_started) * 1000.0, 0.0)
        tool = {
            "name": agent.active_tool,
            "intent": "running",
            "age": age_ms,
        }
    retry = None
    if isinstance(agent.retry, dict):
        retry = {
            "attempt": int(agent.retry.get("attempt") or 1),
            "max": int(agent.retry.get("max_attempts") or 1),
            "delay": float(agent.retry.get("delay_sec") or 0) * 1000.0,
            "age": 0.0,
            "error": str(agent.retry.get("error") or ""),
        }
    hovercard = ui.md(agent.task) if agent.task else None
    return ui.node(
        "agent",
        {
            "key": f"agent-{agent.agent_id}",
            "name": agent.agent_id,
            "agent": agent.role,
            "task": agent.task or agent.status,
            "status": _AGENT_STATUS.get(agent.status, "pending"),
            "model": agent.model or None,
            "stats": stats,
            "tool": tool,
            "retry": retry,
            "depth": max(0, min(agent.depth, 6)),
            "hovercard": hovercard,
        },
        (),
        on_click=lambda ev, aid=agent.agent_id: callbacks.select_agent(aid),
    )


def _agent_detail(
    agent: AgentInfo | None, state: UiState, callbacks: UiCallbacks
) -> Any:
    if agent is None:
        return ui.card(
            ui.text([ui.span("Select an agent to inspect its budget and recent tools.", "muted")]),
            head="No agent selected",
            icon="users",
            key="agent-detail",
            min={"w": "32ch"},
        )
    children: list[Any] = [
        ui.kv(
            [
                ("Role", agent.role),
                ("Parent", agent.parent_id or "-"),
                ("Depth", str(agent.depth)),
                ("Status", agent.status),
                ("Model", agent.model or "-"),
                ("Tokens", f"{_fmt_tokens(agent.tokens)} ({agent.input_tokens} in / {agent.output_tokens} out)"),
                (
                    "Context",
                    f"{agent.context_chars}/{agent.context_limit}"
                    if agent.context_limit
                    else str(agent.context_chars),
                ),
                (
                    "Budget",
                    f"{agent.budget_mode} · {agent.steps}/{_budget_limit(agent.max_steps)} steps"
                    f" · {agent.tool_calls}/{_budget_limit(agent.max_tool_calls)} tools",
                ),
                (
                    "Soft notices",
                    (
                        f"{agent.soft_notices} · {agent.last_budget_notice[:120]}"
                        if agent.soft_notices and agent.last_budget_notice
                        else str(agent.soft_notices)
                    ),
                ),
                ("Stop reason", agent.stop_reason or "-"),
            ],
            key="agent-kv",
        )
    ]
    if agent.context_limit > 0:
        children.append(
            ui.progress(
                min(agent.context_chars / agent.context_limit, 1.0),
                "Context budget",
                key="agent-budget",
            )
        )
    recent_tools = [
        state.tools[call_id]
        for call_id in state.tool_order
        if call_id in state.tools and state.tools[call_id].agent_id == agent.agent_id
    ][-6:]
    if recent_tools:
        children.append(
            ui.col(
                *[
                    ui.node(
                        "tool",
                        {
                            "key": f"detail-tool-{tool.call_id}",
                            "name": tool.tool,
                            "title": tool.tool,
                            "target": _tool_target(tool)[0],
                            "target_kind": _tool_target(tool)[1],
                            "status": _TOOL_STATUS.get(tool.status, "pending"),
                            "age": max((time.time() - tool.started_at) * 1000.0, 0.0)
                            if tool.status == "running" and tool.started_at is not None
                            else None,
                            "took": tool.took_ms,
                        },
                    )
                    for tool in recent_tools
                ],
                key="agent-tools",
                gap="xs",
            )
        )
    else:
        children.append(ui.text([ui.span("No tool calls yet.", "muted")], key="agent-tools-empty"))
    children.append(
        ui.button(
            "Steer this agent",
            key="steer-agent",
            size="sm",
            icon="message",
            on_click=lambda ev: callbacks.start_steer(agent.agent_id),
        )
    )
    return ui.card(
        *children,
        head=agent.agent_id,
        icon="bot",
        meta=f"{agent.role} · {agent.status}",
        key="agent-detail",
        min={"w": "32ch"},
    )


def _workflow_status(value: Any) -> str:
    text = str(value or "").lower()
    if text in ("ok", "done", "completed", "confirmed"):
        return "done"
    if text in ("running", "active"):
        return "active"
    if text in ("failed", "error", "blocked"):
        return "blocked"
    if text in ("aborted", "dropped", "cancelled"):
        return "dropped"
    return "pending"


def _agent_workflow_status(value: Any) -> str:
    return _workflow_status(value)


def _workflow_phases(state: UiState) -> list[dict[str, Any]]:
    agents = state.ordered_agents()
    primary = state.primary_agent()
    is_freehand = (primary is not None and primary.role == "freehand") or (
        primary is None and state.mode == "freehand"
    )
    specialists = [agent for agent in agents if agent.role in _SPECIALIST_ROLES]
    verifier = next((agent for agent in agents if agent.role == "verifier"), None)
    verifier_comms = [entry for entry in state.comms if entry.kind == "verifier"]
    findings = state.findings()
    confirmed = state.verified_findings()
    unverified = state.unverified_findings()

    bootstrap_items: list[dict[str, Any]] = [
        {
            "id": "route",
            "text": f"Route: {state.route or 'pending'}",
            "status": "done" if state.route else ("active" if state.active else "pending"),
            "note": (
                "Freehand: the main model chooses stages and tools on demand."
                if is_freehand
                else f"Playbook: {state.playbook or 'unknown'}"
            ),
        }
    ]
    for index, stage in enumerate(state.bootstrap_stages):
        stage_id = str(stage.get("id") or f"stage-{index}")
        result = stage.get("result") if isinstance(stage.get("result"), dict) else {}
        summary = str(stage.get("summary") or result.get("summary") or "")
        bootstrap_items.append(
            {
                "id": f"stage-{index}",
                "text": stage_id,
                "status": _workflow_status(stage.get("status")),
                "note": summary or str(stage.get("status") or "pending"),
            }
        )
    if len(bootstrap_items) == 1:
        manifest_stages = [
            stage
            for stage in (state.manifest.get("stages") or [])
            if isinstance(stage, dict)
        ]
        if state.route and manifest_stages:
            bootstrap_items.append(
                {
                    "id": "bootstrap-reused",
                    "text": "Existing manifest stages",
                    "status": "done",
                    "note": f"Reused {len(manifest_stages)} stage record(s) from the workspace manifest.",
                }
            )
        elif not state.route:
            if is_freehand:
                bootstrap_items.append(
                    {
                        "id": "freehand-stages",
                        "text": "Main model selects stages",
                        "status": "active" if state.active else "pending",
                        "note": "No preset workflow; the main model runs stages and tools as needed.",
                    }
                )
            else:
                bootstrap_items.append(
                    {
                        "id": "triage",
                        "text": "triage",
                        "status": "active" if state.active else "pending",
                        "note": "Waiting for triage to select a route and playbook."
                        if state.active
                        else "Run a session to select a route and playbook.",
                    }
                )

    crew_items: list[dict[str, Any]] = []
    if primary is not None:
        crew_items.append(
            {
                "id": f"agent-{primary.agent_id}",
                "text": (
                    f"Main Model (freehand) · {primary.agent_id}"
                    if is_freehand
                    else f"{primary.role} · {primary.agent_id}"
                ),
                "status": _agent_workflow_status(primary.status),
                "note": primary.task or f"{primary.steps} steps · {primary.model or 'default model'}",
            }
        )
    elif is_freehand:
        crew_items.append(
            {
                "id": "freehand",
                "text": "Main Model (freehand)",
                "status": "active" if state.active else "pending",
                "note": "Leads the investigation directly with the full FreeHand toolset.",
            }
        )
    else:
        crew_items.append(
            {
                "id": "orchestrator",
                "text": "Orchestrator",
                "status": "active" if state.active else "pending",
                "note": "Starts after bootstrap when a session is running.",
            }
        )
    for agent in specialists:
        crew_items.append(
            {
                "id": f"specialist-{agent.agent_id}",
                "text": f"{agent.role} specialist · {agent.agent_id}",
                "status": _agent_workflow_status(agent.status),
                "note": agent.task or f"{agent.steps} steps",
            }
        )
    if not specialists:
        crew_items.append(
            {
                "id": "specialists",
                "text": "Specialists",
                "status": "pending",
                "note": (
                    "Spawned dynamically when the main model delegates a deep dive."
                    if is_freehand
                    else "Spawned dynamically when the orchestrator delegates a deep dive."
                ),
            }
        )

    evidence_status = (
        "done"
        if findings and unverified == 0
        else ("active" if findings or state.active else "pending")
    )
    evidence_items = [
        {
            "id": "findings",
            "text": "Evidence notebook",
            "status": evidence_status,
            "note": f"{confirmed} confirmed · {unverified} unverified · {len(findings)} total",
        }
    ]
    if verifier is not None:
        verifier_status = _agent_workflow_status(verifier.status)
    elif verifier_comms:
        verifier_status = "done" if any(entry.ok for entry in verifier_comms) else "blocked"
    else:
        verifier_status = "active" if state.active else "pending"
    evidence_items.append(
        {
            "id": "verifier",
            "text": "Blind verifier",
            "status": verifier_status,
            "note": (
                f"{len(verifier_comms)} verification conclusion(s)"
                if verifier_comms
                else "Independently verifies findings after the crew finishes."
            ),
        }
    )
    evidence_items.append(
        {
            "id": "approvals",
            "text": "Human checkpoints",
            "status": (
                "active"
                if state.pending_approvals
                else ("done" if state.approval_resolutions else "pending")
            ),
            "note": (
                f"{len(state.pending_approvals)} pending approval(s)"
                if state.pending_approvals
                else "Steer, pause, cancel and approval requests appear here."
            ),
        }
    )

    reporting_items = [
        {
            "id": "analysis",
            "text": "analysis.md",
            "status": (
                "done"
                if state.analysis_text
                else ("active" if state.active else "pending")
            ),
            "note": f"{len(state.analysis_text)} chars" if state.analysis_text else "Not generated yet",
        },
        {
            "id": "report",
            "text": "report.md",
            "status": (
                "done"
                if state.report_text
                else ("active" if state.active else "pending")
            ),
            "note": f"{len(state.report_text)} chars" if state.report_text else "Not generated yet",
        },
        {
            "id": "artifacts",
            "text": "Artifacts",
            "status": (
                "done"
                if state.artifacts
                else ("active" if state.active else "pending")
            ),
            "note": f"{len(state.artifacts)} file(s)",
        },
    ]
    if is_freehand:
        reporting_items.insert(
            0,
            {
                "id": "main-summary",
                "text": "Main-model summary",
                "status": (
                    "done"
                    if state.final_summary
                    else ("active" if state.active else "pending")
                ),
                "note": (
                    f"{len(state.final_summary)} chars"
                    if state.final_summary
                    else "Awaiting the main model's final reply"
                ),
            },
        )
    return [
        {
            "id": "bootstrap",
            "title": "1 · FreeHand Stages & Route" if is_freehand else "1 · Bootstrap & Route",
            "items": bootstrap_items,
        },
        {
            "id": "crew",
            "title": "2 · Main Model (freehand)" if is_freehand else "2 · Investigation Crew",
            "items": crew_items,
        },
        {"id": "evidence", "title": "3 · Evidence & Verification", "items": evidence_items},
        {"id": "reporting", "title": "4 · Reports & Artifacts", "items": reporting_items},
    ]


def _workflow_fallback_trace(phases: list[dict[str, Any]]) -> Any:
    status_map = {
        "pending": "pending",
        "active": "running",
        "done": "done",
        "blocked": "error",
        "dropped": "pending",
    }
    lines: list[dict[str, Any]] = []
    for phase in phases:
        for item in phase.get("items") or []:
            lines.append(
                {
                    "id": str(item.get("id") or "item"),
                    "title": f"{phase.get('title')} · {item.get('text')}",
                    "detail": str(item.get("note") or ""),
                    "status": status_map.get(str(item.get("status")), "pending"),
                }
            )
    return ui.trace(
        lines,
        variant="rail",
        title="Guided Workflow",
        key="workflow-trace",
    )


def _build_workflow(state: UiState, callbacks: UiCallbacks, caps: Capabilities) -> Any:
    phases = _workflow_phases(state)
    total = sum(len(phase.get("items") or []) for phase in phases)
    done = sum(
        1
        for phase in phases
        for item in phase.get("items") or []
        if item.get("status") == "done"
    )
    meta = ui.kv(
        [
            ("Route", state.route or "-"),
            ("Playbook", state.playbook or "-"),
            ("Driver", state.driver or "-"),
            ("Profile", state.profile or "-"),
            ("Progress", f"{done}/{total} steps"),
        ],
        key="workflow-meta",
    )
    guide = (
        ui.checklist(phases, key="workflow-checklist")
        if caps.draws("checklist")
        else _workflow_fallback_trace(phases)
    )
    guide_card = ui.card(
        meta,
        guide,
        head="Guided Workflow",
        icon="list",
        meta=f"{done}/{total} steps complete",
        key="workflow-guide",
    )
    topology_card = ui.card(
        ui.md("```mermaid\n" + state.build_topology_mermaid() + "\n```", key="workflow-mermaid"),
        head="Workflow Topology",
        icon="box",
        key="workflow-topology",
        collapsible=True,
        collapsed=False,
    )
    return ui.col(guide_card, topology_card, key="view-workflow", gap="md")


def _build_cockpit(state: UiState, callbacks: UiCallbacks) -> Any:
    topology = state.build_topology_mermaid()
    topology_card = ui.card(
        ui.md("```mermaid\n" + topology + "\n```", key="mermaid"),
        _stage_trace(state.bootstrap_stages),
        head="Workflow & Sub-Agent Topology",
        icon="box",
        key="topology",
        collapsible=True,
        collapsed=False,
    )
    ordered = state.ordered_agents()
    if ordered:
        agent_col = ui.col(
            *[_agent_node(agent, state, callbacks) for agent in ordered],
            key="agent-list",
            gap="xs",
        )
    elif state.active:
        agent_col = ui.col(
            ui.shimmer("Starting harness agents…", key="agents-loading"),
            key="agent-list",
            gap="xs",
        )
    else:
        agent_col = ui.empty(
            ui.button(
                "Choose a sample file",
                key="empty-new",
                on_click=lambda ev: callbacks.focus_quick_start(),
            ),
            key="agent-list",
            icon="users",
            title="No agents yet",
            text="Use the quick start input above with @ to choose a sample, or open Advanced.",
        )
    selected = state.agents.get(state.selected_agent) if state.selected_agent else None
    if selected is None and ordered:
        selected = state.primary_agent() or ordered[0]
    split = ui.split(
        ui.col(agent_col, key="agents-pane", grow=1, gap="sm"),
        _agent_detail(selected, state, callbacks),
        key="cockpit-split",
        dir="row",
        sizes=[0.58, 0.42],
    )
    quick = _quick_start(state, callbacks) if not state.active else None
    return ui.col(quick, topology_card, split, key="view-cockpit", gap="md")


def _author_for_comm(entry: CommEntry) -> str:
    if entry.from_agent == "human":
        return f"you → {entry.to_agent}" if entry.to_agent else "you"
    if entry.kind == "verifier":
        return "verifier"
    if entry.kind == "delegation":
        return f"{entry.from_agent} → {entry.to_agent}"
    if entry.reply_to or entry.to_agent:
        return f"{entry.from_agent} ↔ {entry.to_agent}"
    return entry.from_agent


def _message_node(entry: CommEntry, index: int) -> Any:
    author = _author_for_comm(entry)
    body = entry.body or entry.task or ("Delegating…" if entry.status == "running" else "")
    if entry.kind == "delegation" and entry.ok is not None:
        body = entry.body or entry.task or entry.status
    children: list[Any] = []
    if body:
        children.append(ui.md(body, key=f"md-{index}"))
    badges: list[Any] = []
    if entry.findings_added:
        badges.append(
            ui.badge(f"{len(entry.findings_added)} findings", tone="success", key="badge-findings")
        )
    if entry.stages_run:
        badges.append(
            ui.badge(f"{len(entry.stages_run)} stages", tone="info", key="badge-stages")
        )
    if entry.status == "running":
        badges.append(ui.badge("running", tone="accent", key="badge-running"))
    elif entry.ok is False:
        badges.append(ui.badge(entry.stop_reason or "failed", tone="error", key="badge-failed"))
    if badges:
        children.append(ui.row(*badges, key="badges", gap="xs"))
    side = "end" if entry.from_agent == "human" else "start"
    avatar = None if side == "end" else ui.avatar(
        author[:1].upper() if author else "A", size="sm", seed=author
    )
    return ui.message(
        *children,
        key=f"msg-{entry.id}-{index}",
        variant="auto",
        side=side,
        author=author,
        time=_short_time(entry.ts),
        avatar=avatar,
    )


def _tool_node(tool: ToolInfo, state: UiState, callbacks: UiCallbacks) -> Any:
    target, target_kind = _tool_target(tool)
    status = _TOOL_STATUS.get(tool.status, "pending")
    props: dict[str, Any] = {
        "key": f"tool-{tool.call_id}",
        "name": tool.tool,
        "title": tool.tool,
        "target": target,
        "target_kind": target_kind,
        "meta": [tool.agent_id or tool.role],
        "badges": [{"text": tool.role, "tone": "muted"}] if tool.role else None,
        "status": status,
        "age": max((time.time() - tool.started_at) * 1000.0, 0.0)
        if status == "running" and tool.started_at is not None
        else None,
        "took": tool.took_ms,
        "collapsible": True,
        "collapsed": not (tool.spill or tool.truncated or status == "error"),
        "preview": {"tail": 4},
        "note": "truncated" if tool.truncated else None,
    }
    handlers: dict[str, Any] = {}
    if tool.spill:
        props["tools"] = [{"id": "inspect", "label": "Inspect spill"}]
        handlers["on_action"] = {
            "inspect": lambda ev, t=tool: callbacks.inspect_tool(t),
        }
    children: list[Any] = []
    if tool.args:
        children.append(
            ui.code(
                json.dumps(tool.args, ensure_ascii=False, indent=2),
                "json",
                key="args",
            )
        )
    summary = _tool_summary(tool)
    if summary:
        children.append(
            ui.code(
                json.dumps(summary, ensure_ascii=False, indent=2),
                "json",
                key="result",
            )
        )
    return ui.node(
        "tool", {k: v for k, v in props.items() if v is not None}, children, **handlers
    )


def _build_comms(state: UiState, callbacks: UiCallbacks) -> Any:
    filters = [
        {"id": "all", "label": "All"},
        {"id": "delegations", "label": "Delegations"},
        {"id": "peer", "label": "Peer Comms"},
        {"id": "tools", "label": "Tools"},
        {"id": "errors", "label": "Errors"},
    ]

    def on_filter(event: Any) -> None:
        if isinstance(getattr(event, "item", None), str):
            state.comm_filter = event.item
            callbacks.changed()

    def on_role(event: Any) -> None:
        if isinstance(getattr(event, "value", None), str):
            state.comm_role_filter = event.value
            callbacks.changed()

    roles = sorted(
        {
            agent.role
            for agent in state.agents.values()
            if agent.role
        }
        | {agent.agent_id for agent in state.agents.values() if agent.agent_id}
    )
    role_options = ["all", *roles]
    toolbar = ui.row(
        ui.tabs(filters, active=state.comm_filter, variant="segmented", key="comm-tabs", on_select=on_filter),
        ui.select(
            role_options,
            value=state.comm_role_filter if state.comm_role_filter in role_options else "all",
            variant="quiet",
            size="sm",
            label="Agent",
            key="comm-role",
            on_change=on_role,
        ),
        key="comms-toolbar",
        justify="between",
        align="center",
    )
    filtered_comms: list[CommEntry] = []
    for entry in state.comms:
        if state.comm_filter == "delegations" and entry.kind != "delegation":
            continue
        if state.comm_filter == "peer" and entry.kind != "peer":
            continue
        if state.comm_filter == "errors" and not (
            entry.ok is False or entry.status == "failed"
        ):
            continue
        if state.comm_filter == "tools":
            continue
        if state.comm_role_filter != "all":
            if not any(
                state.comm_role_filter in {entry.from_agent, entry.to_agent, entry.specialist}
                or entry.from_agent.split("#", 1)[0] == state.comm_role_filter
                or entry.to_agent.split("#", 1)[0] == state.comm_role_filter
                for _ in (0,)
            ):
                continue
        filtered_comms.append(entry)
    if filtered_comms:
        message_col = ui.col(
            *[_message_node(entry, index) for index, entry in enumerate(filtered_comms)],
            key="messages",
            gap="none",
        )
    else:
        message_col = ui.empty(
            key="messages",
            icon="message",
            title="No messages",
            text="Delegations, peer messages and verifier conclusions appear here.",
        )
    filtered_tools: list[ToolInfo] = []
    for call_id in state.tool_order:
        tool = state.tools.get(call_id)
        if tool is None:
            continue
        if state.comm_filter == "errors" and not (
            tool.status == "error" or tool.ok is False
        ):
            continue
        if state.comm_role_filter != "all" and state.comm_role_filter not in {
            tool.agent_id,
            tool.role,
        }:
            continue
        filtered_tools.append(tool)
    if filtered_tools:
        tool_col = ui.col(
            *[_tool_node(tool, state, callbacks) for tool in filtered_tools],
            key="tools",
            gap="sm",
        )
    else:
        tool_col = ui.empty(
            key="tools",
            icon="wrench",
            title="No tool activity",
            text="Tool calls and their output cards appear here.",
        )
    split = ui.split(
        ui.scroll(message_col, key="message-scroll", stick="end", max={"h": "44lines"}),
        ui.scroll(tool_col, key="tool-scroll", stick="end", max={"h": "44lines"}),
        key="comms-split",
        dir="row",
        sizes=[0.52, 0.48],
    )
    return ui.col(toolbar, split, key="view-comms", gap="md")


def _notebook_items(state: UiState) -> tuple[str, list[dict[str, Any]]]:
    kind = state.notebook_filter
    items = list(state.notebook.get(kind, []))
    if kind == "findings" and state.notebook_status_filter != "all":
        wanted = state.notebook_status_filter
        items = [
            item
            for item in items
            if str((item.get("verification") or {}).get("status") or "unverified") == wanted
        ]
    return kind, items


def _notebook_table(
    kind: str, items: list[dict[str, Any]], state: UiState, callbacks: UiCallbacks
) -> Any:
    def select(event: Any) -> None:
        item = getattr(event, "item", None)
        if isinstance(item, str):
            state.selected_note_id = item
            callbacks.changed()

    if kind == "findings":
        cols = [
            {"id": "id", "head": "ID", "mono": True, "priority": 8},
            {"id": "status", "head": "Status", "priority": 6},
            {"id": "category", "head": "Category", "priority": 5},
            {"id": "confidence", "head": "Confidence", "priority": 4},
            {"id": "author", "head": "Author", "priority": 3},
            {"id": "summary", "head": "Summary", "grow": 1, "truncate": "end", "priority": 9},
            {"id": "evidence", "head": "Evidence", "align": "end", "mono": True, "priority": 2},
        ]
        rows = []
        for item in items:
            fid = str(item.get("id") or "")
            verification = item.get("verification") if isinstance(item.get("verification"), dict) else {}
            status = str(verification.get("status") or "unverified")
            category = str(item.get("category") or "UNKNOWN")
            confidence = str(item.get("confidence") or "low")
            rows.append(
                {
                    "id": fid,
                    "cells": {
                        "id": ui.span(fid, "mono"),
                        "status": {"text": status, "dot": _STATUS_TONE.get(status, "pending")},
                        "category": {
                            "badge": {
                                "text": category,
                                "tone": _CATEGORY_TONE.get(category, "muted"),
                            }
                        },
                        "confidence": ui.span(confidence, _CONF_TONE.get(confidence, "muted")),
                        "author": str(item.get("created_by") or "-"),
                        "summary": str(item.get("summary") or ""),
                        "evidence": str(len(item.get("evidence") or [])),
                    },
                }
            )
        return ui.table(
            cols,
            rows,
            key="notebook-table",
            selectable=True,
            selected=state.selected_note_id,
            empty="No findings recorded" if not items else "No findings match this filter",
            on_select=select,
        )
    cols_map = {
        "questions": [
            {"id": "id", "head": "ID", "mono": True, "priority": 5},
            {"id": "question", "head": "Question", "grow": 1, "truncate": "end", "priority": 9},
            {"id": "status", "head": "Status", "priority": 6},
            {"id": "answer", "head": "Answer", "priority": 3, "truncate": "end"},
        ],
        "hypotheses": [
            {"id": "id", "head": "ID", "mono": True, "priority": 5},
            {"id": "statement", "head": "Statement", "grow": 1, "truncate": "end", "priority": 9},
            {"id": "status", "head": "Status", "priority": 6},
            {"id": "note", "head": "Note", "priority": 3, "truncate": "end"},
        ],
        "leads": [
            {"id": "id", "head": "ID", "mono": True, "priority": 5},
            {"id": "lead", "head": "Lead", "grow": 1, "truncate": "end", "priority": 9},
            {"id": "next_step", "head": "Next step", "priority": 4, "truncate": "end"},
        ],
        "negative_results": [
            {"id": "scope", "head": "Scope", "priority": 7, "truncate": "middle"},
            {"id": "query", "head": "Query", "grow": 1, "truncate": "end", "priority": 9},
            {"id": "result", "head": "Result", "priority": 4, "truncate": "end"},
            {"id": "author", "head": "Author", "priority": 2},
        ],
    }
    rows = []
    for index, item in enumerate(items):
        if kind == "negative_results":
            rid = f"negative-{index}"
            cells = {
                "scope": str(item.get("scope") or ""),
                "query": str(item.get("query") or ""),
                "result": str(item.get("result") or ""),
                "author": str(item.get("author") or ""),
            }
        elif kind == "questions":
            rid = str(item.get("id") or f"Q-{index + 1}")
            cells = {
                "id": ui.span(rid, "mono"),
                "question": str(item.get("question") or ""),
                "status": str(item.get("status") or ""),
                "answer": str(item.get("answer") or "-"),
            }
        elif kind == "hypotheses":
            rid = str(item.get("id") or f"H-{index + 1}")
            cells = {
                "id": ui.span(rid, "mono"),
                "statement": str(item.get("statement") or ""),
                "status": str(item.get("status") or ""),
                "note": str(item.get("note") or "-"),
            }
        else:
            rid = str(item.get("id") or f"L-{index + 1}")
            cells = {
                "id": ui.span(rid, "mono"),
                "lead": str(item.get("lead") or ""),
                "next_step": str(item.get("next_step") or "-"),
            }
        rows.append({"id": rid, "cells": cells})
    return ui.table(
        cols_map.get(kind, cols_map["questions"]),
        rows,
        key="notebook-table",
        selectable=True,
        selected=state.selected_note_id,
        empty=f"No {kind.replace('_', ' ')} recorded",
        on_select=select,
    )


def _evidence_rows(
    refs: list[dict[str, Any]], state: UiState, callbacks: UiCallbacks, key_prefix: str
) -> list[Any]:
    rows: list[Any] = []
    for index, ref in enumerate(refs):
        if not isinstance(ref, dict):
            continue
        kind = str(ref.get("kind") or "")
        path = str(ref.get("ref") or "")
        uri = _file_uri(state.ws_root, path) if kind in ("artifact", "spill") else None
        spans = [
            ui.span(f"{kind}", "muted"),
            ui.span(" "),
            ui.span(path or "-", "path", href=uri),
        ]
        children: list[Any] = [ui.text(spans, key=f"ref-{index}")]
        if kind in ("artifact", "spill") and path:
            children.append(
                ui.button(
                    "Preview",
                    key=f"preview-{index}",
                    size="sm",
                    icon="eye",
                    on_click=lambda ev, p=path: callbacks.inspect_file(p),
                )
            )
        rows.append(
            ui.row(*children, key=f"{key_prefix}-{index}", gap="sm", align="center")
        )
    if not rows:
        return [ui.text([ui.span("No evidence references recorded.", "muted")], key=f"{key_prefix}-empty")]
    return rows


def _notebook_detail(state: UiState, callbacks: UiCallbacks) -> Any:
    kind, items = _notebook_items(state)
    selected = None
    for item in items:
        ident = str(item.get("id") or "")
        if kind == "negative_results":
            if state.selected_note_id and state.selected_note_id.startswith("negative-"):
                try:
                    index = int(state.selected_note_id.split("-", 1)[1])
                except ValueError:
                    continue
                if index < len(items) and items[index] is item:
                    selected = item
                    break
        elif ident == state.selected_note_id:
            selected = item
            break
    if selected is None and items:
        selected = items[0]
        if kind == "negative_results":
            state.selected_note_id = "negative-0"
        elif selected.get("id"):
            state.selected_note_id = str(selected["id"])
    if selected is None:
        return ui.card(
            ui.text([ui.span("Select an item to inspect its full details.", "muted")]),
            head="No item selected",
            icon="book",
            key="notebook-detail",
            min={"w": "44ch"},
            max={"w": "56ch"},
        )
    if kind == "findings":
        verification = selected.get("verification") if isinstance(selected.get("verification"), dict) else {}
        status = str(verification.get("status") or "unverified")
        fid = str(selected.get("id") or "")
        children: list[Any] = [
            ui.kv(
                [
                    ("Category", str(selected.get("category") or "UNKNOWN")),
                    ("Confidence", str(selected.get("confidence") or "low")),
                    ("Author", str(selected.get("created_by") or "-")),
                    ("Verification", status),
                    ("Checked by", str(verification.get("checked_by") or "-")),
                    ("Addresses", ", ".join(selected.get("addresses") or []) or "-"),
                ],
                key="finding-kv",
            ),
            ui.md(str(selected.get("summary") or ""), key="finding-summary"),
            ui.rule("Evidence", key="evidence-rule"),
            ui.col(
                *_evidence_rows(
                    selected.get("evidence") if isinstance(selected.get("evidence"), list) else [],
                    state,
                    callbacks,
                    "evidence",
                ),
                key="evidence-list",
                gap="xs",
            ),
            ui.rule("Blind Verifier", key="verifier-rule"),
            ui.kv(
                [
                    ("Status", status),
                    ("Note", str(verification.get("note") or "-")),
                    ("Checked evidence", str(len(verification.get("checked_evidence") or []))),
                ],
                key="verifier-kv",
            ),
        ]
        checked = verification.get("checked_evidence")
        if isinstance(checked, list) and checked:
            children.append(
                ui.col(
                    *_evidence_rows(checked, state, callbacks, "checked"),
                    key="checked-list",
                    gap="xs",
                )
            )
        return ui.card(
            *children,
            head=f"{fid} · {selected.get('category') or 'UNKNOWN'}",
            icon="shield",
            meta=str(selected.get("confidence") or "low"),
            end=ui.badge(status, tone=_STATUS_TONE.get(status, "pending"), key="finding-status"),
            key="notebook-detail",
            min={"w": "44ch"},
            max={"w": "56ch"},
        )
    kv_items: list[tuple[str, str]] = []
    body = ""
    if kind == "questions":
        kv_items = [
            ("Question", str(selected.get("question") or "")),
            ("Scope", str(selected.get("scope") or "-")),
            ("Success criteria", str(selected.get("success_criteria") or "-")),
            ("Stop condition", str(selected.get("stop_condition") or "-")),
            ("Status", str(selected.get("status") or "-")),
            ("Answer", str(selected.get("answer") or "-")),
        ]
    elif kind == "hypotheses":
        kv_items = [
            ("Statement", str(selected.get("statement") or "")),
            ("Status", str(selected.get("status") or "-")),
            ("Note", str(selected.get("note") or "-")),
        ]
    elif kind == "leads":
        kv_items = [
            ("Lead", str(selected.get("lead") or "")),
            ("Next step", str(selected.get("next_step") or "-")),
            ("Non-evidence", str(bool(selected.get("non_evidence", True)))),
        ]
    elif kind == "negative_results":
        kv_items = [
            ("Scope", str(selected.get("scope") or "")),
            ("Query", str(selected.get("query") or "")),
            ("Result", str(selected.get("result") or "")),
            ("Author", str(selected.get("author") or "-")),
        ]
    head = str(selected.get("id") or kind.replace("_", " ").title())
    return ui.card(
        ui.kv(kv_items, key="note-kv"),
        ui.md(body, key="note-md") if body else None,
        head=head,
        icon="book",
        key="notebook-detail",
        min={"w": "44ch"},
        max={"w": "56ch"},
    )


def _build_notebook(state: UiState, callbacks: UiCallbacks) -> Any:
    def set_filter(event: Any) -> None:
        if isinstance(getattr(event, "item", None), str):
            state.notebook_filter = event.item
            state.selected_note_id = None
            callbacks.changed()

    def set_status(event: Any) -> None:
        if isinstance(getattr(event, "item", None), str):
            state.notebook_status_filter = event.item
            callbacks.changed()

    counts = {key: len(state.notebook.get(key, [])) for key in (
        "findings", "questions", "hypotheses", "leads", "negative_results"
    )}
    filters = [
        {"id": "findings", "label": ["Findings ", ui.span(str(counts["findings"]), "muted")]},
        {"id": "questions", "label": ["Questions ", ui.span(str(counts["questions"]), "muted")]},
        {"id": "hypotheses", "label": ["Hypotheses ", ui.span(str(counts["hypotheses"]), "muted")]},
        {"id": "leads", "label": ["Leads ", ui.span(str(counts["leads"]), "muted")]},
        {
            "id": "negative_results",
            "label": ["Negatives ", ui.span(str(counts["negative_results"]), "muted")],
        },
    ]
    toolbar_items: list[Any] = [
        ui.tabs(filters, active=state.notebook_filter, variant="segmented", key="note-tabs", on_select=set_filter)
    ]
    if state.notebook_filter == "findings":
        status_filters = [
            {"id": "all", "label": "All"},
            {"id": "confirmed", "label": "Confirmed"},
            {"id": "unverified", "label": "Unverified"},
            {"id": "downgraded", "label": "Downgraded"},
            {"id": "rejected", "label": "Rejected"},
        ]
        toolbar_items.append(
            ui.tabs(
                status_filters,
                active=state.notebook_status_filter,
                variant="segmented",
                key="verifier-filter",
                on_select=set_status,
            )
        )
    toolbar = ui.row(*toolbar_items, key="notebook-toolbar", justify="between", align="center")
    kind, items = _notebook_items(state)
    table = _notebook_table(kind, items, state, callbacks)
    master = ui.col(table, key="notebook-master", grow=1, basis=0)
    split = ui.row(
        master,
        _notebook_detail(state, callbacks),
        key="notebook-split",
        align="stretch",
        gap="lg",
    )
    return ui.col(toolbar, split, key="view-notebook", gap="md")


def _artifact_tree_nodes(artifacts: list[str], state: UiState) -> list[dict[str, Any]]:
    root: dict[str, Any] = {}
    for rel in artifacts:
        parts = [part for part in rel.replace("\\", "/").split("/") if part]
        node = root
        for part in parts:
            node = node.setdefault(part, {})
    nodes: list[dict[str, Any]] = []

    def convert(name: str, children: dict[str, Any], prefix: str, depth: int) -> dict[str, Any]:
        rel_path = f"{prefix}/{name}" if prefix else name
        if children:
            return {
                "id": rel_path,
                "label": name + "/",
                "icon": "folder",
                "open": depth == 0,
                "children": [
                    convert(child, sub, rel_path, depth + 1)
                    for child, sub in sorted(children.items())
                ],
            }
        return {"id": rel_path, "label": name, "icon": "file"}

    for name, children in sorted(root.items()):
        nodes.append(convert(name, children, "", 0))
    return nodes


def _artifact_preview(state: UiState, callbacks: UiCallbacks, caps: Capabilities) -> Any:
    rel = state.selected_artifact
    if not rel or state.ws_root is None:
        return ui.empty(
            key="artifact-preview",
            icon="file",
            title="No artifact selected",
            text="Choose an artifact from the tree to preview it.",
        )
    try:
        text = read_workspace_preview(state.ws_root, rel)
    except XaError as exc:
        return ui.card(
            ui.code(exc.message, key="artifact-error"),
            head=f"Cannot preview {rel}",
            icon="file",
            tone="error",
            key="artifact-preview",
        )
    uri = _file_uri(state.ws_root, rel)
    header = ui.row(
        ui.text(
            [ui.span(rel, "path"), ui.span(f"  {len(text)} chars", "muted")],
            key="artifact-title",
        ),
        ui.button(
            "Open",
            key="artifact-open",
            size="sm",
            icon="external-link",
            href=uri,
        ),
        key="artifact-head",
        justify="between",
        align="center",
    )
    lowered = rel.lower()
    if lowered.endswith((".md", ".markdown")):
        body = ui.md(text, key="artifact-body")
    elif lowered.endswith(".json"):
        parsed = None
        if caps.draws("json"):
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                parsed = None
        if parsed is not None:
            body = ui.json(parsed, open=2, key="artifact-body")
        else:
            body = ui.code(text, "json", key="artifact-body")
    else:
        lang = Path(rel).suffix.lstrip(".") or None
        body = ui.code(text, lang, key="artifact-body")
    return ui.col(
        header,
        ui.scroll(body, key="artifact-scroll", max={"h": "48lines"}),
        key="artifact-preview",
        gap="sm",
    )


def _build_reports(
    state: UiState, callbacks: UiCallbacks, caps: Capabilities
) -> Any:
    def set_report(event: Any) -> None:
        if isinstance(getattr(event, "item", None), str):
            state.report_tab = event.item
            callbacks.changed()

    tabs = ui.tabs(
        [
            {"id": "analysis", "label": "analysis.md"},
            {"id": "report", "label": "report.md"},
            {"id": "artifacts", "label": f"Artifacts ({len(state.artifacts)})"},
        ],
        active=state.report_tab,
        variant="segmented",
        key="report-tabs",
        on_select=set_report,
    )
    if state.report_tab == "artifacts":
        nodes = _artifact_tree_nodes(state.artifacts, state)

        def on_tree_toggle(event: Any) -> None:
            key = getattr(event, "key", None)
            if isinstance(key, str) and key in state.artifacts:
                state.selected_artifact = key
                callbacks.changed()

        tree = ui.tree(
            nodes,
            key="artifact-tree",
            empty="No artifacts or reports yet",
            on_toggle=on_tree_toggle,
        )
        split = ui.split(
            ui.scroll(tree, key="artifact-tree-scroll", max={"h": "52lines"}),
            _artifact_preview(state, callbacks, caps),
            key="artifact-split",
            dir="row",
            sizes=[0.36, 0.64],
        )
        return ui.col(tabs, split, key="view-reports", gap="md")
    is_analysis = state.report_tab == "analysis"
    text = state.analysis_text if is_analysis else state.report_text
    rel = "reports/analysis.md" if is_analysis else "reports/report.md"
    uri = _file_uri(state.ws_root, rel)
    header = ui.row(
        ui.text(
            [ui.span(rel, "path"), ui.span("  " if text else "  (empty)", "muted")],
            key="report-title",
        ),
        ui.button(
            "Open file",
            key="report-open",
            size="sm",
            icon="file",
            href=uri,
        ),
        key="report-head",
        justify="between",
        align="center",
    )
    if not text:
        body = ui.empty(
            key="report-body",
            icon="file",
            title="No report yet",
            text="Run the agent harness or replay a session to generate reports.",
        )
    elif caps.draws("doc"):
        comments = [
            {
                "id": str(item.get("id") or f"c{index + 1}"),
                "quote": str(item.get("quote") or ""),
                "at": int(item.get("at") or 0),
                "note": str(item.get("note") or ""),
            }
            for index, item in enumerate(state.report_comments)
        ]

        def on_comment(event: Any) -> None:
            note = str(getattr(event, "note", None) or "")
            comment_id = getattr(event, "comment", None)
            if comment_id:
                callbacks.save_report_comment("", None, note, str(comment_id))
            else:
                callbacks.save_report_comment(
                    str(getattr(event, "quote", None) or ""),
                    getattr(event, "at", 0),
                    note,
                )

        def on_uncomment(event: Any) -> None:
            comment_id = getattr(event, "comment", None)
            if comment_id:
                callbacks.remove_report_comment(str(comment_id))

        body = ui.doc(
            text,
            key="report-body",
            comment=True,
            comments=comments,
            on_comment=on_comment,
            on_uncomment=on_uncomment,
            max={"w": "86ch"},
        )
    else:
        body = ui.md(text, key="report-body", max={"w": "66ch"})
    return ui.col(tabs, header, body, key="view-reports", gap="md")


def _workspace_sessions(row: WorkspaceRow | None, state: UiState) -> list[dict[str, Any]]:
    if row is None:
        return []
    return list_sessions(row.root)


def _build_workspaces(state: UiState, callbacks: UiCallbacks) -> Any:
    def on_search_clear(event: Any) -> None:
        state.clear_field("workspace-search")
        callbacks.changed()

    search = ui.input(
        state.workspace_query,
        key="workspace-search",
        cursor=state.field_cursor.get("workspace-search"),
        placeholder="Search workspaces…",
        icon="search",
        keys=["/"],
        clear=True,
        on_action={"clear": on_search_clear},
        on_focus=lambda event: callbacks.focus_field("workspace-search", event),
        on_edit=lambda event: callbacks.edit_field("workspace-search", event),
    )
    toolbar = ui.row(
        search,
        ui.button(
            "New Analysis",
            key="new-analysis",
            icon="plus",
            variant="primary",
            on_click=lambda ev: callbacks.open_wizard(),
        ),
        key="workspaces-toolbar",
        justify="between",
        align="center",
    )

    def select_row(event: Any) -> None:
        item = getattr(event, "item", None)
        if isinstance(item, str):
            state.selected_workspace = item
            row = next((r for r in state.workspaces if str(r.root) == item), None)
            if row is not None and row.last_session:
                state.selected_session = row.last_session
            callbacks.changed()

    query = state.workspace_query.strip().lower()
    rows_filtered = [
        row
        for row in state.workspaces
        if not query
        or query in row.name.lower()
        or query in row.sample.lower()
        or query in str(row.route or "").lower()
        or query in str(row.last_session or "").lower()
    ]
    if state.selected_workspace is None and rows_filtered:
        state.selected_workspace = str(rows_filtered[0].root)
        if state.selected_session is None:
            state.selected_session = rows_filtered[0].last_session
    selected_row = next(
        (row for row in rows_filtered if str(row.root) == state.selected_workspace),
        None,
    )
    cols = [
        {"id": "name", "head": "Sample", "grow": 1, "truncate": "middle", "priority": 9},
        {"id": "route", "head": "Route", "priority": 7},
        {"id": "format", "head": "Format", "priority": 5},
        {"id": "stages", "head": "Stages", "align": "end", "mono": True, "priority": 4},
        {"id": "session", "head": "Last session", "mono": True, "priority": 6},
        {"id": "status", "head": "Status", "priority": 8},
        {"id": "findings", "head": "Findings", "align": "end", "mono": True, "priority": 3},
    ]
    rows = []
    for row in rows_filtered:
        status = row.session_status or "idle"
        tone = (
            "error"
            if status in ("failed", "error", "llm.config")
            else ("warning" if status not in ("completed", "idle", None) else "success")
        )
        rows.append(
            {
                "id": str(row.root),
                "cells": {
                    "name": {"text": row.sample, "title": row.name},
                    "route": str(row.route or "-"),
                    "format": f"{row.format} {row.arch}",
                    "stages": str(row.stage_count),
                    "session": row.last_session or "-",
                    "status": {"text": status, "dot": tone},
                    "findings": str(row.findings_count),
                },
            }
        )
    table = ui.table(
        cols,
        rows,
        key="workspaces-table",
        selectable=True,
        selected=str(selected_row.root) if selected_row else None,
        empty="No workspaces match this search" if state.workspaces else "No workspaces yet",
        on_select=select_row,
    )
    if selected_row is None:
        detail = ui.card(
            ui.text([ui.span("Select a workspace to see its sessions and actions.", "muted")]),
            head="No workspace selected",
            icon="folder",
            key="workspace-detail",
            min={"w": "44ch"},
            max={"w": "56ch"},
        )
    else:
        sessions = _workspace_sessions(selected_row, state)
        if state.selected_session is None and sessions:
            state.selected_session = str(sessions[0]["session_id"])
        session_items = []
        for session in sessions[:8]:
            sid = str(session["session_id"])
            details = [ui.span(str(session.get("status") or "unknown"), "muted")]
            if session.get("findings"):
                details.append(ui.span(f"  {session['findings']} findings", "muted"))
            session_items.append(
                ui.item(
                    sid,
                    key=f"session-{sid}",
                    detail=details,
                    value=str(session.get("driver") or ""),
                )
            )
        def select_session(event: Any) -> None:
            item = getattr(event, "item", None)
            if isinstance(item, str):
                state.selected_session = item.removeprefix("session-")
                callbacks.changed()

        session_list = ui.list(
            *session_items,
            key="session-list",
            selected=f"session-{state.selected_session}" if state.selected_session else None,
            empty="No recorded sessions",
            max={"lines": 8},
            on_select=select_session,
        )
        def do_replay(event: Any) -> None:
            callbacks.replay_session(selected_row.root, state.selected_session)

        def do_resume(event: Any) -> None:
            callbacks.resume_workspace(selected_row.root, state.selected_session)

        def do_run_new(event: Any) -> None:
            callbacks.run_workspace(selected_row.root)

        action_row = ui.row(
            ui.button(
                "Replay",
                key="ws-replay",
                size="sm",
                disabled=state.selected_session is None,
                on_click=do_replay,
            ),
            ui.button(
                "Resume",
                key="ws-resume",
                size="sm",
                disabled=state.selected_session is None,
                on_click=do_resume,
            ),
            ui.button(
                "Run New",
                key="ws-run-new",
                size="sm",
                variant="primary",
                on_click=do_run_new,
            ),
            key="workspace-actions",
            gap="xs",
            wrap=True,
        )
        detail_children: list[Any] = [
            ui.kv(
                [
                    ("Workspace", selected_row.name),
                    ("Sample", selected_row.sample),
                    ("Format", f"{selected_row.format} / {selected_row.arch}"),
                    ("Route", selected_row.route or "-"),
                    ("Playbook", _playbook_label(selected_row.route)),
                    ("Stages", str(selected_row.stage_count)),
                    ("Last session", selected_row.last_session or "-"),
                    ("Session status", selected_row.session_status or "-"),
                    ("Findings", str(selected_row.findings_count)),
                ],
                key="workspace-kv",
            ),
            action_row,
            ui.rule("Sessions", key="sessions-rule"),
            session_list,
        ]
        if state.selected_session:
            preview = load_session_preview(
                selected_row.root, state.selected_session, limit=6
            )
            preview_nodes: list[Any] = [
                ui.text(
                    [ui.span("Recent Turns", "muted")],
                    key="session-preview-title",
                )
            ]
            for msg in preview:
                content = " ".join(str(msg.get("content") or "").split())
                if len(content) > 140:
                    content = content[:140] + "..."
                preview_nodes.append(
                    ui.text(
                        [
                            ui.span(f"[{msg.get('index')}] ", "muted"),
                            ui.span(f"{msg.get('role')}: ", "muted"),
                            ui.span(content or "(empty)"),
                        ]
                    )
                )
            if len(preview_nodes) == 1:
                preview_nodes.append(
                    ui.text([ui.span("No conversation archive yet.", "muted")])
                )
            detail_children.append(
                ui.col(*preview_nodes, key="session-preview", gap="xs")
            )
        detail = ui.card(
            *detail_children,
            head=selected_row.sample,
            icon="folder",
            meta=selected_row.name,
            key="workspace-detail",
            min={"w": "44ch"},
            max={"w": "56ch"},
        )
    split = ui.row(
        ui.col(table, key="workspaces-master", grow=1, basis=0),
        detail,
        key="workspaces-split",
        align="stretch",
        gap="lg",
    )
    return ui.col(toolbar, split, key="view-workspaces", gap="md")


def _playbook_label(route: str | None) -> str:
    value = str(route or "unknown").lower()
    if "vmp" in value:
        return "vmp"
    if "themida" in value:
        return "themida"
    if "tvm" in value:
        return "tvm"
    if "apk" in value:
        return "apk"
    if value.startswith("native"):
        return "native"
    if value == "needs_human":
        return "needs_human"
    return "unknown"


def _wrap_questions_approval(
    request_id: str,
    approval: dict[str, Any],
    state: UiState,
    callbacks: UiCallbacks,
    caps: Capabilities,
) -> Any:
    kind = str(approval.get("kind") or "")
    message = str(approval.get("message") or "Approval required")
    options = approval.get("options") if isinstance(approval.get("options"), list) else [
        "native", "vmp", "themida", "tvm", "apk", "stop"
    ]
    if kind == "needs_human" and caps.draws("questions"):
        def on_change(event: Any) -> None:
            item = getattr(event, "item", None)
            value = getattr(event, "value", None)
            if item == "route" and isinstance(value, str):
                callbacks.answer_approval(request_id, "allow", choice=value)

        return ui.questions(
            [
                {
                    "id": "route",
                    "prompt": message,
                    "description": "Choose an explicit route to continue the bootstrap.",
                    "choices": [
                        {"value": str(option), "label": str(option)} for option in options
                    ],
                    "required": True,
                }
            ],
            key=f"approval-{request_id}",
            variant="inline",
            answers={},
            on_change=on_change,
        )
    if kind in ("host_exec", "decode_bytes"):
        title = "Approve decode" if kind == "decode_bytes" else "Approve host execution"
        target = str(
            approval.get("target") or approval.get("stage") or approval.get("tool") or kind
        )
        props: dict[str, Any] = {
            "key": f"approval-{request_id}",
            "name": str(approval.get("tool") or kind),
            "title": title,
            "target": target,
            "target_kind": "text",
            "meta": [
                part
                for part in (
                    str(approval.get("role") or ""),
                    str(approval.get("agent_id") or ""),
                )
                if part
            ],
            "status": "ask",
            "confirm": "scopes",
            "ask": {
                "text": message,
                "scopes": [
                    {"id": "once", "label": "Only this time"},
                    {"id": "session", "label": "For this session"},
                ],
                "always": False,
                "scope": "once",
            },
        }

        def answer(event: Any) -> None:
            act = str(getattr(event, "act", None) or "deny")
            scope = getattr(event, "value", None)
            if act == "deny":
                callbacks.answer_approval(request_id, "deny")
            else:
                callbacks.answer_approval(
                    request_id,
                    "allow",
                    scope=str(scope) if isinstance(scope, str) else "once",
                )

        return ui.node(
            "tool",
            props,
            (),
            on_action={"allow": answer, "deny": answer, "always": answer},
        )
    return ui.card(
        ui.text([ui.span(message, "muted")], key="needs-human-message"),
        ui.row(
            *[
                ui.button(
                    str(option),
                    key=f"route-{option}",
                    size="sm",
                    on_click=lambda ev, value=str(option): callbacks.answer_approval(
                        request_id, "allow", choice=value
                    ),
                )
                for option in options
            ],
            key="needs-human-options",
            gap="xs",
            wrap=True,
        ),
        key=f"approval-{request_id}",
        head="Choose an explicit profile",
        icon="shield",
        tone="warning",
    )


def _build_dock(
    state: UiState, callbacks: UiCallbacks, caps: Capabilities
) -> Any:
    items: list[Any] = []
    for request_id, approval in state.pending_approvals.items():
        items.append(_wrap_questions_approval(request_id, approval, state, callbacks, caps))
    agent_options = [{"value": "", "label": "Auto"}] + [
        {"value": agent.agent_id, "label": agent.agent_id}
        for agent in state.ordered_agents()
        if agent.status in ("running", "pending")
    ]
    available_targets = {option["value"] for option in agent_options}
    target_value = state.steer_target if state.steer_target in available_targets else ""

    def set_target(event: Any) -> None:
        value = getattr(event, "value", None)
        state.steer_target = str(value) if isinstance(value, str) and value else None
        callbacks.changed()

    def submit_steer(event: Any = None) -> None:
        callbacks.send_steer(state.steer_target, state.steer_draft)

    def clear_steer(event: Any) -> None:
        state.clear_field("steer")
        callbacks.changed()

    steer_input = ui.input(
        state.steer_draft,
        key="steer-input",
        cursor=state.field_cursor.get("steer"),
        placeholder="Steer running agents…",
        icon="message",
        keys=["/"],
        on_action={"clear": clear_steer},
        on_focus=lambda event: callbacks.focus_field("steer", event),
        on_edit=lambda event: callbacks.edit_field("steer", event),
    )
    if state.active:
        steer_bar = ui.row(
            ui.select(
                agent_options,
                value=target_value,
                key="steer-target",
                variant="quiet",
                size="sm",
                label="Steer",
                on_change=set_target,
            ),
            steer_input,
            ui.button(
                "Send",
                key="steer-send",
                size="sm",
                keys=["enter"],
                disabled=not state.steer_draft.strip(),
                on_click=submit_steer,
            ),
            key="steer-bar",
            gap="sm",
            align="center",
        )
        items.append(steer_bar)
    status_bar = ui.status(
        ui.seg([ui.span("tab", "key"), ui.span(" views", "muted")], key="hint-views"),
        ui.seg([ui.span("↑↓", "key"), ui.span(" select", "muted")], key="hint-select"),
        ui.seg([ui.span("p", "key"), ui.span(" pause", "muted")], key="hint-pause"),
        ui.seg([ui.span("x", "key"), ui.span(" stop", "muted")], key="hint-stop"),
        ui.seg([ui.span("r", "key"), ui.span(" refresh", "muted")], key="hint-refresh"),
        ui.seg([ui.span("q", "key"), ui.span(" quit", "muted")], key="hint-quit"),
        ui.seg(
            [ui.span(state.current_phase(), "muted")],
            key="hint-phase",
            side="right",
        ),
        key="status-bar",
    )
    items.append(status_bar)
    if state.notice:
        notice = state.notice
        items.append(
            ui.node(
                "toast",
                {
                    "key": "notice",
                    "text": str(notice.get("text") or ""),
                    "sub": notice.get("sub"),
                    "tone": str(notice.get("tone") or "info"),
                },
            )
        )
    return ui.col(*items, key="dock-region", gap="sm")


def _quick_start(state: UiState, callbacks: UiCallbacks) -> Any:
    sample = str(state.launch_wizard.get("sample") or "").strip()
    quick_input = ui.input(
        state.quick_draft,
        key="quick-input",
        cursor=state.field_cursor.get("quick"),
        placeholder="描述分析目标，输入 @ 选择样本文件，Enter 开始…",
        icon="sparkle",
        clear=True,
        on_action={"clear": lambda ev: callbacks.clear_quick()},
        on_focus=lambda event: callbacks.focus_field("quick", event),
        on_edit=lambda event: callbacks.edit_field("quick", event),
    )
    controls = ui.row(
        ui.button(
            "Start",
            key="quick-start",
            variant="primary",
            icon="play",
            keys=["enter"],
            disabled=not sample and not state.quick_draft.strip(),
            on_click=lambda ev: callbacks.start_quick(),
        ),
        ui.button(
            "Advanced",
            key="quick-advanced",
            variant="quiet",
            on_click=lambda ev: callbacks.open_wizard(),
        ),
        key="quick-actions",
        gap="sm",
        align="center",
    )
    children: list[Any] = [ui.row(quick_input, controls, key="quick-row", gap="sm", align="center")]
    if sample:
        children.append(
            ui.row(
                ui.text([ui.span("sample ", "muted"), ui.span(sample, "path")], key="quick-sample"),
                ui.button(
                    "Change",
                    key="quick-sample-change",
                    size="sm",
                    variant="quiet",
                    on_click=lambda ev: callbacks.open_quick_picker(),
                ),
                ui.button(
                    "",
                    key="quick-sample-remove",
                    icon="x",
                    size="sm",
                    variant="quiet",
                    title="Remove sample",
                    on_click=lambda ev: callbacks.remove_quick_sample(),
                ),
                key="quick-sample-row",
                gap="sm",
                align="center",
            )
        )
    else:
        children.append(
            ui.text(
                [ui.span("输入 @ 选择样本文件；Advanced 打开完整启动选项。", "muted")],
                key="quick-hint",
            )
        )
    return ui.card(
        *children,
        key="quick-start-card",
        head="New Analysis",
        icon="sparkle",
        meta="Quick start",
    )


def _quick_picker(state: UiState, callbacks: UiCallbacks) -> Any:
    entries = quick_picker_entries(state.quick_picker_dir, state.quick_picker_query)
    selected = max(0, min(state.quick_picker_selected, max(len(entries) - 1, 0)))
    rows = []
    for index, entry in enumerate(entries):
        name = str(entry.get("name") or "")
        if entry.get("parent"):
            name = ".. (parent)"
        rows.append(
            ui.item(
                name,
                key=f"quick-pick-{index}",
                detail=str(entry.get("detail") or ""),
                icon="folder" if entry.get("is_dir") else "file",
            )
        )

    def choose(event: Any) -> None:
        item = getattr(event, "item", None)
        if not isinstance(item, str) or not item.startswith("quick-pick-"):
            return
        try:
            index = int(item.removeprefix("quick-pick-"))
        except ValueError:
            return
        if 0 <= index < len(entries):
            callbacks.choose_quick_entry(entries[index])

    query_input = ui.input(
        state.quick_picker_query,
        key="quick-picker-input",
        cursor=state.field_cursor.get("quick-picker"),
        placeholder="输入文件名筛选，或粘贴/输入目录路径…",
        mono=True,
        clear=True,
        on_action={"clear": lambda ev: callbacks.clear_quick_picker()},
        on_focus=lambda event: callbacks.focus_field("quick-picker", event),
        on_edit=lambda event: callbacks.edit_field("quick-picker", event),
    )
    list_node = ui.list(
        *rows,
        key="quick-picker-list",
        selected=f"quick-pick-{selected}" if entries else None,
        empty="没有匹配的文件或目录；输入目录路径或粘贴绝对路径",
        max={"lines": 10},
        on_select=choose,
    )
    body = ui.col(
        ui.field(query_input, key="quick-picker-field", label="目录 / 文件", variant="stacked"),
        ui.scroll(list_node, key="quick-picker-scroll", max={"h": "12lines"}),
        key="quick-picker-body",
        gap="sm",
    )
    foot = ui.row(
        ui.text([ui.span("↑↓ 选择 · Enter 打开/选择 · Esc 取消", "muted")], key="quick-picker-hint"),
        ui.button(
            "Cancel",
            key="quick-picker-cancel",
            variant="quiet",
            keys=["escape"],
            on_click=lambda ev: callbacks.close_quick_picker(),
        ),
        key="quick-picker-foot",
        justify="between",
        align="center",
        gap="sm",
    )
    return ui.overlay(
        body,
        key="quick-picker",
        head="选择样本文件",
        icon="file",
        meta=state.quick_picker_dir or str(Path.cwd()),
        modal=True,
        size="lg",
        foot=foot,
        actions={"outside": "close-quick-picker"},
        on_action={
            "close-quick-picker": lambda ev: callbacks.close_quick_picker(),
        },
    )


def _launch_wizard(state: UiState, callbacks: UiCallbacks) -> Any:
    lw = state.launch_wizard

    def update(field: str, value: Any) -> None:
        state.launch_wizard[field] = value
        callbacks.changed()

    def on_input(field: str):
        field_id = {
            "sample": "launch-sample",
            "goal": "launch-goal",
            "model": "launch-model",
            "base_url": "launch-base-url",
            "messages": "launch-messages",
        }.get(field)

        def handler(event: Any) -> None:
            if isinstance(getattr(event, "act", None), str) and event.act == "clear":
                if field_id:
                    state.clear_field(field_id)
                    callbacks.changed()
                else:
                    update(field, "")

        return handler

    workspaces = state.workspaces
    workspace_options = [{"value": "", "label": "New from sample path"}] + [
        {"value": str(row.root), "label": f"{row.name} · {row.sample}"}
        for row in workspaces
    ]
    sample_input = ui.input(
        str(lw.get("sample") or ""),
        key="launch-sample-input",
        cursor=state.field_cursor.get("launch-sample"),
        placeholder="C:\\path\\to\\sample.exe",
        mono=True,
        clear=True,
        on_action={"clear": on_input("sample")},
        on_focus=lambda event: callbacks.focus_field("launch-sample", event),
        on_edit=lambda event: callbacks.edit_field("launch-sample", event),
    )
    workspace_select = ui.select(
        workspace_options,
        value=str(lw.get("workspace") or ""),
        key="launch-workspace",
        variant="field",
        on_change=lambda ev: update("workspace", str(getattr(ev, "value", "") or "")),
    )
    session_options: list[dict[str, str]] = [
        {"value": "", "label": "Latest (last_session) / New"}
    ]
    ws_value = str(lw.get("workspace") or "").strip()
    if ws_value:
        ws_path = Path(ws_value).expanduser()
        if (ws_path / "manifest.json").is_file():
            for row in list_sessions(ws_path):
                sid = str(row.get("session_id") or "")
                if not sid:
                    continue
                session_options.append(
                    {
                        "value": sid,
                        "label": f"{sid} · {row.get('status') or 'unknown'}",
                    }
                )
    session_select = ui.select(
        session_options,
        value=str(lw.get("session_id") or ""),
        key="launch-session-id",
        variant="field",
        on_change=lambda ev: update("session_id", str(getattr(ev, "value", "") or "")),
    )
    def on_mode_change(event: Any) -> None:
        mode = str(getattr(event, "value", "freehand") or "freehand")
        state.launch_wizard["mode"] = mode
        freehand = mode == "freehand"
        state.launch_wizard["bootstrap"] = not freehand
        state.launch_wizard["verify_findings"] = not freehand
        state.launch_wizard["auto_compact"] = not freehand
        callbacks.changed()

    mode_select = ui.select(
        ["freehand", "crew", "solo"],
        value=str(lw.get("mode") or "freehand"),
        key="launch-mode",
        variant="field",
        on_change=on_mode_change,
    )
    profile_select = ui.select(
        ["auto", "native", "vmp", "themida", "tvm", "apk"],
        value=str(lw.get("profile") or "auto"),
        key="launch-profile",
        variant="field",
        on_change=lambda ev: update("profile", str(getattr(ev, "value", "auto") or "auto")),
    )
    provider_select = ui.select(
        ["", "openai", "anthropic"],
        value=str(lw.get("provider") or ""),
        key="launch-provider",
        variant="field",
        placeholder="Default provider",
        on_change=lambda ev: update("provider", str(getattr(ev, "value", "") or "")),
    )
    goal_input = ui.input(
        str(lw.get("goal") or ""),
        key="launch-goal-input",
        cursor=state.field_cursor.get("launch-goal"),
        placeholder="What mechanism should the agents establish?",
        clear=True,
        on_action={"clear": on_input("goal")},
        on_focus=lambda event: callbacks.focus_field("launch-goal", event),
        on_edit=lambda event: callbacks.edit_field("launch-goal", event),
    )
    model_input = ui.input(
        str(lw.get("model") or ""),
        key="launch-model-input",
        cursor=state.field_cursor.get("launch-model"),
        placeholder="Model override (optional)",
        clear=True,
        on_action={"clear": on_input("model")},
        on_focus=lambda event: callbacks.focus_field("launch-model", event),
        on_edit=lambda event: callbacks.edit_field("launch-model", event),
    )
    base_url_input = ui.input(
        str(lw.get("base_url") or ""),
        key="launch-base-url-input",
        cursor=state.field_cursor.get("launch-base-url"),
        placeholder="Base URL override (optional)",
        mono=True,
        clear=True,
        on_action={"clear": on_input("base_url")},
        on_focus=lambda event: callbacks.focus_field("launch-base-url", event),
        on_edit=lambda event: callbacks.edit_field("launch-base-url", event),
    )
    messages_input = ui.input(
        str(lw.get("messages") or ""),
        key="launch-messages-input",
        cursor=state.field_cursor.get("launch-messages"),
        placeholder="Prior turns JSON array or path (optional)",
        mono=True,
        clear=True,
        on_action={"clear": on_input("messages")},
        on_focus=lambda event: callbacks.focus_field("launch-messages", event),
        on_edit=lambda event: callbacks.edit_field("launch-messages", event),
    )

    def toggle_switch(field: str):
        def handler(event: Any) -> None:
            update(field, bool(getattr(event, "value", False)))

        return handler

    switches = ui.col(
        ui.switch(
            "Resume session",
            key="launch-resume",
            on=bool(lw.get("resume", False)),
            hint="Continue the selected or latest session conversation and notebook.",
            on_change=toggle_switch("resume"),
        ),
        ui.switch(
            "Bootstrap stages",
            key="launch-bootstrap",
            on=bool(lw.get("bootstrap", False)),
            hint="Run triage and the selected playbook before the crew.",
            on_change=toggle_switch("bootstrap"),
        ),
        ui.switch(
            "Verify findings",
            key="launch-verify",
            on=bool(lw.get("verify_findings", False)),
            hint="Run the blind verifier after the crew finishes.",
            on_change=toggle_switch("verify_findings"),
        ),
        ui.switch(
            "Hard budget",
            key="launch-hard-budget",
            on=bool(lw.get("hard_budget", False)),
            hint="Hard-stop at 1.0x budgets instead of soft reminders.",
            on_change=toggle_switch("hard_budget"),
        ),
        ui.switch(
            "Auto-compact context",
            key="launch-auto-compact",
            on=bool(lw.get("auto_compact", False)),
            hint="Prune and compact context automatically at 65%/82% thresholds.",
            on_change=toggle_switch("auto_compact"),
        ),
        ui.switch(
            "Allow decode script",
            key="launch-decode",
            on=bool(lw.get("allow_decode_script", False)),
            hint="Permit decode_bytes without per-call approval.",
            on_change=toggle_switch("allow_decode_script"),
        ),
        ui.switch(
            "Allow host execution",
            key="launch-host-exec",
            on=bool(lw.get("allow_host_exec", False)),
            hint="Permit patched-image host execution stages.",
            on_change=toggle_switch("allow_host_exec"),
        ),
        key="launch-switches",
        gap="sm",
    )
    children = [
        ui.col(
            ui.field(sample_input, key="field-sample", label="Sample path", hint="Used only when no workspace is selected.", variant="stacked"),
            ui.field(workspace_select, key="field-workspace", label="Workspace", hint="Reuse an existing workspace or create one from the sample.", variant="stacked"),
            ui.field(session_select, key="field-session", label="Session", hint="Resume a recorded session or leave blank for latest/new.", variant="stacked"),
            ui.row(
                ui.field(mode_select, key="field-mode", label="Mode", variant="stacked", grow=1),
                ui.field(profile_select, key="field-profile", label="Profile", variant="stacked", grow=1),
                key="launch-row-mode",
                gap="md",
            ),
            ui.field(goal_input, key="field-goal", label="Goal", hint="Optional investigation goal.", variant="stacked"),
            ui.field(messages_input, key="field-messages", label="Prior messages", hint="JSON array of {role, content} turns or a path to a JSON file.", variant="stacked"),
            ui.row(
                ui.field(provider_select, key="field-provider", label="Provider", variant="stacked", grow=1),
                ui.field(model_input, key="field-model", label="Model", variant="stacked", grow=1),
                key="launch-row-llm",
                gap="md",
            ),
            ui.field(base_url_input, key="field-base-url", label="Base URL", variant="stacked"),
            switches,
            key="launch-form",
            gap="md",
        )
    ]
    end_button = ui.button(
        "",
        key="close",
        icon="x",
        size="sm",
        variant="quiet",
        title="Close",
        on_click=lambda ev: callbacks.close_wizard(),
    )
    foot = ui.row(
        ui.button(
            "Cancel",
            key="cancel",
            variant="quiet",
            keys=["escape"],
            on_click=lambda ev: callbacks.close_wizard(),
        ),
        ui.button(
            "Start Harness",
            key="start",
            variant="primary",
            keys=["ctrl", "enter"],
            on_click=lambda ev: callbacks.start_harness(dict(state.launch_wizard)),
        ),
        key="foot",
        gap="sm",
        justify="end",
    )
    return ui.overlay(
        *children,
        key="launch-wizard",
        head="New Analysis",
        icon="sparkle",
        meta="Launch XenoAnalyzer Harness",
        modal=True,
        size="md",
        end=end_button,
        foot=foot,
        actions={"outside": "close-wizard"},
        on_action={
            "close-wizard": lambda ev: callbacks.close_wizard(),
        },
    )


def _inspector_sheet(
    state: UiState, callbacks: UiCallbacks, caps: Capabilities
) -> Any:
    inspector = state.inspector
    if not inspector:
        return None
    content = str(inspector.get("content") or "")
    kind = str(inspector.get("kind") or "code")
    if kind == "json" and caps.draws("json"):
        try:
            body = ui.json(json.loads(content), open=2, key="inspector-body")
        except (json.JSONDecodeError, TypeError):
            body = ui.code(content, "json", key="inspector-body", numbers=True)
    elif kind == "markdown":
        body = ui.md(content, key="inspector-body", max={"w": "66ch"})
    else:
        body = ui.code(
            content,
            inspector.get("lang"),
            key="inspector-body",
            numbers=True,
            path=inspector.get("path"),
        )
    close_button = ui.button(
        "",
        key="close",
        icon="x",
        size="sm",
        variant="quiet",
        title="Close inspector",
        on_click=lambda ev: callbacks.close_inspector(),
    )
    return ui.overlay(
        ui.scroll(body, key="inspector-scroll", max={"h": "60lines"}),
        key="inspector",
        head=str(inspector.get("title") or "Inspector"),
        icon="file",
        meta=str(inspector.get("path") or ""),
        side="right",
        modal=True,
        size="lg",
        end=close_button,
        foot=ui.row(
            ui.button(
                "Close",
                key="close-foot",
                variant="quiet",
                keys=["escape"],
                on_click=lambda ev: callbacks.close_inspector(),
            ),
            key="foot",
            gap="sm",
            justify="end",
        ),
    )


def render_view(
    state: UiState, caps: Capabilities, callbacks: UiCallbacks
) -> dict[str, Any]:
    head = _build_head(state, callbacks)
    stats = _build_stats(state)
    tabs = _build_tabs(state, callbacks)
    if state.active_tab == "comms":
        active = _build_comms(state, callbacks)
    elif state.active_tab == "notebook":
        active = _build_notebook(state, callbacks)
    elif state.active_tab == "reports":
        active = _build_reports(state, callbacks, caps)
    elif state.active_tab == "workspaces":
        active = _build_workspaces(state, callbacks)
    elif state.active_tab == "workflow":
        active = _build_workflow(state, callbacks, caps)
    else:
        active = _build_cockpit(state, callbacks)
    main = ui.col(head, stats, tabs, active, key="page", gap="lg")
    dock = _build_dock(state, callbacks, caps)
    layer_nodes: list[Any] = []
    inspector = _inspector_sheet(state, callbacks, caps)
    if inspector is not None:
        layer_nodes.append(inspector)
    if state.launch_wizard_open:
        layer_nodes.append(_launch_wizard(state, callbacks))
    if state.quick_picker_open:
        layer_nodes.append(_quick_picker(state, callbacks))
    view: dict[str, Any] = {"main": main, "dock": dock}
    if layer_nodes:
        view["layer"] = ui.col(*layer_nodes, key="layer-region", gap="md")
    return view
