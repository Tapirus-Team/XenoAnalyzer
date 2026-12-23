from __future__ import annotations

import json
import queue
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from tern_sdk import Capabilities, Key, plain

from .. import __version__
from ..config import Settings
from ..errors import GateError, XaError
from ..harness import HarnessEvent, HarnessSession, _safe_session_name
from ..runtime import ExecutionPolicy, WorkflowRuntime
from ..tools.xaharness import RustAgentDriver
from ..util import ensure_under, write_json_atomic
from ..workspace import Workspace
from .state import INPUT_FIELD_NODE_KEYS, UiState, _playbook_for_route, _route_from_manifest
from .views import UiCallbacks, render_view

_TAB_IDS = ("cockpit", "comms", "notebook", "reports", "workspaces", "workflow")


def _ensure_ascii_wire() -> None:
    try:
        from tern_sdk import wire
    except ImportError:
        return
    if getattr(wire.dumps, "_xa_ascii", False):
        return

    def dumps(value: Any) -> str:
        return json.dumps(
            value, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        )

    dumps._xa_ascii = True
    wire.dumps = dumps


@dataclass
class UiLaunchOptions:
    ws: str | None = None
    sample: str | None = None
    autorun: bool = False
    goal: str | None = None
    mode: str = "freehand"
    profile: str = "auto"
    driver: str = "agent"
    model: str | None = None
    provider: str | None = None
    base_url: str | None = None
    api_key: str | None = None
    reasoning_effort: str | None = None
    max_tokens_budget: int | None = None
    max_tool_calls: int | None = None
    max_wall_sec: int | None = None
    max_steps: int | None = None
    session_id: str | None = None
    messages: str | None = None
    resume: bool = False
    allow_decode_script: bool = False
    allow_host_exec: bool = False
    bootstrap: bool | None = None
    verify_findings: bool | None = None
    hard_budget: bool = False
    auto_compact: bool | None = None
    verify: bool = False
    baseline: list[str] | None = None
    workspaces_root: str | None = None
    no_tty: bool = False
    mouse: bool = False


class HarnessUiApp:
    def __init__(
        self,
        options: UiLaunchOptions,
        *,
        settings: Settings | None = None,
        driver_factory: Callable[..., Any] | None = None,
    ) -> None:
        self.options = options
        self.settings = settings or Settings.load()
        if options.workspaces_root:
            root = Path(options.workspaces_root).expanduser()
        elif options.sample:
            root = self.settings.workspace_root_for(options.sample)
        elif options.ws and (
            Path(options.ws).expanduser() / "manifest.json"
        ).is_file():
            root = Path(options.ws).expanduser().resolve().parent
        else:
            root = Path(self.settings.workspaces)
        self.state = UiState(workspaces_root=root, mouse=bool(options.mouse))
        self.driver_factory = driver_factory
        self.control_queue: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self.event_queue: queue.Queue[Any] = queue.Queue()
        self.runtime: WorkflowRuntime | None = None
        self.workspace: Workspace | None = None
        self.session_thread: threading.Thread | None = None
        self.session_result: dict[str, Any] | None = None
        self._session_done = False
        self._running = True
        self._quit_confirm = False
        self._dirty = True
        self._last_render = 0.0
        self._session: Any = None
        self._surface: Any = None
        self._focused_node_id: str | None = None
        self._explicit_sid_used = False
        self._callbacks = UiCallbacks(
            self.state,
            on_render=self._mark_dirty,
            on_control=self._send_control,
            on_refresh=self._refresh,
            on_start=self._start_from_launch,
            on_replay=self.replay_session,
            on_resume_workspace=self.resume_workspace,
            on_run_workspace=self.run_workspace,
            on_comment=self._persist_comment_meta,
            on_quit=self._request_quit,
        )
        self._initialize()

    def _initialize(self) -> None:
        mode = self.options.mode or "freehand"
        is_freehand = mode == "freehand"
        bootstrap = (
            not is_freehand if self.options.bootstrap is None else bool(self.options.bootstrap)
        )
        verify_findings = (
            not is_freehand
            if self.options.verify_findings is None
            else bool(self.options.verify_findings)
        )
        auto_compact = (
            not is_freehand
            if self.options.auto_compact is None
            else bool(self.options.auto_compact)
        )
        self.state.mode = mode
        self.state.launch_wizard = {
            "sample": self.options.sample or "",
            "workspace": self.options.ws or "",
            "resume": bool(self.options.resume),
            "session_id": str(self.options.session_id or ""),
            "messages": str(self.options.messages or ""),
            "mode": mode,
            "profile": self.options.profile or "auto",
            "goal": self.options.goal or "",
            "model": self.options.model or "",
            "provider": self.options.provider or "",
            "base_url": self.options.base_url or "",
            "bootstrap": bootstrap,
            "verify_findings": verify_findings,
            "hard_budget": bool(self.options.hard_budget),
            "auto_compact": auto_compact,
            "allow_decode_script": bool(self.options.allow_decode_script),
            "allow_host_exec": bool(self.options.allow_host_exec),
        }
        self.state.scan_workspaces()
        if self.options.ws:
            ws_root = Path(self.options.ws).expanduser().resolve()
            if (ws_root / "manifest.json").is_file():
                self.state.load_workspace_session(ws_root, self.options.session_id)
                self.state.selected_workspace = str(ws_root)
                if self.state.session_id:
                    self.state.selected_session = self.state.session_id
            else:
                self.state.notice = {
                    "text": f"Workspace not found: {self.options.ws}",
                    "tone": "error",
                }

    def _mark_dirty(self) -> None:
        self._dirty = True

    def _thread_alive(self) -> bool:
        return self.session_thread is not None and self.session_thread.is_alive()

    def _send_control(self, payload: dict[str, Any]) -> None:
        self.control_queue.put_nowait(payload)

    def _refresh(self) -> None:
        self.state.refresh_outputs()
        self.state.scan_workspaces()

    def _persist_comment_meta(self, note: str, comment_id: str) -> None:
        del note, comment_id
        self._persist_comments()

    def _persist_comments(self) -> None:
        if self.state.ws_root is None or not self.state.session_id:
            return
        rel = (
            f"artifacts/harness/{_safe_session_name(self.state.session_id)}/"
            "ui-comments.json"
        )
        try:
            path = ensure_under(self.state.ws_root, rel)
            write_json_atomic(path, {"comments": self.state.report_comments})
        except XaError:
            pass

    def _new_session_id(self) -> str:
        if self.options.session_id and not self._explicit_sid_used:
            self._explicit_sid_used = True
            return self.options.session_id
        return f"ses-{datetime.now():%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:6]}"

    def _build_workspace(self, options: dict[str, Any]) -> Workspace:
        ws_value = str(options.get("workspace") or self.options.ws or "").strip()
        sample_value = str(options.get("sample") or self.options.sample or "").strip()
        if ws_value:
            path = Path(ws_value).expanduser()
            if (path / "manifest.json").is_file():
                return Workspace.open(path)
            if not sample_value:
                return Workspace.open(path)
        if sample_value:
            return Workspace.create(
                sample_value, self.settings.workspace_root_for(sample_value)
            )
        raise XaError(
            "harness ui needs --ws or --sample to start a session",
            code="cli.args",
        )

    def _prepare_session(
        self, options: dict[str, Any], *, interactive: bool
    ) -> tuple[Workspace, WorkflowRuntime, Any, ExecutionPolicy, str]:
        ws = self._build_workspace(options)
        policy = ExecutionPolicy(
            allow_host_exec=bool(options.get("allow_host_exec")),
            max_steps=int(self.options.max_steps or 40),
            allow_decode_script=bool(options.get("allow_decode_script")),
            workspace_root=ws.root,
        )
        rt = WorkflowRuntime(self.settings)
        explicit_sid = str(options.get("session_id") or "").strip() or None
        resume = bool(options.get("resume", self.options.resume))
        sid: str | None = explicit_sid
        if sid is None and self.options.session_id and (
            not self._explicit_sid_used or resume
        ):
            sid = str(self.options.session_id)
        if sid is None and resume:
            last_session = (ws.manifest.get("harness") or {}).get("last_session")
            if last_session:
                sid = str(last_session)
        if sid is None:
            if resume:
                raise XaError(
                    "resume requires session_id or a workspace with a recorded harness session",
                    code="bad-param",
                )
            sid = self._new_session_id()
        if self.options.session_id and sid == self.options.session_id:
            self._explicit_sid_used = True
        mode = options.get("mode") or self.options.mode or "freehand"
        is_freehand = mode == "freehand"
        bootstrap = options.get("bootstrap")
        if bootstrap is None:
            bootstrap = not is_freehand
        verify_findings = options.get("verify_findings")
        if verify_findings is None:
            verify_findings = not is_freehand
        auto_compact = options.get("auto_compact")
        if auto_compact is None:
            auto_compact = not is_freehand
        messages_value = options.get("messages") or self.options.messages or None
        kwargs: dict[str, Any] = {
            "goal": options.get("goal") or self.options.goal,
            "messages": messages_value,
            "resume": resume,
            "mode": mode,
            "profile": options.get("profile") or self.options.profile or "auto",
            "baseline": self.options.baseline,
            "verify": bool(self.options.verify),
            "bootstrap": bool(bootstrap),
            "verify_findings": bool(verify_findings),
            "hard_budget": bool(options.get("hard_budget", self.options.hard_budget)),
            "auto_compact": bool(auto_compact),
            "model": options.get("model") or self.options.model,
            "provider": options.get("provider") or self.options.provider,
            "base_url": options.get("base_url") or self.options.base_url,
            "api_key": self.options.api_key,
            "reasoning_effort": self.options.reasoning_effort,
            "max_tokens_budget": self.options.max_tokens_budget,
            "max_tool_calls": self.options.max_tool_calls,
            "max_wall_sec": self.options.max_wall_sec,
            "max_steps": self.options.max_steps,
            "registry": rt.registry,
            "settings": rt.settings,
        }
        if self.driver_factory is not None:
            if interactive:
                kwargs["interactive"] = True
                kwargs["control_queue"] = self.control_queue
            driver = self.driver_factory(**kwargs)
        elif self.options.driver == "agent":
            if interactive:
                kwargs["interactive"] = True
                kwargs["control_queue"] = self.control_queue
            driver = RustAgentDriver(**kwargs)
        else:
            from ..harness import create_driver

            driver = create_driver(
                self.options.driver,
                profile=kwargs["profile"],
                registry=rt.registry,
            )
        return ws, rt, driver, policy, sid

    def _start_live_session(self, options: dict[str, Any] | None = None) -> bool:
        if self._thread_alive():
            self.state.notice = {
                "text": "A harness session is already running",
                "tone": "warning",
            }
            self._dirty = True
            return False
        opts = dict(options or self.state.launch_wizard)
        try:
            ws, rt, driver, policy, sid = self._prepare_session(opts, interactive=True)
        except (XaError, GateError) as exc:
            self.state.notice = {
                "text": "Cannot start harness",
                "sub": getattr(exc, "message", str(exc)),
                "tone": "error",
            }
            self._dirty = True
            return False
        self.runtime = rt
        self.workspace = ws
        self.session_result = None
        self._session_done = False
        self._running = True
        self._quit_confirm = False
        self.state.reset_runtime()
        self.state.ws_root = ws.root
        self.state.manifest = dict(ws.manifest)
        self.state.session_id = sid
        self.state.driver = "agent"
        self.state.mode = str(opts.get("mode") or self.options.mode or "freehand")
        self.state.profile = str(opts.get("profile") or self.options.profile or "auto")
        self.state.goal = str(opts.get("goal") or self.options.goal or "")
        self.state.route = _route_from_manifest(ws.manifest)
        self.state.playbook = _playbook_for_route(self.state.route)
        self.state.active = True
        self.state.started_at = time.time()
        self.state.selected_workspace = str(ws.root)
        self.state.refresh_outputs()
        self._dirty = True
        thread = threading.Thread(
            target=self._run_session_worker,
            args=(rt, driver, ws, policy, sid),
            name="xa-ui-session",
            daemon=True,
        )
        self.session_thread = thread
        thread.start()
        return True

    def _start_from_launch(self, options: dict[str, Any]) -> None:
        self._start_live_session(options)

    def _run_session_worker(
        self,
        runtime: WorkflowRuntime,
        driver: Any,
        ws: Workspace,
        policy: ExecutionPolicy,
        session_id: str,
    ) -> None:
        result: dict[str, Any]
        try:
            session = HarnessSession(
                runtime,
                driver,
                ws=ws,
                policy=policy,
                session_id=session_id,
                event_sink=self.event_queue.put,
            )
            result = session.run()
        except BaseException as exc:  # noqa: BLE001 - surface a clean failed session
            result = {
                "ok": False,
                "ws": str(ws.root),
                "session_id": session_id,
                "driver": getattr(driver, "name", "agent"),
                "profile": getattr(driver, "profile", "auto"),
                "stages_run": [],
                "stopped_at": "agent.error",
                "note": f"{type(exc).__name__}: {exc}",
                "report": "reports/report.md",
                "transcript": (
                    f"artifacts/harness/{_safe_session_name(session_id)}/"
                    "transcript.jsonl"
                ),
                "exit_code": 1,
                "failed": True,
                "extra": {
                    "error": {
                        "ok": False,
                        "code": "agent.error",
                        "message": str(exc),
                    }
                },
            }
        self.session_result = result
        self.event_queue.put({"kind": "ui.session_done", "data": {"result": result}})

    def _drain_events(self) -> bool:
        applied = False
        while True:
            try:
                item = self.event_queue.get_nowait()
            except queue.Empty:
                break
            if isinstance(item, HarnessEvent):
                self.state.apply_harness_event(item)
                applied = True
            elif isinstance(item, dict):
                kind = item.get("kind")
                self.state.apply_event(item)
                if kind == "ui.session_done":
                    self._session_done = True
                    self.state.refresh_outputs()
                    self.state.scan_workspaces()
                applied = True
        if applied:
            self._dirty = True
        return applied

    def replay_session(self, ws_root: Path, session_id: str | None) -> None:
        if self._thread_alive():
            self.state.notice = {
                "text": "Cannot replay while a session is running",
                "tone": "warning",
            }
            self._dirty = True
            return
        self.state.load_workspace_session(ws_root, session_id)
        self.state.selected_workspace = str(ws_root)
        self.state.selected_session = session_id or self.state.session_id
        self.state.active_tab = "overview"
        self._dirty = True

    def resume_workspace(self, ws_root: Path, session_id: str | None = None) -> None:
        lw = dict(self.state.launch_wizard)
        lw["workspace"] = str(ws_root)
        lw["sample"] = ""
        lw["resume"] = True
        lw["session_id"] = str(session_id or "")
        self.state.launch_wizard = lw
        self.state.launch_wizard_open = True
        self.state.focused_field = None
        self.state.selected_workspace = str(ws_root)
        if session_id:
            self.state.selected_session = session_id
        self._dirty = True

    def run_workspace(self, ws_root: Path) -> None:
        if self._thread_alive():
            self.state.notice = {
                "text": "A harness session is already running",
                "tone": "warning",
            }
            self._dirty = True
            return
        options = dict(self.state.launch_wizard)
        options["workspace"] = str(ws_root)
        options["sample"] = ""
        if not options.get("goal"):
            options["goal"] = self.options.goal or ""
        self._start_live_session(options)

    def _request_quit(self) -> None:
        if self._thread_alive():
            if not self._quit_confirm:
                self._quit_confirm = True
                self.state.notice = {
                    "text": "Session is running",
                    "sub": "Press q again to cancel the run and quit",
                    "tone": "warning",
                }
                self._dirty = True
                return
            self._send_control({"type": "control.cancel", "reason": "user quit"})
            self._running = False
            return
        self._running = False

    def _exit_code(self) -> int:
        if isinstance(self.session_result, dict):
            try:
                return int(self.session_result.get("exit_code", 0) or 0)
            except (TypeError, ValueError):
                return 0
        return 0

    def _is_live_mode(self) -> bool:
        return bool(self.options.autorun or self.options.sample)

    def _focus_target_node(self, surface: Any, field: str | None) -> str | None:
        node_key = INPUT_FIELD_NODE_KEYS.get(field or "")
        if not node_key:
            return None
        for tree in (getattr(surface, "_nodes", None) or {}).values():
            if tree.kind == "input" and tree.props.get("key") == node_key:
                return tree.id
        return None

    def _render(self, surface: Any, *, force: bool = False) -> None:
        if surface is None or getattr(surface, "closed", False):
            return
        caps = self._session.caps if self._session is not None else Capabilities()
        view = render_view(self.state, caps, self._callbacks)
        surface.render(view)
        desired_focus = self._focus_target_node(surface, self.state.focused_field)
        if desired_focus != self._focused_node_id:
            focus = getattr(surface, "focus", None)
            if callable(focus):
                focus(desired_focus)
            self._focused_node_id = desired_focus
        self._dirty = False
        self._last_render = time.monotonic()

    def _cycle_tab(self, step: int) -> None:
        try:
            index = _TAB_IDS.index(self.state.active_tab)
        except ValueError:
            index = 0
        self.state.active_tab = _TAB_IDS[(index + step) % len(_TAB_IDS)]
        self._dirty = True

    def _append_to_focus(self, text: str) -> bool:
        field = self.state.focused_field
        if not field:
            return False
        self.state.insert_field_text(field, text)
        return True

    def _backspace_focus(self) -> bool:
        field = self.state.focused_field
        if not field:
            return False
        self.state.backspace_field(field)
        return True

    def _clear_focus_value(self) -> None:
        field = self.state.focused_field
        if field:
            self.state.clear_field(field)

    def _handle_key(self, key: Key) -> None:
        self._dirty = True
        if key.ctrl and key.name == "enter" and self.state.launch_wizard_open:
            self._callbacks.start_harness(dict(self.state.launch_wizard))
            return
        if key.ctrl and key.name == "c":
            self._request_quit()
            return
        if key.ctrl and key.shift and key.name == "n":
            self._callbacks.open_wizard()
            return
        if self.state.quick_picker_open:
            if key.name == "escape":
                self._callbacks.close_quick_picker()
                return
            if key.name in ("up", "k"):
                self._callbacks.move_quick_picker(-1)
                return
            if key.name in ("down", "j"):
                self._callbacks.move_quick_picker(1)
                return
            if key.name in ("enter", "tab"):
                self._callbacks.activate_quick_picker()
                return
        field = self.state.focused_field
        if field:
            if key.name == "escape":
                self.state.focused_field = None
                return
            if key.name == "enter":
                if field == "steer":
                    self._callbacks.send_steer(
                        self.state.steer_target, self.state.steer_draft
                    )
                elif field == "quick":
                    if key.shift:
                        self._append_to_focus("\n")
                    else:
                        self._callbacks.start_quick()
                return
            if key.name == "backspace":
                self._backspace_focus()
                return
            if key.ctrl and key.name == "u":
                self._clear_focus_value()
                return
            if key.name == "paste" and key.text:
                self._append_to_focus(key.text)
                return
            if key.name == "space":
                self._append_to_focus(" ")
                return
            if key.text and not key.ctrl and not key.alt and not key.meta:
                self._append_to_focus(key.text)
                return
            if key.name in ("up", "down", "left", "right", "home", "end", "delete"):
                return
            self.state.focused_field = None
        if key.ctrl and key.name == "enter":
            return
        if (key.name == "@" or key.text == "@") and not self.state.active:
            self._callbacks.focus_quick_start()
            self.state.insert_field_text("quick", "@")
            return
        if key.name == "q":
            self._request_quit()
            return
        if key.name == "escape":
            if self.state.launch_wizard_open:
                self._callbacks.close_wizard()
            elif self.state.inspector:
                self._callbacks.close_inspector()
            elif self._quit_confirm:
                self._quit_confirm = False
                self.state.notice = None
            elif self.state.notice:
                self.state.notice = None
            return
        if key.name == "tab" or key.name in ("[", "]"):
            step = -1 if (key.shift or key.name == "[") else 1
            self._cycle_tab(step)
            return
        if (
            key.name.isdigit()
            and 1 <= int(key.name) <= len(_TAB_IDS)
            and not key.ctrl
        ):
            self.state.active_tab = _TAB_IDS[int(key.name) - 1]
            return
        if key.name == "n":
            self._callbacks.focus_quick_start()
            return
        if key.name == "p":
            self._callbacks.toggle_pause()
            return
        if key.name == "x":
            self._callbacks.cancel()
            return
        if key.name == "r":
            self._callbacks.refresh()
            return
        if key.name == "/":
            if self.state.active_tab == "workspaces":
                self.state.focus_field("workspace-search")
            elif self.state.active or self.state.pending_approvals:
                self.state.focus_field("steer")
            return
        if key.name in ("up", "k", "down", "j"):
            delta = -1 if key.name in ("up", "k") else 1
            self._move_selection(delta)
            return

    def _move_selection(self, delta: int) -> None:
        if self.state.active_tab == "cockpit":
            agents = self.state.ordered_agents()
            if not agents:
                return
            ids = [agent.agent_id for agent in agents]
            current = self.state.selected_agent or (
                self.state.primary_agent().agent_id
                if self.state.primary_agent() is not None
                else ids[0]
            )
            index = ids.index(current) if current in ids else 0
            self.state.selected_agent = ids[(index + delta) % len(ids)]
            return
        if self.state.active_tab == "notebook":
            kind = self.state.notebook_filter
            items = list(self.state.notebook.get(kind, []))
            if kind == "findings" and self.state.notebook_status_filter != "all":
                items = [
                    item
                    for item in items
                    if str((item.get("verification") or {}).get("status") or "unverified")
                    == self.state.notebook_status_filter
                ]
            if not items:
                return
            ids = [
                str(item.get("id") or f"negative-{index}")
                if kind != "negative_results"
                else f"negative-{index}"
                for index, item in enumerate(items)
            ]
            current = self.state.selected_note_id or ids[0]
            index = ids.index(current) if current in ids else 0
            self.state.selected_note_id = ids[(index + delta) % len(ids)]
            return
        if self.state.active_tab == "workspaces":
            rows = self.state.workspaces
            if not rows:
                return
            ids = [str(row.root) for row in rows]
            current = self.state.selected_workspace or ids[0]
            index = ids.index(current) if current in ids else 0
            self.state.selected_workspace = ids[(index + delta) % len(ids)]
            row = rows[(index + delta) % len(rows)]
            self.state.selected_session = row.last_session

    def _handle_event(self, event: Any) -> None:
        self._dirty = True
        ev = getattr(event, "ev", None)
        act = getattr(event, "act", None)
        if ev == "action" and isinstance(act, str):
            if act in ("new", "open-wizard"):
                self._callbacks.open_wizard()
            elif act == "close-wizard":
                self._callbacks.close_wizard()
            elif act == "close-quick-picker":
                self._callbacks.close_quick_picker()
            elif act == "refresh":
                self._callbacks.refresh()
            elif act == "pause":
                self._callbacks.toggle_pause()
            elif act == "stop":
                self._callbacks.cancel()

    def _handle_input(self, item: Any) -> None:
        if isinstance(item, Key):
            self._handle_key(item)
        elif hasattr(item, "ev"):
            self._handle_event(item)

    def _loop(self, session: Any, surface: Any) -> None:
        while self._running:
            if getattr(session, "closed", False):
                break
            for item in session.input(timeout=0.05):
                self._handle_input(item)
                if not self._running:
                    break
            self._drain_events()
            now = time.monotonic()
            if self._dirty and now - self._last_render >= 0.05:
                self._render(surface)
            if getattr(session, "_eof", False):
                break

    def _cleanup_thread(self, surface: Any | None = None) -> None:
        if self._thread_alive():
            self._send_control({"type": "control.cancel", "reason": "ui shutdown"})
            assert self.session_thread is not None
            self.session_thread.join(timeout=5.0)
        self._drain_events()
        if surface is not None and not getattr(surface, "closed", False):
            self._render(surface, force=True)

    def _cleanup_runtime(self) -> None:
        if self._thread_alive():
            return
        if self.runtime is not None:
            try:
                self.runtime.close()
            except Exception:  # noqa: BLE001 - best effort cleanup
                pass
            self.runtime = None

    def run_with_session(self, session: Any) -> int:
        _ensure_ascii_wire()
        self._session = session
        self._running = True
        try:
            with session:
                surface = session.open(
                    mode="screen",
                    title="XA Harness",
                    font="sans",
                    closable=True,
                )
                with surface:
                    self._surface = surface
                    self._focused_node_id = None
                    if self._is_live_mode() and not self._thread_alive():
                        self._start_live_session()
                    elif not self.state.focused_field:
                        self.state.focus_field("quick")
                    self._render(surface, force=True)
                    self._loop(session, surface)
                    self._cleanup_thread(surface)
                    return self._exit_code()
        finally:
            self._surface = None
            self._focused_node_id = None
            self._session = None
            self._cleanup_runtime()

    def _run_plain(self) -> int:
        if self._is_live_mode():
            ws, rt, driver, policy, sid = self._prepare_session(
                dict(self.state.launch_wizard), interactive=False
            )
            print(
                "No Tern surface protocol detected; running harness in plain mode.",
                flush=True,
            )

            def sink(event: HarnessEvent) -> None:
                self.state.apply_harness_event(event)
                print(
                    json.dumps(
                        {
                            "seq": event.seq,
                            "ts": event.ts,
                            "kind": event.kind,
                            "data": event.data,
                        },
                        ensure_ascii=False,
                    ),
                    flush=True,
                )

            try:
                result = HarnessSession(
                    rt,
                    driver,
                    ws=ws,
                    policy=policy,
                    session_id=sid,
                    event_sink=sink,
                ).run()
            finally:
                rt.close()
            self.state.ws_root = ws.root
            self.state.session_id = sid
            self.state.refresh_outputs()
            return int(result.get("exit_code", 0) or 0)
        view = render_view(self.state, Capabilities(), self._callbacks)
        print(plain(view), flush=True)
        return 0

    def run(self) -> int:
        if self.options.no_tty:
            return self._run_plain()
        import tern_sdk

        _ensure_ascii_wire()
        features = ("edit",) if self.options.mouse else ()
        session = tern_sdk.connect(
            app="xenoanalyzer-harness", version=__version__, features=features
        )
        if session is None:
            return self._run_plain()
        return self.run_with_session(session)


def run_ui(options: UiLaunchOptions) -> int:
    app = HarnessUiApp(options)
    try:
        return app.run()
    except KeyboardInterrupt:
        return 130
