"""Interactive multi-turn REPL for the Rust harness agent driver."""

from __future__ import annotations

import json
import sys
import uuid
from datetime import datetime
from typing import Any, TextIO

from . import harness as harness_mod
from .errors import XaError
from .harness_archive import (
    export_archive,
    load_archive_messages,
    resolve_session_dir,
)
from .runtime import ExecutionPolicy, WorkflowRuntime
from .workspace import Workspace

_SLASH_HELP = """\
/help                              list slash commands
/status                            show workspace, session, stage and archive status
/history [N]                       show last N archive messages (default 10)
/sessions                          list recorded workspace sessions
/use <session_id>                  switch to an existing session
/new                               start a new session id
/export <markdown|json|jsonl> <path>  export the active session archive
/exit, /quit                       leave the chat REPL"""


def _new_session_id() -> str:
    return f"ses-{datetime.now():%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:6]}"


def run_chat_repl(
    rt: WorkflowRuntime,
    ws: Workspace,
    *,
    driver_kwargs: dict[str, Any],
    policy: ExecutionPolicy,
    session_id: str | None = None,
    resume: bool = False,
    initial_goal: str | None = None,
    json_mode: bool = False,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    if session_id:
        active_sid = str(session_id)
    elif resume:
        last = (ws.manifest.get("harness") or {}).get("last_session")
        if not last:
            raise XaError(
                "resume requires session_id or a workspace with a recorded harness session",
                code="cli.args",
            )
        active_sid = str(last)
    else:
        active_sid = _new_session_id()
    has_existing_session = bool(resume)
    base_kwargs = dict(driver_kwargs)
    pending_messages = base_kwargs.pop("messages", None)

    def run_turn(prompt_text: str) -> dict[str, Any]:
        nonlocal has_existing_session, pending_messages
        kwargs = dict(base_kwargs)
        kwargs["goal"] = prompt_text
        kwargs["resume"] = has_existing_session
        kwargs["messages"] = pending_messages
        drv = harness_mod.create_driver("agent", **kwargs)
        result = harness_mod.HarnessSession(
            rt, drv, ws=ws, policy=policy, session_id=active_sid
        ).run()
        pending_messages = None
        has_existing_session = True
        if json_mode:
            stdout.write(json.dumps(result, ensure_ascii=False) + "\n")
        else:
            extra = result.get("extra") if isinstance(result.get("extra"), dict) else {}
            final = str(extra.get("final_response") or "").strip()
            if final:
                stdout.write(final + "\n")
            else:
                stdout.write(
                    f"[{result.get('session_id')}] stopped: "
                    f"{result.get('stopped_at') or 'complete'}\n"
                )
        stdout.flush()
        return result

    def session_notebook_findings(sid: str) -> int | None:
        try:
            _, sdir = resolve_session_dir(ws, sid)
        except XaError:
            return None
        path = sdir / "notebook.json"
        if not path.is_file():
            return None
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not isinstance(loaded, dict):
            return None
        findings = loaded.get("findings")
        return len(findings) if isinstance(findings, list) else 0

    def archive_total(sid: str) -> int:
        try:
            return int(load_archive_messages(ws, sid, limit=1).get("total") or 0)
        except XaError:
            return 0

    def show_status() -> None:
        stages = ws.manifest.get("stages") or []
        lines = [
            f"workspace: {ws.root}",
            f"session: {active_sid}",
            f"resumed: {str(has_existing_session).lower()}",
            f"stages: {len(stages)}",
        ]
        findings = session_notebook_findings(active_sid)
        if findings is not None:
            lines.append(f"findings: {findings}")
        lines.append(f"archive_messages: {archive_total(active_sid)}")
        stdout.write("\n".join(lines) + "\n")
        stdout.flush()

    def handle_slash(text: str) -> int | None:
        nonlocal active_sid, has_existing_session, pending_messages
        parts = text.split()
        cmd = parts[0]
        if cmd == "/help":
            stdout.write(_SLASH_HELP + "\n")
            stdout.flush()
            return None
        if cmd in ("/exit", "/quit"):
            return 0
        if cmd == "/status":
            show_status()
            return None
        if cmd == "/history":
            limit = 10
            if len(parts) > 1:
                try:
                    limit = int(parts[1])
                except ValueError:
                    stdout.write("history needs a positive integer count\n")
                    stdout.flush()
                    return None
            try:
                probe = load_archive_messages(ws, active_sid, limit=limit)
                total = int(probe.get("total") or 0)
                offset = max(0, total - limit)
                result = (
                    load_archive_messages(
                        ws, active_sid, offset=offset, limit=limit
                    )
                    if offset
                    else probe
                )
            except XaError as exc:
                stdout.write(f"error [{exc.code}]: {exc.message}\n")
                stdout.flush()
                return None
            messages = result.get("messages") or []
            if not messages:
                stdout.write("(no archive messages)\n")
            else:
                lines = []
                for msg in messages:
                    content = str(msg.get("content") or "").replace("\n", " ")
                    if len(content) > 200:
                        content = content[:200] + "..."
                    lines.append(f"[{msg.get('index')}] {msg.get('role')}: {content}")
                stdout.write("\n".join(lines) + "\n")
            stdout.flush()
            return None
        if cmd == "/sessions":
            from .ui.state import list_sessions

            rows = list_sessions(ws.root)
            lines = ["session_id | status | findings | driver"]
            for row in rows:
                lines.append(
                    f"{row.get('session_id')} | {row.get('status') or 'unknown'} | "
                    f"{row.get('findings', 0)} | {row.get('driver') or '-'}"
                )
            if not rows:
                lines.append("(no sessions recorded)")
            stdout.write("\n".join(lines) + "\n")
            stdout.flush()
            return None
        if cmd == "/use":
            if len(parts) < 2:
                stdout.write("usage: /use <session_id>\n")
                stdout.flush()
                return None
            target = parts[1]
            try:
                sid, sdir = resolve_session_dir(ws, target, error_code="cli.args")
            except XaError as exc:
                stdout.write(f"error [{exc.code}]: {exc.message}\n")
                stdout.flush()
                return None
            if not sdir.is_dir():
                stdout.write(f"session not found: {target}\n")
                stdout.flush()
                return None
            active_sid = sid
            has_existing_session = True
            pending_messages = None
            stdout.write(f"switched to session {active_sid}\n")
            stdout.flush()
            return None
        if cmd == "/new":
            active_sid = _new_session_id()
            has_existing_session = False
            pending_messages = None
            stdout.write(f"new session {active_sid}\n")
            stdout.flush()
            return None
        if cmd == "/export":
            if len(parts) != 3:
                stdout.write("usage: /export <markdown|json|jsonl> <ws-rel-path>\n")
                stdout.flush()
                return None
            try:
                result = export_archive(
                    ws, active_sid, fmt=parts[1], out_path=parts[2]
                )
            except XaError as exc:
                stdout.write(f"error [{exc.code}]: {exc.message}\n")
                stdout.flush()
                return None
            stdout.write(
                f"exported {result.get('count', 0)} messages to {result.get('out')}\n"
            )
            stdout.flush()
            return None
        stdout.write("unknown command; type /help\n")
        stdout.flush()
        return None

    interrupts = 0

    def bump_interrupt() -> int | None:
        nonlocal interrupts
        interrupts += 1
        if interrupts >= 2:
            stderr.write("interrupted twice; exiting\n")
            stderr.flush()
            return 130
        stderr.write("interrupted (press Ctrl+C again to exit)\n")
        stderr.flush()
        return None

    if initial_goal:
        run_turn(initial_goal)

    is_tty = bool(getattr(stdin, "isatty", lambda: False)())
    while True:
        try:
            if is_tty:
                stdout.write("xa> ")
                stdout.flush()
            line = stdin.readline()
        except KeyboardInterrupt:
            code = bump_interrupt()
            if code is not None:
                return code
            continue
        if line == "":
            return 0
        interrupts = 0
        text = line.strip()
        if not text:
            continue
        try:
            if text.startswith("/"):
                code = handle_slash(text)
                if code is not None:
                    return code
                continue
            run_turn(text)
        except KeyboardInterrupt:
            code = bump_interrupt()
            if code is not None:
                return code
        except XaError as exc:
            stderr.write(f"error [{exc.code}]: {exc.message}\n")
            stderr.flush()
    return 0
