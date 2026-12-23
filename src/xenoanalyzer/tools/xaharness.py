"""Thin adapter: drive the Rust ``xa-harness serve`` process over JSONL stdio."""

from __future__ import annotations

import collections
import json
import os
import queue
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from ..errors import GateError, XaError


def parse_messages(raw: Any) -> list[dict[str, str]] | None:
    """Normalize inline/file JSON turns into [{role, content}] for xa-harness."""
    if raw is None:
        return None
    if isinstance(raw, str):
        text = raw
        candidate = Path(raw).expanduser()
        if candidate.is_file():
            text = candidate.read_text(encoding="utf-8")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise XaError(
                f"messages must be JSON or a path to a JSON file: {exc}",
                code="bad-param",
            ) from exc
    else:
        data = raw
    if isinstance(data, dict):
        data = data.get("messages")
    if not isinstance(data, list):
        raise XaError(
            "messages must be a list of {role, content} turns or {\"messages\": [...]}",
            code="bad-param",
        )
    turns: list[dict[str, str]] = []
    for index, item in enumerate(data):
        if not isinstance(item, dict):
            raise XaError(f"messages[{index}] must be an object", code="bad-param")
        role = str(item.get("role") or "").strip().lower()
        if role not in ("user", "assistant", "human", "ai"):
            raise XaError(
                f"messages[{index}].role must be user or assistant, got {role!r}",
                code="bad-param",
            )
        content = item.get("content", item.get("text"))
        if not isinstance(content, str):
            raise XaError(
                f"messages[{index}].content must be a string", code="bad-param"
            )
        turns.append({"role": role, "content": content})
    return turns


class RustAgentDriver:
    """LLM agent harness powered by the Rust xa-harness engine."""

    name = "agent"

    def __init__(
        self,
        *,
        goal: str | None = None,
        messages: Any = None,
        resume: bool = False,
        mode: str = "freehand",
        profile: str = "auto",
        baseline: list[str] | None = None,
        verify: bool = False,
        bootstrap: bool | None = None,
        verify_findings: bool | None = None,
        skip_capabilities: bool = False,
        hard_budget: bool = False,
        auto_compact: bool | None = None,
        model: str | None = None,
        provider: str | None = None,
        base_url: str | None = None,
        api_key: str | None = None,
        reasoning_effort: str | None = None,
        max_tokens_budget: int | None = None,
        max_tool_calls: int | None = None,
        max_wall_sec: int | None = None,
        max_steps: int | None = None,
        registry: Any = None,
        settings: Any = None,
        interactive: bool = False,
        control_queue: queue.Queue[dict[str, Any] | None] | None = None,
    ) -> None:
        self.goal = goal
        self.messages = parse_messages(messages)
        self.resume = bool(resume)
        self.mode = mode
        self.profile = profile
        self.baseline = list(baseline) if baseline else None
        self.verify = bool(verify)
        self.bootstrap = bootstrap
        self.verify_findings = verify_findings
        self.skip_capabilities = bool(skip_capabilities)
        self.hard_budget = bool(hard_budget)
        self.auto_compact = auto_compact
        self.model = model
        self.provider = provider
        self.base_url = base_url
        self.api_key = api_key
        self.reasoning_effort = reasoning_effort
        self.max_tokens_budget = max_tokens_budget
        self.max_tool_calls = max_tool_calls
        self.max_wall_sec = max_wall_sec
        self.max_steps = max_steps
        self.registry = registry
        self.settings = settings
        self.interactive = bool(interactive)
        self.control_queue = control_queue

    def _config_toml_path(self, session: Any) -> str | None:
        settings = self.settings or getattr(session.runtime, "settings", None)
        repo = getattr(settings, "repo", None) or Path(__file__).resolve().parents[3]
        candidates = [
            Path(repo) / "config" / "xenoanalyzer.toml",
            Path.home() / ".xenoanalyzer" / "config" / "xenoanalyzer.toml",
        ]
        home = os.environ.get("XA_HOME")
        if home:
            candidates.insert(0, Path(home) / "config" / "xenoanalyzer.toml")
        for path in candidates:
            if path.is_file():
                return str(path)
        return None

    def _repo_root(self, session: Any) -> str:
        settings = self.settings or getattr(session.runtime, "settings", None)
        repo = getattr(settings, "repo", None)
        if repo is not None:
            return str(repo)
        return str(Path(__file__).resolve().parents[3])

    def _failure(
        self,
        session: Any,
        stopped_at: str,
        note: str,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return {
            "stages_run": [],
            "stopped_at": stopped_at,
            "note": note,
            "failed": True,
            "analysis_report": None,
            "notebook": None,
            "extra": dict(extra or {}),
        }

    def run_session(self, session: Any) -> dict[str, Any]:
        try:
            exe = session.runtime.toolchain.path("xa-harness")
        except GateError as exc:
            session.append_event(
                "agent.gate",
                {
                    "gate": exc.gate,
                    "code": exc.code,
                    "message": exc.message,
                },
            )
            return self._failure(
                session,
                "tool.xa-harness",
                f"{exc.code}: {exc.message}",
                {"error": exc.to_dict()},
            )
        except XaError as exc:
            return self._failure(
                session,
                exc.code,
                f"{exc.code}: {exc.message}",
                {"error": exc.to_dict()},
            )

        policy = session.policy
        try:
            catalog = session.runtime.catalog(include_schemas=False)
        except Exception:  # noqa: BLE001 - catalog is advisory metadata
            catalog = {}
        init_message = {
            "type": "session.init",
            "ws_root": str(session.ws.root),
            "session_id": session.session_id,
            "repo_root": self._repo_root(session),
            "config_toml_path": self._config_toml_path(session),
            "policy": {
                "allow_host_exec": bool(getattr(policy, "allow_host_exec", False)),
                "max_steps": int(getattr(policy, "max_steps", 40) or 40),
                "allow_decode_script": bool(
                    getattr(policy, "allow_decode_script", False)
                ),
            },
            "driver_options": {
                "goal": self.goal,
                "messages": self.messages,
                "resume": self.resume,
                "mode": self.mode,
                "profile": self.profile,
                "baseline": self.baseline,
                "verify": self.verify,
                "bootstrap": self.bootstrap,
                "verify_findings": self.verify_findings,
                "skip_capabilities": self.skip_capabilities,
                "hard_budget": self.hard_budget,
                "auto_compact": self.auto_compact,
                "model": self.model,
                "provider": self.provider,
                "base_url": self.base_url,
                "api_key": self.api_key,
                "reasoning_effort": self.reasoning_effort,
                "max_tokens_budget": self.max_tokens_budget,
                "max_tool_calls": self.max_tool_calls,
                "max_wall_sec": self.max_wall_sec,
                "max_steps": self.max_steps,
                "interactive": self.interactive,
            },
            "manifest": session.ws.manifest,
            "catalog_summary": catalog,
        }

        argv = [str(exe), "serve"]
        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(session.ws.root),
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except OSError as exc:
            session.append_event(
                "agent.error", {"code": "tool.spawn", "message": str(exc)}
            )
            return self._failure(
                session,
                "tool.xa-harness",
                f"cannot start xa-harness: {exc}",
                {"error": {"ok": False, "code": "tool.spawn", "message": str(exc)}},
            )

        stderr_tail: collections.deque[str] = collections.deque(maxlen=100)

        def pump_stderr() -> None:
            if proc.stderr is None:
                return
            try:
                for line in proc.stderr:
                    stderr_tail.append(line.rstrip("\r\n"))
            except Exception:  # noqa: BLE001 - best effort diagnostics
                pass

        stderr_thread = threading.Thread(
            target=pump_stderr, name="xa-harness-stderr", daemon=True
        )
        stderr_thread.start()

        send_lock = threading.Lock()

        def send(payload: dict[str, Any]) -> bool:
            if proc.stdin is None:
                return False
            with send_lock:
                try:
                    proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
                    proc.stdin.flush()
                    return True
                except (BrokenPipeError, OSError, ValueError):
                    return False

        rpc_executor: ThreadPoolExecutor | None = None
        control_thread: threading.Thread | None = None

        def handle_rpc(rid: Any, action: str, params: dict[str, Any]) -> None:
            ok = True
            result: Any = None
            error: dict[str, Any] | None = None
            try:
                result = session.runtime.invoke(action, params, ws=session.ws)
            except GateError as exc:
                ok = False
                error = exc.to_dict()
                error["ok"] = False
            except XaError as exc:
                ok = False
                error = exc.to_dict()
                error["ok"] = False
            except Exception as exc:  # noqa: BLE001 - report as rpc error
                ok = False
                error = {
                    "ok": False,
                    "code": "internal",
                    "message": f"{type(exc).__name__}: {exc}",
                }
            reply = {
                "type": "rpc.result",
                "id": rid,
                "ok": ok,
                "result": result if ok else None,
                "error": error,
            }
            send(reply)

        def pump_control() -> None:
            if self.control_queue is None:
                return
            while True:
                payload = self.control_queue.get()
                if payload is None:
                    break
                if not send(payload):
                    break

        try:
            if not send(init_message):
                return self._failure(
                    session,
                    "agent.closed",
                    "xa-harness closed stdin before session.init",
                    {"stderr_tail": "\n".join(stderr_tail)},
                )
            rpc_executor = ThreadPoolExecutor(
                max_workers=1, thread_name_prefix="xa-rpc"
            )
            if self.control_queue is not None:
                control_thread = threading.Thread(
                    target=pump_control,
                    name="xa-control",
                    daemon=True,
                )
                control_thread.start()
            assert proc.stdout is not None
            for raw_line in proc.stdout:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError as exc:
                    return self._failure(
                        session,
                        "agent.protocol",
                        f"xa-harness wrote invalid JSON: {exc}",
                        {"line": line[:500], "stderr_tail": "\n".join(stderr_tail)},
                    )
                if not isinstance(msg, dict):
                    continue
                kind = msg.get("type")
                if kind == "event":
                    data = msg.get("data")
                    session.append_event(
                        str(msg.get("kind") or "agent.event"),
                        data if isinstance(data, dict) else {"value": data},
                    )
                elif kind == "rpc.call":
                    rid = msg.get("id")
                    action = str(msg.get("action") or "")
                    params = msg.get("params")
                    if not isinstance(params, dict):
                        params = {}
                    rpc_executor.submit(handle_rpc, rid, action, params)
                elif kind == "session.complete":
                    outcome = msg.get("outcome")
                    if not isinstance(outcome, dict):
                        return self._failure(
                            session,
                            "agent.protocol",
                            "session.complete missing outcome object",
                            {"stderr_tail": "\n".join(stderr_tail)},
                        )
                    return outcome
                elif kind == "session.error":
                    err = msg.get("error")
                    if not isinstance(err, dict):
                        err = {"code": "agent.error", "message": str(err)}
                    session.append_event("agent.error", err)
                    return self._failure(
                        session,
                        str(err.get("gate") or err.get("code") or "agent.error"),
                        f"{err.get('code', 'error')}: {err.get('message', '')}",
                        {"error": err, "stderr_tail": "\n".join(stderr_tail)},
                    )
            return_code = proc.poll()
            if return_code is None:
                try:
                    return_code = proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    return_code = None
            return self._failure(
                session,
                "agent.crashed",
                f"xa-harness exited before session.complete (rc={return_code})",
                {"returncode": return_code, "stderr_tail": "\n".join(stderr_tail)},
            )
        finally:
            if self.control_queue is not None:
                try:
                    self.control_queue.put_nowait(None)
                except Exception:  # noqa: BLE001 - queue may be closed by UI
                    pass
            if control_thread is not None:
                control_thread.join(timeout=5)
            if rpc_executor is not None:
                rpc_executor.shutdown(wait=True, cancel_futures=True)
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
            for stream in (proc.stdout, proc.stderr):
                try:
                    if stream is not None:
                        stream.close()
                except OSError:
                    pass
            stderr_thread.join(timeout=5)
