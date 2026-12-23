"""MCP server exposing the XenoAnalyzer toolflow to agents."""

from __future__ import annotations

import atexit
import functools
import json
from pathlib import Path
from typing import Any, Callable

from mcp.server.fastmcp import FastMCP

from . import pipeline
from .config import Settings
from .errors import XaError
from .harness import (
    HarnessSession,
    create_driver,
    list_drivers,
)
from .runtime import ExecutionPolicy, WorkflowRuntime
from .workspace import Workspace

INSTRUCTIONS = """\
XenoAnalyzer is a local, read-only reverse-engineering toolflow. Always work on a workspace
copy under `workspaces/`, never on the original sample.

Discovery: call `xa_catalog` for plugins, tools, stages, backends, profiles, query domains,
actions, and skill refs; call `xa_skill` for route or stage specific manuals plus SKILL.md.
The surface is eight tools: `xa_catalog`, `xa_workspace`, `xa_pipeline`, `xa_stage`,
`xa_query`, `xa_report`, `xa_skill`, `xa_harness`.

Default answer: explain how it works, then show the evidence. This is the default for
every question, not only for deep dives; only an explicit request for a brief answer
overrides it.
- Describe the mechanism, not the stage: which function does the work, which call chain
  reaches it, which check or handler it implements.
- Every claim carries its source: an evidence id from `reports/report.md`, an artifact
  path, or the decompiled body / tool output it came from. What was not run is NOT_RUN.
- "What does it do" and "which part really works" mean: name the worker, walk its callees,
  and quote the lines that prove it. Exit status alone is not an answer.
- Reply order: mechanism -> evidence -> limits. Never open with a tool log.

Rules:
- `xa_pipeline` returns `stopped_at`: `wrong_profile` and `needs_human` are valid outcomes,
  not errors. A stage that cannot run is recorded as NOT_RUN; never report it as a pass.
- Gates: `xa_query(domain="decompile", op=...)` uses the mashbox-decomp resident session
  for x86-64/x86/aarch64 PE/ELF and x86-64/aarch64 Mach-O, including deobf/slice/diff ops.
  `xa_query(domain="apk", ...)` scans
  extracted DEX, not the APK container; `apk:audit` runs droidsaw or apkparser on the
  container itself. `capabilities` runs capa-rs and is optional in native/unpacked/TVM
  chains; when capa_cli or rules are missing it records NOT_RUN without stalling.
- Emulation goes through the `emu` query domain (`run`/`diff`): engine=auto sends PE32 and
  32-bit raw code to unicorn, keeps xa-emu for x86-64, and retries with unicorn when
  xa-emu reports `unsupported`. ARM64 remains NOT_RUN; external emulator results are
  out-of-band. Stage `data.engine` names the backend that ran, `fallback_from` the retry.
- Host execution is denied unless `allow_host_exec=True` (or `XA_ALLOW_HOST_EXEC=1`).
- YARA rules must stay ASCII; validation passes only with target hits and zero baseline hits.
- `xa_harness(op="run")` runs the internal deterministic or scripted driver and writes
  `artifacts/harness/<session>/transcript.jsonl` + `summary.json`.
- Read `reports/report.md` for cited evidence ids, and `manifest.json` (schema 2) for stage
  argv/hashes, loaded plugins, and harness metadata.
"""

mcp = FastMCP("xenoanalyzer", instructions=INSTRUCTIONS)
_runtime: WorkflowRuntime | None = None


def runtime() -> WorkflowRuntime:
    global _runtime
    if _runtime is None:
        _runtime = WorkflowRuntime(Settings.load())
        _runtime.toolchain.probe()
    return _runtime


def _close_runtime() -> None:
    if _runtime is not None:
        _runtime.close()


atexit.register(_close_runtime)


def tool_safe(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Turn an XaError into an error payload instead of a protocol failure."""

    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except XaError as exc:
            return {"ok": False, "code": exc.code, "message": exc.message}
        except FileNotFoundError as exc:
            return {"ok": False, "code": "not_found", "message": str(exc)}
        except Exception as exc:  # a tool must not kill the server
            return {"ok": False, "code": "internal", "message": f"{type(exc).__name__}: {exc}"}

    return wrapper


def _ws(path: str) -> Workspace:
    return Workspace.open(path)


@mcp.tool()
@tool_safe
def xa_catalog(include_schemas: bool = True, refresh: bool = False) -> dict:
    """List loaded plugins, tools, stages, backends, profiles, query domains, actions, and skill refs."""
    return runtime().catalog(include_schemas=include_schemas, refresh=refresh)


@mcp.tool()
@tool_safe
def xa_workspace(
    op: str,
    sample: str | None = None,
    ws_path: str | None = None,
    force: bool = False,
    root: str | None = None,
) -> dict:
    """Workspace operations: op=init (sample), op=status (ws_path), op=route (ws_path)."""
    rt = runtime()
    if op == "init":
        if not sample:
            raise XaError("sample is required for init", code="bad-param")
        return rt.invoke(
            "workspace.init",
            {
                "sample": sample,
                "force": force,
                "root": rt.settings.workspace_root_for(sample, root),
            },
        )
    if op == "status":
        if not ws_path:
            raise XaError("ws_path is required for status", code="bad-param")
        return rt.invoke("workspace.status", {"ws_path": ws_path})
    if op == "route":
        if not ws_path:
            raise XaError("ws_path is required for route", code="bad-param")
        return rt.invoke("workspace.route", {"ws_path": ws_path})
    raise XaError(f"unknown workspace op {op!r} (init|status|route)", code="bad-param")


@mcp.tool()
@tool_safe
def xa_pipeline(
    sample: str,
    profile: str = "auto",
    baseline: list[str] | None = None,
    verify: bool = False,
    allow_host_exec: bool = False,
    skip_capabilities: bool = False,
    root: str | None = None,
) -> dict:
    """Run a whole profile end to end (init -> triage -> chain -> report)."""
    return pipeline.run(
        sample,
        profile=profile,
        baseline=baseline,
        verify=verify,
        allow_host_exec=allow_host_exec,
        skip_capabilities=skip_capabilities,
        ws_root=root,
        runtime=runtime(),
    )


@mcp.tool()
@tool_safe
def xa_stage(
    ws_path: str,
    stage: str,
    params: dict | None = None,
    allow_host_exec: bool = False,
) -> dict:
    """Run one registered stage by id in a workspace and return its verdict."""
    ws = _ws(ws_path)
    result = runtime().run_stage(
        ws, stage, params or {}, allow_host_exec=allow_host_exec
    )
    return {"ws": str(ws.root), **result}


@mcp.tool()
@tool_safe
def xa_query(
    ws_path: str,
    domain: str,
    op: str,
    params: dict | None = None,
) -> dict:
    """Run a query domain operation (decompile, emu, apk, yara) against a workspace."""
    ws = _ws(ws_path)
    return runtime().query(ws, domain, op, params or {})


@mcp.tool()
@tool_safe
def xa_report(ws_path: str) -> dict:
    """Render reports/report.md with an evidence table and verify every artifact hash."""
    return runtime().invoke("report.build", {"ws_path": ws_path})


@mcp.tool()
@tool_safe
def xa_skill(
    route: str | None = None,
    stopped_at: str | None = None,
    stage: str | None = None,
    include_entry: bool = False,
    skill: str | None = None,
    reference: str | None = None,
) -> dict:
    """List bundled skills and load skill references filtered by route/stage; pass skill (and optional reference) to load a bundled skill."""
    return runtime().load_skill_bundle(
        route=route,
        stopped_at=stopped_at,
        stage=stage,
        include_entry=include_entry,
        skill=skill,
        reference=reference,
    )


@mcp.tool()
@tool_safe
def xa_harness(
    op: str,
    ws_path: str | None = None,
    sample: str | None = None,
    driver: str = "deterministic",
    params: dict | None = None,
    allow_host_exec: bool = False,
    allow_decode_script: bool = False,
    skip_capabilities: bool = False,
) -> dict:
    """Internal harness: op=drivers, op=run (sample or ws_path), op=transcript, op=notebook, op=archive."""
    rt = runtime()
    p = dict(params or {})
    if op == "drivers":
        return {"ok": True, "drivers": list_drivers()}
    if op == "transcript":
        if not ws_path:
            raise XaError("ws_path is required for transcript", code="bad-param")
        from .harness_archive import resolve_session_dir

        ws = _ws(ws_path)
        session_id, session_dir = resolve_session_dir(
            ws, p.get("session_id"), error_code="harness.transcript"
        )
        rel = f"artifacts/harness/{session_dir.name}/transcript.jsonl"
        path = session_dir / "transcript.jsonl"
        if not path.is_file():
            raise XaError(f"transcript not found: {rel}", code="harness.transcript")
        events = [
            json.loads(line)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        return {
            "ok": True,
            "ws": str(ws.root),
            "session_id": session_id,
            "transcript": rel,
            "events": events,
        }
    if op == "notebook":
        if not ws_path:
            raise XaError("ws_path is required for notebook", code="bad-param")
        from .harness_archive import resolve_session_dir

        ws = _ws(ws_path)
        session_id, session_dir = resolve_session_dir(
            ws, p.get("session_id"), error_code="harness.notebook"
        )
        rel = f"artifacts/harness/{session_dir.name}/notebook.json"
        path = session_dir / "notebook.json"
        if not path.is_file():
            raise XaError(f"notebook not found: {rel}", code="harness.notebook")
        loaded = json.loads(path.read_text(encoding="utf-8"))
        return {
            "ok": True,
            "ws": str(ws.root),
            "session_id": session_id,
            "notebook": rel,
            "data": loaded,
            "findings": loaded.get("findings") or [],
        }
    if op == "archive":
        if not ws_path:
            raise XaError("ws_path is required for archive", code="bad-param")
        from .harness_archive import export_archive, load_archive_messages

        ws = _ws(ws_path)
        export_fmt = p.get("export")
        if export_fmt:
            return export_archive(
                ws,
                p.get("session_id"),
                fmt=str(export_fmt),
                out_path=p.get("out"),
                role=p.get("role"),
                query=p.get("query"),
            )
        return load_archive_messages(
            ws,
            p.get("session_id"),
            role=p.get("role"),
            query=p.get("query"),
            offset=int(p.get("offset", 0)),
            limit=int(p.get("limit", 100)),
        )
    if op != "run":
        raise XaError(
            f"unknown harness op {op!r} (drivers|run|transcript|notebook|archive)",
            code="bad-param",
        )
    if sample:
        ws = Workspace.create(
            sample,
            rt.settings.workspace_root_for(sample, p.get("root")),
            force=bool(p.get("force", False)),
        )
    elif ws_path:
        ws = _ws(ws_path)
    else:
        raise XaError("sample or ws_path is required", code="bad-param")
    ws.record_plugins(rt.registry)
    kwargs: dict[str, Any] = {}
    if driver == "deterministic":
        kwargs = {
            "profile": str(p.get("profile", "auto")),
            "baseline": p.get("baseline"),
            "verify": bool(p.get("verify", False)),
            "registry": rt.registry,
            "skip_capabilities": bool(
                p.get("skip_capabilities", skip_capabilities)
            ),
        }
    elif driver == "scripted":
        steps = p.get("steps")
        if steps is None and p.get("steps_file"):
            loaded = json.loads(Path(str(p["steps_file"])).read_text(encoding="utf-8"))
            steps = loaded.get("steps") if isinstance(loaded, dict) else loaded
        kwargs = {"steps": steps or []}
    elif driver == "agent":
        kwargs = {
            "goal": p.get("goal"),
            "messages": p.get("messages"),
            "resume": bool(p.get("resume", False)),
            "mode": str(p.get("mode") or "freehand"),
            "profile": str(p.get("profile", "auto")),
            "baseline": p.get("baseline"),
            "verify": bool(p.get("verify", False)),
            "bootstrap": p.get("bootstrap"),
            "verify_findings": p.get("verify_findings"),
            "skip_capabilities": bool(
                p.get("skip_capabilities", skip_capabilities)
            ),
            "hard_budget": bool(p.get("hard_budget", False)),
            "auto_compact": p.get("auto_compact"),
            "model": p.get("model"),
            "provider": p.get("provider"),
            "base_url": p.get("base_url"),
            "api_key": p.get("api_key"),
            "reasoning_effort": p.get("reasoning_effort"),
            "max_tokens_budget": p.get("max_tokens_budget"),
            "max_tool_calls": p.get("max_tool_calls"),
            "max_steps": p.get("max_steps"),
            "max_wall_sec": p.get("max_wall_sec"),
            "registry": rt.registry,
            "settings": rt.settings,
        }
    else:
        kwargs = {
            key: value
            for key, value in p.items()
            if key not in ("root", "force", "profile", "steps", "steps_file", "max_steps")
        }
    driver_obj = create_driver(driver, **kwargs)
    session_id = p.get("session_id")
    if bool(p.get("resume", False)) and not session_id:
        session_id = (ws.manifest.get("harness") or {}).get("last_session")
    if bool(p.get("resume", False)) and not session_id:
        raise XaError(
            "resume requires session_id or a workspace with a recorded harness session",
            code="bad-param",
        )
    policy = ExecutionPolicy(
        allow_host_exec=allow_host_exec,
        max_steps=int(p.get("max_steps") or rt.policy.max_steps or 40),
        allow_decode_script=bool(allow_decode_script or p.get("allow_decode_script", False)),
    )
    return HarnessSession(
        rt,
        driver_obj,
        ws=ws,
        policy=policy,
        session_id=session_id,
    ).run()


def main() -> None:
    mcp.run(transport="stdio")


__all__ = ["INSTRUCTIONS", "main", "mcp", "runtime", "tool_safe"]


if __name__ == "__main__":
    main()
