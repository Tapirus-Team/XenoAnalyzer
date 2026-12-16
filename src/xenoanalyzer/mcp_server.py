"""MCP server exposing the XenoAnalyzer toolflow to agents."""

from __future__ import annotations

import atexit
import functools
import time
from typing import Any, Callable

from mcp.server.fastmcp import FastMCP

from . import (
    apk,
    decompile,
    devirt,
    emulate,
    pipeline,
    report,
    route,
    strings,
    triage,
    unpack,
    yara_rules,
)
from .errors import XaError
from .toolchain import Settings, Toolchain
from .tools import fastdecomp, rustasc
from .tools.fastdecomp import FastDecompSession
from .util import sha256_file
from .workspace import Workspace

INSTRUCTIONS = """\
XenoAnalyzer is a local, read-only reverse-engineering toolflow. Always work on a workspace
copy under `workspaces/`, never on the original sample, and prefer `xa_pipeline` over
hand-driving stages.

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
- Emulation goes through `xa_emu` only. engine=auto sends PE32 and `--bits 32` raw code to
  the in-process unicorn backend, keeps xa-emu for x86-64, and retries with unicorn when
  xa-emu reports `unsupported`. For a function inside the active PE pass `mode="pe"` with
  `start=<va>`; `mode="code"` is for raw bytes or devirt output. Unknown PE32 imports
  infer their stack cleanup per call site from the surrounding ESP setup and cleanup
  instructions (saved-register pops count as frame restore, not argument cleanup), then
  continue; `result.inferred_imports` / stage `data.inferred_imports`
  carry `argc`, `cleanup`, `source` and `confidence`. Only an unreadable call site or a
  tail call (`jmp [IAT]`) stops with `stop_reason="import"` / `emu.import_unknown`. ARM64 / non-x86 is still NOT_RUN;
  external emulator results are out-of-band.
  Stage `data.engine` names the backend that actually ran and `data.fallback_from` the
  retry source. (`unthemidator` embeds Unicorn, but that is unpacking, not emulation.)
- `xa_pipeline` returns `stopped_at`: `wrong_profile` and `needs_human` are valid outcomes,
  not errors. A stage that cannot run is recorded as NOT_RUN; never report it as a pass.
- Gates: `xa_fd` dispatches by arch — x86-64 PE/ELF uses fast-decomp (resident session),
  PE32 uses Ghidra headless (one batch pass; only `info`/`functions`/`decompile`, other ops
  return `ghidra.op`). Other architectures return `native.arch`; `xa_apk` scans extracted
  DEX, not the APK container; `xa_devirt(action="verify")` needs `allow_host_exec=True`
  because it executes patched images.
- fast-decomp sessions are cached per workspace and closed after 30 idle minutes. The Ghidra
  project lives under `artifacts/decompile/<binary>.ghidra/`; report `threads`/`workers`/
  `elapsed_ms` from its inventory when making parallel-decompilation claims.
- YARA rules must stay ASCII; `xa_yara_validate` is the only evidence that a rule discriminates.
- Read `reports/report.md` for cited evidence ids, and `manifest.json` for stage argv/hashes.
- Stage manuals (triage, unpack-vmp, unpack-themida, devirt-tvm, native-decompile,
  emulation, apk, yara) ship with the `xenoanalyzer` skill; if it is installed, load
  `skill://xenoanalyzer/references/<stage>.md` when a route needs the per-stage gates.
"""

IDLE_SECONDS = 1800
APK_OPS = (
    "recon",
    "listclass",
    "getclass",
    "listmethod",
    "liststring",
    "getmanifest",
    "findrefs",
    "export",
    "extract",
    "decompile",
)

mcp = FastMCP("xenoanalyzer", instructions=INSTRUCTIONS)
_toolchain: Toolchain | None = None


def toolchain() -> Toolchain:
    global _toolchain
    if _toolchain is None:
        _toolchain = Toolchain(Settings.load())
        _toolchain.probe()
    return _toolchain


class SessionManager:
    """One resident fast-decomp session per workspace, closed when idle."""

    def __init__(self, idle_seconds: int = IDLE_SECONDS) -> None:
        self.idle_seconds = idle_seconds
        self._items: dict[str, dict[str, Any]] = {}

    def acquire(self, ws: Workspace) -> FastDecompSession:
        key = str(ws.root)
        sample = ws.active_sample_path()
        digest = sha256_file(sample)
        now = time.monotonic()
        entry = self._items.get(key)
        if entry and entry["sha256"] == digest and now - entry["used"] <= self.idle_seconds:
            entry["used"] = now
            return entry["session"]
        self.drop(key)
        session, _info = decompile.open(ws, toolchain=toolchain(), record_stage=False)
        self._items[key] = {"session": session, "sha256": digest, "used": now}
        return session

    def drop(self, key: str) -> None:
        entry = self._items.pop(key, None)
        if entry:
            entry["session"].close()

    def close_all(self) -> None:
        for key in list(self._items):
            self.drop(key)


sessions = SessionManager()
atexit.register(sessions.close_all)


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


def _summary(ws: Workspace) -> dict:
    return {
        "ws": str(ws.root),
        "active": ws.active_rel(),
        "sha256": ws.manifest["sample"]["sha256"],
        "next": ws.manifest.get("next") or [],
        "next_note": ws.manifest.get("next_note"),
    }


@mcp.tool()
@tool_safe
def xa_doctor() -> dict:
    """Report which backends are usable (fast-decomp, vmp-unpack, unthemidator, tvm, emulator, apk, yara)."""
    return toolchain().report()


@mcp.tool()
@tool_safe
def xa_init(sample: str, force: bool = False, root: str | None = None) -> dict:
    """Copy a sample into a workspace (never analyse the original in place)."""
    tc = toolchain()
    ws = Workspace.create(sample, root or tc.settings.workspaces, force=force)
    return {"ok": True, **_summary(ws)}


@mcp.tool()
@tool_safe
def xa_status(ws_path: str) -> dict:
    """Show the workspace manifest: active sample, latest status per stage, and the next action."""
    ws = _ws(ws_path)
    latest: dict[str, dict] = {}
    for record in ws.manifest.get("stages") or []:
        latest[record.get("id", "?")] = record
    return {
        "ok": True,
        **_summary(ws),
        "stages": [
            {
                "id": stage_id,
                "status": record.get("status"),
                "gate": (record.get("verification") or {}).get("result"),
                "summary": record.get("summary"),
            }
            for stage_id, record in latest.items()
        ],
    }


@mcp.tool()
@tool_safe
def xa_triage(ws_path: str, stage: str = "triage") -> dict:
    """Classify format/arch, match protector YARA, and recommend a route."""
    ws = _ws(ws_path)
    return {"ok": True, "ws": str(ws.root), **triage.run(ws, stage_id=stage)}


@mcp.tool()
@tool_safe
def xa_route(ws_path: str) -> dict:
    """Explain what to run next and why."""
    ws = _ws(ws_path)
    actions, note = route.recommend(ws.manifest)
    return {"ok": True, "ws": str(ws.root), "next": actions, "note": note}


@mcp.tool()
@tool_safe
def xa_strings(ws_path: str, min_len: int = 6, limit: int = 100000) -> dict:
    """Extract ASCII/UTF-16 strings from the active sample."""
    ws = _ws(ws_path)
    return {"ok": True, "ws": str(ws.root), **strings.run(ws, min_len=min_len, limit=limit)}


@mcp.tool()
@tool_safe
def xa_unpack(ws_path: str, tool: str = "auto", license_file: str | None = None, trace: bool = False) -> dict:
    """Unpack VMP or Themida under the triage route; a successful dump becomes the active sample."""
    ws = _ws(ws_path)
    sessions.drop(str(ws.root))
    result = unpack.unpack(ws, tool, license_file=license_file, trace=trace, toolchain=toolchain())
    return {"ok": result.get("ok", False), "ws": str(ws.root), **result}


@mcp.tool()
@tool_safe
def xa_devirt(ws_path: str, action: str = "scan", params: dict | None = None) -> dict:
    """TVM work: action=scan|run|verify. verify needs allow_host_exec because it patches and runs images."""
    ws = _ws(ws_path)
    params = params or {}
    if action == "scan":
        result = devirt.scan(ws, toolchain=toolchain(), timeout=int(params.get("timeout", 900)))
    elif action == "run":
        result = devirt.run(
            ws,
            params.get("root"),
            steps=params.get("steps"),
            blocks=params.get("blocks"),
            toolchain=toolchain(),
            timeout=int(params.get("timeout", 3600)),
        )
    elif action == "verify":
        result = devirt.verify(
            ws,
            opt=int(params.get("opt", 0)),
            mem=str(params.get("mem", "sealed")),
            timeout=params.get("timeout"),
            allow_host_exec=bool(params.get("allow_host_exec", False)),
            toolchain=toolchain(),
        )
    else:
        raise XaError(f"unknown devirt action {action!r} (scan|run|verify)", code="bad-param")
    return {"ok": result.get("ok", False), "ws": str(ws.root), **result}


@mcp.tool()
@tool_safe
def xa_emu(ws_path: str, action: str = "run", params: dict | None = None) -> dict:
    """Controlled x86 emulation of the active PE (mode=pe) or raw code (mode=code); action=run|diff.

    engine=auto sends PE32 to unicorn, keeps xa-emu for x86-64, and retries with
    unicorn when xa-emu reports an unsupported instruction.
    """
    ws = _ws(ws_path)
    params = dict(params or {})
    mode = params.get("mode", "pe")
    engine = params.get("engine", "auto")
    tc = toolchain()
    emulate.check_available(tc, engine=engine, mode=mode)
    if mode == "code" and params.get("stack") and params.get("regs"):
        raise XaError("stack and regs.rsp are mutually exclusive", code="bad-param")
    first = {
        "mode": mode,
        "code": params.get("code"),
        "base": params.get("base"),
        "start": params.get("start"),
        "until": params.get("until"),
        "args": params.get("args") or [],
        "regs": params.get("regs") or {},
        "max_steps": params.get("max_steps"),
        "timeout_ms": params.get("timeout_ms"),
        "stack": params.get("stack"),
        "trace": bool(params.get("trace", True)),
        "dump": bool(params.get("dump", False)),
        "watch_writes": bool(params.get("watch_writes", False)),
        "watch_regs": params.get("watch_regs") or None,
        "reads": bool(params.get("reads", False)),
        "writes": bool(params.get("writes", False)),
        "engine": engine,
        "bits": params.get("bits"),
    }
    if action == "run":
        result = emulate.run(ws, toolchain=tc, **first)
    elif action == "diff":
        second = dict(first)
        if params.get("diff_until") is not None:
            second["until"] = params["diff_until"]
        result = emulate.diff(
            ws,
            first,
            second,
            compare_stack=bool(params.get("compare_stack", False)),
            toolchain=tc,
        )
    else:
        raise XaError(f"unknown emu action {action!r} (run|diff)", code="bad-param")
    return {"ok": result.get("ok", False), "ws": str(ws.root), **result}


@mcp.tool()
@tool_safe
def xa_fd(ws_path: str, op: str = "info", params: dict | None = None) -> dict:
    """Native decompilation through a cached session: fast-decomp for x86-64 PE/ELF, Ghidra for PE32. Ghidra answers info/functions/decompile; other ops need a resident decompiler."""
    if op not in fastdecomp.OPS:
        raise XaError(f"unknown fd op {op!r}", code="bad-param")
    ws = _ws(ws_path)
    try:
        session = sessions.acquire(ws)
        result = decompile.call(session, op, params or {})
    except Exception:
        sessions.drop(str(ws.root))
        raise
    if op == "decompile" and isinstance(result, dict):
        record = ws.latest("decompile:open")
        functions = ((record or {}).get("data") or {}).get("functions")
        return {"ok": result.get("state") == "ok", "ws": str(ws.root), "functions": functions, "result": result}
    return {"ok": True, "ws": str(ws.root), "result": result}


@mcp.tool()
@tool_safe
def xa_apk(ws_path: str, op: str = "recon", params: dict | None = None) -> dict:
    """APK/DEX work through rust_ASC: recon, list*, get*, findrefs, export, extract, decompile."""
    if op not in APK_OPS:
        raise XaError(f"unknown apk op {op!r}", code="bad-param")
    ws = _ws(ws_path)
    params = params or {}
    tc = toolchain()
    if op == "recon":
        result = apk.recon(ws, toolchain=tc)
    elif op == "listclass":
        result = apk.listclass(ws, prefix=params.get("prefix"), toolchain=tc)
    elif op == "liststring":
        result = apk.liststring(ws, filt=params.get("filter"), toolchain=tc)
    elif op == "listmethod":
        result = apk.listmethod(ws, cls=params.get("class"), filt=params.get("filter"), toolchain=tc)
    elif op == "getclass":
        result = apk.getclass(ws, params.get("value", ""), toolchain=tc)
    elif op == "getmanifest":
        result = apk.getmanifest(ws, toolchain=tc)
    elif op == "findrefs":
        kind = params.get("kind")
        if kind not in rustasc.FINDREF_KINDS:
            raise XaError(f"unknown findrefs kind {kind!r}", code="bad-param")
        result = apk.findrefs(
            ws,
            kind,
            params.get("value", ""),
            class_name=params.get("class"),
            fuzzy=bool(params.get("fuzzy", False)),
            toolchain=tc,
        )
    elif op == "export":
        result = apk.export(
            ws,
            out=params.get("out"),
            prefix=params.get("prefix"),
            classes=params.get("classes"),
            threads=params.get("threads"),
            toolchain=tc,
        )
    elif op == "extract":
        result = apk.extract(
            ws,
            categories=params.get("categories") or ",".join(apk.CATEGORIES),
            max_asset_size=int(params.get("max_asset_size", 0)),
        )
    else:
        result = apk.decompile(
            ws,
            prefix=params.get("prefix"),
            classes=params.get("classes"),
            limit=int(params.get("limit", 200)),
            threads=int(params.get("threads", apk.DEFAULT_THREADS)),
            toolchain=tc,
        )
    return {"ok": result.get("ok", True), "ws": str(ws.root), **result}


@mcp.tool()
@tool_safe
def xa_yara_suggest(
    ws_path: str, kinds: str = "all", include: str | None = None, max_rules: int = 20
) -> dict:
    """Score candidate strings/opcodes/dex patterns from prior analysis and write draft.yara."""
    ws = _ws(ws_path)
    return {"ok": True, "ws": str(ws.root), **yara_rules.suggest(ws, max_rules=max_rules, kinds=kinds, include=include, toolchain=toolchain())}


@mcp.tool()
@tool_safe
def xa_yara_compile(ws_path: str, rules: str | None = None) -> dict:
    """Compile a rule file with yara-x and record the result."""
    ws = _ws(ws_path)
    path = rules or str(ws.root / yara_rules.DRAFT_ARTIFACT)
    return {"ok": True, "ws": str(ws.root), **yara_rules.compile_rules(ws, path)}


@mcp.tool()
@tool_safe
def xa_yara_scan(ws_path: str, rules: str | None = None, sample: str | None = None, directory: str | None = None) -> dict:
    """Scan one file or a directory with a compiled rule set."""
    ws = _ws(ws_path)
    path = rules or str(ws.root / yara_rules.DRAFT_ARTIFACT)
    target = sample or str(ws.active_sample_path())
    return {"ok": True, "ws": str(ws.root), **yara_rules.scan(path, sample=target, directory=directory)}


@mcp.tool()
@tool_safe
def xa_yara_validate(
    ws_path: str, rules: str | None = None, sample: str | None = None, baseline: list[str] | None = None
) -> dict:
    """Prove a rule set discriminates: it must hit the target and miss every baseline file."""
    ws = _ws(ws_path)
    path = rules or str(ws.root / yara_rules.DRAFT_ARTIFACT)
    target = sample or yara_rules.default_target(ws)
    if target is None:
        return {
            "ok": False,
            "code": "yara.no_target",
            "message": "no extracted dex; run xa apk extract before validating",
        }
    return {"ok": True, "ws": str(ws.root), **yara_rules.validate(ws, path, str(target), baseline=baseline)}


@mcp.tool()
@tool_safe
def xa_report(ws_path: str) -> dict:
    """Render reports/report.md with an evidence table and verify every artifact hash."""
    ws = _ws(ws_path)
    return {"ws": str(ws.root), **report.build(ws)}


@mcp.tool()
@tool_safe
def xa_pipeline(
    sample: str,
    profile: str = "auto",
    baseline: list[str] | None = None,
    verify: bool = False,
    allow_host_exec: bool = False,
) -> dict:
    """Run a whole profile end to end (init -> triage -> chain -> yara -> report)."""
    return pipeline.run(
        sample,
        profile=profile,
        baseline=baseline,
        verify=verify,
        allow_host_exec=allow_host_exec,
        toolchain=toolchain(),
    )


def main() -> None:
    mcp.run(transport="stdio")


__all__ = ["INSTRUCTIONS", "main", "mcp", "sessions", "toolchain", "tool_safe"]


if __name__ == "__main__":
    main()
