"""Unpacking: VMP/Themida dispatch, dump verification, active-sample switch."""

from __future__ import annotations

import shutil
import time
from pathlib import Path

from . import __version__, strings, triage
from .errors import GateError, ToolError, XaError
from .stages import STAGE_TRIAGE_DUMP, STAGE_UNPACK_THEMIDA, STAGE_UNPACK_VMP
from .toolchain import Settings, Toolchain
from .tools import unthemidator as themida_tool
from .tools import vmpunpack
from .util import safe_name, sha256_file, write_json
from .workspace import Workspace

MAX_DUMP_ENTROPY = 7.2
STAGES = {"vmp": STAGE_UNPACK_VMP, "themida": STAGE_UNPACK_THEMIDA}
FEATURES = {"vmp": "pe_unpack_vmp", "themida": "pe_unpack_themida"}


# -- dispatch ------------------------------------------------------------
def _registry(toolchain: Toolchain):
    reg = getattr(toolchain, "registry", None)
    if reg is not None:
        return reg
    from .registry import builtin_registry

    return builtin_registry()


def _backend(toolchain: Toolchain, name: str):
    for spec in _registry(toolchain).backends("unpack"):
        if spec.name == name:
            return spec
    return None


def resolve_tool(facts: dict, requested: str, toolchain: Toolchain) -> str:
    """Pick the unpacker for this sample; never bypass the triage route."""
    if requested != "auto":
        spec = _backend(toolchain, requested)
        if spec is None:
            raise XaError(f"unknown unpack tool: {requested!r}", code="unpack.unknown_tool")
        if facts.get("format") != triage.FORMAT_PE:
            raise GateError(
                "unpack.format",
                f"the bundled unpackers handle PE only (got {facts.get('format')})",
                result="not_run",
                code="unpack.format",
            )
        chosen = requested
    else:
        if facts.get("format") != triage.FORMAT_PE:
            raise GateError(
                "unpack.format",
                f"the bundled unpackers handle PE only (got {facts.get('format')})",
                result="not_run",
                code="unpack.format",
            )
        route = facts.get("recommended_route")
        if route == "vmp":
            chosen = "vmp"
        elif route == "themida":
            chosen = "themida"
        elif route == "tvm":
            raise GateError(
                "unpack.wrong_route",
                "TNM/TVM sections go through `xa devirt`, not unpacking",
                result="not_run",
                code="unpack.wrong_route",
            )
        elif route == "needs_human":
            raise GateError(
                "unpack.ambiguous",
                facts.get("route_note") or "multiple protectors; pass --tool vmp|themida",
                result="not_run",
                code="unpack.ambiguous",
            )
        elif route in ("native-x64", "native-x86"):
            raise GateError(
                "unpack.not_needed",
                "triage found no protector; decompile directly",
                result="not_run",
                code="unpack.not_needed",
            )
        else:
            raise GateError(
                "unpack.unsupported",
                facts.get("route_note") or f"route {route!r} has no unpacker",
                result="not_run",
                code="unpack.unsupported",
            )
        spec = _backend(toolchain, chosen)
        if spec is None:
            raise XaError(f"unknown unpack tool: {chosen!r}", code="unpack.unknown_tool")

    toolchain.probe()
    feature = spec.feature
    if feature and not toolchain.features.get(feature, False):
        raise GateError(
            f"unpack.{chosen}_unavailable",
            f"feature {feature} unavailable (tool or catalog missing)",
            result="not_run",
            code=f"unpack.{chosen}_unavailable",
        )
    return chosen


# -- dump verification ---------------------------------------------------
def verify_dump(path: str | Path) -> dict:
    """Structural gate for an unpacked PE.

    Passes when lief parses it, it has bytes, at least one executable section is
    not still compressed (or readable strings exist) and the entry lies in an
    executable section (DLLs with entry 0 count as in-place).
    """
    p = Path(path)
    size = p.stat().st_size if p.is_file() else 0
    extracted = strings.extract(p, min_len=6, limit=200) if size else {"total": 0, "entries": []}
    sample_text = [entry["text"] for entry in extracted["entries"]]
    parsed = triage.analyze(p, string_sample=sample_text) if size else {
        "parse_ok": False,
        "parse_error": "empty dump",
        "sections": [],
        "imports": {"count": 0},
        "format": triage.FORMAT_UNKNOWN,
        "arch": "unknown",
        "is_dll": False,
        "entry_in_exec": False,
        "entry": None,
    }
    exec_sections = [s for s in parsed.get("sections", []) if s.get("exec")]
    text_entropy = None
    if exec_sections:
        # a dump is unpacked when any executable section is no longer compressed
        text_entropy = min(float(s.get("entropy") or 0.0) for s in exec_sections)
    is_dll = bool(parsed.get("is_dll"))
    entry_ok = bool(parsed.get("entry_in_exec")) or is_dll
    readable = int(extracted.get("total") or 0)
    low_entropy = text_entropy is not None and text_entropy < MAX_DUMP_ENTROPY
    ok = (
        bool(parsed.get("parse_ok"))
        and size > 0
        and (low_entropy or readable > 0)
        and entry_ok
    )
    reasons = []
    if not parsed.get("parse_ok"):
        reasons.append(f"parse failed: {parsed.get('parse_error')}")
    if size == 0:
        reasons.append("empty dump")
    if not (low_entropy or readable > 0):
        reasons.append(f"code still high-entropy ({text_entropy}) and no readable strings")
    if not entry_ok:
        reasons.append("entry outside executable sections")
    return {
        "ok": ok,
        "parse_ok": bool(parsed.get("parse_ok")),
        "entry_in_exec": entry_ok,
        "is_dll": is_dll,
        "text_entropy": text_entropy,
        "sections": len(parsed.get("sections", [])),
        "imports": int((parsed.get("imports") or {}).get("count") or 0),
        "readable_strings": readable,
        "strings_sample": sample_text[:10],
        "format": parsed.get("format"),
        "arch": parsed.get("arch"),
        "size": size,
        "reasons": reasons,
    }


# -- main entry ----------------------------------------------------------
def unpack(
    ws: Workspace,
    tool: str = "auto",
    *,
    license_file: str | Path | None = None,
    trace: bool = False,
    timeout: int | None = None,
    toolchain: Toolchain | None = None,
) -> dict:
    started = time.monotonic()
    tc = toolchain or Toolchain(Settings.load())
    tc.probe()
    sample = ws.active_sample_path()
    facts = triage.facts_for(ws, sample)
    chosen = resolve_tool(facts, tool, tc)
    timeout = timeout or tc.settings.unpack_timeout_sec
    spec = _backend(tc, chosen)
    if spec is None or not callable(spec.handler):
        raise XaError(f"unknown unpack tool: {chosen!r}", code="unpack.unknown_tool")
    return spec.handler(
        ws,
        sample,
        facts,
        tc,
        trace=trace,
        license_file=license_file,
        timeout=timeout,
        started=started,
    )


def run_vmp_backend(
    ws: Workspace,
    sample: Path,
    facts: dict,
    tc: Toolchain,
    *,
    trace: bool = False,
    license_file: str | Path | None = None,
    timeout: int | None = None,
    started: float | None = None,
) -> dict:
    return _unpack_vmp(
        ws,
        sample,
        facts,
        tc,
        trace=trace,
        timeout=timeout or tc.settings.unpack_timeout_sec,
        started=started if started is not None else time.monotonic(),
    )


def run_themida_backend(
    ws: Workspace,
    sample: Path,
    facts: dict,
    tc: Toolchain,
    *,
    trace: bool = False,
    license_file: str | Path | None = None,
    timeout: int | None = None,
    started: float | None = None,
) -> dict:
    return _unpack_themida(
        ws,
        sample,
        facts,
        tc,
        license_file=license_file,
        timeout=timeout or tc.settings.unpack_timeout_sec,
        started=started if started is not None else time.monotonic(),
    )


def _unpack_vmp(
    ws: Workspace,
    sample: Path,
    facts: dict,
    tc: Toolchain,
    *,
    trace: bool,
    timeout: int,
    started: float,
) -> dict:
    exe = tc.path("vmp-unpack")
    stem = safe_name(sample.stem)
    ext = sample.suffix or ".exe"
    out = ws.artifact_path(f"artifacts/unpack/vmp/{stem}_unpacked{ext}")
    is32 = facts.get("bits") == 32
    log = ws.log_path(STAGE_UNPACK_VMP)

    def attempt(input_path: Path):
        return vmpunpack.run(
            exe,
            input_path,
            out,
            is32=is32,
            trace=trace,
            cwd=out.parent,
            log_path=log,
            timeout=timeout,
        )

    input_path = sample
    staged: list[str] = []
    scratch = out.parent / "scratch"
    before = {p.name for p in scratch.glob("trace_*")} if scratch.is_dir() else set()
    run = attempt(input_path)
    # a catalog captured before a module shipped aborts the run: stage that DLL beside
    # a copy of the sample and retry instead of failing the whole stage
    while run.exit_code != 0 and len(staged) < vmpunpack.MAX_STAGED_MODULES:
        missing = vmpunpack.missing_module(run.stderr)
        if not missing:
            break
        staged_dir = out.parent / "input"
        if input_path == sample:
            input_path = vmpunpack.stage_input(staged_dir, sample)
        if vmpunpack.stage_module(staged_dir, missing, sample.parent) is None:
            break
        staged.append(missing)
        run = attempt(input_path)
    version = "unknown"
    metadata = vmpunpack.read_metadata(out) if run.exit_code == 0 else {"ok": False, "error": "tool failed"}
    entries = (
        vmpunpack.trace_entries(sorted(p for p in scratch.glob("trace_*") if p.name not in before))
        if trace
        else []
    )
    verify = verify_dump(out) if out.is_file() else {"ok": False, "reasons": ["dump missing"]}
    extra_artifacts = [p for p in (vmpunpack.metadata_path(out), log) if p.is_file()]
    summary = {
        "tool": "vmp-unpack",
        "version": version,
        "argv": run.argv,
        "exit_code": run.exit_code,
        "duration_ms": run.duration_ms,
        "sample": str(sample),
        "input": _rel(ws, input_path),
        "staged_modules": staged,
        "oep": entries[-1]["address"] if entries else None,
        "oep_events": entries,
        "sample_sha256": sha256_file(sample),
        "dump": _rel(ws, out),
        "dump_sha256": sha256_file(out) if out.is_file() else None,
        "verify": verify,
        "imports": metadata.get("summary") if metadata.get("ok") else None,
        "imports_error": metadata.get("error"),
        "notes": [vmpunpack.NOTE],
    }
    return _finish(
        ws,
        stage_id=STAGE_UNPACK_VMP,
        tool_name="vmp-unpack",
        run=run,
        out=out,
        verify=verify,
        metadata_ok=bool(metadata.get("ok")),
        summary=summary,
        extra_artifacts=extra_artifacts,
        started=started,
    )


def _unpack_themida(
    ws: Workspace,
    sample: Path,
    facts: dict,
    tc: Toolchain,
    *,
    license_file: str | Path | None,
    timeout: int,
    started: float,
) -> dict:
    exe = tc.path("unthemidator")
    stem = safe_name(sample.stem)
    ext = sample.suffix or ".exe"
    out_dir = ws.artifact_path("artifacts/unpack/themida")
    out = out_dir / f"{stem}.unpacked{ext}"
    imports_file = out_dir / f"{stem}.imports.json"
    vms_file = out_dir / f"{stem}.vms.json"
    log = ws.log_path(STAGE_UNPACK_THEMIDA)
    run = themida_tool.run(
        exe,
        sample,
        out,
        imports_file,
        vms_file,
        license_file=license_file,
        log_path=log,
        timeout=timeout,
    )
    version = themida_tool.parse_version(run.stdout)
    imports = themida_tool.read_json_array(imports_file, "imports.json")
    vms = themida_tool.read_json_array(vms_file, "vms.json")
    verify = verify_dump(out) if out.is_file() else {"ok": False, "reasons": ["dump missing"]}
    summary = {
        "tool": "unthemidator",
        "version": version,
        "argv": run.argv,
        "exit_code": run.exit_code,
        "duration_ms": run.duration_ms,
        "sample": str(sample),
        "sample_sha256": sha256_file(sample),
        "dump": _rel(ws, out),
        "dump_sha256": sha256_file(out) if out.is_file() else None,
        "verify": verify,
        "imports": themida_tool.summarize_imports(imports["rows"]) if imports["ok"] else None,
        "vms": themida_tool.summarize_vms(vms["rows"]) if vms["ok"] else None,
        "imports_error": imports["error"],
        "vms_error": vms["error"],
        "notes": [themida_tool.NOTE],
    }
    return _finish(
        ws,
        stage_id=STAGE_UNPACK_THEMIDA,
        tool_name="unthemidator",
        run=run,
        out=out,
        verify=verify,
        metadata_ok=bool(vms["ok"]),
        summary=summary,
        extra_artifacts=[p for p in (imports_file, vms_file, log) if p.is_file()],
        started=started,
        extra_gate_detail=None if vms["ok"] else f"vms.json: {vms['error']}",
    )


def _finish(
    ws: Workspace,
    *,
    stage_id: str,
    tool_name: str,
    run,
    out: Path,
    verify: dict,
    metadata_ok: bool,
    summary: dict,
    extra_artifacts: list[Path],
    started: float,
    extra_gate_detail: str | None = None,
) -> dict:
    ok = run.exit_code == 0 and bool(verify.get("ok")) and metadata_ok
    summary_path = ws.artifact_path(f"artifacts/unpack/{stage_id.split(':')[1]}/summary.json")
    write_json(summary_path, summary)
    artifacts = [summary_path]
    if out.is_file():
        artifacts.insert(0, out)
    artifacts.extend(extra_artifacts)

    detail = "; ".join(verify.get("reasons") or []) or "dump parses, entry in an executable section"
    if extra_gate_detail:
        detail = f"{detail}; {extra_gate_detail}"
    stage_summary = _summary_line(summary, verify)
    error = None
    if not ok:
        error = {
            "message": detail,
            "code": "unpack.failed" if run.exit_code != 0 else "unpack.verify",
            "exit_code": run.exit_code,
            "stderr_tail": _tail(run.stderr),
        }
    record = ws.record_stage(
        {
            "id": stage_id,
            "status": "ok" if ok else "failed",
            "tool": tool_name,
            "tool_version": str(summary.get("version") or __version__),
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": run.argv,
            "exit_code": run.exit_code,
            "summary": stage_summary,
            "artifacts": artifacts,
            "verification": {
                "gate": "unpack.dump",
                "result": "pass" if ok else "fail",
                "detail": detail,
            },
            "error": error,
        }
    )

    if not ok:
        return {
            "ok": False,
            "stage": record,
            "verify": verify,
            "exit_code": run.exit_code,
            "summary": summary,
            "next": ws.manifest.get("next") or [],
        }

    active_rel = _activate(ws, out)
    dump = triage.run(ws, stage_id=STAGE_TRIAGE_DUMP)
    return {
        "ok": True,
        "stage": record,
        "verify": verify,
        "summary": summary,
        "active": active_rel,
        "dump_triage": {
            "format": dump["format"],
            "arch": dump["arch"],
            "recommended_route": dump["recommended_route"],
        },
        "next": ws.manifest.get("next") or [],
        "note": ws.manifest.get("next_note"),
    }


def _summary_line(summary: dict, verify: dict) -> str:
    parts = [f"{summary['tool']} {summary.get('version') or 'unknown'}"]
    if summary.get("dump_sha256"):
        parts.append(f"dump {verify.get('size', 0)} bytes")
    if summary.get("imports"):
        imports = summary["imports"]
        count = imports.get("entries", imports.get("count"))
        parts.append(f"IAT {imports['modules']} modules/{count} entries")
    if summary.get("vms"):
        vms = summary["vms"]
        parts.append(f"{vms['count']} VM entries")
    entropy = verify.get("text_entropy")
    if entropy is not None:
        parts.append(f"code entropy {entropy}")
    if summary.get("oep"):
        parts.append(f"OEP {summary['oep']} (from trace)")
    parts.append(summary["notes"][0])
    return "; ".join(parts)


def _activate(ws: Workspace, dump: Path) -> str:
    """Copy the dump into active/ under a fresh name and make it active."""
    stem = safe_name(dump.stem)
    ext = dump.suffix
    for index in range(1, 100):
        name = f"{stem}{ext}" if index == 1 else f"{stem}-{index}{ext}"
        rel = f"active/{name}"
        target = ws.root / rel
        if not target.exists():
            shutil.copy2(dump, target)
            ws.set_active_sample(rel)
            return rel
    raise XaError("too many dumps for this workspace", code="unpack.exhausted")


def _rel(ws: Workspace, path: Path) -> str:
    return path.relative_to(ws.root.resolve()).as_posix()


def _tail(text: str, lines: int = 50) -> str:
    if not text:
        return ""
    return "\n".join(text.splitlines()[-lines:])


__all__ = [
    "GateError",
    "ToolError",
    "resolve_tool",
    "unpack",
    "verify_dump",
]
