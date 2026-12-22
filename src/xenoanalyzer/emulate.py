"""Controlled emulation: xa-emu and unicorn backends, trace/dump collection, diff."""

from __future__ import annotations

import importlib.util
import json
import shutil
import time
from datetime import datetime
from pathlib import Path

from . import __version__
from .errors import GateError, ToolError, XaError
from .stages import STAGE_EMU
from .toolchain import Settings, Toolchain
from .util import run_process, safe_name, sha256_file, write_json
from .workspace import Workspace

EXIT_OK = 0
ENGINES = ("auto", "xa-emu", "unicorn")
PARTIAL_REASONS = {"limit", "timeout", "requested", "halted"}
FAILED_REASONS = {"unsupported", "invalid", "syscall", "interrupt", "error", "import"}
STACK_DUMP_NAME = "memory.bin"


def exe_path(toolchain: Toolchain) -> Path:
    return toolchain.path("xa-emu")


def build_argv(
    exe: str | Path,
    *,
    mode: str,
    image: str | Path | None,
    code: str | Path | None,
    base: int | None,
    start: int | None,
    until: int | None,
    args: list[int],
    regs: dict[str, int] | None,
    max_steps: int | None,
    timeout_ms: int | None,
    stack: int | None,
    trace: str | Path | None,
    dump: str | Path | None,
    watch_writes: bool,
    watch_regs: list[str] | None = None,
    reads: str | Path | None = None,
    writes: str | Path | None = None,
) -> list[str]:
    argv = [str(exe), "run", "--json"]
    if mode == "pe":
        if image is None:
            raise XaError("mode=pe needs an image", code="bad-param")
        argv += ["--image", str(image)]
    elif mode == "code":
        if code is None or base is None:
            raise XaError("mode=code needs code and base", code="bad-param")
        argv += ["--code", str(code), "--base", hex(base)]
    else:
        raise XaError(f"unknown emulation mode: {mode!r}", code="bad-param")
    if start is not None:
        argv += ["--start", hex(start)]
    if until is not None:
        argv += ["--until", hex(until)]
    for value in args:
        argv += ["--arg", hex(value)]
    for name, value in (regs or {}).items():
        argv += ["--reg", f"{name}={hex(value)}"]
    if max_steps is not None:
        argv += ["--max-steps", str(int(max_steps))]
    if timeout_ms is not None:
        argv += ["--timeout-ms", str(int(timeout_ms))]
    if stack is not None:
        argv += ["--stack", str(int(stack))]
    if trace is not None:
        argv += ["--trace", str(trace)]
    if dump is not None:
        argv += ["--dump", str(dump)]
    if watch_writes:
        argv.append("--watch-writes")
    if watch_regs:
        argv += ["--watch-regs", ",".join(watch_regs)]
    if reads is not None:
        argv += ["--reads", str(reads)]
    if writes is not None:
        argv += ["--writes", str(writes)]
    return argv


def run(
    ws: Workspace,
    *,
    mode: str = "pe",
    code: str | Path | None = None,
    base: int | None = None,
    start: int | None = None,
    until: int | None = None,
    args: list[int] | None = None,
    regs: dict[str, int] | None = None,
    max_steps: int | None = None,
    timeout_ms: int | None = None,
    stack: int | None = None,
    trace: bool = True,
    dump: bool = False,
    watch_writes: bool = False,
    watch_regs: list[str] | None = None,
    reads: bool = False,
    writes: bool = False,
    engine: str = "auto",
    bits: int | None = None,
    toolchain: Toolchain | None = None,
    record: bool = True,
) -> dict:
    """Run one emulation inside the workspace and record ``emu:run``.

    ``engine=auto`` sends PE32 and 32-bit raw code to Unicorn, keeps xa-emu for
    x86-64, and retries with Unicorn when xa-emu reports an unsupported
    instruction.
    """
    started = time.monotonic()
    tc = toolchain or Toolchain(Settings.load())
    tc.probe()
    if engine not in ENGINES:
        raise XaError(f"unknown emulation engine: {engine!r}", code="bad-param")
    if bits not in (None, 32, 64):
        raise XaError(f"unsupported bitness: {bits}", code="bad-param")
    params = {
        "mode": mode,
        "code": code,
        "base": base,
        "start": start,
        "until": until,
        "args": args or [],
        "regs": regs,
        "max_steps": max_steps,
        "timeout_ms": timeout_ms,
        "stack": stack,
        "trace": trace,
        "dump": dump,
        "watch_writes": watch_writes,
        "watch_regs": watch_regs,
        "reads": reads,
        "writes": writes,
        "bits": bits,
    }
    chosen = _pick_engine(ws, tc, engine=engine, mode=mode, bits=bits)
    fallback_from: str | None = None
    if chosen == "xa-emu":
        try:
            candidate = _xaemu_execute(ws, tc, params)
        except GateError as exc:
            if engine == "auto" and _unicorn_ready(ws, mode, bits):
                candidate = _unicorn_execute(ws, params)
                fallback_from = f"xa-emu:{exc.code}"
            else:
                raise
        except ToolError as exc:
            if engine == "auto" and _unicorn_ready(ws, mode, bits):
                candidate = _unicorn_execute(ws, params)
                fallback_from = f"xa-emu:{exc.code}"
            else:
                raise
        else:
            if (
                engine == "auto"
                and candidate["payload"].get("stop_reason") == "unsupported"
                and _unicorn_ready(ws, mode, bits)
            ):
                _drop_candidate(ws, candidate)
                candidate = _unicorn_execute(ws, params)
                fallback_from = "xa-emu:unsupported"
    else:
        candidate = _unicorn_execute(ws, params)
    engine_used = "unicorn" if candidate["tool"] == "unicorn" else chosen
    return _record_candidate(
        ws,
        candidate,
        started,
        engine=engine_used,
        fallback_from=fallback_from,
        record=record,
    )


def _xaemu_execute(ws: Workspace, tc: Toolchain, params: dict) -> dict:
    exe = exe_path(tc)
    mode = params["mode"]
    run_id = _next_run_id(ws)
    out_dir = ws.artifact_path(f"artifacts/emu/{run_id}")
    trace_path = out_dir / "trace.jsonl" if params["trace"] else None
    dump_path = out_dir / STACK_DUMP_NAME if params["dump"] else None
    reads_path = out_dir / "reads.jsonl" if params["reads"] else None
    writes_path = out_dir / "writes.jsonl" if params["writes"] else None
    image = ws.active_sample_path() if mode == "pe" else None
    # cwd is the workspace, so a bare --code path would resolve there
    code_path = str(Path(params["code"]).expanduser().resolve()) if params["code"] is not None else None
    argv = build_argv(
        exe,
        mode=mode,
        image=image,
        code=code_path,
        base=params["base"],
        start=params["start"],
        until=params["until"],
        args=params["args"],
        regs=params["regs"],
        max_steps=params["max_steps"],
        timeout_ms=params["timeout_ms"],
        stack=params["stack"],
        trace=trace_path,
        dump=dump_path,
        watch_writes=params["watch_writes"],
        watch_regs=params["watch_regs"],
        reads=reads_path,
        writes=writes_path,
    )
    run = run_process(argv, cwd=ws.root, timeout=tc.settings.timeout_sec * 4, check=False)
    payload = _parse_stdout(run, "run")
    result_rel = f"artifacts/emu/{run_id}/result.json"
    write_json(
        ws.artifact_path(result_rel),
        {
            "argv": argv,
            "exit_code": run.exit_code,
            "duration_ms": run.duration_ms,
            "target": str(image or params["code"]),
            "result": payload,
        },
    )
    return {
        "payload": payload,
        "argv": argv,
        "exit_code": run.exit_code,
        "artifacts": _candidate_artifacts(ws, result_rel, trace_path, dump_path, reads_path, writes_path),
        "run_id": run_id,
        "result_rel": result_rel,
        "tool": "xa-emu",
        "tool_version": __version__,
        "bits": None,
    }


def _unicorn_execute(ws: Workspace, params: dict) -> dict:
    from . import unicorn_engine

    mode = params["mode"]
    run_id = _next_run_id(ws)
    out_dir = ws.artifact_path(f"artifacts/emu/{run_id}")
    trace_path = out_dir / "trace.jsonl" if params["trace"] else None
    dump_path = out_dir / STACK_DUMP_NAME if params["dump"] else None
    reads_path = out_dir / "reads.jsonl" if params["reads"] else None
    writes_path = out_dir / "writes.jsonl" if params["writes"] else None
    image = ws.active_sample_path() if mode == "pe" else None
    code = None if params["code"] is None else str(Path(params["code"]).expanduser().resolve())
    bits = params["bits"] if params["bits"] is not None else (None if mode == "pe" else 64)
    started = time.monotonic()
    payload = unicorn_engine.run(
        mode=mode,
        code=code,
        image=image,
        base=params["base"],
        bits=bits,
        start=params["start"],
        until=params["until"],
        args=params["args"],
        regs=params["regs"],
        max_steps=params["max_steps"],
        timeout_ms=params["timeout_ms"],
        stack=params["stack"],
        trace_path=trace_path,
        dump_path=dump_path,
        watch_writes=params["watch_writes"],
        watch_regs=params["watch_regs"],
        reads_path=reads_path,
        writes_path=writes_path,
    )
    duration_ms = int((time.monotonic() - started) * 1000)
    bits = payload.get("bits", bits)
    stop_reason = payload.get("stop_reason")
    exit_code = 0 if stop_reason == "exit" else 3 if stop_reason in ("invalid", "unsupported", "import") else 1
    argv = _unicorn_argv(mode=mode, image=image, code=code, bits=bits, params=params)
    result_rel = f"artifacts/emu/{run_id}/result.json"
    write_json(
        ws.artifact_path(result_rel),
        {
            "argv": argv,
            "exit_code": exit_code,
            "duration_ms": duration_ms,
            "target": str(image or code),
            "result": payload,
        },
    )
    import unicorn

    return {
        "payload": payload,
        "argv": argv,
        "exit_code": exit_code,
        "artifacts": _candidate_artifacts(ws, result_rel, trace_path, dump_path, reads_path, writes_path),
        "run_id": run_id,
        "result_rel": result_rel,
        "tool": "unicorn",
        "tool_version": getattr(unicorn, "__version__", "unknown"),
        "bits": bits,
    }


def _unicorn_argv(*, mode: str, image, code, bits, params: dict) -> list[str]:
    argv = ["unicorn", "run", "--mode", mode]
    if mode == "pe":
        argv += ["--image", str(image)]
    else:
        argv += ["--code", str(code), "--base", hex(int(params["base"] or 0))]
    if bits is not None:
        argv += ["--bits", str(bits)]
    if params["start"] is not None:
        argv += ["--start", hex(int(params["start"]))]
    if params["until"] is not None:
        argv += ["--until", hex(int(params["until"]))]
    if params["max_steps"] is not None:
        argv += ["--max-steps", str(int(params["max_steps"]))]
    if params["timeout_ms"] is not None:
        argv += ["--timeout-ms", str(int(params["timeout_ms"]))]
    return argv


def _candidate_artifacts(
    ws: Workspace,
    result_rel: str,
    trace_path: Path | None,
    dump_path: Path | None,
    reads_path: Path | None,
    writes_path: Path | None,
) -> list[str]:
    artifacts = [result_rel]
    for path in (trace_path, dump_path, reads_path, writes_path):
        if path is not None and path.is_file():
            artifacts.append(_rel(ws, path))
    return artifacts


def _record_candidate(
    ws: Workspace,
    candidate: dict,
    started: float,
    *,
    engine: str,
    fallback_from: str | None,
    record: bool,
) -> dict:
    payload = candidate["payload"]
    mode = payload.get("mode") or "pe"
    stop_reason = payload.get("stop_reason") or "error"
    if stop_reason == "exit" and payload.get("ok"):
        status, gate = "ok", "pass"
    elif stop_reason in PARTIAL_REASONS:
        status, gate = "partial", "not_run"
    else:
        status, gate = "failed", "fail"
    error = payload.get("error")
    detail = _detail(payload, stop_reason)
    summary = (
        f"{engine} {mode} emulation stopped: {stop_reason} after {payload.get('steps')} steps"
        + (f", ret={payload.get('return_value')}" if payload.get("return_value") else "")
        + ("; imports are emulated stubs" if payload.get("imports_emulated") else "")
    )
    inferred = payload.get("inferred_imports") or []
    if inferred:
        summary += f"; {len(inferred)} import signature(s) inferred"
    if fallback_from:
        summary += f" (fallback from {fallback_from})"
    entry = {
        "id": STAGE_EMU,
        "status": status,
        "tool": candidate["tool"],
        "tool_version": candidate["tool_version"],
        "duration_ms": int((time.monotonic() - started) * 1000),
        "argv": candidate["argv"],
        "exit_code": candidate["exit_code"],
        "summary": summary,
        "artifacts": candidate["artifacts"],
        "verification": {"gate": "emu.run", "result": gate, "detail": detail},
        "error": error if status == "failed" else None,
        "data": {
            "run_id": candidate["run_id"],
            "stop_reason": stop_reason,
            "steps": payload.get("steps"),
            "return_value": payload.get("return_value"),
            "non_deterministic": payload.get("non_deterministic"),
            "engine": engine,
            "bits": candidate.get("bits"),
            "fallback_from": fallback_from,
            "inferred_imports": inferred,
        },
    }
    stage = ws.record_stage(entry) if record else None
    return {
        "ok": gate == "pass",
        "run_id": candidate["run_id"],
        "status": status,
        "gate": gate,
        "result": payload,
        "artifacts": candidate["artifacts"],
        "stage": stage,
        "argv": candidate["argv"],
        "exit_code": candidate["exit_code"],
        "engine": engine,
        "fallback_from": fallback_from,
    }


def _drop_candidate(ws: Workspace, candidate: dict) -> None:
    path = ws.artifact_path(f"artifacts/emu/{candidate['run_id']}", mkdir=False)
    shutil.rmtree(path, ignore_errors=True)


def _registry(tc: Toolchain):
    reg = getattr(tc, "registry", None)
    if reg is not None:
        return reg
    from .registry import builtin_registry

    return builtin_registry()


def _backend_specs(tc: Toolchain):
    return _registry(tc).backends("emulate")


def _emulate_facts(
    ws: Workspace | None,
    tc: Toolchain,
    *,
    engine: str,
    mode: str,
    bits: int | None,
) -> dict:
    return {
        "engine": engine,
        "mode": mode,
        "bits": bits,
        "pe_bits": _pe_target(ws) if ws is not None and mode == "pe" else None,
        "xaemu_ready": _xaemu_ready(tc),
        "emu_pe": bool(tc.features.get("emu_pe")),
        "unicorn": _unicorn_available(),
    }


def _backend_available(spec, tc: Toolchain, *, mode: str) -> bool:
    if spec.name == "unicorn":
        return _unicorn_available()
    if spec.name == "xa-emu":
        if not _xaemu_ready(tc):
            return False
        if mode == "pe":
            return bool(tc.features.get("emu_pe"))
        return True
    if spec.feature is not None:
        return bool(tc.features.get(spec.feature))
    return True


def _pick_engine(ws: Workspace, tc: Toolchain, *, engine: str, mode: str, bits: int | None) -> str:
    if engine == "unicorn":
        _require_unicorn()
        return "unicorn"
    if engine == "xa-emu":
        if mode == "code" and int(bits or 64) == 32:
            raise GateError(
                "emu.arch",
                "xa-emu runs x86-64 code only; use --engine unicorn or --engine auto for --bits 32",
                result="not_run",
                code="emu.arch",
            )
        _require_xaemu(tc, mode)
        if _registry(tc).backend("emulate", "xa-emu") is None:
            raise GateError(
                "emu.unavailable",
                "xa-emu backend is not registered",
                result="not_run",
                code="emu.unavailable",
            )
        return "xa-emu"
    specs = _backend_specs(tc)
    facts = _emulate_facts(ws, tc, engine=engine, mode=mode, bits=bits)
    for spec in specs:
        if not spec.supports(facts):
            continue
        if not _backend_available(spec, tc, mode=mode):
            continue
        return spec.name
    if mode == "code":
        if int(bits or 64) == 32:
            _require_unicorn()
            return "unicorn"
        if _xaemu_ready(tc):
            return "xa-emu"
        _require_unicorn()
        return "unicorn"
    if mode != "pe":
        return "xa-emu"
    pe_bits = facts.get("pe_bits")
    if pe_bits == 32:
        _require_unicorn()
        return "unicorn"
    if pe_bits == 64 and not _unicorn_available():
        return "xa-emu"
    if pe_bits is None and _unicorn_available():
        return "unicorn"
    if _unicorn_available():
        _require_unicorn()
        return "unicorn"
    return "xa-emu"


def _xaemu_ready(tc: Toolchain) -> bool:
    tool = tc.tools.get("xa-emu")
    return bool(tool is not None and tool.status == "ok")


def _unicorn_available() -> bool:
    return importlib.util.find_spec("unicorn") is not None


def _unicorn_ready(ws: Workspace, mode: str, bits: int | None) -> bool:
    if not _unicorn_available():
        return False
    if mode == "code":
        return bits in (None, 32, 64)
    if mode == "pe":
        return _pe_target(ws) in (32, 64)
    return False


def _pe_target(ws: Workspace) -> int | None:
    """Bitness of the active x86 PE, or None when it is not one."""
    try:
        import lief

        image = ws.active_sample_path()
        binary = lief.parse(str(image))
        if binary is None:
            return None
        magic = binary.optional_header.magic
        machine = binary.header.machine
        if magic == lief.PE.PE_TYPE.PE32 and machine == lief.PE.Header.MACHINE_TYPES.I386:
            return 32
        if magic == lief.PE.PE_TYPE.PE32_PLUS and machine == lief.PE.Header.MACHINE_TYPES.AMD64:
            return 64
    except Exception:
        return None
    return None


def diff(
    ws: Workspace,
    first: dict,
    second: dict,
    *,
    compare_stack: bool = False,
    toolchain: Toolchain | None = None,
) -> dict:
    """Run two configurations and compare the return value (and optionally the stack)."""
    started = time.monotonic()
    tc = toolchain or Toolchain(Settings.load())
    left = run(
        ws,
        **{**first, "toolchain": tc, "record": False, "dump": compare_stack or bool(first.get("dump"))},
    )
    right = run(
        ws,
        **{**second, "toolchain": tc, "record": False, "dump": compare_stack or bool(second.get("dump"))},
    )
    differences = []
    for key in ("ok", "stop_reason", "return_value"):
        if left["result"].get(key) != right["result"].get(key):
            differences.append(
                f"{key}: {left['result'].get(key)!r} != {right['result'].get(key)!r}"
            )
    left_hash = right_hash = None
    if compare_stack:
        left_hash = _stack_hash(ws, left["artifacts"])
        right_hash = _stack_hash(ws, right["artifacts"])
        if left_hash != right_hash:
            differences.append(f"stack sha256: {left_hash} != {right_hash}")
    both_exit = (
        left["result"].get("stop_reason") == "exit" and right["result"].get("stop_reason") == "exit"
    )
    matches = bool(both_exit and not differences)
    hard_failure = {
        left["result"].get("stop_reason"),
        right["result"].get("stop_reason"),
    } & FAILED_REASONS
    if matches:
        status, gate = "ok", "pass"
    elif both_exit or hard_failure:
        # a run that crashed cannot be compared; that is a failure, not a partial
        status, gate = "failed", "fail"
    else:
        # limit/timeout: the run stopped early, so nothing is proven either way
        status, gate = "partial", "not_run"
    payload = {
        "ok": matches,
        "matches": matches,
        "compare_stack": compare_stack,
        "differences": differences,
        "a": {
            "run_id": left["run_id"],
            "stop_reason": left["result"].get("stop_reason"),
            "return_value": left["result"].get("return_value"),
            "steps": left["result"].get("steps"),
            "stack_sha256": left_hash,
        },
        "b": {
            "run_id": right["run_id"],
            "stop_reason": right["result"].get("stop_reason"),
            "return_value": right["result"].get("return_value"),
            "steps": right["result"].get("steps"),
            "stack_sha256": right_hash,
        },
    }
    ws.record_stage(
        {
            "id": STAGE_EMU,
            "status": status,
            "tool": "emu",
            "tool_version": __version__,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": ["emu", "diff"],
            "exit_code": 0 if matches else 1,
            "summary": (
                f"diff {left['run_id']} vs {right['run_id']}: "
                + ("identical" if matches else "; ".join(differences) or "a run did not exit")
            ),
            "artifacts": left["artifacts"] + right["artifacts"],
            "verification": {
                "gate": "emu.diff",
                "result": gate,
                "detail": "; ".join(differences)
                or ("" if both_exit else "both runs must stop with exit to compare"),
            },
            "error": None if matches else {"message": "; ".join(differences), "code": "emu.diff"},
            "data": {
                "compare_stack": compare_stack,
                "a": left["run_id"],
                "b": right["run_id"],
                "a_engine": left.get("engine"),
                "b_engine": right.get("engine"),
            },
        }
    )
    return payload


def _stack_hash(ws: Workspace, artifacts: list[str]) -> str | None:
    for rel in artifacts:
        if rel.endswith(STACK_DUMP_NAME):
            return sha256_file(ws.root / rel)
    return None


def _rel(ws: Workspace, path: Path) -> str:
    return path.resolve().relative_to(ws.root.resolve()).as_posix()


def _next_run_id(ws: Workspace) -> str:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"run-{stamp}"
    candidate = base
    index = 2
    while (ws.root / "artifacts" / "emu" / candidate).exists():
        candidate = f"{base}-{index}"
        index += 1
    return safe_name(candidate)


def _parse_stdout(run, what: str) -> dict:
    text = (run.stdout or "").strip()
    if not text:
        raise ToolError(
            f"xa-emu produced no JSON for {what}",
            code="emu.bridge",
            argv=run.argv,
            exit_code=run.exit_code,
            stderr=run.stderr,
        )
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ToolError(
            f"xa-emu wrote non-JSON: {exc}",
            code="emu.bridge",
            argv=run.argv,
            exit_code=run.exit_code,
            stdout=text[:2000],
            stderr=run.stderr,
        ) from exc
    if not isinstance(payload, dict):
        raise ToolError("xa-emu returned a non-object", code="emu.bridge", argv=run.argv, stdout=text[:500])
    return payload


def _detail(payload: dict, stop_reason: str) -> str:
    error = payload.get("error") or {}
    if stop_reason == "exit":
        return "stopped at the sentinel / --until address"
    if stop_reason in ("limit", "timeout"):
        return f"{stop_reason}: emulation did not finish (not a success)"
    if error:
        address = error.get("address") or "?"
        return f"{stop_reason} at {address}: {error.get('message', '')}"
    return f"stopped with {stop_reason}"


def check_available(toolchain: Toolchain, *, engine: str = "auto", mode: str = "pe") -> None:
    """Raise when the requested emulation backend cannot run."""
    toolchain.probe()
    if engine == "unicorn":
        _require_unicorn()
        return
    if engine == "xa-emu":
        _require_xaemu(toolchain, mode)
        return
    specs = _backend_specs(toolchain)
    facts = {
        "engine": engine,
        "mode": mode,
        "bits": None,
        "pe_bits": 64 if mode == "pe" else None,
        "xaemu_ready": _xaemu_ready(toolchain),
        "emu_pe": bool(toolchain.features.get("emu_pe")),
        "unicorn": _unicorn_available(),
    }
    for spec in specs:
        if spec.supports(facts) and _backend_available(spec, toolchain, mode=mode):
            return
    if mode == "pe":
        if toolchain.features.get("emu_pe") or _unicorn_available():
            return
        _require_xaemu(toolchain, mode)
        return
    if _xaemu_ready(toolchain) or _unicorn_available():
        return
    raise GateError(
        "emu.unavailable",
        "neither xa-emu nor unicorn is available",
        result="not_run",
        code="emu.unavailable",
    )


def _require_xaemu(toolchain: Toolchain, mode: str) -> None:
    if mode == "pe" and not toolchain.features.get("emu_pe"):
        raise GateError(
            "emu.pe_unavailable",
            "xa-emu was built without PE support (code-only)",
            result="not_run",
            code="emu.pe_unavailable",
        )
    tool = toolchain.tools.get("xa-emu")
    if tool is None or tool.status != "ok":
        raise GateError(
            "emu.unavailable",
            "xa-emu is not available",
            result="not_run",
            code="emu.unavailable",
        )


def _require_unicorn() -> None:
    if not _unicorn_available():
        raise GateError(
            "emu.unicorn_missing",
            "unicorn is not installed; install it with `uv sync` or `pip install unicorn`",
            result="not_run",
            code="emu.unicorn_missing",
        )
