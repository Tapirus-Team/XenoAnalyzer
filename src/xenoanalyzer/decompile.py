"""fast-decomp integration: project lifecycle, sessions, stage records."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from . import __version__
from . import triage
from .errors import GateError, XaError
from .stages import STAGE_FD_ANNOTATE, STAGE_FD_OPEN
from .toolchain import Settings, Toolchain
from .tools import fastdecomp, ghidra
from .tools.fastdecomp import FastDecompSession
from .tools.ghidra import GhidraSession
from .util import read_json, safe_name, sha256_file, write_json
from .workspace import Workspace

NATIVE_ARCH = "x86-64"
SUPPORTED_FORMATS = (triage.FORMAT_PE, triage.FORMAT_ELF)


def require_native(facts: dict) -> None:
    """Gate fast-decomp on x86-64 PE/ELF; everything else hands off."""
    if facts.get("format") not in SUPPORTED_FORMATS:
        raise GateError(
            "native.format",
            f"fast-decomp needs PE/ELF, got {facts.get('format')}",
            result="not_run",
            code="native.format",
        )
    if facts.get("arch") != NATIVE_ARCH:
        raise GateError(
            "native.arch",
            f"fast-decomp supports x86-64 only (got {facts.get('arch')}); "
            "hand off to an external native toolchain",
            result="not_run",
            code="native.arch",
        )


def backend_for(facts: dict) -> str:
    """Pick the decompiler for these facts: fast-decomp, ghidra, or a gate."""
    if facts.get("format") in SUPPORTED_FORMATS and facts.get("arch") == NATIVE_ARCH:
        return "fast-decomp"
    if facts.get("format") == triage.FORMAT_PE and facts.get("bits") == 32:
        return "ghidra"
    require_native(facts)
    return "fast-decomp"  # unreachable: require_native raises first


def project_rel(sample: Path) -> str:
    return f"artifacts/decompile/{safe_name(sample.stem)}.fdproj"


def ghidra_project_rel(sample: Path) -> str:
    return f"artifacts/decompile/{safe_name(sample.stem)}.ghidra"


INVENTORY_REL = "artifacts/decompile/inventory.json"
INVENTORY_FUNCTIONS = 200
INVENTORY_DECOMPILES = 8
INVENTORY_TEXT = 20000
THUNK_BYTES = 8
CALLEE_KINDS = ("call", "tail")


def _address_key(value: Any) -> int:
    try:
        return int(str(value), 16) if value else -1
    except (TypeError, ValueError):
        return -1


def _decompile_one(session: FastDecompSession, item: dict) -> tuple[dict | None, str | None, list[str], bool]:
    try:
        result = session.decompile(address=item["address"])
    except XaError as exc:
        return None, exc.message, [], False
    text = str(result.get("text") or "")
    size = int(result.get("size") or 0)
    item["name"] = item.get("name") or str(result.get("name") or "")
    item["size"] = item.get("size") or size
    body = {
        **item,
        "state": result.get("state"),
        "truncated": bool(result.get("truncated")) or len(text) > INVENTORY_TEXT,
        "text": text[:INVENTORY_TEXT],
    }
    # A forwarding thunk jumps to its target, and the decompiler records that as
    # `tail`, not `call`; follow both or the chain stops at the thunk.
    callees = [
        str(call["address"])
        for call in result.get("callees") or []
        if call.get("kind") in CALLEE_KINDS and call.get("address")
    ]
    # A body that only forwards to another function says nothing about the sample;
    # keep following its callees instead of spending a slot on it.
    thunk = bool(callees) and 0 < size <= THUNK_BYTES
    return body, None, callees, thunk


def inventory(session: FastDecompSession, entry: str | None = None, oep: str | None = None) -> dict:
    """Function list plus decompiled bodies, OEP then entry first, then their callees.

    The report cites this instead of reopening fast-decomp; bounded so a large
    binary cannot turn one artifact into a megabyte dump. Packed dumps keep the
    packer stub as PE entry, so the unpack trace OEP is decompiled first and the
    bodies follow the call tree instead of arbitrary addresses.
    """
    listing = session.functions(limit=INVENTORY_FUNCTIONS)
    listed = [
        {"address": item.get("address"), "name": item.get("name") or "", "size": item.get("size")}
        for item in listing.get("functions") or []
    ]
    by_key = {_address_key(item["address"]): item for item in listed}
    queue: list[dict] = []
    queued: set[int] = set()

    def enqueue(address: str | None) -> None:
        key = _address_key(address)
        if key in queued:
            return
        queued.add(key)
        queue.append(by_key.get(key) or {"address": address, "name": "", "size": None})

    for address in (oep, entry):
        if address:
            enqueue(address)
    decompiled: list[dict] = []
    unresolved: list[dict] = []
    thunks: list[dict] = []
    priority_keys = {_address_key(value) for value in (oep, entry) if value}
    index = 0
    while index < len(queue) and len(decompiled) < INVENTORY_DECOMPILES:
        item = queue[index]
        index += 1
        body, error, callees, thunk = _decompile_one(session, item)
        if body is None:
            unresolved.append({"address": item["address"], "error": error})
        elif thunk and _address_key(item["address"]) not in priority_keys:
            thunks.append({"address": item["address"], "name": body.get("name") or ""})
        else:
            decompiled.append(body)
        for address in callees:
            enqueue(address)
    # Small binaries have no call chain to follow; fill from the listing so the
    # report still shows the code instead of a single body.
    if len(decompiled) < INVENTORY_DECOMPILES:
        for item in listed:
            if len(decompiled) >= INVENTORY_DECOMPILES:
                break
            key = _address_key(item["address"])
            if key in queued:
                continue
            queued.add(key)
            body, error, _, thunk = _decompile_one(session, item)
            if body is None:
                unresolved.append({"address": item["address"], "error": error})
            elif thunk:
                thunks.append({"address": item["address"], "name": body.get("name") or ""})
            else:
                decompiled.append(body)
    functions = [
        {"address": item["address"], "name": item.get("name") or "", "size": item.get("size")}
        for item in decompiled
    ]
    seen = {_address_key(item["address"]) for item in functions}
    for item in listed:
        key = _address_key(item["address"])
        if key in seen:
            continue
        functions.append(item)
        seen.add(key)
    return {
        "entry": entry,
        "oep": oep,
        "priorities": [value for value in (oep, entry) if value],
        "total": int(listing.get("total") or len(listed)),
        "functions": functions,
        "decompiled": decompiled,
        "unresolved": unresolved,
        "thunks": thunks,
    }


def unpack_oep(ws: Workspace) -> str | None:
    """OEP recorded by the vmp-unpack trace, when the active sample is its dump."""
    path = ws.root / "artifacts" / "unpack" / "vmp" / "summary.json"
    if not path.is_file():
        return None
    try:
        value = (read_json(path) or {}).get("oep")
    except (OSError, ValueError, XaError):
        return None
    return str(value) if value else None


def open(
    ws: Workspace,
    *,
    jobs: int = 0,
    toolchain: Toolchain | None = None,
    request_timeout: int = fastdecomp.DEFAULT_REQUEST_TIMEOUT,
    record_stage: bool = True,
) -> tuple[FastDecompSession | GhidraSession, dict]:
    """Open the decompiler for the active sample and record ``decompile:open``.

    x86-64 PE/ELF goes to fast-decomp; PE32 goes to Ghidra's parallel
    postScript. The two sessions answer the same read ops.
    """
    toolchain = toolchain or Toolchain(Settings.load())
    sample = ws.active_sample_path()
    facts = triage.facts_for(ws, sample)
    if backend_for(facts) == "ghidra":
        return _open_ghidra(ws, sample, facts, toolchain, jobs=jobs, record_stage=record_stage)
    return _open_fastdecomp(
        ws,
        sample,
        facts,
        toolchain,
        jobs=jobs,
        request_timeout=request_timeout,
        record_stage=record_stage,
    )


def _open_ghidra(
    ws: Workspace,
    sample: Path,
    facts: dict,
    toolchain: Toolchain,
    *,
    jobs: int = 0,
    record_stage: bool = True,
) -> tuple[GhidraSession, dict]:
    started = time.monotonic()
    install = ghidra.resolve(toolchain.settings)
    exe, script = ghidra.require(install, toolchain.settings.repo)
    java = ghidra.resolve_java(toolchain.settings)
    project_dir = ws.artifact_path(ghidra_project_rel(sample))
    session = GhidraSession(
        sample,
        project_dir,
        launcher=exe,
        script=script,
        out_dir=ws.artifact_path("artifacts/decompile/ghidra"),
        limit=INVENTORY_DECOMPILES,
        threads=jobs,
        log_path=ws.log_path("ghidra-decompile"),
        java=java,
        script_dir=toolchain.settings.repo / "tools" / "ghidra-scripts",
    )
    info = session.run()
    info.update(
        format=facts.get("format"),
        arch=facts.get("arch"),
        bits=facts.get("bits"),
        tool_version=ghidra.version(install),
        java=str(java),
    )
    if not record_stage:
        return session, info
    inv = ghidra.write_inventory(ws.artifact_path(INVENTORY_REL), session.inventory, oep=unpack_oep(ws))
    decompiled = len(inv["decompiled"])
    functions = int(info.get("functions") or 0)
    ok = functions > 0
    ws.record_stage(
        {
            "id": STAGE_FD_OPEN,
            "status": "ok" if ok else "failed",
            "tool": "ghidra",
            "tool_version": info["tool_version"] or __version__,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": session.argv,
            "exit_code": 0 if ok else 1,
            "summary": (
                f"ghidra session: {functions} functions, {decompiled} decompiled, "
                f"{info.get('workers')} workers, {info.get('elapsed_ms')} ms decompile"
            ),
            "artifacts": [INVENTORY_REL],
            "verification": {
                "gate": "decompile.session",
                "result": "pass" if ok else "fail",
                "detail": "inventory.total > 0" if ok else "no functions discovered",
            },
            "error": None
            if ok
            else {"message": "ghidra discovered no functions", "code": "decompile.empty"},
            "data": {
                "backend": "ghidra",
                "functions": functions,
                "decompiled": decompiled,
                "threads": info.get("threads"),
                "workers": info.get("workers"),
                "elapsed_ms": info.get("elapsed_ms"),
                "project": ghidra_project_rel(sample),
            },
        }
    )
    return session, info


def _open_fastdecomp(
    ws: Workspace,
    sample: Path,
    facts: dict,
    toolchain: Toolchain,
    *,
    jobs: int = 0,
    request_timeout: int = fastdecomp.DEFAULT_REQUEST_TIMEOUT,
    record_stage: bool = True,
) -> tuple[FastDecompSession, dict]:
    started = time.monotonic()
    exe = toolchain.path("fast-decomp")
    require_native(facts)

    project_dir = ws.artifact_path(project_rel(sample))
    init_log = ws.log_path("fd-project-init")
    fastdecomp.ensure_project(exe, sample, project_dir, cwd=ws.root, log_path=init_log)

    session = FastDecompSession(
        sample,
        project_dir,
        exe=exe,
        jobs=jobs,
        log_path=ws.log_path("fast-decomp-serve"),
        request_timeout=request_timeout,
    )
    try:
        info = session.start()
    except Exception:
        session.close()
        raise

    session_artifact = "artifacts/decompile/session.json"
    artifacts = [session_artifact]
    decompiled = 0
    if record_stage:
        # Ad-hoc sessions must not touch the artifact an earlier stage anchored its hash to.
        write_json(
            ws.artifact_path(session_artifact),
            {
                "binary": str(sample),
                "sha256": sha256_file(sample),
                "project": str(project_dir),
                "info": info,
                "tool": str(exe),
            },
        )
        inv = inventory(session, facts.get("entry"), unpack_oep(ws))
        write_json(ws.artifact_path(INVENTORY_REL), inv)
        artifacts.append(INVENTORY_REL)
        decompiled = len(inv["decompiled"])
    functions = int((info or {}).get("functions") or 0)
    ok = functions > 0
    if not record_stage:
        return session, info
    ws.record_stage(
        {
            "id": STAGE_FD_OPEN,
            "status": "ok" if ok else "failed",
            "tool": "fast-decomp",
            "tool_version": str((info or {}).get("version") or __version__),
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": [str(exe), "serve", str(sample), "--project", str(project_dir)],
            "exit_code": 0 if ok else 1,
            "summary": (
                f"fast-decomp session open: {functions} functions, {decompiled} decompiled, "
                f"format {info.get('format') if info else '?'}, token {session.token}"
            ),
            "artifacts": artifacts,
            "verification": {
                "gate": "decompile.session",
                "result": "pass" if ok else "fail",
                "detail": "info.functions > 0" if ok else "no functions discovered",
            },
            "error": None
            if ok
            else {"message": "fast-decomp discovered no functions", "code": "decompile.empty"},
            "data": {
                "functions": functions,
                "decompiled": decompiled,
                "project": project_rel(sample),
                "token": session.token,
            },
        }
    )
    return session, info


def annotate(
    ws: Workspace,
    session: FastDecompSession,
    *,
    records: list[dict] | None = None,
    record: dict | None = None,
    types: str | None = None,
    dry_run: bool = False,
) -> dict:
    """Send annotations and record ``decompile:annotate``."""
    started = time.monotonic()
    if not hasattr(session, "annotate"):
        raise XaError(
            "annotate needs a resident fast-decomp session (x86-64)",
            code="ghidra.op",
        )
    result = session.annotate(record=record, records=records, types=types, dry_run=dry_run)
    artifact_rel = "artifacts/decompile/annotations.jsonl"
    if records:
        path = ws.artifact_path(artifact_rel)
        with open(path, "a", encoding="utf-8") as fh:
            for item in records:
                fh.write(json.dumps(item, ensure_ascii=False) + "\n")
    elif record:
        path = ws.artifact_path(artifact_rel)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    elif types:
        path = ws.artifact_path("artifacts/decompile/types.h")
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(types.rstrip() + "\n")

    results = result.get("results") or []
    refused = [r for r in results if not r.get("ok")]
    drafted = not dry_run
    status = "ok" if not refused and drafted else "partial"
    detail = "; ".join(
        f"{r.get('input', '?')}: {'; '.join(r.get('problems') or [])}" for r in refused
    )
    ws.record_stage(
        {
            "id": STAGE_FD_ANNOTATE,
            "status": status,
            "tool": "fast-decomp",
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": ["annotate"],
            "exit_code": 1 if refused else 0,
            "summary": (
                f"{len(results) - len(refused)} written, {len(refused)} refused"
                + (" (dry run)" if dry_run else "")
                + (f", {result.get('added')} types added" if result.get("added") else "")
            ),
            "artifacts": [artifact_rel]
            if records or record
            else (["artifacts/decompile/types.h"] if types else []),
            "verification": {
                "gate": "decompile.annotate",
                "result": "pass" if not refused and not dry_run else ("fail" if refused else "not_run"),
                "detail": detail or ("dry run: nothing written" if dry_run else ""),
            },
            "error": {"message": detail, "code": "annotate.refused"} if refused else None,
        }
    )
    return result


def call(session: FastDecompSession, op: str, params: dict | None = None) -> Any:
    """Run one whitelisted fast-decomp op."""
    if op not in fastdecomp.OPS:
        raise XaError(f"unsupported fast-decomp op: {op}", code="bad-param")
    return session.request(op, params or {})
