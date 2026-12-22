"""Native decompilation: mashbox-decomp session lifecycle, inventory, annotations."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from . import __version__
from . import triage
from .errors import XaError
from .stages import STAGE_FD_ANNOTATE, STAGE_FD_OPEN
from .toolchain import Settings, Toolchain
from .tools import mashbox
from .tools.mashbox import MashboxSession
from .util import read_json, sha256_file, write_json
from .workspace import Workspace


def _default_registry():
    from .registry import builtin_registry

    return builtin_registry()


def backend_for(
    facts: dict,
    *,
    toolchain: Toolchain | None = None,
    registry=None,
    backend: str = "auto",
) -> str:
    """Pick the decompiler backend for these facts, or raise a gate."""
    reg = registry
    if reg is None and toolchain is not None:
        reg = getattr(toolchain, "registry", None)
    if reg is None:
        reg = _default_registry()
    tc = toolchain
    if tc is None:
        tc = Toolchain(Settings.load())
        tc.probe()
    spec = reg.select_backend("decompile", facts, tc, requested=backend)
    return spec.name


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


def _decompile_one(session: MashboxSession, item: dict) -> tuple[dict | None, str | None, list[str], bool]:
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


def inventory(session: MashboxSession, entry: str | None = None, oep: str | None = None) -> dict:
    """Function list plus decompiled bodies, OEP then entry first, then their callees.

    The report cites this instead of reopening mashbox-decomp; bounded so a large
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
    request_timeout: int = mashbox.DEFAULT_REQUEST_TIMEOUT,
    record_stage: bool = True,
    registry=None,
    backend: str = "auto",
) -> tuple[MashboxSession, dict]:
    """Open the decompiler for the active sample and record ``decompile:open``."""
    if toolchain is None:
        tc = Toolchain(Settings.load())
        tc.probe()
    else:
        tc = toolchain
        try:
            tc.probe()
        except AttributeError:
            pass
    sample = ws.active_sample_path()
    facts = triage.facts_for(ws, sample)
    reg = registry or getattr(tc, "registry", None) or _default_registry()
    spec = reg.select_backend("decompile", facts, tc, requested=backend)
    handler = spec.handler
    if not callable(handler):
        raise XaError(
            f"decompile backend {spec.name} has no callable handler", code="decompile.handler"
        )
    return handler(
        ws,
        sample,
        facts,
        tc,
        jobs=jobs,
        request_timeout=request_timeout,
        record_stage=record_stage,
    )


def open_mashbox_backend(
    ws: Workspace,
    sample: Path,
    facts: dict,
    toolchain: Toolchain,
    *,
    jobs: int = 0,
    request_timeout: int = mashbox.DEFAULT_REQUEST_TIMEOUT,
    record_stage: bool = True,
) -> tuple[MashboxSession, dict]:
    started = time.monotonic()
    exe = toolchain.path("mashbox-decomp")
    project_rel_value = mashbox.project_rel(sample)
    project_dir = ws.artifact_path(project_rel_value)
    init_log = ws.log_path("mashbox-decomp-project-init")
    mashbox.ensure_project(exe, sample, project_dir, cwd=ws.root, log_path=init_log)
    session = MashboxSession(
        sample,
        project_dir,
        exe=exe,
        jobs=jobs,
        log_path=ws.log_path("mashbox-decomp-serve"),
        request_timeout=request_timeout,
        workspace_root=ws.root,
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
            "tool": "mashbox-decomp",
            "tool_version": str((info or {}).get("version") or __version__),
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": [str(exe), "serve", str(sample), "--project", str(project_dir)],
            "exit_code": 0 if ok else 1,
            "summary": (
                f"mashbox-decomp session open: {functions} functions, {decompiled} decompiled, "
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
            else {"message": "mashbox-decomp discovered no functions", "code": "decompile.empty"},
            "data": {
                "backend": "mashbox-decomp",
                "functions": functions,
                "decompiled": decompiled,
                "project": project_rel_value,
                "token": session.token,
            },
            "backend": "mashbox-decomp",
        }
    )
    return session, info


def annotate(
    ws: Workspace,
    session: MashboxSession,
    *,
    records: list[dict] | None = None,
    record: dict | None = None,
    types: str | None = None,
    dry_run: bool = False,
) -> dict:
    """Send annotations and record ``decompile:annotate``."""
    started = time.monotonic()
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
            "tool": "mashbox-decomp",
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


def call(session: MashboxSession, op: str, params: dict | None = None) -> Any:
    """Run one whitelisted decompiler op."""
    allowed = getattr(session, "allowed_ops", mashbox.MASHBOX_OPS)
    if op not in allowed:
        raise XaError(f"unsupported decompile op: {op}", code="bad-param")
    return session.request(op, params or {})
