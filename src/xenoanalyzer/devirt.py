"""TVM devirtualization: scan, recover listings, differential verification.

Only ``.tvm0`` (Tencent ACE) samples are in scope; other protectors hand off.
The verify step runs patched images on the host and is gated on
``--allow-host-exec`` / ``XA_ALLOW_HOST_EXEC=1``.
"""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

from . import __version__, triage
from .errors import GateError, ToolError, XaError
from .stages import STAGE_DEVIRT_RUN, STAGE_DEVIRT_SCAN, STAGE_DEVIRT_VERIFY
from .toolchain import Settings, Toolchain
from .tools import tvm
from .util import sha256_file, write_json
from .workspace import Workspace

SCAN_ARTIFACT = "artifacts/devirt/scan.json"
RUN_ARTIFACT = "artifacts/devirt/run.json"
LISTINGS_DIR = "artifacts/devirt/listings"
VERIFY_DIR = "artifacts/devirt/verify"
STATUS_RE = re.compile(r"^\s*status\s+(VERIFIED|UNVERIFIED)\s*$", re.MULTILINE)
HOST_EXEC_ENV = "XA_ALLOW_HOST_EXEC"


# -- helpers -------------------------------------------------------------
def _parse_bridge(run, what: str) -> dict:
    text = (run.stdout or "").strip()
    if not text:
        raise ToolError(
            f"tvm bridge produced no JSON for {what}",
            code="tvm.bridge",
            argv=run.argv,
            exit_code=run.exit_code,
            stderr=run.stderr,
            detail={"stdout_tail": _tail(run.stdout)},
        )
    try:
        payload = json.loads(text.splitlines()[-1])
    except json.JSONDecodeError as exc:
        raise ToolError(
            f"tvm bridge wrote non-JSON for {what}: {exc}",
            code="tvm.bridge",
            argv=run.argv,
            exit_code=run.exit_code,
            stdout=_tail(run.stdout),
            stderr=run.stderr,
        ) from exc
    if not payload.get("ok"):
        raise XaError(
            f"tvm bridge failed for {what}: {payload.get('error')}",
            code="tvm.bridge",
            detail={"stderr_tail": _tail(run.stderr)},
        )
    return payload


def _tail(text: str, lines: int = 40) -> str:
    if not text:
        return ""
    return "\n".join(text.splitlines()[-lines:])


def verdict(stdout: str) -> str:
    """``verified`` / ``unverified`` / ``unknown`` from write-devirt.ps1 output."""
    match = STATUS_RE.search(stdout or "")
    if not match:
        return "unknown"
    return "verified" if match.group(1) == "VERIFIED" else "unverified"


def host_exec_allowed(allow: bool) -> bool:
    return bool(allow) or os.environ.get(HOST_EXEC_ENV) == "1"


# -- scan ----------------------------------------------------------------
def scan(ws: Workspace, *, toolchain: Toolchain | None = None, timeout: int = tvm.SCAN_TIMEOUT) -> dict:
    started = time.monotonic()
    tc = toolchain or Toolchain(Settings.load())
    tc.probe()
    sample = ws.active_sample_path()
    facts = triage.facts_for(ws, sample)
    if facts.get("format") != "PE":
        raise GateError(
            "devirt.format",
            f"TVM samples are PE (got {facts.get('format')})",
            result="not_run",
            code="devirt.format",
        )
    log = ws.log_path(STAGE_DEVIRT_SCAN)
    run = tvm.run_bridge(tc.settings, ["scan", str(sample)], timeout=timeout, log_path=log)
    payload = _parse_bridge(run, "scan")
    payload["log"] = str(log)
    write_json(ws.artifact_path(SCAN_ARTIFACT), payload)

    has_section = payload.get("tvm0") is not None
    roots = payload.get("roots") or []
    consistent = (len(roots) > 0) == has_section
    ok = consistent
    ws.record_stage(
        {
            "id": STAGE_DEVIRT_SCAN,
            "status": "ok" if ok else "failed",
            "tool": "tvm-recover",
            "tool_version": "bridge",
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": run.argv,
            "exit_code": run.exit_code,
            "summary": (
                f"{payload.get('arch')} sha {payload.get('sha256', '')[:12]}; "
                + (f".tvm0 {payload['tvm0']['va']} +{payload['tvm0']['size']:#x}, " if has_section else "no .tvm0, ")
                + f"{len(roots)} roots"
            ),
            "artifacts": [SCAN_ARTIFACT],
            "verification": {
                "gate": "devirt.scan",
                "result": "pass" if ok else "fail",
                "detail": "" if ok else "root count disagrees with the .tvm0 section",
            },
            "error": None if ok else {"message": "inconsistent scan result", "code": "devirt.scan"},
            "data": {"tvm0": has_section, "roots": len(roots), "arch": payload.get("arch")},
        }
    )
    return {"ok": ok, "scan": payload, "log": str(log)}


# -- run -----------------------------------------------------------------
def run(
    ws: Workspace,
    root: str | int | None = None,
    *,
    steps: int | None = None,
    blocks: int | None = None,
    toolchain: Toolchain | None = None,
    timeout: int = tvm.BRIDGE_TIMEOUT,
) -> dict:
    started = time.monotonic()
    tc = toolchain or Toolchain(Settings.load())
    tc.probe()
    scan_payload = ws.read_artifact_json(SCAN_ARTIFACT) if (ws.root / SCAN_ARTIFACT).is_file() else None
    if scan_payload is None or scan_payload.get("sha256") != sha256_file(ws.active_sample_path()):
        scan_result = scan(ws, toolchain=tc)
        scan_payload = scan_result["scan"]
    if scan_payload.get("tvm0") is None:
        raise GateError(
            "devirt.no_tvm0",
            "no .tvm0 section; nothing to devirtualize",
            result="not_run",
            code="devirt.no_tvm0",
        )
    roots = scan_payload.get("roots") or []
    if not roots:
        raise GateError(
            "devirt.no_roots",
            "the scan found no VM roots",
            result="not_run",
            code="devirt.no_roots",
        )

    sample = ws.active_sample_path()
    listings = ws.artifact_path(LISTINGS_DIR)
    listings.mkdir(parents=True, exist_ok=True)
    args = ["devirt", str(sample), "--out", str(listings)]
    if root is not None:
        args += ["--root", str(root)]
    log = ws.log_path(STAGE_DEVIRT_RUN)
    run_result = tvm.run_bridge(
        tc.settings,
        args,
        timeout=timeout,
        log_path=log,
        steps=steps,
        blocks=blocks,
    )
    payload = _parse_bridge(run_result, "devirt")
    payload["log"] = str(log)
    write_json(ws.artifact_path(RUN_ARTIFACT), payload)

    selected = payload.get("roots") or []
    missing = [r for r in selected if not (Path(r["text_path"]).is_file() and Path(r["state_path"]).is_file())]
    truncated = [r for r in selected if r.get("truncated")]
    empty = [r for r in selected if int(r.get("lines") or 0) == 0]
    produced = bool(selected) and not missing
    usable = produced and not truncated and not empty
    status = "ok" if usable else ("failed" if not produced else "partial")
    result = "pass" if usable else ("fail" if not produced else "not_run")
    detail_parts = []
    if missing:
        detail_parts.append(f"{len(missing)} root(s) without listings")
    if truncated:
        detail_parts.append(f"{len(truncated)} truncated (lower bound, not a whole function)")
    if empty:
        detail_parts.append(f"{len(empty)} listing(s) with no lines")
    ws.record_stage(
        {
            "id": STAGE_DEVIRT_RUN,
            "status": status,
            "tool": "tvm-recover",
            "tool_version": "bridge",
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": run_result.argv,
            "exit_code": run_result.exit_code,
            "summary": (
                f"{len(selected)}/{len(roots)} roots, {payload.get('total_lines')} lines, "
                f"{payload.get('total_effects')} effects"
                + (f", {len(truncated)} truncated" if truncated else "")
            ),
            "artifacts": [RUN_ARTIFACT, *[r["text_path"] for r in selected]],
            "verification": {
                "gate": "devirt.listings",
                "result": result,
                "detail": "; ".join(detail_parts) or "listings written for every selected root",
            },
            "error": None if status != "failed" else {"message": "; ".join(detail_parts), "code": "devirt.listings"},
            "data": {
                "roots": [r["root"] for r in selected],
                "truncated": bool(truncated),
                "unresolved": sum(int(r.get("unresolved") or 0) for r in selected),
            },
        }
    )
    return {
        "ok": usable,
        "result": result,
        "run": payload,
        "listings": str(listings),
        "truncated": bool(truncated),
        "empty": [r["root"] for r in empty],
    }


# -- verify --------------------------------------------------------------
def verify(
    ws: Workspace,
    *,
    opt: int = 0,
    mem: str = "sealed",
    timeout: int | None = None,
    allow_host_exec: bool = False,
    toolchain: Toolchain | None = None,
) -> dict:
    """Run write-devirt.ps1: payload -> patched image -> miniload -> differential."""
    started = time.monotonic()
    tc = toolchain or Toolchain(Settings.load())
    tc.probe()
    timeout = timeout or tc.settings.devirt_verify_timeout_sec

    if not host_exec_allowed(allow_host_exec):
        detail = (
            "miniload/diff_payload run a patched image on the host; "
            f"pass --allow-host-exec or set {HOST_EXEC_ENV}=1 in an authorised environment"
        )
        ws.record_stage(
            {
                "id": STAGE_DEVIRT_VERIFY,
                "status": "not_run",
                "tool": "tvm-recover",
                "argv": ["write-devirt.ps1"],
                "exit_code": None,
                "summary": "host execution denied; verification not run",
                "artifacts": [],
                "verification": {"gate": "devirt.host_exec", "result": "not_run", "detail": detail},
                "error": None,
            }
        )
        raise GateError("devirt.host_exec_denied", detail, result="not_run", code="devirt.host_exec_denied")

    run_stage = ws.latest(STAGE_DEVIRT_RUN)
    listings = ws.artifact_path(LISTINGS_DIR, mkdir=False)
    listing_files = sorted(listings.glob("0x*.txt")) if listings.is_dir() else []
    if run_stage is None or run_stage["status"] not in ("ok", "partial") or not listing_files:
        raise GateError(
            "devirt.listings",
            "run `xa devirt run` first: no listings to verify",
            result="not_run",
            code="devirt.no_listings",
        )

    sample = ws.active_sample_path()
    out_dir = ws.artifact_path(VERIFY_DIR)
    log = ws.log_path(STAGE_DEVIRT_VERIFY)
    result = tvm.run_write_devirt(
        tc.settings,
        sample,
        listings,
        out_dir,
        opt=opt,
        mem=mem,
        timeout=timeout,
        log_path=log,
    )
    status = verdict(result.stdout)
    verified = status == "verified"
    artifacts = _verify_artifacts(out_dir, log)
    detail = (
        "write-devirt reported VERIFIED (load + byte-for-byte differential)"
        if verified
        else f"write-devirt verdict: {status}"
    )
    ws.record_stage(
        {
            "id": STAGE_DEVIRT_VERIFY,
            "status": "ok" if verified else "failed",
            "tool": "tvm-recover",
            "tool_version": "write-devirt.ps1",
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": result.argv,
            "exit_code": result.exit_code,
            "summary": f"write-devirt -O{opt} {mem}: {status}",
            "artifacts": artifacts,
            "verification": {
                "gate": "devirt.verify",
                "result": "pass" if verified else "fail",
                "detail": detail,
            },
            "error": None
            if verified
            else {
                "message": detail,
                "code": "devirt.verify",
                "exit_code": result.exit_code,
                "stderr_tail": _tail(result.stderr),
            },
        }
    )
    return {
        "ok": verified,
        "verdict": status,
        "exit_code": result.exit_code,
        "out": str(out_dir),
        "log": str(log),
        "stdout_tail": _tail(result.stdout, 40),
    }


def _verify_artifacts(out_dir: Path, log: Path) -> list:
    artifacts = []
    if out_dir.is_dir():
        for path in sorted(out_dir.iterdir()):
            if path.is_file() and path.stat().st_size > 0:
                artifacts.append(path)
    if log.is_file():
        artifacts.append(log)
    return artifacts
