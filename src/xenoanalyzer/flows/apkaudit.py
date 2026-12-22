"""APK container audit flow: droidsaw and apkparser backends and stage."""

from __future__ import annotations

import time

from .. import triage
from ..config import TOOL_SPEC_DEFAULTS
from ..errors import GateError, XaError
from ..registry import (
    BackendSpec,
    StageSpec,
    ToolSpec,
    ToolflowPlugin,
)
from ..stages import STAGE_APK_AUDIT, STAGE_APK_EXTRACT
from ..tools import apkaudit as apkaudit_tool
from ..util import write_json

ARTIFACT_REL = "artifacts/apk/audit.json"


def _is_apk(facts: dict) -> bool:
    return facts.get("format") == triage.FORMAT_APK


def _tool_ok(tc, name: str) -> bool:
    tool = tc.tools.get(name)
    return bool(tool is not None and tool.status == "ok")


def _droidsaw_feature(tc) -> bool:
    return _tool_ok(tc, "droidsaw")


def _apkparser_feature(tc) -> bool:
    return _tool_ok(tc, "apkparser")


def _apk_audit_feature(tc) -> bool:
    return _tool_ok(tc, "droidsaw") or _tool_ok(tc, "apkparser")


def run_apk_audit(ctx, params: dict) -> dict:
    started = time.monotonic()
    ws = ctx.ws
    facts = triage.facts_for(ws)
    if facts.get("format") != triage.FORMAT_APK:
        raise GateError(
            "apk.format",
            f"the active sample is {facts.get('format')}, not an APK",
            result="not_run",
            code="apk.format",
        )
    ctx.toolchain.probe()
    backend = str(params.get("backend", "auto"))
    try:
        spec = ctx.registry.select_backend(
            "apk_audit", facts, ctx.toolchain, requested=backend
        )
    except GateError as exc:
        raise GateError(
            "apk.audit_unavailable",
            "neither droidsaw nor apkparser is installed/configured",
            result="not_run",
            code="apk.audit_unavailable",
        ) from exc
    apk_path = ws.active_sample_path()
    log = ws.log_path(STAGE_APK_AUDIT)
    timeout = int(
        params.get("timeout")
        or getattr(ctx.toolchain.settings, "timeout_sec", 300)
        or 300
    )
    try:
        exe = ctx.toolchain.path(spec.name)
    except GateError:
        exe = getattr(ctx.toolchain.settings, spec.name, None) or spec.name
    handler = (
        apkaudit_tool.run_droidsaw
        if spec.name == "droidsaw"
        else apkaudit_tool.run_apkparser
    )
    try:
        if spec.name == "droidsaw":
            normalized = handler(
                exe,
                apk_path,
                ws.artifact_path("artifacts/apk/audit"),
                cwd=ws.root,
                timeout=timeout,
                log_path=log,
            )
        else:
            normalized = handler(
                exe,
                apk_path,
                cwd=ws.root,
                timeout=timeout,
                log_path=log,
            )
    except XaError as exc:
        ws.record_stage(
            {
                "id": STAGE_APK_AUDIT,
                "status": "failed",
                "tool": spec.name,
                "duration_ms": int((time.monotonic() - started) * 1000),
                "argv": [spec.name, str(apk_path)],
                "exit_code": getattr(exc, "exit_code", None),
                "summary": f"{spec.name} failed: {exc.message}",
                "artifacts": [],
                "verification": {
                    "gate": "apk.audit",
                    "result": "fail",
                    "detail": exc.message,
                },
                "error": {"message": exc.message, "code": exc.code},
                "data": {"backend": spec.name},
                "backend": spec.name,
            }
        )
        return {"ok": False, "status": "failed", "backend": spec.name, "error": exc.to_dict()}
    write_json(ws.artifact_path(ARTIFACT_REL), normalized)
    counts = normalized.get("summary_counts") or {}
    summary = (
        f"{spec.name}: {counts.get('findings', 0)} finding(s), "
        f"{counts.get('high_or_critical', 0)} high/critical, "
        f"{counts.get('elf_libs', 0)} ELF lib(s)"
    )
    ws.record_stage(
        {
            "id": STAGE_APK_AUDIT,
            "status": "ok",
            "tool": spec.name,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": [spec.name, str(apk_path)],
            "exit_code": 0,
            "summary": summary,
            "artifacts": [ARTIFACT_REL],
            "verification": {
                "gate": "apk.audit",
                "result": "pass",
                "detail": "normalized audit written",
            },
            "error": None,
            "data": {
                "backend": spec.name,
                "summary_counts": counts,
                "notes": normalized.get("notes") or [],
                "findings": normalized.get("findings") or [],
            },
            "backend": spec.name,
        }
    )
    return {
        "ok": True,
        "status": "ok",
        "backend": spec.name,
        "summary": summary,
        "artifact": ARTIFACT_REL,
    }


def plugin() -> ToolflowPlugin:
    droidsaw_defaults = TOOL_SPEC_DEFAULTS["droidsaw"]
    apkparser_defaults = TOOL_SPEC_DEFAULTS["apkparser"]
    tools = (
        ToolSpec(
            name="droidsaw",
            config_key=droidsaw_defaults["config_key"],
            env_vars=tuple(droidsaw_defaults["env_vars"]),
            auto_paths=tuple(droidsaw_defaults["auto_paths"]),
            required=False,
            probe_args=("--version",),
            feature_checks={"apk_audit_droidsaw": _droidsaw_feature},
        ),
        ToolSpec(
            name="apkparser",
            config_key=apkparser_defaults["config_key"],
            env_vars=tuple(apkparser_defaults["env_vars"]),
            auto_paths=tuple(apkparser_defaults["auto_paths"]),
            required=False,
            probe_args=("--help",),
            feature_checks={
                "apk_audit_apkparser": _apkparser_feature,
                "apk_audit": _apk_audit_feature,
            },
        ),
    )
    backends = (
        BackendSpec(
            domain="apk_audit",
            name="droidsaw",
            priority=100,
            feature="apk_audit_droidsaw",
            supports=_is_apk,
            handler=apkaudit_tool.run_droidsaw,
            description="droidsaw APK info/audit/ELF/resources analyzer",
        ),
        BackendSpec(
            domain="apk_audit",
            name="apkparser",
            priority=50,
            feature="apk_audit_apkparser",
            supports=_is_apk,
            handler=apkaudit_tool.run_apkparser,
            description="apkparser-rs manifest, permissions and signing fingerprints",
        ),
    )
    stages = (
        StageSpec(
            id=STAGE_APK_AUDIT,
            tool="droidsaw",
            category="apk",
            description="container-level APK audit (manifest, signing, ELF, resources)",
            runner=run_apk_audit,
            optional_in_chain=True,
            routes=("apk",),
            after=STAGE_APK_EXTRACT,
            skill_ref="apk",
        ),
    )
    return ToolflowPlugin(
        name="apkaudit",
        version="1.0",
        description="droidsaw and apkparser APK container audit flow",
        tools=tools,
        backends=backends,
        stages=stages,
    )
