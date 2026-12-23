"""Capabilities flow: capa-rs analysis stage and report section."""

from __future__ import annotations

import time
from pathlib import Path

from .. import triage
from ..config import TOOL_SPEC_DEFAULTS
from ..errors import GateError, XaError
from ..registry import (
    ReportSectionSpec,
    SkillRefSpec,
    StageSpec,
    ToolSpec,
    ToolflowPlugin,
)
from ..stages import STAGE_CAPABILITIES, STAGE_STRINGS
from ..tools import capa as capa_tool
from . import skill_path


def _capa_feature(tc) -> bool:
    tool = tc.tools.get("capa")
    rules = getattr(tc.settings, "capa_rules", None)
    return bool(
        tool is not None
        and tool.status == "ok"
        and rules is not None
        and Path(rules).is_dir()
    )


def _count(value) -> int:
    try:
        return len(value)
    except TypeError:
        return 0


def run_capabilities(ctx, params: dict) -> dict:
    if bool(params.get("skip")):
        raise GateError(
            "capa.skipped",
            "skipped by --skip-capabilities",
            result="not_run",
            code="capa.skipped",
        )
    started = time.monotonic()
    ws = ctx.ws
    facts = triage.facts_for(ws)
    fmt = facts.get("format")
    if fmt not in capa_tool.SUPPORTED_FORMATS:
        raise GateError(
            "capa.format",
            f"unsupported format {fmt}",
            result="not_run",
            code="capa.format",
        )
    ctx.toolchain.probe()
    if not ctx.toolchain.features.get("capabilities"):
        raise GateError(
            "capa.unavailable",
            "capa_cli or capa-rules not configured (set XA_CAPA and XA_CAPA_RULES)",
            result="not_run",
            code="capa.unavailable",
        )
    settings = ctx.toolchain.settings
    configured_exe = getattr(settings, "capa", None)
    if configured_exe:
        exe = Path(str(configured_exe))
    else:
        try:
            exe = Path(str(ctx.toolchain.path("capa")))
        except (GateError, AttributeError):
            exe = Path("capa_cli")
    configured_rules = getattr(settings, "capa_rules", None)
    rules = Path(str(configured_rules)) if configured_rules else ws.root / "capa-rules"
    configured_sigs = getattr(settings, "capa_sigs", None)
    signatures = (
        Path(str(configured_sigs))
        if configured_sigs is not None and Path(str(configured_sigs)).is_dir()
        else None
    )
    sample = ws.active_sample_path()
    out_json = ws.artifact_path(capa_tool.ARTIFACT_REL)
    log_path = ws.log_path(STAGE_CAPABILITIES)
    timeout = int(
        params.get("timeout")
        or getattr(settings, "timeout_sec", capa_tool.DEFAULT_TIMEOUT)
        or capa_tool.DEFAULT_TIMEOUT
    )
    run = capa_tool.run(
        exe,
        sample,
        rules,
        out_json,
        signatures_dir=signatures,
        verbose=bool(params.get("verbose", False)),
        cwd=ws.root,
        timeout=timeout,
        log_path=log_path,
    )
    normalized = None
    error_message = None
    output = "\n".join(
        part
        for part in ((run.stdout or "").strip(), (run.stderr or "").strip())
        if part
    )
    if run.exit_code != 0:
        error_message = f"capa exited {run.exit_code}: {output}".strip()
    else:
        try:
            normalized = capa_tool.parse_output(out_json)
        except XaError as exc:
            detail = "\n".join(part for part in (output, exc.message) if part)
            error_message = f"capa produced no usable JSON: {detail}"
    ok = normalized is not None
    artifacts = [capa_tool.ARTIFACT_REL] if out_json.is_file() else []
    data: dict = {}
    if ok:
        properties = normalized["properties"]
        data = {
            "capabilities": normalized["features_count"],
            "attacks": _count(normalized["attacks"]),
            "mbc": _count(normalized["mbc"]),
            "security_checks": _count(normalized["security_checks"]),
            "pdb": normalized["pdb"],
            "flirt_enabled": bool(
                properties.get("flirt_enabled") or properties.get("flirt")
            ),
        }
        summary = (
            f"{data['capabilities']} feature(s), {data['attacks']} ATT&CK, "
            f"{data['mbc']} MBC, {data['security_checks']} security check(s)"
        )
        detail = summary
    else:
        summary = f"capa failed: {error_message}"
        detail = error_message or "capa failed"
    failure_kind = None
    next_hint = None
    if not ok:
        failure_kind, next_hint = capa_tool.classify_failure(detail, run.exit_code)
        data["failure_kind"] = failure_kind
        data["next_hint"] = next_hint
    error = None
    if not ok:
        error = {"message": error_message or "capa failed", "code": "capa.failed"}
        error["failure_kind"] = failure_kind
        error["next_hint"] = next_hint
    ws.record_stage(
        {
            "id": STAGE_CAPABILITIES,
            "status": "ok" if ok else "failed",
            "tool": "capa",
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": run.argv,
            "exit_code": run.exit_code,
            "summary": summary,
            "artifacts": artifacts,
            "verification": {
                "gate": "capa.analyze",
                "result": "pass" if ok else "fail",
                "detail": detail,
            },
            "error": error,
            "data": data,
        }
    )
    result = {
        "ok": ok,
        "status": "ok" if ok else "failed",
        "summary": summary,
        "artifact": capa_tool.ARTIFACT_REL if out_json.is_file() else None,
    }
    if failure_kind is not None:
        result["failure_kind"] = failure_kind
        result["next_hint"] = next_hint
    return result


def _pairs(value) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, dict):
                detail = "; ".join(f"{k}={v}" for k, v in item.items())
                rows.append((str(key), detail or str(item)))
            elif isinstance(item, list):
                rows.append((str(key), ", ".join(str(part) for part in item)))
            else:
                rows.append((str(key), str(item)))
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                label = (
                    item.get("technique")
                    or item.get("id")
                    or item.get("name")
                    or item.get("rule")
                    or item.get("check")
                    or item.get("title")
                )
                if label is None:
                    label = next(iter(item.values()), "")
                detail = "; ".join(
                    f"{k}={v}"
                    for k, v in item.items()
                    if k not in ("technique", "id", "name", "rule", "check", "title")
                )
                if not detail:
                    detail = str(item.get("detail") or item.get("description") or "")
                rows.append((str(label), detail))
            else:
                rows.append((str(item), ""))
    elif value:
        rows.append((str(value), ""))
    return rows


def _namespace_counts(value) -> list[tuple[str, int]]:
    rows: list[tuple[str, int]] = []
    if isinstance(value, dict):
        for key, item in value.items():
            count = item if isinstance(item, int) else _count(item)
            rows.append((str(key), int(count)))
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                name = item.get("namespace") or item.get("name") or str(item)
                count = item.get("count") or item.get("capabilities")
                rows.append((str(name), int(count) if isinstance(count, int) else _count(item)))
            else:
                rows.append((str(item), 1))
    rows.sort(key=lambda row: (-row[1], row[0]))
    return rows


def render_capabilities(ws, stages: dict[str, dict], registry) -> list[str]:
    from .. import report as report_mod

    record = stages.get(STAGE_CAPABILITIES)
    if record is None:
        return ["NOT_RUN (not attempted)", ""]
    if record.get("status") != "ok":
        failed = [
            f"- capabilities: {record['status']} ({report_mod._gate(record)})",
            f"  - {record.get('summary')}",
        ]
        data = record.get("data") if isinstance(record.get("data"), dict) else {}
        if data.get("failure_kind"):
            failed.append(f"  - failure_kind: {data['failure_kind']}")
        if data.get("next_hint"):
            failed.append(f"  - next_hint: {data['next_hint']}")
        failed.append("")
        return failed
    data = report_mod._json_artifact(ws, capa_tool.ARTIFACT_REL) or {}
    lines: list[str] = []
    add = lines.append
    add(f"- status: {record['status']} ({report_mod._gate(record)})")
    add(f"- features: {data.get('features_count', 0)}")
    pdb = data.get("pdb")
    if not pdb:
        properties = data.get("properties")
        if isinstance(properties, dict) and any(
            key in properties for key in ("pdb_guid", "pdb_filename", "pdb_age")
        ):
            pdb = {
                "guid": properties.get("pdb_guid"),
                "age": properties.get("pdb_age"),
                "filename": properties.get("pdb_filename"),
            }
    if pdb:
        add(
            f"- PDB: `{pdb.get('filename')}` guid `{pdb.get('guid')}` age {pdb.get('age')}"
        )
    tags = data.get("tags") or []
    if tags:
        add("- tags: " + ", ".join(str(tag) for tag in tags[:20]))
    attacks = _pairs(data.get("attacks") or [])
    if attacks:
        add("")
        add("### ATT&CK")
        add("")
        add("| technique | detail |")
        add("| --- | --- |")
        for technique, detail in attacks:
            add(f"| {technique} | {detail} |")
    mbc = _pairs(data.get("mbc") or [])
    if mbc:
        add("")
        add("### MBC")
        add("")
        for name, detail in mbc:
            add(f"- {name}" + (f": {detail}" if detail else ""))
    namespaces = _namespace_counts(data.get("capability_namespaces") or [])
    if namespaces:
        add("")
        add("### Capabilities by namespace")
        add("")
        for name, count in namespaces[:15]:
            add(f"- {name}: {count}")
    checks = _pairs(data.get("security_checks") or [])
    if checks:
        add("")
        add("### Security checks")
        add("")
        add("| check | detail |")
        add("| --- | --- |")
        for name, detail in checks:
            add(f"| {name} | {detail} |")
    add("")
    return lines


def plugin() -> ToolflowPlugin:
    defaults = TOOL_SPEC_DEFAULTS["capa"]
    tools = (
        ToolSpec(
            name="capa",
            config_key=defaults["config_key"],
            env_vars=tuple(defaults["env_vars"]),
            auto_paths=tuple(defaults["auto_paths"]),
            required=False,
            probe_args=("--version",),
            feature_checks={"capabilities": _capa_feature},
        ),
    )
    stages = (
        StageSpec(
            id=STAGE_CAPABILITIES,
            tool="capa",
            category="analysis",
            description="capa-rs capability, ATT&CK/MBC, and security checks",
            runner=run_capabilities,
            optional_in_chain=True,
            routes=("native-x64", "native-x86", "native-arm64", "native-other", "vmp", "themida", "tvm"),
            after=STAGE_STRINGS,
            skill_ref="capabilities",
        ),
    )
    sections = (
        ReportSectionSpec(
            id="capabilities",
            order=45,
            title="Capabilities & security checks",
            render=render_capabilities,
        ),
    )
    skill_refs = (
        SkillRefSpec(
            name="capabilities",
            path=skill_path("capabilities"),
            summary="capa-rs capabilities, ATT&CK/MBC, security checks, PDB",
            routes=("native-x64", "native-x86", "native-arm64", "vmp", "themida", "tvm"),
            stages=(STAGE_CAPABILITIES,),
        ),
    )
    return ToolflowPlugin(
        name="capa",
        version="1.0",
        description="capa-rs capability and security check flow",
        tools=tools,
        stages=stages,
        report_sections=sections,
        skill_refs=skill_refs,
    )
