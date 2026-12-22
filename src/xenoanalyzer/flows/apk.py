"""APK/DEX flow: rust_ASC tool, stages, query domain, route, report section."""

from __future__ import annotations

from .. import apk
from .. import route as route_mod
from ..config import TOOL_SPEC_DEFAULTS
from ..errors import XaError
from ..registry import (
    QueryDomainSpec,
    ReportSectionSpec,
    RouteRule,
    SkillRefSpec,
    StageSpec,
    ToolSpec,
    ToolflowPlugin,
)
from ..stages import (
    STAGE_APK_AUDIT,
    STAGE_APK_DECOMPILE,
    STAGE_APK_EXTRACT,
    STAGE_APK_RECON,
    STAGE_REPORT,
    STAGE_STRINGS,
    STAGE_TRIAGE,
    STAGE_YARA_COMPILE,
    STAGE_YARA_SUGGEST,
    STAGE_YARA_VALIDATE,
)
from ..tools import rustasc
from . import skill_path

QUERY_OPS = (
    "listclass",
    "liststring",
    "listmethod",
    "getclass",
    "getmanifest",
    "findrefs",
    "export",
)


def _route_info(st: dict) -> tuple[str | None, str | None]:
    record = st.get(STAGE_TRIAGE) or {}
    data = record.get("data") or {}
    return data.get("recommended_route"), data.get("route_note")


def _match(name: str):
    def match(manifest: dict, st: dict[str, dict]) -> bool:
        route, _note = _route_info(st)
        return route == name

    return match


def run_recon(ctx, params: dict) -> dict:
    result = apk.recon(ctx.ws, toolchain=ctx.toolchain)
    return {
        "ok": result["ok"],
        "classes": result.get("classes"),
        "recon": result.get("recon"),
    }


def run_extract(ctx, params: dict) -> dict:
    result = apk.extract(
        ctx.ws,
        categories=str(params.get("categories") or ",".join(apk.CATEGORIES)),
        max_asset_size=int(params.get("max_asset_size", 0) or 0),
    )
    return result


def run_decompile(ctx, params: dict) -> dict:
    result = apk.decompile(
        ctx.ws,
        prefix=params.get("prefix"),
        classes=params.get("classes"),
        limit=int(params.get("limit", apk.DEFAULT_DECOMPILE_LIMIT)),
        threads=int(params.get("threads") or apk.DEFAULT_THREADS),
        toolchain=ctx.toolchain,
    )
    return result


def handle_query(rt, ws, op: str, params: dict) -> dict:
    tc = rt.toolchain
    if op == "listclass":
        result = apk.listclass(ws, prefix=params.get("prefix"), toolchain=tc)
    elif op == "liststring":
        result = apk.liststring(ws, filt=params.get("filter"), toolchain=tc)
    elif op == "listmethod":
        result = apk.listmethod(
            ws, cls=params.get("class"), filt=params.get("filter"), toolchain=tc
        )
    elif op == "getclass":
        value = params.get("value") or params.get("class")
        if not value:
            raise XaError("getclass needs value", code="bad-param")
        result = apk.getclass(ws, str(value), toolchain=tc)
    elif op == "getmanifest":
        result = apk.getmanifest(ws, toolchain=tc)
    elif op == "findrefs":
        kind = params.get("kind")
        if kind not in rustasc.FINDREF_KINDS:
            raise XaError(f"unknown findrefs kind {kind!r}", code="bad-param")
        result = apk.findrefs(
            ws,
            str(kind),
            str(params.get("value") or ""),
            class_name=params.get("class") or params.get("class_name"),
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
    else:
        raise XaError(f"unsupported apk op: {op}", code="bad-param")
    return {"ok": result.get("ok", True), "ws": str(ws.root), **result}


def plan_apk(manifest: dict, st: dict[str, dict], registry):
    _route, note = _route_info(st)
    recon = st.get(STAGE_APK_RECON)
    if recon is None or recon.get("status") == "failed":
        return [route_mod._action(STAGE_APK_RECON, "triage: APK", registry)], note
    extract = st.get(STAGE_APK_EXTRACT)
    if extract is None or extract.get("status") == "failed":
        return [
            route_mod._action(STAGE_APK_EXTRACT, "dump dex/native/assets", registry)
        ], note
    if st.get(STAGE_APK_DECOMPILE) is None:
        return (
            [
                route_mod._action(
                    STAGE_APK_DECOMPILE,
                    "decompile classes (optional, default 200)",
                    registry,
                    required=False,
                )
            ],
            note,
        )
    return route_mod.analysis_chain(
        st, native=False, route_name="apk", registry=registry, note=note
    )


def render_apk(ws, stages: dict[str, dict], registry) -> list[str]:
    from .. import report as report_mod

    lines: list[str] = []
    add = lines.append
    recon = stages.get(STAGE_APK_RECON)
    extract = stages.get(STAGE_APK_EXTRACT)
    decompiled = stages.get(STAGE_APK_DECOMPILE)
    audit = stages.get(STAGE_APK_AUDIT)
    if recon is None and extract is None and decompiled is None and audit is None:
        add("- NOT_RUN (not an APK workspace)")
        add("")
        return lines
    if recon is None:
        add("- recon: NOT_RUN")
    else:
        data = recon.get("data") or {}
        add(f"- recon: {recon['status']} ({report_mod._gate(recon)})")
        add(f"  - {recon.get('summary')}")
        add(f"  - package: {data.get('package')}")
        packages = data.get("top_packages") or []
        if packages:
            add(
                "  - top packages: "
                + ", ".join(f"{p['package']} ({p['classes']})" for p in packages[:5])
            )
    if extract is None:
        add("- extract: NOT_RUN")
    else:
        add(f"- extract: {extract['status']} ({report_mod._gate(extract)})")
        add(f"  - {extract.get('summary')}")
    if decompiled is None:
        add("- decompile: NOT_RUN")
    else:
        add(f"- decompile: {decompiled['status']} ({report_mod._gate(decompiled)})")
        add(f"  - {decompiled.get('summary')}")
    if audit is not None:
        data = audit.get("data") or {}
        backend = data.get("backend") or audit.get("backend") or "?"
        add(f"- audit: {audit['status']} ({report_mod._gate(audit)}) [{backend}]")
        add(f"  - {audit.get('summary')}")
        counts = data.get("summary_counts") or {}
        if counts:
            add(
                "  - findings: "
                + ", ".join(f"{key}={value}" for key, value in counts.items())
            )
        for item in data.get("findings") or []:
            if isinstance(item, dict):
                label = item.get("title") or item.get("rule") or item.get("id") or item
                severity = item.get("severity") or ""
                add(f"    - [{severity}] {label}")
            else:
                add(f"    - {item}")
        for note in data.get("notes") or []:
            add(f"  - note: {note}")
    add("")
    add("Scans belong on the extracted DEX, not on the APK container.")
    add("")
    return lines


def plugin() -> ToolflowPlugin:
    defaults = TOOL_SPEC_DEFAULTS["rust_ASC"]
    tools = (
        ToolSpec(
            name="rust_ASC",
            config_key=defaults["config_key"],
            env_vars=tuple(defaults["env_vars"]),
            auto_paths=tuple(defaults["auto_paths"]),
            required=False,
            probe_args=("--help",),
            feature_checks={
                "android": lambda tc: tc.tools.get("rust_ASC") is not None
                and tc.tools["rust_ASC"].status == "ok"
            },
        ),
    )
    stages = (
        StageSpec(
            id=STAGE_APK_RECON,
            tool="rust_ASC",
            category="apk",
            description="list classes and decode AndroidManifest.xml",
            runner=run_recon,
            skill_ref="apk",
        ),
        StageSpec(
            id=STAGE_APK_EXTRACT,
            tool="zipfile",
            category="apk",
            description="dump dex/native/assets into the workspace",
            runner=run_extract,
            skill_ref="apk",
        ),
        StageSpec(
            id=STAGE_APK_DECOMPILE,
            tool="rust_ASC",
            category="apk",
            description="decompile Dalvik classes to Java",
            runner=run_decompile,
            optional_in_chain=True,
            skill_ref="apk",
        ),
    )
    plan = (
        STAGE_APK_RECON,
        STAGE_APK_EXTRACT,
        STAGE_APK_DECOMPILE,
        STAGE_STRINGS,
        STAGE_YARA_SUGGEST,
        STAGE_YARA_COMPILE,
        STAGE_YARA_VALIDATE,
        STAGE_REPORT,
    )
    routes = (
        RouteRule(
            name="apk",
            priority=107,
            match=_match("apk"),
            plan=plan_apk,
            profile="apk",
            profile_plan=plan,
            profile_applies=lambda facts: facts.get("recommended_route") == "apk",
        ),
    )
    query_domains = (
        QueryDomainSpec(
            name="apk",
            description="APK/DEX query operations through rust_ASC",
            ops=QUERY_OPS,
            handler=handle_query,
        ),
    )
    sections = (
        ReportSectionSpec(
            id="apk",
            order=60,
            title="APK",
            render=render_apk,
        ),
    )
    skill_refs = (
        SkillRefSpec(
            name="apk",
            path=skill_path("apk"),
            summary="APK/DEX recon, extraction, decompilation, audit",
            routes=("apk",),
            stages=(
                STAGE_APK_RECON,
                STAGE_APK_EXTRACT,
                STAGE_APK_DECOMPILE,
                STAGE_APK_AUDIT,
            ),
        ),
    )
    return ToolflowPlugin(
        name="apk",
        version="1.0",
        description="APK/DEX analysis",
        tools=tools,
        stages=stages,
        routes=routes,
        query_domains=query_domains,
        report_sections=sections,
        skill_refs=skill_refs,
    )
