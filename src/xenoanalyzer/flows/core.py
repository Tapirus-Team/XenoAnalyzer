"""Core built-in flow: triage, strings, report, routes, actions, skills."""

from __future__ import annotations

from .. import route as route_mod
from .. import strings as strings_mod
from .. import triage
from ..config import TOOL_SPEC_DEFAULTS
from ..errors import XaError
from ..registry import (
    ActionSpec,
    ReportSectionSpec,
    RouteRule,
    SkillRefSpec,
    StageContext,
    StageSpec,
    ToolSpec,
    ToolflowPlugin,
)
from ..stages import (
    STAGE_FD_OPEN,
    STAGE_REPORT,
    STAGE_STRINGS,
    STAGE_TRIAGE,
    STAGE_TRIAGE_DUMP,
    STAGE_YARA_COMPILE,
    STAGE_YARA_SUGGEST,
    STAGE_YARA_VALIDATE,
)
from ..toolchain import probe_python_deps
from ..workspace import Workspace
from . import skill_path

NATIVE_PLAN = (
    STAGE_FD_OPEN,
    STAGE_STRINGS,
    STAGE_YARA_SUGGEST,
    STAGE_YARA_COMPILE,
    STAGE_YARA_VALIDATE,
    STAGE_REPORT,
)


def _triage_data(st: dict) -> tuple[str | None, str | None]:
    record = st.get(STAGE_TRIAGE) or {}
    data = record.get("data") or {}
    return data.get("recommended_route"), data.get("route_note")


def _route_match(name: str):
    def match(manifest: dict, st: dict[str, dict]) -> bool:
        route, _note = _triage_data(st)
        return route == name

    return match


def _native_plan(route_name: str, *, native: bool):
    def plan(manifest: dict, st: dict[str, dict], registry):
        _route, note = _triage_data(st)
        return route_mod.analysis_chain(
            st,
            native=native,
            route_name=route_name,
            registry=registry,
            note=note,
        )

    return plan


def _needs_human_plan(manifest: dict, st: dict[str, dict], registry):
    _route, note = _triage_data(st)
    return [], note or "multiple high-confidence protectors; choose with xa unpack --tool vmp|themida"


def _native_applies(facts: dict) -> bool:
    return facts.get("recommended_route") in (
        "native-x64",
        "native-x86",
        "native-arm64",
        "native-other",
    )


# -- stage runners -------------------------------------------------------
def run_triage(ctx: StageContext, params: dict) -> dict:
    parsed = triage.run(ctx.ws, stage_id=STAGE_TRIAGE)
    return {"ok": bool(parsed.get("parse_ok")), "route": parsed.get("recommended_route")}


def run_triage_dump(ctx: StageContext, params: dict) -> dict:
    parsed = triage.run(ctx.ws, stage_id=STAGE_TRIAGE_DUMP)
    return {"ok": bool(parsed.get("parse_ok")), "route": parsed.get("recommended_route")}


def run_strings(ctx: StageContext, params: dict) -> dict:
    result = strings_mod.run(
        ctx.ws,
        min_len=int(params.get("min_len", strings_mod.DEFAULT_MIN_LEN)),
        limit=int(params.get("limit", strings_mod.DEFAULT_LIMIT)),
    )
    return {
        "ok": True,
        "total": result["total"],
        "ascii": result["ascii"],
        "utf16": result["utf16"],
    }


def run_report(ctx: StageContext, params: dict) -> dict:
    from .. import report as report_mod

    result = report_mod.build(ctx.ws, registry=ctx.registry)
    return {
        "ok": result["ok"],
        "path": result["path"],
        "bytes": result["bytes"],
        "problems": result["problems"],
    }


# -- report section ------------------------------------------------------
def render_protection(ws, stages: dict[str, dict], registry) -> list[str]:
    from .. import report as report_mod

    lines: list[str] = []
    add = lines.append
    triage_record = stages.get(STAGE_TRIAGE)
    artifact = ws.root / "artifacts" / "triage.json"
    if triage_record is None or not artifact.is_file():
        add("NOT_RUN (no triage artifact)")
        add("")
        return lines
    facts = report_mod._json_artifact(ws, "artifacts/triage.json")
    if facts is None:
        add("triage artifact unreadable")
        add("")
        return lines
    add(f"- format: {facts.get('format')} / {facts.get('arch')} ({facts.get('bits')} bit)")
    add(f"- entry: {facts.get('entry')} (in executable section: {facts.get('entry_in_exec')})")
    add(
        f"- sections: {len(facts.get('sections') or [])}, "
        f"imports: {(facts.get('imports') or {}).get('count')}"
    )
    add(f"- recommended route: {facts.get('recommended_route')}")
    if facts.get("route_note"):
        add(f"- route note: {facts['route_note']}")
    candidates = facts.get("candidates") or []
    if candidates:
        add("")
        add("| candidate | confidence | evidence |")
        add("| --- | --- | --- |")
        for candidate in candidates:
            evidence = "; ".join(candidate.get("evidence") or [])
            add(f"| {candidate.get('name')} | {candidate.get('confidence')} | {evidence} |")
    yara_matches = (facts.get("yara") or {}).get("matches") or []
    if yara_matches:
        add("")
        add(
            "Protector YARA matches: "
            + ", ".join(match["identifier"] for match in yara_matches)
        )
    if (facts.get("yara") or {}).get("error"):
        add("")
        add(f"Protector YARA error: {facts['yara']['error']}")
    add("")
    return lines


# -- core actions --------------------------------------------------------
def _workspace_from_params(params: dict):
    ws_obj = params.get("__workspace__")
    if ws_obj is not None:
        return ws_obj
    ws_path = params.get("ws_path") or params.get("ws")
    if not ws_path:
        raise XaError("workspace path is required", code="action.ws_required")
    return Workspace.open(ws_path)


def action_catalog(rt, params: dict) -> dict:
    return rt.catalog(
        include_schemas=bool(params.get("include_schemas", True)),
        refresh=bool(params.get("refresh", False)),
    )


def action_workspace_init(rt, params: dict) -> dict:
    sample = params.get("sample") or params.get("path")
    if not sample:
        raise XaError("sample is required", code="bad-param")
    root = rt.settings.workspace_root_for(
        sample, params.get("root") or params.get("ws_root")
    )
    ws = Workspace.create(sample, root, force=bool(params.get("force", False)))
    ws.record_plugins(rt.registry)
    return {
        "ok": True,
        "ws": str(ws.root),
        "active": ws.active_rel(),
        "sample": ws.manifest["sample"],
        "sha256": ws.sample_sha,
    }


def action_workspace_status(rt, params: dict) -> dict:
    ws = _workspace_from_params(params)
    sample = ws.manifest["sample"]
    stages = ws.latest_all()
    rows = [
        {
            "id": record["id"],
            "status": record["status"],
            "gate": (record.get("verification") or {}).get("gate"),
            "result": (record.get("verification") or {}).get("result"),
            "summary": record.get("summary"),
        }
        for record in sorted(stages.values(), key=lambda r: r.get("started_at", ""))
    ]
    return {
        "ok": True,
        "ws": str(ws.root),
        "sample": sample,
        "active": ws.active_rel(),
        "active_sample": ws.active_rel(),
        "sha256": sample["sha256"],
        "stages": rows,
        "next": ws.manifest.get("next") or [],
        "note": ws.manifest.get("next_note"),
        "next_note": ws.manifest.get("next_note"),
        "plugins": ws.manifest.get("plugins") or [],
        "harness": ws.manifest.get("harness") or {},
    }


def action_workspace_route(rt, params: dict) -> dict:
    ws = _workspace_from_params(params)
    actions, note = route_mod.recommend(ws.manifest, registry=rt.registry)
    return {
        "ok": True,
        "ws": str(ws.root),
        "next": actions,
        "note": note,
    }


def action_stage_run(rt, params: dict) -> dict:
    ws = _workspace_from_params(params)
    stage = params.get("stage") or params.get("id")
    if not stage:
        raise XaError("stage is required", code="bad-param")
    nested = params.get("params")
    if isinstance(nested, dict):
        stage_params = dict(nested)
    else:
        excluded = {
            "stage",
            "id",
            "__workspace__",
            "ws_path",
            "ws",
            "verify",
            "baseline",
            "profile",
            "allow_host_exec",
        }
        stage_params = {key: value for key, value in params.items() if key not in excluded}
    return rt.run_stage(
        ws,
        str(stage),
        stage_params,
        allow_host_exec=params.get("allow_host_exec"),
        verify=bool(params.get("verify", False)),
        baseline=params.get("baseline"),
        profile=str(params.get("profile", "auto")),
    )


def action_query(rt, params: dict) -> dict:
    ws = _workspace_from_params(params)
    domain = params.get("domain")
    op = params.get("op")
    if not domain or not op:
        raise XaError("domain and op are required", code="bad-param")
    nested = params.get("params")
    if isinstance(nested, dict):
        query_params = dict(nested)
    else:
        excluded = {"domain", "op", "__workspace__", "ws_path", "ws"}
        query_params = {
            key: value for key, value in params.items() if key not in excluded
        }
    return rt.query(ws, str(domain), str(op), query_params)


def action_report_build(rt, params: dict) -> dict:
    from .. import report as report_mod

    ws = _workspace_from_params(params)
    result = report_mod.build(ws, registry=rt.registry)
    return {"ok": result["ok"], "ws": str(ws.root), **result}


def action_skill_load(rt, params: dict) -> dict:
    return rt.load_skill_bundle(
        route=params.get("route"),
        stopped_at=params.get("stopped_at"),
        stage=params.get("stage"),
        include_entry=bool(params.get("include_entry", False)),
        skill=params.get("skill"),
        reference=params.get("reference"),
    )


def plugin() -> ToolflowPlugin:
    tools = (
        ToolSpec(
            name="python-deps",
            config_key="python_deps",
            required=True,
            probe_args=None,
            custom_probe=probe_python_deps,
        ),
        ToolSpec(
            name="xa-harness",
            config_key="xa_harness",
            env_vars=("XA_HARNESS",),
            auto_paths=TOOL_SPEC_DEFAULTS["xa-harness"]["auto_paths"],
            required=False,
            probe_args=("--version",),
            feature_checks={
                "agent_harness": lambda tc: tc.tools.get("xa-harness") is not None
                and tc.tools["xa-harness"].status == "ok"
            },
        ),
    )
    stages = (
        StageSpec(
            id=STAGE_TRIAGE,
            tool="xenoanalyzer.triage",
            category="triage",
            description="classify format/arch, match protector YARA, recommend route",
            runner=run_triage,
            skill_ref="triage",
        ),
        StageSpec(
            id=STAGE_TRIAGE_DUMP,
            tool="xenoanalyzer.triage",
            category="triage",
            description="re-triage an unpacked dump as the active sample",
            runner=run_triage_dump,
            after=STAGE_TRIAGE,
        ),
        StageSpec(
            id=STAGE_STRINGS,
            tool="xenoanalyzer.strings",
            category="analysis",
            description="extract ASCII/UTF-16 strings from the active sample",
            runner=run_strings,
        ),
        StageSpec(
            id=STAGE_REPORT,
            tool="xenoanalyzer.report",
            category="report",
            description="render reports/report.md and verify evidence hashes",
            runner=run_report,
            skill_ref="report",
        ),
    )
    routes = (
        RouteRule(
            name="needs_human",
            priority=110,
            match=_route_match("needs_human"),
            plan=_needs_human_plan,
        ),
        RouteRule(
            name="native-x64",
            priority=100,
            match=_route_match("native-x64"),
            plan=_native_plan("native-x64", native=True),
            profile="native",
            profile_plan=NATIVE_PLAN,
            profile_applies=_native_applies,
        ),
        RouteRule(
            name="native-x86",
            priority=100,
            match=_route_match("native-x86"),
            plan=_native_plan("native-x86", native=True),
            profile="native",
            profile_plan=NATIVE_PLAN,
            profile_applies=_native_applies,
        ),
        RouteRule(
            name="native-arm64",
            priority=100,
            match=_route_match("native-arm64"),
            plan=_native_plan("native-arm64", native=True),
            profile="native",
            profile_plan=NATIVE_PLAN,
            profile_applies=_native_applies,
        ),
        RouteRule(
            name="native-other",
            priority=90,
            match=_route_match("native-other"),
            plan=_native_plan("native-other", native=False),
            profile="native",
            profile_plan=NATIVE_PLAN,
            profile_applies=_native_applies,
        ),
        RouteRule(
            name="unsupported",
            priority=80,
            match=_route_match("unsupported"),
            plan=_native_plan("unsupported", native=False),
        ),
        RouteRule(
            name="unknown",
            priority=70,
            match=_route_match("unknown"),
            plan=_native_plan("unknown", native=False),
        ),
    )

    def render_security(ws, stages: dict[str, dict], registry) -> list[str]:
        from .. import report as report_mod

        return report_mod.render_security_assessment(ws, stages, registry)

    sections = (
        ReportSectionSpec(
            id="protection",
            order=10,
            title="Protection diagnosis",
            render=render_protection,
        ),
        ReportSectionSpec(
            id="security-assessment",
            order=80,
            title="Reverse engineering & security assessment",
            render=render_security,
        ),
    )
    actions = (
        ActionSpec(
            name="catalog",
            description="list plugins, tools, stages, backends, profiles, actions",
            input_schema={"type": "object", "properties": {"include_schemas": {"type": "boolean"}, "refresh": {"type": "boolean"}}},
            handler=action_catalog,
            mutating=False,
            requires_ws=False,
        ),
        ActionSpec(
            name="workspace.init",
            description="create or reuse a workspace for a sample",
            input_schema={"type": "object", "properties": {"sample": {"type": "string"}, "force": {"type": "boolean"}, "root": {"type": "string"}}},
            handler=action_workspace_init,
            mutating=True,
            requires_ws=False,
        ),
        ActionSpec(
            name="workspace.status",
            description="manifest summary and latest stage table",
            input_schema={"type": "object", "properties": {"ws_path": {"type": "string"}}},
            handler=action_workspace_status,
            mutating=False,
            requires_ws=True,
        ),
        ActionSpec(
            name="workspace.route",
            description="explain the recommended next stages",
            input_schema={"type": "object", "properties": {"ws_path": {"type": "string"}}},
            handler=action_workspace_route,
            mutating=False,
            requires_ws=True,
        ),
        ActionSpec(
            name="stage.run",
            description="run one registered stage by id",
            input_schema={"type": "object", "properties": {"ws_path": {"type": "string"}, "stage": {"type": "string"}, "params": {"type": "object"}}},
            handler=action_stage_run,
            mutating=True,
            requires_ws=True,
        ),
        ActionSpec(
            name="query",
            description="run a query domain operation",
            input_schema={"type": "object", "properties": {"ws_path": {"type": "string"}, "domain": {"type": "string"}, "op": {"type": "string"}, "params": {"type": "object"}}},
            handler=action_query,
            mutating=True,
            requires_ws=True,
        ),
        ActionSpec(
            name="report.build",
            description="render reports/report.md and verify evidence",
            input_schema={"type": "object", "properties": {"ws_path": {"type": "string"}}},
            handler=action_report_build,
            mutating=True,
            requires_ws=True,
        ),
        ActionSpec(
            name="skill.load",
            description="load bundled skills or skill reference documents filtered by route or stage",
            input_schema={"type": "object", "properties": {"route": {"type": "string"}, "stopped_at": {"type": "string"}, "stage": {"type": "string"}, "include_entry": {"type": "boolean"}, "skill": {"type": "string"}, "reference": {"type": "string"}}},
            handler=action_skill_load,
            mutating=False,
            requires_ws=False,
        ),
    )
    skill_refs = (
        SkillRefSpec(
            name="triage",
            path=skill_path("triage"),
            summary="triage, route reading, analysis summary",
            stages=(STAGE_TRIAGE, STAGE_TRIAGE_DUMP),
        ),
        SkillRefSpec(
            name="analysis",
            path=skill_path("analysis"),
            summary="detailed analysis loop and evidence grading",
        ),
        SkillRefSpec(
            name="report",
            path=skill_path("report"),
            summary="technical report template and quality checks",
            stages=(STAGE_REPORT,),
        ),
    )
    return ToolflowPlugin(
        name="core",
        version="1.0",
        description="core triage, strings, report, routes and actions",
        tools=tools,
        stages=stages,
        routes=routes,
        report_sections=sections,
        actions=actions,
        skill_refs=skill_refs,
    )
