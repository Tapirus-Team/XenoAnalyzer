"""Unpacking flow: vmp-unpack and unthemidator backends, stages, routes."""

from __future__ import annotations

from pathlib import Path

from .. import route as route_mod
from .. import unpack
from ..config import TOOL_SPEC_DEFAULTS
from ..registry import (
    BackendSpec,
    ReportSectionSpec,
    RouteRule,
    SkillRefSpec,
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
    STAGE_UNPACK_THEMIDA,
    STAGE_UNPACK_VMP,
    STAGE_YARA_COMPILE,
    STAGE_YARA_SUGGEST,
    STAGE_YARA_VALIDATE,
)
from . import skill_path


def _vmp_feature(tc) -> bool:
    tool = tc.tools.get("vmp-unpack")
    if tool is None or tool.status != "ok" or tool.path is None:
        return False
    candidates = [
        tool.path.parent / "vmp-unpack" / "catalog",
        tc.settings.repo / "bin" / "vmp-unpack" / "catalog",
        tc.settings.repo / "3rdparty" / "vmp-lazy-unpack" / "catalog",
    ]
    catalog = next((path for path in candidates if path.is_dir()), None)
    return bool(
        catalog
        and (catalog / "catalog.json").is_file()
        and (catalog / "ntdll.dll").is_file()
    )


def _themida_feature(tc) -> bool:
    tool = tc.tools.get("unthemidator")
    if tool is None or tool.status != "ok" or tool.path is None:
        return False
    parent = Path(tool.path).parent
    return (parent / "catalog.json").is_file() and (parent / "catalog_32.json").is_file()


def _route_info(st: dict) -> tuple[str | None, str | None]:
    record = st.get(STAGE_TRIAGE) or {}
    data = record.get("data") or {}
    return data.get("recommended_route"), data.get("route_note")


def _match(name: str):
    def match(manifest: dict, st: dict[str, dict]) -> bool:
        route, _note = _route_info(st)
        return route == name

    return match


def run_unpack_vmp(ctx, params: dict) -> dict:
    result = unpack.unpack(
        ctx.ws,
        "vmp",
        license_file=params.get("license_file"),
        trace=bool(params.get("trace", False)),
        timeout=int(params["timeout"]) if params.get("timeout") else None,
        toolchain=ctx.toolchain,
    )
    return {"ok": result.get("ok", False), **result}


def run_unpack_themida(ctx, params: dict) -> dict:
    result = unpack.unpack(
        ctx.ws,
        "themida",
        license_file=params.get("license_file"),
        trace=bool(params.get("trace", False)),
        timeout=int(params["timeout"]) if params.get("timeout") else None,
        toolchain=ctx.toolchain,
    )
    return {"ok": result.get("ok", False), **result}


def _unpack_plan(stage_id: str, route_name: str):
    def plan(manifest: dict, st: dict[str, dict], registry):
        _route, note = _route_info(st)
        record = st.get(stage_id)
        if record is None:
            return [
                route_mod._action(stage_id, f"triage: {route_name} candidate", registry)
            ], note
        if record.get("status") == "failed":
            return (
                [],
                f"{stage_id} failed: {route_mod.error_text(record)}; see the stage log before retrying",
            )
        dump = st.get(STAGE_TRIAGE_DUMP)
        if dump is None or dump.get("status") == "failed":
            return [
                route_mod._action(
                    STAGE_TRIAGE_DUMP,
                    "dump produced; re-triage the active sample",
                    registry,
                )
            ], note
        dump_data = dump.get("data") or {}
        return route_mod.analysis_chain(
            st,
            native=dump_data.get("recommended_route")
            in ("native-x64", "native-x86", "native-arm64"),
            route_name=route_name,
            registry=registry,
            note=dump_data.get("route_note") or note,
        )

    return plan


def _profile_applies(route_name: str):
    def applies(facts: dict) -> bool:
        route = facts.get("recommended_route")
        if route == route_name:
            return True
        if route != "unsupported":
            return False
        return any(
            candidate.get("name") in ("generic-packer", "unknown-packer")
            for candidate in facts.get("candidates") or []
        )

    return applies


def render_unpacking(ws, stages: dict[str, dict], registry) -> list[str]:
    from .. import report as report_mod

    lines: list[str] = []
    add = lines.append
    for stage_id, label in (
        (STAGE_UNPACK_VMP, "vmp-unpack"),
        (STAGE_UNPACK_THEMIDA, "unthemidator"),
    ):
        record = stages.get(stage_id)
        if record is None:
            add(f"- {label}: NOT_RUN (not attempted)")
            continue
        add(f"- {label}: {record['status']} ({report_mod._gate(record)})")
        add(f"  - {record.get('summary')}")
        if record.get("error"):
            add(f"  - error: {record['error'].get('message')}")
    dump = stages.get(STAGE_TRIAGE_DUMP)
    add("")
    if dump is None:
        add("Dump triage: NOT_RUN (no dump produced)")
    else:
        add(f"Dump triage: {dump['status']} ({report_mod._gate(dump)})")
        data = dump.get("data") or {}
        add(
            f"- dump route: {data.get('recommended_route')}, "
            f"format {data.get('format')} / {data.get('arch')}"
        )
        if dump.get("summary"):
            add(f"- {dump['summary']}")
    add("")
    return lines


def plugin() -> ToolflowPlugin:
    vmp_defaults = TOOL_SPEC_DEFAULTS["vmp-unpack"]
    themida_defaults = TOOL_SPEC_DEFAULTS["unthemidator"]
    tools = (
        ToolSpec(
            name="vmp-unpack",
            config_key=vmp_defaults["config_key"],
            env_vars=tuple(vmp_defaults["env_vars"]),
            auto_paths=tuple(vmp_defaults["auto_paths"]),
            required=False,
            probe_args=None,
            feature_checks={"pe_unpack_vmp": _vmp_feature},
        ),
        ToolSpec(
            name="unthemidator",
            config_key=themida_defaults["config_key"],
            env_vars=tuple(themida_defaults["env_vars"]),
            auto_paths=tuple(themida_defaults["auto_paths"]),
            required=False,
            probe_args=("--help",),
            feature_checks={"pe_unpack_themida": _themida_feature},
        ),
    )
    backends = (
        BackendSpec(
            domain="unpack",
            name="vmp",
            priority=100,
            feature="pe_unpack_vmp",
            supports=lambda facts: facts.get("recommended_route") == "vmp",
            handler=unpack.run_vmp_backend,
            description="VMProtect unpacker (vmp-unpack)",
        ),
        BackendSpec(
            domain="unpack",
            name="themida",
            priority=90,
            feature="pe_unpack_themida",
            supports=lambda facts: facts.get("recommended_route") == "themida",
            handler=unpack.run_themida_backend,
            description="Themida/WinLicense unpacker (unthemidator)",
        ),
    )
    stages = (
        StageSpec(
            id=STAGE_UNPACK_VMP,
            tool="vmp-unpack",
            category="unpack",
            description="unpack VMProtect PE and re-triage the dump",
            runner=run_unpack_vmp,
            skill_ref="unpack-vmp",
        ),
        StageSpec(
            id=STAGE_UNPACK_THEMIDA,
            tool="unthemidator",
            category="unpack",
            description="unpack Themida/WinLicense PE and re-triage the dump",
            runner=run_unpack_themida,
            skill_ref="unpack-themida",
        ),
    )
    profile_plan = (
        STAGE_UNPACK_VMP,
        STAGE_TRIAGE_DUMP,
        STAGE_FD_OPEN,
        STAGE_STRINGS,
        STAGE_YARA_SUGGEST,
        STAGE_YARA_COMPILE,
        STAGE_YARA_VALIDATE,
        STAGE_REPORT,
    )
    themida_plan = (
        STAGE_UNPACK_THEMIDA,
        STAGE_TRIAGE_DUMP,
        STAGE_FD_OPEN,
        STAGE_STRINGS,
        STAGE_YARA_SUGGEST,
        STAGE_YARA_COMPILE,
        STAGE_YARA_VALIDATE,
        STAGE_REPORT,
    )
    routes = (
        RouteRule(
            name="vmp",
            priority=105,
            match=_match("vmp"),
            plan=_unpack_plan(STAGE_UNPACK_VMP, "vmp"),
            profile="vmp",
            profile_plan=profile_plan,
            profile_applies=_profile_applies("vmp"),
        ),
        RouteRule(
            name="themida",
            priority=104,
            match=_match("themida"),
            plan=_unpack_plan(STAGE_UNPACK_THEMIDA, "themida"),
            profile="themida",
            profile_plan=themida_plan,
            profile_applies=_profile_applies("themida"),
        ),
    )
    sections = (
        ReportSectionSpec(
            id="unpack",
            order=20,
            title="Unpacking",
            render=render_unpacking,
        ),
    )
    skill_refs = (
        SkillRefSpec(
            name="unpack-vmp",
            path=skill_path("unpack-vmp"),
            summary="VMProtect unpacking",
            routes=("vmp",),
            stages=(STAGE_UNPACK_VMP,),
        ),
        SkillRefSpec(
            name="unpack-themida",
            path=skill_path("unpack-themida"),
            summary="Themida/WinLicense unpacking",
            routes=("themida",),
            stages=(STAGE_UNPACK_THEMIDA,),
        ),
    )
    return ToolflowPlugin(
        name="unpack",
        version="1.0",
        description="VMP and Themida unpacking",
        tools=tools,
        backends=backends,
        stages=stages,
        routes=routes,
        report_sections=sections,
        skill_refs=skill_refs,
    )
