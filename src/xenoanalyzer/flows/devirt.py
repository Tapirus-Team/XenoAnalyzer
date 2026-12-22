"""TVM devirtualization flow: scan, run, verify stages and route."""

from __future__ import annotations

from .. import devirt
from .. import route as route_mod
from ..config import TOOL_SPEC_DEFAULTS
from ..errors import GateError
from ..registry import (
    ReportSectionSpec,
    RouteRule,
    SkillRefSpec,
    StageSpec,
    ToolSpec,
    ToolflowPlugin,
)
from ..stages import (
    STAGE_DEVIRT_RUN,
    STAGE_DEVIRT_SCAN,
    STAGE_DEVIRT_VERIFY,
    STAGE_REPORT,
    STAGE_STRINGS,
    STAGE_TRIAGE,
    STAGE_YARA_COMPILE,
    STAGE_YARA_SUGGEST,
    STAGE_YARA_VALIDATE,
)
from ..toolchain import probe_tvm
from . import skill_path


def _route_info(st: dict) -> tuple[str | None, str | None]:
    record = st.get(STAGE_TRIAGE) or {}
    data = record.get("data") or {}
    return data.get("recommended_route"), data.get("route_note")


def _match(name: str):
    def match(manifest: dict, st: dict[str, dict]) -> bool:
        route, _note = _route_info(st)
        return route == name

    return match


def run_scan(ctx, params: dict) -> dict:
    timeout = int(params.get("timeout") or 900)
    result = devirt.scan(ctx.ws, toolchain=ctx.toolchain, timeout=timeout)
    return {"ok": result["ok"], "scan": result.get("scan")}


def run_devirt(ctx, params: dict) -> dict:
    timeout = int(params.get("timeout") or 3600)
    result = devirt.run(
        ctx.ws,
        params.get("root"),
        steps=params.get("steps"),
        blocks=params.get("blocks"),
        toolchain=ctx.toolchain,
        timeout=timeout,
    )
    return {
        "ok": result.get("ok", False),
        "truncated": result.get("truncated"),
        "listings": result.get("listings"),
    }


def run_verify(ctx, params: dict) -> dict:
    if not ctx.verify:
        raise GateError(
            "devirt.verify_requested",
            "verify not requested (--verify)",
            result="not_run",
            code="devirt.verify_not_requested",
        )
    result = devirt.verify(
        ctx.ws,
        opt=int(params.get("opt", 0)),
        mem=str(params.get("mem", "sealed")),
        timeout=int(params["timeout"]) if params.get("timeout") else None,
        allow_host_exec=ctx.allow_host_exec,
        toolchain=ctx.toolchain,
    )
    return {"ok": result.get("ok", False), "verdict": result.get("verdict")}


def plan_tvm(manifest: dict, st: dict[str, dict], registry):
    _route, note = _route_info(st)
    scan = st.get(STAGE_DEVIRT_SCAN)
    if scan is None or scan.get("status") == "failed":
        return (
            [route_mod._action(STAGE_DEVIRT_SCAN, "triage: .tvm0 present", registry)],
            note,
        )
    run = st.get(STAGE_DEVIRT_RUN)
    if run is None or run.get("status") == "failed":
        return (
            [
                route_mod._action(
                    STAGE_DEVIRT_RUN, "scan found VM roots; recover listings", registry
                )
            ],
            note,
        )
    actions, chain_note = route_mod.analysis_chain(
        st, native=False, route_name="tvm", registry=registry, note=note
    )
    if actions:
        return actions, chain_note
    verify = st.get(STAGE_DEVIRT_VERIFY)
    if verify is None or (verify.get("verification") or {}).get("result") != "pass":
        return (
            [
                route_mod._action(
                    STAGE_DEVIRT_VERIFY,
                    "optional: differential verification (runs patched images; needs --allow-host-exec)",
                    registry,
                    required=False,
                )
            ],
            chain_note,
        )
    return [], chain_note


def render_devirt(ws, stages: dict[str, dict], registry) -> list[str]:
    from .. import report as report_mod

    lines: list[str] = []
    add = lines.append
    scan = stages.get(STAGE_DEVIRT_SCAN)
    run = stages.get(STAGE_DEVIRT_RUN)
    verify = stages.get(STAGE_DEVIRT_VERIFY)
    if scan is None:
        add("- scan: NOT_RUN (not attempted)")
    else:
        add(f"- scan: {scan['status']} ({report_mod._gate(scan)})")
        add(f"  - {scan.get('summary')}")
    if run is None:
        add("- listings: NOT_RUN (not attempted)")
    else:
        add(f"- listings: {run['status']} ({report_mod._gate(run)})")
        add(f"  - {run.get('summary')}")
        data = run.get("data") or {}
        if data.get("truncated"):
            add("  - at least one listing is TRUNCATED: it is a lower bound, not a whole function")
    if verify is None:
        add("- differential verify: NOT_RUN (not attempted)")
    else:
        add(f"- differential verify: {verify['status']} ({report_mod._gate(verify)})")
        add(f"  - {verify.get('summary')}")
    add("")
    return lines


def plugin() -> ToolflowPlugin:
    defaults = TOOL_SPEC_DEFAULTS["tvm-python"]
    tools = (
        ToolSpec(
            name="tvm-python",
            config_key=defaults["config_key"],
            env_vars=tuple(defaults["env_vars"]),
            auto_paths=tuple(defaults["auto_paths"]),
            required=False,
            probe_args=None,
            custom_probe=probe_tvm,
            feature_checks={
                "tvm_devirt": lambda tc: tc.tools.get("tvm-python") is not None
                and tc.tools["tvm-python"].status == "ok"
            },
        ),
    )
    stages = (
        StageSpec(
            id=STAGE_DEVIRT_SCAN,
            tool="tvm-recover",
            category="devirt",
            description="scan PE for .tvm0 section and VM roots",
            runner=run_scan,
            skill_ref="devirt-tvm",
        ),
        StageSpec(
            id=STAGE_DEVIRT_RUN,
            tool="tvm-recover",
            category="devirt",
            description="recover guest listings for VM roots",
            runner=run_devirt,
            skill_ref="devirt-tvm",
        ),
        StageSpec(
            id=STAGE_DEVIRT_VERIFY,
            tool="tvm-recover",
            category="devirt",
            description="differential verify patched images on the host",
            runner=run_verify,
            requires_host_exec=True,
            host_exec_gate="devirt.host_exec",
            skill_ref="devirt-tvm",
        ),
    )
    plan = (
        STAGE_DEVIRT_SCAN,
        STAGE_DEVIRT_RUN,
        STAGE_DEVIRT_VERIFY,
        STAGE_STRINGS,
        STAGE_YARA_SUGGEST,
        STAGE_YARA_COMPILE,
        STAGE_YARA_VALIDATE,
        STAGE_REPORT,
    )
    routes = (
        RouteRule(
            name="tvm",
            priority=106,
            match=_match("tvm"),
            plan=plan_tvm,
            profile="tvm",
            profile_plan=plan,
            profile_applies=lambda facts: facts.get("recommended_route") == "tvm",
        ),
    )
    sections = (
        ReportSectionSpec(
            id="devirt",
            order=30,
            title="Devirtualization (TVM)",
            render=render_devirt,
        ),
    )
    skill_refs = (
        SkillRefSpec(
            name="devirt-tvm",
            path=skill_path("devirt-tvm"),
            summary="TVM scan and recovery",
            routes=("tvm",),
            stages=(STAGE_DEVIRT_SCAN, STAGE_DEVIRT_RUN, STAGE_DEVIRT_VERIFY),
        ),
    )
    return ToolflowPlugin(
        name="devirt",
        version="1.0",
        description="TVM devirtualization",
        tools=tools,
        stages=stages,
        routes=routes,
        report_sections=sections,
        skill_refs=skill_refs,
    )
