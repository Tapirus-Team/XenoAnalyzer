"""YARA flow: yara-x candidates, compile, validate stages and scan query."""

from __future__ import annotations

from pathlib import Path

from .. import yara_rules
from ..errors import GateError, XaError
from ..registry import (
    QueryDomainSpec,
    ReportSectionSpec,
    SkillRefSpec,
    StageSpec,
    ToolSpec,
    ToolflowPlugin,
)
from ..stages import STAGE_YARA_COMPILE, STAGE_YARA_SUGGEST, STAGE_YARA_VALIDATE
from ..toolchain import probe_yara
from . import skill_path

YARA_ROUTES = (
    "native-x64",
    "native-x86",
    "native-arm64",
    "native-other",
    "vmp",
    "themida",
    "tvm",
    "apk",
)


def run_suggest(ctx, params: dict) -> dict:
    result = yara_rules.suggest(
        ctx.ws,
        max_rules=int(params.get("max_rules", 20)),
        kinds=str(params.get("kinds", "all")),
        include=params.get("include"),
        toolchain=ctx.toolchain,
    )
    return {
        "ok": result["ok"],
        "candidates": result["candidates"],
        "rejected": result["rejected"],
        "draft": result["draft"],
    }


def run_compile(ctx, params: dict) -> dict:
    rules = params.get("rules")
    path = Path(str(rules)) if rules else ctx.ws.root / yara_rules.DRAFT_ARTIFACT
    if not path.is_file():
        raise GateError(
            "yara.draft",
            "no draft to compile",
            result="not_run",
            code="yara.no_draft",
        )
    result = yara_rules.compile_rules(ctx.ws, path)
    return {"ok": result["ok"], "errors": result["errors"], "warnings": result["warnings"]}


def run_validate(ctx, params: dict) -> dict:
    rules = params.get("rules")
    path = Path(str(rules)) if rules else ctx.ws.root / yara_rules.DRAFT_ARTIFACT
    if not path.is_file():
        raise GateError(
            "yara.draft",
            "no draft to validate",
            result="not_run",
            code="yara.no_draft",
        )
    sample = params.get("sample")
    target = sample or yara_rules.default_target(ctx.ws)
    if target is None:
        raise GateError(
            "yara.target",
            "no target for validation",
            result="not_run",
            code="yara.no_target",
        )
    baseline = params.get("baseline")
    if baseline is None:
        baseline = ctx.baseline
    result = yara_rules.validate(ctx.ws, path, target, baseline=baseline)
    return {
        "ok": result["ok"],
        "detail": result["detail"],
        "hits": result["hits"],
        "false_positives": result["false_positives"],
    }


def handle_query(rt, ws, op: str, params: dict) -> dict:
    if op != "scan":
        raise XaError(f"unsupported yara op: {op}", code="bad-param")
    rules = params.get("rules") or str(ws.root / yara_rules.DRAFT_ARTIFACT)
    sample = params.get("sample") or str(ws.active_sample_path())
    directory = params.get("directory") or params.get("dir")
    result = yara_rules.scan(rules, sample=sample, directory=directory)
    return {"ok": result.get("ok", False), "ws": str(ws.root), **result}


def render_yara(ws, stages: dict[str, dict], registry) -> list[str]:
    from .. import report as report_mod

    lines: list[str] = []
    add = lines.append
    for stage_id, label in (
        (STAGE_YARA_SUGGEST, "suggest"),
        (STAGE_YARA_COMPILE, "compile"),
        (STAGE_YARA_VALIDATE, "validate"),
    ):
        record = stages.get(stage_id)
        if record is None:
            add(f"- {label}: NOT_RUN (not attempted)")
            continue
        add(f"- {label}: {record['status']} ({report_mod._gate(record)})")
        add(f"  - {record.get('summary')}")
    add("")
    return lines


def plugin() -> ToolflowPlugin:
    tools = (
        ToolSpec(
            name="yara-x",
            config_key="yara_x",
            required=True,
            probe_args=None,
            custom_probe=probe_yara,
            feature_checks={
                "yara": lambda tc: tc.tools.get("yara-x") is not None
                and tc.tools["yara-x"].status == "ok"
            },
        ),
    )
    stages = (
        StageSpec(
            id=STAGE_YARA_SUGGEST,
            tool="yara-x",
            category="yara",
            description="score candidate features and write draft.yara",
            runner=run_suggest,
            skill_ref="yara",
        ),
        StageSpec(
            id=STAGE_YARA_COMPILE,
            tool="yara-x",
            category="yara",
            description="compile the draft rules with yara-x",
            runner=run_compile,
            skill_ref="yara",
        ),
        StageSpec(
            id=STAGE_YARA_VALIDATE,
            tool="yara-x",
            category="yara",
            description="validate target hits and zero baseline hits",
            runner=run_validate,
            skill_ref="yara",
        ),
    )
    query_domains = (
        QueryDomainSpec(
            name="yara",
            description="scan a file or directory with compiled rules",
            ops=("scan",),
            handler=handle_query,
        ),
    )
    sections = (
        ReportSectionSpec(
            id="yara",
            order=70,
            title="YARA",
            render=render_yara,
        ),
    )
    skill_refs = (
        SkillRefSpec(
            name="yara",
            path=skill_path("yara"),
            summary="YARA candidates, compile, and validation gates",
            routes=YARA_ROUTES,
            stages=(STAGE_YARA_SUGGEST, STAGE_YARA_COMPILE, STAGE_YARA_VALIDATE),
        ),
    )
    return ToolflowPlugin(
        name="yara",
        version="1.0",
        description="YARA rule generation and validation",
        tools=tools,
        stages=stages,
        query_domains=query_domains,
        report_sections=sections,
        skill_refs=skill_refs,
    )
