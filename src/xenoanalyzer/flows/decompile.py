"""Native decompilation flow: mashbox-decomp session pages and annotations."""

from __future__ import annotations

from .. import decompile
from ..registry import (
    QueryDomainSpec,
    ReportSectionSpec,
    SkillRefSpec,
    StageSpec,
    ToolflowPlugin,
)
from ..stages import STAGE_FD_ANNOTATE, STAGE_FD_OPEN
from ..tools.mashbox import MASHBOX_OPS
from . import skill_path

DECOMPILE_OPS = tuple(dict.fromkeys([*MASHBOX_OPS.keys(), "open", "annotate"]))


def run_open(ctx, params: dict) -> dict:
    session, info = decompile.open(
        ctx.ws,
        jobs=int(params.get("jobs", 0) or 0),
        toolchain=ctx.toolchain,
        registry=ctx.registry,
        backend=str(params.get("backend", "auto")),
    )
    try:
        record = ctx.ws.latest(STAGE_FD_OPEN)
        functions = int((info or {}).get("functions") or 0)
        return {
            "ok": bool(record and record.get("status") == "ok"),
            "backend": record.get("backend") if record else (info or {}).get("backend"),
            "functions": functions,
        }
    finally:
        session.close()


def run_annotate(ctx, params: dict) -> dict:
    session, _info = decompile.open(
        ctx.ws,
        toolchain=ctx.toolchain,
        registry=ctx.registry,
        record_stage=False,
    )
    try:
        result = decompile.annotate(
            ctx.ws,
            session,
            records=params.get("records"),
            record=params.get("record"),
            types=params.get("types"),
            dry_run=bool(params.get("dry_run", False)),
        )
        refused = [item for item in result.get("results") or [] if not item.get("ok")]
        return {"ok": not refused, "result": result}
    finally:
        session.close()


def handle_query(rt, ws, op: str, params: dict) -> dict:
    if op == "open":
        session, info = decompile.open(
            ws,
            jobs=int(params.get("jobs", 0) or 0),
            toolchain=rt.toolchain,
            registry=rt.registry,
            backend=str(params.get("backend", "auto")),
        )
        try:
            return {
                "ok": True,
                "ws": str(ws.root),
                "info": info,
                "token": getattr(session, "token", None),
                "project": str(session.project_dir),
            }
        finally:
            session.close()
    payload = dict(params or {})
    backend = str(payload.pop("backend", "auto"))

    def opener(workspace, chosen_backend):
        return decompile.open(
            workspace,
            toolchain=rt.toolchain,
            registry=rt.registry,
            record_stage=False,
            backend=chosen_backend,
        )

    session = rt.sessions.acquire(ws, backend=backend, opener=opener)
    try:
        if op == "annotate":
            result = decompile.annotate(
                ws,
                session,
                records=payload.get("records"),
                record=payload.get("record"),
                types=payload.get("types"),
                dry_run=bool(payload.get("dry_run", False)),
            )
            return {"ok": True, "ws": str(ws.root), "op": op, "result": result}
        result = decompile.call(session, op, payload)
    except Exception:
        rt.sessions.drop_workspace(ws.root)
        raise
    if op == "decompile" and isinstance(result, dict):
        record = ws.latest(STAGE_FD_OPEN)
        functions = ((record or {}).get("data") or {}).get("functions")
        return {
            "ok": result.get("state") == "ok",
            "ws": str(ws.root),
            "functions": functions,
            "result": result,
        }
    return {"ok": True, "ws": str(ws.root), "result": result}


def render_decompile(ws, stages: dict[str, dict], registry) -> list[str]:
    from .. import report as report_mod
    from ..util import read_json

    lines: list[str] = []
    add = lines.append
    opened = stages.get(STAGE_FD_OPEN)
    if opened is None:
        add("NOT_RUN (no mashbox-decomp session)")
    else:
        functions = (opened.get("data") or {}).get("functions")
        backend = opened.get("backend") or (opened.get("data") or {}).get("backend") or "mashbox-decomp"
        add(
            f"- session: {opened['status']} ({report_mod._gate(opened)}), "
            f"{functions} functions, backend {backend}"
        )
        project = (opened.get("data") or {}).get("project")
        if project:
            add(f"- project: `{project}`")
    summary = ws.root / "artifacts" / "unpack" / "vmp" / "summary.json"
    if summary.is_file():
        oep = (read_json(summary) or {}).get("oep")
        if oep:
            add(
                f"- analysis start: OEP `{oep}` from the vmp-unpack trace; "
                "the dump's PE entry is still the packer stub"
            )
    annotate = stages.get(STAGE_FD_ANNOTATE)
    if annotate is None:
        add("- annotations: NOT_RUN (not attempted)")
    else:
        add(f"- annotations: {annotate['status']} ({report_mod._gate(annotate)})")
        add(f"  - {annotate.get('summary')}")
    inventory = report_mod._json_artifact(ws, decompile.INVENTORY_REL)
    if inventory:
        bodies = inventory.get("decompiled") or []
        if bodies:
            add("")
            add("| address | name | size |")
            add("| --- | --- | --- |")
            for item in bodies:
                add(
                    f"| `{item.get('address')}` | {item.get('name') or '—'} | "
                    f"{item.get('size') or '—'} |"
                )
        budget = 24000
        for item in bodies:
            text = str(item.get("text") or "")
            if not text or budget <= 0:
                continue
            shown = text[:8000]
            budget -= len(shown)
            flags = str(item.get("state") or "?")
            if item.get("truncated"):
                flags += ", truncated"
            add("")
            add(f"#### `{item.get('address')}` {item.get('name') or ''}".rstrip())
            add("")
            add(f"state: {flags}")
            add("")
            add("```c")
            add(shown.rstrip())
            add("```")
        if not bodies:
            add("")
            add("No function body was decompiled into the inventory.")
        unresolved = inventory.get("unresolved") or []
        if unresolved:
            add("")
            sample = ", ".join(f"`{item.get('address')}`" for item in unresolved[:5])
            add(
                f"- call targets that are not code (unresolved): {len(unresolved)} — {sample}"
            )
        thunks = inventory.get("thunks") or []
        if thunks:
            add("")
            sample = ", ".join(f"`{item.get('address')}`" for item in thunks[:5])
            add(
                f"- forwarding thunks skipped (their callees are shown instead): "
                f"{len(thunks)} — {sample}"
            )
    else:
        add("- inventory: NOT_RUN (no inventory artifact; rerun `xa stage decompile:open`)")
    add("")
    add("Coverage is reported per function read from the session; there is no whole-program claim.")
    add("")
    return lines


def plugin() -> ToolflowPlugin:
    stages = (
        StageSpec(
            id=STAGE_FD_OPEN,
            tool="mashbox-decomp",
            category="decompile",
            description="open a mashbox-decomp session and write inventory.json",
            runner=run_open,
            skill_ref="native-decompile",
        ),
        StageSpec(
            id=STAGE_FD_ANNOTATE,
            tool="mashbox-decomp",
            category="decompile",
            description="record annotations into decompile artifacts",
            runner=run_annotate,
            skill_ref="native-decompile",
        ),
    )
    query_domains = (
        QueryDomainSpec(
            name="decompile",
            description="decompiler session operations and annotations",
            ops=DECOMPILE_OPS,
            handler=handle_query,
        ),
    )
    sections = (
        ReportSectionSpec(
            id="decompile",
            order=40,
            title="Native decompilation",
            render=render_decompile,
        ),
    )
    skill_refs = (
        SkillRefSpec(
            name="native-decompile",
            path=skill_path("native-decompile"),
            summary="native decompilation with mashbox-decomp",
            routes=("native-x64", "native-x86", "native-arm64", "native-other"),
            stages=(STAGE_FD_OPEN, STAGE_FD_ANNOTATE),
        ),
    )
    return ToolflowPlugin(
        name="decompile",
        version="1.0",
        description="native decompilation stages and query domain",
        stages=stages,
        query_domains=query_domains,
        report_sections=sections,
        skill_refs=skill_refs,
    )
