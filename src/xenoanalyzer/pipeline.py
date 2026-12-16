"""One-shot pipeline: init -> triage -> profile chain -> report."""

from __future__ import annotations

from pathlib import Path

from . import apk, decompile, devirt, report, strings, triage, unpack, yara_rules
from .errors import GateError, XaError
from .stages import (
    STAGE_APK_DECOMPILE,
    STAGE_APK_EXTRACT,
    STAGE_APK_RECON,
    STAGE_DEVIRT_RUN,
    STAGE_DEVIRT_SCAN,
    STAGE_DEVIRT_VERIFY,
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
from .toolchain import Settings, Toolchain
from .workspace import Workspace

PROFILES = ("auto", "native", "vmp", "themida", "tvm", "apk")
MAX_STEPS = 40

PLANS: dict[str, list[str]] = {
    "native": [
        STAGE_FD_OPEN,
        STAGE_STRINGS,
        STAGE_YARA_SUGGEST,
        STAGE_YARA_COMPILE,
        STAGE_YARA_VALIDATE,
        STAGE_REPORT,
    ],
    "vmp": [
        STAGE_UNPACK_VMP,
        STAGE_TRIAGE_DUMP,
        STAGE_FD_OPEN,
        STAGE_STRINGS,
        STAGE_YARA_SUGGEST,
        STAGE_YARA_COMPILE,
        STAGE_YARA_VALIDATE,
        STAGE_REPORT,
    ],
    "themida": [
        STAGE_UNPACK_THEMIDA,
        STAGE_TRIAGE_DUMP,
        STAGE_FD_OPEN,
        STAGE_STRINGS,
        STAGE_YARA_SUGGEST,
        STAGE_YARA_COMPILE,
        STAGE_YARA_VALIDATE,
        STAGE_REPORT,
    ],
    "tvm": [
        STAGE_DEVIRT_SCAN,
        STAGE_DEVIRT_RUN,
        STAGE_DEVIRT_VERIFY,
        STAGE_STRINGS,
        STAGE_YARA_SUGGEST,
        STAGE_YARA_COMPILE,
        STAGE_YARA_VALIDATE,
        STAGE_REPORT,
    ],
    "apk": [
        STAGE_APK_RECON,
        STAGE_APK_EXTRACT,
        STAGE_APK_DECOMPILE,
        STAGE_STRINGS,
        STAGE_YARA_SUGGEST,
        STAGE_YARA_COMPILE,
        STAGE_YARA_VALIDATE,
        STAGE_REPORT,
    ],
}

ROUTE_TO_PROFILE = {
    "native-x64": "native",
    "vmp": "vmp",
    "themida": "themida",
    "tvm": "tvm",
    "apk": "apk",
}


class Context:
    def __init__(
        self,
        ws: Workspace,
        toolchain: Toolchain,
        *,
        verify: bool,
        allow_host_exec: bool,
        baseline: list[str] | None,
        profile: str,
    ) -> None:
        self.ws = ws
        self.toolchain = toolchain
        self.verify = verify
        self.allow_host_exec = allow_host_exec
        self.baseline = baseline or []
        self.profile = profile


def run(
    sample: str | Path,
    *,
    profile: str = "auto",
    baseline: list[str] | None = None,
    verify: bool = False,
    allow_host_exec: bool = False,
    ws_root: str | Path | None = None,
    toolchain: Toolchain | None = None,
) -> dict:
    if profile not in PROFILES:
        raise XaError(f"unknown profile {profile!r}", code="bad-param")
    if toolchain is None:
        settings = Settings.load()
        toolchain = Toolchain(settings)
        toolchain.probe()
    ws = Workspace.create(sample, ws_root or toolchain.settings.workspaces)
    # A dump from an earlier run stays active. Resetting to the packed original would
    # re-triage the stub while the stage history still says the unpack succeeded, so
    # the workspace would describe two different binaries at once.
    if not _has_dump(ws):
        ws.set_active_sample(ws.manifest["sample"]["workspace_path"])
    ctx = Context(
        ws,
        toolchain,
        verify=verify,
        allow_host_exec=allow_host_exec,
        baseline=baseline,
        profile=profile,
    )
    stages_run = [STAGE_TRIAGE]
    triage.run(ws)
    facts = triage.facts_for(ws)
    route = facts.get("recommended_route")

    if profile == "auto":
        if route == "needs_human":
            return _finish(ws, ctx, stages_run, stopped_at="needs_human", note=facts.get("route_note"))
        stopped = _run_auto(ctx, stages_run)
        return _finish(ws, ctx, stages_run, stopped_at=stopped, note=None)

    if not _profile_applies(profile, facts):
        return _finish(
            ws,
            ctx,
            stages_run,
            stopped_at="wrong_profile",
            note=f"triage route is {route!r}, profile {profile!r} does not apply",
        )
    stopped = _run_plan(ctx, PLANS[profile], stages_run)
    return _finish(ws, ctx, stages_run, stopped_at=stopped, note=None)


def _has_dump(ws: Workspace) -> bool:
    """Whether an earlier run recorded a successful unpack."""
    return any(
        stage["id"].startswith("unpack:") and stage["status"] == "ok"
        for stage in ws.manifest["stages"]
    )


def _profile_applies(profile: str, facts: dict) -> bool:
    """Whether an explicit profile may run on this sample.

    VMProtect 3.x packer mode leaves no protector section name, so triage only sees a
    generic packer; an explicit ``--profile vmp``/``themida`` is the operator declaring
    the family, and the unpacker's dump gate still decides whether that was right.
    """
    route = facts.get("recommended_route")
    if ROUTE_TO_PROFILE.get(route) == profile:
        return True
    if profile not in ("vmp", "themida") or route != "unsupported":
        return False
    return any(
        candidate.get("name") in ("generic-packer", "unknown-packer")
        for candidate in facts.get("candidates") or []
    )


def _run_auto(ctx: Context, stages_run: list[str]) -> str | None:
    """Follow the manifest's recommendation until nothing required is left."""
    for _ in range(MAX_STEPS):
        actions = ctx.ws.manifest.get("next") or []
        if not actions:
            return None
        action = actions[0]
        if not action.get("required"):
            return None
        outcome = _safe_execute(ctx, action["stage"])
        if outcome["status"] == "skipped":
            return action["stage"]
        stages_run.append(action["stage"])
        if outcome["status"] == "failed":
            return action["stage"]
    return "step_limit"


def _run_plan(ctx: Context, plan: list[str], stages_run: list[str]) -> str | None:
    for stage in plan:
        outcome = _safe_execute(ctx, stage)
        if outcome["status"] == "skipped":
            continue
        stages_run.append(stage)
        if outcome["status"] == "failed":
            return stage
    return None


def _safe_execute(ctx: Context, stage: str) -> dict:
    """Run a step; a gate refusal becomes a recorded ``not_run`` stage."""
    try:
        return _execute(ctx, stage)
    except GateError as exc:
        if ctx.ws.latest(stage) is None or (ctx.ws.latest(stage) or {}).get("verification", {}).get("result") != "not_run":
            ctx.ws.record_stage(
                {
                    "id": stage,
                    "status": "not_run",
                    "tool": "xenoanalyzer.pipeline",
                    "argv": ["pipeline", stage],
                    "exit_code": None,
                    "summary": f"not run: {exc.message}",
                    "artifacts": [],
                    "verification": {"gate": exc.gate, "result": "not_run", "detail": exc.message},
                    "error": None,
                }
            )
        return {"status": "skipped", "detail": exc.message}
    except XaError as exc:
        # The operation raised before it could record its own stage. Record the failed
        # attempt here, otherwise _finish() sees no record and reports a false success.
        ctx.ws.record_stage(
            {
                "id": stage,
                "status": "failed",
                "tool": "xenoanalyzer.pipeline",
                "argv": ["pipeline", stage],
                "exit_code": None,
                "summary": f"failed: {exc.message}",
                "artifacts": [],
                "verification": {
                    "gate": "pipeline.stage",
                    "result": "fail",
                    "detail": f"{exc.code}: {exc.message}",
                },
                "error": {"message": exc.message, "code": exc.code},
            }
        )
        return {"status": "failed", "detail": exc.message}


def _execute(ctx: Context, stage: str) -> dict:
    ws = ctx.ws
    if stage == STAGE_UNPACK_VMP:
        return _recorded(ws, stage, unpack.unpack(ws, "vmp", toolchain=ctx.toolchain))
    if stage == STAGE_UNPACK_THEMIDA:
        return _recorded(ws, stage, unpack.unpack(ws, "themida", toolchain=ctx.toolchain))
    if stage == STAGE_TRIAGE_DUMP:
        triage.run(ws, stage_id=STAGE_TRIAGE_DUMP)
        return _from_latest(ws, stage)
    if stage == STAGE_FD_OPEN:
        return _fd_open(ctx)
    if stage == STAGE_STRINGS:
        strings.run(ws)
        return _from_latest(ws, stage)
    if stage == STAGE_DEVIRT_SCAN:
        return _recorded(ws, stage, devirt.scan(ws, toolchain=ctx.toolchain))
    if stage == STAGE_DEVIRT_RUN:
        return _recorded(ws, stage, devirt.run(ws, toolchain=ctx.toolchain))
    if stage == STAGE_DEVIRT_VERIFY:
        return _devirt_verify(ctx)
    if stage == STAGE_APK_RECON:
        return _recorded(ws, stage, apk.recon(ws, toolchain=ctx.toolchain))
    if stage == STAGE_APK_EXTRACT:
        return _recorded(ws, stage, apk.extract(ws))
    if stage == STAGE_APK_DECOMPILE:
        return _recorded(ws, stage, apk.decompile(ws, toolchain=ctx.toolchain))
    if stage == STAGE_YARA_SUGGEST:
        return _recorded(ws, stage, yara_rules.suggest(ws, toolchain=ctx.toolchain))
    if stage == STAGE_YARA_COMPILE:
        draft = ws.root / yara_rules.DRAFT_ARTIFACT
        if not draft.is_file():
            return {"status": "skipped", "detail": "no draft to compile"}
        return _recorded(ws, stage, yara_rules.compile_rules(ws, draft))
    if stage == STAGE_YARA_VALIDATE:
        draft = ws.root / yara_rules.DRAFT_ARTIFACT
        if not draft.is_file():
            return {"status": "skipped", "detail": "no draft to validate"}
        target = _yara_target(ws)
        if target is None:
            return {"status": "skipped", "detail": "no target for validation"}
        return _recorded(
            ws, stage, yara_rules.validate(ws, draft, target, baseline=ctx.baseline)
        )
    if stage == STAGE_REPORT:
        result = report.build(ws)
        return {"status": "ok" if result["ok"] else "failed", "detail": result.get("detail", "")}
    raise XaError(f"pipeline cannot execute stage {stage!r}", code="pipeline.stage")


def _recorded(ws: Workspace, stage: str, result: dict) -> dict:
    """Use the operation's verdict, then confirm it against the stage record."""
    record = ws.latest(stage)
    if record is None:
        return {"status": "failed", "detail": f"{stage} recorded no stage"}
    status = record["status"]
    return {
        "status": "failed" if status == "failed" else status,
        "detail": record.get("summary") or result.get("detail", ""),
    }


def _from_latest(ws: Workspace, stage: str) -> dict:
    record = ws.latest(stage)
    if record is None:
        return {"status": "failed", "detail": f"{stage} recorded no stage"}
    return {"status": record["status"], "detail": record.get("summary", "")}


def _fd_open(ctx: Context) -> dict:
    facts = triage.facts_for(ctx.ws)
    try:
        decompile.backend_for(facts)
    except GateError as exc:
        return {"status": "skipped", "detail": exc.message}
    session, info = decompile.open(ctx.ws, toolchain=ctx.toolchain)
    session.close()
    return {
        "status": "ok" if info.get("functions") else "failed",
        "detail": f"{info.get('functions')} functions via {info.get('backend') or 'fast-decomp'}",
    }


def _devirt_verify(ctx: Context) -> dict:
    if not ctx.verify:
        return {"status": "skipped", "detail": "verify not requested (--verify)"}
    if not (ctx.allow_host_exec or _env_allows()):
        return {"status": "skipped", "detail": "host execution not authorised (--allow-host-exec)"}
    try:
        devirt.verify(ctx.ws, allow_host_exec=True, toolchain=ctx.toolchain)
    except GateError as exc:
        return {"status": "skipped", "detail": exc.message}
    record = ctx.ws.latest(STAGE_DEVIRT_VERIFY)
    if record is None:
        return {"status": "failed", "detail": "verify recorded no stage"}
    return {"status": record["status"], "detail": record.get("summary", "")}


def _env_allows() -> bool:
    import os

    return os.environ.get(devirt.HOST_EXEC_ENV) == "1"


def _yara_target(ws: Workspace) -> Path | None:
    return yara_rules.default_target(ws)


def _report_is_stale(ws: Workspace) -> bool:
    """Whether the report predates the newest recorded stage."""
    stages = ws.manifest.get("stages") or []
    last_report = max(
        (index for index, stage in enumerate(stages) if stage["id"] == STAGE_REPORT),
        default=-1,
    )
    return last_report < len(stages) - 1


def _finish(
    ws: Workspace,
    ctx: Context,
    stages_run: list[str],
    *,
    stopped_at: str | None,
    note: str | None,
) -> dict:
    report_failed = False
    # A rerun that re-records any stage leaves the report on disk older than the
    # manifest, so its evidence table has never been re-verified against the current
    # artifacts. Rebuild whenever the report is not the newest stage.
    if _report_is_stale(ws):
        built = report.build(ws)
        report_failed = not built["ok"]
        if STAGE_REPORT not in stages_run:
            stages_run.append(STAGE_REPORT)
    record = ws.latest(stopped_at) if stopped_at else None
    failed = bool(record and record["status"] == "failed")
    result = {
        "ok": not (failed or report_failed),
        "ws": str(ws.root),
        "profile": ctx.profile,
        "stages_run": stages_run,
        "stopped_at": stopped_at,
        "note": note or ws.manifest.get("next_note"),
        "next": ws.manifest.get("next") or [],
        "report": report.REPORT_REL,
    }
    result["exit_code"] = 0 if result["ok"] else 1
    return result
