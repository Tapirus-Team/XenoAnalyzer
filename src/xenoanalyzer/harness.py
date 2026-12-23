"""Reserved internal harness: driver protocol, drivers, session transcript."""

from __future__ import annotations

import importlib.metadata
import json
import re
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Literal, Protocol

from . import route as route_module
from .errors import GateError, XaError
from .runtime import ExecutionPolicy, WorkflowRuntime
from .stages import (
    STAGE_CAPABILITIES,
    STAGE_REPORT,
    STAGE_TRIAGE,
    latest_stages,
)
from .util import now_iso, write_json
from .workspace import Workspace

REPORT_REL = "reports/report.md"


def _safe_session_name(session_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", session_id) or "session"


@dataclass(frozen=True)
class HarnessEvent:
    seq: int
    ts: str
    kind: str
    data: dict[str, Any]


@dataclass(frozen=True)
class HarnessState:
    ws_root: str
    manifest: dict[str, Any]
    catalog_summary: dict[str, Any]
    skill_bundle: dict[str, Any] | None
    step: int
    max_steps: int
    history: tuple[dict[str, Any], ...]
    last_result: dict[str, Any] | None


@dataclass(frozen=True)
class HarnessDecision:
    kind: Literal["invoke", "stop"]
    action: str | None = None
    params: dict[str, Any] = field(default_factory=dict)
    reason: str = ""
    stopped_at: str | None = None


class HarnessDriver(Protocol):
    name: str

    def decide(self, state: HarnessState) -> HarnessDecision: ...


class SessionDriver(Protocol):
    name: str

    def run_session(self, session: "HarnessSession") -> dict[str, Any]: ...


_DRIVERS: dict[str, Callable[..., HarnessDriver]] = {}


def register_driver(name: str, factory: Callable[..., HarnessDriver]) -> None:
    _DRIVERS[str(name)] = factory


def _discover_drivers() -> None:
    try:
        entry_points = importlib.metadata.entry_points(
            group="xenoanalyzer.harness_drivers"
        )
    except Exception:  # noqa: BLE001 - discovery failure is not fatal
        return
    for ep in entry_points:
        if ep.name in _DRIVERS:
            continue
        try:
            loaded = ep.load()
        except Exception:  # noqa: BLE001 - isolate bad drivers
            continue
        if callable(loaded):
            _DRIVERS[ep.name] = loaded


def list_drivers() -> list[dict[str, str]]:
    _discover_drivers()
    rows = []
    for name in sorted(_DRIVERS):
        factory = _DRIVERS[name]
        doc = (getattr(factory, "__doc__", "") or "").strip().splitlines()
        rows.append({"name": name, "description": doc[0] if doc else ""})
    return rows


def create_driver(name: str, **kwargs: Any) -> HarnessDriver:
    _discover_drivers()
    factory = _DRIVERS.get(name)
    if factory is None:
        raise XaError(f"unknown harness driver {name!r}", code="harness.driver")
    driver = factory(**kwargs)
    if not (hasattr(driver, "decide") or callable(getattr(driver, "run_session", None))):
        raise XaError(
            f"driver {name!r} does not implement decide() or run_session()",
            code="harness.driver",
        )
    return driver


def _report_is_stale(manifest: dict) -> bool:
    stages = manifest.get("stages") or []
    last_report = max(
        (index for index, stage in enumerate(stages) if stage.get("id") == STAGE_REPORT),
        default=-1,
    )
    return last_report < len(stages) - 1


class DeterministicDriver:
    """Follows route recommendations (auto) or a profile plan (explicit)."""

    name = "deterministic"

    def __init__(
        self,
        profile: str = "auto",
        baseline: list[str] | None = None,
        verify: bool = False,
        registry: Any = None,
        skip_capabilities: bool = False,
    ) -> None:
        self.profile = profile
        self.baseline = list(baseline) if baseline else None
        self.verify = bool(verify)
        self.registry = registry
        self.skip_capabilities = bool(skip_capabilities)
        self._pending_stop: tuple[str | None, str] | None = None

    def _reg(self):
        if self.registry is not None:
            return self.registry
        from .registry import builtin_registry

        return builtin_registry()

    def _stage_params(self, stage_id: str) -> dict[str, Any]:
        params: dict[str, Any] = {
            "stage": stage_id,
            "profile": self.profile,
            "verify": self.verify,
        }
        if self.baseline is not None:
            params["baseline"] = self.baseline
        if stage_id == STAGE_CAPABILITIES and self.skip_capabilities:
            params["params"] = {"skip": True}
        return params

    def _stop(
        self, manifest: dict, *, stopped_at: str | None, reason: str
    ) -> HarnessDecision:
        if _report_is_stale(manifest):
            self._pending_stop = (stopped_at, reason)
            return HarnessDecision(
                kind="invoke",
                action="report.build",
                params={},
                reason="report stale before stop",
            )
        return HarnessDecision(kind="stop", stopped_at=stopped_at, reason=reason)

    def decide(self, state: HarnessState) -> HarnessDecision:
        manifest = state.manifest
        if self._pending_stop is not None:
            stopped_at, reason = self._pending_stop
            self._pending_stop = None
            return HarnessDecision(kind="stop", stopped_at=stopped_at, reason=reason)
        stages = latest_stages(manifest)
        if state.step == 0:
            return HarnessDecision(
                kind="invoke",
                action="stage.run",
                params=self._stage_params(STAGE_TRIAGE),
                reason="triage",
            )
        triage_rec = stages.get(STAGE_TRIAGE)
        if triage_rec is None:
            return HarnessDecision(
                kind="invoke",
                action="stage.run",
                params=self._stage_params(STAGE_TRIAGE),
                reason="no triage record yet",
            )
        data = triage_rec.get("data") or {}
        route = data.get("recommended_route")
        if self.profile == "auto":
            if route == "needs_human":
                return self._stop(
                    manifest,
                    stopped_at="needs_human",
                    reason=data.get("route_note")
                    or manifest.get("next_note")
                    or "multiple high-confidence protectors",
                )
            if state.history:
                last = state.history[-1]
                if last.get("action") == "stage.run":
                    stage_id = (last.get("params") or {}).get("stage")
                    result = last.get("result") or {}
                    if result.get("status") == "not_run":
                        spec = self._reg().stage(stage_id)
                        if spec is None or not spec.optional_in_chain:
                            return self._stop(
                                manifest,
                                stopped_at=stage_id,
                                reason=result.get("message") or "",
                            )
            actions = manifest.get("next") or []
            pick = None
            for action in actions:
                if not action.get("required"):
                    continue
                stage_id = action.get("stage")
                record = stages.get(stage_id)
                spec = self._reg().stage(stage_id)
                if (
                    record is not None
                    and record.get("status") == "not_run"
                    and spec is not None
                    and spec.optional_in_chain
                ):
                    continue
                pick = action
                break
            if pick is None:
                return self._stop(
                    manifest,
                    stopped_at=None,
                    reason=manifest.get("next_note")
                    or "all required stages complete",
                )
            return HarnessDecision(
                kind="invoke",
                action="stage.run",
                params=self._stage_params(pick["stage"]),
                reason=pick.get("reason") or "",
            )
        reg = self._reg()
        profile_rules = [rule for rule in reg.routes() if rule.profile == self.profile]
        if not profile_rules:
            return self._stop(
                manifest,
                stopped_at="wrong_profile",
                reason=f"unknown profile {self.profile!r}",
            )
        applicable = None
        for rule in profile_rules:
            try:
                if rule.match(manifest, stages):
                    applicable = rule
                    break
            except Exception:  # noqa: BLE001
                continue
        if applicable is None:
            for rule in profile_rules:
                applies = rule.profile_applies
                try:
                    if applies is not None and applies(data):
                        applicable = rule
                        break
                except Exception:  # noqa: BLE001
                    continue
        if applicable is None:
            return self._stop(
                manifest,
                stopped_at="wrong_profile",
                reason=f"triage route is {route!r}, profile {self.profile!r} does not apply",
            )
        plan = list(applicable.profile_plan)
        if not plan:
            actions, _note = applicable.plan(manifest, stages, reg)
            plan = [action["stage"] for action in actions if action.get("required")]
        plan = route_module.inject_profile_plan(plan, applicable.name, reg)
        plan_set = set(plan)
        done = [
            (entry.get("params") or {}).get("stage")
            for entry in state.history
            if entry.get("action") == "stage.run"
            and (entry.get("params") or {}).get("stage") in plan_set
        ]
        index = len(done)
        if index < len(plan):
            stage_id = plan[index]
            return HarnessDecision(
                kind="invoke",
                action="stage.run",
                params=self._stage_params(stage_id),
                reason=f"profile {self.profile}: {stage_id}",
            )
        return self._stop(
            manifest,
            stopped_at=None,
            reason=manifest.get("next_note") or "all required stages complete",
        )


class ScriptedDriver:
    """Runs a fixed list of actions, then stops."""

    name = "scripted"

    def __init__(self, steps: list[dict[str, Any]] | None = None) -> None:
        steps = steps or []
        if not isinstance(steps, list):
            raise XaError("scripted steps must be a list", code="harness.script")
        normalized: list[dict[str, Any]] = []
        for index, step in enumerate(steps):
            if not isinstance(step, dict) or not isinstance(step.get("action"), str) or not step["action"]:
                raise XaError(
                    f"scripted step {index} must have an action", code="harness.script"
                )
            params = step.get("params", {})
            if params is None:
                params = {}
            if not isinstance(params, dict):
                raise XaError(
                    f"scripted step {index} params must be an object",
                    code="harness.script",
                )
            normalized.append({"action": step["action"], "params": dict(params)})
        self.steps = normalized
        self.profile = "auto"

    def decide(self, state: HarnessState) -> HarnessDecision:
        if state.step < len(self.steps):
            step = self.steps[state.step]
            return HarnessDecision(
                kind="invoke",
                action=step["action"],
                params=dict(step["params"]),
                reason=f"scripted step {state.step + 1}",
            )
        return HarnessDecision(kind="stop", stopped_at=None, reason="script complete")


register_driver("deterministic", DeterministicDriver)
register_driver("scripted", ScriptedDriver)


def _agent_driver_factory(**kwargs: Any) -> SessionDriver:
    """LLM agent harness powered by the Rust xa-harness engine."""
    from .tools.xaharness import RustAgentDriver

    return RustAgentDriver(**kwargs)


register_driver("agent", _agent_driver_factory)


class HarnessSession:
    """Binds a driver to a workspace and writes transcript.jsonl + summary.json."""

    def __init__(
        self,
        runtime: WorkflowRuntime,
        driver: HarnessDriver,
        *,
        ws: Workspace,
        policy: ExecutionPolicy | None = None,
        session_id: str | None = None,
        event_sink: Callable[[HarnessEvent], None] | None = None,
    ) -> None:
        self.runtime = runtime
        self.driver = driver
        self.ws = ws
        self.policy = policy or runtime.policy or ExecutionPolicy()
        self._event_sink = event_sink
        self._event_lock = threading.Lock()
        if hasattr(driver, "registry") and getattr(driver, "registry", None) is None:
            try:
                driver.registry = runtime.registry
            except Exception:  # noqa: BLE001 - read-only drivers are fine
                pass
        if session_id is None:
            session_id = (
                f"ses-{datetime.now():%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:6]}"
            )
        self.session_id = str(session_id)
        safe_session = _safe_session_name(self.session_id)
        self.session_dir_rel = f"artifacts/harness/{safe_session}"
        self.transcript_rel = f"{self.session_dir_rel}/transcript.jsonl"
        self.summary_rel = f"{self.session_dir_rel}/summary.json"
        self._transcript_path = ws.artifact_path(self.transcript_rel)
        self._events: list[HarnessEvent] = []
        self._seq = 0
        self._transcript_path.parent.mkdir(parents=True, exist_ok=True)

    def append_event(self, kind: str, data: dict[str, Any] | None = None) -> None:
        self._append_event(kind, dict(data or {}))

    def _append_event(self, kind: str, data: dict[str, Any]) -> None:
        with self._event_lock:
            self._seq += 1
            event = HarnessEvent(
                seq=self._seq,
                ts=now_iso(),
                kind=kind,
                data=dict(data or {}),
            )
            self._events.append(event)
            with open(self._transcript_path, "a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "seq": event.seq,
                            "ts": event.ts,
                            "kind": event.kind,
                            "data": event.data,
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
            if self._event_sink is not None:
                try:
                    self._event_sink(event)
                except Exception:  # noqa: BLE001 - UI sink must not break the session
                    pass

    def run(self) -> dict:
        ws = self.ws
        rt = self.runtime
        driver = self.driver
        driver_name = getattr(driver, "name", "harness")
        profile = getattr(driver, "profile", "auto")
        ws.record_plugins(rt.registry)
        ws.set_harness_meta(
            mode="internal", driver=driver_name, last_session=self.session_id
        )
        if not any(
            str(stage.get("id", "")).startswith("unpack:")
            and stage.get("status") == "ok"
            for stage in ws.manifest.get("stages") or []
        ):
            try:
                ws.set_active_sample(ws.manifest["sample"]["workspace_path"])
            except XaError:
                pass
        if bool(getattr(driver, "resume", False)) and self._transcript_path.is_file():
            max_seq = 0
            for line in self._transcript_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                seq = item.get("seq")
                if isinstance(seq, int) and seq > max_seq:
                    max_seq = seq
            self._seq = max_seq
        else:
            self._seq = 0
            self._transcript_path.write_text("", encoding="utf-8")

        def listener(event: dict[str, Any]) -> None:
            self._append_event(event.get("kind", "event"), event.get("data") or {})

        rt.event_listeners.append(listener)
        self._append_event(
            "session.start",
            {
                "session_id": self.session_id,
                "driver": driver_name,
                "profile": profile,
                "ws": str(ws.root),
            },
        )
        stopped_at: str | None = None
        note: str | None = None
        stages_run: list[str] = []
        history: list[dict[str, Any]] = []
        last_result: dict[str, Any] | None = None
        failed_flag = False
        extra: dict[str, Any] = {}
        max_steps = max(1, int(self.policy.max_steps or 40))
        try:
            session_done = False
            run_session = getattr(driver, "run_session", None)
            if callable(run_session):
                outcome = run_session(self)
                if not isinstance(outcome, dict):
                    raise XaError(
                        "driver run_session must return a dict", code="harness.driver"
                    )
                stages_run = list(outcome.get("stages_run") or [])
                stopped_at = outcome.get("stopped_at")
                note = outcome.get("note") or ws.manifest.get("next_note")
                failed_flag = bool(outcome.get("failed"))
                extra = dict(outcome.get("extra") or {})
                if outcome.get("analysis_report") is not None:
                    extra.setdefault("analysis_report", outcome.get("analysis_report"))
                if outcome.get("notebook") is not None:
                    extra.setdefault("notebook", outcome.get("notebook"))
                session_done = True
            catalog_summary = (
                rt.catalog(include_schemas=False) if not session_done else {}
            )
            skill_bundle: dict[str, Any] | None = None
            for step in range(0 if session_done else max_steps):
                if skill_bundle is None:
                    latest = latest_stages(ws.manifest)
                    triage_rec = latest.get(STAGE_TRIAGE)
                    if triage_rec is not None:
                        route_name = (triage_rec.get("data") or {}).get(
                            "recommended_route"
                        )
                        if route_name:
                            try:
                                skill_bundle = rt.load_skill_bundle(
                                    route=str(route_name)
                                )
                            except Exception:  # noqa: BLE001 - skill is advisory
                                skill_bundle = None
                state = HarnessState(
                    ws_root=str(ws.root),
                    manifest=ws.manifest,
                    catalog_summary=catalog_summary,
                    skill_bundle=skill_bundle,
                    step=step,
                    max_steps=max_steps,
                    history=tuple(history),
                    last_result=last_result,
                )
                decision = driver.decide(state)
                if decision.kind == "stop":
                    stopped_at = decision.stopped_at
                    note = decision.reason or None
                    break
                if decision.kind != "invoke" or not decision.action:
                    raise XaError(
                        f"invalid harness decision: {decision!r}",
                        code="harness.decision",
                    )
                action = decision.action
                params = dict(decision.params or {})
                self._append_event(
                    "driver.decision",
                    {
                        "step": step,
                        "action": action,
                        "params": params,
                        "reason": decision.reason,
                    },
                )
                if action == "stage.run":
                    params.setdefault(
                        "allow_host_exec", bool(self.policy.allow_host_exec)
                    )
                    stage_id = str(params.get("stage") or params.get("id") or "")
                    if stage_id:
                        stages_run.append(stage_id)
                if action == "report.build" and STAGE_REPORT not in stages_run:
                    stages_run.append(STAGE_REPORT)
                before = len(ws.manifest.get("stages") or [])
                try:
                    result = rt.invoke(action, params, ws=ws)
                except XaError as exc:
                    stage_id = str(
                        params.get("stage") or params.get("id") or ""
                    ) if action == "stage.run" else ""
                    if action == "stage.run" and stage_id and not any(
                        record.get("id") == stage_id
                        for record in (ws.manifest.get("stages") or [])[before:]
                    ):
                        if isinstance(exc, GateError):
                            detail = (
                                exc.detail.get("detail")
                                if isinstance(exc.detail, dict)
                                else str(exc.detail or "")
                            )
                            ws.record_stage(
                                {
                                    "id": stage_id,
                                    "status": "not_run",
                                    "tool": "xenoanalyzer.pipeline",
                                    "argv": [stage_id],
                                    "exit_code": None,
                                    "summary": f"not run: {detail or exc.message}",
                                    "artifacts": [],
                                    "verification": {
                                        "gate": exc.gate,
                                        "result": "not_run",
                                        "detail": detail or exc.message,
                                    },
                                    "error": None,
                                },
                                recommender=lambda manifest: route_module.recommend(
                                    manifest, registry=rt.registry
                                ),
                            )
                            result = {
                                "ok": False,
                                "status": "not_run",
                                "gate": exc.gate,
                                "code": exc.code,
                                "message": exc.message,
                                "stage": stage_id,
                            }
                        else:
                            ws.record_stage(
                                {
                                    "id": stage_id,
                                    "status": "failed",
                                    "tool": "xenoanalyzer.pipeline",
                                    "argv": [stage_id],
                                    "exit_code": None,
                                    "summary": f"failed: {exc.message}",
                                    "artifacts": [],
                                    "verification": {
                                        "gate": "pipeline.stage",
                                        "result": "fail",
                                        "detail": f"{exc.code}: {exc.message}",
                                    },
                                    "error": {
                                        "message": exc.message,
                                        "code": exc.code,
                                    },
                                },
                                recommender=lambda manifest: route_module.recommend(
                                    manifest, registry=rt.registry
                                ),
                            )
                            result = {
                                "ok": False,
                                "status": "failed",
                                "code": exc.code,
                                "message": exc.message,
                                "stage": stage_id,
                            }
                    else:
                        result = {
                            "ok": False,
                            "status": "failed",
                            "code": exc.code,
                            "message": exc.message,
                        }
                last_result = result
                self._append_event(
                    "action.result",
                    {"action": action, "params": params, "result": result},
                )
                history.append(
                    {
                        "action": action,
                        "params": params,
                        "result": result,
                        "step": step,
                    }
                )
                if isinstance(result, dict) and result.get("status") == "failed":
                    if action == "stage.run":
                        stopped_at = (
                            str(params.get("stage") or params.get("id") or "")
                            or None
                        )
                    else:
                        stopped_at = (
                            STAGE_REPORT if action == "report.build" else None
                        )
                    failed_flag = True
                    note = result.get("message") or result.get("code")
                    break
                if (
                    isinstance(result, dict)
                    and result.get("ok") is False
                    and action == "report.build"
                ):
                    stopped_at = STAGE_REPORT
                    failed_flag = True
                    note = result.get("message")
                    break
            else:
                if not session_done:
                    stopped_at = "step_limit"
                    note = "step limit reached"
        finally:
            if listener in rt.event_listeners:
                rt.event_listeners.remove(listener)
            rt.sessions.drop_workspace(ws.root)
        report_record = ws.latest(STAGE_REPORT)
        report_failed = bool(
            report_record is not None
            and (report_record.get("verification") or {}).get("result") == "fail"
        )
        ok = not (failed_flag or report_failed)
        exit_code = 0 if ok else 1
        summary = {
            "session_id": self.session_id,
            "driver": driver_name,
            "profile": profile,
            "stages_run": list(stages_run),
            "stopped_at": stopped_at,
            "note": note or ws.manifest.get("next_note"),
            "next": ws.manifest.get("next") or [],
            "report": REPORT_REL,
            "transcript": self.transcript_rel,
            "exit_code": exit_code,
            "failed": failed_flag,
            "extra": extra,
        }
        if extra.get("analysis_report") is not None:
            summary["analysis"] = extra.get("analysis_report")
        if extra.get("notebook") is not None:
            summary["notebook"] = extra.get("notebook")
        write_json(ws.artifact_path(self.summary_rel), summary)
        self._append_event(
            "session.end",
            {
                "stopped_at": stopped_at,
                "note": note,
                "exit_code": exit_code,
                "failed": failed_flag,
                "extra": extra,
            },
        )
        result = {
            "ok": ok,
            "ws": str(ws.root),
            "session_id": self.session_id,
            "driver": driver_name,
            "profile": profile,
            "stages_run": list(stages_run),
            "stopped_at": stopped_at,
            "note": note or ws.manifest.get("next_note"),
            "next": ws.manifest.get("next") or [],
            "report": REPORT_REL,
            "transcript": self.transcript_rel,
            "exit_code": exit_code,
            "failed": failed_flag,
            "extra": extra,
        }
        if extra.get("analysis_report") is not None:
            result["analysis"] = extra.get("analysis_report")
        if extra.get("notebook") is not None:
            result["notebook"] = extra.get("notebook")
        return result


__all__ = [
    "DeterministicDriver",
    "HarnessDecision",
    "HarnessDriver",
    "HarnessEvent",
    "HarnessSession",
    "HarnessState",
    "ScriptedDriver",
    "SessionDriver",
    "create_driver",
    "list_drivers",
    "register_driver",
]
