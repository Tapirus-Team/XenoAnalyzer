"""Next-action recommendation: a pure function of the manifest and registry."""

from __future__ import annotations

from .stages import (
    STAGE_FD_OPEN,
    STAGE_REPORT,
    STAGE_STRINGS,
    STAGE_TRIAGE,
    STAGE_YARA_COMPILE,
    STAGE_YARA_SUGGEST,
    STAGE_YARA_VALIDATE,
    latest_stages,
    tool_for_stage,
)

NATIVE_ROUTE = "native-x64"
UNPACK_ROUTES = {"vmp": "unpack:vmp", "themida": "unpack:themida"}


def recommend(manifest: dict, *, registry=None) -> tuple[list[dict], str | None]:
    """Return ``(next_actions, note)`` using registered route rules."""
    if registry is None:
        from .registry import Registry

        registry = Registry.load()
    st = latest_stages(manifest)
    triage_rec = st.get(STAGE_TRIAGE)
    if triage_rec is None:
        return [_action(STAGE_TRIAGE, "no triage record yet", registry)], None
    if triage_rec.get("status") == "failed":
        return [], f"triage failed: {error_text(triage_rec)}"
    for rule in registry.routes():
        try:
            matched = rule.match(manifest, st)
        except Exception:  # noqa: BLE001 - a broken rule must not kill routing
            matched = False
        if not matched:
            continue
        actions, note = rule.plan(manifest, st, registry)
        actions = apply_stage_injections(list(actions), st, rule.name, registry)
        return actions, note
    data = triage_rec.get("data") or {}
    return [], data.get("route_note") or f"unhandled triage route {data.get('recommended_route')!r}"


def analysis_chain(
    st: dict,
    *,
    native: bool,
    route_name: str,
    registry,
    note: str | None = None,
) -> tuple[list[dict], str | None]:
    if native:
        record = st.get(STAGE_FD_OPEN)
        if record is None or record.get("status") == "failed":
            return (
                [_action(STAGE_FD_OPEN, "native sample; open a decompile session", registry)],
                note,
            )
    for stage_id, reason in (
        (STAGE_STRINGS, "extract strings from the active sample"),
        (STAGE_YARA_SUGGEST, "generate candidate features"),
        (STAGE_YARA_COMPILE, "compile the draft rules"),
        (STAGE_YARA_VALIDATE, "validate against the target and baseline"),
        (STAGE_REPORT, "all gates passed; render the report"),
    ):
        record = st.get(stage_id)
        if stage_id == STAGE_YARA_VALIDATE:
            if record is None or (record.get("verification") or {}).get("result") != "pass":
                return [_action(stage_id, reason, registry)], note
        elif record is None or record.get("status") == "failed":
            return [_action(stage_id, reason, registry)], note
    return [], note or "all required stages complete"


def apply_stage_injections(
    actions: list[dict], st: dict, route_name: str, registry
) -> list[dict]:
    injected = []
    for spec in registry.stages():
        if not spec.after or not spec.routes:
            continue
        if route_name not in spec.routes and "*" not in spec.routes:
            continue
        record = st.get(spec.id)
        if record is not None:
            status = record.get("status")
            if status in ("ok", "partial"):
                continue
            if spec.optional_in_chain and status == "not_run":
                continue
        injected.append(spec)
    if not injected:
        return actions
    result = list(actions)
    pending_ids = {action.get("stage") for action in result}
    front: list[dict] = []
    after_map: dict[str, list[dict]] = {}
    for spec in injected:
        action = _action(spec.id, f"injected after {spec.after}", registry)
        anchor = spec.after
        if anchor in pending_ids:
            after_map.setdefault(anchor, []).append(action)
        elif st.get(anchor) is not None:
            front.append(action)
    result = front + result
    if after_map:
        rebuilt: list[dict] = []
        for action in result:
            rebuilt.append(action)
            stage_id = action.get("stage")
            if stage_id in after_map:
                rebuilt.extend(after_map[stage_id])
        result = rebuilt
    return result


def inject_profile_plan(plan: list[str], route_name: str, registry) -> list[str]:
    groups: dict[str, list[str]] = {}
    for spec in registry.stages():
        if not spec.after or not spec.routes:
            continue
        if route_name not in spec.routes and "*" not in spec.routes:
            continue
        if spec.id in plan:
            continue
        if spec.after in plan:
            groups.setdefault(spec.after, []).append(spec.id)
    if not groups:
        return list(plan)
    out: list[str] = []
    for stage_id in plan:
        out.append(stage_id)
        out.extend(groups.get(stage_id, []))
    return out


def _action(stage: str, reason: str, registry=None, *, required: bool = True) -> dict:
    return {
        "stage": stage,
        "tool": tool_for_stage(stage, registry),
        "reason": reason,
        "required": required,
    }


def error_text(record: dict) -> str:
    error = record.get("error")
    if isinstance(error, dict):
        return error.get("message") or error.get("detail") or str(error)
    if error:
        return str(error)
    return record.get("summary") or "unknown error"


__all__ = [
    "NATIVE_ROUTE",
    "UNPACK_ROUTES",
    "analysis_chain",
    "apply_stage_injections",
    "error_text",
    "inject_profile_plan",
    "recommend",
]
