"""Next-action recommendation: a pure function of the manifest."""

from __future__ import annotations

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
    TOOLS,
    latest_stages,
)

NATIVE_ROUTE = "native-x64"
UNPACK_ROUTES = {"vmp": STAGE_UNPACK_VMP, "themida": STAGE_UNPACK_THEMIDA}


def recommend(manifest: dict) -> tuple[list[dict], str | None]:
    """Return ``(next_actions, note)``.

    ``next_actions`` entries are ``{stage, tool, reason, required}``. ``note``
    carries the human-facing explanation when the chain stops without an
    actionable stage (ambiguous protector, unsupported format, complete).
    """
    st = latest_stages(manifest)
    triage = st.get(STAGE_TRIAGE)
    if triage is None:
        return [_action(STAGE_TRIAGE, "no triage yet")], None
    if triage["status"] == "failed":
        return [], f"{STAGE_TRIAGE} failed: {_error(triage)}; fix the sample or rerun xa triage"

    data = triage.get("data") or {}
    route = data.get("recommended_route")
    note = data.get("route_note")

    if route == "needs_human":
        return [], note or "multiple high-confidence protectors; choose with xa unpack --tool vmp|themida"
    if route == "apk":
        return _apk_chain(st, note)
    if route in UNPACK_ROUTES:
        return _unpack_chain(st, route, note)
    if route == "tvm":
        return _devirt_chain(st, note)
    if route == NATIVE_ROUTE:
        return _analysis_chain(st, native=True, note=note)
    if route in ("native-other", "unsupported", "unknown"):
        return _analysis_chain(st, native=False, note=note)
    return [], note or f"unhandled triage route {route!r}"


# -- chains --------------------------------------------------------------
def _unpack_chain(st: dict, route: str, note: str | None):
    unpack_stage = UNPACK_ROUTES[route]
    record = st.get(unpack_stage)
    if record is None:
        return [_action(unpack_stage, f"triage: {route} candidate")], note
    if record["status"] == "failed":
        return [], f"{unpack_stage} failed: {_error(record)}; see the stage log before retrying"
    dump = st.get(STAGE_TRIAGE_DUMP)
    if dump is None or dump["status"] == "failed":
        return [_action(STAGE_TRIAGE_DUMP, "dump produced; re-triage the active sample")], note
    dump_data = dump.get("data") or {}
    return _analysis_chain(
        st,
        native=dump_data.get("recommended_route") == NATIVE_ROUTE,
        note=dump_data.get("route_note") or note,
    )


def _devirt_chain(st: dict, note: str | None):
    scan = st.get(STAGE_DEVIRT_SCAN)
    if scan is None or scan["status"] == "failed":
        return [_action(STAGE_DEVIRT_SCAN, "triage: .tvm0 present")], note
    run = st.get(STAGE_DEVIRT_RUN)
    if run is None or run["status"] == "failed":
        return [_action(STAGE_DEVIRT_RUN, "scan found VM roots; recover listings")], note
    actions, chain_note = _analysis_chain(st, native=False, note=note)
    if actions:
        return actions, chain_note
    verify = st.get(STAGE_DEVIRT_VERIFY)
    if verify is None or (verify.get("verification") or {}).get("result") != "pass":
        return [
            _action(
                STAGE_DEVIRT_VERIFY,
                "optional: differential verification (runs patched images; needs --allow-host-exec)",
                required=False,
            )
        ], chain_note
    return [], chain_note


def _apk_chain(st: dict, note: str | None):
    recon = st.get(STAGE_APK_RECON)
    if recon is None or recon["status"] == "failed":
        return [_action(STAGE_APK_RECON, "triage: APK")], note
    extract = st.get(STAGE_APK_EXTRACT)
    if extract is None or extract["status"] == "failed":
        return [_action(STAGE_APK_EXTRACT, "dump dex/native/assets")], note
    if st.get(STAGE_APK_DECOMPILE) is None:
        return [
            _action(STAGE_APK_DECOMPILE, "decompile classes (optional, default 200)", required=False)
        ], note
    return _analysis_chain(st, native=False, note=note)


def _analysis_chain(st: dict, *, native: bool, note: str | None):
    if native:
        record = st.get(STAGE_FD_OPEN)
        if record is None or record["status"] == "failed":
            return [_action(STAGE_FD_OPEN, "native x86-64 sample; open a fast-decomp session")], note
    strings = st.get(STAGE_STRINGS)
    if strings is None or strings["status"] == "failed":
        return [_action(STAGE_STRINGS, "extract strings from the active sample")], note
    suggest = st.get(STAGE_YARA_SUGGEST)
    if suggest is None or suggest["status"] == "failed":
        return [_action(STAGE_YARA_SUGGEST, "generate candidate features")], note
    compile_rec = st.get(STAGE_YARA_COMPILE)
    if compile_rec is None or compile_rec["status"] == "failed":
        return [_action(STAGE_YARA_COMPILE, "compile the draft rules")], note
    validate = st.get(STAGE_YARA_VALIDATE)
    if validate is None or (validate.get("verification") or {}).get("result") != "pass":
        return [_action(STAGE_YARA_VALIDATE, "validate against the target and baseline")], note
    report = st.get(STAGE_REPORT)
    if report is None or report["status"] == "failed":
        return [_action(STAGE_REPORT, "all gates passed; render the report")], note
    return [], note or "all required stages complete"


def _action(stage: str, reason: str, *, required: bool = True) -> dict:
    return {
        "stage": stage,
        "tool": TOOLS.get(stage, "xenoanalyzer"),
        "reason": reason,
        "required": required,
    }


def _error(record: dict) -> str:
    error = record.get("error")
    if isinstance(error, dict):
        return error.get("message") or error.get("detail") or str(error)
    if error:
        return str(error)
    return record.get("summary") or "unknown error"
