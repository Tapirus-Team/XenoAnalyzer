from __future__ import annotations

from xenoanalyzer import route as route_mod
from xenoanalyzer.stages import (
    STAGE_APK_AUDIT,
    STAGE_APK_DECOMPILE,
    STAGE_APK_EXTRACT,
    STAGE_APK_RECON,
    STAGE_CAPABILITIES,
    STAGE_DEVIRT_RUN,
    STAGE_DEVIRT_SCAN,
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

COUNTER = {"n": 0}


def rec(stage_id: str, status: str = "ok", *, route=None, note=None, result="pass") -> dict:
    COUNTER["n"] += 1
    record = {
        "id": stage_id,
        "status": status,
        "tool": "t",
        "started_at": f"2026-01-01T00:00:{COUNTER['n']:02d}+00:00",
        "verification": {"gate": "g", "result": result, "detail": ""},
        "summary": "s",
        "artifacts": [],
        "argv": [],
        "exit_code": 0,
        "error": None,
    }
    if route or note:
        record["data"] = {"recommended_route": route, "route_note": note}
    return record


def run(stages: list[dict]):
    return route_mod.recommend({"schema": 2, "stages": stages})


def stages_of(actions: list[dict]) -> list[str]:
    return [a["stage"] for a in actions]


def test_empty_manifest_asks_for_triage():
    actions, note = run([])
    assert stages_of(actions) == [STAGE_TRIAGE]
    assert actions[0]["required"] is True
    assert note is None


def test_needs_human_stops_with_note():
    actions, note = run([rec(STAGE_TRIAGE, route="needs_human", note="vmp vs themida")])
    assert actions == []
    assert "vmp" in note


def test_vmp_chain():
    assert stages_of(run([rec(STAGE_TRIAGE, route="vmp")])[0]) == [STAGE_UNPACK_VMP]
    dump_needed = run([rec(STAGE_TRIAGE, route="vmp"), rec(STAGE_UNPACK_VMP)])[0]
    assert stages_of(dump_needed) == [STAGE_TRIAGE_DUMP]
    decompile = run(
        [
            rec(STAGE_TRIAGE, route="vmp"),
            rec(STAGE_UNPACK_VMP),
            rec(STAGE_TRIAGE_DUMP, route="native-x64"),
        ]
    )[0]
    assert stages_of(decompile) == [STAGE_FD_OPEN]


def test_themida_chain_routes_to_unthemidator():
    actions, _ = run([rec(STAGE_TRIAGE, route="themida")])
    assert stages_of(actions) == [STAGE_UNPACK_THEMIDA]


def test_dump_native_other_skips_decompile():
    actions, note = run(
        [
            rec(STAGE_TRIAGE, route="vmp"),
            rec(STAGE_UNPACK_VMP),
            rec(STAGE_TRIAGE_DUMP, route="native-other", note="32-bit dump; hand off"),
        ]
    )
    assert stages_of(actions) == [STAGE_STRINGS, STAGE_CAPABILITIES]
    assert "hand off" in note


def test_failed_unpack_returns_retry_note():
    actions, note = run(
        [rec(STAGE_TRIAGE, route="vmp"), rec(STAGE_UNPACK_VMP, status="failed")]
    )
    assert actions == []
    assert "unpack:vmp failed" in note


def test_native_x64_chain_runs_to_report():
    base = [rec(STAGE_TRIAGE, route="native-x64")]
    assert stages_of(run(base)[0]) == [STAGE_FD_OPEN]
    base.append(rec(STAGE_FD_OPEN))
    assert stages_of(run(base)[0]) == [STAGE_STRINGS, STAGE_CAPABILITIES]
    base.append(rec(STAGE_STRINGS))
    assert stages_of(run(base)[0]) == [STAGE_CAPABILITIES, STAGE_YARA_SUGGEST]
    # capabilities not_run (optional in chain) advances past it
    base.append(rec(STAGE_CAPABILITIES, status="not_run", result="not_run"))
    assert stages_of(run(base)[0]) == [STAGE_YARA_SUGGEST]
    # partial suggest still allows compiling the (possibly empty) draft
    base.append(rec(STAGE_YARA_SUGGEST, status="partial"))
    assert stages_of(run(base)[0]) == [STAGE_YARA_COMPILE]
    base.append(rec(STAGE_YARA_COMPILE))
    assert stages_of(run(base)[0]) == [STAGE_YARA_VALIDATE]
    base.append(rec(STAGE_YARA_VALIDATE))
    assert stages_of(run(base)[0]) == [STAGE_REPORT]
    base.append(rec(STAGE_REPORT))
    actions, note = run(base)
    assert actions == []
    assert "complete" in note


def test_native_arm64_route_chain():
    base = [rec(STAGE_TRIAGE, route="native-arm64")]
    assert stages_of(run(base)[0]) == [STAGE_FD_OPEN]
    base.append(rec(STAGE_FD_OPEN))
    assert stages_of(run(base)[0]) == [STAGE_STRINGS, STAGE_CAPABILITIES]


def test_native_x86_route_chain_opens_decompile():
    actions, _ = run([rec(STAGE_TRIAGE, route="native-x86")])
    assert stages_of(actions) == [STAGE_FD_OPEN]
    assert actions[0]["tool"] == "mashbox-decomp"


def test_native_other_never_opens_decompile():
    actions, note = run([rec(STAGE_TRIAGE, route="native-other", note="arm64; hand off")])
    assert stages_of(actions) == [STAGE_STRINGS, STAGE_CAPABILITIES]
    assert note == "arm64; hand off"


def test_tvm_chain_starts_with_scan():
    actions, _ = run([rec(STAGE_TRIAGE, route="tvm")])
    assert stages_of(actions) == [STAGE_DEVIRT_SCAN]
    run_actions, _ = run([rec(STAGE_TRIAGE, route="tvm"), rec(STAGE_DEVIRT_SCAN)])
    assert stages_of(run_actions) == [STAGE_DEVIRT_RUN]
    after_run, _ = run(
        [rec(STAGE_TRIAGE, route="tvm"), rec(STAGE_DEVIRT_SCAN), rec(STAGE_DEVIRT_RUN)]
    )
    assert stages_of(after_run) == [STAGE_STRINGS, STAGE_CAPABILITIES]


def test_apk_chain():
    assert stages_of(run([rec(STAGE_TRIAGE, route="apk")])[0]) == [STAGE_APK_RECON]
    two = run([rec(STAGE_TRIAGE, route="apk"), rec(STAGE_APK_RECON)])[0]
    assert stages_of(two) == [STAGE_APK_EXTRACT, STAGE_APK_AUDIT]
    three = run(
        [rec(STAGE_TRIAGE, route="apk"), rec(STAGE_APK_RECON), rec(STAGE_APK_EXTRACT)]
    )[0]
    assert stages_of(three) == [STAGE_APK_AUDIT, STAGE_APK_DECOMPILE]
    assert three[1]["required"] is False
    after_audit = run(
        [
            rec(STAGE_TRIAGE, route="apk"),
            rec(STAGE_APK_RECON),
            rec(STAGE_APK_EXTRACT),
            rec(STAGE_APK_AUDIT, status="not_run", result="not_run"),
        ]
    )[0]
    assert stages_of(after_audit) == [STAGE_APK_DECOMPILE]


def test_failed_triage_reports_note():
    actions, note = run([rec(STAGE_TRIAGE, status="failed", result="fail")])
    assert actions == []
    assert "triage failed" in note


def test_unsupported_route_goes_straight_to_strings():
    actions, note = run([rec(STAGE_TRIAGE, route="unsupported", note="upx")])
    assert stages_of(actions) == [STAGE_STRINGS]
    assert note == "upx"


def test_yara_validate_failure_retries_validate():
    stages = [
        rec(STAGE_TRIAGE, route="native-x64"),
        rec(STAGE_FD_OPEN),
        rec(STAGE_STRINGS),
        rec(STAGE_YARA_SUGGEST),
        rec(STAGE_YARA_COMPILE),
        rec(STAGE_YARA_VALIDATE, status="failed", result="fail"),
    ]
    assert stages_of(run(stages)[0]) == [STAGE_CAPABILITIES, STAGE_YARA_VALIDATE]


def test_actions_carry_tool_and_reason():
    actions, _ = run([rec(STAGE_TRIAGE, route="vmp")])
    assert actions[0]["tool"] == "vmp-unpack"
    assert actions[0]["reason"]
