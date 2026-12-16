"""Stage identifiers, status vocabularies, tool labels and manifest helpers."""

from __future__ import annotations

STAGE_TRIAGE = "triage"
STAGE_TRIAGE_DUMP = "triage:dump"
STAGE_STRINGS = "strings"
STAGE_UNPACK_VMP = "unpack:vmp"
STAGE_UNPACK_THEMIDA = "unpack:themida"
STAGE_DEVIRT_SCAN = "devirt:scan"
STAGE_DEVIRT_RUN = "devirt:run"
STAGE_DEVIRT_VERIFY = "devirt:verify"
STAGE_FD_OPEN = "decompile:open"
STAGE_FD_ANNOTATE = "decompile:annotate"
STAGE_APK_RECON = "apk:recon"
STAGE_APK_EXTRACT = "apk:extract"
STAGE_APK_DECOMPILE = "apk:decompile"
STAGE_EMU = "emu:run"
STAGE_YARA_SUGGEST = "yara:suggest"
STAGE_YARA_COMPILE = "yara:compile"
STAGE_YARA_VALIDATE = "yara:validate"
STAGE_REPORT = "report"

STATUSES = frozenset({"ok", "partial", "failed", "skipped", "not_run"})
RESULTS = frozenset({"pass", "fail", "not_run"})

TOOLS: dict[str, str] = {
    STAGE_TRIAGE: "xenoanalyzer.triage",
    STAGE_TRIAGE_DUMP: "xenoanalyzer.triage",
    STAGE_STRINGS: "xenoanalyzer.strings",
    STAGE_UNPACK_VMP: "vmp-unpack",
    STAGE_UNPACK_THEMIDA: "unthemidator",
    STAGE_DEVIRT_SCAN: "tvm-recover",
    STAGE_DEVIRT_RUN: "tvm-recover",
    STAGE_DEVIRT_VERIFY: "tvm-recover",
    STAGE_FD_OPEN: "fast-decomp",
    STAGE_FD_ANNOTATE: "fast-decomp",
    STAGE_APK_RECON: "rust_ASC",
    STAGE_APK_EXTRACT: "zipfile",
    STAGE_APK_DECOMPILE: "rust_ASC",
    STAGE_EMU: "xa-emu",
    STAGE_YARA_SUGGEST: "yara-x",
    STAGE_YARA_COMPILE: "yara-x",
    STAGE_YARA_VALIDATE: "yara-x",
    STAGE_REPORT: "xenoanalyzer.report",
}


def latest_stage(manifest: dict, stage_id: str) -> dict | None:
    """Newest record for ``stage_id`` (stages are append-only)."""
    found = None
    for record in manifest.get("stages") or []:
        if record.get("id") != stage_id:
            continue
        if found is None or record.get("started_at", "") >= found.get("started_at", ""):
            found = record
    return found


def latest_stages(manifest: dict) -> dict[str, dict]:
    """Newest record per stage id."""
    out: dict[str, dict] = {}
    for record in manifest.get("stages") or []:
        stage_id = record.get("id")
        if not stage_id:
            continue
        current = out.get(stage_id)
        if current is None or record.get("started_at", "") >= current.get("started_at", ""):
            out[stage_id] = record
    return out
