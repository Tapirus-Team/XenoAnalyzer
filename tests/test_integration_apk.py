"""APK end-to-end. NOT_RUN unless XA_SAMPLE_APK points at a real APK."""

from __future__ import annotations

import os

import pytest

SAMPLE = os.environ.get("XA_SAMPLE_APK")
PREFIX = os.environ.get("XA_SAMPLE_APK_PREFIX")

pytestmark = pytest.mark.skipif(not SAMPLE, reason="NOT_RUN (no XA_SAMPLE_APK)")


def _toolchain():
    from xenoanalyzer.toolchain import Settings, Toolchain

    toolchain = Toolchain(Settings.load())
    toolchain.probe()
    if not toolchain.features.get("android"):
        pytest.skip("NOT_RUN (rust_ASC is unavailable)")
    return toolchain


def test_apk_recon_extract_decompile_findrefs(tmp_path):
    from xenoanalyzer import apk, triage
    from xenoanalyzer.workspace import Workspace

    toolchain = _toolchain()
    ws = Workspace.create(SAMPLE, tmp_path / "ws")
    facts = triage.run(ws)
    assert facts["format"] == "APK"

    recon = apk.recon(ws, toolchain=toolchain)
    assert recon["ok"] is True, recon["recon"]
    assert recon["recon"]["classes"]["count"] > 0
    assert recon["recon"]["manifest"]["package"]
    assert ws.latest("apk:recon")["verification"]["result"] == "pass"

    extracted = apk.extract(ws)
    assert extracted["ok"] is True
    assert extracted["counts"]["dex"] > 0

    # scan the extracted DEX, never the APK container
    from xenoanalyzer.tools import yara_tool

    dex_rule = 'rule XA_Dex_Guard { strings: $m = { 64 65 78 0a } condition: uint32(0) == 0x0A786564 and $m }'
    compiled = yara_tool.compile_text(dex_rule)
    assert compiled["ok"], compiled["errors"]
    dex_files = sorted((ws.root / "artifacts/apk/dumped").rglob("classes*.dex"))
    assert dex_files
    scan = yara_tool.scan_file(compiled["rules"], dex_files[0])
    assert scan["ok"] and yara_tool.matching_names(scan) == ["XA_Dex_Guard"]

    prefix = PREFIX or ".".join(recon["recon"]["classes"]["top_packages"][0]["package"].split(".")[:2])
    decompiled = apk.decompile(ws, prefix=prefix, limit=5, toolchain=toolchain)
    assert decompiled["counts"]["ok"] > 0
    assert decompiled["counts"]["total"] <= 5

    refs = apk.findrefs(ws, "string", "https", toolchain=toolchain)
    assert refs["ok"] is True
    assert refs["count"] >= 0

    export_dir = ws.artifact_path("artifacts/apk/exported")
    exported = apk.export(ws, out="artifacts/apk/exported", prefix=prefix, toolchain=toolchain)
    assert exported["ok"] is True
    assert any(export_dir.rglob("*.java"))
