"""Real mashbox-decomp session, strings, and a YARA round trip on the PE fixture."""

from __future__ import annotations

import json

import pytest
from conftest import pe_gnu_marker, thunks_exe
from xenoanalyzer import decompile, report, strings, triage, yara_rules
from xenoanalyzer.toolchain import Settings, Toolchain
from xenoanalyzer.workspace import Workspace

MARKER = "XA_UNIQUE_MARKER_7f3c9a1e"


@pytest.fixture(scope="module")
def toolchain():
    tc = Toolchain(Settings.load())
    tc.probe()
    if not tc.features.get("native_decompile"):
        pytest.skip("NOT_RUN (mashbox-decomp unavailable)")
    if not tc.features.get("yara"):
        pytest.skip("NOT_RUN (yara-x unavailable)")
    return tc


def test_pe_gnu_marker_end_to_end(tmp_path, toolchain):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")

    facts = triage.run(ws)
    assert facts["format"] == "PE"
    assert facts["arch"] == "x86-64"
    assert facts["sections"]
    assert facts["recommended_route"] == "native-x64"

    strings.run(ws)
    extracted = json.loads(ws.artifact_path("artifacts/strings.json").read_text())
    assert any(MARKER in entry["text"] for entry in extracted["entries"])

    session, info = decompile.open(ws, toolchain=toolchain)
    try:
        assert info["functions"] > 0
        listing = decompile.call(session, "functions", {"limit": 5})
        assert listing["total"] > 0
        address = listing["functions"][0]["address"]
        source = decompile.call(session, "decompile", {"function": address})
        assert source["state"] == "ok"
        assert source["text"].strip()
    finally:
        session.close()

    draft = ws.artifact_path(yara_rules.DRAFT_ARTIFACT)
    suggest = yara_rules.suggest(
        ws, kinds="strings", include="XA_UNIQUE_MARKER", max_rules=1, toolchain=toolchain
    )
    assert suggest["ok"] is True
    features = json.loads(ws.artifact_path(yara_rules.FEATURES_ARTIFACT).read_text())
    assert any(MARKER in candidate.get("text", "") for candidate in features["candidates"])

    assert yara_rules.compile_rules(ws, draft)["ok"] is True
    validation = yara_rules.validate(ws, draft, ws.active_sample_path(), baseline=[thunks_exe()])
    assert validation["ok"] is True, validation
    assert validation["hits"], "the rule must hit the target"
    assert validation["false_positives"] == []

    clean = yara_rules.scan(draft, sample=thunks_exe())
    assert clean["hits"] == [], clean

    built = report.build(ws)
    assert built["ok"] is True, built["problems"]
    text = ws.artifact_path(report.REPORT_REL).read_text(encoding="utf-8")
    assert "| E-001 |" in text
    assert ws.manifest["sample"]["sha256"] in text
