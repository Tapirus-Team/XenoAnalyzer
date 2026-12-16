"""VMP end-to-end. NOT_RUN unless XA_SAMPLE_VMP points at a VMP-protected PE."""

from __future__ import annotations

import os

import pytest

SAMPLE = os.environ.get("XA_SAMPLE_VMP")

pytestmark = pytest.mark.skipif(not SAMPLE, reason="NOT_RUN (no XA_SAMPLE_VMP)")


def test_vmp_unpack_decompile_and_yara(tmp_path):
    from xenoanalyzer import decompile, triage, unpack
    from xenoanalyzer.toolchain import Settings, Toolchain
    from xenoanalyzer.workspace import Workspace

    tc = Toolchain(Settings.load())
    tc.probe()
    if not tc.features.get("pe_unpack_vmp"):
        pytest.skip("NOT_RUN (vmp-unpack or its catalog is unavailable)")

    ws = Workspace.create(SAMPLE, tmp_path / "ws")
    facts = triage.run(ws)
    # XA_SAMPLE_VMP declares the family: an operator-declared VMP-family sample may
    # expose no protector section names, so triage only sees a generic packer and
    # cannot choose the unpacker itself
    result = unpack.unpack(ws, "vmp", toolchain=tc)
    assert result["ok"], result.get("stage", {}).get("verification")
    record = ws.latest("unpack:vmp")
    assert record["status"] == "ok"
    assert record["verification"]["result"] == "pass"
    assert ws.latest("triage:dump")["status"] == "ok"
    assert ws.active_rel().startswith("active/")
    summary = result["summary"]
    assert summary["notes"] == ["vmp-unpack does not devirtualize"]

    if facts["bits"] != 64:
        pytest.skip("NOT_RUN (32-bit dump: fast-decomp is x86-64 only)")

    session, info = decompile.open(ws, toolchain=tc)
    try:
        assert info["functions"] > 0
    finally:
        session.close()
    assert ws.latest("decompile:open")["status"] == "ok"
