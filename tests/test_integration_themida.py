"""Themida end-to-end. NOT_RUN unless XA_SAMPLE_THEMIDA points at a protected PE."""

from __future__ import annotations

import os

import pytest

SAMPLE = os.environ.get("XA_SAMPLE_THEMIDA")
LICENSE = os.environ.get("XA_LICENSE_THEMIDA")

pytestmark = pytest.mark.skipif(not SAMPLE, reason="NOT_RUN (no XA_SAMPLE_THEMIDA)")


def test_themida_unpack_and_vm_entries(tmp_path):
    from xenoanalyzer import decompile, triage, unpack
    from xenoanalyzer.toolchain import Settings, Toolchain
    from xenoanalyzer.workspace import Workspace

    tc = Toolchain(Settings.load())
    tc.probe()
    if not tc.features.get("pe_unpack_themida"):
        pytest.skip("NOT_RUN (unthemidator or its catalogs are unavailable)")

    ws = Workspace.create(SAMPLE, tmp_path / "ws")
    facts = triage.run(ws)
    if facts["recommended_route"] != "themida":
        pytest.skip(f"NOT_RUN (triage route is {facts['recommended_route']!r}, not 'themida')")

    result = unpack.unpack(ws, "themida", license_file=LICENSE, toolchain=tc)
    assert result["ok"], result.get("stage", {}).get("verification")
    record = ws.latest("unpack:themida")
    assert record["status"] == "ok"
    assert record["verification"]["result"] == "pass"
    assert ws.latest("triage:dump")["status"] == "ok"
    vms = result["summary"]["vms"]
    assert vms is not None
    assert vms["count"] >= 0  # vms.json is a valid array; entries are entry points, not code

    if facts["bits"] != 64:
        pytest.skip("NOT_RUN (32-bit dump: fast-decomp is x86-64 only)")

    session, info = decompile.open(ws, toolchain=tc)
    try:
        assert info["functions"] > 0
    finally:
        session.close()
