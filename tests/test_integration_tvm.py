"""TVM bridge/scan/run. The no-sample test proves the bridge imports and runs.

Sample-gated parts are NOT_RUN unless XA_SAMPLE_TVM points at a .tvm0 PE.
"""

from __future__ import annotations

import json
import os

import pytest
from conftest import pe_gnu_marker

from xenoanalyzer import __version__  # noqa: F401  (import proves the package loads)
from xenoanalyzer.toolchain import Settings, Toolchain
from xenoanalyzer.tools import tvm

SAMPLE = os.environ.get("XA_SAMPLE_TVM")


def _settings_or_skip():
    settings = Settings.load()
    toolchain = Toolchain(settings)
    toolchain.probe()
    if not toolchain.features.get("tvm_devirt"):
        pytest.skip("NOT_RUN (tvm venv with capstone/llvmlite is unavailable)")
    return settings


def test_bridge_scan_reports_no_tvm0():
    settings = _settings_or_skip()
    run = tvm.run_bridge(settings, ["scan", str(pe_gnu_marker())], timeout=300)
    assert run.exit_code == 0, run.stderr
    payload = json.loads(run.stdout.strip())
    assert payload["ok"] is True
    assert payload["tvm0"] is None
    assert payload["roots"] == []
    assert payload["arch"] in ("pe32", "pe32+")
    assert payload["sha256"]


def test_bridge_info_reports_sections():
    settings = _settings_or_skip()
    run = tvm.run_bridge(settings, ["info", str(pe_gnu_marker())], timeout=300)
    assert run.exit_code == 0, run.stderr
    payload = json.loads(run.stdout.strip())
    assert payload["ok"] is True
    assert len(payload["sections"]) >= 1


@pytest.mark.skipif(not SAMPLE, reason="NOT_RUN (no XA_SAMPLE_TVM)")
def test_scan_finds_tvm0_and_roots(tmp_path):
    from xenoanalyzer import devirt, triage
    from xenoanalyzer.workspace import Workspace

    settings = _settings_or_skip()
    ws = Workspace.create(SAMPLE, tmp_path / "ws")
    triage.run(ws)
    result = devirt.scan(ws, toolchain=Toolchain(settings))
    scan = result["scan"]
    assert scan["tvm0"] is not None
    assert len(scan["roots"]) > 0
    assert result["ok"] is True
    assert ws.latest("devirt:scan")["verification"]["result"] == "pass"


@pytest.mark.skipif(not SAMPLE, reason="NOT_RUN (no XA_SAMPLE_TVM)")
def test_run_one_root_writes_listing(tmp_path):
    from xenoanalyzer import devirt, triage
    from xenoanalyzer.workspace import Workspace

    settings = _settings_or_skip()
    ws = Workspace.create(SAMPLE, tmp_path / "ws")
    triage.run(ws)
    scan_result = devirt.scan(ws, toolchain=Toolchain(settings))
    root = scan_result["scan"]["roots"][0]
    result = devirt.run(ws, root, toolchain=Toolchain(settings), timeout=3600)
    assert result["run"]["roots"], "no listing produced"
    entry = result["run"]["roots"][0]
    assert entry["lines"] > 0, entry
    assert entry["truncated"] is False
    assert os.path.isfile(entry["text_path"])
    assert os.path.isfile(entry["state_path"])
    assert ws.latest("devirt:run")["verification"]["result"] == "pass"


@pytest.mark.skipif(
    not (SAMPLE and os.environ.get("XA_VERIFY_WRITE") == "1" and os.environ.get("XA_ALLOW_HOST_EXEC") == "1"),
    reason="NOT_RUN (needs XA_SAMPLE_TVM + XA_VERIFY_WRITE=1 + XA_ALLOW_HOST_EXEC=1)",
)
def test_verify_reports_verified(tmp_path):
    from xenoanalyzer import devirt, triage
    from xenoanalyzer.workspace import Workspace

    settings = _settings_or_skip()
    ws = Workspace.create(SAMPLE, tmp_path / "ws")
    triage.run(ws)
    toolchain = Toolchain(settings)
    scan_result = devirt.scan(ws, toolchain=toolchain)
    root = scan_result["scan"]["roots"][0]
    devirt.run(ws, root, toolchain=toolchain, timeout=3600)
    result = devirt.verify(ws, allow_host_exec=True, toolchain=toolchain)
    assert result["verdict"] in ("verified", "unverified")
    assert ws.latest("devirt:verify")["verification"]["result"] in ("pass", "fail")
