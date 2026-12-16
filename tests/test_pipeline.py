"""Pipeline orchestration over a real fixture workspace."""

from __future__ import annotations

from shutil import copy2

from conftest import pe_gnu_marker

from xenoanalyzer import pipeline, report
from xenoanalyzer.errors import XaError
from xenoanalyzer.workspace import Workspace


def test_native_profile_runs_the_chain(tmp_path):
    result = pipeline.run(pe_gnu_marker(), profile="native", ws_root=tmp_path)

    assert result["exit_code"] == 0, result
    assert result["stopped_at"] is None
    assert result["stages_run"] == [
        "triage",
        "decompile:open",
        "strings",
        "yara:suggest",
        "yara:compile",
        "yara:validate",
        "report",
    ]

    ws = Workspace.open(result["ws"])
    assert ws.latest("report")["verification"]["result"] == "pass"
    assert ws.latest("yara:validate")["verification"]["result"] == "pass"
    text = ws.artifact_path(report.REPORT_REL).read_text(encoding="utf-8")
    assert "E-001" in text
    assert "protection" in text.lower()


def test_auto_profile_follows_the_route(tmp_path):
    result = pipeline.run(pe_gnu_marker(), profile="auto", ws_root=tmp_path)

    assert result["exit_code"] == 0, result
    assert result["stopped_at"] is None
    assert "decompile:open" in result["stages_run"]
    assert "yara:validate" in result["stages_run"]
    ws = Workspace.open(result["ws"])
    assert ws.latest("report") is not None


def test_rerun_keeps_a_verified_dump_active(tmp_path, monkeypatch):
    ws = Workspace.create(pe_gnu_marker(), tmp_path)
    dump = ws.root / "active" / "dump.exe"
    dump.parent.mkdir(parents=True, exist_ok=True)
    copy2(ws.sample_path(), dump)
    ws.set_active_sample("active/dump.exe")
    ws.record_stage(
        {
            "id": "unpack:vmp",
            "status": "ok",
            "summary": "fake dump",
            "verification": {"gate": "unpack.dump", "result": "pass", "detail": "test"},
        }
    )
    monkeypatch.setattr(pipeline, "_run_auto", lambda ctx, stages_run: None)

    pipeline.run(pe_gnu_marker(), profile="auto", ws_root=tmp_path)

    # resetting to the packed original would leave the stage history saying the unpack
    # succeeded while the active sample is the stub again
    assert Workspace.open(ws.root).manifest["active_sample"] == "active/dump.exe"


def test_auto_rerun_rebuilds_the_stale_report(tmp_path):
    first = pipeline.run(pe_gnu_marker(), profile="native", ws_root=tmp_path)
    ws = Workspace.open(first["ws"])
    before = sum(1 for stage in ws.manifest["stages"] if stage["id"] == report.STAGE_REPORT)

    # the second run only re-records triage; the report must not stay frozen
    result = pipeline.run(pe_gnu_marker(), profile="auto", ws_root=tmp_path)

    assert "report" in result["stages_run"]
    ws = Workspace.open(result["ws"])
    after = sum(1 for stage in ws.manifest["stages"] if stage["id"] == report.STAGE_REPORT)
    assert after == before + 1
    assert ws.latest(report.STAGE_REPORT)["verification"]["result"] == "pass"


def test_profile_applies_allows_an_unknown_packer_family():
    generic = {
        "recommended_route": "unsupported",
        "candidates": [{"name": "generic-packer", "confidence": "high"}],
    }
    assert pipeline._profile_applies("vmp", generic) is True
    assert pipeline._profile_applies("themida", generic) is True
    assert pipeline._profile_applies("apk", generic) is False

    upx = {"recommended_route": "unsupported", "candidates": [{"name": "upx", "confidence": "high"}]}
    assert pipeline._profile_applies("vmp", upx) is False

    native = {"recommended_route": "native-x64", "candidates": []}
    assert pipeline._profile_applies("vmp", native) is False
    assert pipeline._profile_applies("native", native) is True


def test_stage_failing_before_recording_is_marked_and_fails(tmp_path, monkeypatch):
    original = pipeline._execute

    def boom(ctx, stage):
        if stage == "strings":
            raise XaError("boom before record", code="test.boom")
        return original(ctx, stage)

    monkeypatch.setattr(pipeline, "_execute", boom)
    result = pipeline.run(pe_gnu_marker(), profile="native", ws_root=tmp_path)

    assert result["ok"] is False
    assert result["exit_code"] == 1
    assert result["stopped_at"] == "strings"
    ws = Workspace.open(result["ws"])
    record = ws.latest("strings")
    assert record["status"] == "failed"
    assert record["verification"] == {
        "gate": "pipeline.stage",
        "result": "fail",
        "detail": "test.boom: boom before record",
    }
    assert record["error"] == {"message": "boom before record", "code": "test.boom"}


def test_wrong_profile_stops_without_failing(tmp_path):
    result = pipeline.run(pe_gnu_marker(), profile="vmp", ws_root=tmp_path)

    assert result["stopped_at"] == "wrong_profile"
    assert result["exit_code"] == 0
    assert "unpack:vmp" not in result["stages_run"]
    ws = Workspace.open(result["ws"])
    assert ws.latest(report.STAGE_REPORT) is not None
