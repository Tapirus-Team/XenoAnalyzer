"""Pipeline orchestration over a real fixture workspace."""

from __future__ import annotations

from shutil import copy2

from conftest import pe_gnu_marker

from xenoanalyzer import pipeline, report
from xenoanalyzer.errors import XaError
from xenoanalyzer.registry import Registry
from xenoanalyzer.runtime import WorkflowRuntime
from xenoanalyzer.workspace import Workspace


def test_native_profile_runs_the_chain(tmp_path):
    result = pipeline.run(pe_gnu_marker(), profile="native", ws_root=tmp_path)

    assert result["exit_code"] == 0, result
    assert result["stopped_at"] is None
    assert result["stages_run"] == [
        "triage",
        "decompile:open",
        "strings",
        "capabilities",
        "yara:suggest",
        "yara:compile",
        "yara:validate",
        "report",
    ]

    ws = Workspace.open(result["ws"])
    assert ws.latest("report")["verification"]["result"] == "pass"
    assert ws.latest("yara:validate")["verification"]["result"] == "pass"
    capabilities = ws.latest("capabilities")
    if capabilities["status"] == "not_run":
        assert capabilities["verification"]["gate"] == "capa.unavailable"
        assert capabilities["verification"]["result"] == "not_run"
    else:
        assert capabilities["status"] == "ok"
        assert capabilities["verification"]["gate"] == "capa.analyze"
        assert capabilities["verification"]["result"] == "pass"
    text = ws.artifact_path(report.REPORT_REL).read_text(encoding="utf-8")
    assert "E-001" in text
    assert "protection" in text.lower()
    assert "Capabilities & security checks" in text


def test_auto_profile_follows_the_route(tmp_path):
    result = pipeline.run(pe_gnu_marker(), profile="auto", ws_root=tmp_path)

    assert result["exit_code"] == 0, result
    assert result["stopped_at"] is None
    assert "decompile:open" in result["stages_run"]
    assert "capabilities" in result["stages_run"]
    assert "yara:validate" in result["stages_run"]
    ws = Workspace.open(result["ws"])
    assert ws.latest("report") is not None


def test_pipeline_closes_its_own_runtime(tmp_path, monkeypatch):
    import xenoanalyzer.pipeline as pipeline_mod

    closed = []

    class RecordingRuntime(pipeline_mod.WorkflowRuntime):
        def close(self):
            closed.append(True)
            super().close()

    monkeypatch.setattr(pipeline_mod, "WorkflowRuntime", RecordingRuntime)
    result = pipeline.run(pe_gnu_marker(), profile="native", ws_root=tmp_path)
    assert result["exit_code"] == 0, result
    assert closed == [True]


def test_rerun_keeps_a_verified_dump_active(tmp_path):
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


def test_profile_rules_allow_an_unknown_packer_family():
    registry = Registry.load(include_entry_points=False, include_toml=False)
    vmp_rules = [rule for rule in registry.routes() if rule.profile == "vmp"]
    themida_rules = [rule for rule in registry.routes() if rule.profile == "themida"]
    assert vmp_rules and themida_rules

    generic = {
        "recommended_route": "unsupported",
        "candidates": [{"name": "generic-packer", "confidence": "high"}],
    }
    assert vmp_rules[0].profile_applies(generic) is True
    assert themida_rules[0].profile_applies(generic) is True

    upx = {"recommended_route": "unsupported", "candidates": [{"name": "upx", "confidence": "high"}]}
    assert vmp_rules[0].profile_applies(upx) is False

    native = {"recommended_route": "native-x64", "candidates": []}
    assert vmp_rules[0].profile_applies(native) is False


def test_pipeline_records_capabilities_ok_when_available(tmp_path, monkeypatch):
    from xenoanalyzer.config import Settings
    from xenoanalyzer.flows import capa as capa_flow
    from xenoanalyzer.runtime import WorkflowRuntime
    from xenoanalyzer.toolchain import Toolchain
    from xenoanalyzer.tools import capa as capa_tool
    from xenoanalyzer.util import ToolRun, write_json

    monkeypatch.setattr(capa_flow, "_capa_feature", lambda tc: True)

    def fake_run(exe, sample, rules_dir, out_json, **kwargs):
        write_json(
            out_json,
            {
                "properties": {"pdb_filename": "marker.pdb", "pdb_guid": "G1"},
                "attacks": [{"technique": "T1055"}],
                "security_checks": [{"name": "executable_tls"}],
                "features_count": 1,
            },
        )
        return ToolRun(argv=["capa_cli"], cwd=".", exit_code=0)

    monkeypatch.setattr(capa_tool, "run", fake_run)
    settings = Settings.load()
    registry = Registry.load(settings, include_entry_points=False, include_toml=False)
    toolchain = Toolchain(settings, registry=registry)
    toolchain.probe()
    runtime = WorkflowRuntime(settings, registry=registry, toolchain=toolchain)
    result = pipeline.run(
        pe_gnu_marker(), profile="native", ws_root=tmp_path, runtime=runtime
    )
    assert result["exit_code"] == 0
    ws = Workspace.open(result["ws"])
    record = ws.latest("capabilities")
    assert record["status"] == "ok"
    assert record["verification"]["result"] == "pass"
    assert record["data"]["capabilities"] == 1
    assert ws.latest("report")["verification"]["result"] == "pass"


def test_stage_failing_before_recording_is_marked_and_fails(tmp_path, monkeypatch):
    original = WorkflowRuntime.run_stage

    def boom(self, ws, stage_id, params=None, **kwargs):
        if stage_id == "strings":
            raise XaError("boom before record", code="test.boom")
        return original(self, ws, stage_id, params, **kwargs)

    monkeypatch.setattr(WorkflowRuntime, "run_stage", boom)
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
