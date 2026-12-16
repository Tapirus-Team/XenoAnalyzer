from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from conftest import FakeToolchain, fake_pe, pe_gnu_marker

from xenoanalyzer import unpack
from xenoanalyzer.errors import GateError, XaError
from xenoanalyzer.tools import unthemidator as themida_tool
from xenoanalyzer.tools import vmpunpack
from xenoanalyzer.util import ToolRun, write_json
from xenoanalyzer.workspace import Workspace


# -- adapters ------------------------------------------------------------
def test_vmp_summarize_counts_modules_and_ordinals():
    metadata = {
        "image_base": "0x140000000",
        "imports": {
            "kernel32.dll": [
                {"symbol": "CreateFileW", "iat_rva": "0x1000", "iat_va": "0x140001000", "runtime_address": "0x0"},
                {"symbol": 12, "iat_rva": "0x1008", "iat_va": "0x140001008", "runtime_address": "0x0"},
            ],
            "user32.dll": [{"symbol": "MessageBoxA", "iat_rva": "0x2000", "iat_va": "0x140002000", "runtime_address": "0x0"}],
        },
    }
    summary = vmpunpack.summarize(metadata)
    assert summary["modules"] == 2
    assert summary["entries"] == 3
    assert summary["named_entries"] == 2
    assert summary["ordinal_entries"] == 1
    assert summary["by_module"] == {"kernel32.dll": 2, "user32.dll": 1}


def test_vmp_metadata_path_matches_tool_convention(tmp_path):
    out = tmp_path / "x_unpacked.exe"
    assert vmpunpack.metadata_path(out) == tmp_path / "x_unpacked.exe.imports.json"


def test_vmp_read_metadata_reports_missing(tmp_path):
    result = vmpunpack.read_metadata(tmp_path / "nope.exe")
    assert result["ok"] is False
    assert "not written" in result["error"]


def test_vmp_build_args():
    argv = vmpunpack.build_args("vmp-unpack.exe", "in.exe", "out.exe", is32=True, trace=True)
    assert argv == ["vmp-unpack.exe", "in.exe", "out.exe", "--32bit", "--verbose"]


def test_themida_parse_version():
    stdout = "[unthemidator] PE built in 10 ms\n[unthemidator] Detected Themida version: 3.2.6.0\n"
    assert themida_tool.parse_version(stdout) == "3.2.6.0"
    assert themida_tool.parse_version("nothing here") is None


def test_themida_build_args():
    argv = themida_tool.build_args(
        "unthemidator.exe",
        "in.exe",
        "out.exe",
        "imports.json",
        "vms.json",
        license_file="lic.xml",
        vm_depth=2,
        no_loader=True,
    )
    assert argv[:3] == ["unthemidator.exe", "in.exe", "--out-file"]
    assert "--license-file" in argv and "lic.xml" in argv
    assert argv[-3:] == ["--vm-depth", "2", "--no-loader"]


def test_themida_read_json_array_validates_shape(tmp_path):
    good = tmp_path / "vms.json"
    good.write_text("[]", encoding="utf-8")
    assert themida_tool.read_json_array(good, "vms.json")["ok"] is True
    bad = tmp_path / "bad.json"
    bad.write_text('{"not": "a list"}', encoding="utf-8")
    result = themida_tool.read_json_array(bad, "vms.json")
    assert result["ok"] is False
    assert "not a JSON array" in result["error"]


def test_themida_summaries():
    imports = [
        {"module": "kernel32.dll", "is_ordinal": False},
        {"module": "kernel32.dll", "is_ordinal": True},
        {"module": "user32.dll", "is_ordinal": False},
    ]
    summary = themida_tool.summarize_imports(imports)
    assert summary == {"count": 3, "modules": 2, "ordinals": 1, "named": 2}
    vms = [
        {"is_packed": True, "engine_version": "3.2.6"},
        {"is_packed": False, "engine_version": "3.2.6"},
    ]
    assert themida_tool.summarize_vms(vms) == {
        "count": 2,
        "packed": 1,
        "unpacked": 1,
        "versions": {"3.2.6": 2},
    }


# -- dispatch gates ------------------------------------------------------
def test_auto_picks_vmp_from_route():
    tc = FakeToolchain()
    assert unpack.resolve_tool({"format": "PE", "recommended_route": "vmp"}, "auto", tc) == "vmp"


def test_auto_requires_human_for_ambiguous_route():
    with pytest.raises(GateError) as exc:
        unpack.resolve_tool(
            {"format": "PE", "recommended_route": "needs_human", "route_note": "vmp vs themida"},
            "auto",
            FakeToolchain(),
        )
    assert exc.value.code == "unpack.ambiguous"
    assert exc.value.result == "not_run"


@pytest.mark.parametrize(
    ("route", "code"),
    [
        ("tvm", "unpack.wrong_route"),
        ("native-x64", "unpack.not_needed"),
        ("unsupported", "unpack.unsupported"),
        ("unknown", "unpack.unsupported"),
    ],
)
def test_auto_rejects_inapplicable_routes(route, code):
    with pytest.raises(GateError) as exc:
        unpack.resolve_tool({"format": "PE", "recommended_route": route}, "auto", FakeToolchain())
    assert exc.value.code == code


def test_unpack_rejects_non_pe():
    with pytest.raises(GateError) as exc:
        unpack.resolve_tool({"format": "ELF", "recommended_route": "vmp"}, "vmp", FakeToolchain())
    assert exc.value.code == "unpack.format"


def test_explicit_tool_still_requires_its_feature():
    tc = FakeToolchain(features={"pe_unpack_vmp": False, "pe_unpack_themida": True})
    with pytest.raises(GateError) as exc:
        unpack.resolve_tool({"format": "PE"}, "vmp", tc)
    assert exc.value.code == "unpack.vmp_unavailable"
    assert exc.value.result == "not_run"


# -- dump verification ---------------------------------------------------
def test_missing_module_is_parsed_from_stderr():
    from xenoanalyzer.tools import vmpunpack

    assert vmpunpack.missing_module("module missing from catalog winspool.drv\n") == "winspool.drv"
    assert vmpunpack.missing_module("loaded sample\n") is None


def test_stage_module_copies_from_a_search_dir(tmp_path):
    from xenoanalyzer.tools import vmpunpack

    source = tmp_path / "src"
    source.mkdir()
    (source / "WINSPOOL.DRV").write_bytes(b"MZ stub")
    staged = tmp_path / "staged"
    staged.mkdir()

    assert vmpunpack.stage_module(staged, "WINSPOOL.DRV", source) == staged / "WINSPOOL.DRV"
    assert (staged / "WINSPOOL.DRV").read_bytes() == b"MZ stub"
    assert vmpunpack.stage_module(staged, "absent.dll", source) is None


def test_trace_entries_reads_the_restored_entry(tmp_path):
    from xenoanalyzer.tools import vmpunpack

    trace = tmp_path / "trace_1700000000000"
    trace.mkdir()
    lines = [
        {"kind": "event", "event": {"kind": "import_stub", "address": 1, "details": {}}},
        {
            "kind": "event",
            "event": {
                "kind": "emulation_reached_unpacked_entry",
                "address": 0x140312EB8,
                "details": {"section": "", "at_pe_entry": False, "observed_write": True},
            },
        },
        "not json",
    ]
    (trace / "events.jsonl").write_text(
        "\n".join(json.dumps(line) if not isinstance(line, str) else line for line in lines),
        encoding="utf-8",
    )

    entries = vmpunpack.trace_entries([trace])

    assert entries == [
        {
            "address": "0x140312eb8",
            "section": "",
            "at_pe_entry": False,
            "observed_write": True,
            "trace": "trace_1700000000000",
        }
    ]


def test_verify_dump_accepts_plain_pe():
    result = unpack.verify_dump(pe_gnu_marker())
    assert result["ok"] is True
    assert result["parse_ok"] is True
    assert result["entry_in_exec"] is True
    assert result["text_entropy"] is not None
    assert result["readable_strings"] > 0
    assert result["reasons"] == []


def test_verify_dump_accepts_any_low_entropy_exec_section(tmp_path, monkeypatch):
    blob = tmp_path / "dump.bin"
    blob.write_bytes(b"\x00" * 4096)
    monkeypatch.setattr(unpack.strings, "extract", lambda *a, **k: {"total": 0, "entries": []})
    parsed = {
        "parse_ok": True,
        "sections": [
            {"name": ".vmp0", "exec": True, "entropy": 7.95, "raw_size": 4096},
            {"name": ".stub", "exec": True, "entropy": 5.0, "raw_size": 16},
        ],
        "imports": {"count": 1},
        "format": "PE",
        "arch": "x86-64",
        "is_dll": False,
        "entry_in_exec": True,
        "entry": "0x1000",
    }
    monkeypatch.setattr(unpack.triage, "analyze", lambda *a, **k: parsed)

    result = unpack.verify_dump(blob)

    assert result["text_entropy"] == 5.0
    assert result["ok"] is True

    parsed["sections"] = [{"name": ".vmp0", "exec": True, "entropy": 7.95, "raw_size": 4096}]
    result = unpack.verify_dump(blob)

    assert result["text_entropy"] == 7.95
    assert result["ok"] is False
    assert "high-entropy" in result["reasons"][0]


def test_verify_dump_rejects_garbage(tmp_path):
    blob = tmp_path / "junk.bin"
    blob.write_bytes(b"\x00\x01\x02\x03" * 100)
    result = unpack.verify_dump(blob)
    assert result["ok"] is False
    assert result["reasons"]


def test_verify_dump_rejects_empty(tmp_path):
    empty = tmp_path / "empty.exe"
    empty.write_bytes(b"")
    result = unpack.verify_dump(empty)
    assert result["ok"] is False
    assert "empty dump" in result["reasons"]


# -- end to end with a faked unpacker ------------------------------------
def _vmp_workspace(tmp_path) -> Workspace:
    from xenoanalyzer import triage

    ws = Workspace.create(fake_pe("fake_pe_vmp0.exe"), tmp_path / "ws")
    parsed = triage.run(ws)
    assert parsed["recommended_route"] == "vmp"
    return ws


def test_unpack_vmp_success_activates_dump(tmp_path, monkeypatch):
    ws = _vmp_workspace(tmp_path)
    dump_source = pe_gnu_marker()

    def fake_run(exe, sample, out, **kwargs):
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(dump_source.read_bytes())
        write_json(
            vmpunpack.metadata_path(out),
            {
                "image_base": "0x140000000",
                "imports": {"kernel32.dll": [{"symbol": "ExitProcess", "iat_rva": "0x1", "iat_va": "0x2", "runtime_address": "0x3"}]},
            },
        )
        return ToolRun(argv=["vmp-unpack", str(sample), str(out)], cwd=str(out.parent), exit_code=0)

    monkeypatch.setattr(vmpunpack, "run", fake_run)
    result = unpack.unpack(ws, "vmp", toolchain=FakeToolchain())
    assert result["ok"] is True
    record = ws.latest("unpack:vmp")
    assert record["status"] == "ok"
    assert record["verification"]["result"] == "pass"
    assert "1 modules/1 entries" in record["summary"]
    active = ws.active_sample_path()
    assert active.parent.name == "active"
    assert ws.latest("triage:dump")["status"] == "ok"
    assert result["dump_triage"]["recommended_route"] == "native-x64"
    assert result["next"][0]["stage"] == "decompile:open"
    summary = json.loads((ws.root / "artifacts/unpack/vmp/summary.json").read_text(encoding="utf-8"))
    assert summary["notes"] == [vmpunpack.NOTE]


def test_unpack_vmp_failure_records_failed_stage(tmp_path, monkeypatch):
    ws = _vmp_workspace(tmp_path)

    def fake_run(exe, sample, out, **kwargs):
        return ToolRun(
            argv=["vmp-unpack", str(sample), str(out)],
            cwd=str(out.parent),
            exit_code=1,
            stderr="unsupported instruction at 0x140001000",
        )

    monkeypatch.setattr(vmpunpack, "run", fake_run)
    result = unpack.unpack(ws, "vmp", toolchain=FakeToolchain())
    assert result["ok"] is False
    record = ws.latest("unpack:vmp")
    assert record["status"] == "failed"
    assert record["verification"]["result"] == "fail"
    assert "unsupported instruction" in record["error"]["stderr_tail"]
    # no active switch, no dump triage
    assert ws.active_rel().startswith("sample/")
    assert ws.latest("triage:dump") is None


def test_unpack_themida_requires_valid_vms_json(tmp_path, monkeypatch):
    from xenoanalyzer import triage

    ws = Workspace.create(fake_pe("fake_pe_vmp0.exe"), tmp_path / "ws")
    triage.run(ws)

    def fake_run(exe, sample, out, imports_file, vms_file, **kwargs):
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(pe_gnu_marker().read_bytes())
        write_json(imports_file, [{"iat_rva": 1, "module": "kernel32.dll", "function": "ExitProcess", "is_ordinal": False, "ordinal": 0}])
        vms_file.write_text('{"broken": true}', encoding="utf-8")
        return ToolRun(
            argv=["unthemidator", str(sample)],
            cwd=str(out.parent),
            exit_code=0,
            stdout="[unthemidator] Detected Themida version: 3.2.6.0\n",
        )

    monkeypatch.setattr(themida_tool, "run", fake_run)
    result = unpack.unpack(ws, "themida", toolchain=FakeToolchain())
    assert result["ok"] is False
    record = ws.latest("unpack:themida")
    assert record["status"] == "failed"
    assert "vms.json" in record["verification"]["detail"]
    assert ws.active_rel().startswith("sample/")


def test_unpack_themida_success_records_vm_entries(tmp_path, monkeypatch):
    from xenoanalyzer import triage

    ws = Workspace.create(fake_pe("fake_pe_vmp0.exe"), tmp_path / "ws")
    triage.run(ws)

    def fake_run(exe, sample, out, imports_file, vms_file, **kwargs):
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(pe_gnu_marker().read_bytes())
        write_json(imports_file, [{"iat_rva": 1, "module": "kernel32.dll", "function": "ExitProcess", "is_ordinal": False, "ordinal": 0}])
        write_json(
            vms_file,
            [
                {"trampoline_address": 4096, "vm_enter_address": 8192, "is_packed": True, "engine_version": "3.2.6"},
            ],
        )
        return ToolRun(
            argv=["unthemidator", str(sample)],
            cwd=str(out.parent),
            exit_code=0,
            stdout="[unthemidator] Detected Themida version: 3.2.6.0\n",
        )

    monkeypatch.setattr(themida_tool, "run", fake_run)
    result = unpack.unpack(ws, "themida", toolchain=FakeToolchain())
    assert result["ok"] is True
    record = ws.latest("unpack:themida")
    assert record["status"] == "ok"
    assert "1 VM entries" in record["summary"]
    assert "3.2.6.0" in record["tool_version"]
    assert ws.active_rel().endswith(".unpacked.exe")


def test_unpack_unknown_tool_name_is_rejected():
    with pytest.raises(XaError):
        unpack.resolve_tool({"format": "PE"}, "upx", FakeToolchain())
