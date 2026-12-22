from __future__ import annotations

from pathlib import Path

import pytest

from conftest import fake_pe, pe_gnu_marker

from xenoanalyzer import triage
from xenoanalyzer.tools import yara_tool
from xenoanalyzer.workspace import Workspace


def parsed(sections, *, imports=20, entry_in_exec=True, arch="x86-64", fmt="PE", entry="0x1000"):
    return {
        "format": fmt,
        "arch": arch,
        "entry": entry,
        "entry_rva": entry,
        "entry_in_exec": entry_in_exec,
        "sections": sections,
        "imports": {"count": imports, "libraries": [{"name": "kernel32.dll", "count": imports}]},
    }


def section(name, *, entropy=5.0, raw=512, exec_=True, rwx=False, va="0x1000", vsize=None):
    return {
        "name": name,
        "va": va,
        "vsize": raw if vsize is None else vsize,
        "raw_size": raw,
        "raw_offset": 512,
        "entropy": entropy,
        "exec": exec_,
        "rwx": rwx,
    }


def route_of(shape) -> tuple[str, str | None]:
    return triage.choose_route(shape, triage.detect_protectors(shape))


def test_detect_vmp_section():
    shape = parsed([section(".text"), section(".vmp0")])
    candidates = triage.detect_protectors(shape)
    vmp = next(c for c in candidates if c["name"] == "vmp")
    assert vmp["confidence"] == "high"
    assert ".vmp0" in vmp["evidence"][0]
    assert route_of(shape)[0] == "vmp"


def test_detect_themida_section_and_string():
    by_section = triage.detect_protectors(parsed([section(".themida")]))
    assert any(c["name"] == "themida" and c["confidence"] == "high" for c in by_section)
    by_string = triage.detect_protectors(parsed([section(".text")]), ["...Themida detected..."])
    assert any(c["name"] == "themida" for c in by_string)


def test_detect_tvm_and_route():
    shape = parsed([section(".text"), section(".tvm0")])
    candidates = triage.detect_protectors(shape)
    assert any(c["name"] == "tvm" and c["confidence"] == "high" for c in candidates)
    assert route_of(shape)[0] == "tvm"


def test_detect_upx_is_unsupported():
    shape = parsed([section("UPX0", exec_=False), section("UPX1", entropy=7.9)])
    candidates = triage.detect_protectors(shape)
    assert any(c["name"] == "upx" and c["confidence"] == "high" for c in candidates)
    assert route_of(shape)[0] == "unsupported"


def test_two_high_confidence_protectors_need_human():
    shape = parsed([section(".vmp0"), section(".themida")])
    route, note = route_of(shape)
    assert route == "needs_human"
    assert "vmp" in note and "themida" in note


def test_generic_packer_when_text_is_empty_and_entry_outside():
    shape = parsed(
        [
            section(".text", raw=0, vsize=0x2d7920),
            section(".packed", entropy=7.5, va="0x300000", vsize=0x10000),
        ],
        entry="0x300000",
    )
    candidates = triage.detect_protectors(shape)
    assert any(c["name"] == "generic-packer" and c["confidence"] == "high" for c in candidates)
    route, note = triage.choose_route(shape, candidates)
    assert route == "unsupported"
    assert "--tool vmp" in note


def test_empty_text_with_entry_inside_is_not_generic_packer():
    shape = parsed([section(".text", raw=0, vsize=0x1000)], entry="0x1000")
    candidates = triage.detect_protectors(shape)
    assert not any(c["name"] == "generic-packer" for c in candidates)


def test_entropy_and_iat_heuristics():
    shape = parsed([section(".text", entropy=7.6)], imports=0)
    candidates = {c["name"]: c["confidence"] for c in triage.detect_protectors(shape)}
    assert candidates["unknown-packer"] == "medium"
    assert candidates["iat-obfuscation"] == "medium"


def test_unknown_packer_routes_to_unsupported():
    shape = parsed([section(".text", entropy=7.6)], imports=0)
    route, note = route_of(shape)
    assert route == "unsupported"
    assert "unknown-packer" in note


def test_rwx_section_is_evidence_only():
    shape = parsed([section(".text"), section(".data", exec_=True, rwx=True)])
    candidates = {c["name"] for c in triage.detect_protectors(shape)}
    assert "rwx-section" in candidates
    assert route_of(shape)[0] == "native-x64"


def test_pe32_route_uses_mashbox():
    route, note = route_of(parsed([section(".text")], arch="x86"))
    assert route == "native-x86"
    assert note is None


def test_arm64_route_goes_native_arm64():
    route, note = route_of(parsed([section(".text")], arch="aarch64"))
    assert route == "native-arm64"
    assert note is None


def test_macho_header_parses_and_routes_arm64(tmp_path):
    blob = tmp_path / "mini.macho"
    blob.write_bytes(
        bytes.fromhex("cffaedfe0c000001000000000200000000000000000000000000000000000000")
    )
    result = triage.analyze(blob)
    assert result["format"] == "Mach-O"
    assert result["arch"] == "aarch64"
    assert result["parse_ok"] is True
    assert result["recommended_route"] == "native-arm64"


def test_java_class_is_not_mistaken_for_macho(tmp_path):
    blob = tmp_path / "Example.class"
    blob.write_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x3d" + b"\x00" * 16)
    assert triage.sniff_format(blob) == "unknown"


def test_apk_route():
    route, note = triage.choose_route({"format": "APK", "arch": "arm64"}, [])
    assert route == "apk"
    assert "dex" in note


def test_protector_rules_compile_and_hit_vmp_fixture():
    rules_path = triage.PROTECTOR_RULES
    compiled = yara_tool.compile_file(rules_path)
    assert compiled["ok"], compiled["errors"]
    assert rules_path.read_text(encoding="utf-8").isascii()
    hit = yara_tool.scan_file(compiled["rules"], fake_pe("fake_pe_vmp0.exe"))
    assert hit["ok"]
    assert "XA_Protector_VMP" in yara_tool.matching_names(hit)
    clean = yara_tool.scan_file(compiled["rules"], pe_gnu_marker())
    assert "XA_Protector_VMP" not in yara_tool.matching_names(clean)


def test_protector_rules_require_a_parsed_pe(tmp_path):
    rules = triage.PROTECTOR_RULES
    compiled = yara_tool.compile_file(rules)
    blob = tmp_path / "not-a-pe.bin"
    blob.write_bytes(b"MZ" + b"\0" * 64 + b".vmp0" + b".tvm0")

    scan = yara_tool.scan_bytes(compiled["rules"], blob.read_bytes())

    assert scan["ok"]
    assert yara_tool.matching_names(scan) == []


def test_stripped_vmp_rule_on_real_sample():
    sample = Path(__file__).resolve().parents[1] / "tests" / "bin" / "YY83Fq1.exe"
    if not sample.is_file():
        pytest.skip("NOT_RUN (no tests/bin/YY83Fq1.exe)")

    compiled = yara_tool.compile_file(triage.PROTECTOR_RULES)
    scan = yara_tool.scan_file(compiled["rules"], sample)
    assert scan["ok"]
    assert "XA_Protector_VMP_Stripped" in yara_tool.matching_names(scan)

    result = triage.analyze(sample)
    assert any(c["name"] == "vmp" and c["confidence"] == "medium" for c in result["candidates"])
    assert result["recommended_route"] == "unsupported"


def test_tvm_marker_rule(tmp_path):
    compiled = yara_tool.compile_file(triage.PROTECTOR_RULES)
    data = pe_gnu_marker().read_bytes()
    data += b"!mdb=" + b"A" * 16 + b"!seed="
    blob = tmp_path / "tvm-marker.exe"
    blob.write_bytes(data)

    scan = yara_tool.scan_bytes(compiled["rules"], data)

    assert scan["ok"]
    names = yara_tool.matching_names(scan)
    assert "XA_Protector_TVM_Marker" in names
    assert "XA_Protector_TVM" not in names


def test_analyze_pe_fixture():
    result = triage.analyze(pe_gnu_marker())
    assert result["format"] == "PE"
    assert result["arch"] == "x86-64"
    assert result["bits"] == 64
    assert result["parse_ok"] is True
    assert result["entry_in_exec"] is True
    assert len(result["sections"]) == 8
    assert result["recommended_route"] == "native-x64"
    assert result["overlay_size"] >= len(b"XA_UNIQUE_MARKER_7f3c9a1e")


def test_analyze_detects_vmp_fixture():
    result = triage.analyze(fake_pe("fake_pe_vmp0.exe"))
    assert result["recommended_route"] == "vmp"
    assert any(c["name"] == "vmp" and c["confidence"] == "high" for c in result["candidates"])
    assert any(m["identifier"] == "XA_Protector_VMP" for m in result["yara"]["matches"])


def test_analyze_detects_tvm_fixture():
    result = triage.analyze(fake_pe("fake_pe_tvm0.exe"))
    assert result["recommended_route"] == "tvm"


def test_analyze_unknown_binary(tmp_path):
    blob = tmp_path / "blob.bin"
    blob.write_bytes(b"\x00\x01\x02 not a real binary")
    result = triage.analyze(blob)
    assert result["format"] == "unknown"
    assert result["parse_ok"] is False
    assert result["recommended_route"] == "unknown"


def test_triage_run_records_stage(tmp_path):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    result = triage.run(ws)
    assert result["format"] == "PE"
    record = ws.latest("triage")
    assert record["status"] == "ok"
    assert record["verification"]["gate"] == "triage.parse"
    assert record["verification"]["result"] == "pass"
    assert record["data"]["recommended_route"] == "native-x64"
    assert (ws.root / "artifacts" / "triage.json").is_file()
    assert ws.manifest["sample"]["format"] == "PE"
    assert ws.manifest["next"][0]["stage"] == "decompile:open"
