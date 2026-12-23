"""Report rendering, evidence hashes, and honest NOT_RUN wording."""

from __future__ import annotations

import json

from xenoanalyzer import report
from conftest import pe_gnu_marker
from xenoanalyzer.workspace import Workspace


def _ws(tmp_path, sample):
    return Workspace.create(sample, tmp_path / "ws")


def _record(ws: Workspace, stage_id: str, artifact: str, result: str, payload: str = '{"ok": true}') -> dict:
    target = ws.artifact_path(artifact)
    target.write_text(payload, encoding="utf-8")
    return ws.record_stage(
        {
            "id": stage_id,
            "status": "ok" if result == "pass" else "partial",
            "tool": "test",
            "argv": ["test", stage_id],
            "summary": f"{stage_id} recorded",
            "artifacts": [artifact],
            "verification": {"gate": f"test.{stage_id}", "result": result, "detail": "test detail"},
        }
    )


def test_report_cites_evidence_and_marks_untried_stages(tmp_path):
    ws = _ws(tmp_path, pe_gnu_marker())
    _record(ws, "unpack:vmp", "artifacts/note.json", "pass")

    built = report.build(ws)

    assert built["ok"] is True, built["problems"]
    text = ws.artifact_path(report.REPORT_REL).read_text(encoding="utf-8")
    assert "# XenoAnalyzer report: pe-gnu-marker.exe" in text
    assert "| E-001 | unpack:vmp | `artifacts/note.json` |" in text
    assert "- vmp-unpack: ok (verification: pass)" in text
    assert ws.manifest["sample"]["sha256"][:16] in text
    assert "NOT_RUN (not attempted)" in text
    assert "verification: pass" in text

    stage = ws.latest("report")
    assert stage is not None
    assert stage["status"] == "ok"
    assert stage["verification"]["result"] == "pass"


def test_report_lists_the_application_surface(tmp_path):
    ws = _ws(tmp_path, pe_gnu_marker())
    strings = {
        "entries": [
            {"text": ".text"},
            {"text": "AutoHelp Client/1.0"},
            {"text": "Content-Type: application/json"},
            {"text": "/version"},
            {"text": "/WoHaha"},
            {"text": "\\Interface\\AddOns"},
            {"text": "WoW.exe"},
            {"text": "CardKey"},
            {"text": "OpenProcess"},
            {"text": "WinHttpOpen"},
            {"text": "SetWindowsHookExW"},
            {"text": "DeviceIoControl"},
        ]
    }
    _record(ws, "strings", "artifacts/strings.json", "pass", payload=json.dumps(strings))

    report.build(ws)

    text = ws.artifact_path(report.REPORT_REL).read_text(encoding="utf-8")
    summary = text.split("## 0. Analysis summary")[1].split("## 1. Protection diagnosis")[0]
    assert "- string surface (supplement to the import table" in summary
    assert "`Content-Type: application/json`" in summary
    assert "`/version`" in summary
    assert "`/WoHaha`" in summary
    assert "`\\Interface\\AddOns`" in summary
    assert "`WoW.exe`" in summary
    assert "`CardKey`" in summary
    # import names are the API surface, not just file paths
    assert "`OpenProcess`" in summary
    assert "`WinHttpOpen`" in summary
    assert "`SetWindowsHookExW`" in summary
    # a name outside every curated family must still be listed
    assert "other api-like names" in summary
    assert "`DeviceIoControl`" in summary
    assert "`.text`" not in summary
    # the packer/format noise must not crowd out the app strings
    assert "`AutoHelp Client/1.0`" in summary


def test_report_fails_when_an_artifact_changes(tmp_path):
    ws = _ws(tmp_path, pe_gnu_marker())
    _record(ws, "strings", "artifacts/note.json", "pass")
    before = json.loads(ws.artifact_path("manifest.json").read_text(encoding="utf-8"))
    assert before["stages"][0]["artifacts"][0]["sha256"]

    ws.artifact_path("artifacts/note.json").write_text('{"ok": false}', encoding="utf-8")
    built = report.build(ws)

    assert built["ok"] is False
    assert any("hash mismatch artifacts/note.json (stage strings)" in problem for problem in built["problems"])
    stage = ws.latest("report")
    assert stage["status"] == "failed"
    assert stage["verification"]["result"] == "fail"
    assert stage["error"]["code"] == "report.evidence"


def test_superseded_attempts_are_not_evidence(tmp_path):
    ws = _ws(tmp_path, pe_gnu_marker())
    _record(ws, "strings", "artifacts/note.json", "pass")
    _record(ws, "strings", "artifacts/note.json", "pass", payload='{"ok": false}')

    built = report.build(ws)

    assert built["ok"] is True, built["problems"]
    text = ws.artifact_path(report.REPORT_REL).read_text(encoding="utf-8")
    assert text.count("`artifacts/note.json`") == 1


def test_last_writer_of_a_path_is_the_evidence(tmp_path):
    ws = _ws(tmp_path, pe_gnu_marker())
    _record(ws, "strings", "artifacts/note.json", "pass")
    _record(ws, "triage:dump", "artifacts/note.json", "pass", payload='{"ok": false}')

    built = report.build(ws)

    assert built["ok"] is True, built["problems"]
    text = ws.artifact_path(report.REPORT_REL).read_text(encoding="utf-8")
    assert text.count("`artifacts/note.json`") == 1


def test_report_can_be_rerendered(tmp_path):
    ws = _ws(tmp_path, pe_gnu_marker())
    _record(ws, "strings", "artifacts/note.json", "pass")

    first = report.build(ws)
    second = report.build(ws)

    assert first["ok"] is True, first["problems"]
    assert second["ok"] is True, second["problems"]
    text = ws.artifact_path(report.REPORT_REL).read_text(encoding="utf-8")
    assert "reports/report.md" not in text.split("## 10. Evidence")[1]


def test_report_points_at_the_traced_oep(tmp_path):
    ws = _ws(tmp_path, pe_gnu_marker())
    _record(ws, "decompile:open", "artifacts/decompile/session.json", "pass")
    ws.artifact_path("artifacts/decompile/session.json").write_text('{"ok": true}', encoding="utf-8")
    ws.artifact_path("artifacts/unpack/vmp/summary.json").write_text(
        '{"oep": "0x140312eb8"}', encoding="utf-8"
    )

    built = report.build(ws)

    assert built["ok"] is True, built["problems"]
    text = ws.artifact_path(report.REPORT_REL).read_text(encoding="utf-8")
    assert "analysis start: OEP `0x140312eb8`" in text


def test_missing_artifact_is_reported(tmp_path):
    ws = _ws(tmp_path, pe_gnu_marker())
    _record(ws, "strings", "artifacts/note.json", "pass")
    ws.artifact_path("artifacts/note.json").unlink()

    built = report.build(ws)

    assert built["ok"] is False
    assert any("missing artifacts/note.json" in problem for problem in built["problems"])


def test_report_documents_how_the_pipeline_works(tmp_path):
    ws = _ws(tmp_path, pe_gnu_marker())

    report.build(ws)

    text = ws.artifact_path(report.REPORT_REL).read_text(encoding="utf-8")
    assert "## 5. Capabilities & security checks" in text
    assert "## 10. Evidence" in text
    assert "## 12. How this analysis is produced" in text
    assert text.index("## 12. How this analysis is produced") > text.index("## 1. Protection diagnosis")
    section = text.split("## 12. How this analysis is produced")[1]
    for anchor in ("manifest.json", "verification.result", "GateError", "src/xenoanalyzer/tools/", "verify_evidence", "core 1.0"):
        assert anchor in section
    assert "not a pass" in section


def test_custom_report_section_renders_in_order(tmp_path):
    from xenoanalyzer.registry import Registry, ReportSectionSpec, ToolflowPlugin

    ws = _ws(tmp_path, pe_gnu_marker())
    registry = Registry.load(include_entry_points=False, include_toml=False)
    registry.register(
        ToolflowPlugin(
            name="custom-section-test",
            version="1.0",
            report_sections=(
                ReportSectionSpec(
                    id="custom",
                    order=35,
                    title="Custom probe section",
                    render=lambda ws, stages, reg: ["- custom probe line", ""],
                ),
            ),
        )
    )

    text = report.render(ws, registry=registry)

    assert "## 4. Custom probe section" in text
    assert "- custom probe line" in text
    assert text.index("## 3. Devirtualization (TVM)") < text.index("## 4. Custom probe section")
    assert text.index("## 4. Custom probe section") < text.index("## 5. Native decompilation")
    assert "## 11. Evidence" in text
    assert "## 13. How this analysis is produced" in text


def test_report_opens_with_sample_findings(tmp_path):
    ws = _ws(tmp_path, pe_gnu_marker())
    triage = {
        "format": "PE",
        "arch": "x86-64",
        "entry": "0x0000000140001050",
        "entry_in_exec": True,
        "imports": {
            "count": 3,
            "libraries": [{"name": "WINHTTP.dll", "count": 3}],
            "entries": [
                {"module": "WINHTTP.dll", "name": "WinHttpOpen"},
                {"module": "WINHTTP.dll", "name": "WinHttpSendRequest"},
                {"module": "KERNEL32.dll", "name": "OpenProcess"},
            ],
        },
        "sections": [{"name": ".text"}],
        "recommended_route": "native-x64",
        "candidates": [{"name": "iat-obfuscation", "confidence": "medium", "evidence": ["no imports"]}],
    }
    strings = {
        "entries": [
            {"text": ".text"},
            {"text": "This program cannot be run in DOS mode."},
            {"text": "exported_mul"},
        ]
    }
    inventory = {
        "entry": "0x0000000140001050",
        "total": 2,
        "functions": [
            {"address": "0x140001050", "name": "entry", "size": 42},
            {"address": "0x140001080", "name": "exported_mul", "size": 16},
        ],
        "decompiled": [
            {
                "address": "0x140001050",
                "name": "entry",
                "size": 42,
                "state": "ok",
                "truncated": False,
                "text": "int entry(void) { return 42; }",
            }
        ],
    }
    _record(ws, "triage", "artifacts/triage.json", "pass", payload=json.dumps(triage))
    _record(ws, "strings", "artifacts/strings.json", "pass", payload=json.dumps(strings))
    _record(
        ws,
        "decompile:open",
        "artifacts/decompile/inventory.json",
        "pass",
        payload=json.dumps(inventory),
    )

    built = report.build(ws)

    assert built["ok"] is True, built["problems"]
    text = ws.artifact_path(report.REPORT_REL).read_text(encoding="utf-8")
    assert text.index("## 0. Analysis summary") < text.index("## 1. Protection diagnosis")
    summary = text.split("## 0. Analysis summary")[1].split("## 1. Protection diagnosis")[0]
    assert "2 function(s)" in summary
    assert "exported_mul" in summary
    assert "no imports" in summary
    assert "- decompiled order: PE entry `0x0000000140001050` first" in summary
    assert "- imports by module (`artifacts/triage.json`" in summary
    assert "- WINHTTP.dll (2): `WinHttpOpen`, `WinHttpSendRequest`" in summary
    assert "- KERNEL32.dll (1): `OpenProcess`" in summary
    notable = next(line for line in summary.splitlines() if line.startswith("- notable strings:"))
    assert "exported_mul" in notable
    assert "`.text`" not in notable
    assert "DOS mode" not in notable
    assert "| `0x140001050` | entry | 42 |" in text
    assert "```c" in text and "int entry(void) { return 42; }" in text


def test_report_includes_security_assessment(tmp_path):
    ws = _ws(tmp_path, pe_gnu_marker())
    triage = {
        "format": "PE",
        "arch": "x86-64",
        "bits": 64,
        "entry": "0x0000000140001000",
        "image_base": "0x0000000140000000",
        "entry_in_exec": True,
        "is_dll": False,
        "export_count": 2,
        "has_tls": True,
        "tls_callbacks": 1,
        "has_resources": True,
        "overlay_size": 128,
        "imports": {
            "count": 3,
            "libraries": [{"name": "WINHTTP.dll", "count": 1}, {"name": "KERNEL32.dll", "count": 2}],
            "entries": [
                {"module": "WINHTTP.dll", "name": "WinHttpOpen"},
                {"module": "KERNEL32.dll", "name": "VirtualProtectEx"},
                {"module": "KERNEL32.dll", "name": "CreateFileW"},
            ],
        },
        "sections": [
            {
                "name": ".text",
                "va": "0x1000",
                "vsize": 512,
                "raw_size": 512,
                "entropy": 1.2,
                "exec": True,
                "rwx": False,
            },
            {
                "name": ".vmp0",
                "va": "0x2000",
                "vsize": 512,
                "raw_size": 512,
                "entropy": 7.8,
                "exec": True,
                "rwx": True,
            },
        ],
        "recommended_route": "native-x64",
        "candidates": [{"name": "unknown-packer", "confidence": "medium", "evidence": ["high entropy"]}],
    }
    strings = {
        "total": 4,
        "ascii": 3,
        "utf16": 1,
        "truncated": False,
        "dropped": 0,
        "entries": [
            {"offset": 10, "text": "https://example.test/api", "encoding": "ascii", "occurrences": 1},
            {"offset": 20, "text": "HKEY_CURRENT_USER\\Software\\Run", "encoding": "utf16", "occurrences": 1},
            {"offset": 30, "text": "VirtualProtectEx", "encoding": "ascii", "occurrences": 1},
            {"offset": 40, "text": ".text", "encoding": "ascii", "occurrences": 1},
        ],
    }
    capa = {
        "features_count": 7,
        "attacks": [{"technique": "T1055", "tactic": "Defense Evasion"}],
        "mbc": [{"objective": "Process Injection"}],
        "capability_namespaces": {"memory": 2, "file": 1},
        "security_checks": [
            {"name": "ASLR", "status": "Fail"},
            {"name": "DEP", "status": "Pass"},
        ],
        "properties": {},
    }
    inventory = {
        "entry": "0x0000000140001000",
        "oep": None,
        "priorities": ["0x0000000140001000"],
        "total": 1,
        "functions": [{"address": "0x140001000", "name": "entry", "size": 32}],
        "decompiled": [
            {
                "address": "0x140001000",
                "name": "entry",
                "size": 32,
                "state": "ok",
                "truncated": False,
                "text": "void entry(void) { VirtualProtectEx(0, 0, 0, 0, 0); }",
            }
        ],
        "unresolved": [],
        "thunks": [],
    }
    emu = {
        "run_id": "run-test",
        "stop_reason": "exit",
        "steps": 3,
        "return_value": "0x0",
        "engine": "xa-emu",
        "non_deterministic": False,
        "inferred_imports": [],
    }
    _record(ws, "triage", "artifacts/triage.json", "pass", payload=json.dumps(triage))
    _record(ws, "strings", "artifacts/strings.json", "pass", payload=json.dumps(strings))
    _record(ws, "capabilities", "artifacts/capabilities/capa.json", "pass", payload=json.dumps(capa))
    _record(ws, "decompile:open", "artifacts/decompile/inventory.json", "pass", payload=json.dumps(inventory))
    _record(
        ws,
        "emu:run",
        "artifacts/emu/run-test/result.json",
        "pass",
        payload=json.dumps({"result": {"engine": "xa-emu", "stop_reason": "exit", "steps": 3}}),
    )
    ws.manifest["stages"][-1]["data"] = emu
    from xenoanalyzer.util import write_json_atomic

    write_json_atomic(ws.root / "manifest.json", ws.manifest)
    built = report.build(ws)
    assert built["ok"] is True, built["problems"]
    text = ws.artifact_path(report.REPORT_REL).read_text(encoding="utf-8")
    assert "## 9. Reverse engineering & security assessment" in text
    section = text.split("## 9. Reverse engineering & security assessment")[1].split("## 10. Evidence")[0]
    assert "### Assessment summary" in section
    assert "network and HTTP" in section
    assert "process and memory manipulation" in section
    assert "high-entropy" in section and "RWX" in section
    assert "URLs" in section and "https://example.test/api" in section
    assert "registry paths" in section and "HKEY_CURRENT_USER" in section
    assert "T1055" in section and "Process Injection" in section
    assert "mitigation checks: 2 reported (1 pass, 1 fail)" in section
    assert "Functions with matched security-relevant APIs" in section
    assert "VirtualProtectEx" in section
    assert "run-test" in section and "stop_reason=exit" in section
    assert "### Recommended next steps" in section
