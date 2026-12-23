"""Unicorn backend: PE32 mapping, 32-bit code, engine routing and fallback."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import pe_gnu_marker

from xenoanalyzer import emulate, triage, unicorn_engine
from xenoanalyzer.errors import GateError, XaError
from xenoanalyzer.toolchain import Settings, Toolchain
from xenoanalyzer.workspace import Workspace

FIXTURES = Path(__file__).resolve().parent / "fixtures"
PE32 = FIXTURES / "pe32-synthetic.exe"


@pytest.fixture(scope="module")
def toolchain():
    tc = Toolchain(Settings.load())
    tc.probe()
    return tc


@pytest.fixture()
def pe32_ws(tmp_path):
    workspace = Workspace.create(PE32, tmp_path / "ws")
    triage.run(workspace)
    return workspace


@pytest.fixture()
def ws(tmp_path):
    workspace = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    triage.run(workspace)
    return workspace


def test_pe32_auto_uses_unicorn_and_import_stub(pe32_ws, toolchain):
    result = emulate.run(pe32_ws, mode="pe", engine="auto", max_steps=100, toolchain=toolchain)

    assert result["engine"] == "unicorn"
    assert result["fallback_from"] is None
    assert result["result"]["stop_reason"] == "exit"
    assert result["result"]["return_value"] == "0x2a"
    assert result["result"]["imports_emulated"] is True
    assert result["result"]["inferred_imports"] == []
    record = pe32_ws.latest("emu:run")
    assert record["tool"] == "unicorn"
    assert record["verification"]["result"] == "pass"
    assert record["data"]["engine"] == "unicorn"
    assert record["data"]["bits"] == 32


def test_code32_auto_uses_unicorn(pe32_ws, toolchain):
    result = emulate.run(
        pe32_ws,
        mode="code",
        code=FIXTURES / "mov_eax_42.bin",
        base=0x1000,
        bits=32,
        engine="auto",
        max_steps=10,
        toolchain=toolchain,
    )

    assert result["engine"] == "unicorn"
    assert result["result"]["stop_reason"] == "exit"
    assert result["result"]["return_value"] == "0x2a"


def test_unicorn_x64_code_traces_like_xaemu(ws, toolchain):
    result = emulate.run(
        ws,
        mode="code",
        code=FIXTURES / "mov_rax_42.bin",
        base=0x1000,
        engine="unicorn",
        max_steps=10,
        watch_regs=["rax", "rsp"],
        toolchain=toolchain,
    )

    assert result["engine"] == "unicorn"
    assert result["result"]["return_value"] == "0x2a"
    trace = ws.root / f"artifacts/emu/{result['run_id']}/trace.jsonl"
    entries = [json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines()]
    assert entries[0]["regs"] == {"rax": "0x0", "rsp": "0x5000f000"}
    assert entries[-1]["regs"]["rax"] == "0x2a"


def test_unicorn_ud2_is_invalid(ws, toolchain):
    result = emulate.run(
        ws,
        mode="code",
        code=FIXTURES / "ud2.bin",
        base=0x1000,
        engine="unicorn",
        max_steps=10,
        toolchain=toolchain,
    )

    assert result["status"] == "failed"
    assert result["result"]["stop_reason"] == "invalid"
    assert result["result"]["error"]["code"] == "emu.invalid_instruction"


def test_auto_falls_back_when_xaemu_reports_unsupported(ws, toolchain):
    result = emulate.run(
        ws,
        mode="code",
        code=FIXTURES / "mov_eax_42_sse.bin",
        base=0x1000,
        engine="auto",
        max_steps=10,
        toolchain=toolchain,
    )

    assert result["engine"] == "unicorn"
    assert result["fallback_from"] == "xa-emu:unsupported"
    assert result["result"]["stop_reason"] == "exit"
    assert result["result"]["return_value"] == "0x2a"
    record = ws.latest("emu:run")
    assert record["tool"] == "unicorn"
    assert record["data"]["engine"] == "unicorn"
    assert record["data"]["fallback_from"] == "xa-emu:unsupported"
    assert "fallback from xa-emu:unsupported" in record["summary"]


def test_explicit_xaemu_keeps_the_unsupported_result(ws, toolchain):
    result = emulate.run(
        ws,
        mode="code",
        code=FIXTURES / "mov_eax_42_sse.bin",
        base=0x1000,
        engine="xa-emu",
        max_steps=10,
        toolchain=toolchain,
    )

    assert result["engine"] == "xa-emu"
    assert result["fallback_from"] is None
    assert result["result"]["stop_reason"] == "unsupported"


def test_pe32_watch_regs_use_32bit_names(pe32_ws, toolchain):
    result = emulate.run(
        pe32_ws,
        mode="pe",
        engine="unicorn",
        max_steps=10,
        watch_regs=["eip", "esp"],
        toolchain=toolchain,
    )

    trace = pe32_ws.root / f"artifacts/emu/{result['run_id']}/trace.jsonl"
    first = json.loads(trace.read_text(encoding="utf-8").splitlines()[0])
    assert first["eip"] == "0x401000"
    assert set(first["regs"]) == {"eip", "esp"}


def test_sys_images_are_rejected(tmp_path):
    sys_image = tmp_path / "driver.sys"
    sys_image.write_bytes(PE32.read_bytes())

    with pytest.raises(GateError) as exc:
        unicorn_engine.run(
            mode="pe",
            code=None,
            image=sys_image,
            base=None,
            bits=None,
            start=None,
            until=None,
            args=None,
            regs=None,
            max_steps=10,
            timeout_ms=1000,
            stack=None,
            trace_path=None,
            dump_path=None,
            watch_writes=False,
            watch_regs=None,
            reads_path=None,
            writes_path=None,
        )
    assert exc.value.code == "emu.kernel_unsupported"


def _run_unknown(tmp_path, toolchain, fixture: str):
    workspace = Workspace.create(FIXTURES / fixture, tmp_path / "ws")
    triage.run(workspace)
    return emulate.run(workspace, mode="pe", engine="auto", max_steps=40, toolchain=toolchain)


def test_pe32_unknown_import_infers_stdcall_cleanup(tmp_path, toolchain):
    result = _run_unknown(tmp_path, toolchain, "pe32-unknown.exe")

    assert result["engine"] == "unicorn"
    assert result["result"]["stop_reason"] == "exit"
    assert result["result"]["return_value"] == "0x2a"
    assert result["result"]["imports_emulated"] is True
    inferred = result["result"]["inferred_imports"]
    assert inferred[0]["name"] == "MysteryApi"
    assert inferred[0]["argc"] == 1
    assert inferred[0]["cleanup"] == 4
    assert inferred[0]["source"] == "pushes"
    stage_row = result["stage"]["data"]["inferred_imports"][0]
    assert stage_row["argc"] == 1
    assert stage_row["cleanup"] == 4
    assert int(stage_row["esp_after"], 16) == int(stage_row["esp_entry"], 16) + 8
    assert "1 import signature(s) inferred" in result["stage"]["summary"]


def test_pe32_unknown_import_detects_cdecl_cleanup(tmp_path, toolchain):
    result = _run_unknown(tmp_path, toolchain, "pe32-unknown-cdecl.exe")

    assert result["result"]["stop_reason"] == "exit"
    assert result["result"]["return_value"] == "0x2a"
    inferred = result["result"]["inferred_imports"][0]
    assert inferred["argc"] == 1
    assert inferred["cleanup"] == 0
    assert inferred["source"] == "caller_cleanup"


def test_pe32_unknown_import_detects_pop_cleanup(tmp_path, toolchain):
    result = _run_unknown(tmp_path, toolchain, "pe32-unknown-pop.exe")

    assert result["result"]["stop_reason"] == "exit"
    assert result["result"]["return_value"] == "0x2a"
    inferred = result["result"]["inferred_imports"][0]
    assert inferred["argc"] == 1
    assert inferred["cleanup"] == 0
    assert inferred["source"] == "caller_cleanup"


def test_pe32_unknown_import_without_arguments(tmp_path, toolchain):
    result = _run_unknown(tmp_path, toolchain, "pe32-unknown-noargs.exe")

    assert result["result"]["stop_reason"] == "exit"
    assert result["result"]["return_value"] == "0x0"
    inferred = result["result"]["inferred_imports"][0]
    assert inferred["argc"] == 0
    assert inferred["cleanup"] == 0


def test_pe32_unknown_import_tail_call_stops(tmp_path, toolchain):
    result = _run_unknown(tmp_path, toolchain, "pe32-unknown-tail.exe")

    assert result["result"]["stop_reason"] == "import"
    assert result["result"]["error"]["code"] == "emu.import_unknown"
    assert result["result"]["imports_emulated"] is False
    assert result["status"] == "failed"


def test_pe32_frame_restore_pop_is_not_caller_cleanup(tmp_path, toolchain):
    result = _run_unknown(tmp_path, toolchain, "pe32-unknown-frame.exe")

    assert result["result"]["stop_reason"] == "exit"
    assert result["result"]["return_value"] == "0x0"
    inferred = result["result"]["inferred_imports"][0]
    assert inferred["argc"] == 1
    assert inferred["cleanup"] == 4
    assert inferred["source"] == "pushes"
    assert inferred["caller_cleanup"] == 0


def test_pe32_saved_register_pop_is_not_an_argument(tmp_path, toolchain):
    result = _run_unknown(tmp_path, toolchain, "pe32-unknown-saved.exe")

    assert result["result"]["stop_reason"] == "exit"
    assert result["result"]["return_value"] == "0x0"
    inferred = result["result"]["inferred_imports"][0]
    assert inferred["argc"] == 1
    assert inferred["cleanup"] == 4
    assert inferred["source"] == "pushes"
    assert inferred["saved_regs"] == ["ecx"]


def test_pe32_unknown_import_infers_reserved_slot(tmp_path, toolchain):
    result = _run_unknown(tmp_path, toolchain, "pe32-unknown-slot.exe")

    assert result["result"]["stop_reason"] == "exit"
    assert result["result"]["return_value"] == "0x0"
    inferred = result["result"]["inferred_imports"][0]
    assert inferred["argc"] == 1
    assert inferred["cleanup"] == 4
    assert inferred["source"] == "esp_slots"


def test_pe32_unknown_import_infers_per_call(tmp_path, toolchain):
    result = _run_unknown(tmp_path, toolchain, "pe32-unknown-multi.exe")

    assert result["result"]["stop_reason"] == "exit"
    assert result["result"]["return_value"] == "0x0"
    assert {entry["argc"] for entry in result["result"]["inferred_imports"]} == {1, 2}


def test_pe32_stdcall_import_pops_argument(tmp_path, toolchain):
    workspace = Workspace.create(FIXTURES / "pe32-stdcall.exe", tmp_path / "ws")
    triage.run(workspace)

    result = emulate.run(workspace, mode="pe", engine="auto", max_steps=20, toolchain=toolchain)

    assert result["engine"] == "unicorn"
    assert result["result"]["stop_reason"] == "exit"
    assert result["result"]["return_value"] == "0x0"


def test_dump_below_stack_base_is_empty(ws, toolchain):
    result = emulate.run(
        ws,
        mode="code",
        code=FIXTURES / "mov_rax_42.bin",
        base=0x1000,
        regs={"rsp": 0x2000},
        dump=True,
        engine="unicorn",
        max_steps=10,
        toolchain=toolchain,
    )

    assert result["result"]["stop_reason"] == "error"
    assert result["result"]["dump_start"] == "0x2000"
    dump = ws.root / f"artifacts/emu/{result['run_id']}/memory.bin"
    assert dump.read_bytes() == b""


def test_code64_requires_unicorn_when_xaemu_is_missing(ws, toolchain, monkeypatch):
    monkeypatch.setattr(emulate, "_xaemu_ready", lambda tc: False)
    monkeypatch.setattr(emulate, "_unicorn_available", lambda: False)

    with pytest.raises(GateError) as exc:
        emulate.run(
            ws,
            mode="code",
            code=FIXTURES / "mov_rax_42.bin",
            base=0x1000,
            engine="auto",
            toolchain=toolchain,
        )
    assert exc.value.code == "emu.unicorn_missing"


def test_explicit_xaemu_rejects_32bit_code(ws, toolchain):
    with pytest.raises(GateError) as exc:
        emulate.run(
            ws,
            mode="code",
            code=FIXTURES / "mov_eax_42.bin",
            base=0x1000,
            bits=32,
            engine="xa-emu",
            toolchain=toolchain,
        )
    assert exc.value.code == "emu.arch"


def test_pe32_requires_unicorn(pe32_ws, toolchain, monkeypatch):
    monkeypatch.setattr(emulate, "_unicorn_available", lambda: False)

    with pytest.raises(GateError) as exc:
        emulate.run(pe32_ws, mode="pe", engine="auto", toolchain=toolchain)
    assert exc.value.code == "emu.unicorn_missing"


def test_pe32_bits_conflict_is_not_run(pe32_ws, toolchain):
    with pytest.raises(GateError) as exc:
        emulate.run(
            pe32_ws,
            mode="pe",
            engine="unicorn",
            bits=64,
            max_steps=10,
            toolchain=toolchain,
        )
    assert exc.value.code == "emu.arch"


def test_unknown_engine_is_rejected(ws, toolchain):
    with pytest.raises(XaError) as exc:
        emulate.run(ws, mode="code", engine="qemu", toolchain=toolchain)
    assert exc.value.code == "bad-param"


def test_pe_target_and_engine_routing(pe32_ws, toolchain):
    assert emulate._pe_target(pe32_ws) == 32
    assert emulate._pick_engine(pe32_ws, toolchain, engine="auto", mode="pe", bits=None) == "unicorn"


def test_check_available_accepts_unicorn(toolchain):
    emulate.check_available(toolchain, engine="unicorn", mode="pe")


def test_diff_accepts_explicit_dump_flag(ws, toolchain):
    first = {"mode": "code", "code": FIXTURES / "mov_rax_42.bin", "base": 0x1000, "dump": False}

    result = emulate.diff(ws, first, dict(first), toolchain=toolchain)

    assert result["matches"] is True
    assert result["ok"] is True


def test_cli_emu_exit_codes(ws):
    from xenoanalyzer.cli import main

    base = [
        "query",
        "emu",
        "run",
        "--ws",
        str(ws.root),
        "--param",
        "mode=code",
        "--param",
        "base=0x1000",
    ]
    assert main(base + ["--param", f"code={FIXTURES / 'mov_rax_42.bin'}"]) == 0
    assert main(base + ["--param", f"code={FIXTURES / 'ud2.bin'}"]) == 3


def test_cli_auto_keeps_xaemu_for_x64(ws):
    from xenoanalyzer.cli import main

    assert (
        main(
            [
                "query",
                "emu",
                "run",
                "--ws",
                str(ws.root),
                "--param",
                "mode=code",
                "--param",
                f"code={FIXTURES / 'mov_rax_42.bin'}",
                "--param",
                "base=0x1000",
            ]
        )
        == 0
    )
    record = Workspace.open(ws.root).latest("emu:run")
    assert record["tool"] == "xa-emu"


def test_cli_unicorn_pe_run(pe32_ws):
    from xenoanalyzer.cli import main

    assert (
        main(
            [
                "query",
                "emu",
                "run",
                "--ws",
                str(pe32_ws.root),
                "--param",
                "mode=pe",
                "--param",
                "engine=unicorn",
            ]
        )
        == 0
    )


def test_faulthandler_enabled_without_unicorn_access_violation_noise():
    script = (
        "import faulthandler\n"
        "from xenoanalyzer import unicorn_engine\n"
        "assert faulthandler.is_enabled()\n"
        "result = unicorn_engine.run(\n"
        "    mode='code',\n"
        f"    code={str(FIXTURES / 'mov_eax_42.bin')!r},\n"
        "    image=None, base=0x1000, bits=32, start=None, until=None,\n"
        "    args=None, regs=None, max_steps=10, timeout_ms=1000,\n"
        "    stack=None, trace_path=None, dump_path=None, watch_writes=False,\n"
        "    watch_regs=None, reads_path=None, writes_path=None,\n"
        ")\n"
        "assert result['stop_reason'] == 'exit'\n"
        "assert result['return_value'] == '0x2a'\n"
        "assert faulthandler.is_enabled()\n"
    )
    proc = subprocess.run(
        [sys.executable, "-X", "faulthandler", "-c", script],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert "Windows fatal exception" not in proc.stderr


def test_pe_abnormal_entry_diagnosis_candidates_and_report(pe32_ws):
    import time

    from xenoanalyzer.flows.emulate import render_emulation

    facts = triage.facts_for(pe32_ws)
    entry = facts["entry"]
    entry_int = int(entry, 16)
    start_va = entry_int + 0x1000
    inv_path = pe32_ws.root / "artifacts" / "decompile" / "inventory.json"
    inv_path.parent.mkdir(parents=True, exist_ok=True)
    inv_path.write_text(
        json.dumps(
            {
                "functions": [
                    {"address": hex(start_va + 0x100), "name": "sub_1", "size": 64},
                    {"address": hex(start_va + 0x200), "name": "WinMain", "size": 128},
                    {"address": hex(start_va + 0x300), "name": "sub_2", "size": 64},
                    {"address": hex(start_va + 0x400), "name": "sub_3", "size": 64},
                    {"address": hex(start_va + 0x500), "name": "sub_4", "size": 64},
                    {"address": hex(start_va + 0x600), "name": "sub_5", "size": 64},
                    {"address": hex(start_va + 0x700), "name": "tiny", "size": 8},
                ]
            }
        ),
        encoding="utf-8",
    )
    candidate = {
        "payload": {
            "mode": "pe",
            "stop_reason": "error",
            "steps": 2,
            "bits": facts.get("bits"),
            "error": {"address": "0x0", "message": "UC_ERR_READ_UNMAPPED"},
            "return_value": None,
            "non_deterministic": False,
            "inferred_imports": [],
        },
        "argv": ["unicorn"],
        "exit_code": 1,
        "artifacts": [],
        "run_id": "run-diag",
        "tool": "unicorn",
        "tool_version": "test",
        "bits": facts.get("bits"),
    }
    result = emulate._record_candidate(
        pe32_ws,
        candidate,
        time.monotonic(),
        engine="unicorn",
        fallback_from=None,
        record=True,
    )
    assert result["status"] == "failed"
    assert result["ok"] is False
    diag = result["diagnosis"]
    assert diag["failure_kind"] == "abnormal_entry_or_missing_context"
    assert diag["entry_in_function_table"] is False
    assert int(diag["effective_start"], 16) == entry_int
    assert diag["fault_addr"] == "0x0"
    assert len(diag["candidate_entries"]) == 5
    assert diag["candidate_entries"][0]["name"] == "WinMain"
    assert diag["candidate_entries"][0]["va"] == hex(start_va + 0x200)
    assert all(item["name"] != "tiny" for item in diag["candidate_entries"])
    assert "decompile_query op=disasm address=" in diag["next_hint"]
    assert hex(start_va + 0x200) in diag["next_hint"]
    assert "2 step" in diag["next_hint"]
    record = pe32_ws.latest("emu:run")
    assert record["status"] == "failed"
    assert record["verification"]["result"] == "fail"
    assert record["data"]["diagnosis"]["failure_kind"] == (
        "abnormal_entry_or_missing_context"
    )
    lines = render_emulation(pe32_ws, {"emu:run": record}, None)
    text = "\n".join(lines)
    assert "- diagnosis: abnormal_entry_or_missing_context — " in text
    assert "- candidate entries: " in text
    assert hex(start_va + 0x200) in text

    inv_path.write_text(
        json.dumps(
            {
                "functions": [
                    {"address": entry, "name": "entry", "size": 32},
                ]
            }
        ),
        encoding="utf-8",
    )
    unmapped = emulate._diagnose_failure(
        pe32_ws,
        {
            "stop_reason": "error",
            "steps": 100,
            "bits": facts.get("bits"),
            "error": {"address": "0x12345678", "message": "UC_ERR_READ_UNMAPPED"},
        },
        mode="pe",
        start=None,
    )
    assert unmapped["failure_kind"] == "unmapped_memory_access"
    assert unmapped["entry_in_function_table"] is True
    runtime_error = emulate._diagnose_failure(
        pe32_ws,
        {
            "stop_reason": "error",
            "steps": 4,
            "bits": facts.get("bits"),
            "error": {"address": "0x401000", "message": "division by zero"},
        },
        mode="pe",
        start=None,
    )
    assert runtime_error["failure_kind"] == "runtime_error"
    assert (
        emulate._diagnose_failure(
            pe32_ws,
            {"stop_reason": "error", "steps": 1, "error": {}},
            mode="code",
            start=0x1000,
        )
        is None
    )
    assert (
        emulate._diagnose_failure(
            pe32_ws, {"stop_reason": "exit", "steps": 1}, mode="pe", start=None
        )
        is None
    )
