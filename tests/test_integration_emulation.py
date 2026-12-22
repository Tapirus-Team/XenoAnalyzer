"""xa-emu through the Python wrapper: fixtures, gates, diff.

The binary must exist (scripts/build_tools.py); these tests are NOT_RUN
without it.
"""

from __future__ import annotations

import json

import pytest
from conftest import pe_gnu_marker

from xenoanalyzer import emulate, triage
from xenoanalyzer.errors import XaError
from xenoanalyzer.toolchain import Settings, Toolchain
from xenoanalyzer.util import sha256_file
from xenoanalyzer.workspace import Workspace

FIXTURES = pe_gnu_marker().parent


@pytest.fixture(scope="module")
def toolchain():
    tc = Toolchain(Settings.load())
    tc.probe()
    if not tc.features.get("emu_pe"):
        pytest.skip("NOT_RUN (xa-emu with PE support is unavailable)")
    return tc


@pytest.fixture()
def ws(tmp_path):
    workspace = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    triage.run(workspace)
    return workspace


def test_mov_rax_42_returns_0x2a(ws, toolchain):
    result = emulate.run(
        ws,
        mode="code",
        code=FIXTURES / "mov_rax_42.bin",
        base=0x1000,
        toolchain=toolchain,
    )
    assert result["ok"] is True
    assert result["result"]["stop_reason"] == "exit"
    assert result["result"]["return_value"] == "0x2a"
    record = ws.latest("emu:run")
    assert record["status"] == "ok"
    assert record["verification"]["result"] == "pass"
    assert record["data"]["steps"] == 2
    assert any(artifact["path"].endswith("trace.jsonl") for artifact in record["artifacts"])


def test_ud2_is_invalid_not_success(ws, toolchain):
    result = emulate.run(
        ws,
        mode="code",
        code=FIXTURES / "ud2.bin",
        base=0x1000,
        toolchain=toolchain,
    )
    assert result["ok"] is False
    assert result["result"]["stop_reason"] == "invalid"
    assert result["result"]["error"]["code"] == "emu.invalid_instruction"
    record = ws.latest("emu:run")
    assert record["status"] == "failed"
    assert record["verification"]["result"] == "fail"
    assert "0x1000" in record["verification"]["detail"]


def test_limit_is_partial_not_success(ws, toolchain):
    result = emulate.run(
        ws,
        mode="code",
        code=FIXTURES / "mov_rax_42.bin",
        base=0x1000,
        max_steps=1,
        toolchain=toolchain,
    )
    assert result["ok"] is False
    assert result["result"]["stop_reason"] == "limit"
    record = ws.latest("emu:run")
    assert record["status"] == "partial"
    assert record["verification"]["result"] == "not_run"


def test_pe_run_records_truthful_stop(ws, toolchain):
    result = emulate.run(ws, mode="pe", max_steps=2000, toolchain=toolchain)
    payload = result["result"]
    assert payload["mode"] == "pe"
    assert payload["start"].startswith("0x140")
    assert payload["imports_emulated"] is True
    # the fixture's entry calls an emulated API; any stop reason is fine as long
    # as it is reported honestly and a non-exit run is not a pass
    assert payload["stop_reason"] in ("exit", "limit", "timeout", "unsupported", "invalid")
    if payload["stop_reason"] != "exit":
        assert result["ok"] is False
    record = ws.latest("emu:run")
    assert record["data"]["stop_reason"] == payload["stop_reason"]


def test_dump_artifact_is_hashed(ws, toolchain):
    result = emulate.run(
        ws,
        mode="code",
        code=FIXTURES / "mov_rax_42.bin",
        base=0x1000,
        dump=True,
        toolchain=toolchain,
    )
    assert result["ok"] is True
    dumps = [a for a in result["artifacts"] if a.endswith("memory.bin")]
    assert dumps
    assert sha256_file(ws.root / dumps[0])


def test_diff_matches_identical_runs(ws, toolchain):
    params = {"mode": "code", "code": FIXTURES / "mov_rax_42.bin", "base": 0x1000}
    result = emulate.diff(ws, params, params, toolchain=toolchain)
    assert result["matches"] is True
    assert result["differences"] == []
    record = ws.latest("emu:run")
    assert record["verification"]["gate"] == "emu.diff"
    assert record["status"] == "ok"


def test_diff_detects_different_return_values(ws, toolchain, tmp_path):
    other = tmp_path / "mov_rax_2b.bin"
    other.write_bytes(bytes.fromhex("48C7C02B000000C3"))
    first = {"mode": "code", "code": FIXTURES / "mov_rax_42.bin", "base": 0x1000}
    second = {"mode": "code", "code": other, "base": 0x1000}
    result = emulate.diff(ws, first, second, toolchain=toolchain)
    assert result["matches"] is False
    assert any("return_value" in line for line in result["differences"])
    record = ws.latest("emu:run")
    assert record["status"] == "failed"
    assert record["verification"]["result"] == "fail"


def test_diff_with_a_failed_run_is_failed(ws, toolchain):
    first = {"mode": "code", "code": FIXTURES / "mov_rax_42.bin", "base": 0x1000}
    second = {"mode": "code", "code": FIXTURES / "ud2.bin", "base": 0x1000}
    result = emulate.diff(ws, first, second, toolchain=toolchain)
    assert result["matches"] is False
    assert any("stop_reason" in line for line in result["differences"])
    record = ws.latest("emu:run")
    assert record["status"] == "failed"
    assert record["verification"]["result"] == "fail"


def test_diff_with_an_early_stop_is_inconclusive(ws, toolchain):
    first = {"mode": "code", "code": FIXTURES / "mov_rax_42.bin", "base": 0x1000}
    second = {"mode": "code", "code": FIXTURES / "mov_rax_42.bin", "base": 0x1000, "max_steps": 1}
    result = emulate.diff(ws, first, second, toolchain=toolchain)
    assert result["matches"] is False
    assert any("stop_reason" in line for line in result["differences"])
    record = ws.latest("emu:run")
    assert record["status"] == "partial"
    assert record["verification"]["result"] == "not_run"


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


def test_diff_compares_stack_when_asked(ws, toolchain):
    first = {"mode": "code", "code": FIXTURES / "mov_rax_42.bin", "base": 0x1000}
    result = emulate.diff(ws, first, first, compare_stack=True, toolchain=toolchain)
    assert result["matches"] is True
    assert result["a"]["stack_sha256"] == result["b"]["stack_sha256"]


def test_build_argv_rejects_missing_targets():
    with pytest.raises(XaError):
        emulate.build_argv(
            "xa-emu.exe",
            mode="code",
            image=None,
            code=None,
            base=None,
            start=None,
            until=None,
            args=[],
            regs=None,
            max_steps=None,
            timeout_ms=None,
            stack=None,
            trace=None,
            dump=None,
            watch_writes=False,
        )
    with pytest.raises(XaError):
        emulate.build_argv(
            "xa-emu.exe",
            mode="pe",
            image=None,
            code=None,
            base=None,
            start=None,
            until=None,
            args=[],
            regs=None,
            max_steps=None,
            timeout_ms=None,
            stack=None,
            trace=None,
            dump=None,
            watch_writes=False,
        )


def test_build_argv_orders_flags(tmp_path):
    argv = emulate.build_argv(
        "xa-emu.exe",
        mode="code",
        image=None,
        code="c.bin",
        base=0x1000,
        start=0x2000,
        until=0x3000,
        args=[1, 2],
        regs={"rax": 7},
        max_steps=100,
        timeout_ms=500,
        stack=0x20000,
        trace=tmp_path / "t.jsonl",
        dump=None,
        watch_writes=True,
    )
    assert argv[:3] == ["xa-emu.exe", "run", "--json"]
    assert argv[3:7] == ["--code", "c.bin", "--base", "0x1000"]
    assert "--watch-writes" in argv
    assert argv[-1] == "--watch-writes"


def test_build_argv_watch_regs(tmp_path):
    argv = emulate.build_argv(
        "xa-emu.exe",
        mode="code",
        image=None,
        code="c.bin",
        base=0x1000,
        start=None,
        until=None,
        args=[],
        regs=None,
        max_steps=None,
        timeout_ms=None,
        stack=None,
        trace=None,
        dump=None,
        watch_writes=False,
        watch_regs=["r9", "r10"],
    )
    assert argv[-2:] == ["--watch-regs", "r9,r10"]


def test_watch_regs_records_values_in_the_trace(ws, toolchain):
    result = emulate.run(
        ws,
        mode="code",
        code=FIXTURES / "mov_rax_42.bin",
        base=0x1000,
        max_steps=100,
        watch_regs=["rax", "rsp"],
        toolchain=toolchain,
    )
    trace = ws.root / f"artifacts/emu/{result['run_id']}/trace.jsonl"
    entries = [json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines()]

    assert entries[0]["regs"] == {"rax": "0x0", "rsp": "0x5000f000"}
    assert entries[-1]["regs"]["rax"] == "0x2a"


def test_eflags_can_be_watched(ws, toolchain):
    result = emulate.run(
        ws,
        mode="code",
        code=FIXTURES / "xor_rax.bin",
        base=0x1000,
        max_steps=100,
        watch_regs=["eflags", "rax"],
        toolchain=toolchain,
    )
    trace = ws.root / f"artifacts/emu/{result['run_id']}/trace.jsonl"
    entries = [json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines()]

    entry = int(entries[0]["regs"]["eflags"], 16)
    last = int(entries[-1]["regs"]["eflags"], 16)
    assert entry & 0x1 == 0            # CF clear on entry
    assert last & 0x40 == 0x40         # xor sets ZF
    assert last & 0x1 == 0             # xor clears CF


def test_build_argv_reads_and_writes(tmp_path):
    argv = emulate.build_argv(
        "xa-emu.exe",
        mode="code",
        image=None,
        code="c.bin",
        base=0x1000,
        start=None,
        until=None,
        args=[],
        regs=None,
        max_steps=None,
        timeout_ms=None,
        stack=None,
        trace=None,
        dump=None,
        watch_writes=False,
        reads=tmp_path / "reads.jsonl",
        writes=tmp_path / "writes.jsonl",
    )
    assert argv[-4:] == ["--reads", str(tmp_path / "reads.jsonl"), "--writes", str(tmp_path / "writes.jsonl")]


def test_reads_and_writes_are_recorded(ws, toolchain):
    result = emulate.run(
        ws,
        mode="code",
        code=FIXTURES / "push_pop_rax.bin",
        base=0x1000,
        max_steps=100,
        reads=True,
        writes=True,
        toolchain=toolchain,
    )
    run_dir = ws.root / f"artifacts/emu/{result['run_id']}"

    reads = [json.loads(line) for line in (run_dir / "reads.jsonl").read_text(encoding="utf-8").splitlines()]
    writes = [json.loads(line) for line in (run_dir / "writes.jsonl").read_text(encoding="utf-8").splitlines()]

    assert {"seq", "address", "size", "len", "value"} <= set(reads[0])
    assert {"seq", "address", "size", "value"} <= set(writes[0])
    assert all(row["len"] == row["size"] for row in reads)
    # the engine passes 0 as the read hook's value; the bytes must be read for real
    assert [row["value"] for row in reads] == ["2a 00 00 00 00 00 00 00", "ef be ad de ef be ad de"]
    assert result["result"]["read_entries"] > 0 and result["result"]["writes"] > 0
