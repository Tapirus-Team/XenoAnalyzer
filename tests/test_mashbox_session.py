from __future__ import annotations

import subprocess
import sys
import textwrap
import threading

import pytest
from conftest import FakeToolchain, pe_gnu_marker

from xenoanalyzer import decompile
from xenoanalyzer.errors import GateError, ToolError, XaError
from xenoanalyzer.registry import Registry
from xenoanalyzer.tools import mashbox
from xenoanalyzer.tools.mashbox import MashboxError, MashboxSession
from xenoanalyzer.workspace import Workspace

FAKE_SERVE = textwrap.dedent(
    """
    import json, sys, time

    token = 0
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        request = json.loads(line)
        op = request.get("op")
        rid = request.get("id")
        if op == "callers":
            print(json.dumps({"id": rid, "ok": False, "token": token,
                              "error": {"code": "not-found", "message": "no such function",
                                        "candidates": [{"name": "sub_1000"}]}}), flush=True)
            continue
        if op == "disasm":
            print("this line is not json", flush=True)
            continue
        if op == "strings":
            time.sleep(3)
            continue
        if op == "decompile":
            result = {"text": "int f(void) {}", "truncated": True,
                      "next_offset": request.get("offset", 0) + 60000}
        else:
            result = {"op": op, "functions": 12,
                      "params": {k: v for k, v in request.items() if k not in ("id", "op")}}
        token += 1
        print(json.dumps({"id": rid, "ok": True, "token": token, "result": result}), flush=True)
    """
)


def spawn_fake(session: MashboxSession, script):
    """Replace process startup: run the fake server instead of mashbox-decomp."""

    def start(timeout=900):
        session._proc = subprocess.Popen(
            [sys.executable, str(script)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        session._thread = threading.Thread(target=session._pump, daemon=True)
        session._thread.start()
        session.info = session._send("info", {})
        return session.info

    session.start = start
    return session


@pytest.fixture()
def fake_session(tmp_path):
    script = tmp_path / "fake_serve.py"
    script.write_text(FAKE_SERVE, encoding="utf-8")
    binary = tmp_path / "bin.exe"
    binary.write_bytes(b"MZ fake")
    project = tmp_path / "proj"
    project.mkdir()
    session = MashboxSession(
        binary,
        project,
        exe=sys.executable,
        log_path=tmp_path / "serve.log",
        request_timeout=5,
    )
    spawn_fake(session, script)
    session.start()
    try:
        yield session
    finally:
        session.close()


def test_start_returns_info(fake_session):
    assert fake_session.info["functions"] == 12
    assert fake_session.token == 1
    assert fake_session.alive


def test_request_roundtrip_and_token(fake_session):
    result = fake_session.request("help")
    assert result["op"] == "help"
    assert fake_session.token == 2


def test_unknown_op_is_rejected_before_spawning(fake_session):
    with pytest.raises(XaError) as exc:
        fake_session.request("frobnicate")
    assert exc.value.code == "bad-param"


def test_unknown_parameter_is_rejected(fake_session):
    with pytest.raises(XaError) as exc:
        fake_session.request("info", {"nope": 1})
    assert exc.value.code == "bad-param"


def test_error_response_becomes_mashbox_error(fake_session):
    with pytest.raises(MashboxError) as exc:
        fake_session.callers("main")
    assert exc.value.code == "not-found"
    assert exc.value.candidates == [{"name": "sub_1000"}]
    assert fake_session.alive  # operation-level error keeps the session


def test_non_json_stdout_is_a_protocol_error(fake_session):
    with pytest.raises(ToolError) as exc:
        fake_session.disasm("main")
    assert exc.value.code == "mashbox.protocol"
    assert "not json" in exc.value.stdout


def test_timeout_closes_the_session(fake_session):
    fake_session.request_timeout = 1
    with pytest.raises(ToolError) as exc:
        fake_session.request("strings")
    assert exc.value.code == "tool.timeout"
    assert not fake_session.alive


def test_decompile_pagination_params(fake_session):
    result = fake_session.decompile("main", max_bytes=1234, offset=5678)
    assert result["truncated"] is True
    assert result["next_offset"] == 5678 + 60000


def test_decompile_requires_target(fake_session):
    with pytest.raises(XaError):
        fake_session.decompile()
    with pytest.raises(XaError):
        fake_session.decompile("a", address="0x1")


def test_annotate_requires_exactly_one_input(fake_session):
    with pytest.raises(XaError):
        fake_session.annotate()
    with pytest.raises(XaError):
        fake_session.annotate(record={"func": "0x1"}, records=[{"func": "0x2"}])


def test_ensure_project_runs_init_once(tmp_path, monkeypatch):
    calls = []
    (tmp_path / "proj").mkdir()

    class Run:
        exit_code = 0

    def fake_run(argv, **kwargs):
        calls.append(argv)
        (tmp_path / "proj" / "project.toml").write_text("x", encoding="utf-8")
        return Run()

    monkeypatch.setattr(mashbox, "run_process", fake_run)
    mashbox.ensure_project("mb.exe", "bin.exe", tmp_path / "proj")
    assert calls and calls[0][1:3] == ["project", "init"]
    mashbox.ensure_project("mb.exe", "bin.exe", tmp_path / "proj")
    assert len(calls) == 1


def test_facts_for_reuses_matching_triage_artifact(tmp_path):
    from xenoanalyzer import triage

    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    facts = triage.run(ws)
    assert triage.facts_for(ws) == facts


def test_project_rel_is_ascii_and_stable(tmp_path):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    rel = mashbox.project_rel(ws.active_sample_path())
    assert rel == "artifacts/decompile/pe-gnu-marker.mbproj"
    assert rel.isascii()


def test_backend_selection_without_tool():
    registry = Registry.load(include_entry_points=False, include_toml=False)
    pe_x64 = {"format": "PE", "arch": "x86-64", "bits": 64}
    tc = FakeToolchain(features={"native_decompile": True})
    assert decompile.backend_for(pe_x64, toolchain=tc, registry=registry) == "mashbox-decomp"

    missing = FakeToolchain(features={"native_decompile": False})
    with pytest.raises(GateError) as exc:
        registry.select_backend("decompile", pe_x64, missing)
    assert exc.value.code == "decompile.mashbox-decomp_unavailable"
    assert exc.value.result == "not_run"

    with pytest.raises(GateError) as exc:
        registry.select_backend("decompile", {"format": "PE", "arch": "arm", "bits": 16}, tc)
    assert exc.value.code == "decompile.unsupported"
