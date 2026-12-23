from __future__ import annotations

import subprocess
import sys
import textwrap
import threading

import pytest
from conftest import FakeToolchain, pe_gnu_marker

from xenoanalyzer import decompile
from xenoanalyzer.errors import GateError, ToolError, XaError
from xenoanalyzer.flows import decompile as decompile_flow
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


def test_common_param_aliases_are_normalized(fake_session, monkeypatch):
    calls = []

    def fake_send(op, params, timeout=None):
        calls.append((op, params))
        return {"ok": True}

    monkeypatch.setattr(fake_session, "_send", fake_send)
    fake_session.request("disasm", {"va": "0x7ff791771464", "count": "32", "rows": 99})
    fake_session.request("read_mem", {"addr": "0x2000", "size": "16"})
    fake_session.request(
        "decompile", {"address": "0x3000", "length": 64, "offset": "10"}
    )
    fake_session.request(
        "disasm",
        {"address": "0x1", "va": "0x2", "max_bytes": 5, "length": 6},
    )
    assert calls == [
        ("disasm", {"address": "0x7ff791771464", "max_bytes": 32}),
        ("read_mem", {"address": "0x2000", "length": 16}),
        ("decompile", {"address": "0x3000", "max_bytes": 64, "offset": 10}),
        ("disasm", {"address": "0x1", "max_bytes": 5}),
    ]


def test_missing_target_and_unknown_alias_are_rejected(fake_session):
    with pytest.raises(XaError) as exc:
        fake_session.request("disasm", {})
    assert exc.value.code == "bad-param"
    assert "requires address or function" in str(exc.value)
    with pytest.raises(XaError) as exc:
        fake_session.request("disasm", {"address": "0x1000", "bogus": 1})
    assert exc.value.code == "bad-param"
    assert "bogus" in str(exc.value)


def test_decompile_flow_keeps_session_on_bad_param(tmp_path, monkeypatch):
    from types import SimpleNamespace

    dropped = []

    class Sessions:
        def acquire(self, ws, backend, opener):
            return object()

        def drop_workspace(self, root):
            dropped.append(root)

    class RT:
        toolchain = None
        registry = None
        sessions = Sessions()

    monkeypatch.setattr(
        decompile_flow.decompile,
        "call",
        lambda *args, **kwargs: (_ for _ in ()).throw(XaError("bad", code="bad-param")),
    )
    with pytest.raises(XaError):
        decompile_flow.handle_query(RT(), SimpleNamespace(root=tmp_path), "disasm", {})
    assert dropped == []


def test_raw_disasm_fallback_for_non_function_address(tmp_path, monkeypatch):
    from types import SimpleNamespace

    class Session:
        requests = []

        def request(self, op, params=None, timeout=None):
            self.requests.append((op, params))
            if op == "read_mem":
                return {
                    "address": "0x1000",
                    "section": ".text",
                    "bytes_read": 8,
                    "hex": "8b f8 48 85 c0 74 0a",
                }
            raise AssertionError(f"unexpected request: {op}")

    class Sessions:
        def __init__(self):
            self.session = Session()

        def acquire(self, ws, backend, opener):
            return self.session

        def drop_workspace(self, root):
            self.dropped = True

    class RT:
        toolchain = None
        registry = None
        sessions = Sessions()

    monkeypatch.setattr(
        decompile_flow.decompile,
        "call",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            MashboxError("no function starts at or contains 0x1000", code="not-found")
        ),
    )
    monkeypatch.setattr(
        decompile_flow.triage, "facts_for", lambda ws: {"arch": "x86-64", "bits": 64}
    )
    rt = RT()
    ws = SimpleNamespace(root=tmp_path)
    result = decompile_flow.handle_query(rt, ws, "disasm", {"address": "0x1000", "max_bytes": 8})
    assert result["ok"] is True
    assert result["fallback"] == "raw_disasm"
    assert rt.sessions.session.requests == [("read_mem", {"address": "0x1000", "length": 8})]
    text = result["result"]["text"]
    assert "raw disassembly at 0x1000" in text
    assert "mov" in text and "test rax, rax" in text

    with pytest.raises(XaError) as exc:
        decompile_flow.handle_query(rt, ws, "decompile", {"address": "0x1000"})
    assert "op=disasm" in str(exc.value)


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
