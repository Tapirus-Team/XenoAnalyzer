"""End-to-end agent harness tests against the real Rust xa-harness binary."""

from __future__ import annotations

import asyncio
import json
import os
import struct
import subprocess
import sys
import threading
import zipfile
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from conftest import fake_pe, pe_gnu_marker
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from xenoanalyzer.cli import main
from xenoanalyzer.config import Settings
from xenoanalyzer.harness import HarnessSession, create_driver
from xenoanalyzer.runtime import ExecutionPolicy, WorkflowRuntime
from xenoanalyzer.workspace import Workspace


class MockLlmServer:
    def __init__(self, responses: list[dict], *, provider: str = "openai") -> None:
        self.responses = list(responses)
        self.provider = provider
        self.requests: list[dict] = []
        self.lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802 - http.server API
                length = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(length).decode("utf-8") if length else ""
                try:
                    body = json.loads(raw) if raw else {}
                except json.JSONDecodeError:
                    body = {"raw": raw}
                with outer.lock:
                    outer.requests.append(
                        {
                            "path": self.path,
                            "headers": {k.lower(): v for k, v in self.headers.items()},
                            "body": body,
                        }
                    )
                    if outer.responses:
                        item = outer.responses.pop(0)
                    else:
                        item = (500, {"error": "mock response queue exhausted"})
                if isinstance(item, tuple):
                    status, payload = item
                else:
                    status, payload = 200, item
                data = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):  # noqa: D401 - quiet test server
                return

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, daemon=True
        )
        self._thread.start()

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)


def _oai_tool(call_id: str, name: str, arguments: dict) -> dict:
    return {
        "model": "mock-openai",
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": call_id,
                            "type": "function",
                            "function": {
                                "name": name,
                                "arguments": json.dumps(arguments),
                            },
                        }
                    ],
                },
                "finish_reason": "tool_calls",
            }
        ],
        "usage": {"prompt_tokens": 12, "completion_tokens": 6},
    }


def _oai_text(text: str) -> dict:
    return {
        "model": "mock-openai",
        "choices": [
            {
                "message": {"role": "assistant", "content": text},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 8, "completion_tokens": 4},
    }


def _ant_tool(call_id: str, name: str, arguments: dict) -> dict:
    return {
        "model": "mock-anthropic",
        "content": [
            {"type": "tool_use", "id": call_id, "name": name, "input": arguments}
        ],
        "stop_reason": "tool_use",
        "usage": {"input_tokens": 12, "output_tokens": 6},
    }


def _ant_text(text: str) -> dict:
    return {
        "model": "mock-anthropic",
        "content": [{"type": "text", "text": text}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 8, "output_tokens": 4},
    }


def _llm_env(monkeypatch, *, provider: str, port: int, api_key: str) -> None:
    for key in list(os.environ):
        if key.startswith("XA_LLM_ROLE_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("XA_LLM_PROVIDER", provider)
    monkeypatch.setenv("XA_LLM_MODEL", f"mock-{provider}")
    monkeypatch.setenv("XA_LLM_BASE_URL", f"http://127.0.0.1:{port}")
    monkeypatch.setenv("XA_LLM_API_KEY", api_key)
    monkeypatch.delenv("XA_LLM_REASONING_EFFORT", raising=False)


def _env_copy(provider: str, port: int, api_key: str) -> dict[str, str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("XA_LLM_ROLE_")
    }
    env.update(
        {
            "XA_LLM_PROVIDER": provider,
            "XA_LLM_MODEL": f"mock-{provider}",
            "XA_LLM_BASE_URL": f"http://127.0.0.1:{port}",
            "XA_LLM_API_KEY": api_key,
        }
    )
    env.pop("XA_LLM_REASONING_EFFORT", None)
    return env


def _build_elf64() -> bytes:
    shstr = b"\x00.text\x00.shstrtab\x00"
    buf = bytearray(0x400)
    buf[0:16] = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        buf,
        16,
        2,
        0x3E,
        1,
        0x400100,
        0,
        0x100,
        0,
        64,
        56,
        0,
        64,
        3,
        2,
    )
    struct.pack_into("<IIQQQQIIQQ", buf, 0x140, 1, 1, 6, 0x400100, 0x200, 16, 0, 0, 16, 0)
    struct.pack_into(
        "<IIQQQQIIQQ", buf, 0x180, 7, 3, 0, 0, 0x300, len(shstr), 0, 0, 1, 0
    )
    buf[0x200:0x204] = bytes.fromhex("4831c0c3")
    buf[0x300:0x300 + len(shstr)] = shstr
    return bytes(buf)


def _matrix_sample(tmp_path: Path, case: str) -> Path:
    if case == "pe32":
        return fake_pe("pe32-synthetic.exe")
    if case == "pe64":
        return pe_gnu_marker()
    if case == "elf64":
        path = tmp_path / "sample-elf64.bin"
        path.write_bytes(_build_elf64())
        return path
    if case == "macho-arm64":
        path = tmp_path / "sample-macho.bin"
        path.write_bytes(
            bytes.fromhex(
                "cffaedfe0c000001000000000200000000000000000000000000000000000000"
            )
        )
        return path
    if case == "apk":
        path = tmp_path / "sample-apk.bin"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("AndroidManifest.xml", '<manifest package="com.matrix"/>')
            archive.writestr("classes.dex", b"dex\n035\0" + b"\0" * 100)
            archive.writestr("lib/arm64-v8a/libmatrix.so", b"\x7fELF" + b"\0" * 8)
        return path
    if case == "generic-zip":
        path = tmp_path / "sample-archive.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("readme.txt", "generic archive")
        return path
    if case == "raw-unknown":
        path = tmp_path / "sample-raw.bin"
        path.write_bytes(b"\x00\x01\x02not-a-known-format" * 10)
        return path
    raise AssertionError(f"unknown matrix case: {case}")


MATRIX_CASES = [
    ("pe32", "PE", "x86", "native-x86"),
    ("pe64", "PE", "x86-64", "native-x64"),
    ("elf64", "ELF", "x86-64", "native-x64"),
    ("macho-arm64", "Mach-O", "aarch64", "native-arm64"),
    ("apk", "APK", "arm64", "apk"),
    ("generic-zip", "unknown", "unknown", "unknown"),
    ("raw-unknown", "unknown", "unknown", "unknown"),
]


@pytest.mark.parametrize(
    "case,expected_format,expected_arch,expected_route",
    MATRIX_CASES,
    ids=[case for case, *_ in MATRIX_CASES],
)
def test_agent_format_matrix(
    tmp_path,
    monkeypatch,
    capsys,
    case,
    expected_format,
    expected_arch,
    expected_route,
):
    sample = _matrix_sample(tmp_path, case)
    final_text = f"{case} final: mechanism -> evidence -> limits"
    responses = [
        _oai_tool("t1", "run_stage", {"stage": "triage", "params": {}}),
        _oai_tool(
            "f1",
            "notebook_update",
            {
                "action": "add_finding",
                "summary": f"triage observed {expected_format} sample",
                "category": "OBSERVED",
                "confidence": "high",
                "evidence": [{"kind": "artifact", "ref": "artifacts/triage.json"}],
            },
        ),
        _oai_text(final_text),
    ]
    server = MockLlmServer(responses)
    try:
        _llm_env(monkeypatch, provider="openai", port=server.port, api_key="sk-matrix")
        ws = Workspace.create(sample, tmp_path / "ws")
        code = main(
            [
                "harness",
                "run",
                "--ws",
                str(ws.root),
                "--driver",
                "agent",
                "--mode",
                "freehand",
                "--session-id",
                f"matrix-{case}",
                "--goal",
                f"summarize {case} triage facts",
                "--json",
            ]
        )
        payload = json.loads(capsys.readouterr().out)
        assert code == 0, payload
        assert payload["ok"] is True, payload
        assert payload["failed"] is False, payload
        assert payload["stopped_at"] is None, payload
        assert payload["stages_run"][0] == "triage"
        assert payload["stages_run"][-1] == "report"

        triage_facts = json.loads(
            (ws.root / "artifacts/triage.json").read_text(encoding="utf-8")
        )
        assert triage_facts["format"] == expected_format
        assert triage_facts["arch"] == expected_arch
        assert triage_facts["recommended_route"] == expected_route
        assert triage_facts["parse_ok"] is (expected_format != "unknown")

        notebook = json.loads(
            (ws.root / payload["notebook"]).read_text(encoding="utf-8")
        )
        assert notebook["route"] == expected_route
        assert len(notebook["findings"]) == 1
        assert notebook["findings"][0]["summary"] == (
            f"triage observed {expected_format} sample"
        )
        assert notebook["findings"][0]["evidence"][0]["ref"] == "artifacts/triage.json"

        analysis = (ws.root / "reports/analysis.md").read_text(encoding="utf-8")
        assert "## 0. 主模型分析总结" in analysis
        assert final_text in analysis
        assert "## 4. 阶段与 NOT_RUN / 局限" in analysis

        manifest = Workspace.open(ws.root).manifest
        triage_record = next(
            record for record in manifest["stages"] if record["id"] == "triage"
        )
        assert triage_record["data"]["format"] == expected_format
        assert triage_record["data"]["recommended_route"] == expected_route
        assert len(server.requests) == len(responses)
        assert "FreeHand main investigator" in server.requests[0]["body"]["messages"][0]["content"]
    finally:
        server.close()


def _mcp_call(name: str, arguments: dict, env: dict[str, str]) -> dict:
    async def run():
        params = StdioServerParameters(
            command=sys.executable,
            args=["-c", "from xenoanalyzer.mcp_server import main; main()"],
            env=env,
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                return await session.call_tool(name, arguments)

    result = asyncio.run(asyncio.wait_for(run(), timeout=120))
    assert not result.isError, result.content
    return json.loads(result.content[0].text)


def test_agent_crew_cli_end_to_end(tmp_path, monkeypatch, capsys):
    plain = b"config=ok"
    compressed = zlib.compress(plain)
    xored_hex = bytes(b ^ 0xAA for b in compressed).hex()
    decoded_rel = "artifacts/harness/e2e-crew/decoded/config.bin"
    responses = [
        _oai_tool(
            "o1",
            "delegate_specialist",
            {
                "specialist": "static",
                "task": "read the large artifact, decode the config payload, and add an evidence-backed finding",
            },
        ),
        _oai_tool(
            "s1",
            "read_artifact",
            {"path": "artifacts/large.txt", "limit": 20000},
        ),
        _oai_tool(
            "s2",
            "decode_bytes",
            {
                "input_hex": xored_hex,
                "ops": [
                    {"op": "xor", "key_hex": "aa"},
                    {"op": "zlib_decompress"},
                    {"op": "sha256"},
                ],
                "save_as": "config.bin",
            },
        ),
        _oai_tool(
            "s3",
            "notebook_update",
            {
                "action": "add_finding",
                "summary": "decoded config marker at 0x401010",
                "category": "OBSERVED",
                "confidence": "high",
                "addresses": ["0x401010"],
                "evidence": [
                    {"kind": "artifact", "ref": decoded_rel, "note": "decoded by decode_bytes"}
                ],
            },
        ),
        _oai_text("static debrief: F-1 added with artifact evidence"),
        _oai_tool(
            "o2",
            "notebook_update",
            {
                "action": "add_negative_result",
                "scope": "module 0x400000-0x408000",
                "query": "xrefs address=0x401000",
                "result": "no direct refs",
            },
        ),
        _oai_text("orchestrator final: mechanism, evidence, limits"),
        _oai_tool(
            "v1",
            "notebook_update",
            {
                "action": "add_finding",
                "summary": "verifier must not add findings",
                "category": "UNKNOWN",
                "confidence": "low",
            },
        ),
        _oai_tool("v2", "decompile_query", {"op": "annotate", "params": {}}),
        _oai_tool(
            "v3",
            "notebook_update",
            {
                "action": "verify_finding",
                "finding_id": "F-1",
                "status": "confirmed",
                "note": "artifact checked",
                "checked_evidence": [
                    {"kind": "artifact", "ref": decoded_rel, "note": "blind check"}
                ],
            },
        ),
        _oai_text("verifier confirmed F-1"),
    ]
    server = MockLlmServer(responses)
    try:
        _llm_env(monkeypatch, provider="openai", port=server.port, api_key="sk-e2e")
        ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
        (ws.root / "artifacts" / "large.txt").write_text(
            "A" * 20000, encoding="utf-8"
        )
        code = main(
            [
                "harness",
                "run",
                "--ws",
                str(ws.root),
                "--driver",
                "agent",
                "--mode",
                "crew",
                "--session-id",
                "e2e-crew",
                "--goal",
                "identify the decoded config marker",
                "--allow-decode-script",
                "--json",
            ]
        )
        out = capsys.readouterr().out
        payload = json.loads(out)
        assert code == 0, payload
        assert payload["ok"] is True
        assert payload["failed"] is False
        assert payload["driver"] == "agent"
        assert payload["stopped_at"] is None
        assert payload["session_id"] == "e2e-crew"
        assert payload["analysis"] == "reports/analysis.md"
        assert payload["notebook"] == "artifacts/harness/e2e-crew/notebook.json"
        assert "triage" in payload["stages_run"]
        assert "decompile:open" in payload["stages_run"]
        assert "strings" in payload["stages_run"]
        assert "report" in payload["stages_run"]

        ws_root = ws.root
        assert (ws_root / "reports/analysis.md").is_file()
        assert (ws_root / "reports/report.md").is_file()
        assert (ws_root / decoded_rel).read_bytes() == plain
        notebook_path = ws_root / "artifacts/harness/e2e-crew/notebook.json"
        assert notebook_path.is_file()
        notebook = json.loads(notebook_path.read_text(encoding="utf-8"))
        assert notebook["schema"] == 1
        assert len(notebook["findings"]) == 1
        finding = notebook["findings"][0]
        assert finding["id"] == "F-1"
        assert finding["category"] == "OBSERVED"
        assert finding["confidence"] == "high"
        assert finding["addresses"] == ["0x401010"]
        assert finding["verification"]["status"] == "confirmed"
        assert finding["verification"]["checked_by"] == "verifier"
        assert finding["verification"]["checked_evidence"][0]["ref"] == decoded_rel
        assert notebook["negative_results"][0]["query"] == "xrefs address=0x401000"
        assert notebook["negative_results"][0]["result"] == "no direct refs"

        spills = list((ws_root / "artifacts/harness/e2e-crew/spills").glob("*.json"))
        assert spills, "read_artifact large output should spill to file"
        assert (ws_root / "artifacts/harness/e2e-crew/spills/0001-read_artifact.json").is_file()

        analysis = (ws_root / "reports/analysis.md").read_text(encoding="utf-8")
        for needle in [
            "OBSERVED",
            "high",
            "confirmed",
            "0x401010",
            "F-1",
            "xrefs address=0x401000",
            "no direct refs",
            "orchestrator",
            "static",
            "verifier",
            "局限",
        ]:
            assert needle in analysis, f"missing {needle} in analysis.md:\n{analysis}"

        manifest = Workspace.open(ws_root).manifest
        assert manifest["harness"]["driver"] == "agent"
        assert manifest["harness"]["last_session"] == "e2e-crew"
        assert manifest["stages"][-1]["id"] == "report"
        assert Workspace.open(ws_root).latest("report")["verification"]["result"] == "pass"

        transcript = [
            json.loads(line)
            for line in (ws_root / payload["transcript"]).read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        kinds = [event["kind"] for event in transcript]
        assert kinds[0] == "session.start"
        assert kinds[-1] == "session.end"
        assert "agent.role_start" in kinds
        assert "agent.tool_call" in kinds
        assert "agent.tool_denied" in kinds
        assert "agent.bootstrap" in kinds
        denied = [e for e in transcript if e["kind"] == "agent.tool_denied"]
        assert any(e["data"].get("tool") == "decompile_query" for e in denied)
        assert any(e["data"].get("tool") == "notebook_update" for e in denied)
        end_event = transcript[-1]
        assert end_event["data"]["failed"] is False
        assert end_event["data"]["extra"]["analysis_report"] == "reports/analysis.md"

        # CLI transcript + notebook actions
        assert main(["harness", "transcript", "--ws", str(ws_root), "--json"]) == 0
        t_payload = json.loads(capsys.readouterr().out)
        assert t_payload["session_id"] == "e2e-crew"
        assert t_payload["events"][-1]["kind"] == "session.end"
        assert main(["harness", "notebook", "--ws", str(ws_root), "--json"]) == 0
        n_payload = json.loads(capsys.readouterr().out)
        assert n_payload["ok"] is True
        assert n_payload["notebook"] == "artifacts/harness/e2e-crew/notebook.json"
        assert n_payload["data"]["findings"][0]["verification"]["status"] == "confirmed"
        assert n_payload["findings"][0]["id"] == "F-1"

        # Protocol-level assertions against the real Rust binary
        assert len(server.requests) == len(responses)
        for req in server.requests:
            assert req["path"].endswith("/chat/completions")
            assert req["headers"].get("authorization") == "Bearer sk-e2e"
            assert req["body"]["model"] == "mock-openai"
            assert req["body"]["messages"][0]["role"] == "system"
        static_reqs = [
            req
            for req in server.requests
            if "Task from orchestrator" in json.dumps(req["body"]["messages"])
        ]
        assert static_reqs, "specialist call not observed in HTTP requests"
        for req in static_reqs:
            tool_names = {t["function"]["name"] for t in req["body"]["tools"]}
            assert "delegate_specialist" not in tool_names
            assert "decode_bytes" in tool_names
        verifier_reqs = [
            req
            for req in server.requests
            if "Findings to verify:" in json.dumps(req["body"]["messages"])
        ]
        assert len(verifier_reqs) == 4
        for req in verifier_reqs:
            tool_names = {t["function"]["name"] for t in req["body"]["tools"]}
            assert "delegate_specialist" not in tool_names
            assert "run_stage" not in tool_names
            assert "decode_bytes" not in tool_names
            serialized = json.dumps(req["body"]["messages"])
            assert "orchestrator final" not in serialized
            assert "static debrief" not in serialized
            assert "decoded config marker at 0x401010" in serialized
    finally:
        server.close()


def test_agent_solo_anthropic_via_mcp(tmp_path):
    responses = [
        _ant_tool(
            "a1",
            "notebook_update",
            {
                "action": "add_finding",
                "summary": "triage artifact observed in workspace",
                "category": "OBSERVED",
                "confidence": "medium",
                "addresses": ["0x401000"],
                "evidence": [{"kind": "artifact", "ref": "artifacts/triage.json"}],
            },
        ),
        _ant_text("solo anthropic final"),
        _ant_tool(
            "a2",
            "notebook_update",
            {
                "action": "verify_finding",
                "finding_id": "F-1",
                "status": "confirmed",
                "note": "triage artifact checked",
                "checked_evidence": [
                    {"kind": "artifact", "ref": "artifacts/triage.json"}
                ],
            },
        ),
        _ant_text("anthropic verifier final"),
    ]
    server = MockLlmServer(responses, provider="anthropic")
    env = _env_copy("anthropic", server.port, "sk-ant-e2e")
    try:
        ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")

        drivers = _mcp_call("xa_harness", {"op": "drivers"}, env)
        assert drivers["ok"] is True
        assert {"agent", "deterministic", "scripted"} <= {
            row["name"] for row in drivers["drivers"]
        }

        run = _mcp_call(
            "xa_harness",
            {
                "op": "run",
                "ws_path": str(ws.root),
                "driver": "agent",
                "params": {
                    "mode": "solo",
                    "goal": "inspect the triage artifact",
                    "provider": "anthropic",
                    "verify_findings": True,
                    "session_id": "mcp-solo",
                },
            },
            env,
        )
        assert run["ok"] is True, run
        assert run["driver"] == "agent"
        assert run["session_id"] == "mcp-solo"
        assert run["stopped_at"] is None
        assert run["analysis"] == "reports/analysis.md"
        assert run["notebook"] == "artifacts/harness/mcp-solo/notebook.json"
        assert (ws.root / "reports/analysis.md").is_file()
        assert (ws.root / "artifacts/harness/mcp-solo/notebook.json").is_file()

        notebook = _mcp_call(
            "xa_harness",
            {
                "op": "notebook",
                "ws_path": str(ws.root),
                "params": {"session_id": "mcp-solo"},
            },
            env,
        )
        assert notebook["ok"] is True
        assert notebook["data"]["findings"][0]["verification"]["status"] == "confirmed"
        assert notebook["findings"][0]["category"] == "OBSERVED"
        ws_manifest = Workspace.open(ws.root).manifest
        assert ws_manifest["harness"]["last_session"] == "mcp-solo"
        assert Workspace.open(ws.root).latest("report")["verification"]["result"] == "pass"

        assert len(server.requests) == len(responses)
        for req in server.requests:
            assert req["path"] == "/v1/messages"
            assert req["headers"].get("x-api-key") == "sk-ant-e2e"
            assert req["headers"].get("anthropic-version") == "2023-06-01"
            assert req["body"]["model"] == "mock-anthropic"
    finally:
        server.close()


def test_agent_freehand_default_cli_and_soft_budget_e2e(tmp_path, monkeypatch, capsys):
    responses = [
        _oai_tool("f1", "run_stage", {"stage": "triage", "params": {}}),
        _oai_tool(
            "f2",
            "notebook_update",
            {
                "action": "add_finding",
                "summary": "triage observed marker at 0x401000",
                "category": "OBSERVED",
                "confidence": "high",
                "addresses": ["0x401000"],
                "evidence": [{"kind": "artifact", "ref": "artifacts/triage.json"}],
            },
        ),
        _oai_text("freehand final: mechanism -> evidence -> limits"),
    ]
    server = MockLlmServer(responses)
    try:
        _llm_env(monkeypatch, provider="openai", port=server.port, api_key="sk-freehand")
        ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
        code = main(
            [
                "harness",
                "run",
                "--ws",
                str(ws.root),
                "--driver",
                "agent",
                "--session-id",
                "e2e-freehand",
                "--max-tool-calls",
                "1",
                "--goal",
                "summarize the triage mechanism",
                "--json",
            ]
        )
        payload = json.loads(capsys.readouterr().out)
        assert code == 0, payload
        assert payload["ok"] is True
        assert payload["failed"] is False
        assert payload["stopped_at"] is None
        assert payload["analysis"] == "reports/analysis.md"
        assert "triage" in payload["stages_run"]
        assert "decompile:open" not in payload["stages_run"]
        assert "strings" not in payload["stages_run"]

        analysis = (ws.root / "reports/analysis.md").read_text(encoding="utf-8")
        assert "## 0. 主模型分析总结" in analysis
        assert "freehand final: mechanism -> evidence -> limits" in analysis
        assert "## 4. 阶段与 NOT_RUN / 局限" in analysis
        context_path = ws.root / "artifacts/harness/e2e-freehand/context.json"
        assert context_path.is_file()
        context = json.loads(context_path.read_text(encoding="utf-8"))
        assert context["total_messages"] >= 1

        transcript = [
            json.loads(line)
            for line in (ws.root / payload["transcript"]).read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        kinds = [event["kind"] for event in transcript]
        assert "agent.budget_notice" in kinds
        assert "agent.bootstrap" not in kinds
        notices = [e for e in transcript if e["kind"] == "agent.budget_notice"]
        assert any(
            e["data"].get("budget_mode") == "soft_only"
            and e["data"].get("dimension") == "tool_calls"
            for e in notices
        )
        role_starts = [e for e in transcript if e["kind"] == "agent.role_start"]
        assert role_starts[0]["data"]["role"] == "freehand"
        assert role_starts[0]["data"]["budget_mode"] == "soft_only"

        assert len(server.requests) == len(responses)
        for req in server.requests:
            body = req["body"]
            assert "FreeHand main investigator" in body["messages"][0]["content"]
            tools = {t["function"]["name"] for t in body["tools"]}
            assert {"run_stage", "verify_findings", "context_manage"} <= tools
            serialized = json.dumps(body["messages"])
            assert "[harness] turn" in serialized
        later = json.dumps(server.requests[1]["body"]["messages"])
        assert "[harness] soft budget notice" in later
    finally:
        server.close()


def test_agent_multi_turn_and_session_resume(tmp_path, monkeypatch, capsys):
    responses = [
        _oai_tool(
            "r1",
            "notebook_update",
            {
                "action": "add_finding",
                "summary": "persisted finding from first turn",
                "category": "OBSERVED",
                "confidence": "high",
                "evidence": [{"kind": "artifact", "ref": "artifacts/evidence.json"}],
            },
        ),
        _oai_text("first answer"),
        _oai_text("second answer"),
    ]
    server = MockLlmServer(responses)
    try:
        _llm_env(monkeypatch, provider="openai", port=server.port, api_key="sk-chat")
        ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
        (ws.root / "artifacts/evidence.json").write_text('{"proof":true}', encoding="utf-8")
        first_code = main(
            [
                "harness",
                "run",
                "--ws",
                str(ws.root),
                "--driver",
                "agent",
                "--mode",
                "freehand",
                "--session-id",
                "chat-sess",
                "--goal",
                "first turn",
                "--json",
            ]
        )
        first_payload = json.loads(capsys.readouterr().out)
        assert first_code == 0, first_payload
        assert first_payload["ok"] is True
        transcript_path = ws.root / first_payload["transcript"]
        first_events = [
            json.loads(line)
            for line in transcript_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

        turns_file = tmp_path / "turns.json"
        turns_file.write_text(
            json.dumps(
                [
                    {"role": "user", "content": "earlier question"},
                    {"role": "assistant", "content": "earlier answer"},
                ]
            ),
            encoding="utf-8",
        )
        second_code = main(
            [
                "harness",
                "run",
                "--ws",
                str(ws.root),
                "--driver",
                "agent",
                "--mode",
                "freehand",
                "--resume",
                "--messages",
                str(turns_file),
                "--goal",
                "second turn",
                "--json",
            ]
        )
        second_payload = json.loads(capsys.readouterr().out)
        assert second_code == 0, second_payload
        assert second_payload["ok"] is True
        assert second_payload["session_id"] == "chat-sess"
        assert second_payload["transcript"] == first_payload["transcript"]

        notebook = json.loads(
            (ws.root / "artifacts/harness/chat-sess/notebook.json").read_text(
                encoding="utf-8"
            )
        )
        assert len(notebook["findings"]) == 1
        assert notebook["goal"] == "second turn"
        conversation = json.loads(
            (ws.root / "artifacts/harness/chat-sess/conversation.json").read_text(
                encoding="utf-8"
            )
        )
        assert any(
            "second answer" in json.dumps(msg, ensure_ascii=False)
            for msg in conversation["messages"]
        )
        second_events = [
            json.loads(line)
            for line in transcript_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert len(second_events) > len(first_events)
        seqs = [event["seq"] for event in second_events]
        assert seqs == sorted(set(seqs))
        assert sum(1 for event in second_events if event["kind"] == "session.start") == 2

        assert len(server.requests) == len(responses)
        second_request = json.dumps(
            server.requests[-1]["body"]["messages"], ensure_ascii=False
        )
        for needle in [
            "earlier question",
            "earlier answer",
            "first answer",
            "Session resumed",
            "second turn",
        ]:
            assert needle in second_request, needle
    finally:
        server.close()


def test_xa_harness_cli_direct_resume_appends_transcript(tmp_path):
    settings = Settings.load()
    exe = settings.repo / "bin" / ("xa-harness.exe" if os.name == "nt" else "xa-harness")
    if not exe.is_file():
        pytest.skip("NOT_RUN (xa-harness binary not built)")
    responses = [_oai_text("direct first answer"), _oai_text("direct second answer")]
    server = MockLlmServer(responses)
    try:
        env = _env_copy("openai", server.port, "sk-direct")
        ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
        base = [
            str(exe),
            "run",
            "--ws",
            str(ws.root),
            "--mode",
            "freehand",
            "--repo",
            str(settings.repo),
            "--model",
            "mock-openai",
            "--provider",
            "openai",
            "--base-url",
            f"http://127.0.0.1:{server.port}",
            "--api-key",
            "sk-direct",
        ]
        first = subprocess.run(
            base
            + ["--session-id", "direct-sess", "--goal", "direct first turn"],
            env=env,
            capture_output=True,
            text=True,
            timeout=90,
        )
        assert first.returncode == 0, first.stdout + first.stderr
        first_out = json.loads(first.stdout)
        assert first_out["failed"] is False

        transcript = ws.root / "artifacts/harness/direct-sess/transcript.jsonl"
        first_events = [
            json.loads(line)
            for line in transcript.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        turns_file = tmp_path / "direct-turns.json"
        turns_file.write_text(
            json.dumps(
                [
                    {"role": "user", "content": "direct extra user"},
                    {"role": "assistant", "content": "direct extra assistant"},
                ]
            ),
            encoding="utf-8",
        )
        second = subprocess.run(
            base
            + [
                "--session-id",
                "direct-sess",
                "--resume",
                "--messages",
                str(turns_file),
                "--goal",
                "direct second turn",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=90,
        )
        assert second.returncode == 0, second.stdout + second.stderr
        second_out = json.loads(second.stdout)
        assert second_out["failed"] is False
        full_conv = ws.root / "artifacts/harness/direct-sess/conversation.full.jsonl"
        assert full_conv.is_file()
        full_text = full_conv.read_text(encoding="utf-8")
        assert "direct first answer" in full_text
        assert "direct second turn" in full_text
        assert "direct extra assistant" in full_text
        full_lines = [line for line in full_text.splitlines() if line.strip()]
        assert len(full_lines) >= 6
        for line in full_lines:
            json.loads(line)
        assert second_out["extra"]["final_response"] == "direct second answer"
        second_events = [
            json.loads(line)
            for line in transcript.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert len(second_events) > len(first_events)
        seqs = [event["seq"] for event in second_events]
        assert seqs == sorted(set(seqs))
        second_request = json.dumps(
            server.requests[-1]["body"]["messages"], ensure_ascii=False
        )
        for needle in [
            "direct first answer",
            "direct extra user",
            "direct extra assistant",
            "Session resumed",
            "direct second turn",
        ]:
            assert needle in second_request, needle
        conversation = json.loads(
            (ws.root / "artifacts/harness/direct-sess/conversation.json").read_text(
                encoding="utf-8"
            )
        )
        assert "direct second answer" in json.dumps(conversation, ensure_ascii=False)
    finally:
        server.close()


def test_agent_missing_llm_config_is_gate(tmp_path, monkeypatch, capsys):
    for key in list(os.environ):
        if key.startswith("XA_LLM_ROLE_") or key in (
            "XA_LLM_API_KEY",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
        ):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("XA_LLM_PROVIDER", "openai")
    monkeypatch.setenv("XA_LLM_MODEL", "gpt-test")
    monkeypatch.setenv("XA_LLM_BASE_URL", "https://api.openai.com/v1")
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    code = main(
        [
            "harness",
            "run",
            "--ws",
            str(ws.root),
            "--driver",
            "agent",
            "--no-bootstrap",
            "--mode",
            "solo",
            "--json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert code == 1
    assert payload["ok"] is False
    assert payload["failed"] is True
    assert payload["stopped_at"] == "llm.config"
    assert "llm.missing_config" in json.dumps(payload)
    assert payload["extra"]["error"]["code"] == "llm.missing_config"
    assert payload["stages_run"] == []


def test_agent_driver_registered_directly(tmp_path, monkeypatch):
    monkeypatch.setenv("XA_LLM_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("XA_LLM_MODEL", "mock")
    monkeypatch.setenv("XA_LLM_API_KEY", "sk-test")
    driver = create_driver("agent", goal="g", mode="solo")
    assert driver.name == "agent"
    assert driver.goal == "g"
    assert driver.mode == "solo"
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    rt = WorkflowRuntime(Settings.load())
    try:
        # A broken xa-harness binary must trip the tool.xa-harness probe gate.
        bogus = tmp_path / "not-a-harness.exe"
        bogus.write_text("not a real binary", encoding="utf-8")
        monkeypatch.setenv("XA_HARNESS", str(bogus))
        rt2 = WorkflowRuntime(Settings.load())
        try:
            result = HarnessSession(
                rt2,
                driver,
                ws=ws,
                policy=ExecutionPolicy(allow_decode_script=True),
                session_id="missing-bin",
            ).run()
            assert result["failed"] is True
            assert result["stopped_at"] == "tool.xa-harness"
            assert "tool.missing" in (result["note"] or "")
        finally:
            rt2.close()
    finally:
        rt.close()


def test_agent_reimpl_workflow_gates_broken_c_and_updates_report(
    tmp_path, monkeypatch, capsys
):
    import shutil

    if not (shutil.which("gcc") or shutil.which("clang")):
        pytest.skip("NOT_RUN (gcc/clang unavailable for reimpl syntax check)")
    broken = (
        "// target: sub_1\n// language: c\n// status: complete\n"
        "// limits: none\nint sub_1(void) { this is not valid c; }\n"
    )
    fixed = (
        "// target: sub_1\n// language: c\n// status: complete\n"
        "// limits: none\nint sub_1(void) { return 1; }\n"
    )
    responses = [
        _oai_tool(
            "d1",
            "delegate_specialist",
            {
                "specialist": "reimpl",
                "task": "reconstruct sub_1 and save artifacts/reimpl/entry.c",
            },
        ),
        _oai_tool(
            "w1",
            "write_artifact",
            {"path": "artifacts/reimpl/entry.c", "content": broken},
        ),
        _oai_text("saved initial draft"),
        _oai_tool(
            "e1",
            "edit_artifact",
            {
                "path": "artifacts/reimpl/entry.c",
                "old_string": "this is not valid c;",
                "new_string": "return 1;",
            },
        ),
        _oai_text("fixed"),
        _oai_text("final parent summary mechanism -> evidence -> limits"),
    ]
    server = MockLlmServer(responses)
    try:
        _llm_env(monkeypatch, provider="openai", port=server.port, api_key="sk-reimpl")
        ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
        code = main(
            [
                "harness",
                "run",
                "--ws",
                str(ws.root),
                "--driver",
                "agent",
                "--mode",
                "freehand",
                "--session-id",
                "reimpl-e2e",
                "--goal",
                "reconstruct sub_1 into artifacts/reimpl/entry.c",
                "--json",
            ]
        )
        payload = json.loads(capsys.readouterr().out)
        assert code == 0, payload
        assert payload["ok"] is True, payload
        assert payload["failed"] is False
        assert (ws.root / "artifacts/reimpl/entry.c").read_text(encoding="utf-8") == fixed
        meta_path = ws.root / "artifacts/reimpl/entry.meta.json"
        assert meta_path.is_file()
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        assert meta["path"] == "artifacts/reimpl/entry.c"
        assert meta["syntax_check"]["status"] == "pass"
        analysis = (ws.root / "reports/analysis.md").read_text(encoding="utf-8")
        assert "### 重实现产物校验 (reimpl)" in analysis
        assert "| Path | Target | Language | Completeness | Metadata | Syntax Check | Detail |" in analysis
        assert "| artifacts/reimpl/entry.c | sub_1 | c | complete | ok | pass" in analysis

        transcript = [
            json.loads(line)
            for line in (ws.root / payload["transcript"]).read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        checks = [
            event["data"]["result"]
            for event in transcript
            if event["kind"] == "agent.reimpl_check" and "result" in event["data"]
        ]
        assert len(checks) >= 2
        assert checks[0]["syntax_check"]["status"] == "fail"
        assert checks[-1]["syntax_check"]["status"] == "pass"
        assert len(server.requests) == len(responses)
        serialized = [
            json.dumps(req["body"]["messages"], ensure_ascii=False)
            for req in server.requests
        ]
        assert any(
            "[harness] Syntax check failed for artifacts/reimpl/entry.c" in text
            for text in serialized
        )
        tool_payloads = []
        for req in server.requests:
            for msg in req["body"]["messages"]:
                if msg.get("role") == "tool":
                    try:
                        tool_payloads.append(json.loads(msg.get("content") or "{}"))
                    except (TypeError, json.JSONDecodeError):
                        continue
        assert any(
            isinstance(payload, dict)
            and payload.get("specialist") == "reimpl"
            and "reimpl_checks" in payload
            for payload in tool_payloads
        )
    finally:
        server.close()


@pytest.mark.parametrize("case", ["pe64", "elf64", "apk"])
def test_agent_artifact_file_tools_roundtrip(
    tmp_path, monkeypatch, capsys, case
):
    import base64
    import hashlib

    sample = _matrix_sample(tmp_path, case)
    raw = sample.read_bytes()
    encoded = base64.b64encode(raw).decode("ascii")
    digest = hashlib.sha256(raw).hexdigest()
    responses = [
        _oai_tool(
            "w1",
            "write_binary_artifact",
            {"path": "artifacts/copy.bin", "data_base64": encoded},
        ),
        _oai_tool(
            "m1",
            "move_artifact",
            {"src": "artifacts/copy.bin", "dst": "artifacts/moved/copy.bin"},
        ),
        _oai_tool(
            "d1",
            "delete_artifact",
            {"path": "artifacts/moved/copy.bin"},
        ),
        _oai_text("artifact tools done"),
    ]
    server = MockLlmServer(responses)
    try:
        _llm_env(monkeypatch, provider="openai", port=server.port, api_key="sk-files")
        ws = Workspace.create(sample, tmp_path / "ws")
        code = main(
            [
                "harness",
                "run",
                "--ws",
                str(ws.root),
                "--driver",
                "agent",
                "--mode",
                "solo",
                "--no-bootstrap",
                "--no-verify",
                "--session-id",
                f"filetools-{case}",
                "--goal",
                "roundtrip binary artifact file tools",
                "--json",
            ]
        )
        payload = json.loads(capsys.readouterr().out)
        assert code == 0, payload
        assert payload["ok"] is True, payload
        assert payload["failed"] is False
        transcript = [
            json.loads(line)
            for line in (ws.root / payload["transcript"]).read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        results = {
            event["data"]["tool"]: event["data"]
            for event in transcript
            if event["kind"] == "agent.tool_result"
        }
        for tool in ("write_binary_artifact", "move_artifact", "delete_artifact"):
            assert tool in results, results
            assert results[tool]["ok"] is True, results[tool]
        assert not (ws.root / "artifacts/copy.bin").exists()
        assert not (ws.root / "artifacts/moved/copy.bin").exists()
        assert len(server.requests) == len(responses)
        request_text = [
            json.dumps(req["body"]["messages"], ensure_ascii=False)
            for req in server.requests
        ]
        assert any(digest in text for text in request_text)
        tool_payloads = []
        for req in server.requests:
            for msg in req["body"]["messages"]:
                if msg.get("role") == "tool":
                    try:
                        tool_payloads.append(json.loads(msg.get("content") or "{}"))
                    except (TypeError, json.JSONDecodeError):
                        continue
        assert any(
            isinstance(payload, dict) and payload.get("deleted") is True
            for payload in tool_payloads
        )
    finally:
        server.close()


def test_agent_loads_bundled_devirt_skill_and_reference(
    tmp_path, monkeypatch, capsys
):
    responses = [
        _oai_tool("s1", "load_skill", {"skill": "vmprotect_devirt"}),
        _oai_tool(
            "s2",
            "load_skill",
            {"skill": "vmprotect_devirt", "reference": "discovery"},
        ),
        _oai_text("loaded vmprotect skill and discovery reference"),
    ]
    server = MockLlmServer(responses)
    try:
        _llm_env(monkeypatch, provider="openai", port=server.port, api_key="sk-skill")
        ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
        code = main(
            [
                "harness",
                "run",
                "--ws",
                str(ws.root),
                "--driver",
                "agent",
                "--mode",
                "solo",
                "--no-bootstrap",
                "--no-verify",
                "--session-id",
                "skill-e2e",
                "--goal",
                "inspect bundled vmprotect skill",
                "--json",
            ]
        )
        payload = json.loads(capsys.readouterr().out)
        assert code == 0, payload
        assert payload["ok"] is True, payload
        assert payload["failed"] is False
        assert len(server.requests) == len(responses)
        first_tools = {
            item["function"]["name"]: item["function"]
            for item in server.requests[0]["body"]["tools"]
        }
        schema = first_tools["load_skill"]["parameters"]["properties"]
        assert "skill" in schema
        assert "reference" in schema
        tool_payloads = []
        for req in server.requests:
            for msg in req["body"]["messages"]:
                if msg.get("role") == "tool":
                    try:
                        tool_payloads.append(json.loads(msg.get("content") or "{}"))
                    except (TypeError, json.JSONDecodeError):
                        continue
        skill_payload = tool_payloads[0]
        assert skill_payload["ok"] is True
        assert skill_payload["skill"]["name"] == "vmprotect_devirt"
        assert "VMProtect Devirtualization" in skill_payload["skill"]["content"]
        assert "capabilities" not in skill_payload
        assert "available" not in skill_payload["skill"]
        listed = next(
            item for item in skill_payload["skills"] if item["name"] == "vmprotect_devirt"
        )
        assert "requires" not in listed
        assert {ref["name"] for ref in skill_payload["skill"]["references"]} >= {
            "discovery",
            "architecture",
        }
        assert "vmp_discover.py" in {
            item["name"] for item in skill_payload["skill"]["scripts"]
        }
        ref_payload = tool_payloads[-1]
        assert ref_payload["skill"].get("reference"), ref_payload
        assert ref_payload["skill"]["reference"]["name"] == "discovery"
        assert "VMProtect" in ref_payload["skill"]["reference"]["content"]
    finally:
        server.close()


@pytest.mark.skipif(
    os.environ.get("XA_LLM_LIVE_TEST") != "1",
    reason="NOT_RUN (set XA_LLM_LIVE_TEST=1 and XA_LLM_API_KEY)",
)
def test_live_llm_smoke(tmp_path, capsys):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    code = main(
        [
            "harness",
            "run",
            "--ws",
            str(ws.root),
            "--driver",
            "agent",
            "--mode",
            "solo",
            "--no-bootstrap",
            "--goal",
            "Briefly summarize the workspace artifact inventory.",
            "--json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["driver"] == "agent"
    assert code in (0, 1)
