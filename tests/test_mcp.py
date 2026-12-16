"""The MCP server over stdio: tool surface, a real call, and error handling."""

from __future__ import annotations

import asyncio
import json
import sys

from mcp import ClientSession, StdioServerParameters
from conftest import pe_gnu_marker
from mcp.client.stdio import stdio_client

EXPECTED = {
    "xa_doctor",
    "xa_init",
    "xa_status",
    "xa_triage",
    "xa_route",
    "xa_strings",
    "xa_unpack",
    "xa_devirt",
    "xa_emu",
    "xa_fd",
    "xa_apk",
    "xa_yara_suggest",
    "xa_yara_compile",
    "xa_yara_scan",
    "xa_yara_validate",
    "xa_report",
    "xa_pipeline",
}

CALL_TIMEOUT = 120


def _params() -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable,
        args=["-c", "from xenoanalyzer.mcp_server import main; main()"],
    )


def _call(name: str, args: dict):
    async def run():
        async with stdio_client(_params()) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                return await session.call_tool(name, args)

    return asyncio.run(asyncio.wait_for(run(), timeout=CALL_TIMEOUT))


def _tools():
    async def run():
        async with stdio_client(_params()) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                return await session.list_tools()

    return asyncio.run(asyncio.wait_for(run(), timeout=CALL_TIMEOUT))


def _payload(result) -> dict:
    assert not result.isError, result.content
    text = result.content[0].text
    return json.loads(text)


def test_tool_surface():
    tools = _tools()
    names = {tool.name for tool in tools.tools}
    assert names == EXPECTED
    assert all(tool.description for tool in tools.tools)


def test_doctor_and_workspace_round_trip(tmp_path):
    doctor = _payload(_call("xa_doctor", {}))
    assert doctor["ok"] is True
    assert set(doctor["features"]) == {
        "native_decompile",
        "emu_pe",
        "emu_unicorn",
        "pe_unpack_vmp",
        "pe_unpack_themida",
        "tvm_devirt",
        "android",
        "yara",
    }

    sample = str(pe_gnu_marker())
    init = _payload(_call("xa_init", {"sample": sample, "root": str(tmp_path)}))
    assert init["ok"] is True
    ws_path = init["ws"]

    status = _payload(_call("xa_status", {"ws_path": ws_path}))
    assert status["ok"] is True
    assert status["active"].startswith("sample/")

    triage = _payload(_call("xa_triage", {"ws_path": ws_path}))
    assert triage["ok"] is True
    assert triage["recommended_route"] == "native-x64"

    info = _payload(_call("xa_fd", {"ws_path": ws_path, "op": "info"}))
    assert info["ok"] is True
    assert info["result"]["functions"] >= 1
    again = _payload(_call("xa_fd", {"ws_path": ws_path, "op": "info"}))
    assert again["ok"] is True


def test_unknown_tool_is_an_error():
    async def run():
        async with stdio_client(_params()) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                return await session.call_tool("xa_nope", {})

    try:
        result = asyncio.run(asyncio.wait_for(run(), timeout=CALL_TIMEOUT))
    except Exception as exc:  # the SDK raises on protocol errors
        assert "xa_nope" in str(exc) or "not found" in str(exc).lower()
        return
    assert result.isError
