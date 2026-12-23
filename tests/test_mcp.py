"""The MCP server over stdio: 8-tool surface, round trips, error handling."""

from __future__ import annotations

import asyncio
import json
import sys

from mcp import ClientSession, StdioServerParameters
from conftest import pe_gnu_marker
from mcp.client.stdio import stdio_client

EXPECTED = {
    "xa_catalog",
    "xa_workspace",
    "xa_pipeline",
    "xa_stage",
    "xa_query",
    "xa_report",
    "xa_skill",
    "xa_harness",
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


def test_catalog_and_workspace_round_trip(tmp_path):
    catalog = _payload(_call("xa_catalog", {"include_schemas": False}))
    assert catalog["schema"] == 2
    assert catalog["doctor"]["ok"] is True
    assert set(catalog["doctor"]["features"]) >= {
        "native_decompile",
        "emu_pe",
        "emu_unicorn",
        "pe_unpack_vmp",
        "pe_unpack_themida",
        "tvm_devirt",
        "android",
        "apk_audit_droidsaw",
        "apk_audit_apkparser",
        "apk_audit",
        "capabilities",
        "yara",
    }
    assert "capabilities" in {stage["id"] for stage in catalog["stages"]}
    assert "apk:audit" in {stage["id"] for stage in catalog["stages"]}
    assert {b["name"] for b in catalog["backends"]["decompile"]} == {"mashbox-decomp"}
    assert {"droidsaw", "apkparser"} <= {b["name"] for b in catalog["backends"]["apk_audit"]}
    assert any(plugin["name"] == "core" for plugin in catalog["plugins"])
    assert {
        "vmprotect_devirt",
        "virbox_devirt",
        "themida_devirt",
        "code_virtualizer_devirt",
    } <= {item["name"] for item in catalog["skills"]}
    assert "capabilities" not in catalog
    assert all("requires" not in item for item in catalog["skills"])

    sample = str(pe_gnu_marker())
    init = _payload(_call("xa_workspace", {"op": "init", "sample": sample, "root": str(tmp_path)}))
    assert init["ok"] is True
    ws_path = init["ws"]

    status = _payload(_call("xa_workspace", {"op": "status", "ws_path": ws_path}))
    assert status["ok"] is True
    assert status["active"].startswith("sample/")

    route = _payload(_call("xa_workspace", {"op": "route", "ws_path": ws_path}))
    assert route["ok"] is True

    triage = _payload(_call("xa_stage", {"ws_path": ws_path, "stage": "triage"}))
    assert triage["ok"] is True
    assert triage["status"] == "ok"

    info = _payload(_call("xa_query", {"ws_path": ws_path, "domain": "decompile", "op": "info"}))
    assert info["ok"] is True
    assert info["result"]["functions"] >= 1
    again = _payload(_call("xa_query", {"ws_path": ws_path, "domain": "decompile", "op": "info"}))
    assert again["ok"] is True

    skill = _payload(_call("xa_skill", {"route": "native-x64"}))
    assert skill["ok"] is True
    names = {ref["name"] for ref in skill["references"]}
    assert {"analysis", "capabilities", "native-decompile", "report", "triage", "yara"} <= names
    loaded = _payload(
        _call(
            "xa_skill",
            {"skill": "code_virtualizer_devirt", "reference": "architecture"},
        )
    )
    assert loaded["skill"]["name"] == "code_virtualizer_devirt"
    assert loaded["skill"]["reference"]["name"] == "architecture"
    assert "Code Virtualizer" in loaded["skill"]["content"]
    assert loaded["skill"]["reference"]["content"]

    drivers = _payload(_call("xa_harness", {"op": "drivers"}))
    assert drivers["ok"] is True
    assert {"deterministic", "scripted"} <= {row["name"] for row in drivers["drivers"]}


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
