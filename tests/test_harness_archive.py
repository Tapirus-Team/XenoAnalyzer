"""Conversation archive query/export and sanitized session lookup."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from conftest import pe_gnu_marker

from xenoanalyzer import mcp_server
from xenoanalyzer.cli import main
from xenoanalyzer.errors import XaError
from xenoanalyzer.harness_archive import (
    export_archive,
    load_archive_messages,
    resolve_session_dir,
)
from xenoanalyzer.workspace import Workspace


def _write_archive(ws: Workspace, sid: str) -> None:
    session_dir = ws.root / "artifacts" / "harness" / sid
    session_dir.mkdir(parents=True, exist_ok=True)
    lines = [
        json.dumps({"User": "hello world"}),
        json.dumps(
            {
                "Assistant": {
                    "content": "SECOND answer",
                    "tool_calls": [
                        {
                            "id": "t1",
                            "name": "read_artifact",
                            "arguments": {"path": "artifacts/a.txt"},
                            "raw_arguments": "{}",
                            "parse_error": None,
                        }
                    ],
                }
            }
        ),
        json.dumps(
            {
                "Tool": {
                    "tool_call_id": "t1",
                    "name": "read_artifact",
                    "content": '{"ok":true}',
                }
            }
        ),
        '{"Assistant": {"content": "partial-tail"',
        json.dumps({"Mystery": {"x": 1}}),
    ]
    (session_dir / "conversation.full.jsonl").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )


def _write_legacy_conversation(ws: Workspace, sid: str) -> None:
    session_dir = ws.root / "artifacts" / "harness" / sid
    session_dir.mkdir(parents=True, exist_ok=True)
    (session_dir / "conversation.json").write_text(
        json.dumps(
            {
                "session_id": sid,
                "messages": [{"User": "legacy hi"}, {"Assistant": {"content": "legacy reply", "tool_calls": []}}],
            }
        ),
        encoding="utf-8",
    )


def test_resolve_session_dir_sanitizes_and_errors(tmp_path):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    sid, path = resolve_session_dir(ws, "bad/session id")
    assert sid == "bad/session id"
    assert path.name == "bad_session_id"
    assert path == ws.root / "artifacts" / "harness" / "bad_session_id"
    with pytest.raises(XaError) as excinfo:
        resolve_session_dir(ws, None, error_code="harness.archive")
    assert excinfo.value.code == "harness.archive"


def test_load_archive_messages_filters_paginates_and_tolerates_corruption(tmp_path):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    _write_archive(ws, "sess-a")
    result = load_archive_messages(ws, "sess-a")
    assert result["ok"] is True
    assert result["source"] == "conversation.full.jsonl"
    assert result["total"] == 3
    assert result["matched"] == 3
    assert result["skipped_lines"] == 2
    assert [m["role"] for m in result["messages"]] == ["user", "assistant", "tool"]
    assert result["messages"][0]["index"] == 0
    assert result["messages"][1]["tool_calls"][0]["name"] == "read_artifact"

    only_assistant = load_archive_messages(ws, "sess-a", role="assistant")
    assert only_assistant["matched"] == 1
    assert only_assistant["messages"][0]["content"] == "SECOND answer"

    queried = load_archive_messages(ws, "sess-a", query="SECOND")
    assert queried["matched"] == 1
    assert queried["messages"][0]["content"] == "SECOND answer"

    tool_query = load_archive_messages(ws, "sess-a", query="read_artifact")
    assert tool_query["matched"] == 2

    page = load_archive_messages(ws, "sess-a", offset=1, limit=1)
    assert page["matched"] == 3
    assert len(page["messages"]) == 1
    assert page["messages"][0]["index"] == 1

    with pytest.raises(XaError) as bad_regex:
        load_archive_messages(ws, "sess-a", query="[")
    assert bad_regex.value.code == "bad-param"
    with pytest.raises(XaError):
        load_archive_messages(ws, "sess-a", role="system")
    with pytest.raises(XaError):
        load_archive_messages(ws, "sess-a", offset=-1)
    with pytest.raises(XaError):
        load_archive_messages(ws, "sess-a", limit=0)
    with pytest.raises(XaError) as missing:
        load_archive_messages(ws, "missing-session")
    assert missing.value.code == "harness.archive"


def test_load_archive_messages_falls_back_to_conversation_json(tmp_path):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    _write_legacy_conversation(ws, "legacy")
    result = load_archive_messages(ws, "legacy")
    assert result["source"] == "conversation.json"
    assert result["total"] == 2
    assert result["messages"][0]["content"] == "legacy hi"
    assert result["messages"][1]["content"] == "legacy reply"


def test_export_archive_formats_output_and_escape(tmp_path):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    _write_archive(ws, "sess-a")

    md = export_archive(ws, "sess-a", fmt="markdown")
    assert md["ok"] is True
    assert md["count"] == 3
    assert "truncated" in md
    assert "# Session sess-a Conversation Archive" in md["content"]
    assert "## [1] assistant" in md["content"]
    assert "SECOND answer" in md["content"]

    js = export_archive(ws, "sess-a", fmt="json")
    parsed = json.loads(js["content"])
    assert parsed["session_id"] == "sess-a"
    assert parsed["source"] == "conversation.full.jsonl"
    assert len(parsed["messages"]) == 3

    jsonl = export_archive(ws, "sess-a", fmt="jsonl")
    rows = [json.loads(line) for line in jsonl["content"].splitlines() if line.strip()]
    assert len(rows) == 3

    out = export_archive(
        ws, "sess-a", fmt="markdown", out_path="artifacts/exports/out.md"
    )
    assert out["ok"] is True
    assert out["out"] == "artifacts/exports/out.md"
    assert out["count"] == 3
    assert out["bytes"] > 0
    assert (ws.root / "artifacts/exports/out.md").is_file()

    with pytest.raises(XaError) as escape:
        export_archive(ws, "sess-a", out_path="../evil.md")
    assert escape.value.code == "path.escape"
    with pytest.raises(XaError) as bad_fmt:
        export_archive(ws, "sess-a", fmt="pdf")
    assert bad_fmt.value.code == "bad-param"


def test_cli_archive_query_export_and_sanitized_transcript_notebook(
    tmp_path, capsys
):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    _write_archive(ws, "sess-a")
    code = main(
        [
            "harness",
            "archive",
            "--ws",
            str(ws.root),
            "--session-id",
            "sess-a",
            "--query",
            "SECOND",
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["matched"] == 1
    assert payload["source"] == "conversation.full.jsonl"
    assert payload["messages"][0]["content"] == "SECOND answer"

    code = main(
        [
            "harness",
            "archive",
            "--ws",
            str(ws.root),
            "--session-id",
            "sess-a",
            "--export",
            "markdown",
            "--out",
            "artifacts/exports/cli.md",
            "--json",
        ]
    )
    assert code == 0
    exported = json.loads(capsys.readouterr().out)
    assert exported["out"] == "artifacts/exports/cli.md"
    assert (ws.root / "artifacts/exports/cli.md").is_file()

    raw_sid = "custom/session id"
    safe_dir = ws.root / "artifacts" / "harness" / "custom_session_id"
    safe_dir.mkdir(parents=True, exist_ok=True)
    (safe_dir / "transcript.jsonl").write_text(
        json.dumps({"seq": 1, "kind": "session.start", "data": {}}) + "\n",
        encoding="utf-8",
    )
    (safe_dir / "notebook.json").write_text(
        json.dumps({"findings": [{"id": "F-1"}]}), encoding="utf-8"
    )
    ws.set_harness_meta(last_session=raw_sid)
    code = main(
        [
            "harness",
            "transcript",
            "--ws",
            str(ws.root),
            "--session-id",
            raw_sid,
            "--json",
        ]
    )
    assert code == 0
    transcript = json.loads(capsys.readouterr().out)
    assert transcript["session_id"] == raw_sid
    assert transcript["transcript"] == "artifacts/harness/custom_session_id/transcript.jsonl"
    assert len(transcript["events"]) == 1
    code = main(
        ["harness", "notebook", "--ws", str(ws.root), "--session-id", raw_sid, "--json"]
    )
    assert code == 0
    notebook = json.loads(capsys.readouterr().out)
    assert notebook["notebook"] == "artifacts/harness/custom_session_id/notebook.json"
    assert notebook["findings"][0]["id"] == "F-1"


def test_mcp_harness_archive_and_sanitized_transcript(tmp_path, monkeypatch):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    _write_archive(ws, "sess-a")
    raw_sid = "mcp/bad id"
    safe_dir = ws.root / "artifacts" / "harness" / "mcp_bad_id"
    safe_dir.mkdir(parents=True, exist_ok=True)
    (safe_dir / "transcript.jsonl").write_text(
        json.dumps({"seq": 1, "kind": "session.start", "data": {}}) + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(mcp_server, "_runtime", SimpleNamespace())

    result = mcp_server.xa_harness(
        op="archive",
        ws_path=str(ws.root),
        params={"session_id": "sess-a", "query": "SECOND"},
    )
    assert result["ok"] is True
    assert result["matched"] == 1
    assert result["messages"][0]["content"] == "SECOND answer"

    exported = mcp_server.xa_harness(
        op="archive",
        ws_path=str(ws.root),
        params={"session_id": "sess-a", "export": "jsonl"},
    )
    assert exported["ok"] is True
    assert exported["format"] == "jsonl"
    assert exported["count"] == 3

    transcript = mcp_server.xa_harness(
        op="transcript",
        ws_path=str(ws.root),
        params={"session_id": raw_sid},
    )
    assert transcript["ok"] is True
    assert transcript["session_id"] == raw_sid
    assert transcript["transcript"] == "artifacts/harness/mcp_bad_id/transcript.jsonl"
