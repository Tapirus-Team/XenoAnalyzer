"""Interactive harness chat REPL: piped turns, slash commands, Ctrl+C."""

from __future__ import annotations

import io
import json
import sys

from conftest import pe_gnu_marker

from xenoanalyzer import harness as harness_mod
from xenoanalyzer.cli import main
from xenoanalyzer.config import Settings
from xenoanalyzer.harness_chat import run_chat_repl
from xenoanalyzer.runtime import ExecutionPolicy, WorkflowRuntime
from xenoanalyzer.workspace import Workspace


class _FakeDriver:
    def __init__(self, **kwargs):
        self.name = "agent"
        self.profile = "auto"
        self.kwargs = kwargs
        self.calls = []

    def run_session(self, session):
        self.calls.append({"session_id": session.session_id, **self.kwargs})
        session.append_event(
            "agent.role_start",
            {"role": "freehand", "agent_id": "freehand", "depth": 0},
        )
        return {
            "stages_run": [],
            "stopped_at": None,
            "note": None,
            "failed": False,
            "analysis_report": None,
            "notebook": None,
            "extra": {"final_response": f"reply to {self.kwargs.get('goal')}"},
        }


class _ScriptedStdin:
    def __init__(self, items):
        self.items = list(items)

    def isatty(self):
        return False

    def readline(self):
        if not self.items:
            return ""
        item = self.items.pop(0)
        if isinstance(item, type) and issubclass(item, BaseException):
            raise item()
        if isinstance(item, BaseException):
            raise item
        return item


def test_cli_chat_two_turns_switch_resume_flags(tmp_path, monkeypatch, capsys):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    created = []
    drivers = []

    def fake_create(name, **kwargs):
        assert name == "agent"
        driver = _FakeDriver(**kwargs)
        drivers.append(driver)
        created.append(kwargs)
        return driver

    monkeypatch.setattr(harness_mod, "create_driver", fake_create)
    monkeypatch.setattr(
        sys, "stdin", io.StringIO("first turn\nsecond turn\n/exit\n")
    )
    code = main(
        [
            "harness",
            "chat",
            "--ws",
            str(ws.root),
            "--session-id",
            "chat-cli",
            "--mode",
            "freehand",
        ]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "reply to first turn" in out
    assert "reply to second turn" in out
    assert len(created) == 2
    assert created[0]["resume"] is False
    assert created[1]["resume"] is True
    assert created[0]["goal"] == "first turn"
    assert created[1]["goal"] == "second turn"
    assert created[0]["messages"] is None
    assert drivers[0].calls[0]["session_id"] == "chat-cli"
    assert drivers[1].calls[0]["session_id"] == "chat-cli"
    transcript = ws.root / "artifacts/harness/chat-cli/transcript.jsonl"
    assert transcript.is_file()


def test_chat_initial_goal_and_json_mode(tmp_path, monkeypatch):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    created = []

    def fake_create(name, **kwargs):
        created.append(kwargs)
        return _FakeDriver(**kwargs)

    monkeypatch.setattr(harness_mod, "create_driver", fake_create)
    stdout = io.StringIO()
    stderr = io.StringIO()
    rt = WorkflowRuntime(Settings.load())
    try:
        code = run_chat_repl(
            rt,
            ws,
            driver_kwargs={"messages": None, "mode": "freehand"},
            policy=ExecutionPolicy(),
            session_id="chat-json",
            initial_goal="initial goal",
            json_mode=True,
            stdin=_ScriptedStdin(["/exit\n"]),
            stdout=stdout,
            stderr=stderr,
        )
    finally:
        rt.close()
    assert code == 0
    assert created[0]["goal"] == "initial goal"
    assert created[0]["resume"] is False
    line = json.loads(stdout.getvalue().strip().splitlines()[0])
    assert line["session_id"] == "chat-json"
    assert line["extra"]["final_response"] == "reply to initial goal"


def test_chat_slash_commands_without_llm(tmp_path, monkeypatch, capsys):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    sess_dir = ws.root / "artifacts" / "harness" / "chat-slash"
    sess_dir.mkdir(parents=True, exist_ok=True)
    (sess_dir / "summary.json").write_text(
        json.dumps(
            {
                "session_id": "chat-slash",
                "driver": "agent",
                "stopped_at": None,
                "failed": False,
                "extra": {"findings": 1},
            }
        ),
        encoding="utf-8",
    )
    (sess_dir / "notebook.json").write_text(
        json.dumps({"findings": [{"id": "F-1"}]}), encoding="utf-8"
    )
    lines = [
        json.dumps({"User": "alpha history"}),
        json.dumps({"Assistant": {"content": "beta history", "tool_calls": []}}),
    ]
    (sess_dir / "conversation.full.jsonl").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )
    ws.set_harness_meta(last_session="chat-slash")

    def fail_create(*args, **kwargs):
        raise AssertionError("slash commands must not call the LLM")

    monkeypatch.setattr(harness_mod, "create_driver", fail_create)
    monkeypatch.setattr(
        sys,
        "stdin",
        io.StringIO(
            "\n".join(
                [
                    "/status",
                    "/sessions",
                    "/use chat-slash",
                    "/history 2",
                    "/use missing-id",
                    "/export markdown artifacts/exports/chat.md",
                    "/new",
                    "/unknown",
                    "/help",
                    "/exit",
                ]
            )
            + "\n"
        ),
    )
    code = main(["harness", "chat", "--ws", str(ws.root), "--session-id", "chat-slash"])
    assert code == 0
    out = capsys.readouterr().out
    assert f"workspace: {ws.root}" in out
    assert "session: chat-slash" in out
    assert "resumed: false" in out
    assert "stages: 0" in out
    assert "findings: 1" in out
    assert "archive_messages: 2" in out
    assert "session_id | status | findings | driver" in out
    assert "chat-slash |" in out
    assert "switched to session chat-slash" in out
    assert "[0] user: alpha history" in out
    assert "[1] assistant: beta history" in out
    assert "session not found: missing-id" in out
    assert "new session ses-" in out
    assert "exported 2 messages to artifacts/exports/chat.md" in out
    assert (ws.root / "artifacts/exports/chat.md").is_file()
    assert "unknown command; type /help" in out
    assert "/history [N]" in out


def test_chat_ctrl_c_notice_and_second_interrupt_exit(tmp_path, capsys):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    rt = WorkflowRuntime(Settings.load())
    try:
        stdout = io.StringIO()
        stderr = io.StringIO()
        code = run_chat_repl(
            rt,
            ws,
            driver_kwargs={},
            policy=ExecutionPolicy(),
            session_id="ctrl-c",
            stdin=_ScriptedStdin([KeyboardInterrupt, KeyboardInterrupt]),
            stdout=stdout,
            stderr=stderr,
        )
    finally:
        rt.close()
    assert code == 130
    err = stderr.getvalue()
    assert "interrupted (press Ctrl+C again to exit)" in err
    assert "interrupted twice; exiting" in err

    rt2 = WorkflowRuntime(Settings.load())
    try:
        stdout2 = io.StringIO()
        stderr2 = io.StringIO()
        code2 = run_chat_repl(
            rt2,
            ws,
            driver_kwargs={},
            policy=ExecutionPolicy(),
            session_id="ctrl-c-one",
            stdin=_ScriptedStdin([KeyboardInterrupt, "/exit\n"]),
            stdout=stdout2,
            stderr=stderr2,
        )
    finally:
        rt2.close()
    assert code2 == 0
    assert "interrupted (press Ctrl+C again to exit)" in stderr2.getvalue()
