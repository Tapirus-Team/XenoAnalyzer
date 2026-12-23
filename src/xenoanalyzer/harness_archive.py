"""Read and export Rust harness conversation archives."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from .errors import XaError
from .harness import _safe_session_name
from .workspace import Workspace

_ROLES = ("user", "assistant", "tool")
_MAX_LIMIT = 2000
_CONTENT_CLIP = 524288


def resolve_session_dir(
    ws: Workspace, session_id: str | None, *, error_code: str = "harness.session"
) -> tuple[str, Path]:
    sid = session_id or (ws.manifest.get("harness") or {}).get("last_session")
    if not sid:
        raise XaError(
            "no harness session recorded for this workspace", code=error_code
        )
    sid_str = str(sid)
    safe = _safe_session_name(sid_str)
    return sid_str, ws.artifact_path(f"artifacts/harness/{safe}", mkdir=False)


def normalize_message(raw: dict[str, Any], index: int) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    if "User" in raw:
        return {"index": index, "role": "user", "content": str(raw["User"])}
    if "Assistant" in raw:
        body = raw["Assistant"] if isinstance(raw["Assistant"], dict) else {}
        return {
            "index": index,
            "role": "assistant",
            "content": str(body.get("content") or ""),
            "tool_calls": body.get("tool_calls") or [],
        }
    if "Tool" in raw:
        body = raw["Tool"] if isinstance(raw["Tool"], dict) else {}
        return {
            "index": index,
            "role": "tool",
            "tool_call_id": str(body.get("tool_call_id") or ""),
            "name": str(body.get("name") or ""),
            "content": str(body.get("content") or ""),
        }
    return None


def _searchable_text(msg: dict[str, Any]) -> str:
    parts = [str(msg.get("content") or "")]
    role = msg.get("role")
    if role == "assistant":
        for call in msg.get("tool_calls") or []:
            if isinstance(call, dict):
                parts.append(str(call.get("name") or ""))
                if isinstance(call.get("raw_arguments"), str):
                    parts.append(call["raw_arguments"])
                args = call.get("arguments")
                if isinstance(args, str):
                    parts.append(args)
                else:
                    parts.append(json.dumps(args, ensure_ascii=False, sort_keys=True))
            else:
                parts.append(str(call))
    elif role == "tool":
        parts.append(str(msg.get("name") or ""))
        parts.append(str(msg.get("tool_call_id") or ""))
    return "\n".join(parts)


def _validate_filters(role: str | None, query: str | None) -> re.Pattern[str] | None:
    if role is not None and role not in _ROLES:
        raise XaError(
            f"invalid role {role!r} (expected user|assistant|tool)", code="bad-param"
        )
    if query is None:
        return None
    try:
        return re.compile(query)
    except (re.error, TypeError) as exc:
        raise XaError(f"invalid query regex: {exc}", code="bad-param") from exc


def _collect(
    ws: Workspace,
    session_id: str | None,
    *,
    role: str | None,
    query: str | None,
    offset: int,
    limit: int | None,
) -> dict[str, Any]:
    if offset < 0:
        raise XaError("offset must be >= 0", code="bad-param")
    if limit is not None and not (1 <= limit <= _MAX_LIMIT):
        raise XaError(f"limit must be between 1 and {_MAX_LIMIT}", code="bad-param")
    pattern = _validate_filters(role, query)
    sid, session_dir = resolve_session_dir(ws, session_id, error_code="harness.archive")
    full_path = session_dir / "conversation.full.jsonl"
    legacy_path = session_dir / "conversation.json"
    if full_path.is_file():
        source = "conversation.full.jsonl"
        archive_path = full_path
    elif legacy_path.is_file():
        source = "conversation.json"
        archive_path = legacy_path
    else:
        raise XaError(
            f"conversation archive not found for session {sid}", code="harness.archive"
        )
    archive_rel = f"artifacts/harness/{session_dir.name}/{source}"
    total = 0
    matched = 0
    skipped_lines = 0
    selected: list[dict[str, Any]] = []

    def process_raw(raw: Any) -> None:
        nonlocal total, matched, skipped_lines
        if not isinstance(raw, dict):
            skipped_lines += 1
            return
        msg = normalize_message(raw, total)
        if msg is None:
            skipped_lines += 1
            return
        total += 1
        if role is not None and msg["role"] != role:
            return
        if pattern is not None and not pattern.search(_searchable_text(msg)):
            return
        current = matched
        matched += 1
        if current < offset:
            return
        if limit is not None and len(selected) >= limit:
            return
        selected.append(msg)

    if source == "conversation.full.jsonl":
        with open(archive_path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    raw = json.loads(line)
                except json.JSONDecodeError:
                    skipped_lines += 1
                    continue
                process_raw(raw)
    else:
        try:
            payload = json.loads(archive_path.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise XaError(
                f"conversation archive is invalid JSON: {exc}", code="harness.archive"
            ) from exc
        messages = payload.get("messages") if isinstance(payload, dict) else None
        if not isinstance(messages, list):
            raise XaError(
                "conversation archive has no messages array", code="harness.archive"
            )
        for raw in messages:
            process_raw(raw)

    return {
        "ok": True,
        "ws": str(ws.root),
        "session_id": sid,
        "source": source,
        "archive": archive_rel,
        "total": total,
        "matched": matched,
        "offset": offset,
        "limit": limit if limit is not None else matched,
        "skipped_lines": skipped_lines,
        "messages": selected,
    }


def load_archive_messages(
    ws: Workspace,
    session_id: str | None = None,
    *,
    role: str | None = None,
    query: str | None = None,
    offset: int = 0,
    limit: int = 100,
) -> dict[str, Any]:
    return _collect(
        ws, session_id, role=role, query=query, offset=offset, limit=limit
    )


def _render_markdown(session_id: str, messages: list[dict[str, Any]]) -> str:
    lines = [f"# Session {session_id} Conversation Archive", ""]
    for msg in messages:
        role = msg.get("role") or ""
        heading = f"## [{msg.get('index')}] {role}"
        if role == "tool" and msg.get("name"):
            heading += f" ({msg['name']})"
        lines.append(heading)
        if role == "assistant" and msg.get("tool_calls"):
            names = []
            for call in msg["tool_calls"]:
                if isinstance(call, dict):
                    names.append(str(call.get("name") or "tool"))
                else:
                    names.append(str(call))
            lines.append(f"tool_calls: {', '.join(names)}")
        if role == "tool" and msg.get("tool_call_id"):
            lines.append(f"tool_call_id: {msg['tool_call_id']}")
        lines.append("")
        body = str(msg.get("content") or "")
        fence = "```"
        while fence in body:
            fence += "`"
        lines.append(fence)
        lines.append(body)
        lines.append(fence)
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _write_text_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def export_archive(
    ws: Workspace,
    session_id: str | None = None,
    *,
    fmt: str = "markdown",
    out_path: str | None = None,
    role: str | None = None,
    query: str | None = None,
) -> dict[str, Any]:
    if fmt not in ("markdown", "json", "jsonl"):
        raise XaError(
            f"unsupported export format {fmt!r} (expected markdown|json|jsonl)",
            code="bad-param",
        )
    collected = _collect(
        ws, session_id, role=role, query=query, offset=0, limit=None
    )
    sid = collected["session_id"]
    source = collected["source"]
    messages = collected["messages"]
    if fmt == "markdown":
        rendered = _render_markdown(sid, messages)
    elif fmt == "json":
        rendered = json.dumps(
            {"session_id": sid, "source": source, "messages": messages},
            ensure_ascii=False,
            indent=2,
        )
    else:
        rendered = "".join(
            json.dumps(msg, ensure_ascii=False) + "\n" for msg in messages
        )
    if out_path is not None:
        target = ws.artifact_path(out_path)
        _write_text_atomic(target, rendered)
        try:
            rel = target.relative_to(ws.root.resolve()).as_posix()
        except ValueError:
            rel = out_path.replace("\\", "/")
        return {
            "ok": True,
            "ws": str(ws.root),
            "session_id": sid,
            "format": fmt,
            "out": rel,
            "count": len(messages),
            "bytes": len(rendered.encode("utf-8")),
        }
    return {
        "ok": True,
        "ws": str(ws.root),
        "session_id": sid,
        "format": fmt,
        "count": len(messages),
        "truncated": len(rendered) > _CONTENT_CLIP,
        "content": rendered[:_CONTENT_CLIP],
    }
