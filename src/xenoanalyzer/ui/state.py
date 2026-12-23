from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from ..errors import XaError
from ..harness import _safe_session_name
from ..util import ensure_under

_NOT_NOTE_ID = re.compile(r"[^A-Za-z0-9_.:-]")
_SPECIALIST_ROLES = {"recon", "static", "reimpl", "dynamic", "apk", "signature"}

WIZARD_FIELD_KEYS = {
    "launch-sample": "sample",
    "launch-goal": "goal",
    "launch-model": "model",
    "launch-base-url": "base_url",
    "launch-messages": "messages",
}
INPUT_FIELD_NODE_KEYS = {
    "steer": "steer-input",
    "workspace-search": "workspace-search",
    "quick": "quick-input",
    "quick-picker": "quick-picker-input",
    "launch-sample": "launch-sample-input",
    "launch-goal": "launch-goal-input",
    "launch-model": "launch-model-input",
    "launch-base-url": "launch-base-url-input",
    "launch-messages": "launch-messages-input",
}
QUICK_SAMPLE_SUFFIXES = (
    ".exe",
    ".dll",
    ".sys",
    ".elf",
    ".so",
    ".apk",
    ".dex",
    ".bin",
    ".tvm0",
    ".zip",
)


def quick_picker_entries(
    directory: str | Path, query: str = "", *, limit: int = 200
) -> list[dict[str, Any]]:
    """Filesystem entries for the @ sample picker, resolving path-like queries."""
    base = Path(directory or Path.cwd()).expanduser()
    text = str(query or "").strip()
    if text:
        candidate = Path(text).expanduser()
        path_like = (
            candidate.is_absolute()
            or text.startswith(("~", ".", "/", "\\"))
            or "/" in text
            or "\\" in text
        )
        if path_like:
            if candidate.is_file():
                resolved = candidate.resolve()
                return [
                    {
                        "name": resolved.name,
                        "path": str(resolved),
                        "detail": str(resolved),
                        "is_dir": False,
                        "parent": False,
                    }
                ]
            if candidate.is_dir():
                base = candidate
                text = ""
            elif candidate.parent.is_dir():
                base = candidate.parent
                text = candidate.name
    entries: list[dict[str, Any]] = []
    try:
        children = list(base.iterdir())
    except OSError:
        children = []
    needle = text.lower()
    for child in children:
        if child.name.startswith("."):
            continue
        if needle and needle not in child.name.lower():
            continue
        try:
            is_dir = child.is_dir()
            resolved = str(child.resolve())
        except OSError:
            continue
        entries.append(
            {
                "name": child.name,
                "path": resolved,
                "detail": resolved,
                "is_dir": is_dir,
                "parent": False,
            }
        )
    def _rank(item: dict[str, Any]) -> tuple[int, str]:
        if item["is_dir"]:
            return (1, item["name"].lower())
        if Path(item["name"]).suffix.lower() in QUICK_SAMPLE_SUFFIXES:
            return (0, item["name"].lower())
        return (2, item["name"].lower())

    entries.sort(key=_rank)
    if base.parent != base:
        try:
            entries.append(
                {
                    "name": "..",
                    "path": str(base.parent.resolve()),
                    "detail": "parent directory",
                    "is_dir": True,
                    "parent": True,
                }
            )
        except OSError:
            pass
    return entries[:limit]


def _utf16_len(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2


def _utf16_to_index(text: str, units: int) -> int:
    target = max(0, min(int(units), _utf16_len(text)))
    consumed = 0
    for index, char in enumerate(text):
        width = 2 if ord(char) > 0xFFFF else 1
        if consumed + width > target:
            return index
        consumed += width
        if consumed == target:
            return index + 1
    return len(text)


def _index_to_utf16(text: str, index: int) -> int:
    return _utf16_len(text[: max(0, min(index, len(text)))])


@dataclass
class WorkspaceRow:
    root: Path
    name: str
    sample: str
    format: str
    arch: str
    route: str | None
    stage_count: int
    last_session: str | None
    session_status: str | None
    findings_count: int
    updated_at: float

    @property
    def ws(self) -> Path:
        return self.root

    @property
    def stages(self) -> int:
        return self.stage_count

    @property
    def findings(self) -> int:
        return self.findings_count


@dataclass
class AgentInfo:
    agent_id: str
    role: str
    parent_id: str | None = None
    depth: int = 0
    status: str = "pending"
    task: str = ""
    model: str = ""
    active_tool: str | None = None
    active_tool_call_id: str | None = None
    active_tool_started: float | None = None
    retry: dict[str, Any] | None = None
    context_chars: int = 0
    context_limit: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    steps: int = 0
    tool_calls: int = 0
    findings_added: list[str] = field(default_factory=list)
    stages_run: list[str] = field(default_factory=list)
    stop_reason: str | None = None
    started_at: float | None = None
    ended_at: float | None = None
    took_ms: float | None = None
    last_message: str = ""
    budget_mode: str = "soft_only"
    max_steps: int = 0
    max_tool_calls: int = 0
    soft_notices: int = 0
    last_budget_notice: str = ""

    @property
    def tokens(self) -> int:
        return int(self.input_tokens or 0) + int(self.output_tokens or 0)


@dataclass
class CommEntry:
    id: str
    kind: str
    from_agent: str
    to_agent: str
    topic: str = ""
    body: str = ""
    ts: str = ""
    reply_to: str | None = None
    call_id: str | None = None
    specialist: str = ""
    status: str = "done"
    ok: bool | None = None
    stop_reason: str | None = None
    findings_added: list[str] = field(default_factory=list)
    stages_run: list[str] = field(default_factory=list)
    task: str = ""


@dataclass
class ToolInfo:
    call_id: str
    agent_id: str
    role: str
    tool: str
    args: dict[str, Any] = field(default_factory=dict)
    status: str = "running"
    started_at: float | None = None
    ended_at: float | None = None
    took_ms: float | None = None
    ok: bool | None = None
    code: str | None = None
    spill: str | None = None
    truncated: bool = False
    result: dict[str, Any] | None = None


def _empty_notebook() -> dict[str, list[dict[str, Any]]]:
    return {
        "questions": [],
        "hypotheses": [],
        "findings": [],
        "leads": [],
        "negative_results": [],
    }


def _launch_defaults() -> dict[str, Any]:
    return {
        "sample": "",
        "workspace": "",
        "resume": False,
        "session_id": "",
        "messages": "",
        "mode": "freehand",
        "profile": "auto",
        "goal": "",
        "model": "",
        "provider": "",
        "base_url": "",
        "bootstrap": False,
        "verify_findings": False,
        "hard_budget": False,
        "auto_compact": False,
        "allow_decode_script": False,
        "allow_host_exec": False,
    }


def _ts_seconds(value: Any) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str) and value:
        try:
            return datetime.fromisoformat(value).timestamp()
        except ValueError:
            pass
    return time.time()


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None


def _playbook_for_route(route: str | None) -> str:
    value = str(route or "unknown").lower()
    if value == "needs_human":
        return "needs_human"
    if "vmp" in value:
        return "vmp"
    if "themida" in value:
        return "themida"
    if "tvm" in value:
        return "tvm"
    if "apk" in value:
        return "apk"
    if value.startswith("native"):
        return "native"
    return "unknown"


def _route_from_manifest(manifest: dict[str, Any]) -> str | None:
    route: str | None = None
    for stage in manifest.get("stages") or []:
        if not isinstance(stage, dict):
            continue
        if stage.get("id") in ("triage", "triage:dump"):
            data = stage.get("data") if isinstance(stage.get("data"), dict) else {}
            value = data.get("recommended_route")
            if isinstance(value, str) and value:
                route = value
    return route


def _session_status(summary: dict[str, Any] | None) -> str | None:
    if not isinstance(summary, dict):
        return None
    stopped = summary.get("stopped_at")
    if isinstance(stopped, str) and stopped:
        return stopped
    if summary.get("failed"):
        return "failed"
    return "completed"


def _session_dir(ws_root: Path, session_id: str) -> Path:
    return ws_root / "artifacts" / "harness" / _safe_session_name(session_id)


def list_sessions(ws_root: Path) -> list[dict[str, Any]]:
    root = Path(ws_root) / "artifacts" / "harness"
    if not root.is_dir():
        return []
    rows: list[dict[str, Any]] = []
    for child in root.iterdir():
        if not child.is_dir():
            continue
        summary_path = child / "summary.json"
        transcript_path = child / "transcript.jsonl"
        notebook_path = child / "notebook.json"
        if not (summary_path.is_file() or transcript_path.is_file() or notebook_path.is_file()):
            continue
        summary = _read_json(summary_path) if summary_path.is_file() else None
        summary = summary if isinstance(summary, dict) else {}
        notebook = _read_json(notebook_path) if notebook_path.is_file() else None
        notebook = notebook if isinstance(notebook, dict) else {}
        findings = summary.get("extra", {}).get("findings") if isinstance(summary.get("extra"), dict) else None
        if not isinstance(findings, int):
            findings = len(notebook.get("findings") or [])
        latest = max(
            (p.stat().st_mtime for p in (summary_path, transcript_path, notebook_path) if p.is_file()),
            default=child.stat().st_mtime,
        )
        rows.append(
            {
                "session_id": str(summary.get("session_id") or child.name),
                "dir": child,
                "status": _session_status(summary),
                "stopped_at": summary.get("stopped_at"),
                "failed": bool(summary.get("failed")),
                "driver": summary.get("driver") or "agent",
                "profile": summary.get("profile") or "auto",
                "findings": findings,
                "mtime": latest,
            }
        )
    rows.sort(key=lambda row: float(row["mtime"]), reverse=True)
    return rows


def load_session_preview(
    ws_root: Path, session_id: str, limit: int = 8
) -> list[dict[str, Any]]:
    from ..harness_archive import load_archive_messages
    from ..workspace import Workspace

    try:
        ws = Workspace.open(ws_root)
        result = load_archive_messages(
            ws, session_id, limit=max(1, min(int(limit), 2000))
        )
        return list(result.get("messages") or [])
    except XaError:
        return []


def scan_workspaces(workspaces_root: Path) -> list[WorkspaceRow]:
    root = Path(workspaces_root).expanduser()
    if not root.is_dir():
        return []
    rows: list[WorkspaceRow] = []
    for child in root.iterdir():
        if not child.is_dir():
            continue
        manifest_path = child / "manifest.json"
        if not manifest_path.is_file():
            continue
        manifest = _read_json(manifest_path)
        if not isinstance(manifest, dict):
            continue
        sample = manifest.get("sample") if isinstance(manifest.get("sample"), dict) else {}
        stages = manifest.get("stages") if isinstance(manifest.get("stages"), list) else []
        harness = manifest.get("harness") if isinstance(manifest.get("harness"), dict) else {}
        last_session = harness.get("last_session")
        last_session = str(last_session) if last_session else None
        status: str | None = None
        findings = 0
        summary = None
        if last_session:
            sdir = _session_dir(child, last_session)
            raw_summary = _read_json(sdir / "summary.json")
            if isinstance(raw_summary, dict):
                summary = raw_summary
                status = _session_status(summary)
                extra = summary.get("extra") if isinstance(summary.get("extra"), dict) else {}
                if isinstance(extra.get("findings"), int):
                    findings = int(extra["findings"])
            notebook = _read_json(sdir / "notebook.json")
            if isinstance(notebook, dict) and not isinstance(
                (summary or {}).get("extra", {}).get("findings"), int
            ):
                findings = len(notebook.get("findings") or [])
        if status is None:
            sessions = list_sessions(child)
            if sessions:
                latest = sessions[0]
                status = str(latest.get("status") or "") or None
                if not findings:
                    findings = int(latest.get("findings") or 0)
                if last_session is None:
                    last_session = str(latest.get("session_id") or "") or None
        route = _route_from_manifest(manifest)
        rows.append(
            WorkspaceRow(
                root=child.resolve(),
                name=child.name,
                sample=str(sample.get("original_name") or sample.get("workspace_path") or child.name),
                format=str(sample.get("format") or "unknown"),
                arch=str(sample.get("arch") or "unknown"),
                route=route,
                stage_count=len(stages),
                last_session=last_session,
                session_status=status,
                findings_count=findings,
                updated_at=manifest_path.stat().st_mtime,
            )
        )
    rows.sort(key=lambda row: row.updated_at, reverse=True)
    return rows


def read_workspace_preview(
    ws_root: Path, rel_path: str, limit: int = 65536
) -> str:
    text_path = str(rel_path)
    if (
        not text_path
        or text_path.startswith(("/", "\\"))
        or re.match(r"^[A-Za-z]:", text_path)
        or Path(text_path).is_absolute()
    ):
        raise XaError(f"path outside workspace: {rel_path}", code="path.escape")
    if any(segment == ".." for segment in re.split(r"[\\/]", text_path)):
        raise XaError(f"path outside workspace: {rel_path}", code="path.escape")
    path = ensure_under(ws_root, text_path)
    if not path.is_file():
        raise XaError(f"not a workspace file: {rel_path}", code="workspace.missing")
    data = path.read_bytes()[: max(int(limit), 0)]
    return data.decode("utf-8", errors="replace")


def _normalize_notebook(raw: Any) -> dict[str, list[dict[str, Any]]]:
    out = _empty_notebook()
    if not isinstance(raw, dict):
        return out
    for key in out:
        value = raw.get(key)
        if isinstance(value, list):
            out[key] = [dict(item) for item in value if isinstance(item, dict)]
    return out


def _normalize_finding(finding: dict[str, Any]) -> dict[str, Any]:
    item = dict(finding)
    verification = item.get("verification")
    if not isinstance(verification, dict):
        verification = {}
    verification = dict(verification)
    verification.setdefault("status", "unverified")
    verification.setdefault("checked_by", None)
    verification.setdefault("note", None)
    verification.setdefault("checked_evidence", [])
    item["verification"] = verification
    item.setdefault("evidence", [])
    item.setdefault("addresses", [])
    item.setdefault("category", "UNKNOWN")
    item.setdefault("confidence", "low")
    item.setdefault("created_by", "")
    return item


def _upsert_by_id(items: list[dict[str, Any]], value: dict[str, Any], key: str = "id") -> None:
    ident = value.get(key)
    if ident:
        for index, existing in enumerate(items):
            if existing.get(key) == ident:
                items[index] = value
                return
    items.append(value)


def _mermaid_status(status: str | None) -> str:
    value = str(status or "").lower()
    if value in {"ok", "done", "success", "completed", "complete", "passed"}:
        return "ok"
    if value in {"failed", "error", "fail", "aborted", "cancelled"}:
        return "failed"
    if value in {"running", "active"}:
        return "running"
    return "pending"


def _mermaid_label(text: str) -> str:
    return str(text).replace('"', "'").replace("\n", "\\n")


def _mermaid_id(prefix: str, raw: str) -> str:
    cleaned = _NOT_NOTE_ID.sub("_", raw)
    if not cleaned or not cleaned[0].isalpha():
        cleaned = f"{prefix}_{cleaned}"
    return cleaned


@dataclass
class UiState:
    workspaces_root: Path = field(default_factory=lambda: Path("workspaces"))
    ws_root: Path | None = None
    session_id: str = ""
    driver: str = "agent"
    profile: str = "auto"
    mode: str = "freehand"
    goal: str = ""
    route: str | None = None
    playbook: str | None = None
    final_summary: str = ""
    manifest: dict[str, Any] = field(default_factory=dict)
    summary: dict[str, Any] = field(default_factory=dict)
    analysis_text: str = ""
    report_text: str = ""
    active: bool = False
    paused: bool = False
    stopped_at: str | None = None
    failed: bool = False
    exit_code: int | None = None
    note: str | None = None
    started_at: float | None = None
    ended_at: float | None = None
    bootstrap_stages: list[dict[str, Any]] = field(default_factory=list)
    agents: dict[str, AgentInfo] = field(default_factory=dict)
    agent_order: list[str] = field(default_factory=list)
    comms: list[CommEntry] = field(default_factory=list)
    tools: dict[str, ToolInfo] = field(default_factory=dict)
    tool_order: list[str] = field(default_factory=list)
    notebook: dict[str, list[dict[str, Any]]] = field(default_factory=_empty_notebook)
    pending_approvals: dict[str, dict[str, Any]] = field(default_factory=dict)
    approval_resolutions: dict[str, dict[str, Any]] = field(default_factory=dict)
    artifacts: list[str] = field(default_factory=list)
    workspaces: list[WorkspaceRow] = field(default_factory=list)
    sessions: list[dict[str, Any]] = field(default_factory=list)
    active_tab: str = "cockpit"
    selected_agent: str | None = None
    comm_filter: str = "all"
    comm_role_filter: str = "all"
    notebook_filter: str = "findings"
    notebook_status_filter: str = "all"
    selected_note_id: str | None = None
    report_tab: str = "analysis"
    selected_artifact: str | None = None
    report_comments: list[dict[str, Any]] = field(default_factory=list)
    workspace_query: str = ""
    selected_workspace: str | None = None
    selected_session: str | None = None
    launch_wizard_open: bool = False
    launch_wizard: dict[str, Any] = field(default_factory=_launch_defaults)
    quick_draft: str = ""
    quick_picker_open: bool = False
    quick_picker_dir: str = ""
    quick_picker_query: str = ""
    quick_picker_selected: int = 0
    inspector: dict[str, Any] | None = None
    steer_draft: str = ""
    steer_target: str | None = None
    focused_field: str | None = None
    field_cursor: dict[str, int] = field(default_factory=dict)
    mouse: bool = False
    notice: dict[str, Any] | None = None

    def _reset_runtime(self) -> None:
        self.session_id = ""
        self.driver = "agent"
        self.profile = "auto"
        self.mode = "freehand"
        self.goal = ""
        self.route = None
        self.playbook = None
        self.final_summary = ""
        self.manifest = {}
        self.summary = {}
        self.analysis_text = ""
        self.report_text = ""
        self.active = False
        self.paused = False
        self.stopped_at = None
        self.failed = False
        self.exit_code = None
        self.note = None
        self.started_at = None
        self.ended_at = None
        self.bootstrap_stages = []
        self.agents = {}
        self.agent_order = []
        self.comms = []
        self.tools = {}
        self.tool_order = []
        self.notebook = _empty_notebook()
        self.pending_approvals = {}
        self.approval_resolutions = {}
        self.artifacts = []
        self.selected_agent = None
        self.selected_note_id = None
        self.selected_artifact = None
        self.quick_draft = ""
        self.quick_picker_open = False
        self.quick_picker_query = ""
        self.quick_picker_selected = 0
        self.steer_draft = ""
        self.steer_target = None
        self.focused_field = None
        self.field_cursor = {}

    def reset_runtime(self) -> None:
        self._reset_runtime()

    def field_value(self, field: str) -> str:
        if field == "steer":
            return self.steer_draft
        if field == "workspace-search":
            return self.workspace_query
        if field == "quick":
            return self.quick_draft
        if field == "quick-picker":
            return self.quick_picker_query
        key = WIZARD_FIELD_KEYS.get(field)
        if key:
            return str(self.launch_wizard.get(key) or "")
        return ""

    def open_quick_picker(self, query: str = "") -> None:
        if not self.quick_picker_dir:
            self.quick_picker_dir = str(Path.cwd())
        self.quick_picker_open = True
        self.quick_picker_query = query
        self.quick_picker_selected = 0
        self.focused_field = "quick-picker"
        self.field_cursor["quick-picker"] = _utf16_len(query)

    def set_field_value(self, field: str, value: str, cursor: int | None = None) -> None:
        previous = self.quick_draft if field == "quick" else ""
        if field == "steer":
            self.steer_draft = value
        elif field == "workspace-search":
            self.workspace_query = value
        elif field == "quick":
            self.quick_draft = value
        elif field == "quick-picker":
            self.quick_picker_query = value
            self.quick_picker_selected = 0
        elif field in WIZARD_FIELD_KEYS:
            self.launch_wizard[WIZARD_FIELD_KEYS[field]] = value
        units = _utf16_len(value) if cursor is None else max(0, min(int(cursor), _utf16_len(value)))
        self.field_cursor[field] = units
        if (
            field == "quick"
            and not self.quick_picker_open
            and value.count("@") > previous.count("@")
        ):
            index = value.rfind("@")
            tail = value[index + 1 :]
            self.quick_draft = value[:index] + value[index + 1 :]
            self.field_cursor[field] = max(
                0, min(units - 1, _utf16_len(self.quick_draft))
            )
            self.open_quick_picker(tail)

    def focus_field(self, field: str, cursor: int | None = None) -> None:
        self.focused_field = field
        if cursor is not None:
            self.field_cursor[field] = max(
                0, min(int(cursor), _utf16_len(self.field_value(field)))
            )
        elif field not in self.field_cursor:
            self.field_cursor[field] = _utf16_len(self.field_value(field))

    def insert_field_text(self, field: str, text: str) -> None:
        value = self.field_value(field)
        cursor = self.field_cursor.get(field)
        if cursor is None:
            cursor = _utf16_len(value)
        index = _utf16_to_index(value, cursor)
        new_value = value[:index] + text + value[index:]
        self.set_field_value(
            field, new_value, cursor=_index_to_utf16(new_value, index + len(text))
        )

    def backspace_field(self, field: str) -> None:
        value = self.field_value(field)
        cursor = self.field_cursor.get(field)
        if cursor is None:
            cursor = _utf16_len(value)
        index = _utf16_to_index(value, cursor)
        if index <= 0:
            return
        new_value = value[: index - 1] + value[index:]
        self.set_field_value(field, new_value, cursor=_index_to_utf16(new_value, index - 1))

    def clear_field(self, field: str) -> None:
        self.set_field_value(field, "", cursor=0)

    def apply_field_edit(self, field: str, event: Any) -> bool:
        value = self.field_value(field)
        expected_len = getattr(event, "len", None)
        if isinstance(expected_len, int) and expected_len != _utf16_len(value):
            return False
        raw_from = getattr(event, "from_", None)
        raw_to = getattr(event, "to", None)
        if not isinstance(raw_from, int):
            raw_from = _utf16_len(value)
        if not isinstance(raw_to, int):
            raw_to = raw_from
        start = _utf16_to_index(value, raw_from)
        end = _utf16_to_index(value, raw_to)
        if end < start:
            start, end = end, start
        text = getattr(event, "text", None)
        inserted = str(text) if isinstance(text, str) else ""
        new_value = value[:start] + inserted + value[end:]
        cursor = getattr(event, "cursor", None)
        if not isinstance(cursor, int):
            cursor = _index_to_utf16(new_value, start + len(inserted))
        self.set_field_value(field, new_value, cursor=cursor)
        return True

    def scan_workspaces(self, workspaces_root: Path | None = None) -> list[WorkspaceRow]:
        if workspaces_root is not None:
            self.workspaces_root = Path(workspaces_root)
        self.workspaces = scan_workspaces(self.workspaces_root)
        return self.workspaces

    def refresh_outputs(self) -> None:
        if self.ws_root is None:
            return
        ws = self.ws_root
        self.analysis_text = self._read_optional(ws / "reports" / "analysis.md")
        self.report_text = self._read_optional(ws / "reports" / "report.md")
        artifact_files: list[str] = []
        for base in (ws / "artifacts", ws / "reports"):
            if not base.is_dir():
                continue
            for path in sorted(base.rglob("*")):
                if path.is_file():
                    try:
                        artifact_files.append(path.relative_to(ws).as_posix())
                    except ValueError:
                        continue
                if len(artifact_files) >= 500:
                    break
        self.artifacts = artifact_files
        self.sessions = list_sessions(ws)
        if self.session_id:
            sdir = _session_dir(ws, self.session_id)
            notebook = _read_json(sdir / "notebook.json")
            if isinstance(notebook, dict):
                self.notebook = _normalize_notebook(notebook)
                self.notebook["findings"] = [
                    _normalize_finding(item)
                    for item in self.notebook.get("findings", [])
                ]
            comments = _read_json(sdir / "ui-comments.json")
            if isinstance(comments, dict) and isinstance(comments.get("comments"), list):
                self.report_comments = [
                    dict(item)
                    for item in comments["comments"]
                    if isinstance(item, dict)
                ]

    @staticmethod
    def _read_optional(path: Path) -> str:
        try:
            return path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return ""

    def load_workspace_session(
        self, ws_root: Path, session_id: str | None = None
    ) -> UiState:
        root = Path(ws_root).expanduser().resolve()
        self.ws_root = root
        manifest = _read_json(root / "manifest.json")
        manifest = manifest if isinstance(manifest, dict) else {}
        self._reset_runtime()
        self.manifest = manifest
        self.route = _route_from_manifest(manifest)
        harness = manifest.get("harness") if isinstance(manifest.get("harness"), dict) else {}
        sid = session_id or harness.get("last_session")
        if not sid:
            sessions = list_sessions(root)
            sid = sessions[0]["session_id"] if sessions else ""
        self.session_id = str(sid or "")
        if self.session_id:
            sdir = _session_dir(root, self.session_id)
            transcript = sdir / "transcript.jsonl"
            if transcript.is_file():
                for raw_line in transcript.read_text(encoding="utf-8", errors="replace").splitlines():
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(event, dict):
                        self.apply_event(event)
            notebook = _read_json(sdir / "notebook.json")
            if isinstance(notebook, dict):
                self.notebook = _normalize_notebook(notebook)
                self.notebook["findings"] = [
                    _normalize_finding(item)
                    for item in self.notebook.get("findings", [])
                ]
            comms = _read_json(sdir / "comms.json")
            if comms is not None:
                messages = comms.get("messages") if isinstance(comms, dict) else comms
                if isinstance(messages, list):
                    existing_ids = {entry.id for entry in self.comms}
                    for item in messages:
                        if not isinstance(item, dict):
                            continue
                        mid = str(item.get("id") or "")
                        if mid and mid in existing_ids:
                            continue
                        entry = CommEntry(
                            id=mid or f"M-file-{len(self.comms) + 1}",
                            kind="peer",
                            from_agent=str(item.get("from") or ""),
                            to_agent=str(item.get("to") or ""),
                            topic=str(item.get("topic") or ""),
                            body=str(item.get("body") or ""),
                            ts=str(item.get("ts") or ""),
                            reply_to=item.get("reply_to"),
                        )
                        self.comms.append(entry)
                        if mid:
                            existing_ids.add(mid)
            comments = _read_json(sdir / "ui-comments.json")
            if isinstance(comments, dict) and isinstance(comments.get("comments"), list):
                self.report_comments = [
                    dict(item)
                    for item in comments["comments"]
                    if isinstance(item, dict)
                ]
            summary = _read_json(sdir / "summary.json")
            if isinstance(summary, dict):
                self.summary = summary
                self.stopped_at = summary.get("stopped_at")
                self.failed = bool(summary.get("failed"))
                self.exit_code = summary.get("exit_code")
                self.note = summary.get("note")
                extra = summary.get("extra") if isinstance(summary.get("extra"), dict) else {}
                if isinstance(extra.get("route"), str) and extra["route"]:
                    self.route = extra["route"]
                if isinstance(extra.get("playbook"), str) and extra["playbook"]:
                    self.playbook = extra["playbook"]
                if isinstance(extra.get("final_response"), str) and extra["final_response"]:
                    self.final_summary = str(extra["final_response"])
                if summary.get("profile"):
                    self.profile = str(summary["profile"])
                if summary.get("driver"):
                    self.driver = str(summary["driver"])
        if self.playbook is None and self.route:
            self.playbook = _playbook_for_route(self.route)
        self.refresh_outputs()
        return self

    def apply_harness_event(self, event: Any) -> None:
        self.apply_event(event)

    def apply_event(self, event: Any) -> None:
        if hasattr(event, "kind") and hasattr(event, "data"):
            kind = str(event.kind or "")
            raw_data = event.data
            data = dict(raw_data) if isinstance(raw_data, dict) else {}
            raw_ts = event.ts
            ts = _ts_seconds(raw_ts)
        elif isinstance(event, dict):
            kind = str(event.get("kind") or "")
            raw_data = event.get("data")
            data = dict(raw_data) if isinstance(raw_data, dict) else {}
            ts = _ts_seconds(event.get("ts"))
            raw_ts = event.get("ts")
        else:
            return
        ts_text = str(raw_ts) if raw_ts else ""
        if kind == "session.start":
            sid = str(data.get("session_id") or "")
            if self.session_id and sid and self.session_id != sid:
                self._reset_runtime()
            self.session_id = sid or self.session_id
            self.driver = str(data.get("driver") or self.driver)
            self.profile = str(data.get("profile") or self.profile)
            if data.get("ws"):
                self.ws_root = Path(str(data["ws"]))
            self.active = True
            self.started_at = ts
            self.ended_at = None
            self.failed = False
            self.exit_code = None
            self.stopped_at = None
            return
        if kind == "session.end":
            self.active = False
            self.ended_at = ts
            self.stopped_at = data.get("stopped_at")
            self.note = data.get("note")
            self.exit_code = data.get("exit_code")
            self.failed = bool(data.get("failed"))
            extra = data.get("extra") if isinstance(data.get("extra"), dict) else {}
            if isinstance(extra.get("route"), str) and extra["route"]:
                self.route = extra["route"]
            if isinstance(extra.get("playbook"), str) and extra["playbook"]:
                self.playbook = extra["playbook"]
            if isinstance(extra.get("final_response"), str) and extra["final_response"]:
                self.final_summary = str(extra["final_response"])
            return
        if kind == "ui.session_done":
            result = data.get("result") if isinstance(data.get("result"), dict) else data
            self.active = False
            self.ended_at = ts
            self.session_id = str(result.get("session_id") or self.session_id)
            self.driver = str(result.get("driver") or self.driver)
            self.profile = str(result.get("profile") or self.profile)
            self.stopped_at = result.get("stopped_at")
            self.note = result.get("note")
            self.exit_code = result.get("exit_code")
            self.failed = bool(result.get("failed"))
            self.summary = dict(result)
            extra = result.get("extra") if isinstance(result.get("extra"), dict) else {}
            if isinstance(extra.get("route"), str) and extra["route"]:
                self.route = extra["route"]
            if isinstance(extra.get("playbook"), str) and extra["playbook"]:
                self.playbook = extra["playbook"]
            if isinstance(extra.get("final_response"), str) and extra["final_response"]:
                self.final_summary = str(extra["final_response"])
            return
        if kind in ("stage.start", "stage.end", "agent.bootstrap"):
            self._apply_stage_event(kind, data, ts)
            return
        if kind == "agent.role_start":
            agent = self._ensure_agent(
                str(data.get("agent_id") or data.get("role") or "agent"),
                str(data.get("role") or "agent"),
                data.get("parent_id"),
                data.get("depth"),
                data.get("task"),
            )
            agent.status = "running"
            agent.role = str(data.get("role") or agent.role)
            agent.parent_id = data.get("parent_id")
            agent.depth = int(data.get("depth") or 0)
            agent.task = str(data.get("task") or agent.task)
            agent.model = str(data.get("model") or agent.model)
            agent.started_at = ts
            agent.ended_at = None
            agent.retry = None
            agent.active_tool = None
            agent.active_tool_call_id = None
            if data.get("budget_mode"):
                agent.budget_mode = str(data.get("budget_mode"))
            if data.get("max_steps") is not None:
                agent.max_steps = int(data.get("max_steps") or 0)
            if data.get("max_tool_calls") is not None:
                agent.max_tool_calls = int(data.get("max_tool_calls") or 0)
            if agent.role == "freehand":
                self.mode = "freehand"
            return
        if kind == "agent.role_end":
            agent_id = str(data.get("agent_id") or data.get("role") or "agent")
            agent = self._ensure_agent(
                agent_id,
                str(data.get("role") or self._role_from_id(agent_id)),
                data.get("parent_id"),
                data.get("depth"),
            )
            stop_reason = str(data.get("stop_reason") or "")
            agent.stop_reason = stop_reason
            agent.status = self._status_for_stop(stop_reason)
            agent.steps = int(data.get("steps") or agent.steps)
            agent.tool_calls = int(data.get("tool_calls") or agent.tool_calls)
            agent.input_tokens = int(data.get("input_tokens") or agent.input_tokens)
            agent.output_tokens = int(data.get("output_tokens") or agent.output_tokens)
            agent.context_chars = int(data.get("context_chars") or agent.context_chars)
            agent.context_limit = int(data.get("context_limit") or agent.context_limit)
            if data.get("budget_mode"):
                agent.budget_mode = str(data.get("budget_mode"))
            if data.get("soft_notices") is not None:
                agent.soft_notices = int(data.get("soft_notices") or 0)
            agent.ended_at = ts
            if agent.started_at is not None:
                agent.took_ms = max((ts - agent.started_at) * 1000.0, 0.0)
            agent.active_tool = None
            agent.active_tool_call_id = None
            agent.active_tool_started = None
            agent.retry = None
            return
        if kind == "agent.message":
            agent_id = str(data.get("agent_id") or data.get("role") or "agent")
            agent = self._ensure_agent(
                agent_id, str(data.get("role") or self._role_from_id(agent_id))
            )
            agent.status = "running" if not agent.ended_at else agent.status
            agent.steps = max(agent.steps, int(data.get("step") or 0))
            agent.input_tokens += int(data.get("input_tokens") or 0)
            agent.output_tokens += int(data.get("output_tokens") or 0)
            agent.context_chars = int(data.get("context_chars") or agent.context_chars)
            agent.context_limit = int(data.get("context_limit") or agent.context_limit)
            agent.last_message = str(data.get("text") or "")
            agent.retry = None
            if not data.get("has_tool_calls"):
                role = str(data.get("role") or agent.role)
                if role not in _SPECIALIST_ROLES and role != "verifier" and agent.last_message:
                    self.final_summary = agent.last_message
            return
        if kind == "agent.tool_call":
            agent_id = str(data.get("agent_id") or data.get("role") or "agent")
            role = str(data.get("role") or self._role_from_id(agent_id))
            agent = self._ensure_agent(agent_id, role)
            agent.status = "running" if not agent.ended_at else agent.status
            call_id = str(data.get("call_id") or f"call-{len(self.tool_order) + 1}")
            tool_name = str(data.get("tool") or "tool")
            args = data.get("args") if isinstance(data.get("args"), dict) else {}
            tool = ToolInfo(
                call_id=call_id,
                agent_id=agent_id,
                role=role,
                tool=tool_name,
                args=dict(args),
                status="running",
                started_at=ts,
            )
            if call_id not in self.tools:
                self.tool_order.append(call_id)
            self.tools[call_id] = tool
            agent.active_tool = tool_name
            agent.active_tool_call_id = call_id
            agent.active_tool_started = ts
            agent.retry = None
            agent.tool_calls = max(agent.tool_calls, self.count_agent_tools(agent_id))
            return
        if kind == "agent.tool_result":
            agent_id = str(data.get("agent_id") or data.get("role") or "agent")
            role = str(data.get("role") or self._role_from_id(agent_id))
            agent = self._ensure_agent(agent_id, role)
            call_id = str(data.get("call_id") or f"call-{len(self.tool_order) + 1}")
            if call_id not in self.tools:
                self.tools[call_id] = ToolInfo(
                    call_id=call_id,
                    agent_id=agent_id,
                    role=role,
                    tool=str(data.get("tool") or "tool"),
                    started_at=ts,
                )
                self.tool_order.append(call_id)
            tool = self.tools[call_id]
            tool.status = "done" if data.get("ok") is not False else "error"
            tool.ok = data.get("ok") is not False
            tool.code = data.get("code")
            tool.spill = data.get("spill")
            tool.truncated = bool(data.get("truncated"))
            tool.ended_at = ts
            if tool.started_at is not None:
                tool.took_ms = max((ts - tool.started_at) * 1000.0, 0.0)
            if agent.active_tool_call_id == call_id:
                agent.active_tool = None
                agent.active_tool_call_id = None
                agent.active_tool_started = None
            return
        if kind == "agent.tool_denied":
            agent_id = str(data.get("agent_id") or data.get("role") or "agent")
            role = str(data.get("role") or self._role_from_id(agent_id))
            agent = self._ensure_agent(agent_id, role)
            call_id = str(data.get("call_id") or f"denied-{len(self.tool_order) + 1}")
            tool = ToolInfo(
                call_id=call_id,
                agent_id=agent_id,
                role=role,
                tool=str(data.get("tool") or "tool"),
                status="error",
                started_at=ts,
                ended_at=ts,
                took_ms=0.0,
                ok=False,
                code="agent.tool_denied",
                result={"message": str(data.get("message") or "denied")},
            )
            if call_id not in self.tools:
                self.tool_order.append(call_id)
            self.tools[call_id] = tool
            if agent.active_tool_call_id == call_id:
                agent.active_tool = None
                agent.active_tool_call_id = None
                agent.active_tool_started = None
            return
        if kind == "agent.llm_retry":
            agent_id = str(data.get("agent_id") or data.get("role") or "agent")
            agent = self._ensure_agent(
                agent_id, str(data.get("role") or self._role_from_id(agent_id))
            )
            agent.retry = dict(data)
            return
        if kind == "agent.context_compact":
            agent_id = str(data.get("agent_id") or data.get("role") or "agent")
            agent = self._ensure_agent(
                agent_id, str(data.get("role") or self._role_from_id(agent_id))
            )
            if isinstance(data.get("after_chars"), int):
                agent.context_chars = int(data["after_chars"])
            return
        if kind == "agent.budget_notice":
            agent_id = str(data.get("agent_id") or data.get("role") or "agent")
            role = str(data.get("role") or self._role_from_id(agent_id))
            agent = self._ensure_agent(agent_id, role)
            agent.soft_notices += 1
            message = str(data.get("message") or "")
            agent.last_budget_notice = message
            if data.get("budget_mode"):
                agent.budget_mode = str(data.get("budget_mode"))
            if data.get("max_steps") is not None:
                agent.max_steps = int(data.get("max_steps") or 0)
            if data.get("max_tool_calls") is not None:
                agent.max_tool_calls = int(data.get("max_tool_calls") or 0)
            if data.get("steps") is not None:
                agent.steps = max(agent.steps, int(data.get("steps") or 0))
            if data.get("tool_calls") is not None:
                agent.tool_calls = max(agent.tool_calls, int(data.get("tool_calls") or 0))
            if data.get("input_tokens") is not None:
                agent.input_tokens = max(agent.input_tokens, int(data.get("input_tokens") or 0))
            if data.get("output_tokens") is not None:
                agent.output_tokens = max(
                    agent.output_tokens, int(data.get("output_tokens") or 0)
                )
            dimension = str(data.get("dimension") or "budget")
            self.comms.append(
                CommEntry(
                    id=f"budget:{agent_id}:{len(self.comms) + 1}",
                    kind="budget",
                    from_agent="harness",
                    to_agent=agent_id,
                    topic=f"soft budget · {dimension}",
                    body=message,
                    ts=ts_text,
                    status="done",
                )
            )
            self.notice = {
                "text": f"Soft budget exceeded · {dimension}",
                "sub": message,
                "tone": "warning",
            }
            return
        if kind == "agent.loop_guard":
            agent_id = str(data.get("agent_id") or data.get("role") or "agent")
            role = str(data.get("role") or self._role_from_id(agent_id))
            self._ensure_agent(agent_id, role)
            action = str(data.get("action") or "steer")
            tool = str(data.get("tool") or "tool")
            code = str(data.get("code") or "tool.error")
            count = int(data.get("count") or 0)
            self.comms.append(
                CommEntry(
                    id=f"loop-guard:{agent_id}:{len(self.comms) + 1}",
                    kind="budget",
                    from_agent="harness",
                    to_agent=agent_id,
                    topic=f"loop guard · {action}",
                    body=f"{tool} failed {count} times ({code})",
                    ts=ts_text,
                    status="done",
                )
            )
            if action == "stop":
                self.notice = {
                    "text": f"Loop guard stopped {tool}",
                    "sub": f"{count} repeated failures ({code})",
                    "tone": "warning",
                }
            return
        if kind == "agent.route_updated":
            route = data.get("route")
            playbook = data.get("playbook")
            if isinstance(route, str) and route:
                self.route = route
            if isinstance(playbook, str) and playbook:
                self.playbook = playbook
            return
        if kind == "agent.delegation_start":
            parent = str(data.get("from_agent") or "orchestrator")
            to_agent = str(data.get("to_agent") or data.get("specialist") or "specialist")
            call_id = str(data.get("call_id") or "")
            specialist = str(data.get("specialist") or self._role_from_id(to_agent))
            task = str(data.get("task") or "")
            agent = self._ensure_agent(to_agent, specialist, parent, 1, task)
            agent.status = "running" if not agent.ended_at else agent.status
            agent.task = task or agent.task
            entry_id = f"delegation:{call_id}:{to_agent}"
            if not any(entry.id == entry_id for entry in self.comms):
                self.comms.append(
                    CommEntry(
                        id=entry_id,
                        kind="delegation",
                        from_agent=parent,
                        to_agent=to_agent,
                        topic="delegation",
                        body="",
                        ts=ts_text,
                        call_id=call_id,
                        specialist=specialist,
                        status="running",
                        task=task,
                    )
                )
            return
        if kind == "agent.delegation_end":
            parent = str(data.get("from_agent") or "orchestrator")
            to_agent = str(data.get("to_agent") or data.get("specialist") or "specialist")
            call_id = str(data.get("call_id") or "")
            specialist = str(data.get("specialist") or self._role_from_id(to_agent))
            ok = bool(data.get("ok"))
            stop_reason = str(data.get("stop_reason") or ("completed" if ok else "failed"))
            findings = [str(x) for x in (data.get("findings_added") or [])]
            stages_run = [str(x) for x in (data.get("stages_run") or [])]
            agent = self._ensure_agent(to_agent, specialist, parent, 1)
            agent.status = self._status_for_stop(stop_reason, ok)
            agent.stop_reason = stop_reason
            agent.steps = int(data.get("steps") or agent.steps)
            agent.tool_calls = int(data.get("tool_calls") or agent.tool_calls)
            agent.input_tokens = int(data.get("input_tokens") or agent.input_tokens)
            agent.output_tokens = int(data.get("output_tokens") or agent.output_tokens)
            if findings:
                for fid in findings:
                    if fid not in agent.findings_added:
                        agent.findings_added.append(fid)
            if stages_run:
                agent.stages_run = list(dict.fromkeys([*agent.stages_run, *stages_run]))
            agent.ended_at = ts
            if agent.started_at is not None and agent.took_ms is None:
                agent.took_ms = max((ts - agent.started_at) * 1000.0, 0.0)
            agent.active_tool = None
            agent.active_tool_call_id = None
            entry = self._find_delegation_entry(call_id, to_agent)
            if entry is None:
                entry = CommEntry(
                    id=f"delegation:{call_id}:{to_agent}",
                    kind="delegation",
                    from_agent=parent,
                    to_agent=to_agent,
                    topic="delegation",
                    ts=ts_text,
                    call_id=call_id,
                    specialist=specialist,
                )
                self.comms.append(entry)
            entry.ok = ok
            entry.status = "done" if ok else "failed"
            entry.stop_reason = stop_reason
            entry.body = str(data.get("debrief") or "")
            entry.findings_added = findings
            entry.stages_run = stages_run
            return
        if kind == "agent.comm":
            entry_id = str(data.get("id") or f"comm-{len(self.comms) + 1}")
            if not any(entry.id == entry_id for entry in self.comms):
                self.comms.append(
                    CommEntry(
                        id=entry_id,
                        kind="peer",
                        from_agent=str(data.get("from") or "human"),
                        to_agent=str(data.get("to") or ""),
                        topic=str(data.get("topic") or "message"),
                        body=str(data.get("body") or ""),
                        ts=str(data.get("ts") or ts_text),
                        reply_to=data.get("reply_to"),
                    )
                )
            return
        if kind == "agent.notebook_update":
            self._apply_notebook_update(data, ts, ts_text)
            return
        if kind == "agent.approval_request":
            request_id = str(data.get("request_id") or f"approval-{len(self.pending_approvals) + 1}")
            item = dict(data)
            item["request_id"] = request_id
            item["received_at"] = ts
            self.pending_approvals[request_id] = item
            return
        if kind == "agent.approval_resolved":
            request_id = str(data.get("request_id") or "")
            self.pending_approvals.pop(request_id, None)
            if request_id:
                self.approval_resolutions[request_id] = dict(data)
            return
        if kind == "agent.control":
            action = data.get("action")
            if action == "paused":
                self.paused = True
            elif action == "resumed":
                self.paused = False
            elif action == "cancelled":
                self.paused = False
                if not self.stopped_at:
                    self.stopped_at = "user.cancelled"
            return
        if kind in ("agent.error", "session.error"):
            if data.get("message"):
                self.note = str(data.get("message"))
            elif data:
                self.note = json.dumps(data, ensure_ascii=False)
            return
        if kind == "agent.report_build":
            return

    def _apply_stage_event(self, kind: str, data: dict[str, Any], ts: float) -> None:
        result = data.get("result") if isinstance(data.get("result"), dict) else {}
        stage = str(
            data.get("stage")
            or result.get("stage")
            or ""
        )
        if not stage:
            return
        if kind == "stage.start":
            self._upsert_stage(stage, "running", started=ts)
            return
        status = result.get("status")
        ok = result.get("ok")
        if not status:
            status = "ok" if ok is not False else "failed"
        summary = result.get("summary")
        self._upsert_stage(
            stage,
            str(status),
            summary=str(summary) if summary else None,
            result=result,
            started=ts if kind == "stage.end" else None,
            ended=ts,
        )
        if kind == "agent.bootstrap":
            route = result.get("route")
            if isinstance(route, str) and route:
                self.route = route

    def _upsert_stage(
        self,
        stage: str,
        status: str,
        *,
        summary: str | None = None,
        result: dict[str, Any] | None = None,
        started: float | None = None,
        ended: float | None = None,
    ) -> None:
        for item in self.bootstrap_stages:
            if item.get("id") == stage:
                item["status"] = status
                if summary is not None:
                    item["summary"] = summary
                if result is not None:
                    item["result"] = result
                if started is not None and item.get("started") is None:
                    item["started"] = started
                if ended is not None:
                    item["ended"] = ended
                return
        self.bootstrap_stages.append(
            {
                "id": stage,
                "status": status,
                "summary": summary or "",
                "result": result or {},
                "started": started,
                "ended": ended,
            }
        )

    @staticmethod
    def _role_from_id(agent_id: str) -> str:
        return agent_id.split("#", 1)[0]

    @staticmethod
    def _status_for_stop(stop_reason: str, ok: bool | None = None) -> str:
        if stop_reason == "completed" or (ok is True and not stop_reason):
            return "done"
        if stop_reason == "user.cancelled":
            return "aborted"
        if ok is True and stop_reason in ("completed",):
            return "done"
        return "failed"

    def _ensure_agent(
        self,
        agent_id: str,
        role: str | None = None,
        parent_id: Any = None,
        depth: Any = None,
        task: Any = None,
    ) -> AgentInfo:
        if agent_id not in self.agents:
            parent = str(parent_id) if parent_id else None
            inferred_depth = int(depth) if isinstance(depth, int) else (1 if parent else 0)
            agent = AgentInfo(
                agent_id=agent_id,
                role=role or self._role_from_id(agent_id),
                parent_id=parent,
                depth=inferred_depth,
                task=str(task or ""),
            )
            self.agents[agent_id] = agent
            self.agent_order.append(agent_id)
        agent = self.agents[agent_id]
        if role and not agent.role:
            agent.role = role
        if parent_id is not None and not agent.parent_id:
            agent.parent_id = str(parent_id)
        if isinstance(depth, int) and agent.depth != depth:
            agent.depth = depth
        if task and not agent.task:
            agent.task = str(task)
        return agent

    def _find_delegation_entry(self, call_id: str, to_agent: str) -> CommEntry | None:
        for entry in self.comms:
            if entry.call_id == call_id and entry.to_agent == to_agent:
                return entry
        for entry in reversed(self.comms):
            if entry.call_id == call_id and entry.kind == "delegation":
                return entry
        return None

    def _apply_notebook_update(
        self, data: dict[str, Any], ts: float, ts_text: str
    ) -> None:
        action = str(data.get("action") or "")
        payload = data.get("data") if isinstance(data.get("data"), dict) else data
        agent_id = str(data.get("agent_id") or "")
        if action in ("add_finding", "verify_finding"):
            finding = payload.get("finding")
            if isinstance(finding, dict):
                finding = _normalize_finding(finding)
                _upsert_by_id(self.notebook["findings"], finding)
                fid = str(finding.get("id") or data.get("item_id") or "")
                if fid and agent_id:
                    agent = self.agents.get(agent_id)
                    if agent is not None and fid not in agent.findings_added:
                        agent.findings_added.append(fid)
        elif action in ("add_question", "update_question"):
            question = payload.get("question")
            if isinstance(question, dict):
                _upsert_by_id(self.notebook["questions"], dict(question))
        elif action in ("add_hypothesis", "update_hypothesis"):
            hypothesis = payload.get("hypothesis")
            if isinstance(hypothesis, dict):
                _upsert_by_id(self.notebook["hypotheses"], dict(hypothesis))
        elif action == "add_lead":
            lead = payload.get("lead")
            if isinstance(lead, dict):
                _upsert_by_id(self.notebook["leads"], dict(lead))
        elif action == "add_negative_result":
            negative = payload.get("negative_result")
            if isinstance(negative, dict):
                self.notebook["negative_results"].append(dict(negative))
        if action == "verify_finding":
            finding = payload.get("finding") if isinstance(payload.get("finding"), dict) else {}
            verification = finding.get("verification") if isinstance(finding.get("verification"), dict) else {}
            status = str(verification.get("status") or data.get("summary") or "verified")
            note = str(verification.get("note") or data.get("summary") or "")
            fid = str(finding.get("id") or data.get("item_id") or "")
            self.comms.append(
                CommEntry(
                    id=f"verify:{fid}:{len(self.comms) + 1}",
                    kind="verifier",
                    from_agent="verifier",
                    to_agent="notebook",
                    topic=status,
                    body=note,
                    ts=ts_text,
                    status="done" if status == "confirmed" else "failed",
                    ok=status == "confirmed",
                )
            )

    def count_agent_tools(self, agent_id: str) -> int:
        return sum(1 for tool in self.tools.values() if tool.agent_id == agent_id)

    def findings(self) -> list[dict[str, Any]]:
        return self.notebook.get("findings", [])

    def verified_findings(self) -> int:
        return sum(
            1
            for finding in self.findings()
            if (finding.get("verification") or {}).get("status") == "confirmed"
        )

    def unverified_findings(self) -> int:
        return sum(
            1
            for finding in self.findings()
            if (finding.get("verification") or {}).get("status") == "unverified"
        )

    def ordered_agents(self) -> list[AgentInfo]:
        children: dict[str | None, list[str]] = {}
        known = set(self.agent_order)
        for agent_id in self.agent_order:
            agent = self.agents[agent_id]
            parent = agent.parent_id if agent.parent_id in known else None
            if parent == agent_id:
                parent = None
            children.setdefault(parent, []).append(agent_id)
        ordered: list[AgentInfo] = []
        seen: set[str] = set()

        def visit(agent_id: str) -> None:
            if agent_id in seen:
                return
            seen.add(agent_id)
            ordered.append(self.agents[agent_id])
            for child in children.get(agent_id, []):
                visit(child)

        for root in children.get(None, []):
            visit(root)
        for agent_id in self.agent_order:
            visit(agent_id)
        return ordered

    def primary_agent(self) -> AgentInfo | None:
        for agent in self.ordered_agents():
            if agent.role not in _SPECIALIST_ROLES and agent.role != "verifier":
                return agent
        for agent in self.ordered_agents():
            if agent.depth == 0:
                return agent
        return None

    def current_phase(self) -> str:
        if self.stopped_at:
            return str(self.stopped_at)
        for agent in self.ordered_agents():
            if agent.status == "running":
                return f"{agent.role} running"
        for stage in reversed(self.bootstrap_stages):
            if stage.get("status") == "running":
                return str(stage.get("id"))
        if self.active:
            return "starting"
        return "idle"

    def build_topology_mermaid(self) -> str:
        lines = ["flowchart LR"]
        lines.append(
            '  classDef running fill:#2563eb,stroke:#1d4ed8,color:#ffffff;'
        )
        lines.append('  classDef ok fill:#16a34a,stroke:#15803d,color:#ffffff;')
        lines.append('  classDef failed fill:#dc2626,stroke:#b91c1c,color:#ffffff;')
        lines.append('  classDef pending fill:#6b7280,stroke:#4b5563,color:#ffffff;')
        sample = (
            (self.manifest.get("sample") or {})
            if isinstance(self.manifest.get("sample"), dict)
            else {}
        )
        sample_name = str(
            sample.get("original_name") or sample.get("workspace_path") or "Sample"
        )
        sample_fmt = " ".join(
            str(x)
            for x in (sample.get("format"), sample.get("arch"))
            if x
        )
        sample_label = sample_name + (f"\\n{sample_fmt}" if sample_fmt else "")
        lines.append(f'  sample["{_mermaid_label(sample_label)}"]:::ok')
        previous = "sample"
        if self.bootstrap_stages:
            lines.append('  subgraph bootstrap["Bootstrap"]')
            lines.append("    direction TB")
            for index, stage in enumerate(self.bootstrap_stages):
                stage_id = f"stage_{index}"
                stage_name = str(stage.get("id") or "stage")
                stage_status = _mermaid_status(stage.get("status"))
                lines.append(
                    f'    {stage_id}["{_mermaid_label(stage_name)} · {stage.get("status") or "pending"}"]:::{stage_status}'
                )
                lines.append(f"    {previous} --> {stage_id}")
                previous = stage_id
            lines.append("  end")
        primary = self.primary_agent()
        primary_is_freehand = (
            primary.role == "freehand"
            if primary is not None
            else self.mode == "freehand"
        )
        omit_playbook = (
            not self.bootstrap_stages
            and self.playbook in (None, "", "unknown")
            and primary_is_freehand
        )
        if omit_playbook:
            anchor = previous
        else:
            playbook_name = self.playbook or "unknown"
            lines.append(
                f'  playbook["Playbook: {_mermaid_label(playbook_name)}"]:::ok'
            )
            lines.append(f"  {previous} --> playbook")
            anchor = "playbook"
        primary_id = "orchestrator"
        primary_visible = primary is not None
        if primary is not None:
            primary_id = _mermaid_id("agent", primary.agent_id)
            primary_label = (
                f"{primary.role} ({primary.agent_id})\\n"
                f"{primary.steps} steps · {len(primary.findings_added)} findings"
            )
            primary_class = _mermaid_status(primary.status)
            lines.append(
                f'  {primary_id}["{_mermaid_label(primary_label)}"]:::{primary_class}'
            )
        elif self.active:
            label = f"{self.driver if self.driver != 'agent' else 'orchestrator'} awaiting"
            lines.append(f'  {primary_id}["{_mermaid_label(label)}"]:::pending')
            primary_visible = True
        if primary_visible:
            lines.append(f"  {anchor} --> {primary_id}")
        agent_node_ids: dict[str, str] = {}
        if primary is not None:
            agent_node_ids[primary.agent_id] = primary_id
        for agent in self.ordered_agents():
            if agent is primary:
                continue
            if agent.role == "verifier":
                continue
            node_id = _mermaid_id("agent", agent.agent_id)
            agent_node_ids[agent.agent_id] = node_id
            label = (
                f"{agent.role} ({agent.agent_id})\\n"
                f"{agent.steps} steps · {len(agent.findings_added)} findings"
            )
            lines.append(
                f'  {node_id}["{_mermaid_label(label)}"]:::{_mermaid_status(agent.status)}'
            )
            fallback_parent = primary_id if primary_visible else anchor
            parent_id = agent_node_ids.get(agent.parent_id or "", fallback_parent)
            if parent_id != node_id:
                lines.append(f"  {parent_id} --> {node_id}")
        verifier_agent = next(
            (a for a in self.ordered_agents() if a.role == "verifier"), None
        )
        verifier_seen = verifier_agent is not None or any(
            entry.kind == "verifier" for entry in self.comms
        )
        verifier_id = "verifier"
        if verifier_seen:
            verifier_class = _mermaid_status(
                verifier_agent.status if verifier_agent else "done"
            )
            lines.append(f'  verifier["Blind Verifier"]:::{verifier_class}')
            source = primary_id if primary_visible else anchor
            lines.append(f"  {source} --> verifier")
        reports_ready = bool(self.analysis_text or self.report_text) or any(
            stage.get("id") == "report" and _mermaid_status(stage.get("status")) == "ok"
            for stage in self.bootstrap_stages
        )
        if reports_ready:
            lines.append('  reports["reports/analysis.md + report.md"]:::ok')
            target_sources = [primary_id] if primary_visible else [anchor]
            if verifier_seen:
                target_sources.append(verifier_id)
            for source in target_sources:
                lines.append(f"  {source} --> reports")

        def endpoint(name: str) -> str | None:
            if not name:
                return None
            if name == "human":
                return "human"
            if name in agent_node_ids:
                return agent_node_ids[name]
            if name == "verifier":
                return "verifier" if verifier_seen else None
            if name == "orchestrator":
                return primary_id
            if name in _SPECIALIST_ROLES:
                for agent_id, node_id in agent_node_ids.items():
                    if self.agents[agent_id].role == name:
                        return node_id
            return None

        human_seen = False
        for entry in self.comms:
            if entry.kind != "peer":
                continue
            source = endpoint(entry.from_agent)
            target = endpoint(entry.to_agent)
            if entry.from_agent == "human":
                human_seen = True
            if source is None or target is None or source == target:
                continue
            if source == "human" and not human_seen:
                continue
            if source == "human" and '  human["Human"]' not in lines:
                lines.append('  human["Human"]:::pending')
            topic = _mermaid_label(entry.topic or "message")
            lines.append(f"  {source} -.->|{topic}| {target}")
        if human_seen and '  human["Human"]' not in lines:
            lines.append('  human["Human"]:::pending')
        return "\n".join(lines)
