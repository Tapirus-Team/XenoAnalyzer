"""Unified WorkflowRuntime: catalog, stages, queries, actions, skill loading."""

from __future__ import annotations

import difflib
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from . import route as route_module
from .config import Settings
from .errors import GateError, XaError
from .registry import Registry, StageContext
from .toolchain import Toolchain
from .util import now_iso, sha256_file
from .workspace import Workspace

IDLE_SECONDS = 1800
_SKILL_NAME_RE = re.compile(r"(?m)^name:\s*(\S+)\s*$")
_SKILL_DESC_RE = re.compile(r"(?m)^description:\s*(.+?)\s*$")
_SCRIPT_SUFFIXES = {".py", ".ps1", ".sh", ".js", ".lua"}


def _skill_meta(skill_md: Path) -> tuple[str, str]:
    try:
        text = skill_md.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return skill_md.parent.name, ""
    name_match = _SKILL_NAME_RE.search(text)
    desc_match = _SKILL_DESC_RE.search(text)
    name = name_match.group(1) if name_match else skill_md.parent.name
    description = desc_match.group(1).strip().strip('"').strip("'") if desc_match else ""
    return name, description


def _skill_entry(skill_dir: Path) -> dict[str, Any] | None:
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file():
        return None
    name, description = _skill_meta(skill_md)
    ref_dir = skill_dir / "references"
    references = []
    if ref_dir.is_dir():
        for path in sorted(ref_dir.glob("*.md"), key=lambda p: p.name):
            if path.is_file():
                references.append({"name": path.stem, "path": str(path)})
    scripts = []
    for path in sorted(skill_dir.iterdir(), key=lambda p: p.name):
        if path.is_file() and path.suffix.lower() in _SCRIPT_SUFFIXES:
            scripts.append({"name": path.name, "path": str(path)})
    return {
        "name": name,
        "dir": skill_dir.name,
        "description": description,
        "path": str(skill_md),
        "references": references,
        "scripts": scripts,
    }


@dataclass(frozen=True)
class ExecutionPolicy:
    allow_host_exec: bool = False
    max_steps: int = 40
    workspace_root: Path | None = None
    allow_decode_script: bool = False


class SessionManager:
    """Resident decompiler sessions keyed by (workspace root, backend)."""

    def __init__(self, idle_seconds: int = IDLE_SECONDS) -> None:
        self.idle_seconds = idle_seconds
        self._items: dict[tuple[str, str], dict[str, Any]] = {}

    @staticmethod
    def _root_key(ws_root: str | Path) -> str:
        try:
            return str(Path(ws_root).resolve())
        except OSError:
            return str(ws_root)

    def acquire(
        self,
        ws: Workspace,
        *,
        backend: str = "auto",
        opener: Callable[[Workspace, str], tuple[Any, dict]] | None = None,
    ) -> Any:
        key = (self._root_key(ws.root), str(backend))
        sample = ws.active_sample_path()
        digest = sha256_file(sample)
        now = time.monotonic()
        entry = self._items.get(key)
        if (
            entry is not None
            and entry["sha256"] == digest
            and now - entry["used"] <= self.idle_seconds
        ):
            entry["used"] = now
            return entry["session"]
        self.drop(key)
        if opener is None:
            raise XaError("no session opener provided", code="session.opener")
        session, _info = opener(ws, str(backend))
        self._items[key] = {"session": session, "sha256": digest, "used": now}
        return session

    def drop(self, key: tuple[str, str]) -> None:
        entry = self._items.pop(key, None)
        if entry is not None:
            try:
                entry["session"].close()
            except Exception:  # noqa: BLE001 - closing a dead process is best effort
                pass

    def drop_workspace(self, ws_root: str | Path) -> None:
        root_key = self._root_key(ws_root)
        for key in [item for item in self._items if item[0] == root_key]:
            self.drop(key)

    def close_all(self) -> None:
        for key in list(self._items):
            self.drop(key)


class WorkflowRuntime:
    """Shared execution funnel for MCP, CLI, and both harness modes."""

    def __init__(
        self,
        settings: Any = None,
        *,
        registry: Registry | None = None,
        toolchain: Any = None,
        policy: ExecutionPolicy | None = None,
        sessions: SessionManager | None = None,
        event_listeners: list[Callable[[dict], None]] | None = None,
    ) -> None:
        if settings is None:
            candidate = getattr(toolchain, "settings", None)
            settings = candidate if candidate is not None else Settings.load()
        self.settings = settings
        if registry is None and toolchain is not None:
            registry = getattr(toolchain, "registry", None)
        if registry is None:
            registry = Registry.load(settings)
        self.registry = registry
        if toolchain is None:
            toolchain = Toolchain(settings, registry=registry)
        self.toolchain = toolchain
        self.sessions = sessions or SessionManager()
        self.policy = policy or ExecutionPolicy()
        self.event_listeners: list[Callable[[dict], None]] = list(
            event_listeners or []
        )

    def close(self) -> None:
        self.sessions.close_all()

    def emit_event(self, kind: str, data: dict[str, Any] | None = None) -> None:
        event = {"ts": now_iso(), "kind": kind, "data": dict(data or {})}
        for listener in list(self.event_listeners):
            try:
                listener(event)
            except Exception:  # noqa: BLE001 - a listener must not break execution
                pass

    # -- catalog ---------------------------------------------------------
    def _skills_root(self) -> Path:
        from . import install

        repo = getattr(self.settings, "repo", None)
        if repo is None:
            repo = Path(__file__).resolve().parents[2]
        return install._skills_root(Path(repo))

    def skill_index(self) -> list[dict[str, Any]]:
        root = self._skills_root()
        items = []
        for child in sorted(root.iterdir(), key=lambda p: p.name):
            if child.is_dir():
                entry = _skill_entry(child)
                if entry is not None:
                    items.append(entry)
        return items

    def catalog(self, *, include_schemas: bool = True, refresh: bool = False) -> dict:
        doctor = self.toolchain.probe(force=refresh)
        stages = [
            {
                "id": spec.id,
                "tool": spec.tool,
                "category": spec.category,
                "description": spec.description,
                "requires_features": list(spec.requires_features),
                "requires_host_exec": spec.requires_host_exec,
                "optional_in_chain": spec.optional_in_chain,
                "routes": list(spec.routes),
                "after": spec.after,
                "skill_ref": spec.skill_ref,
            }
            for spec in self.registry.stages()
        ]
        backends: dict[str, list[dict]] = {}
        for domain in self.registry.backend_domains():
            backends[domain] = [
                {
                    "name": spec.name,
                    "priority": spec.priority,
                    "feature": spec.feature,
                    "description": spec.description,
                }
                for spec in self.registry.backends(domain)
            ]
        actions = []
        for spec in self.registry.actions():
            row = {
                "name": spec.name,
                "description": spec.description,
                "mutating": spec.mutating,
                "requires_ws": spec.requires_ws,
                "requires_host_exec": spec.requires_host_exec,
            }
            if include_schemas:
                row["input_schema"] = spec.input_schema
            actions.append(row)
        return {
            "schema": 2,
            "doctor": doctor,
            "stages": stages,
            "backends": backends,
            "profiles": list(self.registry.profile_names()),
            "query_domains": [
                {"name": spec.name, "description": spec.description, "ops": list(spec.ops)}
                for spec in self.registry.query_domains()
            ],
            "actions": actions,
            "skills": self.skill_index(),
            "skill_refs": [
                {
                    "name": spec.name,
                    "path": str(spec.path),
                    "summary": spec.summary,
                    "routes": list(spec.routes),
                    "stages": list(spec.stages),
                }
                for spec in self.registry.skill_refs()
            ],
            "plugins": [
                {"name": plugin.name, "version": plugin.version, "description": plugin.description}
                for plugin in self.registry.plugins()
            ],
            "plugin_errors": list(self.registry.plugin_errors),
        }

    # -- stages ----------------------------------------------------------
    def _effective_allow_host_exec(self, explicit: bool | None) -> bool:
        if explicit is not None:
            return bool(explicit)
        return bool(
            self.policy.allow_host_exec
            or os.environ.get("XA_ALLOW_HOST_EXEC") == "1"
        )

    def _recommender(self):
        return lambda manifest: route_module.recommend(manifest, registry=self.registry)

    def _recorded_since(self, ws: Workspace, before: int, stage_id: str) -> bool:
        stages = ws.manifest.get("stages") or []
        return any(record.get("id") == stage_id for record in stages[before:])

    def _refresh_next(self, ws: Workspace) -> None:
        actions, note = route_module.recommend(ws.manifest, registry=self.registry)
        current_note = ws.manifest.get("next_note")
        if ws.manifest.get("next") == actions and current_note == note:
            return
        ws.manifest["next"] = actions
        if note:
            ws.manifest["next_note"] = note
        else:
            ws.manifest.pop("next_note", None)
        ws.save()

    def run_stage(
        self,
        ws: Workspace,
        stage_id: str,
        params: dict[str, Any] | None = None,
        *,
        allow_host_exec: bool | None = None,
        verify: bool = False,
        baseline: list[str] | None = None,
        profile: str = "auto",
    ) -> dict:
        spec = self.registry.stage(stage_id)
        if spec is None:
            known = sorted(item.id for item in self.registry.stages())
            suggestion = difflib.get_close_matches(stage_id, known, n=1, cutoff=0.4)
            hint = f"; did you mean {suggestion[0]!r}?" if suggestion else ""
            raise XaError(
                f"unknown stage {stage_id!r}; known stages: {', '.join(known)}{hint}",
                code="pipeline.stage",
            )
        params = dict(params or {})
        effective_allow = self._effective_allow_host_exec(allow_host_exec)
        self.emit_event(
            "stage.start",
            {"stage": stage_id, "ws": str(ws.root), "params": params},
        )
        before = len(ws.manifest.get("stages") or [])
        try:
            self.toolchain.probe()
        except AttributeError:
            pass
        ctx = StageContext(
            ws=ws,
            toolchain=self.toolchain,
            registry=self.registry,
            runtime=self,
            allow_host_exec=effective_allow,
            verify=bool(verify),
            baseline=list(baseline) if baseline is not None else None,
            profile=str(profile),
        )
        try:
            if spec.requires_host_exec and not effective_allow:
                gate = spec.host_exec_gate or f"{stage_id}.host_exec"
                code = (
                    "plugin.host_exec_denied"
                    if spec.host_exec_gate
                    else "host_exec_denied"
                )
                raise GateError(
                    gate,
                    "requires --allow-host-exec",
                    result="not_run",
                    code=code,
                )
            for feature in spec.requires_features:
                if not self.toolchain.features.get(feature):
                    raise GateError(
                        f"feature.{feature}",
                        f"feature {feature} unavailable",
                        result="not_run",
                        code="feature.missing",
                    )
            result = spec.runner(ctx, params)
        except GateError as exc:
            if not self._recorded_since(ws, before, stage_id):
                detail = (
                    exc.detail.get("detail")
                    if isinstance(exc.detail, dict)
                    else str(exc.detail or "")
                )
                ws.record_stage(
                    {
                        "id": stage_id,
                        "status": "not_run",
                        "tool": spec.tool,
                        "argv": [stage_id],
                        "exit_code": None,
                        "summary": f"not run: {detail or exc.message}",
                        "artifacts": [],
                        "verification": {
                            "gate": exc.gate,
                            "result": "not_run",
                            "detail": detail or exc.message,
                        },
                        "error": None,
                    },
                    recommender=self._recommender(),
                )
            self._refresh_next(ws)
            payload = {
                "ok": False,
                "status": "not_run",
                "gate": exc.gate,
                "code": exc.code,
                "message": exc.message,
                "stage": stage_id,
            }
            self.emit_event("stage.end", {"stage": stage_id, "result": payload})
            return payload
        except XaError as exc:
            if not self._recorded_since(ws, before, stage_id):
                ws.record_stage(
                    {
                        "id": stage_id,
                        "status": "failed",
                        "tool": spec.tool,
                        "argv": [stage_id],
                        "exit_code": None,
                        "summary": f"failed: {exc.message}",
                        "artifacts": [],
                        "verification": {
                            "gate": "pipeline.stage",
                            "result": "fail",
                            "detail": f"{exc.code}: {exc.message}",
                        },
                        "error": {"message": exc.message, "code": exc.code},
                    },
                    recommender=self._recommender(),
                )
            self._refresh_next(ws)
            payload = {
                "ok": False,
                "status": "failed",
                "code": exc.code,
                "message": exc.message,
                "stage": stage_id,
            }
            self.emit_event("stage.end", {"stage": stage_id, "result": payload})
            return payload

        self._refresh_next(ws)
        record = ws.latest(stage_id)
        if record is None:
            ws.record_stage(
                {
                    "id": stage_id,
                    "status": "failed",
                    "tool": spec.tool,
                    "argv": [stage_id],
                    "exit_code": None,
                    "summary": "stage runner recorded no stage",
                    "artifacts": [],
                    "verification": {
                        "gate": "pipeline.stage",
                        "result": "fail",
                        "detail": "stage runner recorded no stage",
                    },
                    "error": {
                        "message": "stage runner recorded no stage",
                        "code": "stage.no_record",
                    },
                },
                recommender=self._recommender(),
            )
            self._refresh_next(ws)
            record = ws.latest(stage_id)
        out = dict(result) if isinstance(result, dict) else {}
        out.setdefault("ok", record.get("status") != "failed")
        out["stage"] = stage_id
        out.setdefault("status", record.get("status"))
        if "exit_code" not in out:
            out["exit_code"] = 0 if out.get("ok") else 1
        if stage_id.startswith("unpack:") and record.get("status") == "ok":
            self.sessions.drop_workspace(ws.root)
        self.emit_event("stage.end", {"stage": stage_id, "result": out})
        return out

    # -- query -----------------------------------------------------------
    def query(
        self,
        ws: Workspace,
        domain: str,
        op: str,
        params: dict[str, Any] | None = None,
    ) -> dict:
        spec = self.registry.query_domain(domain)
        if spec is None:
            raise XaError(f"unknown query domain {domain!r}", code="query.domain")
        params = dict(params or {})
        if spec.ops and op not in spec.ops:
            raise XaError(f"unsupported {domain} op: {op}", code="bad-param")
        self.emit_event(
            "query.start", {"domain": domain, "op": op, "ws": str(ws.root)}
        )
        try:
            result = spec.handler(self, ws, op, params)
        except Exception:
            if spec.name == "decompile":
                self.sessions.drop_workspace(ws.root)
            raise
        out = dict(result) if isinstance(result, dict) else {"result": result}
        out.setdefault("ok", True)
        out.setdefault("ws", str(ws.root))
        self.emit_event(
            "query.end", {"domain": domain, "op": op, "ok": out.get("ok")}
        )
        return out

    # -- actions ---------------------------------------------------------
    def invoke(
        self,
        action: str,
        params: dict[str, Any] | None = None,
        *,
        ws: Workspace | None = None,
    ) -> dict:
        spec = self.registry.action(action)
        if spec is None:
            raise XaError(f"unknown action {action!r}", code="action.unknown")
        params = dict(params or {})
        if spec.requires_host_exec and not (
            params.get("allow_host_exec")
            or self.policy.allow_host_exec
            or os.environ.get("XA_ALLOW_HOST_EXEC") == "1"
        ):
            raise GateError(
                f"{action}.host_exec",
                "requires --allow-host-exec",
                result="not_run",
                code="host_exec_denied",
            )
        if spec.requires_ws:
            if ws is not None:
                params.setdefault("__workspace__", ws)
                params.setdefault("ws_path", str(ws.root))
            elif not (
                params.get("ws_path")
                or params.get("ws")
                or params.get("__workspace__")
            ):
                raise XaError(
                    f"action {action} requires a workspace",
                    code="action.ws_required",
                )
        return spec.handler(self, params)

    # -- skills ----------------------------------------------------------
    def _select_bundled_skill(
        self,
        skills: list[dict[str, Any]],
        skill: str | None,
        reference: str | None,
    ) -> dict[str, Any] | None:
        if not skill:
            if reference:
                raise XaError(
                    "reference requires skill", code="skill.reference_requires_skill"
                )
            return None
        selected = next(
            (
                item
                for item in skills
                if item["name"] == skill or item["dir"] == skill
            ),
            None,
        )
        if selected is None:
            names = ", ".join(item["name"] for item in skills)
            raise XaError(
                f"unknown skill {skill!r}; available: {names}",
                code="skill.not_found",
            )
        path = Path(selected["path"])
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise XaError(f"cannot read skill {skill}: {exc}", code="skill.read") from exc
        result: dict[str, Any] = {
            **selected,
            "content": content,
        }
        if reference:
            ref_name = Path(reference).name
            if ref_name.endswith(".md"):
                ref_name = ref_name[:-3]
            ref = next(
                (item for item in selected["references"] if item["name"] == ref_name),
                None,
            )
            if ref is None:
                names = ", ".join(item["name"] for item in selected["references"])
                raise XaError(
                    f"unknown reference {reference!r} in skill {selected['name']}; available: {names}",
                    code="skill.reference_not_found",
                )
            ref_path = Path(ref["path"])
            try:
                ref_content = ref_path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                raise XaError(
                    f"cannot read reference {reference}: {exc}", code="skill.read"
                ) from exc
            result["reference"] = {**ref, "content": ref_content}
        return result

    def load_skill_bundle(
        self,
        *,
        route: str | None = None,
        stopped_at: str | None = None,
        stage: str | None = None,
        include_entry: bool = False,
        skill: str | None = None,
        reference: str | None = None,
    ) -> dict:
        skills = self.skill_index()
        skills_root = self._skills_root()
        selected_skill = self._select_bundled_skill(skills, skill, reference)
        entry_path = skills_root / "xenoanalyzer" / "SKILL.md"
        entry_text = None
        if include_entry and entry_path.is_file():
            entry_text = entry_path.read_text(encoding="utf-8", errors="replace")
        refs = self.registry.skill_refs()
        filtered = bool(route or stopped_at or stage)
        if filtered:
            selected = []
            for ref in refs:
                matched = False
                if route and route in ref.routes:
                    matched = True
                if stage and (stage == ref.name or stage in ref.stages):
                    matched = True
                if stopped_at and (
                    stopped_at in ref.stages or stopped_at == ref.name
                ):
                    matched = True
                if stopped_at == "needs_human" and ref.name in (
                    "unpack-vmp",
                    "unpack-themida",
                ):
                    matched = True
                if matched:
                    selected.append(ref)
            for name in ("triage", "analysis", "report"):
                ref = self.registry.skill_ref(name)
                if ref is not None and ref not in selected:
                    selected.append(ref)
        elif selected_skill is not None:
            selected = []
        else:
            selected = list(refs)
        references = []
        for ref in sorted(selected, key=lambda item: item.name):
            path = Path(ref.path)
            try:
                content = (
                    path.read_text(encoding="utf-8", errors="replace")
                    if path.is_file()
                    else ""
                )
            except OSError:
                content = ""
            references.append(
                {
                    "name": ref.name,
                    "path": str(path),
                    "summary": ref.summary,
                    "content": content,
                }
            )
        return {
            "ok": True,
            "entry": entry_text,
            "skills": skills,
            "skill": selected_skill,
            "references": references,
        }


__all__ = [
    "ExecutionPolicy",
    "IDLE_SECONDS",
    "SessionManager",
    "WorkflowRuntime",
]
