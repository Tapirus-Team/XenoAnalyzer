"""Workspace: the single source of truth for samples, stages and artifacts."""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from . import __version__
from .errors import GateError, XaError
from .stages import RESULTS, STATUSES, latest_stage, latest_stages
from .util import (
    ensure_under,
    now_iso,
    read_json,
    safe_name,
    sha256_file,
    write_json,
    write_json_atomic,
)

MANIFEST = "manifest.json"
SAMPLE_JSON = "sample.json"
SCHEMA = 2
DIRS = ("sample", "active", "artifacts", "reports", "logs")
_UNSET = object()
SUFFIXES = "bcdefghijklmnopqrstuvwxyz"


@dataclass
class Workspace:
    root: Path
    manifest: dict

    # -- lifecycle -------------------------------------------------------
    @classmethod
    def create(
        cls,
        sample: str | Path,
        root: str | Path | None = None,
        force: bool = False,
    ) -> "Workspace":
        src = Path(sample).expanduser()
        if not src.is_file():
            raise XaError(f"sample is not a file: {sample}", code="sample.missing")
        src = src.resolve()
        sha = sha256_file(src)
        stem = safe_name(src.stem)
        root_p = (
            Path(root).expanduser().resolve() if root else src.parent
        )
        root_p.mkdir(parents=True, exist_ok=True)
        target = root_p / f"{stem}-{sha[:8]}"

        if target.exists():
            existing = cls._try_open(target)
            if existing is not None and existing.manifest["sample"]["sha256"] == sha:
                return existing
            if not force:
                raise XaError(
                    f"workspace {target.name} exists with different content; pass --force to create a new one",
                    code="workspace.hash_mismatch",
                    detail={"workspace": str(target)},
                )
            target = cls._free_name(root_p, f"{stem}-{sha[:8]}")

        for name in DIRS:
            (target / name).mkdir(parents=True, exist_ok=True)
        dest_name = f"{stem}{src.suffix.lower()}"
        dest = target / "sample" / dest_name
        shutil.copy2(src, dest)
        copied = sha256_file(dest)
        if copied != sha:
            raise XaError("sample copy hash mismatch", code="sample.copy_hash")

        manifest = {
            "schema": SCHEMA,
            "sample": {
                "original_path": str(src),
                "original_name": src.name,
                "workspace_path": f"sample/{dest_name}",
                "sha256": sha,
                "size": src.stat().st_size,
                "format": None,
                "arch": None,
                "created_at": now_iso(),
            },
            "active_sample": f"sample/{dest_name}",
            "plugins": [],
            "harness": {"mode": "external", "driver": None, "last_session": None},
            "stages": [],
            "next": [],
        }
        write_json(
            target / SAMPLE_JSON,
            {
                "schema": SCHEMA,
                "original_path": str(src),
                "original_name": src.name,
                "workspace_path": f"sample/{dest_name}",
                "sha256": sha,
                "size": manifest["sample"]["size"],
                "created_at": manifest["sample"]["created_at"],
            },
        )
        ws = cls(root=target, manifest=manifest)
        ws.save()
        return ws

    @classmethod
    def open(cls, path: str | Path) -> "Workspace":
        # an absolute root keeps log/artifact paths valid regardless of the caller's cwd
        root = Path(path).expanduser().resolve()
        manifest_path = root / MANIFEST
        if not manifest_path.is_file():
            raise XaError(f"not a workspace (no manifest.json): {root}", code="workspace.missing")
        manifest = read_json(manifest_path)
        ws = cls(root=root, manifest=manifest)
        ws._validate()
        return ws

    @classmethod
    def _try_open(cls, root: Path) -> "Workspace | None":
        try:
            return cls.open(root)
        except XaError:
            return None

    @classmethod
    def _free_name(cls, root: Path, key: str) -> Path:
        for suffix in SUFFIXES:
            candidate = root / f"{key}-{suffix}"
            if not candidate.exists():
                return candidate
        raise XaError(f"too many workspaces for {key}", code="workspace.exhausted")

    def _validate(self) -> None:
        if self.manifest.get("schema") != SCHEMA:
            raise XaError(
                f"unsupported manifest schema: {self.manifest.get('schema')!r}",
                code="workspace.schema",
            )
        sample = self.manifest.get("sample") or {}
        rel = sample.get("workspace_path")
        if not rel:
            raise XaError("manifest has no sample path", code="workspace.schema")
        path = ensure_under(self.root, rel)
        if not path.is_file():
            raise GateError("sample.hash", f"sample missing at {rel}")
        actual = sha256_file(path)
        if actual != sample.get("sha256"):
            raise GateError("sample.hash", f"sample changed: {actual[:12]} != {sample.get('sha256', '')[:12]}")

    # -- persistence -----------------------------------------------------
    def save(self) -> None:
        write_json_atomic(self.root / MANIFEST, self.manifest)

    @property
    def sample_sha(self) -> str:
        return self.manifest["sample"]["sha256"]

    def update_sample_meta(self, **fields: Any) -> None:
        self.manifest["sample"].update(fields)
        self.save()

    def record_plugins(self, registry: Any) -> None:
        self.manifest["plugins"] = [
            {"name": plugin.name, "version": plugin.version}
            for plugin in registry.plugins()
        ]
        self.save()

    def set_harness_meta(
        self,
        *,
        mode: Any = _UNSET,
        driver: Any = _UNSET,
        last_session: Any = _UNSET,
    ) -> None:
        meta = self.manifest.setdefault(
            "harness", {"mode": "external", "driver": None, "last_session": None}
        )
        if mode is not _UNSET:
            meta["mode"] = mode
        if driver is not _UNSET:
            meta["driver"] = driver
        if last_session is not _UNSET:
            meta["last_session"] = last_session
        self.save()

    # -- samples ---------------------------------------------------------
    def sample_path(self) -> Path:
        return ensure_under(self.root, self.manifest["sample"]["workspace_path"])

    def active_sample_path(self) -> Path:
        rel = self.manifest.get("active_sample") or self.manifest["sample"]["workspace_path"]
        path = ensure_under(self.root, rel)
        if not path.is_file():
            raise XaError(f"active sample missing: {rel}", code="sample.missing")
        return path

    def active_rel(self) -> str:
        return self.manifest.get("active_sample") or self.manifest["sample"]["workspace_path"]

    def set_active_sample(self, rel: str) -> Path:
        path = ensure_under(self.root, rel)
        if not path.is_file():
            raise XaError(f"active sample missing: {rel}", code="sample.missing")
        self.manifest["active_sample"] = path.relative_to(self.root.resolve()).as_posix()
        self.save()
        return path

    # -- artifacts -------------------------------------------------------
    def artifact_path(self, rel: str, *, mkdir: bool = True) -> Path:
        path = ensure_under(self.root, rel)
        if mkdir:
            path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def write_artifact(self, rel: str, data: bytes) -> Path:
        path = self.artifact_path(rel)
        path.write_bytes(data)
        return path

    def read_artifact_json(self, rel: str) -> Any:
        return read_json(self.artifact_path(rel, mkdir=False))

    def log_path(self, stage_id: str) -> Path:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        safe_stage = stage_id.replace(":", "-")
        path = self.root / "logs" / f"{safe_stage}-{stamp}.log"
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    # -- stages ----------------------------------------------------------
    def latest(self, stage_id: str) -> dict | None:
        return latest_stage(self.manifest, stage_id)

    def latest_all(self) -> dict[str, dict]:
        return latest_stages(self.manifest)

    def record_stage(self, record: dict, *, recommender: Any = None) -> dict:
        """Append a stage record, hash its artifacts and recompute ``next``."""
        from . import route as route_module

        if not record.get("id"):
            raise XaError("stage record needs an id", code="stage.invalid")
        status = record.get("status")
        if status not in STATUSES:
            raise XaError(f"invalid stage status: {status!r}", code="stage.invalid")
        verification = record.get("verification") or {"gate": "", "result": "not_run", "detail": ""}
        if verification.get("result") not in RESULTS:
            raise XaError(
                f"invalid verification result: {verification.get('result')!r}", code="stage.invalid"
            )

        entry = {
            "id": record["id"],
            "status": status,
            "tool": record.get("tool") or "xenoanalyzer",
            "tool_version": record.get("tool_version") or __version__,
            "started_at": record.get("started_at") or now_iso(),
            "duration_ms": int(record.get("duration_ms") or 0),
            "argv": list(record.get("argv") or []),
            "exit_code": record.get("exit_code"),
            "summary": record.get("summary") or "",
            "artifacts": self._hash_artifacts(record.get("artifacts") or []),
            "verification": {
                "gate": verification.get("gate", ""),
                "result": verification.get("result", "not_run"),
                "detail": verification.get("detail", ""),
            },
            "error": record.get("error"),
        }
        if record.get("data"):
            entry["data"] = record["data"]
        if isinstance(record.get("backend"), str) and record["backend"]:
            entry["backend"] = record["backend"]

        self.manifest.setdefault("stages", []).append(entry)
        if recommender is not None:
            actions, note = recommender(self.manifest)
        else:
            actions, note = route_module.recommend(self.manifest)
        self.manifest["next"] = actions
        if note:
            self.manifest["next_note"] = note
        else:
            self.manifest.pop("next_note", None)
        self.save()
        return entry

    def _hash_artifacts(self, artifacts: list[Any]) -> list[dict]:
        out: list[dict] = []
        for item in artifacts:
            rel = item["path"] if isinstance(item, dict) else str(item)
            path = ensure_under(self.root, rel)
            if not path.is_file():
                raise XaError(f"artifact missing: {rel}", code="artifact.missing")
            out.append(
                {
                    "path": path.relative_to(self.root.resolve()).as_posix(),
                    "sha256": sha256_file(path),
                    "size": path.stat().st_size,
                }
            )
        return out
