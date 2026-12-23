"""Discover, relocate, and clean up legacy workspace directories."""

from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path
from typing import Any

from .errors import XaError
from .util import ensure_under, sha256_file
from .workspace import SUFFIXES


def _read_manifest(ws_dir: Path) -> dict[str, Any] | None:
    path = ws_dir / "manifest.json"
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    return loaded if isinstance(loaded, dict) else None


def _manifest_sha(ws_dir: Path) -> str | None:
    manifest = _read_manifest(ws_dir)
    if manifest is None:
        return None
    sample = manifest.get("sample") if isinstance(manifest.get("sample"), dict) else {}
    sha = sample.get("sha256")
    return str(sha) if isinstance(sha, str) and sha else None


def _dir_size(path: Path) -> int:
    total = 0
    try:
        for child in path.rglob("*"):
            if child.is_file():
                try:
                    total += child.stat().st_size
                except OSError:
                    continue
    except OSError:
        return total
    return total


def _iter_workspace_dirs(root: Path) -> list[Path]:
    found: list[Path] = []
    try:
        children = sorted(root.iterdir(), key=lambda p: p.name)
    except OSError:
        return found
    for child in children:
        if not child.is_dir():
            continue
        if (child / "manifest.json").is_file():
            found.append(child)
            continue
        if child.name.startswith("_"):
            try:
                nested = sorted(child.iterdir(), key=lambda p: p.name)
            except OSError:
                continue
            for grand in nested:
                if grand.is_dir() and (grand / "manifest.json").is_file():
                    found.append(grand)
    return found


def discover_workspaces(root: Path) -> list[dict[str, Any]]:
    root_p = Path(root).expanduser().resolve()
    if not root_p.is_dir():
        return []
    items: list[dict[str, Any]] = []
    for ws_dir in _iter_workspace_dirs(root_p):
        manifest = _read_manifest(ws_dir)
        if manifest is None:
            continue
        sample = manifest.get("sample") if isinstance(manifest.get("sample"), dict) else {}
        original_path = sample.get("original_path")
        original_path = (
            str(original_path)
            if isinstance(original_path, str) and original_path.strip()
            else None
        )
        sha = sample.get("sha256")
        sha = str(sha) if isinstance(sha, str) and sha else ""
        dest: Path | None = None
        if original_path is not None:
            candidate_parent = Path(original_path).expanduser().parent
            if candidate_parent.is_dir():
                dest = candidate_parent / ws_dir.name
        src_resolved = ws_dir.resolve()
        if dest is None:
            status = "missing_sample_parent"
        elif src_resolved == dest.resolve():
            status = "already_at_dest"
        elif dest.exists():
            dest_sha = _manifest_sha(dest)
            if dest_sha is not None and sha and dest_sha == sha:
                status = "conflict_same_sha"
            else:
                status = "conflict_diff_sha"
        else:
            status = "ready"
        manifest_path = ws_dir / "manifest.json"
        try:
            mtime = manifest_path.stat().st_mtime
        except OSError:
            mtime = 0.0
        items.append(
            {
                "name": ws_dir.name,
                "path": str(src_resolved),
                "original_path": original_path,
                "sha256": sha,
                "manifest_mtime": mtime,
                "size_bytes": _dir_size(ws_dir),
                "dest": str(dest) if dest is not None else None,
                "status": status,
            }
        )
    items.sort(key=lambda item: item["path"])
    return items


def _validate_workspace_dir(path: Path) -> None:
    manifest = _read_manifest(path)
    if manifest is None:
        raise XaError(
            f"workspace manifest unreadable: {path}", code="workspace.missing"
        )
    sample = manifest.get("sample") if isinstance(manifest.get("sample"), dict) else {}
    rel = sample.get("workspace_path")
    expected = sample.get("sha256")
    if not isinstance(rel, str) or not rel or not isinstance(expected, str) or not expected:
        raise XaError(
            f"workspace manifest missing sample metadata: {path}",
            code="workspace.schema",
        )
    sample_path = ensure_under(path, rel)
    if not sample_path.is_file():
        raise XaError(f"sample missing at {rel}", code="sample.missing")
    actual = sha256_file(sample_path)
    if actual != expected:
        raise XaError(
            f"sample changed: {actual[:12]} != {expected[:12]}", code="sample.hash"
        )


def _free_dest(parent: Path, name: str, created: dict[Path, str]) -> Path:
    for suffix in SUFFIXES:
        candidate = parent / f"{name}-{suffix}"
        if not candidate.exists() and candidate not in created:
            return candidate
    raise XaError(f"too many workspaces for {name}", code="workspace.exhausted")


def _within_any(path: Path, roots: set[Path]) -> bool:
    if not roots:
        return False
    try:
        resolved = path.resolve()
    except OSError:
        return False
    for root in roots:
        try:
            resolved.relative_to(root)
            return True
        except ValueError:
            continue
    return False


def _dest_inside_workspace(dest: Path, src: Path) -> bool:
    src_resolved = src.resolve()
    try:
        parent = dest.parent.resolve()
    except OSError:
        parent = dest.parent
    for ancestor in (parent, *parent.parents):
        try:
            if ancestor.resolve() == src_resolved:
                continue
        except OSError:
            pass
        if (ancestor / "manifest.json").is_file():
            return True
    return False


def _dest_in_temp_container(dest: Path, root: Path) -> bool:
    try:
        rel = dest.resolve().relative_to(root)
    except (OSError, ValueError):
        return False
    parts = rel.parts
    return bool(parts) and parts[0].startswith("_")


def migrate_workspaces(
    from_root: Path,
    *,
    dry_run: bool = True,
    copy_only: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    root = Path(from_root).expanduser().resolve()
    discovered = discover_workspaces(root)
    items: list[dict[str, Any]] = []
    migrated: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    planned_removed: set[Path] = set()
    planned_created: dict[Path, str] = {}

    def skip_item(
        name: str, src: Path, dest: Path | None, status: str, reason: str
    ) -> None:
        item = {
            "name": name,
            "src": str(src),
            "dest": str(dest) if dest is not None else None,
            "status": status,
            "action": "skipped",
            "reason": reason,
        }
        skipped.append(item)
        items.append(item)

    for entry in discovered:
        src = Path(entry["path"])
        name = str(entry["name"])
        original_path = entry.get("original_path")
        sha = str(entry.get("sha256") or "")
        parent = Path(original_path).expanduser().parent if original_path else None
        if (
            parent is None
            or not parent.is_dir()
            or _within_any(parent, planned_removed)
        ):
            skip_item(name, src, None, "missing_sample_parent", "missing_sample_parent")
            continue
        dest = parent / name
        if src.resolve() == dest.resolve():
            skip_item(name, src, dest, "already_at_dest", "already_at_dest")
            continue
        dest_exists = dest.exists()
        dest_sha = _manifest_sha(dest) if dest_exists else None
        item_status = "ready"
        if dest_exists:
            if dest_sha is not None and sha and dest_sha == sha:
                skip_item(name, src, dest, "conflict_same_sha", "conflict_same_sha")
                continue
            if not force:
                skip_item(
                    name, src, dest, "conflict_diff_sha", "conflict_diff_sha"
                )
                continue
            dest = _free_dest(parent, name, planned_created)
            item_status = "conflict_diff_sha"
        elif dest in planned_created:
            existing_sha = planned_created[dest]
            if existing_sha and sha and existing_sha == sha:
                skip_item(name, src, dest, "conflict_same_sha", "conflict_same_sha")
                continue
            if not force:
                skip_item(
                    name, src, dest, "conflict_diff_sha", "conflict_diff_sha"
                )
                continue
            dest = _free_dest(parent, name, planned_created)
            item_status = "conflict_diff_sha"
        if _dest_inside_workspace(dest, src):
            skip_item(name, src, dest, "unsafe_destination", "dest_inside_workspace")
            continue
        if _dest_in_temp_container(dest, root):
            skip_item(name, src, dest, "unsafe_destination", "dest_in_temp_container")
            continue
        planned_action = "would_copy" if copy_only else "would_move"
        item = {
            "name": name,
            "src": str(src),
            "dest": str(dest),
            "status": item_status,
        }
        if dry_run:
            item["action"] = planned_action
            planned_created[dest] = sha
            if not copy_only:
                planned_removed.add(src.resolve())
            migrated.append(item)
            items.append(item)
            continue
        staging = dest.parent / f".{dest.name}.migrating-{os.getpid()}"
        dest_created = False
        try:
            _validate_workspace_dir(src)
            if staging.exists():
                shutil.rmtree(staging)
            shutil.copytree(src, staging)
            os.replace(staging, dest)
            dest_created = True
            _validate_workspace_dir(dest)
            if copy_only:
                action = "copied"
            else:
                shutil.rmtree(src)
                action = "moved"
            item["action"] = action
            planned_created[dest] = sha
            if not copy_only:
                planned_removed.add(src.resolve())
            migrated.append(item)
            items.append(item)
        except Exception as exc:  # noqa: BLE001 - per-workspace failure is recorded
            if staging.exists():
                shutil.rmtree(staging, ignore_errors=True)
            if dest_created and dest.exists():
                shutil.rmtree(dest, ignore_errors=True)
            error = exc.message if isinstance(exc, XaError) else f"{type(exc).__name__}: {exc}"
            code = exc.code if isinstance(exc, XaError) else "migrate.error"
            failed = {
                **item,
                "action": "skipped",
                "reason": code,
                "error": error,
            }
            skipped.append(failed)
            items.append(failed)
    return {
        "ok": True,
        "from_root": str(root),
        "dry_run": dry_run,
        "copy_only": copy_only,
        "force": force,
        "migrated": migrated,
        "skipped": skipped,
        "items": items,
    }


def _candidate_mtime(path: Path) -> float:
    manifest = path / "manifest.json"
    try:
        if manifest.is_file():
            return manifest.stat().st_mtime
        return path.stat().st_mtime
    except OSError:
        return 0.0


def clean_workspaces(
    root: Path,
    *,
    dry_run: bool = True,
    only_temp: bool = False,
    orphans: bool = False,
    older_than_days: int | None = None,
) -> dict[str, Any]:
    if not only_temp and not orphans and older_than_days is None:
        raise XaError(
            "specify at least one filter: --only-temp, --orphans, or --older-than-days",
            code="cli.args",
        )
    root_p = Path(root).expanduser().resolve()
    if not root_p.is_dir():
        return {
            "ok": True,
            "root": str(root_p),
            "dry_run": dry_run,
            "deleted_count": 0,
            "freed_bytes": 0,
            "reclaimable_bytes": 0,
            "items": [],
        }
    discovered = discover_workspaces(root_p)
    candidates: dict[Path, set[str]] = {}

    def add(path: Path, reason: str) -> None:
        try:
            resolved = path.resolve()
        except OSError:
            return
        if resolved == root_p:
            return
        try:
            resolved.relative_to(root_p)
        except ValueError:
            return
        candidates.setdefault(resolved, set()).add(reason)

    if only_temp:
        try:
            for child in root_p.iterdir():
                if not (child.is_dir() and child.name.startswith("_")):
                    continue
                if (child / "manifest.json").is_file():
                    continue
                add(child, "only_temp")
        except OSError:
            pass
    if orphans:
        for entry in discovered:
            original = entry.get("original_path")
            if not original or not Path(str(original)).expanduser().exists():
                add(Path(entry["path"]), "orphans")
    if older_than_days is not None and not only_temp and not orphans:
        for entry in discovered:
            add(Path(entry["path"]), "older_than_days")
    if older_than_days is not None:
        cutoff = float(older_than_days) * 86400.0
        now = time.time()
        for path in list(candidates):
            if (now - _candidate_mtime(path)) < cutoff:
                candidates.pop(path, None)

    ordered = sorted(candidates, key=lambda p: (len(p.parts), str(p)))
    kept: list[Path] = []
    for path in ordered:
        if any(path.is_relative_to(parent) for parent in kept):
            continue
        kept.append(path)

    items: list[dict[str, Any]] = []
    deleted_count = 0
    freed_bytes = 0
    reclaimable_bytes = 0
    for path in sorted(kept, key=str):
        size = _dir_size(path)
        reclaimable_bytes += size
        reasons = sorted(candidates[path])
        item: dict[str, Any] = {
            "path": str(path),
            "name": path.name,
            "kind": "+".join(reasons),
            "reasons": reasons,
            "bytes": size,
            "mtime": _candidate_mtime(path),
            "action": "would_delete" if dry_run else "deleted",
        }
        if not dry_run:
            rel = path.relative_to(root_p).as_posix()
            checked = ensure_under(root_p, rel)
            if checked.resolve() != path.resolve():
                raise XaError(
                    f"path outside workspace root: {path}", code="path.escape"
                )
            try:
                shutil.rmtree(path)
            except OSError as exc:
                item["action"] = "failed"
                item["error"] = f"{type(exc).__name__}: {exc}"
            else:
                deleted_count += 1
                freed_bytes += size
        items.append(item)
    return {
        "ok": True,
        "root": str(root_p),
        "dry_run": dry_run,
        "deleted_count": deleted_count,
        "freed_bytes": freed_bytes,
        "reclaimable_bytes": reclaimable_bytes,
        "items": items,
    }
