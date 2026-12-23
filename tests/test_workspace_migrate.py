"""Legacy workspace discovery, migration, and cleanup."""

from __future__ import annotations

import json
import os
import shutil
import time

from conftest import pe_gnu_marker

from xenoanalyzer.cli import main
from xenoanalyzer.workspace import Workspace
from xenoanalyzer.workspace_migrate import (
    clean_workspaces,
    discover_workspaces,
    migrate_workspaces,
)


def _legacy_workspace(tmp_path, name="legacy-root"):
    sample_dir = tmp_path / "samples"
    sample_dir.mkdir(parents=True, exist_ok=True)
    sample = sample_dir / f"{name}.exe"
    sample.write_bytes(pe_gnu_marker().read_bytes())
    legacy_root = tmp_path / name
    ws = Workspace.create(sample, legacy_root)
    return sample, legacy_root, ws


def test_discover_and_cli_list_ready(tmp_path, capsys):
    sample, legacy_root, ws = _legacy_workspace(tmp_path)
    items = discover_workspaces(legacy_root)
    assert len(items) == 1
    item = items[0]
    assert item["path"] == str(ws.root.resolve())
    assert item["original_path"] == str(sample.resolve())
    assert item["status"] == "ready"
    assert item["dest"] == str(sample.resolve().parent / ws.root.name)

    code = main(["workspace", "list", "--root", str(legacy_root), "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["count"] == 1
    assert payload["workspaces"][0]["status"] == "ready"


def test_migrate_dry_run_copy_and_move(tmp_path):
    sample, legacy_root, ws = _legacy_workspace(tmp_path, "legacy-copy")
    dest = sample.parent / ws.root.name

    dry = migrate_workspaces(legacy_root)
    assert dry["ok"] is True
    assert dry["dry_run"] is True
    assert dry["items"][0]["action"] == "would_move"
    assert dry["items"][0]["src"] == str(ws.root.resolve())
    assert dry["items"][0]["dest"] == str(dest)
    assert ws.root.is_dir()
    assert not dest.exists()

    copied = migrate_workspaces(legacy_root, dry_run=False, copy_only=True)
    assert copied["ok"] is True
    assert copied["items"][0]["action"] == "copied"
    assert copied["migrated"][0]["action"] == "copied"
    assert ws.root.is_dir()
    assert Workspace.open(dest).sample_sha == ws.sample_sha

    shutil.rmtree(dest)
    moved = migrate_workspaces(legacy_root, dry_run=False)
    assert moved["ok"] is True
    assert moved["items"][0]["action"] == "moved"
    assert not ws.root.exists()
    assert Workspace.open(dest).sample_sha == ws.sample_sha


def test_migrate_conflicts_missing_parent_and_force(tmp_path):
    sample, legacy_root, ws = _legacy_workspace(tmp_path, "legacy-conflict")
    same_dest = sample.parent / ws.root.name
    Workspace.create(sample, sample.parent)
    assert discover_workspaces(legacy_root)[0]["status"] == "conflict_same_sha"
    skipped = migrate_workspaces(legacy_root)
    assert skipped["items"][0]["action"] == "skipped"
    assert skipped["items"][0]["reason"] == "conflict_same_sha"
    assert ws.root.is_dir()

    manifest_path = same_dest / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["sample"]["sha256"] = "0" * 64
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    assert discover_workspaces(legacy_root)[0]["status"] == "conflict_diff_sha"
    skipped_diff = migrate_workspaces(legacy_root)
    assert skipped_diff["items"][0]["reason"] == "conflict_diff_sha"

    forced = migrate_workspaces(legacy_root, force=True)
    assert forced["items"][0]["status"] == "conflict_diff_sha"
    assert forced["items"][0]["action"] == "would_move"
    assert forced["items"][0]["dest"].endswith(f"{ws.root.name}-b")

    missing_root_ws = Workspace.create(sample, tmp_path / "missing-root")
    shutil.rmtree(sample.parent)
    assert (
        discover_workspaces(tmp_path / "missing-root")[0]["status"]
        == "missing_sample_parent"
    )
    missing = migrate_workspaces(tmp_path / "missing-root")
    assert missing["items"][0]["action"] == "skipped"
    assert missing["items"][0]["reason"] == "missing_sample_parent"
    assert missing_root_ws.root.is_dir()


def test_clean_requires_filter_and_apply_modes(tmp_path, capsys):
    root = tmp_path / "wsroot"
    root.mkdir()
    temp_dir = root / "_smoke_temp"
    (temp_dir / "nested").mkdir(parents=True)
    (temp_dir / "nested" / "data.bin").write_bytes(b"x" * 128)

    code = main(["workspace", "clean", "--root", str(root), "--json"])
    assert code == 1
    error = json.loads(capsys.readouterr().out)
    assert error["ok"] is False
    assert error["code"] == "cli.args"

    dry = clean_workspaces(root, only_temp=True)
    assert dry["ok"] is True
    assert dry["dry_run"] is True
    assert dry["deleted_count"] == 0
    assert dry["items"][0]["action"] == "would_delete"
    assert dry["items"][0]["name"] == "_smoke_temp"
    assert dry["reclaimable_bytes"] >= 128
    assert temp_dir.is_dir()

    applied = clean_workspaces(root, dry_run=False, only_temp=True)
    assert applied["deleted_count"] == 1
    assert applied["freed_bytes"] >= 128
    assert not temp_dir.exists()
    assert root.is_dir()


def test_migrate_skips_duplicate_dest_and_unsafe_destinations(tmp_path):
    sample_dir = tmp_path / "samples"
    sample_dir.mkdir()
    sample = sample_dir / "dup.exe"
    sample.write_bytes(pe_gnu_marker().read_bytes())

    dup_root = tmp_path / "dup-root"
    ws = Workspace.create(sample, dup_root)
    nested = dup_root / "_container" / ws.root.name
    shutil.copytree(ws.root, nested)
    dry = migrate_workspaces(dup_root)
    actions = sorted(item["action"] for item in dry["items"])
    assert actions == ["skipped", "would_move"]
    skipped = [item for item in dry["items"] if item["action"] == "skipped"]
    assert skipped[0]["reason"] == "conflict_same_sha"
    assert len(dry["migrated"]) == 1

    applied = migrate_workspaces(dup_root, dry_run=False)
    assert len(applied["migrated"]) == 1
    assert applied["migrated"][0]["action"] == "moved"
    assert len(applied["skipped"]) == 1
    assert applied["skipped"][0]["reason"] == "conflict_same_sha"
    assert nested.is_dir() or ws.root.is_dir()

    outer_sample_dir = tmp_path / "outer-src"
    outer_sample_dir.mkdir()
    outer_sample = outer_sample_dir / "outer.exe"
    outer_sample.write_bytes(pe_gnu_marker().read_bytes())
    outer_ws = Workspace.create(outer_sample, tmp_path / "outer-root")
    inner_sample = outer_ws.root / "artifacts" / "inner.exe"
    inner_sample.write_bytes(pe_gnu_marker().read_bytes() + b"inner")
    inner_root = tmp_path / "inner-root"
    Workspace.create(inner_sample, inner_root)
    inside = migrate_workspaces(inner_root)
    assert inside["items"][0]["action"] == "skipped"
    assert inside["items"][0]["reason"] == "dest_inside_workspace"

    temp_root = tmp_path / "temp-dest-root"
    temp_sample_dir = temp_root / "_probe"
    temp_sample_dir.mkdir(parents=True)
    temp_sample = temp_sample_dir / "probe.exe"
    temp_sample.write_bytes(pe_gnu_marker().read_bytes() + b"probe")
    Workspace.create(temp_sample, temp_root)
    temp_result = migrate_workspaces(temp_root)
    assert temp_result["items"][0]["action"] == "skipped"
    assert temp_result["items"][0]["reason"] == "dest_in_temp_container"


def test_migrate_moves_legacy_schema1_workspace(tmp_path):
    sample, legacy_root, ws = _legacy_workspace(tmp_path, "legacy-schema1")
    manifest_path = ws.root / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["schema"] = 1
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    dest = sample.parent / ws.root.name
    result = migrate_workspaces(legacy_root, dry_run=False)
    assert result["items"][0]["action"] == "moved", result["items"][0]
    assert not ws.root.exists()
    assert (dest / "manifest.json").is_file()
    assert json.loads((dest / "manifest.json").read_text(encoding="utf-8"))["schema"] == 1


def test_clean_only_temp_protects_real_underscore_workspace(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    sample = tmp_path / "sample.exe"
    sample.write_bytes(pe_gnu_marker().read_bytes())
    ws = Workspace.create(sample, tmp_path / "staging")
    real = root / "_real-workspace"
    shutil.move(str(ws.root), real)
    temp_dir = root / "_temp-container"
    temp_dir.mkdir()
    (temp_dir / "data").write_text("x", encoding="utf-8")
    result = clean_workspaces(root, only_temp=True)
    names = [item["name"] for item in result["items"]]
    assert names == ["_temp-container"]
    assert "_real-workspace" not in names


def test_clean_orphans_older_than_days_and_nested_discovery(tmp_path):
    root = tmp_path / "wsroot"
    root.mkdir()
    sample_dir = tmp_path / "samples"
    sample_dir.mkdir()
    sample = sample_dir / "orphan.exe"
    sample.write_bytes(pe_gnu_marker().read_bytes())
    ws = Workspace.create(sample, root)
    shutil.rmtree(sample_dir)
    assert discover_workspaces(root)[0]["status"] == "missing_sample_parent"
    dry = clean_workspaces(root, orphans=True)
    assert [item["name"] for item in dry["items"]] == [ws.root.name]
    assert dry["items"][0]["kind"] == "orphans"
    applied = clean_workspaces(root, dry_run=False, orphans=True)
    assert applied["deleted_count"] == 1
    assert not ws.root.exists()

    old_sample_dir = tmp_path / "old-samples"
    old_sample_dir.mkdir()
    sample2 = old_sample_dir / "old.exe"
    sample2.write_bytes(pe_gnu_marker().read_bytes())
    old_ws = Workspace.create(sample2, root)
    old_time = time.time() - 10 * 86400
    os.utime(old_ws.root / "manifest.json", (old_time, old_time))
    fresh = clean_workspaces(root, older_than_days=5)
    assert [item["name"] for item in fresh["items"]] == [old_ws.root.name]
    none = clean_workspaces(root, older_than_days=30)
    assert none["items"] == []

    container = root / "_container"
    nested_sample = tmp_path / "nested-sample.exe"
    nested_sample.write_bytes(pe_gnu_marker().read_bytes() + b"nested")
    nested_ws = Workspace.create(nested_sample, container)
    names = {item["name"] for item in discover_workspaces(root)}
    assert nested_ws.root.name in names
