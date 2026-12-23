from __future__ import annotations

import json
from pathlib import Path

import pytest

from xenoanalyzer.errors import GateError, XaError
from xenoanalyzer.util import sha256_file, write_json
from xenoanalyzer.workspace import Workspace


def make_sample(tmp_path, name="sample.bin", data=b"hello world"):
    p = tmp_path / name
    p.write_bytes(data)
    return p


def test_create_layout_and_manifest(tmp_path):
    sample = make_sample(tmp_path, "中文 样本.exe", b"MZ fake")
    ws = Workspace.create(sample, tmp_path / "ws")
    assert ws.root.name.endswith(ws.sample_sha[:8])
    assert (ws.root / "manifest.json").is_file()
    assert (ws.root / "sample.json").is_file()
    for name in ("sample", "active", "artifacts", "reports", "logs"):
        assert (ws.root / name).is_dir()
    manifest = json.loads((ws.root / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema"] == 2
    assert manifest["sample"]["original_name"] == "中文 样本.exe"
    assert manifest["sample"]["workspace_path"] == "sample/_____.exe"
    assert manifest["active_sample"] == "sample/_____.exe"
    assert manifest["sample"]["sha256"] == sha256_file(sample)
    assert manifest["plugins"] == []
    assert manifest["harness"] == {"mode": "external", "driver": None, "last_session": None}
    assert manifest["stages"] == []
    assert manifest["next"] == []


def test_create_reuses_same_workspace(tmp_path):
    sample = make_sample(tmp_path)
    first = Workspace.create(sample, tmp_path / "ws")
    second = Workspace.create(sample, tmp_path / "ws")
    assert first.root == second.root
    assert len(list((tmp_path / "ws").iterdir())) == 1


def test_default_workspace_root_is_sample_directory(tmp_path, monkeypatch):
    monkeypatch.setenv("XA_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("XA_WORKSPACES", raising=False)
    sample_dir = tmp_path / "samples"
    sample_dir.mkdir()
    sample = make_sample(sample_dir)

    from xenoanalyzer.config import Settings

    settings = Settings.load()
    assert settings.workspace_root_for(sample) == sample_dir.resolve()
    ws = Workspace.create(sample)
    assert ws.root.parent == sample_dir.resolve()
    assert (ws.root / "sample").is_dir()

    monkeypatch.setenv("XA_WORKSPACES", str(tmp_path / "custom"))
    explicit = Settings.load()
    assert explicit.workspace_root_for(sample) == tmp_path / "custom"
    assert explicit.workspace_root_for(sample, tmp_path / "override") == tmp_path / "override"


def squat_workspace(root, sample, sha="0" * 64):
    """Create a directory occupying the workspace name for a different hash."""
    from xenoanalyzer.util import safe_name

    target = root / f"{safe_name(sample.stem)}-{sha256_file(sample)[:8]}"
    (target / "sample").mkdir(parents=True)
    (target / "sample" / "other.bin").write_bytes(b"other")
    (target / "manifest.json").write_text(
        json.dumps(
            {
                "schema": 2,
                "sample": {"workspace_path": "sample/other.bin", "sha256": sha, "original_path": "x"},
                "active_sample": "sample/other.bin",
                "plugins": [],
                "harness": {"mode": "external", "driver": None, "last_session": None},
                "stages": [],
                "next": [],
            }
        ),
        encoding="utf-8",
    )
    return target


def test_create_rejects_name_collision_without_force(tmp_path):
    sample = make_sample(tmp_path)
    root = tmp_path / "ws"
    squat = squat_workspace(root, sample)
    with pytest.raises(XaError) as exc:
        Workspace.create(sample, root)
    assert exc.value.code == "workspace.hash_mismatch"
    assert squat.is_dir()


def test_create_force_uses_suffix_on_collision(tmp_path):
    sample = make_sample(tmp_path)
    root = tmp_path / "ws"
    squat = squat_workspace(root, sample)
    ws = Workspace.create(sample, root, force=True)
    assert ws.root != squat
    assert ws.root.name.endswith("-b")
    assert squat.is_dir()


def test_open_detects_tampered_sample(tmp_path):
    sample = make_sample(tmp_path)
    ws = Workspace.create(sample, tmp_path / "ws")
    ws.sample_path().write_bytes(b"tampered")
    with pytest.raises(GateError) as exc:
        Workspace.open(ws.root)
    assert exc.value.gate == "sample.hash"


def test_record_stage_hashes_artifacts_and_updates_next(tmp_path):
    sample = make_sample(tmp_path)
    ws = Workspace.create(sample, tmp_path / "ws")
    ws.write_artifact("artifacts/triage.json", b'{"x": 1}')
    record = ws.record_stage(
        {
            "id": "triage",
            "status": "ok",
            "tool": "xenoanalyzer.triage",
            "summary": "PE x86-64",
            "artifacts": ["artifacts/triage.json"],
            "verification": {"gate": "triage.parse", "result": "pass", "detail": ""},
            "data": {"recommended_route": "vmp"},
        }
    )
    assert record["artifacts"][0]["path"] == "artifacts/triage.json"
    assert record["artifacts"][0]["sha256"] == sha256_file(ws.root / "artifacts/triage.json")
    assert record["artifacts"][0]["size"] == len(b'{"x": 1}')
    assert record["tool_version"]
    reloaded = json.loads((ws.root / "manifest.json").read_text(encoding="utf-8"))
    assert reloaded["next"][0]["stage"] == "unpack:vmp"


def test_record_stage_rejects_missing_artifact(tmp_path):
    ws = Workspace.create(make_sample(tmp_path), tmp_path / "ws")
    with pytest.raises(XaError) as exc:
        ws.record_stage(
            {
                "id": "triage",
                "status": "ok",
                "artifacts": ["artifacts/nope.json"],
                "verification": {"gate": "g", "result": "pass"},
            }
        )
    assert exc.value.code == "artifact.missing"


def test_record_stage_rejects_bad_status(tmp_path):
    ws = Workspace.create(make_sample(tmp_path), tmp_path / "ws")
    with pytest.raises(XaError) as exc:
        ws.record_stage({"id": "triage", "status": "great", "verification": {"gate": "g", "result": "pass"}})
    assert exc.value.code == "stage.invalid"


def test_artifact_path_rejects_escape(tmp_path):
    ws = Workspace.create(make_sample(tmp_path), tmp_path / "ws")
    with pytest.raises(XaError) as exc:
        ws.artifact_path("../escape.json")
    assert exc.value.code == "path.escape"


def test_stages_are_append_only_and_latest_wins(tmp_path):
    ws = Workspace.create(make_sample(tmp_path), tmp_path / "ws")
    ws.write_artifact("artifacts/a.json", b"1")
    for status in ("failed", "ok"):
        ws.record_stage(
            {
                "id": "triage",
                "status": status,
                "started_at": f"2026-01-01T00:00:0{1 if status == 'failed' else 2}+00:00",
                "artifacts": ["artifacts/a.json"],
                "verification": {"gate": "triage.parse", "result": "pass" if status == "ok" else "fail"},
            }
        )
    ws = Workspace.open(ws.root)
    assert len(ws.manifest["stages"]) == 2
    assert ws.latest("triage")["status"] == "ok"


def test_set_active_sample_and_update_meta(tmp_path):
    ws = Workspace.create(make_sample(tmp_path), tmp_path / "ws")
    ws.write_artifact("active/dump.exe", b"MZ dump")
    ws.set_active_sample("active/dump.exe")
    assert ws.active_sample_path() == (ws.root / "active" / "dump.exe").resolve()
    ws.update_sample_meta(format="PE", arch="x86-64")
    assert ws.manifest["sample"]["format"] == "PE"


def test_open_with_relative_path_keeps_paths_usable(tmp_path, monkeypatch):
    ws = Workspace.create(make_sample(tmp_path), tmp_path / "ws")
    monkeypatch.chdir(tmp_path)
    opened = Workspace.open(Path("ws") / ws.root.name)

    assert opened.root.is_absolute()
    log = opened.log_path("unpack:vmp")
    log.write_text("x", encoding="utf-8")
    record = opened.record_stage(
        {
            "id": "unpack:vmp",
            "status": "failed",
            "artifacts": [log],
            "verification": {"gate": "unpack.dump", "result": "fail", "detail": ""},
        }
    )
    assert record["artifacts"][0]["path"].startswith("logs/")


def test_open_rejects_unknown_schema(tmp_path):
    ws = Workspace.create(make_sample(tmp_path), tmp_path / "ws")
    manifest = json.loads((ws.root / "manifest.json").read_text(encoding="utf-8"))
    manifest["schema"] = 99
    write_json(ws.root / "manifest.json", manifest)
    with pytest.raises(XaError) as exc:
        Workspace.open(ws.root)
    assert exc.value.code == "workspace.schema"


def test_open_rejects_schema_one(tmp_path):
    ws = Workspace.create(make_sample(tmp_path), tmp_path / "ws")
    manifest = json.loads((ws.root / "manifest.json").read_text(encoding="utf-8"))
    manifest["schema"] = 1
    write_json(ws.root / "manifest.json", manifest)
    with pytest.raises(XaError) as exc:
        Workspace.open(ws.root)
    assert exc.value.code == "workspace.schema"


def test_record_stage_keeps_backend_and_metadata_persists(tmp_path):
    from types import SimpleNamespace

    ws = Workspace.create(make_sample(tmp_path), tmp_path / "ws")
    registry = SimpleNamespace(plugins=lambda: [SimpleNamespace(name="core", version="1.0")])
    ws.record_plugins(registry)
    ws.set_harness_meta(mode="internal", driver="deterministic", last_session="ses-1")
    ws.write_artifact("artifacts/note.json", b"{}")
    record = ws.record_stage(
        {
            "id": "decompile:open",
            "status": "ok",
            "artifacts": ["artifacts/note.json"],
            "verification": {"gate": "decompile.session", "result": "pass", "detail": ""},
            "backend": "mashbox-decomp",
        }
    )
    assert record["backend"] == "mashbox-decomp"
    reloaded = Workspace.open(ws.root).manifest
    assert reloaded["plugins"] == [{"name": "core", "version": "1.0"}]
    assert reloaded["harness"] == {
        "mode": "internal",
        "driver": "deterministic",
        "last_session": "ses-1",
    }
    assert reloaded["stages"][0]["backend"] == "mashbox-decomp"
