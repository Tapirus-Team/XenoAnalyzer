from __future__ import annotations

import json

import pytest
from conftest import FakeToolchain, pe_gnu_marker

from xenoanalyzer import devirt, triage
from xenoanalyzer.errors import GateError
from xenoanalyzer.tools import tvm
from xenoanalyzer.util import ToolRun, sha256_file, write_json
from xenoanalyzer.workspace import Workspace


def test_verdict_parses_write_devirt_output():
    assert devirt.verdict("  status            VERIFIED\n") == "verified"
    assert devirt.verdict("  status            UNVERIFIED\n") == "unverified"
    assert devirt.verdict("no verdict here") == "unknown"


def test_host_exec_allowed_flags(monkeypatch):
    monkeypatch.delenv(devirt.HOST_EXEC_ENV, raising=False)
    assert devirt.host_exec_allowed(False) is False
    assert devirt.host_exec_allowed(True) is True
    monkeypatch.setenv(devirt.HOST_EXEC_ENV, "1")
    assert devirt.host_exec_allowed(False) is True


def _ws(tmp_path) -> Workspace:
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    triage.run(ws)
    return ws


def _fake_scan_artifact(ws: Workspace, roots=("0x140001000",)) -> None:
    sample = ws.active_sample_path()
    write_json(
        ws.artifact_path("artifacts/devirt/scan.json"),
        {
            "ok": True,
            "module": str(sample),
            "arch": "pe32+",
            "tvm0": {"va": "0x140003000", "size": 4096},
            "roots": list(roots),
            "sha256": sha256_file(sample),
        },
    )


def test_scan_rejects_non_pe_as_not_run(tmp_path):
    from xenoanalyzer import triage as triage_mod

    blob = tmp_path / "code.bin"
    blob.write_bytes(b"\x48\xc7\xc0\x2a\x00\x00\x00\xc3")
    ws = Workspace.create(blob, tmp_path / "ws")
    triage_mod.run(ws)
    with pytest.raises(GateError) as exc:
        devirt.scan(ws, toolchain=FakeToolchain())
    assert exc.value.code == "devirt.format"
    assert exc.value.result == "not_run"
    assert ws.latest("devirt:scan") is None


def test_run_without_tvm0_is_not_run(tmp_path):
    ws = _ws(tmp_path)
    sample = ws.active_sample_path()
    write_json(
        ws.artifact_path("artifacts/devirt/scan.json"),
        {"ok": True, "sha256": sha256_file(sample), "tvm0": None, "roots": []},
    )
    with pytest.raises(GateError) as exc:
        devirt.run(ws, toolchain=FakeToolchain())
    assert exc.value.code == "devirt.no_tvm0"
    assert exc.value.result == "not_run"


def test_run_without_roots_is_not_run(tmp_path):
    ws = _ws(tmp_path)
    _fake_scan_artifact(ws, roots=())
    with pytest.raises(GateError) as exc:
        devirt.run(ws, toolchain=FakeToolchain())
    assert exc.value.code == "devirt.no_roots"
    assert exc.value.result == "not_run"


def test_verify_without_host_exec_records_not_run(tmp_path):
    ws = _ws(tmp_path)
    with pytest.raises(GateError) as exc:
        devirt.verify(ws, allow_host_exec=False, toolchain=FakeToolchain())
    assert exc.value.code == "devirt.host_exec_denied"
    assert exc.value.result == "not_run"
    record = ws.latest("devirt:verify")
    assert record["status"] == "not_run"
    assert record["verification"]["result"] == "not_run"
    assert "patched image" in record["verification"]["detail"]


def test_verify_without_listings_requires_run(tmp_path, monkeypatch):
    ws = _ws(tmp_path)
    monkeypatch.setenv(devirt.HOST_EXEC_ENV, "1")
    with pytest.raises(GateError) as exc:
        devirt.verify(ws, allow_host_exec=True, toolchain=FakeToolchain())
    assert exc.value.code == "devirt.no_listings"


def test_run_records_ok_listing(tmp_path, monkeypatch):
    ws = _ws(tmp_path)
    _fake_scan_artifact(ws)
    listings = ws.artifact_path("artifacts/devirt/listings")
    listings.mkdir(parents=True, exist_ok=True)
    (listings / "0x140001000.txt").write_text("; fn\n", encoding="utf-8")
    (listings / "0x140001000.guest-state.json").write_text("{}", encoding="utf-8")
    payload = {
        "ok": True,
        "module": str(ws.active_sample_path()),
        "roots": [
            {
                "root": "0x140001000",
                "lines": 12,
                "blocks": 3,
                "unresolved": 0,
                "instructions": 40,
                "truncated": False,
                "calls": 2,
                "frame": "caller",
                "text_path": str(listings / "0x140001000.txt"),
                "state_path": str(listings / "0x140001000.guest-state.json"),
            }
        ],
        "total_lines": 12,
        "total_effects": 3,
    }

    def fake_bridge(settings, args, **kwargs):
        return ToolRun(argv=["python", "tvm_bridge.py", *args], cwd="engine", exit_code=0, stdout=json.dumps(payload))

    monkeypatch.setattr(tvm, "run_bridge", fake_bridge)
    result = devirt.run(ws, root="0x140001000", toolchain=FakeToolchain())
    assert result["ok"] is True
    record = ws.latest("devirt:run")
    assert record["status"] == "ok"
    assert record["verification"]["result"] == "pass"
    assert record["summary"].startswith("1/1 roots, 12 lines")


def test_run_marks_truncated_listing_partial(tmp_path, monkeypatch):
    ws = _ws(tmp_path)
    _fake_scan_artifact(ws)
    listings = ws.artifact_path("artifacts/devirt/listings")
    listings.mkdir(parents=True, exist_ok=True)
    text = listings / "0x140001000.txt"
    state = listings / "0x140001000.guest-state.json"
    text.write_text("; fn\n", encoding="utf-8")
    state.write_text("{}", encoding="utf-8")
    payload = {
        "ok": True,
        "roots": [
            {
                "root": "0x140001000",
                "lines": 5,
                "blocks": 2,
                "unresolved": 1,
                "instructions": 10,
                "truncated": True,
                "text_path": str(text),
                "state_path": str(state),
            }
        ],
        "total_lines": 5,
        "total_effects": 1,
    }
    monkeypatch.setattr(
        tvm,
        "run_bridge",
        lambda settings, args, **kwargs: ToolRun(argv=["bridge"], cwd="engine", exit_code=0, stdout=json.dumps(payload)),
    )
    result = devirt.run(ws, toolchain=FakeToolchain())
    assert result["ok"] is False
    record = ws.latest("devirt:run")
    assert record["status"] == "partial"
    assert record["verification"]["result"] == "not_run"
    assert "truncated" in record["verification"]["detail"]


def test_run_marks_empty_listing_not_usable(tmp_path, monkeypatch):
    ws = _ws(tmp_path)
    _fake_scan_artifact(ws)
    listings = ws.artifact_path("artifacts/devirt/listings")
    listings.mkdir(parents=True, exist_ok=True)
    text = listings / "0x140001000.txt"
    state = listings / "0x140001000.guest-state.json"
    text.write_text("", encoding="utf-8")
    state.write_text("{}", encoding="utf-8")
    payload = {
        "ok": True,
        "roots": [
            {
                "root": "0x140001000",
                "lines": 0,
                "blocks": 0,
                "unresolved": 0,
                "instructions": 0,
                "truncated": False,
                "frame": "unknown",
                "text_path": str(text),
                "state_path": str(state),
            }
        ],
        "total_lines": 0,
        "total_effects": 0,
    }
    monkeypatch.setattr(
        tvm,
        "run_bridge",
        lambda settings, args, **kwargs: ToolRun(argv=["bridge"], cwd="engine", exit_code=0, stdout=json.dumps(payload)),
    )
    result = devirt.run(ws, toolchain=FakeToolchain())
    assert result["ok"] is False
    assert ws.latest("devirt:run")["status"] == "partial"
    assert result["empty"] == ["0x140001000"]


def test_bridge_failure_becomes_stage_failure(tmp_path, monkeypatch):
    from xenoanalyzer.errors import ToolError
    from xenoanalyzer import triage as triage_mod

    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    triage_mod.run(ws)

    def fake_bridge(settings, args, **kwargs):
        return ToolRun(
            argv=["bridge", "scan"],
            cwd="engine",
            exit_code=1,
            stdout='{"ok": false, "error": "not a PE"}',
        )

    monkeypatch.setattr(tvm, "run_bridge", fake_bridge)
    with pytest.raises(Exception) as exc:
        devirt.scan(ws, toolchain=FakeToolchain())
    assert "not a PE" in str(exc.value)
    assert ws.latest("devirt:scan") is None


def test_verify_success_is_verified(tmp_path, monkeypatch):
    ws = _ws(tmp_path)
    _fake_scan_artifact(ws)
    listings = ws.artifact_path("artifacts/devirt/listings")
    listings.mkdir(parents=True, exist_ok=True)
    (listings / "0x140001000.txt").write_text("; fn\n", encoding="utf-8")
    # a run stage is required before verify
    monkeypatch.setattr(
        tvm,
        "run_bridge",
        lambda settings, args, **kwargs: ToolRun(
            argv=["bridge", "devirt"],
            cwd="engine",
            exit_code=0,
            stdout=json.dumps(
                {
                    "ok": True,
                    "roots": [
                        {
                            "root": "0x140001000",
                            "lines": 3,
                            "blocks": 1,
                            "unresolved": 0,
                            "instructions": 5,
                            "truncated": False,
                            "text_path": str(listings / "0x140001000.txt"),
                            "state_path": str(listings / "0x140001000.guest-state.json"),
                        }
                    ],
                    "total_lines": 3,
                    "total_effects": 0,
                }
            ),
        ),
    )
    (listings / "0x140001000.guest-state.json").write_text("{}", encoding="utf-8")
    devirt.run(ws, toolchain=FakeToolchain())

    out_dir = ws.artifact_path("artifacts/devirt/verify")

    def fake_write_devirt(settings, module, listings_arg, out, **kwargs):
        out.mkdir(parents=True, exist_ok=True)
        (out / "payload.json").write_text('{"nfunc": 1}', encoding="utf-8")
        (out / "payload.bin").write_bytes(b"payload")
        (out / "host.neko.exe").write_bytes(b"MZ")
        return ToolRun(
            argv=["powershell", "-File", "write-devirt.ps1"],
            cwd="tvm",
            exit_code=0,
            stdout="  status            VERIFIED\n",
        )

    monkeypatch.setattr(tvm, "run_write_devirt", fake_write_devirt)
    result = devirt.verify(ws, allow_host_exec=True, toolchain=FakeToolchain())
    assert result["verdict"] == "verified"
    assert result["ok"] is True
    record = ws.latest("devirt:verify")
    assert record["status"] == "ok"
    assert record["verification"]["result"] == "pass"
    paths = {artifact["path"] for artifact in record["artifacts"]}
    assert "artifacts/devirt/verify/payload.json" in paths
    assert out_dir.is_dir()


def test_verify_unverified_is_failure(tmp_path, monkeypatch):
    ws = _ws(tmp_path)
    _fake_scan_artifact(ws)
    listings = ws.artifact_path("artifacts/devirt/listings")
    listings.mkdir(parents=True, exist_ok=True)
    (listings / "0x140001000.txt").write_text("; fn\n", encoding="utf-8")
    ws.record_stage(
        {
            "id": "devirt:run",
            "status": "ok",
            "tool": "tvm-recover",
            "verification": {"gate": "devirt.listings", "result": "pass", "detail": ""},
            "artifacts": ["artifacts/devirt/listings/0x140001000.txt"],
        }
    )
    monkeypatch.setattr(
        tvm,
        "run_write_devirt",
        lambda *args, **kwargs: ToolRun(
            argv=["powershell"],
            cwd="tvm",
            exit_code=1,
            stdout="  status            UNVERIFIED\n",
            stderr="diff_payload: mismatch at block 3",
        ),
    )
    result = devirt.verify(ws, allow_host_exec=True, toolchain=FakeToolchain())
    assert result["ok"] is False
    assert result["verdict"] == "unverified"
    record = ws.latest("devirt:verify")
    assert record["status"] == "failed"
    assert record["verification"]["result"] == "fail"
    assert "mismatch" in record["error"]["stderr_tail"]
