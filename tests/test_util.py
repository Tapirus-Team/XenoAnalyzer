import importlib.util
import os
from pathlib import Path

import pytest

from xenoanalyzer import __version__
from xenoanalyzer.errors import GateError, ToolError, XaError
from xenoanalyzer.util import (
    _plain_path,
    _within,
    ensure_under,
    read_json,
    run_process,
    safe_name,
    sha256_bytes,
    sha256_file,
    write_json_atomic,
)


def test_version_string():
    assert __version__.count(".") == 2


def test_sha256_file_matches_known_vector(tmp_path):
    p = tmp_path / "abc.bin"
    p.write_bytes(b"abc")
    # SHA256("abc")
    assert sha256_file(p) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert sha256_file(p) == sha256_bytes(b"abc")


def test_sha256_file_streams_large_input(tmp_path):
    p = tmp_path / "big.bin"
    p.write_bytes(b"x" * (3 * 1024 * 1024 + 7))
    assert len(sha256_file(p)) == 64


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("foo.exe", "foo.exe"),
        ("中文样本.exe", "____.exe"),
        ("a b/c\\d", "a_b_c_d"),
        ("", "sample"),
        ("!!!", "___"),
    ],
)
def test_safe_name(raw, expected):
    assert safe_name(raw) == expected


def test_ensure_under_accepts_relative_and_absolute(tmp_path):
    root = tmp_path / "ws"
    root.mkdir()
    inner = root / "artifacts" / "a.json"
    assert ensure_under(root, "artifacts/a.json") == inner.resolve()
    assert ensure_under(root, inner) == inner.resolve()


def test_plain_path_strips_windows_extended_prefix():
    assert _plain_path("\\\\?\\D:\\ws\\a.java") == "D:\\ws\\a.java"
    assert _plain_path("\\\\?\\UNC\\srv\\share\\a.java") == "\\\\srv\\share\\a.java"
    assert _plain_path("D:\\ws\\a.java") == "D:\\ws\\a.java"


@pytest.mark.skipif(os.name != "nt", reason="Windows path case folding")
def test_within_ignores_case_and_separators():
    assert _within("D:\\WS\\A\\b.java", "d:/ws/a")
    assert not _within("D:\\WS2\\a.java", "D:\\WS")


@pytest.mark.skipif(os.name != "nt", reason="Windows extended path prefix")
def test_ensure_under_accepts_resolved_extended_path(tmp_path, monkeypatch):
    root = tmp_path / "ws"
    root.mkdir()
    real_resolve = Path.resolve

    def fake_resolve(self, *args, **kwargs):
        resolved = real_resolve(self, *args, **kwargs)
        if self.name == "a.java":
            return Path("\\\\?\\" + str(resolved))
        return resolved

    monkeypatch.setattr(Path, "resolve", fake_resolve)
    assert ensure_under(root, "a.java") == root / "a.java"


@pytest.mark.parametrize("bad", ["../escape.txt", "/abs/path.txt", "artifacts/../../escape"])
def test_ensure_under_rejects_escape(tmp_path, bad):
    root = tmp_path / "ws"
    root.mkdir()
    with pytest.raises(XaError) as exc:
        ensure_under(root, bad)
    assert exc.value.code == "path.escape"


def test_write_json_atomic_roundtrip(tmp_path):
    target = tmp_path / "nested" / "m.json"
    write_json_atomic(target, {"中文": 1, "list": [1, 2]})
    assert read_json(target) == {"中文": 1, "list": [1, 2]}
    assert not (tmp_path / "nested" / "m.json.tmp").exists()


def test_run_process_captures_output(tmp_path):
    run = run_process(
        ["cmd", "/c", "echo hello"],
        cwd=tmp_path,
        timeout=30,
        log_path=tmp_path / "run.log",
    )
    assert run.exit_code == 0
    assert "hello" in run.stdout
    assert (tmp_path / "run.log").read_text(encoding="utf-8").count("exit=0") == 1
    assert run.duration_ms >= 0


def test_run_process_nonzero_is_not_error_by_default(tmp_path):
    run = run_process(["cmd", "/c", "exit 3"], cwd=tmp_path, timeout=30)
    assert run.exit_code == 3
    assert not run.ok


def test_run_process_check_raises_tool_error(tmp_path):
    with pytest.raises(ToolError) as exc:
        run_process(["cmd", "/c", "explode & exit 3"], cwd=tmp_path, timeout=30, check=True)
    assert exc.value.exit_code == 3
    assert exc.value.argv[0].lower().endswith("cmd")


def test_run_process_timeout_becomes_tool_error(tmp_path):
    script = tmp_path / "slow.py"
    script.write_text("import time\ntime.sleep(30)\n", encoding="utf-8")
    with pytest.raises(ToolError) as exc:
        run_process([str(_python()), str(script)], cwd=tmp_path, timeout=1)
    assert exc.value.code == "tool.timeout"


def test_run_process_spawn_failure(tmp_path):
    with pytest.raises(ToolError) as exc:
        run_process([str(tmp_path / "nope.exe")], cwd=tmp_path, timeout=10)
    assert exc.value.code == "tool.spawn"


def test_error_dicts_are_machine_readable():
    xa = XaError("boom", code="x.boom", detail={"a": 1})
    assert xa.to_dict() == {"ok": False, "code": "x.boom", "message": "boom", "detail": {"a": 1}}
    tool = ToolError("bad", argv=["t"], exit_code=2, stderr="line" * 60)
    d = tool.to_dict()
    assert d["exit_code"] == 2
    assert len(d["stderr"].splitlines()) <= 50
    gate = GateError("unpack.dump", "entry outside .text")
    assert gate.to_dict()["gate"] == "unpack.dump"
    assert gate.result == "fail"


def _python():
    import sys

    return sys.executable


def test_imports_resolve_without_extras():
    # guards against accidental optional deps at import time
    assert importlib.util.find_spec("xenoanalyzer.util") is not None
