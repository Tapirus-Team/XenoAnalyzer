"""Small shared helpers: hashing, path safety, JSON io, subprocess capture."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from .errors import ToolError, XaError

_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]")
_COPY_CHUNK = 1024 * 1024


def sha256_file(path: str | Path) -> str:
    """Streaming SHA256, 1 MB chunks."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(_COPY_CHUNK)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_name(name: str) -> str:
    """Keep [A-Za-z0-9._-], replace every other char with '_'."""
    out = _SAFE_RE.sub("_", name)
    return out or "sample"


_EXTENDED_PREFIX = "\\\\?\\"
_EXTENDED_UNC_PREFIX = "\\\\?\\UNC\\"


def _plain_path(path: str) -> str:
    """Drop the Windows extended-length prefix that ``Path.resolve`` can return."""
    if path.startswith(_EXTENDED_UNC_PREFIX):
        return "\\\\" + path[len(_EXTENDED_UNC_PREFIX) :]
    if path.startswith(_EXTENDED_PREFIX):
        return path[len(_EXTENDED_PREFIX) :]
    return path


def _within(child: str, parent: str) -> bool:
    """Containment check that ignores case and separator differences."""
    child_n = os.path.normcase(os.path.normpath(child))
    parent_n = os.path.normcase(os.path.normpath(parent))
    try:
        return os.path.commonpath([child_n, parent_n]) == parent_n
    except ValueError:
        return False


def ensure_under(root: str | Path, path: str | Path) -> Path:
    """Resolve ``path`` and require it to live inside ``root``."""
    root_p = Path(root).resolve()
    target = Path(path)
    if not target.is_absolute():
        target = root_p / target
    resolved = _plain_path(str(target.resolve()))
    if not _within(resolved, _plain_path(str(root_p))):
        raise XaError(f"path outside workspace: {path}", code="path.escape")
    return Path(resolved)


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def write_json(path: str | Path, obj: Any) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return p


def write_json_atomic(path: str | Path, obj: Any) -> Path:
    """Write via a temp file in the same directory, then os.replace."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, p)
    return p


def read_json(path: str | Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


@dataclass
class ToolRun:
    argv: list[str]
    cwd: str
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    duration_ms: int = 0
    log_path: str | None = None

    @property
    def ok(self) -> bool:
        return self.exit_code == 0

    def to_dict(self) -> dict[str, Any]:
        out = {
            "argv": self.argv,
            "cwd": self.cwd,
            "exit_code": self.exit_code,
            "duration_ms": self.duration_ms,
        }
        if self.log_path:
            out["log_path"] = self.log_path
        return out


def run_process(
    argv: Sequence[str],
    *,
    cwd: str | Path | None = None,
    timeout: int = 300,
    env: dict[str, str] | None = None,
    log_path: str | Path | None = None,
    check: bool = False,
    input_text: str | None = None,
) -> ToolRun:
    """Run a subprocess with argv-array semantics (never a shell).

    Spawn failure and timeout both become :class:`ToolError`. A non-zero exit
    code is only an error when ``check=True``: some tools (xa-emu) report a
    controlled stop with exit code 3 and still emit parseable JSON.
    """
    argv_list = [str(a) for a in argv]
    cwd_str = str(cwd) if cwd else str(Path.cwd())
    started = time.monotonic()
    try:
        proc = subprocess.run(
            argv_list,
            cwd=cwd_str,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout if timeout and timeout > 0 else None,
            input=input_text,
        )
    except subprocess.TimeoutExpired as exc:
        duration = int((time.monotonic() - started) * 1000)
        stderr = _as_text(exc.stderr)
        stdout = _as_text(exc.stdout)
        _write_log(log_path, argv_list, cwd_str, stdout, stderr, f"TIMEOUT after {timeout}s")
        raise ToolError(
            f"timeout after {timeout}s: {argv_list[0]}",
            code="tool.timeout",
            argv=argv_list,
            exit_code=None,
            stdout=stdout,
            stderr=stderr,
            detail={"duration_ms": duration, "log": str(log_path) if log_path else None},
        ) from exc
    except OSError as exc:
        _write_log(log_path, argv_list, cwd_str, "", str(exc), "SPAWN FAILED")
        raise ToolError(
            f"cannot run {argv_list[0]}: {exc}",
            code="tool.spawn",
            argv=argv_list,
            exit_code=None,
            stderr=str(exc),
        ) from exc

    duration = int((time.monotonic() - started) * 1000)
    run = ToolRun(
        argv=argv_list,
        cwd=cwd_str,
        exit_code=proc.returncode,
        stdout=proc.stdout or "",
        stderr=proc.stderr or "",
        duration_ms=duration,
        log_path=str(log_path) if log_path else None,
    )
    if log_path:
        _write_log(log_path, argv_list, cwd_str, run.stdout, run.stderr, f"exit={run.exit_code}")
    if check and run.exit_code != 0:
        raise ToolError(
            f"{Path(argv_list[0]).name} exited {run.exit_code}",
            argv=argv_list,
            exit_code=run.exit_code,
            stdout=run.stdout,
            stderr=run.stderr,
        )
    return run


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def _write_log(
    log_path: str | Path | None,
    argv: list[str],
    cwd: str,
    stdout: str,
    stderr: str,
    footer: str,
) -> None:
    if not log_path:
        return
    p = Path(log_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    body = [
        f"argv: {argv}",
        f"cwd: {cwd}",
        f"started: {now_iso()}",
        "--- stdout ---",
        stdout,
        "--- stderr ---",
        stderr,
        f"--- {footer} ---",
    ]
    p.write_text("\n".join(body), encoding="utf-8")
