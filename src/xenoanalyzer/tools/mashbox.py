"""mashbox-decomp resident session: JSON-lines protocol, extended ops, sandboxing."""

from __future__ import annotations

import json
import queue
import subprocess
import threading
from pathlib import Path
from typing import Any

from ..errors import ToolError, XaError
from ..util import ensure_under, run_process, safe_name

DEFAULT_REQUEST_TIMEOUT = 120
DEFAULT_MAX_BYTES = 60_000
MAX_MAX_BYTES = 2_000_000
MAX_LIMIT = 5_000

# op -> parameters the protocol accepts (keeps callers from passing junk)
MASHBOX_OPS: dict[str, tuple[str, ...]] = {
    "info": (),
    "functions": ("name", "regex", "source", "class", "limit", "cursor", "address", "flag"),
    "decompile": (
        "function",
        "address",
        "addresses",
        "facts",
        "max_bytes",
        "offset",
        "exact",
    ),
    "disasm": ("function", "address", "max_bytes", "offset"),
    "xrefs": ("address", "function", "string", "class", "global", "limit", "cursor"),
    "strings": ("grep", "regex", "referenced", "limit", "cursor"),
    "globals": ("name", "limit", "cursor"),
    "classes": ("name", "limit", "cursor"),
    "vtables": ("class", "limit", "cursor"),
    "class": ("name", "id"),
    "callers": ("function", "address", "depth", "limit"),
    "callees": ("function", "address", "depth", "limit"),
    "common_refs": ("refs",),
    "annotate": ("record", "records", "types", "dry_run"),
    "project_init": (),
    "project_check": (),
    "project_status": (),
    "changes_since": ("token", "limit", "cursor"),
    "help": (),
    "search_const": ("value", "min", "max", "function", "name", "kind", "limit", "cursor"),
    "search_bytes": ("pattern", "section", "exec_only", "limit", "cursor"),
    "read_mem": ("address", "length", "format"),
    "hw_scan": ("limit",),
    "decompile_tree": (
        "function",
        "address",
        "depth",
        "direction",
        "max_functions",
        "max_bytes",
        "skip_library",
        "rank_by",
    ),
    "hot_trees": ("depth", "limit", "role", "skip_library"),
    "call_path": ("from", "to", "max_depth", "max_paths", "decompile", "max_bytes"),
    "import_defs": (
        "header_path",
        "header_text",
        "dir",
        "prefix",
        "group",
        "include_small",
        "dry_run",
    ),
    "defs": ("name", "value", "group", "limit", "cursor"),
    "batch": ("requests",),
    "diff": ("other", "function", "only_changed", "limit"),
    "inspect_container": ("path", "extract_dir"),
    "deobf": (
        "function",
        "address",
        "mba",
        "opaque",
        "cff",
        "emu_strings",
        "resolve_hashes",
    ),
    "slice": (
        "function",
        "address",
        "direction",
        "var",
        "profile",
        "source",
        "sink",
        "depth",
        "limit",
    ),
    "trace": ("mode", "trace", "trace_a", "trace_b", "name", "function", "address"),
    "extract": (
        "function",
        "address",
        "depth",
        "max_functions",
        "verify",
        "vectors",
        "compile_check",
    ),
    "migrate": ("old_binary", "old_project", "dry_run", "force"),
    "sig_info": ("path",),
}

_SANDBOX_KEYS: dict[str, tuple[str, ...]] = {
    "inspect_container": ("extract_dir",),
    "import_defs": ("header_path", "dir"),
    "diff": ("other",),
    "trace": ("trace", "trace_a", "trace_b"),
    "migrate": ("old_binary", "old_project"),
}


class MashboxError(XaError):
    def __init__(self, message: str, *, code: str = "mashbox.error", candidates: Any = None) -> None:
        super().__init__(message, code=code, detail={"candidates": candidates} if candidates else None)
        self.candidates = candidates


_ALIAS_GROUPS: dict[str, tuple[str, ...]] = {
    "address": ("addr", "va", "rva", "function_address", "target"),
    "function": ("func", "function_name"),
    "max_bytes": (
        "size",
        "length",
        "count",
        "rows",
        "n",
        "bytes",
        "maxBytes",
        "max_byte",
        "limit",
    ),
    "length": ("size", "len", "count", "n", "bytes", "max_bytes"),
    "limit": ("max_results",),
    "offset": ("start_offset",),
}

_NUMERIC_PARAMS = {
    "max_bytes",
    "length",
    "offset",
    "limit",
    "depth",
    "max_functions",
    "max_depth",
    "max_paths",
    "min",
    "max",
}


def _normalize_params(op: str, params: dict, allowed: tuple[str, ...]) -> dict:
    """Accept common caller aliases while keeping the wire contract canonical."""
    payload = dict(params or {})
    for key, aliases in _ALIAS_GROUPS.items():
        if key not in allowed:
            continue
        if key in payload:
            for alias in aliases:
                payload.pop(alias, None)
            continue
        for alias in aliases:
            if alias in payload:
                payload[key] = payload.pop(alias)
                for other in aliases:
                    payload.pop(other, None)
                break
    for key in list(payload):
        if key not in _NUMERIC_PARAMS or not isinstance(payload[key], str):
            continue
        raw = payload[key].strip()
        try:
            payload[key] = int(raw, 0)
        except ValueError:
            raise XaError(
                f"op {op} param {key} must be an integer, got {payload[key]!r}",
                code="bad-param",
            ) from None
    if "address" in payload and isinstance(payload["address"], int):
        payload["address"] = hex(payload["address"])
    return payload


class MashboxSession:
    """One ``mashbox-decomp serve`` process. Requests are answered in order."""

    backend_name = "mashbox-decomp"

    def __init__(
        self,
        binary: str | Path,
        project_dir: str | Path,
        *,
        exe: str | Path,
        jobs: int = 0,
        log_path: str | Path | None = None,
        request_timeout: int = DEFAULT_REQUEST_TIMEOUT,
        allowed_ops: dict[str, tuple[str, ...]] = MASHBOX_OPS,
        workspace_root: str | Path | None = None,
    ) -> None:
        self.binary = Path(binary)
        self.project_dir = Path(project_dir)
        self.exe = Path(exe)
        self.jobs = jobs
        self.log_path = Path(log_path) if log_path else None
        self.request_timeout = request_timeout
        self.allowed_ops = allowed_ops
        self.workspace_root = Path(workspace_root) if workspace_root else None
        self.token: int | None = None
        self.info: dict | None = None

        self._proc: subprocess.Popen | None = None
        self._queue: queue.Queue = queue.Queue()
        self._thread: threading.Thread | None = None
        self._reader: threading.Thread | None = None
        self._next_id = 0
        self._closed = False
        self._log_handle = None

    # -- lifecycle -------------------------------------------------------
    def start(self, timeout: int = 900) -> dict:
        if self._proc is not None:
            raise XaError("session already started", code="mashbox.session")
        argv = [
            str(self.exe),
            "serve",
            str(self.binary),
            "--project",
            str(self.project_dir),
        ]
        if self.jobs > 0:
            argv += ["--jobs", str(self.jobs)]
        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            self._log_handle = open(self.log_path, "wb")
            stderr = self._log_handle
        else:
            stderr = subprocess.DEVNULL
        try:
            self._proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=stderr,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except OSError as exc:
            raise ToolError(
                f"cannot start mashbox-decomp serve: {exc}",
                code="tool.spawn",
                argv=argv,
                stderr=str(exc),
            ) from exc
        self._thread = threading.Thread(target=self._pump, name="mashbox-serve-reader", daemon=True)
        self._thread.start()
        # the first answer is `info`; it doubles as the cold-start barrier
        self.info = self._send("info", {}, timeout=timeout)
        return self.info

    def close(self) -> None:
        self._closed = True
        proc = self._proc
        if proc is not None:
            try:
                if proc.stdin:
                    proc.stdin.close()
            except OSError:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
            for stream in (proc.stdout,):
                try:
                    if stream:
                        stream.close()
                except OSError:
                    pass
        if self._thread is not None:
            self._thread.join(timeout=5)
        if self._log_handle is not None:
            try:
                self._log_handle.close()
            except OSError:
                pass
            self._log_handle = None
        self._proc = None

    def __enter__(self) -> "MashboxSession":
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @property
    def alive(self) -> bool:
        return self._proc is not None and self._proc.poll() is None and not self._closed

    # -- protocol --------------------------------------------------------
    def request(self, op: str, params: dict | None = None, timeout: int | None = None) -> Any:
        if op not in self.allowed_ops:
            raise XaError(f"unknown mashbox-decomp op: {op}", code="bad-param")
        allowed = self.allowed_ops[op]
        payload = _normalize_params(op, params or {}, allowed)
        unknown = sorted(set(payload) - set(allowed))
        if unknown:
            raise XaError(
                f"op {op} does not take {unknown}; accepted params: {sorted(allowed)}",
                code="bad-param",
            )
        if op in ("disasm", "decompile") and not any(
            payload.get(key) for key in ("address", "function", "addresses")
        ):
            raise XaError(
                f"op {op} requires address or function; accepted params: {sorted(allowed)}",
                code="bad-param",
            )
        if op == "read_mem" and not payload.get("address"):
            raise XaError(
                "op read_mem requires address; accepted params: ['address', 'format', 'length']",
                code="bad-param",
            )
        if self.workspace_root is not None:
            for key in _SANDBOX_KEYS.get(op, ()):
                value = payload.get(key)
                if isinstance(value, str) and value:
                    ensure_under(self.workspace_root, value)
        return self._send(op, payload, timeout=timeout or self.request_timeout)

    def _send(self, op: str, params: dict, timeout: int | None = None) -> Any:
        timeout = timeout or self.request_timeout
        if self._proc is None or self._proc.stdin is None:
            raise ToolError("mashbox-decomp session is not running", code="mashbox.closed")
        self._next_id += 1
        request_id = self._next_id
        line = json.dumps({"id": request_id, "op": op, **params}, ensure_ascii=False)
        try:
            self._proc.stdin.write(line + "\n")
            self._proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise ToolError(
                f"mashbox-decomp session died before {op}: {exc}",
                code="mashbox.closed",
                argv=[str(self.exe), "serve", str(self.binary)],
                stderr=self._stderr_tail(),
            ) from exc

        try:
            raw = self._queue.get(timeout=timeout)
        except queue.Empty:
            self.close()
            raise ToolError(
                f"mashbox-decomp did not answer {op} within {timeout}s",
                code="tool.timeout",
                argv=[str(self.exe), "serve", str(self.binary)],
                stderr=self._stderr_tail(),
            ) from None
        if raw is None:
            self.close()
            raise ToolError(
                f"mashbox-decomp session closed while waiting for {op}",
                code="mashbox.closed",
                argv=[str(self.exe), "serve", str(self.binary)],
                stderr=self._stderr_tail(),
            )
        try:
            response = json.loads(raw)
        except json.JSONDecodeError as exc:
            self.close()
            raise ToolError(
                f"mashbox-decomp wrote a non-JSON line: {raw[:200]}",
                code="mashbox.protocol",
                argv=[str(self.exe), "serve", str(self.binary)],
                stdout=raw,
            ) from exc

        if response.get("id") != request_id:
            raise ToolError(
                f"out-of-order answer: expected id {request_id}, got {response.get('id')!r}",
                code="mashbox.protocol",
                stdout=raw,
            )
        if response.get("token") is not None:
            self.token = response["token"]
        if not response.get("ok"):
            error = response.get("error") or {}
            raise MashboxError(
                error.get("message") or f"{op} failed",
                code=error.get("code") or "mashbox.error",
                candidates=error.get("candidates"),
            )
        return response.get("result")

    def _pump(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            self._queue.put(None)
            return
        try:
            for line in proc.stdout:
                stripped = line.rstrip("\n")
                if stripped:
                    self._queue.put(stripped)
        except (OSError, ValueError):
            pass
        finally:
            self._queue.put(None)

    def _stderr_tail(self, lines: int = 20) -> str:
        if self.log_path is None or not self.log_path.is_file():
            return ""
        try:
            text = self.log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
        return "\n".join(text.splitlines()[-lines:])

    # -- high level ------------------------------------------------------
    def functions(
        self,
        *,
        name: str | None = None,
        regex: str | None = None,
        source: str | None = None,
        klass: str | None = None,
        limit: int = 100,
        cursor: str | None = None,
    ) -> dict:
        params: dict[str, Any] = {"limit": min(max(limit, 1), MAX_LIMIT)}
        if name:
            params["name"] = name
        if regex:
            params["regex"] = regex
        if source:
            params["source"] = source
        if klass:
            params["class"] = klass
        if cursor:
            params["cursor"] = cursor
        return self.request("functions", params)

    def decompile(
        self,
        function: str | None = None,
        *,
        address: str | None = None,
        facts: bool = True,
        max_bytes: int = DEFAULT_MAX_BYTES,
        offset: int | None = None,
    ) -> dict:
        return self.request(
            "decompile",
            self._window_params(function, address, facts, max_bytes, offset),
        )

    def disasm(
        self,
        function: str | None = None,
        *,
        address: str | None = None,
        max_bytes: int = DEFAULT_MAX_BYTES,
        offset: int | None = None,
    ) -> dict:
        return self.request("disasm", self._window_params(function, address, None, max_bytes, offset))

    def _window_params(
        self,
        function: str | None,
        address: str | None,
        facts: bool | None,
        max_bytes: int,
        offset: int | None,
    ) -> dict:
        if function and address:
            raise XaError("pass function or address, not both", code="bad-param")
        if not function and not address:
            raise XaError("function or address is required", code="bad-param")
        params: dict[str, Any] = {
            "max_bytes": min(max(int(max_bytes), 1), MAX_MAX_BYTES),
        }
        if function:
            params["function"] = function
        if address:
            params["address"] = address
        if facts is not None:
            params["facts"] = facts
        if offset:
            params["offset"] = int(offset)
        return params

    def xrefs(self, **params: Any) -> dict:
        return self.request("xrefs", {k: v for k, v in params.items() if v is not None})

    def strings(self, **params: Any) -> dict:
        return self.request("strings", {k: v for k, v in params.items() if v is not None})

    def globals(self, **params: Any) -> dict:
        return self.request("globals", {k: v for k, v in params.items() if v is not None})

    def classes(self, **params: Any) -> dict:
        return self.request("classes", {k: v for k, v in params.items() if v is not None})

    def vtables(self, **params: Any) -> dict:
        return self.request("vtables", {k: v for k, v in params.items() if v is not None})

    def klass(self, **params: Any) -> dict:
        return self.request("class", {k: v for k, v in params.items() if v is not None})

    def callers(self, function: str | None = None, *, address: str | None = None, depth: int = 1, limit: int = 100) -> dict:
        return self._graph("callers", function, address, depth, limit)

    def callees(self, function: str | None = None, *, address: str | None = None, depth: int = 1, limit: int = 100) -> dict:
        return self._graph("callees", function, address, depth, limit)

    def _graph(self, op: str, function: str | None, address: str | None, depth: int, limit: int) -> dict:
        params: dict[str, Any] = {"depth": min(max(int(depth), 1), 8), "limit": int(limit)}
        if function:
            params["function"] = function
        if address:
            params["address"] = address
        if not function and not address:
            raise XaError("function or address is required", code="bad-param")
        return self.request(op, params)

    def common_refs(self, refs: list[dict]) -> dict:
        return self.request("common_refs", {"refs": refs})

    def annotate(
        self,
        *,
        record: dict | None = None,
        records: list[dict] | None = None,
        types: str | None = None,
        dry_run: bool = False,
    ) -> dict:
        params: dict[str, Any] = {"dry_run": dry_run}
        if record is not None:
            params["record"] = record
        if records is not None:
            params["records"] = records
        if types is not None:
            params["types"] = types
        if sum(x is not None for x in (record, records, types)) != 1:
            raise XaError("annotate takes exactly one of record/records/types", code="bad-param")
        return self.request("annotate", params, timeout=900)

    def changes_since(self, token: int | None = None, *, limit: int = 100, cursor: str | None = None) -> dict:
        params: dict[str, Any] = {"limit": int(limit)}
        params["token"] = self.token if token is None else int(token)
        if cursor:
            params["cursor"] = cursor
        return self.request("changes_since", params)

    def project_init(self) -> dict:
        return self.request("project_init", {})

    def project_check(self) -> dict:
        return self.request("project_check", {})

    def project_status(self) -> dict:
        return self.request("project_status", {})

    def help(self) -> dict:
        return self.request("help", {})


# -- project creation ----------------------------------------------------
def ensure_project(
    exe: str | Path,
    binary: str | Path,
    project_dir: str | Path,
    *,
    cwd: str | Path | None = None,
    log_path: str | Path | None = None,
    timeout: int = 600,
):
    """Run ``project init`` unless the project already exists."""
    target = Path(project_dir)
    if (target / "project.toml").is_file():
        return None
    target.parent.mkdir(parents=True, exist_ok=True)
    return run_process(
        [str(exe), "project", "init", str(binary), "--dir", str(target)],
        cwd=cwd,
        timeout=timeout,
        log_path=log_path,
        check=True,
    )


def project_rel(sample: Path) -> str:
    return f"artifacts/decompile/{safe_name(sample.stem)}.mbproj"


__all__ = [
    "DEFAULT_MAX_BYTES",
    "DEFAULT_REQUEST_TIMEOUT",
    "MASHBOX_OPS",
    "MAX_LIMIT",
    "MAX_MAX_BYTES",
    "MashboxError",
    "MashboxSession",
    "ensure_project",
    "project_rel",
]
