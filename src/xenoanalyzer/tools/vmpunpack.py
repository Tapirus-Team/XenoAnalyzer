"""vmp-unpack adapter: argv, stdout/stderr capture, import metadata parsing."""

from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path

from ..util import ToolRun, read_json, run_process, sha256_file

NOTE = "vmp-unpack does not devirtualize"


def build_args(
    exe: str | Path,
    sample: str | Path,
    out: str | Path,
    *,
    is32: bool = False,
    trace: bool = False,
) -> list[str]:
    argv = [str(exe), str(sample), str(out)]
    if is32:
        argv.append("--32bit")
    if trace:
        argv.append("--verbose")
    return argv


def run(
    exe: str | Path,
    sample: str | Path,
    out: str | Path,
    *,
    is32: bool = False,
    trace: bool = False,
    cwd: str | Path | None = None,
    log_path: str | Path | None = None,
    timeout: int = 900,
) -> ToolRun:
    """Run vmp-unpack. ``cwd`` decides where ``scratch/trace_*`` lands."""
    argv = build_args(exe, sample, out, is32=is32, trace=trace)
    return run_process(
        argv,
        cwd=cwd or Path(out).parent,
        timeout=timeout,
        log_path=log_path,
        check=False,
    )


MISSING_MODULE_RE = re.compile(r"module missing from catalog\s+(\S+)", re.IGNORECASE)
MAX_STAGED_MODULES = 8


def missing_module(stderr: str) -> str | None:
    """The module name vmp-unpack could not resolve, if that is why it aborted."""
    match = MISSING_MODULE_RE.search(stderr or "")
    return match.group(1) if match else None


def stage_input(staged_dir: Path, sample: Path) -> Path:
    """Copy the sample where extra DLLs can be placed next to it.

    vmp-unpack only looks for an import's DLL beside its input file, so a catalog that
    predates a module (winspool.drv here) needs that DLL staged there. The dump still
    lands in the workspace; only the input is duplicated.
    """
    staged_dir.mkdir(parents=True, exist_ok=True)
    dest = staged_dir / sample.name
    if not dest.is_file() or sha256_file(dest) != sha256_file(sample):
        shutil.copy2(sample, dest)
    return dest


def stage_module(staged_dir: Path, name: str, *search: Path) -> Path | None:
    """Copy ``name`` (its exact import name) beside the staged input, if found."""
    if (staged_dir / name).is_file():
        return staged_dir / name
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    for base in (*search, system32):
        candidate = base / name
        if candidate.is_file():
            shutil.copy2(candidate, staged_dir / name)
            return staged_dir / name
    return None


ENTRY_EVENT = "emulation_reached_unpacked_entry"


def trace_entries(dirs) -> list[dict]:
    """OEP candidates recorded by ``--verbose`` runs (``events.jsonl`` per trace dir).

    The dump keeps the packer stub as its PE entry, so this event is the only
    machine-readable statement of where execution actually landed in the unpacked code.
    """
    events: list[dict] = []
    for directory in dirs:
        path = Path(directory) / "events.jsonl"
        try:
            with path.open(encoding="utf-8") as handle:
                lines = handle.readlines()
        except OSError:
            continue
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except ValueError:
                continue
            event = item.get("event") or {}
            if event.get("kind") != ENTRY_EVENT:
                continue
            details = event.get("details") or {}
            events.append(
                {
                    "address": hex(int(event.get("address") or 0)),
                    "section": details.get("section"),
                    "at_pe_entry": bool(details.get("at_pe_entry")),
                    "observed_write": bool(details.get("observed_write")),
                    "trace": path.parent.name,
                }
            )
    return events


def metadata_path(out: str | Path) -> Path:
    """vmp-unpack always writes ``<out>.imports.json``."""
    out_path = Path(out)
    return out_path.with_name(out_path.name + ".imports.json")


def summarize(metadata: dict) -> dict:
    """Summarize ``ImportMetadata``: ``{image_base, imports: {module: [entry]}}``."""
    modules = metadata.get("imports") or {}
    by_module: dict[str, int] = {}
    entries = 0
    ordinal_entries = 0
    for name, rows in modules.items():
        rows = rows or []
        by_module[name] = len(rows)
        entries += len(rows)
        ordinal_entries += sum(1 for row in rows if isinstance(row.get("symbol"), int))
    return {
        "image_base": metadata.get("image_base"),
        "modules": len(by_module),
        "entries": entries,
        "named_entries": entries - ordinal_entries,
        "ordinal_entries": ordinal_entries,
        "by_module": by_module,
    }


def read_metadata(out: str | Path) -> dict:
    """Return ``{ok, path, summary, metadata, error}`` for a dump's metadata."""
    path = metadata_path(out)
    if not path.is_file():
        return {"ok": False, "path": str(path), "error": "imports metadata not written"}
    try:
        metadata = read_json(path)
    except (OSError, ValueError) as exc:
        return {"ok": False, "path": str(path), "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": True, "path": str(path), "metadata": metadata, "summary": summarize(metadata)}
