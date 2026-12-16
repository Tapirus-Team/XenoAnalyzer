"""rust_ASC adapter: argv construction, subprocess capture, output parsing.

The tool prints decompiled source to stdout even with ``-o``, so callers must
always read the output file and never parse stdout.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..util import ToolRun, run_process

CLASS_RE = re.compile(r"^L[A-Za-z0-9_$/]+;$")
FINDREF_LINE_RE = re.compile(r"^(?P<dex>[^|]+?)\s*\|\s*(?P<method>[^|]+?)\s*\|\s*matched=\((?P<matched>.*)\)\s*$")

FINDREF_KINDS = ("string", "type", "extends", "impl", "method", "field")
FINDREF_CLASS_KINDS = ("method", "field")


def build_argv(
    exe: str | Path,
    command: str,
    apk: str | Path,
    *,
    threads: int | None = None,
    extra: list[str] | None = None,
) -> list[str]:
    """``--thread`` goes directly after the subcommand (documented position)."""
    argv = [str(exe), command]
    if threads:
        argv += ["--thread", str(int(threads))]
    argv.append(str(apk))
    argv.extend(extra or [])
    return argv


def run(
    argv: list[str],
    *,
    cwd: str | Path | None = None,
    timeout: int = 300,
    log_path: str | Path | None = None,
) -> ToolRun:
    return run_process(argv, cwd=cwd, timeout=timeout, log_path=log_path, check=False)


def listclass(
    exe, apk, *, prefix=None, threads=None, out=None, cwd=None, timeout=300, log_path=None
) -> ToolRun:
    extra: list[str] = []
    if prefix:
        extra += ["--prefix", str(prefix)]
    if out:
        extra += ["-o", str(out)]
    return run(build_argv(exe, "listclass", apk, threads=threads, extra=extra),
               cwd=cwd, timeout=timeout, log_path=log_path)


def getclass(
    exe, apk, dalvik_class, *, out=None, threads=None, cwd=None, timeout=300, log_path=None
) -> ToolRun:
    extra: list[str] = []
    if out:
        extra += ["-o", str(out)]
    return run(build_argv(exe, "getclass", apk, threads=threads, extra=[str(dalvik_class), *extra]),
               cwd=cwd, timeout=timeout, log_path=log_path)


def getmanifest(exe, apk, *, out=None, cwd=None, timeout=300, log_path=None) -> ToolRun:
    extra = ["-o", str(out)] if out else []
    return run(build_argv(exe, "getmanifest", apk, extra=extra),
               cwd=cwd, timeout=timeout, log_path=log_path)


def liststring(exe, apk, *, filt=None, out=None, threads=None, cwd=None, timeout=300, log_path=None) -> ToolRun:
    extra: list[str] = []
    if filt:
        extra += ["-f", str(filt)]
    if out:
        extra += ["-o", str(out)]
    return run(build_argv(exe, "liststring", apk, threads=threads, extra=extra),
               cwd=cwd, timeout=timeout, log_path=log_path)


def listmethod(
    exe, apk, *, cls=None, filt=None, out=None, threads=None, cwd=None, timeout=300, log_path=None
) -> ToolRun:
    extra: list[str] = []
    if cls:
        extra += ["--class", str(cls)]
    if filt:
        extra += ["-f", str(filt)]
    if out:
        extra += ["-o", str(out)]
    return run(build_argv(exe, "listmethod", apk, threads=threads, extra=extra),
               cwd=cwd, timeout=timeout, log_path=log_path)


def export(exe, apk, out_dir, *, threads=None, cwd=None, timeout=1800, log_path=None) -> ToolRun:
    """``export`` takes ``<apk> <output_directory>`` and no filter flags."""
    return run(build_argv(exe, "export", apk, threads=threads, extra=[str(out_dir)]),
               cwd=cwd, timeout=timeout, log_path=log_path)


def findrefs(
    exe,
    apk,
    kind,
    value,
    *,
    class_name=None,
    fuzzy=False,
    out=None,
    threads=None,
    cwd=None,
    timeout=600,
    log_path=None,
) -> ToolRun:
    if kind not in FINDREF_KINDS:
        raise ValueError(f"unknown findrefs kind: {kind}")
    extra: list[str] = [kind]
    if value:
        extra.append(str(value))
    if class_name:
        if kind not in FINDREF_CLASS_KINDS:
            raise ValueError(f"--class is only supported for {FINDREF_CLASS_KINDS}, not {kind}")
        extra += ["--class", str(class_name)]
    if fuzzy:
        if not class_name:
            raise ValueError("--fuzzy-class needs --class")
        extra.append("--fuzzy-class")
    if out:
        extra += ["-o", str(out)]
    return run(build_argv(exe, "findrefs", apk, threads=threads, extra=extra),
               cwd=cwd, timeout=timeout, log_path=log_path)


# -- parsing -------------------------------------------------------------
def parse_classes(text: str) -> list[str]:
    classes = []
    for line in (text or "").splitlines():
        stripped = line.strip()
        if CLASS_RE.match(stripped):
            classes.append(stripped)
    return classes


def parse_findrefs(text: str) -> list[dict]:
    rows = []
    for line in (text or "").splitlines():
        match = FINDREF_LINE_RE.match(line.strip())
        if not match:
            continue
        rows.append(
            {
                "dex": match.group("dex").strip(),
                "method": match.group("method").strip(),
                "matched": [part for part in (p.strip() for p in match.group("matched").split(";")) if part],
            }
        )
    return rows


def descriptor_to_dotted(descriptor: str) -> str:
    """``Lcom/a/B;`` -> ``com.a.B``; dotted names pass through."""
    text = descriptor.strip()
    if text.startswith("L") and text.endswith(";"):
        text = text[1:-1]
    return text.replace("/", ".")


def dotted_to_descriptor(name: str) -> str:
    text = name.strip()
    if text.startswith("L") and text.endswith(";"):
        return text
    return "L" + text.replace(".", "/") + ";"


def dotted_to_relpath(name: str) -> str:
    """``com.a.B`` -> ``com/a/B.java`` (``$`` inner classes stay in the name)."""
    return descriptor_to_dotted(name).replace(".", "/") + ".java"


def unsafe_reason(relative: str) -> str | None:
    """Reject class names that would escape the output directory."""
    parts = relative.replace("\\", "/").split("/")
    if relative.startswith("/") or re.match(r"^[A-Za-z]:", relative):
        return "absolute path"
    if any(part in ("", ".", "..") for part in parts):
        return "empty or dot segment"
    if ":" in relative:
        return "ads/colon"
    return None
