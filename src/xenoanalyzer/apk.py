"""APK/DEX: recon, decompilation, references, export and safe ZIP extraction."""

from __future__ import annotations

import re
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import __version__, triage
from .errors import GateError, XaError
from .stages import STAGE_APK_DECOMPILE, STAGE_APK_EXTRACT, STAGE_APK_RECON
from .toolchain import Settings, Toolchain
from .tools import rustasc
from .util import ensure_under, sha256_file, write_json
from .workspace import Workspace

CATEGORIES = ("dex", "so", "asset", "res", "embedded")
DEFAULT_DECOMPILE_LIMIT = 200
DEFAULT_THREADS = 4
GATE_OK_RATIO = 0.9
CHUNK = 1024 * 1024
INVALID_CHARS = set('<>:"|?*') | {chr(code) for code in range(32)}


def require_tool(toolchain: Toolchain) -> Path:
    toolchain.probe()
    if not toolchain.features.get("android", False):
        raise GateError(
            "apk.unavailable",
            "rust_ASC is unavailable; APK stages are NOT_RUN",
            result="not_run",
            code="apk.unavailable",
        )
    return toolchain.path("rust_ASC")


def _apk_facts(ws: Workspace) -> dict:
    apk = ws.active_sample_path()
    facts = triage.facts_for(ws, apk)
    if facts.get("format") != triage.FORMAT_APK:
        raise GateError(
            "apk.format",
            f"the active sample is {facts.get('format')}, not an APK",
            result="not_run",
            code="apk.format",
        )
    return facts


# -- recon ---------------------------------------------------------------
def recon(ws: Workspace, *, toolchain: Toolchain | None = None, timeout: int = 600) -> dict:
    started = time.monotonic()
    tc = toolchain or Toolchain(Settings.load())
    exe = require_tool(tc)
    apk = ws.active_sample_path()
    facts = _apk_facts(ws)

    classes_path = ws.artifact_path("artifacts/apk/classes.txt")
    manifest_path = ws.artifact_path("artifacts/apk/AndroidManifest.xml")
    log = ws.log_path(STAGE_APK_RECON)
    class_run = rustasc.listclass(
        exe, apk, out=classes_path, cwd=ws.root, timeout=timeout, log_path=log
    )
    classes = rustasc.parse_classes(classes_path.read_text(encoding="utf-8", errors="replace")) if classes_path.is_file() else []
    manifest_run = rustasc.getmanifest(
        exe, apk, out=manifest_path, cwd=ws.root, timeout=timeout, log_path=log
    )
    manifest = parse_manifest(manifest_path)
    inventory = facts.get("apk") or {}
    packages = _top_packages(classes)
    recon_payload = {
        "apk": str(apk),
        "sha256": sha256_file(apk),
        "classes": {"count": len(classes), "top_packages": packages},
        "manifest": manifest,
        "inventory": {
            "dex": inventory.get("dex", []),
            "libs": inventory.get("libs", []),
            "assets": inventory.get("assets", []),
            "assets_size": inventory.get("assets_size", 0),
            "abis": inventory.get("abis", []),
        },
        "tools": {
            "listclass_exit": class_run.exit_code,
            "getmanifest_exit": manifest_run.exit_code,
            "argv": class_run.argv,
        },
    }
    write_json(ws.artifact_path("artifacts/apk/recon.json"), recon_payload)

    ok = bool(classes) and manifest_path.is_file()
    detail_parts = []
    if class_run.exit_code != 0:
        detail_parts.append(f"listclass exited {class_run.exit_code}")
    if not classes:
        detail_parts.append("no classes listed")
    if not manifest_path.is_file():
        detail_parts.append("manifest not decoded")
    if manifest.get("error"):
        detail_parts.append(f"manifest: {manifest['error']}")
    recon_artifacts = ["artifacts/apk/recon.json"]
    if classes_path.is_file():
        recon_artifacts.append("artifacts/apk/classes.txt")
    if manifest_path.is_file():
        recon_artifacts.append("artifacts/apk/AndroidManifest.xml")
    ws.record_stage(
        {
            "id": STAGE_APK_RECON,
            "status": "ok" if ok else "failed",
            "tool": "rust_ASC",
            "tool_version": __version__,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": class_run.argv,
            "exit_code": class_run.exit_code,
            "summary": (
                f"{len(classes)} classes, package {manifest.get('package') or '?'}, "
                f"{len(manifest.get('permissions') or [])} permissions, "
                f"{len(inventory.get('dex') or [])} dex, {len(inventory.get('libs') or [])} .so"
            ),
            "artifacts": recon_artifacts,
            "verification": {
                "gate": "apk.recon",
                "result": "pass" if ok else "fail",
                "detail": "; ".join(detail_parts) or "classes listed and manifest decoded",
            },
            "error": None if ok else {"message": "; ".join(detail_parts), "code": "apk.recon"},
            "data": {
                "classes": len(classes),
                "package": manifest.get("package"),
                "top_packages": packages,
            },
        }
    )
    return {"ok": ok, "recon": recon_payload, "classes": len(classes)}


def parse_manifest(path: str | Path) -> dict:
    """Decoded AndroidManifest.xml -> package/version/permissions/components."""
    target = Path(path)
    if not target.is_file():
        return {"parse_ok": False, "error": f"manifest missing: {target}"}
    import xml.etree.ElementTree as ET  # lazy: keeps ET away from module import

    try:
        root = ET.parse(target).getroot()
    except ET.ParseError as exc:
        return {"parse_ok": False, "error": f"XML parse failed: {exc}"}
    android = "{http://schemas.android.com/apk/res/android}"
    components: dict[str, list[dict]] = {"activity": [], "service": [], "receiver": [], "provider": []}
    permissions: list[str] = []
    for node in root.iter("uses-permission"):
        name = node.get(android + "name") or node.get("name")
        if name:
            permissions.append(name)
    application = root.find("application")
    exported = 0
    if application is not None:
        for tag, entries in components.items():
            for node in application.findall(tag):
                entry = {
                    "name": node.get(android + "name"),
                    "exported": (node.get(android + "exported") or "").lower() == "true",
                }
                if entry["exported"]:
                    exported += 1
                entries.append(entry)
    return {
        "parse_ok": True,
        "package": root.get("package"),
        "version_name": root.get(android + "versionName"),
        "version_code": root.get(android + "versionCode"),
        "permissions": permissions,
        "components": components,
        "exported_components": exported,
        "error": None,
    }


def _top_packages(classes: list[str], depth: int = 2, limit: int = 15) -> list[dict]:
    """Group classes by their leading ``depth`` package segments."""
    counts: dict[str, int] = {}
    for descriptor in classes:
        parts = rustasc.descriptor_to_dotted(descriptor).split(".")
        key = ".".join(parts[:depth]) if len(parts) > depth else (".".join(parts[:-1]) or parts[0])
        counts[key] = counts.get(key, 0) + 1
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return [{"package": name, "classes": count} for name, count in ordered[:limit]]


# -- decompile -----------------------------------------------------------
def _select_targets(
    exe,
    apk,
    *,
    ws: Workspace,
    prefix: str | None,
    classes: list[str] | None,
    limit: int,
    timeout: int,
    log: Path | None,
) -> tuple[list[str], bool]:
    """Class descriptors to decompile, and whether ``limit`` truncated them."""
    if classes:
        return [rustasc.dotted_to_descriptor(item) for item in classes], False
    listing = rustasc.listclass(exe, apk, prefix=prefix, cwd=ws.root, timeout=timeout, log_path=log)
    if listing.exit_code != 0:
        raise XaError(
            f"listclass failed: {(listing.stderr or '').strip()[-500:]}",
            code="apk.listclass",
            detail={"argv": listing.argv},
        )
    targets = rustasc.parse_classes(listing.stdout)
    if not targets:
        raise XaError(
            f"no classes matched prefix {prefix!r}",
            code="apk.no_classes",
            detail={"argv": listing.argv},
        )
    if limit and len(targets) > limit:
        return targets[:limit], True
    return targets, False


def _decompile_targets(
    exe,
    apk,
    targets: list[str],
    out_dir: Path,
    *,
    ws: Workspace,
    threads: int,
    timeout: int,
) -> tuple[dict[str, int], list[dict]]:
    counts = {"ok": 0, "miss": 0, "fail": 0, "skipped_unsafe": 0}
    problems: list[dict] = []

    def one(descriptor: str) -> str:
        rel = rustasc.dotted_to_relpath(descriptor)
        reason = rustasc.unsafe_reason(rel)
        if reason:
            problems.append({"class": descriptor, "reason": f"unsafe output path: {reason}"})
            return "skipped_unsafe"
        target = ensure_under(out_dir, rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        run = rustasc.getclass(
            exe, apk, descriptor, out=target, threads=1, cwd=ws.root, timeout=timeout
        )
        if run.exit_code != 0:
            problems.append(
                {
                    "class": descriptor,
                    "reason": (run.stderr or "").strip()[-300:] or f"exit {run.exit_code}",
                }
            )
            return "fail"
        if not target.is_file() or target.stat().st_size == 0:
            problems.append({"class": descriptor, "reason": "no output written"})
            return "miss"
        return "ok"

    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        for outcome in pool.map(one, targets):
            counts[outcome] += 1
    return counts, problems


def decompile(
    ws: Workspace,
    *,
    prefix: str | None = None,
    classes: list[str] | None = None,
    limit: int = DEFAULT_DECOMPILE_LIMIT,
    threads: int = DEFAULT_THREADS,
    toolchain: Toolchain | None = None,
    timeout: int = 300,
) -> dict:
    """Decompile a class set. Each class is independent; failures are counted."""
    started = time.monotonic()
    tc = toolchain or Toolchain(Settings.load())
    exe = require_tool(tc)
    apk = ws.active_sample_path()
    _apk_facts(ws)
    out_dir = ws.artifact_path("artifacts/apk/decompiled")
    log = ws.log_path(STAGE_APK_DECOMPILE)

    targets, truncated = _select_targets(
        exe, apk, ws=ws, prefix=prefix, classes=classes, limit=limit, timeout=timeout, log=log
    )
    counts, problems = _decompile_targets(
        exe, apk, targets, out_dir, ws=ws, threads=threads, timeout=timeout
    )

    total = len(targets)
    ratio = counts["ok"] / total if total else 0.0
    passed = ratio >= GATE_OK_RATIO
    status = "ok" if counts["ok"] else "failed"
    ws.record_stage(
        {
            "id": STAGE_APK_DECOMPILE,
            "status": status,
            "tool": "rust_ASC",
            "tool_version": __version__,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": ["getclass", str(apk), "<class>", "-o", "<out>"],
            "exit_code": 0 if counts["ok"] else 1,
            "summary": (
                f"{counts['ok']}/{total} classes decompiled "
                f"({counts['miss']} miss, {counts['fail']} fail, {counts['skipped_unsafe']} unsafe)"
                + (" [limit hit]" if truncated else "")
            ),
            "artifacts": [],
            "verification": {
                "gate": "apk.decompile",
                "result": "pass" if passed else ("fail" if not counts["ok"] else "not_run"),
                "detail": f"ok/total = {counts['ok']}/{total} (gate {GATE_OK_RATIO:.0%})",
            },
            "error": None if passed else {"message": "; ".join(p["reason"] for p in problems[:10]), "code": "apk.decompile"},
            "data": {"prefix": prefix, "total": total, "truncated": truncated, **counts},
        }
    )
    return {
        "ok": passed,
        "counts": {**counts, "total": total},
        "out": str(out_dir),
        "truncated": truncated,
        "problems": problems[:50],
    }


def getclass(
    ws: Workspace,
    dalvik_class: str,
    *,
    toolchain: Toolchain | None = None,
    timeout: int = 300,
) -> dict:
    """Decompile one class to an artifact and return the source text."""
    tc = toolchain or Toolchain(Settings.load())
    exe = require_tool(tc)
    apk = ws.active_sample_path()
    _apk_facts(ws)
    descriptor = rustasc.dotted_to_descriptor(dalvik_class)
    rel = rustasc.dotted_to_relpath(descriptor)
    reason = rustasc.unsafe_reason(rel)
    if reason:
        raise XaError(f"unsafe class name {dalvik_class!r}: {reason}", code="apk.unsafe_class")
    target = ws.artifact_path(f"artifacts/apk/decompiled/{rel}")
    run = rustasc.getclass(exe, apk, descriptor, out=target, cwd=ws.root, timeout=timeout)
    if run.exit_code != 0:
        raise XaError(
            f"getclass exited {run.exit_code}: {(run.stderr or '').strip()[-500:]}",
            code="apk.getclass",
            detail={"argv": run.argv},
        )
    return {"class": descriptor, "path": rel, "exit_code": run.exit_code}


# -- references ----------------------------------------------------------
def findrefs(
    ws: Workspace,
    kind: str,
    value: str,
    *,
    class_name: str | None = None,
    fuzzy: bool = False,
    toolchain: Toolchain | None = None,
    timeout: int = 600,
) -> dict:
    tc = toolchain or Toolchain(Settings.load())
    exe = require_tool(tc)
    apk = ws.active_sample_path()
    _apk_facts(ws)
    run = rustasc.findrefs(
        exe,
        apk,
        kind,
        value,
        class_name=class_name,
        fuzzy=fuzzy,
        cwd=ws.root,
        timeout=timeout,
    )
    if run.exit_code != 0:
        raise XaError(
            f"findrefs exited {run.exit_code}: {(run.stderr or '').strip()[-500:]}",
            code="apk.findrefs",
            detail={"argv": run.argv},
        )
    rows = rustasc.parse_findrefs(run.stdout)
    payload = {
        "kind": kind,
        "value": value,
        "class_name": class_name,
        "fuzzy": fuzzy,
        "argv": run.argv,
        "count": len(rows),
        "refs": rows,
    }
    artifact = f"artifacts/apk/findrefs-{kind}.json"
    write_json(ws.artifact_path(artifact), payload)
    return {"ok": True, "artifact": artifact, **payload}


# -- export --------------------------------------------------------------
def export(
    ws: Workspace,
    *,
    out: str | None = None,
    prefix: str | None = None,
    classes: list[str] | None = None,
    threads: int | None = None,
    toolchain: Toolchain | None = None,
    timeout: int = 1800,
) -> dict:
    """``rust_ASC export`` has no filter, so filters reuse the getclass loop."""
    tc = toolchain or Toolchain(Settings.load())
    exe = require_tool(tc)
    apk = ws.active_sample_path()
    _apk_facts(ws)
    out_dir = ws.artifact_path(out or "artifacts/apk/exported")
    out_dir.mkdir(parents=True, exist_ok=True)
    if prefix or classes:
        # upstream `export` has no filter flags, so reuse the getclass loop
        targets, _truncated = _select_targets(
            exe, apk, ws=ws, prefix=prefix, classes=classes, limit=0, timeout=timeout, log=None
        )
        counts, problems = _decompile_targets(
            exe, apk, targets, out_dir, ws=ws, threads=threads or DEFAULT_THREADS, timeout=timeout
        )
        return {
            "ok": counts["ok"] > 0,
            "out": str(out_dir),
            "counts": {**counts, "total": len(targets)},
            "problems": problems[:50],
            "filtered": True,
        }
    run = rustasc.export(exe, apk, out_dir, threads=threads, cwd=ws.root, timeout=timeout)
    if run.exit_code != 0:
        raise XaError(
            f"export exited {run.exit_code}: {(run.stderr or '').strip()[-500:]}",
            code="apk.export",
            detail={"argv": run.argv},
        )
    written = sum(1 for _ in out_dir.rglob("*.java"))
    return {"ok": True, "out": str(out_dir), "files": written, "argv": run.argv, "filtered": False}


# -- extraction ----------------------------------------------------------
def extract(
    ws: Workspace,
    *,
    categories: str = ",".join(CATEGORIES),
    max_asset_size: int = 0,
) -> dict:
    """Stream selected ZIP entries into artifacts/apk/dumped with sanitized paths."""
    started = time.monotonic()
    apk = ws.active_sample_path()
    _apk_facts(ws)
    selected = {item.strip() for item in categories.split(",") if item.strip()}
    unknown = selected - set(CATEGORIES)
    if unknown:
        raise XaError(f"unknown categories: {sorted(unknown)}", code="bad-param")
    out_dir = ws.artifact_path("artifacts/apk/dumped")
    counts = {name: 0 for name in CATEGORIES}
    skipped_unsafe: list[str] = []
    skipped_duplicate: list[str] = []
    skipped_large: list[str] = []
    collapsed: list[str] = []
    seen: set[str] = set()

    with zipfile.ZipFile(apk) as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            category = _category(info.filename)
            if category is None or category not in selected:
                continue
            relative, dropped = sanitize_member(info.filename)
            if relative is None:
                skipped_unsafe.append(info.filename)
                continue
            if dropped:
                collapsed.append(info.filename)
            if category == "asset" and max_asset_size and info.file_size > max_asset_size:
                skipped_large.append(info.filename)
                continue
            if relative in seen:
                skipped_duplicate.append(info.filename)
                continue
            seen.add(relative)
            target = ensure_under(out_dir, relative)
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info) as source, open(target, "wb") as sink:
                while True:
                    chunk = source.read(CHUNK)
                    if not chunk:
                        break
                    sink.write(chunk)
            counts[category] += 1

    total = sum(counts.values())
    ok = not skipped_unsafe and total > 0
    write_json(
        ws.artifact_path("artifacts/apk/extract.json"),
        {
            "apk": str(apk),
            "sha256": sha256_file(apk),
            "categories": sorted(selected),
            "counts": counts,
            "total": total,
            "skipped_unsafe": skipped_unsafe,
            "skipped_duplicate": skipped_duplicate,
            "skipped_large": skipped_large,
            "collapsed": collapsed,
        },
    )
    detail_parts = []
    if skipped_unsafe:
        detail_parts.append(f"{len(skipped_unsafe)} unsafe path(s) skipped")
    if total == 0:
        detail_parts.append("nothing extracted")
    ws.record_stage(
        {
            "id": STAGE_APK_EXTRACT,
            "status": "ok" if ok else ("partial" if total else "failed"),
            "tool": "zipfile",
            "tool_version": __version__,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": ["extract", str(apk)],
            "exit_code": 0 if total else 1,
            "summary": (
                f"{total} entries: "
                + ", ".join(f"{name} {count}" for name, count in counts.items() if count)
                + (f"; {len(skipped_unsafe)} unsafe" if skipped_unsafe else "")
            ),
            "artifacts": ["artifacts/apk/extract.json"],
            "verification": {
                "gate": "apk.extract",
                "result": "pass" if ok else ("fail" if not total else "not_run"),
                "detail": "; ".join(detail_parts) or "every selected entry landed inside the workspace",
            },
            "error": None
            if ok
            else {"message": "; ".join(detail_parts), "code": "apk.extract"},
            "data": {"counts": counts, "total": total, "skipped_unsafe": len(skipped_unsafe)},
        }
    )
    return {
        "ok": ok,
        "out": str(out_dir),
        "counts": counts,
        "total": total,
        "skipped_unsafe": skipped_unsafe,
        "skipped_duplicate": skipped_duplicate,
        "skipped_large": skipped_large,
        "collapsed": collapsed,
    }


def _category(name: str) -> str | None:
    base = name.rsplit("/", 1)[-1]
    if re.fullmatch(r"classes\d*\.dex", base):
        return "dex"
    if name.startswith("lib/") and base.endswith(".so"):
        return "so"
    if name.startswith("assets/"):
        return "asset"
    if name.startswith("res/"):
        return "res"
    if base.endswith((".apk", ".zip", ".jar")):
        return "embedded"
    return None


def sanitize_member(name: str) -> tuple[str | None, bool]:
    """Normalize a ZIP member path.

    Returns ``(relative_or_none, collapsed)``. Empty/``.``/``..`` segments are
    dropped (so ``../evil`` becomes ``evil`` and ``/abs`` becomes ``abs``, both
    inside the output dir); characters that would create an ADS or break
    Windows are replaced with ``_``. The caller still runs ``ensure_under`` as
    the final guard.
    """
    text = name.replace("\\", "/")
    if not text:
        return None, False
    parts: list[str] = []
    dropped = False
    for segment in text.split("/"):
        if segment in ("", ".", ".."):
            dropped = True
            continue
        cleaned = "".join("_" if char in INVALID_CHARS else char for char in segment).strip()
        if not cleaned:
            dropped = True
            continue
        if cleaned != segment:
            dropped = True
        parts.append(cleaned)
    if not parts:
        return None, dropped
    return "/".join(parts), dropped


# -- passthrough ops -----------------------------------------------------
def listclass(
    ws: Workspace,
    *,
    prefix: str | None = None,
    toolchain: Toolchain | None = None,
    timeout: int = 600,
) -> dict:
    tc = toolchain or Toolchain(Settings.load())
    exe = require_tool(tc)
    apk = ws.active_sample_path()
    run = rustasc.listclass(exe, apk, prefix=prefix, cwd=ws.root, timeout=timeout)
    if run.exit_code != 0:
        raise XaError(f"listclass exited {run.exit_code}", code="apk.listclass", detail={"argv": run.argv})
    classes = rustasc.parse_classes(run.stdout)
    return {"ok": True, "prefix": prefix, "count": len(classes), "classes": classes}


def liststring(
    ws: Workspace,
    *,
    filt: str | None = None,
    toolchain: Toolchain | None = None,
    timeout: int = 600,
) -> dict:
    tc = toolchain or Toolchain(Settings.load())
    exe = require_tool(tc)
    apk = ws.active_sample_path()
    run = rustasc.liststring(exe, apk, filt=filt, cwd=ws.root, timeout=timeout)
    if run.exit_code != 0:
        raise XaError(f"liststring exited {run.exit_code}", code="apk.liststring", detail={"argv": run.argv})
    rows = [line.strip() for line in run.stdout.splitlines() if line.strip()]
    return {"ok": True, "filter": filt, "count": len(rows), "strings": rows}


def listmethod(
    ws: Workspace,
    *,
    cls: str | None = None,
    filt: str | None = None,
    toolchain: Toolchain | None = None,
    timeout: int = 600,
) -> dict:
    tc = toolchain or Toolchain(Settings.load())
    exe = require_tool(tc)
    apk = ws.active_sample_path()
    run = rustasc.listmethod(exe, apk, cls=cls, filt=filt, cwd=ws.root, timeout=timeout)
    if run.exit_code != 0:
        raise XaError(f"listmethod exited {run.exit_code}", code="apk.listmethod", detail={"argv": run.argv})
    rows = [line.strip() for line in run.stdout.splitlines() if line.strip()]
    return {"ok": True, "class": cls, "filter": filt, "count": len(rows), "methods": rows}


def getmanifest(ws: Workspace, *, toolchain: Toolchain | None = None, timeout: int = 300) -> dict:
    tc = toolchain or Toolchain(Settings.load())
    exe = require_tool(tc)
    apk = ws.active_sample_path()
    target = ws.artifact_path("artifacts/apk/AndroidManifest.xml")
    run = rustasc.getmanifest(exe, apk, out=target, cwd=ws.root, timeout=timeout)
    if run.exit_code != 0 or not target.is_file():
        raise XaError(
            f"getmanifest failed: {(run.stderr or '').strip()[-300:]}", code="apk.getmanifest"
        )
    return {"ok": True, "path": "artifacts/apk/AndroidManifest.xml", "parsed": parse_manifest(target)}


__all__ = [
    "CATEGORIES",
    "decompile",
    "export",
    "extract",
    "findrefs",
    "getclass",
    "getmanifest",
    "listclass",
    "listmethod",
    "liststring",
    "parse_manifest",
    "recon",
    "require_tool",
    "sanitize_member",
]
