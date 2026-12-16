"""yara-x wrapper: compile rules and scan files.

Only the conservative YARA-X syntax used by this project is supported on
purpose; yara-python is never used as a fallback because its syntax differs.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

MAX_SCAN_BYTES = 1024 * 1024 * 1024  # 1 GB: skip larger files instead of thrashing


def compile_text(text: str) -> dict:
    """Compile YARA source. ``errors``/``warnings`` are normalized dicts.

    ``add_source`` raises ``CompileError`` on its own, so both calls are guarded
    and the compiler's structured ``errors()`` list is always collected.
    """
    try:
        import yara_x
    except ImportError as exc:  # pragma: no cover - dependency is declared
        return _fail([{"type": "import", "title": "yara_x missing", "text": str(exc)}], [])

    compiler = yara_x.Compiler()
    rules = None
    raised: Exception | None = None
    try:
        compiler.add_source(text)
        rules = compiler.build()
    except Exception as exc:  # noqa: BLE001 - any compile failure is a rule error
        raised = exc

    errors = list(compiler.errors())
    warnings = list(compiler.warnings())
    if raised is not None and not errors:
        errors = [{"type": type(raised).__name__, "title": "compile failed", "text": str(raised)}]
    normalized_errors = [_normalize(e) for e in errors]
    normalized_warnings = [_normalize(w) for w in warnings]
    ok = rules is not None and not normalized_errors
    return {
        "ok": ok,
        "errors": normalized_errors,
        "warnings": normalized_warnings,
        "rules": rules if ok else None,
    }


def compile_file(path: str | Path) -> dict:
    """Compile a rule file. Rule sources must be ASCII-only."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        return _fail([{"type": "io", "title": "cannot read rules", "text": str(exc)}], [])
    except UnicodeDecodeError as exc:
        return _fail([{"type": "encoding", "title": "rules must be UTF-8/ASCII", "text": str(exc)}], [])
    result = compile_text(text)
    result["path"] = str(path)
    result["source_sha256"] = _sha(text)
    return result


def scan_file(rules, path: str | Path) -> dict:
    """Scan one file. Returns ``{ok, matches, error}``."""
    try:
        import yara_x
    except ImportError as exc:  # pragma: no cover
        return {"ok": False, "matches": [], "error": str(exc)}
    p = Path(path)
    try:
        if p.stat().st_size > MAX_SCAN_BYTES:
            return {"ok": True, "matches": [], "skipped": "larger than 1 GB"}
        results = yara_x.Scanner(rules).scan_file(str(p))
    except Exception as exc:  # noqa: BLE001 - surface scan failures as data
        return {"ok": False, "matches": [], "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": True, "matches": [_match(m) for m in results.matching_rules]}


def scan_bytes(rules, data: bytes) -> dict:
    try:
        import yara_x
    except ImportError as exc:  # pragma: no cover
        return {"ok": False, "matches": [], "error": str(exc)}
    try:
        results = yara_x.Scanner(rules).scan(data)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "matches": [], "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": True, "matches": [_match(m) for m in results.matching_rules]}


def matching_names(scan_result: dict) -> list[str]:
    return [m["identifier"] for m in scan_result.get("matches", [])]


def _meta(value: Any) -> Any:
    """yara-x returns rule meta text as bytes; keep the payload JSON-serializable."""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if isinstance(value, (list, tuple)):
        return [_meta(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _meta(item) for key, item in value.items()}
    return value


def _match(match) -> dict:
    patterns: list[dict] = []
    for pattern in match.patterns:
        for hit in pattern.matches:
            patterns.append(
                {"identifier": pattern.identifier, "offset": hit.offset, "length": hit.length}
            )
    return {
        "identifier": match.identifier,
        "tags": list(match.tags),
        "metadata": _meta(dict(match.metadata)),
        "patterns": patterns,
    }


def _normalize(item: Any) -> dict:
    if isinstance(item, dict):
        return {
            "type": item.get("type", ""),
            "code": item.get("code", ""),
            "title": item.get("title", ""),
            "text": item.get("text", ""),
            "line": item.get("line", 0),
            "column": item.get("column", 0),
        }
    return {"type": type(item).__name__, "code": "", "title": str(item), "text": str(item), "line": 0, "column": 0}


def _fail(errors: list[dict], warnings: list[dict]) -> dict:
    return {"ok": False, "errors": errors, "warnings": warnings, "rules": None}


def _sha(text: str) -> str:
    import hashlib

    return hashlib.sha256(text.encode("utf-8")).hexdigest()
