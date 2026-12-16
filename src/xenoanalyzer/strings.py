"""ASCII / UTF-16LE string extraction."""

from __future__ import annotations

import mmap
import re
import zipfile
from pathlib import Path

from .util import sha256_file

ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
ZIP_MAGIC = b"PK\x03\x04"

DEFAULT_MIN_LEN = 6
DEFAULT_LIMIT = 100_000
# Guard against pathological inputs: stop collecting after limit*MATCH_FACTOR raw
# matches so a blob of printable text cannot exhaust memory.
MATCH_FACTOR = 20


def extract(
    path: str | Path,
    *,
    min_len: int = DEFAULT_MIN_LEN,
    limit: int = DEFAULT_LIMIT,
) -> dict:
    """Extract deduplicated ASCII and UTF-16LE strings.

    Returns ``{path, sha256, ascii, utf16, total, truncated, dropped, entries}``
    where ``entries`` are ``{offset, text, encoding, occurrences}``.
    """
    p = Path(path)
    acc = _Accumulator(min_len=min_len, max_matches=max(limit, 1000) * MATCH_FACTOR)
    if _is_zip(p):
        _scan_zip(p, acc)
    else:
        _scan_file(p, acc)

    kept, dropped = _select(acc.entries, limit)
    return {
        "path": str(p),
        "sha256": sha256_file(p),
        "ascii": sum(1 for e in kept if e["encoding"] == "ascii"),
        "utf16": sum(1 for e in kept if e["encoding"] == "utf16le"),
        "total": len(kept),
        "truncated": acc.truncated or dropped > 0,
        "dropped": dropped,
        "entries": kept,
    }


class _Accumulator:
    def __init__(self, *, min_len: int, max_matches: int) -> None:
        self.entries: dict[str, dict] = {}
        self.min_len = min_len
        self.max_matches = max_matches
        self.raw = 0
        self.truncated = False

    def feed(self, buf, encoding: str) -> None:
        regex = UTF16_RE if encoding == "utf16le" else ASCII_RE
        codec = "utf-16-le" if encoding == "utf16le" else "ascii"
        for match in regex.finditer(buf):
            if self.raw >= self.max_matches:
                self.truncated = True
                return
            self.raw += 1
            text = match.group(0).decode(codec, "replace")
            if len(text) < self.min_len:
                continue
            slot = self.entries.get(text)
            if slot is None:
                self.entries[text] = {
                    "offset": match.start(),
                    "text": text,
                    "encoding": encoding,
                    "occurrences": 1,
                }
            else:
                slot["occurrences"] += 1


def _scan_file(path: Path, acc: _Accumulator) -> None:
    if path.stat().st_size == 0:
        return
    with open(path, "rb") as fh:
        try:
            buf = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        except (ValueError, OSError):
            data = fh.read()
            acc.feed(data, "ascii")
            acc.feed(data, "utf16le")
            return
        try:
            acc.feed(buf, "ascii")
            acc.feed(buf, "utf16le")
        finally:
            buf.close()


def _scan_zip(path: Path, acc: _Accumulator) -> None:
    """Archive: scan entry names, plus the contents of classes*.dex."""
    with zipfile.ZipFile(path) as zf:
        acc.feed("\n".join(zf.namelist()).encode("utf-8", "replace"), "ascii")
        for info in zf.infolist():
            if not re.fullmatch(r"classes\d*\.dex", info.filename.rsplit("/", 1)[-1]):
                continue
            if info.file_size > 512 * 1024 * 1024:
                continue
            acc.feed(zf.read(info), "ascii")


def _select(entries: dict[str, dict], limit: int) -> tuple[list[dict], int]:
    values = list(entries.values())
    if len(values) <= limit:
        values.sort(key=lambda e: e["offset"])
        return values, 0
    # long and rare first: a unique 40-char marker beats a repeated short word
    values.sort(key=lambda e: (len(e["text"]) / max(e["occurrences"], 1)), reverse=True)
    kept = values[:limit]
    kept.sort(key=lambda e: e["offset"])
    return kept, len(values) - limit


def _is_zip(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(4) == ZIP_MAGIC
    except OSError:
        return False


def summary(result: dict, top: int = 20) -> str:
    lines = [
        f"strings: {result['total']} (ascii {result['ascii']}, utf16 {result['utf16']})"
        f"{' truncated' if result.get('truncated') else ''}",
    ]
    for entry in result["entries"][:top]:
        lines.append(f"  {entry['offset']:>10}  {entry['encoding']:<7} {entry['text'][:100]}")
    return "\n".join(lines)


def run(
    ws,
    *,
    min_len: int = DEFAULT_MIN_LEN,
    limit: int = DEFAULT_LIMIT,
    artifact: str = "artifacts/strings.json",
) -> dict:
    """Extract strings from the active sample, write the artifact and stage."""
    import time

    from . import __version__
    from .stages import STAGE_STRINGS
    from .util import write_json

    started = time.monotonic()
    sample = ws.active_sample_path()
    result = extract(sample, min_len=min_len, limit=limit)
    write_json(ws.artifact_path(artifact), result)
    found = result["total"] > 0
    ws.record_stage(
        {
            "id": STAGE_STRINGS,
            "status": "ok" if found else "partial",
            "tool": "xenoanalyzer.strings",
            "tool_version": __version__,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": ["strings", str(sample), "--min-len", str(min_len), "--limit", str(limit)],
            "exit_code": 0,
            "summary": (
                f"{result['total']} strings (ascii {result['ascii']}, utf16 {result['utf16']})"
                + (" truncated" if result.get("truncated") else "")
                + ("" if found else "; no strings found")
            ),
            "artifacts": [artifact],
            "verification": {
                "gate": "strings.extract",
                "result": "pass" if found else "not_run",
                "detail": "" if found else "no ASCII/UTF-16 strings above the minimum length",
            },
            "error": None,
        }
    )
    return result

