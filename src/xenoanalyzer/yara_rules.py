"""YARA feature candidates, draft rendering, compile/scan/validate gates."""

from __future__ import annotations

import re
import time
from pathlib import Path

from . import __version__, strings, triage
from .errors import XaError
from .stages import STAGE_YARA_COMPILE, STAGE_YARA_SUGGEST, STAGE_YARA_VALIDATE
from .toolchain import Settings, Toolchain
from .tools import yara_tool
from .util import read_json, safe_name, sha256_file, write_json
from .workspace import Workspace

FEATURES_ARTIFACT = "artifacts/yara/features.json"
DRAFT_ARTIFACT = "artifacts/yara/draft.yara"
COMPILE_ARTIFACT = "artifacts/yara/compile.json"
VALIDATION_ARTIFACT = "artifacts/yara/validation.json"

MIN_LEN = 8
MAX_LEN = 120
MAX_OCCURRENCES = 2
OPCODE_FUNCTIONS = 20
OPCODE_WINDOWS = (48, 64, 32)
MIN_SEGMENT = 32

GUARDS = {
    triage.FORMAT_PE: "uint16(0) == 0x5A4D",
    triage.FORMAT_ELF: "uint32(0) == 0x464C457F",
    "DEX": "uint32(0) == 0x0A786564",
}

GENERIC_RE = re.compile(
    r"Microsoft|Copyright|All rights reserved|This program cannot be run|"
    r"kernel32|ntdll|api-ms-win|\.pdb$|VS_VERSION|Rich|\.text$|\.rdata$",
    re.IGNORECASE,
)
URL_RE = re.compile(r"https?://|www\.|[A-Za-z0-9-]+\.(com|net|org|cn|io|ru|xyz)\b")
PATH_RE = re.compile(r"[A-Za-z]:\\|\\\\|/(usr|etc|home|tmp|opt)/|\\[A-Za-z0-9_]+\\")
MESSAGE_RE = re.compile(
    r"error|failed|invalid|forbidden|denied|unauthori[sz]ed|mutex|pipe|token|license",
    re.IGNORECASE,
)
DEX_CLASS_RE = re.compile(r"^L[A-Za-z0-9_$/]+;$")


# -- candidate selection -------------------------------------------------
def suggest(
    ws: Workspace,
    *,
    max_rules: int = 20,
    kinds: str = "all",
    include: str | None = None,
    toolchain: Toolchain | None = None,
) -> dict:
    """Build candidate features and a draft rule file for the active sample."""
    started = time.monotonic()
    if kinds not in ("all", "strings", "opcodes"):
        raise XaError(f"kinds must be all|strings|opcodes, got {kinds!r}", code="bad-param")
    sample = ws.active_sample_path()
    facts = triage.facts_for(ws, sample)
    fmt = facts.get("format")
    guard = GUARDS.get(fmt)
    scan_target = sample
    if fmt == triage.FORMAT_APK:
        # rules over APK features scan the extracted dex, so they need the DEX guard
        guard = GUARDS["DEX"]
        scan_target = _dex_files(ws)[0] if _dex_files(ws) else sample
    rejected: list[dict] = []

    if kinds in ("all", "strings") and strings_artifact(ws) is None:
        strings.run(ws)

    candidates: list[dict] = []
    reasons: dict[str, str | None] = {"opcodes": None, "dex": None}

    if kinds in ("all", "strings"):
        if fmt == triage.FORMAT_APK:
            # rules scan the extracted dex, so container-only strings cannot back a rule
            dex_blob = b"".join(path.read_bytes() for path in _dex_files(ws))
            candidates.extend(
                _string_candidates(ws, include, rejected, blob=dex_blob, require_present=True)
            )
        else:
            candidates.extend(_string_candidates(ws, include, rejected))
    if kinds in ("all", "opcodes"):
        if fmt in (triage.FORMAT_PE, triage.FORMAT_ELF) and facts.get("arch") == "x86-64":
            opcode_candidates, reasons["opcodes"] = _opcode_candidates(ws, facts, toolchain, rejected)
            candidates.extend(opcode_candidates)
        else:
            reasons["opcodes"] = f"unsupported for {fmt}/{facts.get('arch')}"
    if kinds == "all" and fmt == triage.FORMAT_APK:
        dex_candidates, reasons["dex"] = _dex_candidates(ws, rejected)
        candidates.extend(dex_candidates)

    if include:
        kept = [c for c in candidates if include in c.get("text", "")]
        for candidate in candidates:
            if candidate not in kept:
                rejected.append({"kind": candidate["kind"], "reason": "filtered_by_include", "text": candidate.get("text", "")[:80]})
        candidates = kept

    # dedupe identical payloads, keep the highest score
    seen: dict[str, dict] = {}
    for candidate in candidates:
        key = candidate.get("text") or candidate.get("hex") or ""
        current = seen.get(key)
        if current is None or candidate["score"] > current["score"]:
            seen[key] = candidate
    ordered = sorted(seen.values(), key=lambda c: (-c["score"], c["kind"]))
    selected = ordered[:max_rules]

    stem = re.sub(r"[^A-Za-z0-9_]", "_", safe_name(sample.stem))
    for index, candidate in enumerate(selected, 1):
        candidate["name"] = f"XA_{stem}_{'str' if candidate['kind'] == 'string' else candidate['kind']}_{index}"

    draft_path = ws.artifact_path(DRAFT_ARTIFACT)
    if not guard:
        rejected.append({"kind": "guard", "reason": f"no content guard for format {fmt}", "text": ""})
        draft_text = ""
    elif not selected:
        # render([]) would only emit comments and compile clean, which is not a rule
        rejected.append({"kind": "rules", "reason": "no unique candidates", "text": ""})
        draft_text = ""
    else:
        draft_text = render(selected, guard, scan_target, facts)
    draft_path.write_text(draft_text, encoding="utf-8")

    compile_result = None
    if draft_text:
        compile_result = yara_tool.compile_text(draft_text)
        if not compile_result["ok"]:
            invalid = ws.artifact_path("artifacts/yara/draft.invalid.yara")
            invalid.write_text(draft_text, encoding="utf-8")
            draft_path.write_text("", encoding="utf-8")

    payload = {
        "sample": {
            "path": str(sample),
            "sha256": sha256_file(sample),
            "original_sha256": ws.sample_sha,
            "format": fmt,
            "arch": facts.get("arch"),
        },
        "guard": guard,
        "scan_target": _target_rel(ws, scan_target),
        "kinds": kinds,
        "include": include,
        "candidates": selected,
        "rejected": rejected[:200],
        "opcode_skipped_reason": reasons["opcodes"],
        "dex_skipped_reason": reasons["dex"],
        "draft": {
            "path": DRAFT_ARTIFACT,
            "rules": len(selected),
            "compiled": bool(compile_result and compile_result["ok"]),
            "errors": [] if not compile_result else compile_result["errors"],
        },
    }
    write_json(ws.artifact_path(FEATURES_ARTIFACT), payload)

    wrote_rules = bool(selected) and bool(draft_text) and bool(
        compile_result and compile_result["ok"]
    )
    status = "ok" if wrote_rules else ("partial" if not draft_text else "failed")
    gate = "pass" if wrote_rules else ("not_run" if not draft_text else "fail")
    reasons_text = [
        f"{len(selected)} rule(s)",
        f"{len(rejected)} rejected",
    ]
    if reasons["opcodes"]:
        reasons_text.append(f"opcodes skipped: {reasons['opcodes']}")
    if reasons["dex"]:
        reasons_text.append(f"dex skipped: {reasons['dex']}")
    if not wrote_rules:
        first_error = ""
        if compile_result and compile_result["errors"]:
            first_error = "; ".join(e["title"] for e in compile_result["errors"][:3])
        reasons_text.append(first_error or "no sufficiently unique features")
    ws.record_stage(
        {
            "id": STAGE_YARA_SUGGEST,
            "status": status,
            "tool": "yara-x",
            "tool_version": __version__,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": ["suggest", str(sample), "--max-rules", str(max_rules), "--kinds", kinds],
            "exit_code": 0 if status != "failed" else 1,
            "summary": "; ".join(reasons_text),
            "artifacts": [FEATURES_ARTIFACT] + ([DRAFT_ARTIFACT] if wrote_rules else []),
            "verification": {
                "gate": "yara.features",
                "result": gate,
                "detail": "; ".join(reasons_text),
            },
            "error": None
            if status != "failed"
            else {"message": "; ".join(reasons_text), "code": "yara.suggest"},
            "data": {
                "rules": len(selected),
                "rejected": len(rejected),
                "guard": guard,
                "kinds": kinds,
            },
        }
    )
    return {
        "ok": wrote_rules,
        "candidates": len(selected),
        "rejected": len(rejected),
        "draft": DRAFT_ARTIFACT if wrote_rules else None,
        "features": FEATURES_ARTIFACT,
        "opcode_skipped_reason": reasons["opcodes"],
        "dex_skipped_reason": reasons["dex"],
    }


def strings_artifact(ws: Workspace) -> dict | None:
    path = ws.root / "artifacts" / "strings.json"
    if not path.is_file():
        return None
    try:
        data = read_json(path)
    except (OSError, ValueError):
        return None
    return data


def _string_candidates(
    ws: Workspace,
    include: str | None,
    rejected: list[dict],
    *,
    blob: bytes | None = None,
    require_present: bool = False,
) -> list[dict]:
    data = strings_artifact(ws)
    if data is None:
        return []
    if blob is None:
        blob = ws.active_sample_path().read_bytes()
    out: list[dict] = []
    for entry in data.get("entries", []):
        text = entry.get("text", "")
        if not (MIN_LEN <= len(text) <= MAX_LEN):
            rejected.append({"kind": "string", "reason": "length outside 8..120", "text": text[:80]})
            continue
        if GENERIC_RE.search(text):
            rejected.append({"kind": "string", "reason": "generic string", "text": text[:80]})
            continue
        if len(set(text)) == 1 or text.isdigit():
            rejected.append({"kind": "string", "reason": "low entropy", "text": text[:80]})
            continue
        if include and include not in text:
            rejected.append({"kind": "string", "reason": "filtered_by_include", "text": text[:80]})
            continue
        occurrences = int(entry.get("occurrences", 1))
        encoded = (
            text.encode("utf-16-le")
            if entry.get("encoding") == "utf16le"
            else text.encode("utf-8", "replace")
        )
        if require_present:
            occurrences = blob.count(encoded)
            if occurrences == 0:
                rejected.append(
                    {"kind": "string", "reason": "not in extracted dex", "text": text[:80]}
                )
                continue
        if occurrences > MAX_OCCURRENCES:
            rejected.append(
                {"kind": "string", "reason": f"occurs {occurrences} times (max {MAX_OCCURRENCES})", "text": text[:80]}
            )
            continue
        score = _score(text, occurrences)
        if entry.get("encoding") == "utf16le":
            out.append(
                {
                    "kind": "string",
                    "text": text,
                    "hex": encoded.hex(" "),
                    "encoding": "utf16le",
                    "occurrences": occurrences,
                    "unique_count": blob.count(encoded),
                    "score": score,
                }
            )
        else:
            out.append(
                {
                    "kind": "string",
                    "text": text,
                    "encoding": "ascii",
                    "occurrences": occurrences,
                    "unique_count": blob.count(text.encode("utf-8", "replace")),
                    "score": score,
                }
            )
    return out


def _score(text: str, occurrences: int) -> float:
    score = len(text) / max(occurrences, 1)
    if URL_RE.search(text):
        score += 60
    if PATH_RE.search(text):
        score += 25
    if MESSAGE_RE.search(text):
        score += 15
    return score


def _opcode_candidates(
    ws: Workspace, facts: dict, toolchain: Toolchain | None, rejected: list[dict]
) -> tuple[list[dict], str | None]:
    toolchain = toolchain or Toolchain(Settings.load())
    try:
        toolchain.probe()
        if not toolchain.features.get("native_decompile"):
            return [], "mashbox-decomp unavailable"
        session, info = _open_session(ws, toolchain)
    except XaError as exc:
        return [], f"mashbox-decomp unavailable: {exc.message}"
    if session is None:
        return [], "mashbox-decomp unavailable"
    try:
        listing = session.functions(limit=200)
    finally:
        session.close()
    functions = listing.get("functions") or []
    if not functions:
        return [], "mashbox-decomp listed no functions"
    ordered = sorted(functions, key=_function_priority)[:OPCODE_FUNCTIONS]

    sample = ws.active_sample_path()
    blob = sample.read_bytes()
    sections = facts.get("sections") or []
    image_base = _image_base(facts)
    out: list[dict] = []
    seen: set[str] = set()
    for function in ordered:
        address = _hex_value(function.get("address"))
        size = int(function.get("size") or 0)
        if address is None or size <= 0:
            continue
        offset = _va_to_offset(address, sections, image_base)
        if offset is None:
            continue
        code = blob[offset : offset + size]
        for segment_start, segment in _code_segments(code):
            for length in OPCODE_WINDOWS:
                if len(segment) < max(length, MIN_SEGMENT):
                    continue
                window = segment[:length]
                key = window.hex()
                if key in seen:
                    break
                count = blob.count(window)
                if count != 1:
                    rejected.append(
                        {"kind": "opcode", "reason": f"window occurs {count} times (needs 1)", "text": key[:64]}
                    )
                    continue
                seen.add(key)
                window_offset = offset + segment_start
                section_va = _offset_to_va(window_offset, sections)
                out.append(
                    {
                        "kind": "opcode",
                        "hex": window.hex(" "),
                        "length": length,
                        "address": f"0x{address + segment_start:x}",
                        "window_address": f"0x{(image_base + section_va) if section_va is not None else 0:x}",
                        "function": function.get("name"),
                        "occurrences": count,
                        "unique_count": count,
                        "score": float(len(window)),
                    }
                )
                break
    return out, None


def _open_session(ws: Workspace, toolchain: Toolchain):
    from . import decompile

    return decompile.open(ws, toolchain=toolchain, record_stage=False)


def _function_priority(function: dict) -> tuple:
    source = (function.get("source") or "").lower()
    preferred = {"entrypoint": 0, "export": 1, "string": 2, "table": 3, "vtable": 4}
    return (preferred.get(source, 5), -int(function.get("size") or 0))


def _hex_value(value) -> int | None:
    if value is None:
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value), 16)
    except ValueError:
        return None


def _va_to_offset(address: int, sections: list[dict], image_base: int = 0) -> int | None:
    """Map a VA to a file offset.

    PE section ``va`` is an RVA, so the image base is subtracted first; ELF
    section addresses are absolute and pass ``image_base=0``.
    """
    rva = address - image_base
    for section in sections:
        va = _hex_value(section.get("va"))
        raw = section.get("raw_offset")
        size = max(int(section.get("raw_size") or 0), int(section.get("vsize") or 0))
        if va is None or raw is None or size <= 0:
            continue
        if va <= rva < va + size:
            return int(raw) + (rva - va)
    return None


def _offset_to_va(offset: int, sections: list[dict]) -> int | None:
    """File offset -> section-address space (RVA for PE)."""
    for section in sections:
        va = _hex_value(section.get("va"))
        raw = section.get("raw_offset")
        size = int(section.get("raw_size") or 0)
        if va is None or raw is None or size <= 0:
            continue
        if raw <= offset < raw + size:
            return va + (offset - raw)
    return None


def _image_base(facts: dict) -> int:
    value = _hex_value(facts.get("image_base"))
    return value or 0


def _code_segments(code: bytes) -> list[tuple[int, bytes]]:
    """Split straight-line code runs; branches and RIP-relative operands end one."""
    try:
        import capstone
    except ImportError:  # pragma: no cover - declared dependency
        return []
    engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    engine.detail = True
    segments: list[tuple[int, bytes]] = []
    start = None
    end = 0
    for instruction in engine.disasm(code, 0):
        if _ends_segment(instruction, capstone):
            if start is not None and end > start:
                segments.append((start, code[start:end]))
            start = None
            continue
        if start is None:
            start = instruction.address
        end = instruction.address + instruction.size
    if start is not None and end > start:
        segments.append((start, code[start:end]))
    return segments


def _ends_segment(instruction, capstone) -> bool:
    if (
        instruction.group(capstone.CS_GRP_JUMP)
        or instruction.group(capstone.CS_GRP_CALL)
        or instruction.group(capstone.CS_GRP_RET)
        or instruction.group(capstone.CS_GRP_INT)
    ):
        return True
    for operand in instruction.operands:
        if operand.type == capstone.x86.X86_OP_MEM and operand.mem.base == capstone.x86.X86_REG_RIP:
            return True
    return False


def _dex_files(ws: Workspace) -> list[Path]:
    dex_dir = ws.root / "artifacts" / "apk" / "dumped"
    return sorted(dex_dir.rglob("classes*.dex")) if dex_dir.is_dir() else []


def default_target(ws: Workspace) -> Path | None:
    """File a generated rule set is meant to scan (the extracted dex for APKs)."""
    if triage.facts_for(ws).get("format") == triage.FORMAT_APK:
        dex = _dex_files(ws)
        return dex[0] if dex else None
    return ws.active_sample_path()


def _target_rel(ws: Workspace, path: Path) -> str:
    try:
        return path.resolve().relative_to(ws.root.resolve()).as_posix()
    except ValueError:
        return str(path)


def _dex_candidates(ws: Workspace, rejected: list[dict]) -> tuple[list[dict], str | None]:
    dex_files = _dex_files(ws)
    if not dex_files:
        return [], "no extracted dex (run xa apk extract first)"
    blob = b"".join(path.read_bytes() for path in dex_files)
    data = strings_artifact(ws) or {"entries": []}
    out: list[dict] = []
    for entry in data.get("entries", []):
        text = entry.get("text", "")
        if not DEX_CLASS_RE.match(text) or len(text) < MIN_LEN:
            continue
        count = blob.count(text.encode("utf-8", "replace"))
        if count == 0 or count > MAX_OCCURRENCES:
            rejected.append({"kind": "dex", "reason": f"occurs {count} times", "text": text[:80]})
            continue
        out.append(
            {
                "kind": "dex",
                "text": text,
                "encoding": "ascii",
                "occurrences": count,
                "unique_count": count,
                "score": len(text) / count,
                "target": dex_files[0].name,
            }
        )
    if not out:
        return [], "no unique class descriptors"
    return out, None


# -- rendering -----------------------------------------------------------
def render(candidates: list[dict], guard: str, sample: Path, facts: dict) -> str:
    """Render the draft rule file. ASCII only; YARA-X-safe identifiers."""
    sample_sha = sha256_file(sample)
    original_sha = (facts or {}).get("sha256") or sample_sha
    lines = [
        "// generated by xenoanalyzer - review before use",
        f"// sample sha256 {sample_sha}",
        f"// original sha256 {original_sha}",
        "",
    ]
    for candidate in candidates:
        identifier = candidate["name"]
        meta = {
            "description": candidate.get("text", "")[:60] or "opcode window",
            "sample_sha256": sample_sha,
            "original_sha256": original_sha,
            "stage": "yara:suggest",
            "generator": "xenoanalyzer",
            "kind": candidate["kind"],
        }
        if candidate.get("address"):
            meta["address"] = candidate["address"]
        if candidate.get("function"):
            meta["function"] = str(candidate["function"])[:60]
        if candidate.get("target"):
            meta["target"] = candidate["target"]
        meta["unique_count"] = str(candidate.get("unique_count", 1))
        lines.append(f"rule {identifier}")
        lines.append("{")
        lines.append("    meta:")
        for key, value in meta.items():
            lines.append(f'        {key} = "{_escape(value)}"')
        lines.append("    strings:")
        if candidate.get("hex"):
            lines.append(f"        $s1 = {{ {candidate['hex']} }}")
        else:
            lines.append(f'        $s1 = "{_escape(candidate["text"])}" ascii')
        lines.append("    condition:")
        lines.append(f"        {guard} and $s1")
        lines.append("}")
        lines.append("")
    return "\n".join(lines)


def _escape(value: str) -> str:
    text = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return "".join(char if 32 <= ord(char) < 127 else "_" for char in text)


# -- compile -------------------------------------------------------------
def compile_rules(ws: Workspace, rules_path: str | Path) -> dict:
    """Compile a rule file and record ``yara:compile``."""
    started = time.monotonic()
    path = Path(rules_path)
    result = yara_tool.compile_file(path)
    payload = {
        "rules": str(path),
        "sha256": sha256_file(path) if path.is_file() else None,
        "ok": result["ok"],
        "errors": result["errors"],
        "warnings": result["warnings"],
    }
    write_json(ws.artifact_path(COMPILE_ARTIFACT), payload)
    ok = result["ok"]
    ws.record_stage(
        {
            "id": STAGE_YARA_COMPILE,
            "status": "ok" if ok else "failed",
            "tool": "yara-x",
            "tool_version": __version__,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": ["compile", str(path)],
            "exit_code": 0 if ok else 1,
            "summary": (
                f"compiled {path.name}"
                if ok
                else "compile failed: " + "; ".join(e["title"] for e in result["errors"][:3])
            ),
            "artifacts": [COMPILE_ARTIFACT],
            "verification": {
                "gate": "yara.compile",
                "result": "pass" if ok else "fail",
                "detail": "" if ok else "; ".join(e["text"] for e in result["errors"][:3]),
            },
            "error": None if ok else {"message": "compile failed", "code": "yara.compile", "errors": result["errors"][:5]},
        }
    )
    return {
        "ok": ok,
        "errors": result["errors"],
        "warnings": result["warnings"],
        "artifact": COMPILE_ARTIFACT,
    }


# -- scan ----------------------------------------------------------------
def scan(rules_path: str | Path, *, sample: str | Path | None = None, directory: str | Path | None = None) -> dict:
    compiled = yara_tool.compile_file(rules_path)
    if not compiled["ok"]:
        return {"ok": False, "errors": compiled["errors"], "hits": [], "scanned": []}
    hits: list[dict] = []
    scanned: list[str] = []
    skipped: list[dict] = []
    targets: list[Path] = []
    if sample:
        targets.append(Path(sample))
    if directory:
        for path in sorted(Path(directory).rglob("*")):
            if path.is_file():
                targets.append(path)
    for target in targets:
        if target.stat().st_size > yara_tool.MAX_SCAN_BYTES:
            skipped.append({"path": str(target), "reason": "larger than 1 GB"})
            continue
        result = yara_tool.scan_file(compiled["rules"], target)
        if not result["ok"]:
            return {"ok": False, "errors": [{"title": "scan", "text": result.get("error", "")}], "hits": hits, "scanned": scanned}
        scanned.append(str(target))
        for match in result["matches"]:
            hits.append({"path": str(target), **match})
    return {"ok": True, "errors": [], "hits": hits, "scanned": scanned, "skipped": skipped}


# -- validate ------------------------------------------------------------
def validate(
    ws: Workspace,
    rules_path: str | Path,
    sample: str | Path,
    *,
    baseline: list[str | Path] | None = None,
) -> dict:
    """Hard gate: compiles, hits the target, misses every baseline file."""
    started = time.monotonic()
    rules_file = Path(rules_path)
    target = Path(sample)
    compiled = yara_tool.compile_file(rules_file)
    hits: list[dict] = []
    false_positives: list[dict] = []
    ok = False
    detail = ""
    if not compiled["ok"]:
        detail = "compile failed: " + "; ".join(e["title"] for e in compiled["errors"][:3])
    elif not target.is_file():
        detail = f"target missing: {target}"
    else:
        result = yara_tool.scan_file(compiled["rules"], target)
        if not result["ok"]:
            detail = f"scan failed: {result.get('error')}"
        else:
            hits = result["matches"]
            if not hits:
                detail = "no rule matched the target"
            else:
                for baseline_path in baseline or []:
                    files = _baseline_files(Path(baseline_path))
                    if files is None:
                        false_positives.append(
                            {"path": str(baseline_path), "error": "baseline path does not exist"}
                        )
                        continue
                    for path in files:
                        scan_result = yara_tool.scan_file(compiled["rules"], path)
                        if not scan_result["ok"]:
                            false_positives.append({"path": str(path), "error": scan_result.get("error", "")})
                            continue
                        for match in scan_result["matches"]:
                            false_positives.append(
                                {"path": str(path), "rule": match["identifier"], "patterns": match["patterns"]}
                            )
                ok = not false_positives
                detail = (
                    f"{len(hits)} rule(s) hit the target"
                    if ok
                    else f"{len(false_positives)} baseline hit(s)"
                )

    payload = {
        "rules": str(rules_file),
        "rules_sha256": sha256_file(rules_file) if rules_file.is_file() else None,
        "sample": str(target),
        "sample_sha256": sha256_file(target) if target.is_file() else None,
        "baseline": [str(item) for item in baseline or []],
        "ok": ok,
        "detail": detail,
        "hits": hits,
        "false_positives": false_positives,
        "compile_errors": compiled["errors"],
        "warnings": compiled["warnings"],
    }
    write_json(ws.artifact_path(VALIDATION_ARTIFACT), payload)
    ws.record_stage(
        {
            "id": STAGE_YARA_VALIDATE,
            "status": "ok" if ok else "failed",
            "tool": "yara-x",
            "tool_version": __version__,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": ["validate", str(rules_file), "--sample", str(target)]
            + [arg for item in baseline or [] for arg in ("--baseline", str(item))],
            "exit_code": 0 if ok else 1,
            "summary": f"validate {rules_file.name}: {'pass' if ok else 'fail'} ({detail})",
            "artifacts": [VALIDATION_ARTIFACT],
            "verification": {
                "gate": "yara.validate",
                "result": "pass" if ok else "fail",
                "detail": detail,
            },
            "error": None
            if ok
            else {"message": detail, "code": "yara.validate", "false_positives": false_positives[:10]},
        }
    )
    return {
        "ok": ok,
        "detail": detail,
        "hits": hits,
        "false_positives": false_positives,
        "compile_errors": compiled["errors"],
        "artifact": VALIDATION_ARTIFACT,
    }


def _baseline_files(path: Path) -> list[Path] | None:
    """Files under a baseline path; ``None`` when the path does not exist."""
    if path.is_file():
        return [path]
    if path.is_dir():
        return [item for item in sorted(path.rglob("*")) if item.is_file()]
    return None


__all__ = [
    "compile_rules",
    "render",
    "scan",
    "suggest",
    "validate",
]
