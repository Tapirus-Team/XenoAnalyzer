"""Sample triage: format/arch facts, protection candidates, recommended route."""

from __future__ import annotations

import sysconfig
import zipfile
from pathlib import Path
from typing import Any

from . import __version__
from . import strings as strings_mod
from .errors import XaError
from .stages import STAGE_TRIAGE, STAGE_TRIAGE_DUMP
from .tools import yara_tool
from .util import sha256_file, write_json
from .workspace import Workspace

FORMAT_PE = "PE"
FORMAT_ELF = "ELF"
FORMAT_MACHO = "Mach-O"
FORMAT_APK = "APK"
FORMAT_UNKNOWN = "unknown"

MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
)


def _protector_rules() -> Path:
    source = Path(__file__).resolve().parents[2] / "rules" / "protectors.yara"
    if source.is_file():
        return source
    # The wheel installs rules under <prefix>/share/xenoanalyzer; a source checkout wins.
    return Path(sysconfig.get_path("data")) / "share" / "xenoanalyzer" / "rules" / "protectors.yara"


PROTECTOR_RULES = _protector_rules()

PE_MACHINES = {
    0x8664: ("x86-64", 64),
    0x014C: ("x86", 32),
    0xAA64: ("aarch64", 64),
    0x01C4: ("arm", 32),
}
ELF_MACHINES = {
    62: ("x86-64", 64),
    3: ("x86", 32),
    183: ("aarch64", 64),
    40: ("arm", 32),
}

VMP_SECTIONS = (".vmp0", ".vmp1", ".vmp2", ".vmp3")
THEMIDA_SECTIONS = (".themida", ".winlice")
UPX_SECTIONS = ("UPX0", "UPX1")
THEMIDA_STRINGS = ("themida", "winlicense")
THIN_IMPORTS = {"LoadLibraryA", "LoadLibraryW", "LoadLibraryExW", "GetProcAddress", "VirtualProtect"}
HIGH_ENTROPY = 7.2
MAX_STRINGS_FOR_DETECTION = 8000


def analyze(path: str | Path, *, string_sample: list[str] | None = None) -> dict:
    """Static facts plus protection candidates for one file.

    ``string_sample`` lets a caller that already extracted strings (the dump
    verifier) avoid a second full scan.
    """
    p = Path(path)
    if not p.is_file():
        raise XaError(f"sample not found: {p}", code="sample.missing")
    result: dict = {
        "path": str(p),
        "sha256": sha256_file(p),
        "size": p.stat().st_size,
        "format": FORMAT_UNKNOWN,
        "arch": "unknown",
        "bits": None,
        "entry": None,
        "entry_rva": None,
        "image_base": None,
        "parse_ok": False,
        "parse_error": None,
        "is_dll": False,
        "sections": [],
        "imports": {"count": 0, "libraries": []},
        "export_count": 0,
        "has_tls": False,
        "tls_callbacks": 0,
        "has_resources": False,
        "overlay_size": 0,
        "entry_in_exec": False,
        "apk": None,
        "candidates": [],
        "recommended_route": FORMAT_UNKNOWN,
        "route_note": None,
        "yara": {"matches": [], "error": None},
    }

    fmt = sniff_format(p)
    result["format"] = fmt
    if fmt == FORMAT_PE:
        _parse_pe(p, result)
    elif fmt == FORMAT_ELF:
        _parse_elf(p, result)
    elif fmt == FORMAT_MACHO:
        _parse_macho(p, result)
    elif fmt == FORMAT_APK:
        result["parse_ok"] = _parse_apk(p, result)

    if result["format"] in (FORMAT_PE, FORMAT_ELF, FORMAT_MACHO) and result["parse_ok"]:
        text = string_sample if string_sample is not None else _string_text(p)
        result["candidates"] = detect_protectors(result, text)
        _merge_yara(result, p)
    elif result["format"] == FORMAT_APK:
        result["candidates"] = []

    result["recommended_route"], result["route_note"] = choose_route(result, result["candidates"])
    return result


def sniff_format(path: Path) -> str:
    try:
        with open(path, "rb") as fh:
            head = fh.read(0x400)
    except OSError:
        return FORMAT_UNKNOWN
    if head[:2] == b"MZ" and len(head) >= 0x40:
        offset = int.from_bytes(head[0x3C:0x40], "little")
        try:
            with open(path, "rb") as fh:
                fh.seek(offset)
                if fh.read(4) == b"PE\0\0":
                    return FORMAT_PE
        except OSError:
            return FORMAT_UNKNOWN
        return FORMAT_UNKNOWN
    if head[:4] == b"\x7fELF":
        return FORMAT_ELF
    if head[:4] == b"PK\x03\x04":
        return FORMAT_APK if _looks_like_apk(path) else FORMAT_UNKNOWN
    magic4 = head[:4]
    if magic4 in MACHO_MAGICS:
        if magic4 == b"\xca\xfe\xba\xbe":
            if len(head) >= 8:
                nfat = int.from_bytes(head[4:8], "big")
                if 1 <= nfat <= 16:
                    return FORMAT_MACHO
        else:
            return FORMAT_MACHO
    return FORMAT_UNKNOWN


def _looks_like_apk(path: Path) -> bool:
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
    except (zipfile.BadZipFile, OSError):
        return False
    if "AndroidManifest.xml" in names:
        return True
    return any(n.startswith("classes") and n.endswith(".dex") for n in names)


# -- PE / ELF ------------------------------------------------------------
_LIEF_READY = False


def _lief():
    """Import lief once and silence its parser warnings.

    Malformed samples are expected; we record our own ``parse_error`` instead
    of letting lief spray stdout/stderr.
    """
    global _LIEF_READY
    try:
        import lief
    except ImportError:
        return None
    if not _LIEF_READY:
        try:
            lief.logging.disable()
        except Exception:  # noqa: BLE001 - logging API differs across versions
            pass
        _LIEF_READY = True
    return lief


def _parse_pe(path: Path, result: dict) -> None:
    lief = _lief()
    if lief is None:
        result["parse_error"] = "lief is not installed"
        return
    try:
        binary = lief.parse(str(path))
    except Exception as exc:  # noqa: BLE001 - malformed samples are expected
        result["parse_error"] = f"{type(exc).__name__}: {exc}"
        return
    if binary is None or not hasattr(binary, "sections"):
        result["parse_error"] = "lief could not parse the PE"
        return

    machine = int(binary.header.machine)
    arch, bits = PE_MACHINES.get(machine, ("unknown", None))
    result.update(
        {
            "arch": arch,
            "bits": bits,
            "entry": f"0x{binary.entrypoint:016x}",
            "entry_rva": f"0x{(binary.entrypoint - binary.imagebase) & 0xFFFFFFFFFFFFFFFF:016x}",
            "image_base": f"0x{binary.imagebase:016x}",
            "parse_ok": True,
            "is_dll": bool(binary.header.characteristics & 0x2000),
        }
    )
    sections = []
    max_raw_end = 0
    for section in binary.sections:
        content = bytes(section.content)
        sections.append(
            {
                "name": section.name,
                "va": f"0x{section.virtual_address:08x}",
                "vsize": section.virtual_size,
                "raw_size": section.sizeof_raw_data,
                "raw_offset": section.offset,
                "entropy": round(float(section.entropy), 4),
                "exec": bool(section.characteristics & 0x20000000),
                "rwx": bool(section.characteristics & 0x20000000)
                and bool(section.characteristics & 0x80000000)
                and bool(section.characteristics & 0x40000000),
            }
        )
        max_raw_end = max(max_raw_end, section.offset + section.sizeof_raw_data)
        del content
    result["sections"] = sections
    result["overlay_size"] = max(0, result["size"] - max_raw_end)

    libraries = []
    imported = []
    imports_count = 0
    try:
        for entry in binary.imports:
            functions = len(entry.entries)
            imports_count += functions
            libraries.append({"name": entry.name, "count": functions})
            for symbol in entry.entries:
                imported.append(
                    {"module": entry.name, "name": symbol.name or f"#{symbol.ordinal}"}
                )
    except Exception as exc:  # noqa: BLE001 - broken import table is data
        result["parse_error"] = f"imports: {type(exc).__name__}: {exc}"
    result["imports"] = {"count": imports_count, "libraries": libraries, "entries": imported}
    try:
        result["export_count"] = len(binary.exported_functions)
    except Exception:  # noqa: BLE001
        result["export_count"] = 0
    try:
        result["has_tls"] = bool(binary.has_tls)
        if result["has_tls"]:
            result["tls_callbacks"] = len(binary.tls.callbacks)
    except Exception:  # noqa: BLE001
        result["has_tls"] = False
    try:
        result["has_resources"] = bool(binary.has_resources)
    except Exception:  # noqa: BLE001
        result["has_resources"] = False
    result["entry_in_exec"] = entry_in_executable(result)


def _parse_elf(path: Path, result: dict) -> None:
    lief = _lief()
    if lief is None:
        result["parse_error"] = "lief is not installed"
        return
    try:
        binary = lief.parse(str(path))
    except Exception as exc:  # noqa: BLE001
        result["parse_error"] = f"{type(exc).__name__}: {exc}"
        return
    if binary is None or not hasattr(binary, "sections"):
        result["parse_error"] = "lief could not parse the ELF"
        return

    machine = int(getattr(binary.header, "machine_type", -1))
    arch, bits = ELF_MACHINES.get(machine, ("unknown", None))
    result.update(
        {
            "arch": arch,
            "bits": bits,
            "entry": f"0x{binary.entrypoint:016x}",
            "entry_rva": f"0x{binary.entrypoint:016x}",
            "image_base": "0x0000000000000000",
            "parse_ok": True,
        }
    )
    sections = []
    for section in binary.sections:
        try:
            entropy = round(float(section.entropy), 4)
        except Exception:  # noqa: BLE001 - empty/broken sections have no content
            entropy = 0.0
        flags = int(getattr(section, "flags", 0) or 0)
        exec_flag = bool(flags & 0x4)  # SHF_EXECINSTR
        sections.append(
            {
                "name": section.name,
                "va": f"0x{section.virtual_address:08x}",
                "vsize": int(getattr(section, "size", 0)),
                "raw_size": int(getattr(section, "size", 0)),
                "raw_offset": int(getattr(section, "offset", 0)),
                "entropy": entropy,
                "exec": exec_flag,
                "rwx": exec_flag and bool(flags & 0x2),  # SHF_WRITE
            }
        )
    result["sections"] = sections
    libraries = []
    imports_count = 0
    try:
        for entry in binary.imported_symbols:
            imports_count += 1
            libraries.append({"name": "<elf>", "count": 0})
    except Exception:  # noqa: BLE001
        pass
    result["imports"] = {"count": imports_count, "libraries": []}
    result["entry_in_exec"] = entry_in_executable(result)


_MACHO_ARCH = {
    "X86_64": "x86-64",
    "X86": "x86",
    "ARM64": "aarch64",
    "ARM64E": "aarch64",
    "ARM": "arm",
}


def _parse_macho(path: Path, result: dict) -> None:
    lief = _lief()
    if lief is None:
        result["parse_error"] = "lief is not installed"
        return
    try:
        parsed = lief.MachO.parse(str(path))
    except Exception as exc:  # noqa: BLE001 - malformed samples are expected
        result["parse_error"] = f"{type(exc).__name__}: {exc}"
        return
    if parsed is None:
        result["parse_error"] = "lief could not parse the Mach-O"
        return
    binary = parsed
    try:
        size = int(getattr(parsed, "size", 0) or 0)
        if hasattr(parsed, "at") and size > 0:
            binary = parsed.at(0)
    except Exception:  # noqa: BLE001 - fall back to the parsed object
        binary = parsed
    if binary is None or not hasattr(binary, "header"):
        result["parse_error"] = "lief could not parse the Mach-O"
        return
    header = binary.header
    cpu = getattr(header, "cpu_type", None)
    cpu_name = getattr(cpu, "name", str(cpu).split(".")[-1])
    arch = _MACHO_ARCH.get(str(cpu_name).upper(), "unknown")
    bits = 64 if (arch in ("aarch64", "x86-64") or bool(getattr(header, "is_64bit", False))) else 32
    entry = None
    try:
        if bool(getattr(binary, "has_entrypoint", False)):
            entry = f"0x{int(binary.entrypoint):016x}"
    except Exception:  # noqa: BLE001 - entry is optional data
        entry = None
    image_base = None
    try:
        image_base = f"0x{int(binary.imagebase):016x}"
    except Exception:  # noqa: BLE001
        image_base = None
    result.update(
        {
            "arch": arch,
            "bits": bits,
            "entry": entry,
            "entry_rva": entry,
            "image_base": image_base,
            "parse_ok": True,
        }
    )
    sections = []
    try:
        raw_sections = list(binary.sections)
    except Exception:  # noqa: BLE001
        raw_sections = []
    for section in raw_sections:
        try:
            entropy = round(float(getattr(section, "entropy", 0.0) or 0.0), 4)
        except Exception:  # noqa: BLE001
            entropy = 0.0
        name = str(getattr(section, "name", ""))
        segment = str(getattr(section, "segment_name", ""))
        exec_flag = segment == "__TEXT" and name in ("__text", "__stubs", "__stub_helper")
        if not raw_sections:
            exec_flag = False
        sections.append(
            {
                "name": name,
                "va": f"0x{int(getattr(section, 'virtual_address', 0) or 0):08x}",
                "vsize": int(getattr(section, "size", 0) or 0),
                "raw_size": int(getattr(section, "size", 0) or 0),
                "raw_offset": int(getattr(section, "offset", 0) or 0),
                "entropy": entropy,
                "exec": bool(exec_flag),
                "rwx": False,
            }
        )
    result["sections"] = sections
    result["entry_in_exec"] = any(section["exec"] for section in sections)


def entry_in_executable(parsed: dict) -> bool:
    try:
        entry = int(str(parsed.get("entry_rva") or parsed.get("entry")), 16)
    except (TypeError, ValueError):
        return False
    for section in parsed.get("sections", []):
        if not section.get("exec"):
            continue
        start = int(str(section["va"]), 16)
        span = max(section.get("vsize") or 0, section.get("raw_size") or 0)
        if start <= entry < start + span:
            return True
    return False


def _parse_apk(path: Path, result: dict) -> bool:
    try:
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
    except (zipfile.BadZipFile, OSError) as exc:
        result["parse_error"] = f"{type(exc).__name__}: {exc}"
        return False
    dex, libs, assets = [], [], []
    abis = set()
    for info in infos:
        name = info.filename
        if name.startswith("classes") and name.endswith(".dex"):
            dex.append({"name": name, "size": info.file_size})
        elif name.startswith("lib/") and name.endswith(".so"):
            parts = name.split("/")
            if len(parts) >= 3:
                abis.add(parts[1])
            libs.append({"name": name, "size": info.file_size})
        elif name.startswith("assets/"):
            assets.append({"name": name, "size": info.file_size})
    result["apk"] = {
        "dex": dex,
        "libs": libs,
        "assets": assets,
        "assets_size": sum(a["size"] for a in assets),
        "abis": sorted(abis),
    }
    result["arch"] = _apk_arch(abis)
    result["bits"] = 64 if result["arch"] == "arm64" else (32 if result["arch"] == "arm" else None)
    return True


def _apk_arch(abis: set[str]) -> str:
    if "arm64-v8a" in abis:
        return "arm64"
    if "armeabi-v7a" in abis or "armeabi" in abis:
        return "arm"
    if "x86_64" in abis:
        return "x86-64"
    if "x86" in abis:
        return "x86"
    return "unknown"


# -- protection detection ------------------------------------------------
def _num(value: Any) -> int:
    """Parse ints the triage artifact mixes: plain ints and ``0x`` hex strings."""
    if isinstance(value, str):
        return int(value, 16 if value.lower().startswith("0x") else 10)
    return int(value or 0)


def _entry_in_section(parsed: dict, section: dict) -> bool:
    """True when the entry point falls inside ``section`` (``va`` is an RVA)."""
    if not parsed.get("entry"):
        return False
    rva = _num(parsed["entry"]) - _num(parsed.get("image_base"))
    start = _num(section.get("va"))
    size = max(_num(section.get("vsize")), _num(section.get("raw_size")))
    return start <= rva < start + size


def detect_protectors(parsed: dict, strings_text: list[str] | None = None) -> list[dict]:
    """Pure structural/protector heuristics over an already parsed sample."""
    names = [s.get("name", "") for s in parsed.get("sections", [])]
    lowered = [n.lower() for n in names]
    candidates: list[dict] = []

    def add(name: str, confidence: str, evidence: str) -> None:
        for existing in candidates:
            if existing["name"] == name:
                existing["evidence"].append(evidence)
                if confidence == "high":
                    existing["confidence"] = "high"
                return
        candidates.append({"name": name, "confidence": confidence, "evidence": [evidence]})

    for section in VMP_SECTIONS:
        if section in lowered:
            add("vmp", "high", f"section {section}")
    for section in THEMIDA_SECTIONS:
        if section in lowered:
            add("themida", "high", f"section {section}")
    if ".tvm0" in lowered:
        add("tvm", "high", "section .tvm0")
    for section in UPX_SECTIONS:
        if section in names:
            add("upx", "high", f"section {section}")

    text = " ".join(strings_text or []).lower()
    if text:
        # Strings alone only corroborate: our own unpacked tools embed
        # "Themida"/"WinLicense" literals, and routing those to an unpacker
        # would be wrong. A real sample also carries the section name.
        if "themida" in text:
            add("themida", "medium", "string Themida")
        if "winlicense" in text:
            add("themida", "medium", "string WinLicense")

    sections = parsed.get("sections", [])
    text_sections = [s for s in sections if s.get("name") == ".text"]
    if text_sections and not text_sections[0].get("raw_size"):
        # the plan's rule is about the entry leaving .text, not about losing executability:
        # packers keep an executable blob, so entry_in_exec stays true either way
        if parsed.get("entry") and not _entry_in_section(parsed, text_sections[0]):
            add("generic-packer", "high", ".text raw_size=0 and entry outside .text")

    imports = parsed.get("imports") or {}
    import_count = imports.get("count", 0)
    for section in sections:
        if not section.get("exec"):
            continue
        if float(section.get("entropy") or 0) > HIGH_ENTROPY and import_count < 10:
            add("unknown-packer", "medium", f"{section.get('name')} entropy {section.get('entropy')}")
            break
    for section in sections:
        if section.get("rwx"):
            add("rwx-section", "medium", f"section {section.get('name')} is RWX")
            break
    if import_count == 0:
        add("iat-obfuscation", "medium", "no imports")
    else:
        imported = {lib.get("name", "").lower() for lib in imports.get("libraries", [])}
        if imported and imported <= {name.lower() for name in THIN_IMPORTS}:
            add("iat-obfuscation", "medium", "imports limited to loader APIs")
    return candidates


def _merge_yara(result: dict, path: Path) -> None:
    """Scan the sample with rules/protectors.yara; failures are recorded, not fatal."""
    if not PROTECTOR_RULES.is_file():
        result["yara"]["error"] = f"rules missing: {PROTECTOR_RULES}"
        return
    compiled = yara_tool.compile_file(PROTECTOR_RULES)
    if not compiled["ok"]:
        result["yara"]["error"] = "; ".join(e["title"] for e in compiled["errors"]) or "compile failed"
        return
    scan = yara_tool.scan_file(compiled["rules"], path)
    if not scan["ok"]:
        result["yara"]["error"] = scan.get("error") or "scan failed"
        return
    result["yara"]["matches"] = scan["matches"]
    by_family = {}
    for match in scan["matches"]:
        family = (match.get("metadata") or {}).get("family")
        if family:
            by_family.setdefault(family, []).append(match["identifier"])
    existing = {c["name"]: c for c in result["candidates"]}
    for family, identifiers in by_family.items():
        evidence = f"yara {', '.join(sorted(identifiers))}"
        if family in existing:
            # structural evidence (section names) already decided confidence
            if evidence not in existing[family]["evidence"]:
                existing[family]["evidence"].append(evidence)
        else:
            # a byte-string hit alone is corroboration, not proof: never let it
            # outrank the section-based detectors
            result["candidates"].append(
                {"name": family, "confidence": "medium", "evidence": [evidence]}
            )


def choose_route(parsed: dict, candidates: list[dict]) -> tuple[str, str | None]:
    """Map format/arch/candidates onto the next stage family.

    ``candidates`` is passed explicitly: deriving it from ``parsed`` silently
    produced "native-x64" for structure-only callers (and tests).
    """
    fmt = parsed.get("format")
    if fmt == FORMAT_APK:
        return "apk", "APK: dex-only analysis; native .so handed off to a native toolchain"
    if fmt not in (FORMAT_PE, FORMAT_ELF, FORMAT_MACHO):
        return "unknown", "unrecognised container: strings/YARA only"

    high = {c["name"] for c in candidates if c.get("confidence") == "high"}
    protectors = high & {"vmp", "themida", "tvm"}
    if len(protectors) > 1:
        listing = ", ".join(sorted(protectors))
        return (
            "needs_human",
            f"multiple high-confidence protectors ({listing}); pick one with xa unpack --tool",
        )
    if "tvm" in protectors:
        return "tvm", None
    if "vmp" in protectors:
        return "vmp", None
    if "themida" in protectors:
        return "themida", None
    if "upx" in high:
        return "unsupported", "upx: no bundled unpacker; hand off or use an external UPX build"
    if "generic-packer" in high or any(c["name"] == "unknown-packer" for c in candidates):
        names = sorted(
            {c["name"] for c in candidates} & {"upx", "generic-packer", "unknown-packer"}
        )
        suspects = sorted(
            {
                c["name"]
                for c in candidates
                if c.get("confidence") == "medium"
                and c["name"] in {"vmp", "tvm", "themida"}
            }
        )
        hint = f"; suspect {', '.join(suspects)}" if suspects else ""
        return (
            "unsupported",
            f"{', '.join(names)}: layout is packed but no high-confidence protector{hint}; "
            "try `xa unpack --tool vmp` then `--tool themida` and keep whichever dump verifies",
        )
    if parsed.get("arch") == "x86-64":
        return "native-x64", None
    if parsed.get("arch") == "aarch64":
        return "native-arm64", None
    if parsed.get("format") in (FORMAT_PE, FORMAT_ELF) and parsed.get("arch") == "x86":
        return "native-x86", None
    return (
        "native-other",
        f"arch {parsed.get('arch')} is outside the bundled backend "
        "(mashbox-decomp x86-64/x86/aarch64 PE/ELF/Mach-O); "
        "hand off to an external native toolchain",
    )


def _string_text(path: Path) -> list[str]:
    """Small string sample used only for protector string matching."""
    try:
        result = strings_mod.extract(path, min_len=6, limit=MAX_STRINGS_FOR_DETECTION)
    except (OSError, ValueError):
        return []
    return [entry["text"] for entry in result["entries"]]


# -- workspace stage -----------------------------------------------------
def run(ws: Workspace, *, stage_id: str = STAGE_TRIAGE, artifact: str | None = None) -> dict:
    """Analyze the active sample, write the artifact and the stage record."""
    import time

    started = time.monotonic()
    sample = ws.active_sample_path()
    is_dump = stage_id == STAGE_TRIAGE_DUMP
    rel_artifact = artifact or (
        "artifacts/triage-dump.json" if is_dump else "artifacts/triage.json"
    )
    parsed = analyze(sample)
    write_json(ws.artifact_path(rel_artifact), parsed)

    gate_pass = bool(parsed["parse_ok"]) 
    if parsed["format"] == FORMAT_APK:
        gate_pass = parsed["parse_ok"]
    else:
        gate_pass = gate_pass and parsed["entry_in_exec"]
    result = "pass" if gate_pass else "fail"
    status = "ok" if parsed["format"] != FORMAT_UNKNOWN or parsed["parse_ok"] else "failed"

    candidates = ", ".join(f"{c['name']}({c['confidence']})" for c in parsed["candidates"]) or "none"
    summary = (
        f"{parsed['format']} {parsed['arch']}, {len(parsed['sections'])} sections, "
        f"{parsed['imports']['count']} imports; candidates: {candidates}; "
        f"route: {parsed['recommended_route']}"
    )
    record = {
        "id": stage_id,
        "status": status,
        "tool": "xenoanalyzer.triage",
        "tool_version": __version__,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "argv": ["triage", str(sample)],
        "exit_code": 0 if status == "ok" else 1,
        "summary": summary,
        "artifacts": [rel_artifact],
        "verification": {
            "gate": "triage.parse",
            "result": result,
            "detail": parsed["parse_error"] or f"entry in executable section: {parsed['entry_in_exec']}",
        },
        "error": None if status == "ok" else {"message": parsed["parse_error"] or "unrecognised sample"},
        "data": {
            "recommended_route": parsed["recommended_route"],
            "route_note": parsed["route_note"],
            "candidates": parsed["candidates"],
            "format": parsed["format"],
            "arch": parsed["arch"],
        },
    }
    if not is_dump:
        ws.update_sample_meta(format=parsed["format"], arch=parsed["arch"])
    ws.record_stage(record)
    return parsed


def facts_for(ws, sample: str | Path | None = None) -> dict:
    """Triage facts for the workspace's active sample.

    Reuses ``artifacts/triage.json`` / ``artifacts/triage-dump.json`` when their
    recorded hash matches the active sample, so callers do not rescan.
    """
    from pathlib import Path as _Path

    from .util import read_json

    target = _Path(sample) if sample is not None else ws.active_sample_path()
    sha = sha256_file(target)
    for rel in ("artifacts/triage-dump.json", "artifacts/triage.json"):
        path = ws.root / rel
        if path.is_file():
            try:
                data = read_json(path)
            except (OSError, ValueError):
                continue
            if data.get("sha256") == sha:
                return data
    return analyze(target)


def summary_text(parsed: dict) -> str:
    cands = ", ".join(f"{c['name']}({c['confidence']})" for c in parsed["candidates"]) or "none"
    lines = [
        f"format : {parsed['format']} ({parsed['arch']}, {parsed['bits']} bit)",
        f"sha256 : {parsed['sha256']}",
        f"size   : {parsed['size']}",
        f"entry  : {parsed['entry']} (in executable section: {parsed['entry_in_exec']})",
        f"sections: {len(parsed['sections'])}",
        f"imports: {parsed['imports']['count']}",
        f"candidates: {cands}",
        f"route  : {parsed['recommended_route']}",
    ]
    if parsed.get("route_note"):
        lines.append(f"note   : {parsed['route_note']}")
    if parsed["yara"].get("error"):
        lines.append(f"yara   : {parsed['yara']['error']}")
    return "\n".join(lines)
