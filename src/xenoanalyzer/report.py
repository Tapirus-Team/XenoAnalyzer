"""Markdown report with an evidence table derived from the manifest."""

from __future__ import annotations

import re
import time
from pathlib import Path

from . import __version__, decompile
from .errors import XaError
from .util import read_json
from .stages import (
    STAGE_APK_AUDIT,
    STAGE_CAPABILITIES,
    STAGE_EMU,
    STAGE_REPORT,
    STAGE_STRINGS,
    STAGE_TRIAGE,
    STAGE_TRIAGE_DUMP,
    STAGE_YARA_COMPILE,
    STAGE_YARA_SUGGEST,
    STAGE_YARA_VALIDATE,
    latest_stages,
)
from .util import now_iso, sha256_file, write_json_atomic
from .workspace import Workspace

REPORT_REL = "reports/report.md"
ATTEMPTED = ("ok", "partial")


def render(ws: Workspace, *, registry=None) -> str:
    """Render the report text from the manifest, artifacts and registry."""
    from .registry import Registry

    if registry is None:
        registry = Registry.load()
    stages = latest_stages(ws.manifest)
    sample = ws.manifest["sample"]
    active = ws.active_rel()
    lines: list[str] = []
    add = lines.append

    add(f"# XenoAnalyzer report: {sample['original_name']}")
    add("")
    add(f"- generated: {now_iso()}")
    add(f"- xenoanalyzer: {__version__}")
    add(f"- original: `{sample['original_path']}`")
    add(f"- workspace: `{ws.root}`")
    add(f"- original sha256: `{sample['sha256']}`")
    add(f"- active sample: `{active}`")
    if active != sample["workspace_path"]:
        active_path = ws.active_sample_path()
        add(f"- active sha256: `{sha256_file(active_path)}`")
    add(f"- format/arch: {sample.get('format') or '?'} / {sample.get('arch') or '?'}")
    add(f"- size: {sample.get('size')} bytes")
    add("")

    _summary(ws, stages, add, registry)
    sections = registry.report_sections()
    for index, section in enumerate(sections, 1):
        add(f"## {index}. {section.title}")
        add("")
        try:
            body = section.render(ws, stages, registry) or []
        except Exception as exc:  # noqa: BLE001 - a broken section must not kill the report
            body = [f"section render failed: {type(exc).__name__}: {exc}"]
        lines.extend(body)
        if lines and lines[-1] != "":
            add("")
    evidence_idx = len(sections) + 1
    add(f"## {evidence_idx}. Evidence")
    add("")
    _evidence_body(ws, stages, add)
    limits_idx = evidence_idx + 1
    add(f"## {limits_idx}. Limits")
    add("")
    _limits(add)
    add("")
    how_idx = limits_idx + 1
    _how_it_works(ws, add, registry, how_idx, len(sections), evidence_idx)
    add("")
    return "\n".join(lines)


def build(ws: Workspace, *, registry=None) -> dict:
    """Write ``reports/report.md`` and record the ``report`` stage."""
    started = time.monotonic()
    text = render(ws, registry=registry)
    target = ws.artifact_path(REPORT_REL)
    target.write_text(text, encoding="utf-8")
    ok, problems = verify_evidence(ws)
    ws.record_stage(
        {
            "id": STAGE_REPORT,
            "status": "ok" if ok else "failed",
            "tool": "xenoanalyzer.report",
            "tool_version": __version__,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": ["report", str(ws.root)],
            "exit_code": 0 if ok else 1,
            "summary": f"report written ({len(text)} bytes){'' if ok else '; evidence mismatch'}",
            "artifacts": [REPORT_REL],
            "verification": {
                "gate": "report.evidence",
                "result": "pass" if ok else "fail",
                "detail": "; ".join(problems) or "every referenced artifact matches its recorded hash",
            },
            "error": None if ok else {"message": "; ".join(problems), "code": "report.evidence"},
        }
    )
    return {
        "ok": ok,
        "path": REPORT_REL,
        "bytes": len(text),
        "problems": problems,
        "next": ws.manifest.get("next") or [],
    }


def _evidence_records(ws: Workspace) -> dict[str, tuple[str, dict, dict]]:
    """Artifact path -> (stage id, artifact, record) for the last record that wrote it.

    A rerun overwrites the path, and the report itself cannot vouch for itself, so
    both the newest writer and the report stage decide what counts as evidence.
    """
    latest: dict[str, tuple[str, dict, dict]] = {}
    for record in ws.manifest.get("stages") or []:
        if record.get("id") == STAGE_REPORT:
            continue
        for artifact in record.get("artifacts") or []:
            latest[artifact["path"]] = (record.get("id", "?"), artifact, record)
    return latest


def verify_evidence(ws: Workspace) -> tuple[bool, list[str]]:
    """Every artifact cited by the manifest must match the hash of its last writer.

    A rerun rewrites a path, so the last record that mentions it wins; the report's
    own output is excluded because it cannot vouch for itself.
    """
    problems: list[str] = []
    for path, (stage_id, artifact, _record) in _evidence_records(ws).items():
        target = ws.root / path
        if not target.is_file():
            problems.append(f"missing {path} (stage {stage_id})")
            continue
        actual = sha256_file(target)
        if actual != artifact.get("sha256"):
            problems.append(
                f"hash mismatch {path} (stage {stage_id}): {actual[:12]} != {artifact.get('sha256', '')[:12]}"
            )
    return not problems, problems


def _gate(record: dict | None) -> str:
    if record is None:
        return "NOT_RUN (not attempted)"
    result = (record.get("verification") or {}).get("result", "not_run")
    if result == "pass":
        return "verification: pass"
    if result == "fail":
        return "verification: FAIL"
    return f"verification: {result} (not a pass)"


SECTION_STRING = re.compile(
    r"^(?:\.(?:text|rdata|data|pdata|xdata|idata|edata|reloc|bss|tls)|UPX\d?|Rich)$", re.I
)
LETTER_RUN = re.compile(r"[A-Za-z_]{3,}")


def _same_address(left: object, right: object) -> bool:
    try:
        return int(str(left), 16) == int(str(right), 16)
    except (TypeError, ValueError):
        return False


def _json_artifact(ws: Workspace, rel: str) -> dict | None:
    path = ws.root / rel
    if not path.is_file():
        return None
    try:
        data = read_json(path)
    except (OSError, ValueError, XaError):
        return None
    return data if isinstance(data, dict) else None


def _usable_string(text: str) -> bool:
    """A string that could describe the sample rather than the PE header."""
    if len(text) < 4 or len(text) > 100:
        return False
    if SECTION_STRING.match(text) or "cannot be run in DOS mode" in text:
        return False
    if text.startswith("<?xml") or "xmlns=" in text:
        return False
    if not LETTER_RUN.search(text):
        return False
    if sum(1 for char in text if not char.isalnum() and char != "_") / len(text) > 0.5:
        return False
    return True


SURFACE_BUCKETS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("http client", re.compile(r"https?://|Content-Type|User-Agent|application/json|^WinHttp\w+$", re.I)),
    ("process memory", re.compile(
        r"^(?:OpenProcess|ReadProcessMemory|WriteProcessMemory|VirtualAlloc(?:Ex)?|"
        r"VirtualProtectEx|Nt(?:Read|Write|Allocate|Query)VirtualMemory|"
        r"Nt(?:Suspend|Resume)Process|EnumProcessModules|GetModuleInformation|"
        r"CreateToolhelp32Snapshot|Process32(?:First|Next)W?|GetModuleFileNameExW?)$"
    )),
    ("input hooks and windows", re.compile(
        r"^(?:SetWindowsHookEx[AW]?|GetAsyncKeyState|GetKeyboardState|GetKeyState|"
        r"GetForegroundWindow|EnumWindows|GetWindowThreadProcessId|GetWindowText[AW]?)$"
    )),
    ("certificates and hashing", re.compile(r"^(?:Crypt\w+|PFXImportCertStore|Cert\w+)$")),
    ("registry writes", re.compile(
        r"^Reg(?:CreateKeyEx[AW]?|SetValueEx[AW]?|QueryValueEx[AW]?|EnumValue[AW]?|"
        r"DeleteValue[AW]?|EnumKeyEx[AW]?|OpenKeyEx[AW]?|CloseKey)$"
    )),
    ("child processes", re.compile(
        r"^(?:ShellExecute(?:Ex)?[AW]?|CreateProcess[AW]?|WinExec)$"
    )),
    # a real endpoint carries a lowercase vowel run; /A3YAUAR and /Qppb3 do not
    ("endpoints", re.compile(r"^/(?=[^\s]*[a-z]*[aeiou][a-z]{2})[A-Za-z][\w./-]*$")),
    ("registry paths", re.compile(r"^(?:HKEY|Software\\|SOFTWARE\\)")),
    ("analysis tool names", re.compile(
        r"^(?:x64dbg|x32dbg|ollydbg|ida|windbg|cheatengine|wireshark|fiddler|charles|"
        r"burpsuite|httpdebugger|tcpview|procmon|procexp|processhacker|apimonitor|scylla)"
        r"[\w-]*\.exe$",
        re.I,
    )),
    ("executables", re.compile(r"\.exe$", re.I)),
    ("game / addon paths", re.compile(r"[\\/](?:Interface|AddOns|WTF|Textures|zip2\.0)\b", re.I)),
    ("config and data files", re.compile(r"\.(?:json|dat|lua|zip|ini|xml|tbl|toc)$", re.I)),
    ("keys and sessions", re.compile(r"cardkey|expiretime|activatetime|sessions", re.I)),
    # anything API-shaped that no named family claimed, so a name outside the curated
    # list still shows up instead of vanishing from the report
    ("other api-like names", re.compile(
        r"^(?=[A-Za-z0-9]{10,}$)(?=[^\s]*[a-z][A-Z])(?=[^\s]*[a-z]{3})[A-Z][A-Za-z0-9]*$"
    )),
)


def _bucket_for(text: str) -> str | None:
    for name, pattern in SURFACE_BUCKETS:
        if pattern.search(text):
            return name
    return None


def _string_signal(text: str) -> int:
    """How much a string says about the sample; ties broken by text order."""
    score = 3 if _bucket_for(text) else 0
    score += 2 if " " in text else 0
    score += 2 if re.search(r"\d+\.\d+", text) else 0
    return score


def _strings(ws: Workspace) -> list[str]:
    data = _json_artifact(ws, "artifacts/strings.json") or {}
    seen: list[str] = []
    for entry in data.get("entries") or []:
        text = str(entry.get("text") or "")
        if _usable_string(text) and text not in seen:
            seen.append(text)
    return seen


def _notable_strings(ws: Workspace, limit: int = 8) -> list[str]:
    """Strings that say something about the sample, ranked by how much."""
    ranked = sorted(_strings(ws), key=lambda text: (-_string_signal(text), text))
    strong = [text for text in ranked if _string_signal(text) > 0]
    return (strong or ranked)[:limit]


def _import_surface(ws: Workspace, per_module: int = 4) -> list[tuple[str, list[str], int]]:
    """Group the PE import table by module: what the binary is actually linked to.

    Every module is listed: cutting the tail by count would hide small modules such as
    WINHTTP.dll or CRYPT32.dll, which say more about the sample than a big GDI count.
    """
    facts = _json_artifact(ws, "artifacts/triage.json") or {}
    grouped: dict[str, list[str]] = {}
    for entry in (facts.get("imports") or {}).get("entries") or []:
        module = str(entry.get("module") or "")
        name = str(entry.get("name") or "")
        if module and name:
            grouped.setdefault(module, []).append(name)
    rows = sorted(grouped.items(), key=lambda item: (-len(item[1]), item[0]))
    return [(module, sorted(names)[:per_module], len(names)) for module, names in rows]


def _application_surface(ws: Workspace, per_bucket: int = 4) -> list[tuple[str, list[str], int]]:
    """Group usable strings into the capability buckets they name.

    The bucket names are a reading of the strings, not verified behaviour, so the
    caller renders them as string evidence.
    """
    grouped: dict[str, list[str]] = {name: [] for name, _ in SURFACE_BUCKETS}
    for text in _strings(ws):
        bucket = _bucket_for(text)
        if bucket:
            grouped[bucket].append(text)
    rows: list[tuple[str, list[str], int]] = []
    for name, _ in SURFACE_BUCKETS:
        items = grouped[name]
        if not items:
            continue
        # random packer tokens sort after names that read like words
        examples = sorted(items, key=lambda text: (_wordlike(text), text))[:per_bucket]
        rows.append((name, examples, len(items)))
    return rows


def _wordlike(text: str) -> int:
    """0 when the string carries lowercase letters, 1 for all-caps packer tokens."""
    return 0 if re.search(r"[a-z]", text) else 1


def _summary(ws: Workspace, stages: dict, add, registry=None) -> None:
    """Facts an analyst reads first; every line comes from an artifact."""
    add("## 0. Analysis summary")
    add("")
    sample = ws.manifest["sample"]
    add(f"- sample: `{sample['original_name']}`, {sample.get('size')} bytes, sha256 `{sample['sha256'][:16]}`")
    facts = _json_artifact(ws, "artifacts/triage.json") or {}
    if facts:
        imports = facts.get("imports") or {}
        add(
            f"- binary: {facts.get('format')} / {facts.get('arch')}, entry `{facts.get('entry') or '?'}` "
            f"(in an executable section: {facts.get('entry_in_exec')}), "
            f"{len(facts.get('sections') or [])} sections, {imports.get('count')} imports"
        )
        candidates = facts.get("candidates") or []
        detail = (
            "; ".join(
                f"{c.get('name')} ({c.get('confidence')}"
                + (f": {'; '.join(c.get('evidence') or [])}" if c.get("evidence") else "")
                + ")"
                for c in candidates
            )
            or "none"
        )
        add(f"- protector call: `{facts.get('recommended_route')}` — candidates: {detail}")
    inventory = _json_artifact(ws, decompile.INVENTORY_REL)
    if inventory:
        decompiled = inventory.get("decompiled") or []
        entry = inventory.get("entry")
        add(
            f"- code: {inventory.get('total')} function(s) from "
            f"{inventory.get('backend') or 'mashbox-decomp'}, {len(decompiled)} decompiled (§4)"
        )
        if decompiled:
            first = decompiled[0].get("address")
            oep = inventory.get("oep")
            if oep and _same_address(first, oep):
                note = (
                    f" (PE entry `{entry}` is the packer stub)"
                    if entry and not _same_address(oep, entry)
                    else ""
                )
                add(f"- decompiled order: OEP `{oep}` first{note}")
            elif entry and _same_address(first, entry):
                add(f"- decompiled order: PE entry `{entry}` first")
            else:
                add("- decompiled order: address order (no priority address starts a listed function)")
        names = [
            f"`{item.get('name') or item.get('address')}`"
            for item in (inventory.get("functions") or [])[:6]
        ]
        if names:
            add("- functions: " + ", ".join(names))
    noted = _notable_strings(ws)
    if noted:
        add("- notable strings: " + ", ".join(f"`{text}`" for text in noted))
    imports_surface = _import_surface(ws)
    if imports_surface:
        add("- imports by module (`artifacts/triage.json`: the PE import table)")
        for module, examples, total in imports_surface:
            more = f" (+{total - len(examples)} more)" if total > len(examples) else ""
            add(f"  - {module} ({total}): " + ", ".join(f"`{name}`" for name in examples) + more)
    surface = _application_surface(ws)
    if surface:
        add(
            "- string surface (supplement to the import table: strings from "
            "`artifacts/strings.json`, the bucket names are a reading of them, not "
            "verified behaviour)"
        )
        for name, examples, total in surface:
            more = f" (+{total - len(examples)} more)" if total > len(examples) else ""
            add(f"  - {name}: " + ", ".join(f"`{text}`" for text in examples) + more)
    draft = ws.root / "artifacts" / "yara" / "draft.yara"
    validation = _json_artifact(ws, "artifacts/yara/validation.json")
    if draft.is_file() or validation:
        rules = 0
        if draft.is_file():
            try:
                rules = sum(
                    1 for line in draft.read_text(encoding="utf-8").splitlines() if line.startswith("rule ")
                )
            except OSError:
                rules = 0
        hits = len((validation or {}).get("hits") or [])
        baseline = (validation or {}).get("baseline")
        note = f"{len(baseline)} baseline sample(s)" if baseline else "no baseline configured"
        add(f"- YARA: {rules} rule(s) drafted, {hits} hit the target, {note}")
    capabilities_record = stages.get(STAGE_CAPABILITIES)
    if capabilities_record is not None:
        data = capabilities_record.get("data") or {}
        if capabilities_record.get("status") == "ok":
            add(
                f"- capabilities: {data.get('capabilities', 0)} feature(s), "
                f"{data.get('attacks', 0)} ATT&CK, {data.get('mbc', 0)} MBC, "
                f"{data.get('security_checks', 0)} security check(s)"
            )
        else:
            add(f"- capabilities: {capabilities_record.get('status')} (not a pass)")
    audit_record = stages.get(STAGE_APK_AUDIT)
    if audit_record is not None:
        data = audit_record.get("data") or {}
        counts = data.get("summary_counts") or {}
        add(
            f"- APK audit: {audit_record.get('status')} via "
            f"{data.get('backend') or audit_record.get('backend') or '?'}; "
            f"findings {counts.get('findings', 0)} "
            f"({counts.get('high_or_critical', 0)} high/critical)"
        )
    reports_dir = ws.root / "reports"
    if reports_dir.is_dir():
        extra = sorted(p.name for p in reports_dir.glob("*.md") if p.name != "report.md")
        if extra:
            # These files are written by hand, not recorded by a stage, so the
            # evidence table cannot anchor them; say that instead of implying it.
            add(
                "- additional analysis (hand-written, not a stage artifact and not an E-xxx anchor): "
                + ", ".join(f"`reports/{name}`" for name in extra)
            )
    core_stages = {
        STAGE_TRIAGE,
        STAGE_TRIAGE_DUMP,
        STAGE_STRINGS,
        STAGE_YARA_SUGGEST,
        STAGE_YARA_COMPILE,
        STAGE_YARA_VALIDATE,
        STAGE_REPORT,
        STAGE_CAPABILITIES,
    }
    specs = registry.stages() if registry is not None else []
    missing = [
        spec.id
        for spec in specs
        if spec.id not in core_stages and stages.get(spec.id) is None
    ]
    if missing:
        add("- not attempted here: " + ", ".join(missing))
    add("")


SECURITY_IMPORT_BUCKETS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "network and HTTP",
        re.compile(
            r"(?i)^(?:WinHttp|WinInet|Internet|Http|WSA|socket|connect|send|recv|"
            r"bind|listen|accept|URLDownload|DnsQuery|getaddrinfo|GetAddrInfo|curl)"
        ),
    ),
    (
        "process and memory manipulation",
        re.compile(
            r"(?i)^(?:OpenProcess|ReadProcessMemory|WriteProcessMemory|VirtualAlloc|"
            r"VirtualProtect|VirtualFree|CreateRemoteThread|Nt(?:Read|Write|Allocate|"
            r"Protect|Query)VirtualMemory|Nt(?:Suspend|Resume)Process|"
            r"CreateToolhelp32Snapshot|Process32|Thread32|QueryFullProcessImageName|"
            r"OpenThread|OpenProcessToken|AdjustTokenPrivileges|LookupPrivilegeValue|"
            r"GetThreadContext|SetThreadContext|SuspendThread|ResumeThread|"
            r"QueueUserAPC|EnumProcessModules|GetModuleInformation)"
        ),
    ),
    (
        "dynamic code loading",
        re.compile(
            r"(?i)^(?:LoadLibrary|GetProcAddress|FreeLibrary|LdrLoadDll|"
            r"SetDllDirectory|AddDllDirectory|GetModuleHandle)"
        ),
    ),
    (
        "hooks and input capture",
        re.compile(
            r"(?i)^(?:SetWindowsHookEx|UnhookWindowsHookEx|CallNextHookEx|"
            r"GetAsyncKeyState|GetKeyState|GetKeyboardState|EnumWindows|"
            r"GetForegroundWindow|GetWindowThreadProcessId|GetWindowText|"
            r"FindWindow|WindowFromPoint)"
        ),
    ),
    (
        "cryptography and certificates",
        re.compile(
            r"(?i)^(?:Crypt|Cert|BCrypt|NCrypt|PFXImportCertStore|"
            r"CryptAcquire|CryptEncrypt|CryptDecrypt|CryptHash)"
        ),
    ),
    (
        "persistence, registry and filesystem",
        re.compile(
            r"(?i)^(?:Reg(?:Create|Set|Query|Enum|Delete|Open|Close)|"
            r"CreateFile|WriteFile|ReadFile|MoveFile|CopyFile|DeleteFile|"
            r"CreateDirectory|CreateService|StartService|OpenSCManager|"
            r"ChangeServiceConfig|CreateMutex|CreateNamedPipe)"
        ),
    ),
    (
        "process execution and shell",
        re.compile(
            r"(?i)^(?:CreateProcess|ShellExecute|WinExec|system|_popen|"
            r"cmd\.exe|powershell)"
        ),
    ),
    (
        "anti-analysis and timing",
        re.compile(
            r"(?i)^(?:IsDebuggerPresent|CheckRemoteDebuggerPresent|OutputDebugString|"
            r"NtQueryInformationProcess|QueryPerformanceCounter|GetTickCount|"
            r"GetSystemTimeAsFileTime|Sleep|NtSetInformationThread|NtQueryObject)"
        ),
    ),
)

STRING_INDICATOR_BUCKETS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("URLs", re.compile(r"https?://[^\s\"'<>]+", re.I)),
    ("IPv4 addresses", re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")),
    (
        "domain-like hosts",
        re.compile(
            r"\b(?:[A-Za-z0-9-]+\.)+(?:com|net|org|io|cn|ru|xyz|top|info|biz|"
            r"local|internal|dev|app|me|tv|co|jp|uk|de|kr)\b",
            re.I,
        ),
    ),
    ("Windows paths", re.compile(r"(?:[A-Za-z]:\\|\\\\)[^\s\"'<>]+")),
    (
        "registry paths",
        re.compile(
            r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|Software\\|SOFTWARE\\)[^\s\"'<>]*",
            re.I,
        ),
    ),
    (
        "PDB / debug symbols",
        re.compile(r"[A-Za-z]:\\[^\s\"'<>]+\.pdb\b|[^\s\"'<>\\]+\.pdb\b", re.I),
    ),
    (
        "debugger / analysis tool names",
        re.compile(
            r"\b(?:x64dbg|x32dbg|ollydbg|ida|windbg|cheatengine|wireshark|"
            r"fiddler|charles|processhacker|procmon|procexp|scylla|apimonitor)\b",
            re.I,
        ),
    ),
    (
        "anti-analysis / VM terms",
        re.compile(
            r"\b(?:virtualbox|vmware|vbox|qemu|sandbox|debugger|isdebugger|"
            r"wine_get_version|cpuid|rdtsc)\b",
            re.I,
        ),
    ),
    (
        "commands / shell execution",
        re.compile(
            r"\b(?:cmd\.exe|powershell(?:\.exe)?|schtasks|reg\s+add|"
            r"rundll32|regsvr32|wscript|cscript|mshta)\b",
            re.I,
        ),
    ),
    (
        "suspicious security keywords",
        re.compile(
            r"\b(?:inject|hook|keylog|password|credential|token|license|cardkey|"
            r"encrypt|decrypt|base64|payload|shellcode|persist|bypass|anticheat|"
            r"cheat|外挂|卡密|破解|注入|透视)\b",
            re.I,
        ),
    ),
    (
        "HTTP headers / user agents",
        re.compile(r"\b(?:User-Agent|Content-Type|Authorization|Cookie|Set-Cookie)\b", re.I),
    ),
)

BODY_API_RE = re.compile(
    r"\b(?:OpenProcess|ReadProcessMemory|WriteProcessMemory|VirtualProtectEx?|"
    r"VirtualAllocEx?|CreateRemoteThread|WinHttp\w+|Internet\w+|"
    r"SetWindowsHookEx\w*|GetAsyncKeyState|Crypt\w+|Reg\w+Value\w*|"
    r"CreateProcess\w*|ShellExecute\w*|LoadLibrary\w*|GetProcAddress|"
    r"CreateToolhelp32Snapshot|Process32\w+)\b"
)


def _md_cell(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def _import_entries(ws: Workspace) -> list[tuple[str, str]]:
    facts = _json_artifact(ws, "artifacts/triage.json") or {}
    entries = (facts.get("imports") or {}).get("entries") or []
    out: list[tuple[str, str]] = []
    for item in entries:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        if name:
            out.append((str(item.get("module") or ""), name))
    return out


def _security_import_surface(
    entries: list[tuple[str, str]],
) -> list[tuple[str, list[str]]]:
    grouped: dict[str, list[str]] = {name: [] for name, _ in SECURITY_IMPORT_BUCKETS}
    for module, name in entries:
        label = f"{module}!{name}" if module else name
        for bucket, pattern in SECURITY_IMPORT_BUCKETS:
            if pattern.search(name):
                if label not in grouped[bucket]:
                    grouped[bucket].append(label)
                break
    return [(name, sorted(items)) for name, items in grouped.items() if items]


def _string_indicator_surface(ws: Workspace) -> list[tuple[str, list[str]]]:
    texts = _strings(ws)
    rows: list[tuple[str, list[str]]] = []
    for name, pattern in STRING_INDICATOR_BUCKETS:
        found: list[str] = []
        for text in texts:
            for match in pattern.finditer(text):
                value = match.group(0).strip(" \t\r\n.,;:)]}'\"")
                if value and value not in found:
                    found.append(value)
        if found:
            rows.append((name, sorted(found)))
    return rows


def _notable_string_rows(ws: Workspace, limit: int = 12) -> list[dict]:
    data = _json_artifact(ws, "artifacts/strings.json") or {}
    rows = []
    for item in data.get("entries") or []:
        text = str(item.get("text") or "")
        if _usable_string(text):
            rows.append({**item, "text": text})
    rows.sort(key=lambda item: (-_string_signal(str(item["text"])), str(item["text"])))
    return rows[:limit]


def _capa_normalized(ws: Workspace) -> dict:
    from .tools import capa as capa_tool

    path = ws.root / capa_tool.ARTIFACT_REL
    if not path.is_file():
        return {}
    try:
        return capa_tool.parse_output(path)
    except XaError:
        return _json_artifact(ws, capa_tool.ARTIFACT_REL) or {}


def _named_rows(value: object, label_keys: tuple[str, ...] = ("technique", "id", "name", "rule", "check", "title")) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, dict):
                detail = "; ".join(f"{k}={v}" for k, v in item.items())
                rows.append((str(key), detail))
            elif isinstance(item, list):
                rows.append((str(key), ", ".join(str(part) for part in item)))
            else:
                rows.append((str(key), str(item)))
        return rows
    source = value if isinstance(value, list) else ([value] if value else [])
    for item in source:
        if isinstance(item, dict):
            label = next(
                (str(item[key]) for key in label_keys if item.get(key) not in (None, "")),
                str(next(iter(item.values()), "")),
            )
            detail = "; ".join(
                f"{k}={v}"
                for k, v in item.items()
                if k not in label_keys and not isinstance(v, (dict, list))
            )
            if not detail:
                detail = str(item.get("detail") or item.get("description") or "")
            rows.append((label, detail))
        else:
            rows.append((str(item), ""))
    return rows


def _count_rows(value: object) -> list[tuple[str, int]]:
    rows: list[tuple[str, int]] = []
    if isinstance(value, dict):
        for key, item in value.items():
            count = item if isinstance(item, int) else len(item) if isinstance(item, (list, dict)) else 0
            rows.append((str(key), int(count)))
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                name = str(item.get("namespace") or item.get("name") or "")
                count = item.get("count") or item.get("capabilities") or 0
                rows.append((name, int(count) if isinstance(count, int) else 0))
            else:
                rows.append((str(item), 1))
    rows.sort(key=lambda row: (-row[1], row[0]))
    return rows


def _body_hits(text: str, api_names: list[str]) -> list[str]:
    hits: set[str] = set()
    for api in api_names:
        if re.search(rf"(?<![A-Za-z0-9_]){re.escape(api)}(?![A-Za-z0-9_])", text):
            hits.add(api)
    hits.update(match.group(0) for match in BODY_API_RE.finditer(text))
    return sorted(hits)


def _check_status(item: object) -> str:
    if not isinstance(item, dict):
        return ""
    if item.get("status") is not None:
        return str(item["status"])
    if item.get("passed") is True:
        return "Pass"
    if item.get("passed") is False:
        return "Fail"
    return ""


def render_security_assessment(ws: Workspace, stages: dict, registry) -> list[str]:
    """Synthesize reverse-engineering and security-relevant facts from artifacts."""
    lines: list[str] = []
    add = lines.append
    add(
        "OBSERVED = directly present in an artifact; DERIVED = a static inference from "
        "observed data. Static indicators do not prove runtime behavior."
    )
    add("")

    facts = _json_artifact(ws, "artifacts/triage.json") or {}
    entries = _import_entries(ws)
    import_surface = _security_import_surface(entries)
    string_surface = _string_indicator_surface(ws)
    capa = _capa_normalized(ws)
    inventory = _json_artifact(ws, decompile.INVENTORY_REL) or {}
    bodies = inventory.get("decompiled") or []
    functions = inventory.get("functions") or []
    api_names = sorted({name for _module, name in entries if not name.startswith("#")})
    emu_record = stages.get(STAGE_EMU)

    add("### Assessment summary")
    add("")
    add(f"- format / arch: {facts.get('format') or '?'} / {facts.get('arch') or '?'}")
    route = facts.get("recommended_route")
    candidates = facts.get("candidates") or []
    candidate_text = (
        "; ".join(
            f"{item.get('name')} ({item.get('confidence')})"
            for item in candidates
            if isinstance(item, dict)
        )
        or "none"
    )
    add(f"- protection route: `{route}`; candidates: {candidate_text}")
    signals: list[str] = []
    for section in facts.get("sections") or []:
        name = section.get("name") or "?"
        if float(section.get("entropy") or 0) > 7.2 and int(section.get("raw_size") or 0) > 0:
            signals.append(f"high entropy {name} ({section.get('entropy')})")
        if section.get("rwx"):
            signals.append(f"RWX {name}")
    if facts.get("overlay_size"):
        signals.append(f"overlay {facts['overlay_size']} bytes")
    if (facts.get("imports") or {}).get("count") == 0:
        signals.append("empty parsed import table")
    if facts.get("entry_in_exec") is False:
        signals.append("entry outside executable sections")
    if facts.get("tls_callbacks"):
        signals.append(f"{facts['tls_callbacks']} TLS callback(s)")
    add("- binary indicators: " + ("; ".join(signals) or "none observed"))
    add(
        "- security-relevant import families: "
        + (", ".join(name for name, _items in import_surface) or "none matched")
    )
    add(
        "- string-derived indicator families: "
        + (", ".join(name for name, _items in string_surface) or "none matched")
    )
    add(
        f"- reverse-engineering coverage: {len(functions)} function(s) inventoried, "
        f"{len(bodies)} decompiled body/bodies"
    )
    add(
        f"- emulation: {emu_record.get('status') if emu_record else 'NOT_RUN'}"
        + (f" ({_gate(emu_record)})" if emu_record else "")
    )
    add("- static indicators are leads, not a behavioral verdict; confirm against the decompiled bodies, emulation, and runtime evidence.")
    add("")

    add("### Binary layout and attack surface")
    add("")
    if not facts:
        add("NOT_RUN (no triage artifact)")
    else:
        imports_data = facts.get("imports") or {}
        add(f"- entry `{facts.get('entry')}` (in executable section: {facts.get('entry_in_exec')}); image base `{facts.get('image_base')}`")
        add(
            f"- imports: {imports_data.get('count', 0)} across {len(imports_data.get('libraries') or [])} module(s); "
            f"exports: {facts.get('export_count', 0)}; TLS: {facts.get('has_tls')} "
            f"({facts.get('tls_callbacks', 0)} callback(s)); resources: {facts.get('has_resources')}; "
            f"overlay: {facts.get('overlay_size', 0)} bytes; DLL: {facts.get('is_dll')}"
        )
        if facts.get("parse_error"):
            add(f"- parse note: {facts['parse_error']}")
        sections = facts.get("sections") or []
        if sections:
            add("")
            add("| section | VA | virtual size | raw size | entropy | flags |")
            add("| --- | --- | ---: | ---: | ---: | --- |")
            for section in sections:
                flags = []
                if section.get("exec"):
                    flags.append("exec")
                if section.get("rwx"):
                    flags.append("RWX")
                if float(section.get("entropy") or 0) > 7.2 and int(section.get("raw_size") or 0) > 0:
                    flags.append("high-entropy")
                add(
                    f"| {_md_cell(section.get('name') or '?')} | `{section.get('va')}` | "
                    f"{section.get('vsize', 0)} | {section.get('raw_size', 0)} | "
                    f"{section.get('entropy', 0)} | {', '.join(flags) or '—'} |"
                )
        apk = facts.get("apk")
        if isinstance(apk, dict):
            add("")
            add(
                f"- APK container: {len(apk.get('dex') or [])} DEX file(s), "
                f"{len(apk.get('libs') or [])} native lib(s) ({', '.join(apk.get('abis') or []) or 'no ABI'}), "
                f"{len(apk.get('assets') or [])} asset(s), assets size {apk.get('assets_size', 0)} bytes"
            )
    add("")

    add("### Security-relevant import surface")
    add("")
    if not facts:
        add("NOT_RUN (no triage artifact)")
    elif not entries:
        count = (facts.get("imports") or {}).get("count")
        add(
            f"- OBSERVED: parsed import table has {count if count is not None else 0} entry/entries; "
            "no API-level import indicators could be classified."
        )
        add(
            "- DERIVED: an empty or thin import table can indicate packing, IAT obfuscation, "
            "or runtime API resolution (for example LoadLibrary/GetProcAddress); confirm with "
            "unpacking, decompilation, or emulation before concluding."
        )
    else:
        libraries = (facts.get("imports") or {}).get("libraries") or []
        if libraries:
            add(
                "- modules: "
                + ", ".join(
                    f"{item.get('name')} ({item.get('count')})"
                    for item in libraries
                    if isinstance(item, dict)
                )
            )
        if import_surface:
            add("")
            add("| security area | count | example imported APIs |")
            add("| --- | ---: | --- |")
            for name, items in import_surface:
                shown = ", ".join(f"`{_md_cell(item)}`" for item in items[:12])
                if len(items) > 12:
                    shown += f" (+{len(items) - 12} more)"
                add(f"| {name} | {len(items)} | {shown} |")
        else:
            add("- no imported API matched the curated security buckets (this is not proof of benign behavior).")
        classified = sum(len(items) for _name, items in import_surface)
        if len(entries) > classified:
            add(
                f"- other imported APIs: {len(entries) - classified} (see imports by module in the summary); "
                "module-level overview does not prove which APIs are called."
            )
    add("")

    add("### String-derived indicators")
    add("")
    strings_data = _json_artifact(ws, "artifacts/strings.json")
    if strings_data is None:
        add("NOT_RUN (no strings artifact)")
    else:
        add(
            f"- extracted: {strings_data.get('total', 0)} unique string(s) "
            f"(ASCII {strings_data.get('ascii', 0)}, UTF-16 {strings_data.get('utf16', 0)}); "
            f"truncated={strings_data.get('truncated')}, dropped={strings_data.get('dropped', 0)}"
        )
        if string_surface:
            add("")
            add("| indicator family | count | examples |")
            add("| --- | ---: | --- |")
            for name, items in string_surface:
                shown = ", ".join(f"`{_md_cell(item)}`" for item in items[:10])
                if len(items) > 10:
                    shown += f" (+{len(items) - 10} more)"
                add(f"| {name} | {len(items)} | {shown} |")
        else:
            add(
                "- no URL, address, registry, path, command, tool, or anti-analysis indicator matched "
                "the extracted strings; strings extraction may be bounded."
            )
        notable = _notable_string_rows(ws)
        if notable:
            add("")
            add("#### Top strings by signal")
            add("")
            add("| offset | encoding | occurrences | string |")
            add("| ---: | --- | ---: | --- |")
            for item in notable:
                add(
                    f"| {item.get('offset', '?')} | {_md_cell(item.get('encoding') or '?')} | "
                    f"{item.get('occurrences', 1)} | `{_md_cell(item['text'])}` |"
                )
        add("")
        add("- string indicators show literals present in the file; they do not prove the code uses them.")
    add("")

    add("### Capabilities, ATT&CK and mitigations")
    add("")
    capa_record = stages.get(STAGE_CAPABILITIES)
    if capa_record is None:
        add("NOT_RUN (capabilities stage not attempted)")
    elif capa_record.get("status") != "ok":
        data = capa_record.get("data") or {}
        add(f"- status: {capa_record.get('status')} ({_gate(capa_record)})")
        add(f"- {capa_record.get('summary')}")
        if data.get("failure_kind"):
            add(f"- failure_kind: {data['failure_kind']}")
        if data.get("next_hint"):
            add(f"- next_hint: {data['next_hint']}")
    else:
        add(
            f"- capa: {capa.get('features_count', 0)} feature(s), "
            f"{len(capa.get('attacks') or [])} ATT&CK mapping(s), "
            f"{len(capa.get('mbc') or [])} MBC mapping(s), "
            f"{len(capa.get('security_checks') or [])} security check(s)"
        )
        pdb = capa.get("pdb")
        if isinstance(pdb, dict) and any(pdb.values()):
            add(
                f"- PDB: `{pdb.get('filename')}` guid `{pdb.get('guid')}` age {pdb.get('age')}"
            )
        tags = capa.get("tags") or []
        if tags:
            add("- tags: " + ", ".join(str(tag) for tag in tags[:20]))
        attacks = _named_rows(capa.get("attacks") or [])
        if attacks:
            add("")
            add("| ATT&CK | detail |")
            add("| --- | --- |")
            for name, detail in attacks[:20]:
                add(f"| {_md_cell(name)} | {_md_cell(detail)} |")
        mbc = _named_rows(capa.get("mbc") or [])
        if mbc:
            add("")
            add("- MBC: " + "; ".join(name + (f" ({detail})" if detail else "") for name, detail in mbc[:20]))
        namespaces = _count_rows(capa.get("capability_namespaces") or [])
        if namespaces:
            add("")
            add("| capability namespace | count |")
            add("| --- | ---: |")
            for name, count in namespaces[:15]:
                add(f"| {_md_cell(name)} | {count} |")
        checks_raw = capa.get("security_checks") or []
        if checks_raw:
            checks = [(str(item.get("name") if isinstance(item, dict) else item), _check_status(item)) for item in checks_raw]
            pass_count = sum(1 for _name, status in checks if status.lower() in ("pass", "passed", "true"))
            fail_count = sum(1 for _name, status in checks if status.lower() in ("fail", "failed", "false"))
            add("")
            add(f"- mitigation checks: {len(checks)} reported ({pass_count} pass, {fail_count} fail)")
            non_pass = [(name, status or "unknown") for name, status in checks if status.lower() not in ("pass", "passed", "true")]
            if non_pass:
                add("")
                add("| mitigation check | status |")
                add("| --- | --- |")
                for name, status in non_pass:
                    add(f"| {_md_cell(name)} | {_md_cell(status)} |")
            else:
                add("- all reported mitigation checks are marked Pass")
        else:
            add("- no mitigation checks were reported")
        add("")
        add("- capa features/ATT&CK/MBC names are static pattern matches, not proof that a behavior executes.")
    add("")

    add("### Reverse engineering coverage")
    add("")
    if not inventory:
        add("NOT_RUN (no decompile inventory artifact)")
    else:
        decompiled_by_addr = {
            str(item.get("address")): item for item in bodies if isinstance(item, dict)
        }
        add(
            f"- inventory: {inventory.get('total', len(functions))} function(s); "
            f"{len(bodies)} decompiled body/bodies; "
            f"{len(inventory.get('unresolved') or [])} unresolved call target(s); "
            f"{len(inventory.get('thunks') or [])} skipped thunk(s)"
        )
        add(
            f"- entry `{inventory.get('entry')}`; OEP `{inventory.get('oep')}`; "
            f"priorities: {', '.join(inventory.get('priorities') or []) or 'none'}"
        )
        truncated = sum(1 for item in bodies if isinstance(item, dict) and item.get("truncated"))
        states: dict[str, int] = {}
        for item in bodies:
            if isinstance(item, dict):
                state = str(item.get("state") or "unknown")
                states[state] = states.get(state, 0) + 1
        add(
            "- body states: "
            + (", ".join(f"{key}={value}" for key, value in sorted(states.items())) or "none")
            + f"; truncated={truncated}"
        )
        if functions:
            add("")
            add("| function | address | size | body | state | matched APIs / indicators |")
            add("| --- | --- | ---: | --- | --- | --- |")
            for item in functions[:60]:
                if not isinstance(item, dict):
                    continue
                address = str(item.get("address") or "")
                body = decompiled_by_addr.get(address)
                hits = _body_hits(str((body or {}).get("text") or ""), api_names)
                add(
                    f"| {_md_cell(item.get('name') or '—')} | `{address}` | {item.get('size') or '—'} | "
                    f"{'yes' if body else 'no'} | {(body or {}).get('state') or '—'} | "
                    f"{', '.join(f'`{h}`' for h in hits) or '—'} |"
                )
            if len(functions) > 60:
                add(f"- table shows the first 60 of {len(functions)} function(s).")
        if bodies:
            ranked = []
            for item in bodies:
                if not isinstance(item, dict):
                    continue
                hits = _body_hits(str(item.get("text") or ""), api_names)
                if hits:
                    ranked.append((len(hits), str(item.get("address") or ""), item, hits))
            ranked.sort(key=lambda row: (-row[0], row[1]))
            if ranked:
                add("")
                add("#### Functions with matched security-relevant APIs")
                add("")
                add("| function | address | matched APIs / indicators |")
                add("| --- | --- | --- |")
                for _count, address, item, hits in ranked[:20]:
                    add(
                        f"| {_md_cell(item.get('name') or '—')} | `{address}` | "
                        f"{', '.join(f'`{h}`' for h in hits)} |"
                    )
            else:
                add("- no imported API name or known security-sensitive API identifier appears in the decompiled bodies.")
        add("")
        add("- coverage is per decompiled function; there is no whole-program decompilation claim.")
    add("")

    add("### Emulation and dynamic observations")
    add("")
    if emu_record is None:
        add("NOT_RUN (emulation stage not attempted)")
    else:
        data = emu_record.get("data") or {}
        add(f"- status: {emu_record.get('status')} ({_gate(emu_record)})")
        add(f"- summary: {emu_record.get('summary')}")
        run_id = data.get("run_id")
        artifact = _json_artifact(ws, f"artifacts/emu/{run_id}/result.json") if run_id else None
        payload = (artifact or {}).get("result") if isinstance(artifact, dict) else None
        payload = payload if isinstance(payload, dict) else {}
        if payload:
            add(
                f"- run `{run_id}`: engine={payload.get('engine') or data.get('engine') or '?'}, "
                f"stop_reason={payload.get('stop_reason') or data.get('stop_reason')}, "
                f"steps={payload.get('steps')}, return={payload.get('return_value')}, "
                f"trace_entries={payload.get('trace_entries')}, "
                f"reads={payload.get('read_entries')}, writes={payload.get('writes')}, "
                f"imports_emulated={payload.get('imports_emulated')}, "
                f"non_deterministic={payload.get('non_deterministic')}"
            )
        inferred = data.get("inferred_imports") or payload.get("inferred_imports") or []
        if inferred:
            add(f"- inferred import signatures: {len(inferred)} (see emulation artifacts)")
        diagnosis = data.get("diagnosis")
        if isinstance(diagnosis, dict):
            add(f"- diagnosis: {diagnosis.get('failure_kind')} — {diagnosis.get('next_hint')}")
        add("- emulation is bounded and non-OS; synthetic WinAPI stubs do not prove native behavior.")
    add("")

    add("### Detection content and YARA")
    add("")
    validation = _json_artifact(ws, "artifacts/yara/validation.json")
    features = _json_artifact(ws, "artifacts/yara/features.json")
    if stages.get(STAGE_YARA_SUGGEST) is None and validation is None:
        add("NOT_RUN (no YARA stages)")
    else:
        for stage_id, label in (
            (STAGE_YARA_SUGGEST, "suggest"),
            (STAGE_YARA_COMPILE, "compile"),
            (STAGE_YARA_VALIDATE, "validate"),
        ):
            record = stages.get(stage_id)
            add(f"- {label}: {record.get('status') + ' (' + _gate(record) + ')' if record else 'NOT_RUN (not attempted)'}")
        if validation:
            hits = validation.get("hits") or []
            false_positives = validation.get("false_positives") or []
            baseline = validation.get("baseline") or []
            add(
                f"- validation: {'ok' if validation.get('ok') else 'FAIL'} — {validation.get('detail') or 'no detail'}; "
                f"target hits={len(hits)}, false positives={len(false_positives)}, baseline={len(baseline)}"
            )
            for hit in hits[:20]:
                if not isinstance(hit, dict):
                    continue
                patterns = hit.get("patterns") or []
                pattern_text = ", ".join(
                    f"{item.get('identifier')}@{item.get('offset')}"
                    for item in patterns
                    if isinstance(item, dict)
                )
                add(f"  - hit `{hit.get('identifier')}`" + (f": {pattern_text}" if pattern_text else ""))
        if features:
            candidates = features.get("candidates") or []
            rejected = features.get("rejected") or []
            add(f"- feature candidates: {len(candidates)} accepted, {len(rejected)} rejected")
            for item in candidates[:20]:
                if isinstance(item, dict):
                    text = str(item.get("text") or "")
                    if len(text) > 100:
                        text = text[:97] + "..."
                    add(
                        f"  - `{item.get('name') or '?'}` ({item.get('kind')}, score {item.get('score', '?')}): "
                        f"`{_md_cell(text)}`"
                    )
        add("- YARA rules are detection artifacts; validate against benign baseline samples before deployment.")
    add("")

    add("### Recommended next steps")
    add("")
    next_actions = ws.manifest.get("next") or []
    if next_actions:
        for action in next_actions[:15]:
            add(
                f"- `{action.get('stage')}` ({action.get('tool') or '?'}): "
                f"{action.get('reason') or 'recommended by route'}"
            )
    else:
        add("- no required stage is currently recommended; review the limits and NOT_RUN entries above.")
    add(
        "- confirm string/import leads against decompiled bodies, emulation, or runtime observations; "
        "record anything not executed as NOT_RUN."
    )
    add("")
    return lines


def _how_it_works(
    ws: Workspace,
    add,
    registry,
    how_idx: int,
    section_count: int,
    evidence_idx: int,
) -> None:
    """Explain the tool flow itself: manifest, gates, adapters, evidence."""
    add(f"## {how_idx}. How this analysis is produced")
    add("")
    add("This section documents the tool flow, not the sample: every other section is a projection of it.")
    add("")
    add(f"### {how_idx}.1 The manifest is the single source of truth")
    add("")
    add(
        f"- `manifest.json` (schema {ws.manifest.get('schema', 1)}) holds the sample hashes, the active sample, "
        "an append-only `stages[]`, `plugins[]`, `harness{}` and `next[]` recommendations. Later sections read "
        "records, never memory."
    )
    add(
        "- A stage record is `{id, status, tool, tool_version, started_at, duration_ms, argv, exit_code, "
        "summary, artifacts[], verification{gate, result, detail}, error}`; `status` is one of "
        "ok/partial/failed/skipped/not_run and `verification.result` one of pass/fail/not_run, so a refusal "
        "cannot be recorded as a success."
    )
    add(
        "- Artifacts are hashed when the stage is recorded (`{path, sha256, size}`). A rerun that overwrites a "
        "path therefore invalidates the old citation instead of silently inheriting it."
    )
    plugins = ", ".join(f"{plugin.name} {plugin.version}" for plugin in registry.plugins()) or "none"
    tool_names = ", ".join(tool.name for tool in registry.tools()) or "none"
    add(f"- loaded plugins: {plugins}; registered tools: {tool_names}.")
    add("")
    add(f"### {how_idx}.2 Gates turn refusals into recorded NOT_RUN")
    add("")
    add(
        "- Adapters raise `GateError` when a precondition is missing: sample hash changed (`sample.hash`), "
        "wrong architecture (`native.*`), tool absent (`tool.missing`), host execution not authorised "
        "(`devirt.host_exec_denied`), no `.tvm0` (`devirt.no_tvm0`)."
    )
    add(
        "- `WorkflowRuntime` catches it and records the stage as `not_run` with `verification.result=not_run`. "
        "Optional injected stages (`optional_in_chain`) advance past a refusal; explicit profiles skip them "
        "and keep going; `auto` stops at required refusals. `_gate()` renders every non-pass as "
        "`not a pass`, which is what the tables above show."
    )
    add(
        "- `pipeline.run` drives `HarnessSession` with `DeterministicDriver`: either it walks the `next[]` "
        "recommendations (profile `auto`, at most 40 steps) or a registered per-profile plan, stopping at the "
        "first failed stage."
    )
    add("")
    add(f"### {how_idx}.3 Tool adapters")
    add("")
    add(
        "- `config.Settings.resolve_tool` resolves each binary: env override, then `config/xenoanalyzer.toml`, "
        "then `[tools.<name>]`, then `bin/`, then the 3rdparty build output; the first existing path wins and "
        "there is no PATH fallback. `toolchain.py` probes the registry's ToolSpecs and validates `path()`, and "
        "`xa doctor` is that same registry, not a second implementation."
    )
    add(
        "- `src/xenoanalyzer/tools/*` are the subprocess adapters: `mashbox.py` (long-lived serve session, one "
        "JSON request per line, multi-arch ops), `vmpunpack.py`, `unthemidator.py`, `tvm.py` with "
        "`tvm_bridge.py` (run inside the TVM virtualenv), `rustasc.py`, `capa.py`, `apkaudit.py`, `yara_tool.py`."
    )
    add(
        "- `util.run_process` uses argv arrays (never a shell), turns spawn failure and timeout into "
        "`ToolError`, and treats a non-zero exit as an error only when the caller asks (`check=True`): "
        "`xa-emu` reports a controlled stop in JSON while still exiting 3."
    )
    add(
        "- `emulate.py` dispatches through registered `emulate` backends between the Rust `xa-emu` binary and "
        "the in-process `unicorn` backend (PE32 and unsupported-instruction fallback); "
        "`strings.py`/`triage.py`/`yara_rules.py` are native Python. Nothing re-implements "
        "a 3rdparty tool in Python except the emulation fallback."
    )
    add("")
    add(f"### {how_idx}.4 Data flow and evidence")
    add("")
    add(
        "- `init -> triage -> route/profile -> plan stages -> report`. Each stage reads upstream artifacts and "
        "writes its own; the report reads only the manifest and the paths it names."
    )
    add(
        f"- Sections 1-{section_count} are projections of stage records; section {evidence_idx} assigns "
        "`E-001...` to the newest writer of each artifact path and prints its hash prefix and gate."
    )
    add(
        "- `verify_evidence` re-hashes every cited artifact before the `report` stage is recorded; a mismatch "
        "fails that stage with `code=report.evidence`, so a report cannot outlive its evidence."
    )
    add("")


def _evidence_body(ws: Workspace, stages: dict, add) -> None:
    rows: list[tuple[str, str, dict, dict]] = [
        (stage_id, path, artifact, record)
        for path, (stage_id, artifact, record) in _evidence_records(ws).items()
    ]
    rows.sort(key=lambda row: (row[0], row[1]))
    if not rows:
        add("No artifacts recorded.")
        add("")
        return
    add("| id | stage | artifact | sha256 | size | gate |")
    add("| --- | --- | --- | --- | --- | --- |")
    for index, (stage_id, path, artifact, record) in enumerate(rows, 1):
        add(
            f"| E-{index:03d} | {stage_id} | `{path}` | `{artifact.get('sha256', '')[:16]}...` | "
            f"{artifact.get('size', 0)} | {_gate(record)} |"
        )
    add("")
    add("Stage argv is recorded in `manifest.json`; the hash above is the evidence anchor.")
    add("")


def _limits(add) -> None:
    add("- Static analysis cannot prove runtime behaviour; emulation is bounded and non-OS.")
    add(
        "- mashbox-decomp covers x86-64/x86/aarch64 PE/ELF and x86-64/aarch64 Mach-O; "
        "other architectures hand off to an external toolchain."
    )
    add("- vmp-unpack and unthemidator unpack and restore imports; neither devirtualizes.")
    add("- TVM listings are only meaningful when `truncated` is false; verify runs patched images on the host.")
    add("- Missing samples or tools are reported as NOT_RUN, never as a pass.")


__all__ = [
    "REPORT_REL",
    "build",
    "render",
    "render_security_assessment",
    "verify_evidence",
]
