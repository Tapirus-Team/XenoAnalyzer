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


__all__ = ["REPORT_REL", "build", "render", "verify_evidence"]
