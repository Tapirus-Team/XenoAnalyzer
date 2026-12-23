"""Native decompilation flow: mashbox-decomp session pages and annotations."""

from __future__ import annotations

from .. import decompile, triage
from ..errors import ToolError, XaError
from ..registry import (
    QueryDomainSpec,
    ReportSectionSpec,
    SkillRefSpec,
    StageSpec,
    ToolflowPlugin,
)
from ..stages import STAGE_FD_ANNOTATE, STAGE_FD_OPEN
from ..tools.mashbox import MASHBOX_OPS, MashboxError
from . import skill_path

DECOMPILE_OPS = tuple(dict.fromkeys([*MASHBOX_OPS.keys(), "open", "annotate"]))


def _capstone_for(arch: str | None, bits: int | None):
    try:
        import capstone
    except ImportError:
        return None
    if arch in ("x86-64", "x86"):
        mode = capstone.CS_MODE_64 if arch == "x86-64" or bits == 64 else capstone.CS_MODE_32
        return capstone.Cs(capstone.CS_ARCH_X86, mode)
    if arch in ("aarch64", "arm64"):
        return capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    if arch == "arm":
        return capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    return None


def _raw_disasm(ws, session, payload: dict) -> dict | None:
    try:
        addr = int(str(payload.get("address")), 0)
        offset = int(payload.get("offset") or 0)
        length = int(payload.get("max_bytes") or 60000)
    except (TypeError, ValueError):
        return None
    addr += offset
    length = max(1, min(length, 65536))
    try:
        mem = session.request("read_mem", {"address": hex(addr), "length": length})
    except XaError:
        return None
    raw_hex = str((mem or {}).get("hex") or "").replace(" ", "")
    try:
        code = bytes.fromhex(raw_hex)
    except ValueError:
        return None
    if not code:
        return None
    facts = triage.facts_for(ws)
    md = _capstone_for(facts.get("arch"), facts.get("bits"))
    if md is None:
        return None
    insns = list(md.disasm(code, addr))
    lines = [
        f"; raw disassembly at 0x{addr:x} (not in a known function; read_mem+capstone)",
        f"; bytes_read={len(code)}",
        "",
    ]
    consumed = 0
    for insn in insns:
        raw = " ".join(f"{b:02x}" for b in insn.bytes)
        lines.append(
            f"  0x{insn.address:x}  {raw:<24} {insn.mnemonic} {insn.op_str}".rstrip()
        )
        consumed += len(insn.bytes)
    text = "\n".join(lines) + "\n"
    return {
        "address": hex(addr),
        "start_address": hex(addr),
        "name": None,
        "text": text,
        "text_bytes": len(text),
        "offset": offset,
        "truncated": len(code) >= length,
        "next_address": hex(addr + consumed),
        "next_offset": consumed,
        "bytes_read": len(code),
        "section": (mem or {}).get("section"),
        "fallback": "raw_disasm",
        "note": "address is not inside a known function; raw bytes disassembled with capstone",
    }


def run_open(ctx, params: dict) -> dict:
    session, info = decompile.open(
        ctx.ws,
        jobs=int(params.get("jobs", 0) or 0),
        toolchain=ctx.toolchain,
        registry=ctx.registry,
        backend=str(params.get("backend", "auto")),
    )
    try:
        record = ctx.ws.latest(STAGE_FD_OPEN)
        functions = int((info or {}).get("functions") or 0)
        return {
            "ok": bool(record and record.get("status") == "ok"),
            "backend": record.get("backend") if record else (info or {}).get("backend"),
            "functions": functions,
        }
    finally:
        session.close()


def run_annotate(ctx, params: dict) -> dict:
    session, _info = decompile.open(
        ctx.ws,
        toolchain=ctx.toolchain,
        registry=ctx.registry,
        record_stage=False,
    )
    try:
        result = decompile.annotate(
            ctx.ws,
            session,
            records=params.get("records"),
            record=params.get("record"),
            types=params.get("types"),
            dry_run=bool(params.get("dry_run", False)),
        )
        refused = [item for item in result.get("results") or [] if not item.get("ok")]
        return {"ok": not refused, "result": result}
    finally:
        session.close()


def handle_query(rt, ws, op: str, params: dict) -> dict:
    if op == "open":
        session, info = decompile.open(
            ws,
            jobs=int(params.get("jobs", 0) or 0),
            toolchain=rt.toolchain,
            registry=rt.registry,
            backend=str(params.get("backend", "auto")),
        )
        try:
            return {
                "ok": True,
                "ws": str(ws.root),
                "info": info,
                "token": getattr(session, "token", None),
                "project": str(session.project_dir),
            }
        finally:
            session.close()
    payload = dict(params or {})
    backend = str(payload.pop("backend", "auto"))

    def opener(workspace, chosen_backend):
        return decompile.open(
            workspace,
            toolchain=rt.toolchain,
            registry=rt.registry,
            record_stage=False,
            backend=chosen_backend,
        )

    session = rt.sessions.acquire(ws, backend=backend, opener=opener)
    try:
        if op == "annotate":
            result = decompile.annotate(
                ws,
                session,
                records=payload.get("records"),
                record=payload.get("record"),
                types=payload.get("types"),
                dry_run=bool(payload.get("dry_run", False)),
            )
            return {"ok": True, "ws": str(ws.root), "op": op, "result": result}
        try:
            result = decompile.call(session, op, payload)
        except MashboxError as exc:
            if op == "disasm" and exc.code == "not-found" and payload.get("address"):
                raw = _raw_disasm(ws, session, payload)
                if raw is not None:
                    return {
                        "ok": True,
                        "ws": str(ws.root),
                        "op": op,
                        "fallback": "raw_disasm",
                        "result": raw,
                    }
            if op == "decompile" and exc.code == "not-found":
                raise XaError(
                    f"{exc}; address is not a known function; use decompile_query op=disasm "
                    "address=<addr> for raw disassembly",
                    code="not-found",
                ) from exc
            raise
    except ToolError:
        rt.sessions.drop_workspace(ws.root)
        raise
    except XaError:
        raise
    except Exception:
        rt.sessions.drop_workspace(ws.root)
        raise
    if op == "decompile" and isinstance(result, dict):
        record = ws.latest(STAGE_FD_OPEN)
        functions = ((record or {}).get("data") or {}).get("functions")
        return {
            "ok": result.get("state") == "ok",
            "ws": str(ws.root),
            "functions": functions,
            "result": result,
        }
    return {"ok": True, "ws": str(ws.root), "result": result}


def render_decompile(ws, stages: dict[str, dict], registry) -> list[str]:
    from .. import report as report_mod
    from ..util import read_json

    lines: list[str] = []
    add = lines.append
    opened = stages.get(STAGE_FD_OPEN)
    if opened is None:
        add("NOT_RUN (no mashbox-decomp session)")
    else:
        functions = (opened.get("data") or {}).get("functions")
        backend = opened.get("backend") or (opened.get("data") or {}).get("backend") or "mashbox-decomp"
        add(
            f"- session: {opened['status']} ({report_mod._gate(opened)}), "
            f"{functions} functions, backend {backend}"
        )
        project = (opened.get("data") or {}).get("project")
        if project:
            add(f"- project: `{project}`")
    summary = ws.root / "artifacts" / "unpack" / "vmp" / "summary.json"
    if summary.is_file():
        oep = (read_json(summary) or {}).get("oep")
        if oep:
            add(
                f"- analysis start: OEP `{oep}` from the vmp-unpack trace; "
                "the dump's PE entry is still the packer stub"
            )
    annotate = stages.get(STAGE_FD_ANNOTATE)
    if annotate is None:
        add("- annotations: NOT_RUN (not attempted)")
    else:
        add(f"- annotations: {annotate['status']} ({report_mod._gate(annotate)})")
        add(f"  - {annotate.get('summary')}")
    inventory = report_mod._json_artifact(ws, decompile.INVENTORY_REL)
    if inventory:
        bodies = inventory.get("decompiled") or []
        if bodies:
            add("")
            add("| address | name | size |")
            add("| --- | --- | --- |")
            for item in bodies:
                add(
                    f"| `{item.get('address')}` | {item.get('name') or '—'} | "
                    f"{item.get('size') or '—'} |"
                )
        budget = 24000
        for item in bodies:
            text = str(item.get("text") or "")
            if not text or budget <= 0:
                continue
            shown = text[:8000]
            budget -= len(shown)
            flags = str(item.get("state") or "?")
            if item.get("truncated"):
                flags += ", truncated"
            add("")
            add(f"#### `{item.get('address')}` {item.get('name') or ''}".rstrip())
            add("")
            add(f"state: {flags}")
            add("")
            add("```c")
            add(shown.rstrip())
            add("```")
        if not bodies:
            add("")
            add("No function body was decompiled into the inventory.")
        unresolved = inventory.get("unresolved") or []
        if unresolved:
            add("")
            sample = ", ".join(f"`{item.get('address')}`" for item in unresolved[:5])
            add(
                f"- call targets that are not code (unresolved): {len(unresolved)} — {sample}"
            )
        thunks = inventory.get("thunks") or []
        if thunks:
            add("")
            sample = ", ".join(f"`{item.get('address')}`" for item in thunks[:5])
            add(
                f"- forwarding thunks skipped (their callees are shown instead): "
                f"{len(thunks)} — {sample}"
            )
    else:
        add("- inventory: NOT_RUN (no inventory artifact; rerun `xa stage decompile:open`)")
    add("")
    add("Coverage is reported per function read from the session; there is no whole-program claim.")
    add("")
    return lines


def plugin() -> ToolflowPlugin:
    stages = (
        StageSpec(
            id=STAGE_FD_OPEN,
            tool="mashbox-decomp",
            category="decompile",
            description="open a mashbox-decomp session and write inventory.json",
            runner=run_open,
            skill_ref="native-decompile",
        ),
        StageSpec(
            id=STAGE_FD_ANNOTATE,
            tool="mashbox-decomp",
            category="decompile",
            description="record annotations into decompile artifacts",
            runner=run_annotate,
            skill_ref="native-decompile",
        ),
    )
    query_domains = (
        QueryDomainSpec(
            name="decompile",
            description="decompiler session operations and annotations",
            ops=DECOMPILE_OPS,
            handler=handle_query,
        ),
    )
    sections = (
        ReportSectionSpec(
            id="decompile",
            order=40,
            title="Native decompilation",
            render=render_decompile,
        ),
    )
    skill_refs = (
        SkillRefSpec(
            name="native-decompile",
            path=skill_path("native-decompile"),
            summary="native decompilation with mashbox-decomp",
            routes=("native-x64", "native-x86", "native-arm64", "native-other"),
            stages=(STAGE_FD_OPEN, STAGE_FD_ANNOTATE),
        ),
    )
    return ToolflowPlugin(
        name="decompile",
        version="1.0",
        description="native decompilation stages and query domain",
        stages=stages,
        query_domains=query_domains,
        report_sections=sections,
        skill_refs=skill_refs,
    )
