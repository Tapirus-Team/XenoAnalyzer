"""Emulation flow: xa-emu and unicorn backends, query domain, report section."""

from __future__ import annotations

import importlib.util

from .. import emulate
from ..config import TOOL_SPEC_DEFAULTS
from ..errors import XaError
from ..registry import (
    BackendSpec,
    QueryDomainSpec,
    ReportSectionSpec,
    SkillRefSpec,
    StageSpec,
    ToolSpec,
    ToolflowPlugin,
)
from ..stages import STAGE_EMU
from . import skill_path


def _emu_pe_feature(tc) -> bool:
    tool = tc.tools.get("xa-emu")
    return bool(
        tool is not None
        and tool.status == "ok"
        and tool.path is not None
        and tc._emu_capabilities().get("pe")
    )


def _unicorn_feature(tc) -> bool:
    return importlib.util.find_spec("unicorn") is not None


def _supports_xaemu(facts: dict) -> bool:
    if facts.get("engine") == "unicorn":
        return False
    mode = facts.get("mode")
    if mode == "code":
        return int(facts.get("bits") or 64) != 32
    if mode == "pe":
        return facts.get("pe_bits") == 64
    return False


def _supports_unicorn(facts: dict) -> bool:
    if facts.get("engine") == "xa-emu":
        return False
    mode = facts.get("mode")
    if mode == "code":
        return facts.get("bits") in (None, 32, 64)
    if mode == "pe":
        pe_bits = facts.get("pe_bits")
        return pe_bits is None or pe_bits in (32, 64)
    return False


def _maybe_int(value):
    if value is None or isinstance(value, int):
        return value
    try:
        return int(str(value), 0)
    except ValueError:
        return value


def _int_list(value):
    if not value:
        return []
    if isinstance(value, str):
        parts = [item.strip() for item in value.split(",") if item.strip()]
    else:
        parts = list(value)
    out = []
    for item in parts:
        if isinstance(item, int):
            out.append(item)
        else:
            try:
                out.append(int(str(item), 0))
            except ValueError:
                out.append(item)
    return out


def _str_list(value):
    if not value:
        return None
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    return list(value)


def _run_params(params: dict) -> dict:
    regs = params.get("regs") or {}
    if isinstance(regs, str):
        try:
            import json

            loaded = json.loads(regs)
            regs = loaded if isinstance(loaded, dict) else {}
        except ValueError:
            regs = {}
    return {
        "mode": str(params.get("mode", "pe")),
        "code": params.get("code"),
        "base": _maybe_int(params.get("base")),
        "start": _maybe_int(params.get("start")),
        "until": _maybe_int(params.get("until")),
        "args": _int_list(params.get("args") or []),
        "regs": {str(k): int(v) if isinstance(v, int) else int(str(v), 0) for k, v in regs.items()},
        "max_steps": _maybe_int(params.get("max_steps")),
        "timeout_ms": _maybe_int(params.get("timeout_ms")),
        "stack": _maybe_int(params.get("stack")),
        "trace": bool(params.get("trace", not bool(params.get("no_trace", False)))),
        "dump": bool(params.get("dump", False)),
        "watch_writes": bool(params.get("watch_writes", False)),
        "watch_regs": _str_list(params.get("watch_regs")),
        "reads": bool(params.get("reads", False)),
        "writes": bool(params.get("writes", False)),
        "engine": str(params.get("engine", "auto")),
        "bits": _maybe_int(params.get("bits")),
    }


def handle_query(rt, ws, op: str, params: dict) -> dict:
    if op not in ("run", "diff"):
        raise XaError(f"unsupported emu op: {op}", code="bad-param")
    first = _run_params(params)
    if first["mode"] == "code" and first["stack"] and first["regs"]:
        raise XaError("stack and regs.rsp are mutually exclusive", code="bad-param")
    if op == "run":
        result = emulate.run(ws, toolchain=rt.toolchain, **first)
        return {"ws": str(ws.root), **result}
    second = dict(first)
    if params.get("diff_until") is not None:
        second["until"] = _maybe_int(params.get("diff_until"))
    result = emulate.diff(
        ws,
        first,
        second,
        compare_stack=bool(params.get("compare_stack", False)),
        toolchain=rt.toolchain,
    )
    return {"ws": str(ws.root), **result}


def run_emu(ctx, params: dict) -> dict:
    first = _run_params(params)
    if first["mode"] == "code" and first["stack"] and first["regs"]:
        raise XaError("stack and regs.rsp are mutually exclusive", code="bad-param")
    result = emulate.run(ctx.ws, toolchain=ctx.toolchain, **first)
    return {"ws": str(ctx.ws.root), **result}


def render_emulation(ws, stages: dict[str, dict], registry) -> list[str]:
    from .. import report as report_mod

    lines: list[str] = []
    add = lines.append
    record = stages.get(STAGE_EMU)
    if record is None:
        add("NOT_RUN (no emulation)")
        add("")
        return lines
    data = record.get("data") or {}
    add(f"- {record['status']} ({report_mod._gate(record)})")
    add(f"- {record.get('summary')}")
    if data.get("stop_reason"):
        add(f"- stop reason: {data['stop_reason']}, steps {data.get('steps')}")
    diagnosis = data.get("diagnosis")
    if isinstance(diagnosis, dict):
        add(
            f"- diagnosis: {diagnosis.get('failure_kind')} — {diagnosis.get('next_hint')}"
        )
        candidates = diagnosis.get("candidate_entries") or []
        if candidates:
            add(
                "- candidate entries: "
                + ", ".join(
                    f"{item.get('va')} ({item.get('name') or 'candidate'})"
                    for item in candidates[:5]
                )
            )
    if data.get("non_deterministic"):
        add("- cpuid/rdtsc were emulated deterministically (non_deterministic)")
    add("- imports are synthetic stubs, not real WinAPI behaviour")
    add("")
    return lines


def plugin() -> ToolflowPlugin:
    defaults = TOOL_SPEC_DEFAULTS["xa-emu"]
    tools = (
        ToolSpec(
            name="xa-emu",
            config_key=defaults["config_key"],
            env_vars=tuple(defaults["env_vars"]),
            auto_paths=tuple(defaults["auto_paths"]),
            required=True,
            probe_args=("--version",),
            feature_checks={"emu_pe": _emu_pe_feature, "emu_unicorn": _unicorn_feature},
        ),
    )
    backends = (
        BackendSpec(
            domain="emulate",
            name="xa-emu",
            priority=100,
            feature=None,
            supports=_supports_xaemu,
            handler=emulate.run,
            description="xa-emu controlled x86-64 emulator",
        ),
        BackendSpec(
            domain="emulate",
            name="unicorn",
            priority=50,
            feature="emu_unicorn",
            supports=_supports_unicorn,
            handler=emulate.run,
            description="in-process unicorn backend for PE32 and raw code",
        ),
    )
    stages = (
        StageSpec(
            id=STAGE_EMU,
            tool="xa-emu",
            category="emulation",
            description="run controlled emulation of the active PE or raw code",
            runner=run_emu,
            skill_ref="emulation",
        ),
    )
    query_domains = (
        QueryDomainSpec(
            name="emu",
            description="controlled emulation run/diff",
            ops=("run", "diff"),
            handler=handle_query,
        ),
    )
    sections = (
        ReportSectionSpec(
            id="emulation",
            order=50,
            title="Emulation",
            render=render_emulation,
        ),
    )
    skill_refs = (
        SkillRefSpec(
            name="emulation",
            path=skill_path("emulation"),
            summary="controlled emulation and oracle comparison",
            stages=(STAGE_EMU,),
        ),
    )
    return ToolflowPlugin(
        name="emulate",
        version="1.0",
        description="controlled emulation",
        tools=tools,
        backends=backends,
        stages=stages,
        query_domains=query_domains,
        report_sections=sections,
        skill_refs=skill_refs,
    )
