"""``xa`` command line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .errors import XaError
from .toolchain import Settings, doctor, format_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="xa", description="XenoAnalyzer reverse-engineering toolflow")
    parser.add_argument("--version", action="version", version=f"xa {__version__}")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    sub = parser.add_subparsers(dest="command", required=True)

    p_doctor = sub.add_parser("doctor", help="probe toolchain and report capabilities")
    _json_flag(p_doctor)
    p_doctor.add_argument("--strict", action="store_true", help="optional tools must also be present")
    p_doctor.set_defaults(func=cmd_doctor)

    p_init = sub.add_parser("init", help="create a workspace for a sample")
    _json_flag(p_init)
    p_init.add_argument("sample", help="path to the sample file")
    p_init.add_argument("--force", action="store_true", help="create a second workspace instead of failing")
    p_init.add_argument("--ws-root", help="workspace root (default: settings.workspaces)")
    p_init.set_defaults(func=cmd_init)

    p_triage = sub.add_parser("triage", help="static triage of the active sample")
    _ws_flag(p_triage, required=False)
    p_triage.add_argument("--sample", help="create a workspace for this sample first")
    _json_flag(p_triage)
    p_triage.set_defaults(func=cmd_triage)

    p_strings = sub.add_parser("strings", help="extract ASCII/UTF-16 strings")
    _ws_flag(p_strings)
    p_strings.add_argument("--min-len", type=int, default=6)
    p_strings.add_argument("--limit", type=int, default=100_000)
    _json_flag(p_strings)
    p_strings.set_defaults(func=cmd_strings)

    p_route = sub.add_parser("route", help="show the recommended next stages")
    _ws_flag(p_route)
    _json_flag(p_route)
    p_route.set_defaults(func=cmd_route)

    p_status = sub.add_parser("status", help="manifest summary and stage table")
    _ws_flag(p_status)
    _json_flag(p_status)
    p_status.set_defaults(func=cmd_status)

    p_fd = sub.add_parser("fd", help="fast-decomp operations (x86-64 PE/ELF)")
    _ws_flag(p_fd)
    _json_flag(p_fd)
    p_fd.add_argument("op", help="open|info|functions|decompile|disasm|xrefs|strings|callers|callees|annotate|check|...")
    p_fd.add_argument("--param", action="append", default=[], metavar="K=V", help="op parameter (repeatable)")
    p_fd.add_argument("--records", help="JSONL annotation records (annotate)")
    p_fd.add_argument("--jobs", type=int, default=0, help="fast-decomp worker jobs")
    p_fd.set_defaults(func=cmd_fd)

    p_unpack = sub.add_parser("unpack", help="unpack a VMP/Themida protected PE")
    _ws_flag(p_unpack)
    _json_flag(p_unpack)
    p_unpack.add_argument("--tool", choices=["auto", "vmp", "themida"], default="auto")
    p_unpack.add_argument("--license-file", help="WinLicense license file (Themida)")
    p_unpack.add_argument("--trace", action="store_true", help="vmp-unpack --verbose trace")
    p_unpack.add_argument("--timeout", type=int, help="seconds; default from settings")
    p_unpack.set_defaults(func=cmd_unpack)

    p_devirt = sub.add_parser("devirt", help="TVM (.tvm0) scan / recover / verify")
    _ws_flag(p_devirt)
    _json_flag(p_devirt)
    p_devirt.add_argument("action", choices=["scan", "run", "verify"])
    p_devirt.add_argument("--root", help="one VM root (0x...); default all roots")
    p_devirt.add_argument("--steps", type=int, help="step budget (default: tvm-recover's own)")
    p_devirt.add_argument("--blocks", type=int, help="block budget (default: tvm-recover's own)")
    p_devirt.add_argument("--opt", type=int, default=0, choices=[0, 1, 2, 3])
    p_devirt.add_argument("--mem", default="sealed", choices=["sealed", "absolute"])
    p_devirt.add_argument("--timeout", type=int, help="seconds; default from settings")
    p_devirt.add_argument(
        "--allow-host-exec",
        action="store_true",
        help="permit verify to run the patched image (miniload/diff_payload)",
    )
    p_devirt.set_defaults(func=cmd_devirt)

    p_emu = sub.add_parser("emu", help="controlled x86 emulation (xa-emu | unicorn)")
    _ws_flag(p_emu)
    _json_flag(p_emu)
    p_emu.add_argument("action", choices=["run", "diff"])
    p_emu.add_argument("--mode", choices=["pe", "code"], default="pe")
    p_emu.add_argument("--engine", choices=["auto", "xa-emu", "unicorn"], default="auto")
    p_emu.add_argument("--bits", type=int, choices=[32, 64], help="raw code bitness (mode=code; default 64)")
    p_emu.add_argument("--code", help="raw x86 bytes file (mode=code)")
    p_emu.add_argument("--base", type=_int, help="code load address (mode=code)")
    p_emu.add_argument("--start", type=_int)
    p_emu.add_argument("--until", type=_int)
    p_emu.add_argument("--arg", action="append", type=_int, default=[], help="integer argument (repeatable)")
    p_emu.add_argument("--reg", action="append", default=[], metavar="NAME=VALUE")
    p_emu.add_argument("--max-steps", type=int)
    p_emu.add_argument("--timeout-ms", type=int)
    p_emu.add_argument("--stack", type=_int, help="stack bytes (mode=code)")
    p_emu.add_argument("--no-trace", action="store_true", help="skip the JSONL trace")
    p_emu.add_argument("--dump", action="store_true", help="dump stack memory (needed for diff --compare-stack)")
    p_emu.add_argument("--watch-writes", action="store_true")
    p_emu.add_argument("--watch-regs", help="comma-separated registers to record per trace step, e.g. r9,r10")
    p_emu.add_argument("--reads", action="store_true", help="record every memory read to reads.jsonl")
    p_emu.add_argument("--writes", action="store_true", help="record every memory write to writes.jsonl")
    p_emu.add_argument("--diff-until", type=_int, help="diff: --until for the second run")
    p_emu.add_argument("--compare-stack", action="store_true", help="diff: also compare the stack dump")
    p_emu.set_defaults(func=cmd_emu)

    p_apk = sub.add_parser("apk", help="APK/DEX analysis via rust_ASC")
    _ws_flag(p_apk)
    _json_flag(p_apk)
    p_apk.add_argument(
        "op",
        choices=[
            "recon",
            "listclass",
            "liststring",
            "listmethod",
            "getclass",
            "getmanifest",
            "findrefs",
            "export",
            "extract",
            "decompile",
        ],
    )
    p_apk.add_argument("--value", help="class name / string / type / method / field value")
    p_apk.add_argument("--kind", help="findrefs kind: string|type|extends|impl|method|field")
    p_apk.add_argument("--prefix", help="class prefix filter")
    p_apk.add_argument("--class", dest="class_name", help="class scope for findrefs method/field")
    p_apk.add_argument("--filter", help="substring filter (liststring/listmethod)")
    p_apk.add_argument("--fuzzy", action="store_true", help="treat --class as a fuzzy match")
    p_apk.add_argument("--out", help="export output directory (inside the workspace)")
    p_apk.add_argument("--limit", type=int, default=200, help="decompile class limit (0 = all)")
    p_apk.add_argument("--threads", type=int, help="worker threads")
    p_apk.add_argument("--categories", help="extract categories (comma separated)")
    p_apk.add_argument("--max-asset-size", type=int, default=0, help="skip assets larger than this")
    p_apk.set_defaults(func=cmd_apk)

    p_yara = sub.add_parser("yara", help="generate, compile, scan and validate YARA rules")
    _json_flag(p_yara)
    p_yara.add_argument("action", choices=["suggest", "compile", "scan", "validate"])
    p_yara.add_argument("--ws", help="workspace (suggest/compile/validate)")
    p_yara.add_argument("--rules", help="rule file")
    p_yara.add_argument("--sample", help="target file")
    p_yara.add_argument("--dir", help="scan a directory instead of one sample")
    p_yara.add_argument("--baseline", action="append", default=[], help="baseline file/dir (repeatable)")
    p_yara.add_argument("--max-rules", type=int, default=20)
    p_yara.add_argument("--kinds", default="all", choices=["all", "strings", "opcodes"])
    p_yara.add_argument("--include", help="only keep candidates containing this substring")
    p_yara.set_defaults(func=cmd_yara)

    p_report = sub.add_parser("report", help="render reports/report.md from the manifest")
    _ws_flag(p_report)
    _json_flag(p_report)
    p_report.set_defaults(func=cmd_report)

    p_pipeline = sub.add_parser("pipeline", help="run a whole profile end to end")
    _json_flag(p_pipeline)
    p_pipeline.add_argument("sample")
    p_pipeline.add_argument("--profile", default="auto", choices=["auto", "native", "vmp", "themida", "tvm", "apk"])
    p_pipeline.add_argument("--baseline", action="append", default=[], help="YARA baseline file/dir (repeatable)")
    p_pipeline.add_argument("--verify", action="store_true", help="run devirt differential verification")
    p_pipeline.add_argument("--allow-host-exec", action="store_true", help="authorise patched-image execution")
    p_pipeline.add_argument("--ws-root", help="workspace root")
    p_pipeline.set_defaults(func=cmd_pipeline)

    p_install = sub.add_parser(
        "install",
        help="install MCP config, the agent skill, native tools, or Ghidra",
        epilog="Windows x64 only for now; macOS/Linux are not supported yet.",
    )
    install_sub = p_install.add_subparsers(dest="install_target", required=True)

    p_install_mcp = install_sub.add_parser("mcp", help="merge the xenoanalyzer MCP entry")
    _json_flag(p_install_mcp)
    p_install_mcp.add_argument("--path", help="mcp.json (default: ~/.omp/agent/mcp.json)")
    p_install_mcp.add_argument("--python", help="interpreter for the MCP command (default: current)")
    p_install_mcp.add_argument("--dry-run", action="store_true", help="print the merged JSON without writing")
    p_install_mcp.set_defaults(func=cmd_install)

    p_install_skills = install_sub.add_parser("skills", help="install the xenoanalyzer skill")
    _json_flag(p_install_skills)
    p_install_skills.add_argument("--path", help="skills directory (default: ~/.omp/agent/skills)")
    p_install_skills.add_argument("--check", action="store_true", help="report installed/legacy skills without writing")
    p_install_skills.add_argument("--force", action="store_true", help="overwrite an existing skill directory")
    p_install_skills.add_argument("--dry-run", action="store_true", help="print the plan without writing")
    p_install_skills.set_defaults(func=cmd_install)

    p_install_tools = install_sub.add_parser(
        "tools", help="install prebuilt native tools and the TVM runtime"
    )
    _json_flag(p_install_tools)
    source = p_install_tools.add_mutually_exclusive_group()
    source.add_argument("--from", dest="source", help="checkout or bundle with bin/")
    source.add_argument("--url", help="tools bundle URL (requires --sha256)")
    p_install_tools.add_argument("--sha256", help="expected tools bundle sha256")
    p_install_tools.add_argument("--check", action="store_true", help="report installed tools without writing")
    p_install_tools.add_argument("--force", action="store_true", help="overwrite existing tools")
    p_install_tools.add_argument("--dry-run", action="store_true", help="print the plan without writing")
    p_install_tools.set_defaults(func=cmd_install)

    p_install_ghidra = install_sub.add_parser(
        "ghidra", help="download Ghidra 12.1.2 and Temurin 21"
    )
    _json_flag(p_install_ghidra)
    p_install_ghidra.add_argument("--check", action="store_true", help="report installed paths without downloading")
    p_install_ghidra.set_defaults(func=cmd_install)

    return parser


def cmd_report(args: argparse.Namespace) -> int:
    from . import report as report_mod

    ws = _workspace(args)
    result = report_mod.build(ws)
    lines = [f"report  : {result['path']}", f"evidence: {'ok' if result['ok'] else 'MISMATCH'}"]
    lines.extend(f"  {problem}" for problem in result["problems"][:10])
    emit(args, {"ws": str(ws.root), **result}, "\n".join(lines))
    return 0 if result["ok"] else 1


def cmd_pipeline(args: argparse.Namespace) -> int:
    from . import pipeline as pipeline_mod

    result = pipeline_mod.run(
        args.sample,
        profile=args.profile,
        baseline=args.baseline,
        verify=args.verify,
        allow_host_exec=args.allow_host_exec,
        ws_root=args.ws_root,
    )
    human = "\n".join(
        [
            f"worker  : {result['ws']}",
            f"profile : {result['profile']}",
            f"stages  : {' -> '.join(result['stages_run'])}",
            f"stopped : {result['stopped_at'] or 'complete'}",
            f"report  : {result['report']}",
        ]
        + ([f"note    : {result['note']}"] if result.get("note") else [])
    )
    emit(args, result, human)
    return int(result.get("exit_code", 0))


def cmd_install(args: argparse.Namespace) -> int:
    from . import install as install_mod
    from .config import Settings

    repo = Settings.load().repo
    if args.install_target == "mcp":
        path = Path(args.path).expanduser() if args.path else install_mod.default_mcp_path()
        python = Path(args.python).expanduser() if args.python else Path(sys.executable)
        result = install_mod.install_mcp(
            path,
            python=python,
            repo=repo,
            dry_run=args.dry_run,
        )
        lines = [
            f"mcp    : {result['path']}",
            f"entry  : {result['entry']['command']} -m xenoanalyzer.mcp_server",
            f"backup : {result['backup'] or 'none'}",
            f"others : {', '.join(result['other_servers']) or 'none'}",
        ]
        if result.get("warning"):
            lines.append(f"warning: {result['warning']}")
        if result["redundant"]:
            lines.append(f"note   : standalone {', '.join(result['redundant'])} entries are redundant")
        if args.dry_run:
            lines.append("dry-run: no file written")
            lines.append(json.dumps(result["merged"], ensure_ascii=False, indent=2))
        emit(args, result, "\n".join(lines))
        return 0

    if args.install_target == "ghidra":
        result = install_mod.install_ghidra(repo, check=args.check)
        state = "installed" if result["ok"] else "missing"
        lines = [
            f"repo   : {result['repo']}",
            f"ghidra : {result['ghidra']} ({state})",
            f"java   : {result['java']}",
        ]
        if args.check:
            lines.append(f"version: {result['version'] or 'unknown'}")
        emit(args, result, "\n".join(lines))
        return 0 if result["ok"] else 1

    if args.install_target == "tools":
        source = Path(args.source).expanduser() if args.source else None
        result = install_mod.install_tools(
            source,
            repo,
            url=args.url,
            sha256=args.sha256,
            check=args.check,
            force=args.force,
            dry_run=args.dry_run,
        )
        lines = [f"repo   : {result['repo']}", f"bin    : {result['bin']}"]
        tvm = result.get("tvm")
        if args.check:
            for row in result["tools"]:
                state = "installed" if row["present"] else "missing"
                flag = "required" if row["required"] else "optional"
                lines.append(f"{row['name']:<18} {state:<10} {flag}")
            tvm_state = result["tvm"]
            source_state = "installed" if tvm_state["source_present"] else "missing"
            python_state = "installed" if tvm_state["python_present"] else "missing"
            lines.append(f"{'tvm-source':<18} {source_state:<10} optional")
            lines.append(f"{'tvm-python':<18} {python_state:<10} optional")
        else:
            lines.append(f"source : {result['source']}")
            for item in result["installed"]:
                lines.append(f"{item['action']} {item['name']} -> {item['path']}")
            if tvm is not None:
                lines.append(f"tvm    : {tvm['status']} ({tvm['venv']})")
            elif result["missing"]:
                lines.append(f"missing optional: {', '.join(result['missing'])}")
            if result["dry_run"]:
                lines.append("dry-run: no files written")
        emit(args, result, "\n".join(lines))
        return 0 if result["ok"] else 1

    target = Path(args.path).expanduser() if args.path else install_mod.default_skills_dir()
    result = install_mod.install_skills(
        repo,
        target,
        check=args.check,
        force=args.force,
        dry_run=args.dry_run,
    )
    lines = [f"repo   : {result['repo']}", f"target : {result['target']}"]
    if args.check:
        for row in result["skills"]:
            state = "installed" if row["installed"] else "not-installed"
            flag = "ok" if row["valid"] else "BAD-FRONTMATTER"
            lines.append(f"{row['name']:<12} {state:<14} {flag}")
        if not result.get("target_valid", True):
            lines.append(f"target is not a directory: {result['target']}")
        for name in result["legacy"]:
            lines.append(f"{name}  legacy-installed (removed on install)")
    else:
        for name in result["legacy"]:
            prefix = "would remove" if result["dry_run"] else "removed"
            lines.append(f"{prefix} legacy {name}")
        for item in result["installed"]:
            lines.append(f"{item['action']} {item['name']} -> {item['path']}")
        if result["dry_run"]:
            lines.append("dry-run: no files written")
    emit(args, result, "\n".join(lines))
    return 0 if result["ok"] else 1


def cmd_yara(args: argparse.Namespace) -> int:
    from . import yara_rules

    if args.action == "scan":
        if not args.rules:
            raise XaError("scan needs --rules", code="cli.args")
        result = yara_rules.scan(args.rules, sample=args.sample, directory=args.dir)
        lines = [f"scanned {len(result.get('scanned', []))} file(s)"]
        for hit in result.get("hits", []):
            lines.append(f"  {hit['identifier']}  {hit['path']}")
        emit(args, result, "\n".join(lines))
        return 0 if result["ok"] else 1

    if not args.ws:
        raise XaError(f"{args.action} needs --ws", code="cli.args")
    ws = _workspace(args)
    if args.action == "suggest":
        result = yara_rules.suggest(
            ws,
            max_rules=args.max_rules,
            kinds=args.kinds,
            include=args.include,
        )
        emit(
            args,
            {"ws": str(ws.root), **result},
            f"candidates: {result['candidates']} (rejected {result['rejected']})\n"
            f"draft     : {result['draft'] or '(none)'}\n"
            f"features  : {result['features']}"
            + (f"\nopcodes   : {result['opcode_skipped_reason']}" if result.get("opcode_skipped_reason") else ""),
        )
        return 0 if result["ok"] else 1
    if args.action == "compile":
        if not args.rules:
            raise XaError("compile needs --rules", code="cli.args")
        result = yara_rules.compile_rules(ws, args.rules)
        lines = [f"ok: {result['ok']}"]
        lines += [f"  [{e.get('code')}] {e['title']}" for e in result["errors"][:10]]
        lines += [f"  warning: {w['title']}" for w in result["warnings"][:10]]
        emit(args, {"ws": str(ws.root), **result}, "\n".join(lines))
        return 0 if result["ok"] else 1

    if not args.rules or not args.sample:
        raise XaError("validate needs --rules and --sample", code="cli.args")
    result = yara_rules.validate(ws, args.rules, args.sample, baseline=args.baseline)
    lines = [f"ok  : {result['ok']}", f"why : {result['detail']}"]
    for hit in result["hits"]:
        lines.append(f"  hit {hit['identifier']}")
    for fp in result["false_positives"]:
        lines.append(f"  baseline hit {fp.get('rule')} in {fp.get('path')}")
    emit(args, {"ws": str(ws.root), **result}, "\n".join(lines))
    return 0 if result["ok"] else 1


def cmd_apk(args: argparse.Namespace) -> int:
    from . import apk as apk_mod
    from .tools import rustasc

    ws = _workspace(args)
    op = args.op
    if op == "recon":
        result = apk_mod.recon(ws)
    elif op == "listclass":
        result = apk_mod.listclass(ws, prefix=args.prefix)
    elif op == "liststring":
        result = apk_mod.liststring(ws, filt=args.filter)
    elif op == "listmethod":
        result = apk_mod.listmethod(ws, cls=args.class_name, filt=args.filter)
    elif op == "getclass":
        if not args.value:
            raise XaError("getclass needs --value <class>", code="cli.args")
        result = apk_mod.getclass(ws, args.value)
    elif op == "getmanifest":
        result = apk_mod.getmanifest(ws)
    elif op == "findrefs":
        if not args.kind or not args.value:
            raise XaError("findrefs needs --kind and --value", code="cli.args")
        if args.kind not in rustasc.FINDREF_KINDS:
            raise XaError(f"unknown findrefs kind {args.kind!r}", code="cli.args")
        result = apk_mod.findrefs(
            ws, args.kind, args.value, class_name=args.class_name, fuzzy=args.fuzzy
        )
    elif op == "export":
        result = apk_mod.export(
            ws,
            out=args.out,
            prefix=args.prefix,
            classes=[args.value] if args.value else None,
            threads=args.threads,
        )
    elif op == "extract":
        result = apk_mod.extract(
            ws,
            categories=args.categories or ",".join(apk_mod.CATEGORIES),
            max_asset_size=args.max_asset_size,
        )
    else:
        result = apk_mod.decompile(
            ws,
            prefix=args.prefix,
            classes=[args.value] if args.value else None,
            limit=args.limit,
            threads=args.threads or apk_mod.DEFAULT_THREADS,
        )
    ok = result.get("ok", True)
    emit(args, {"ws": str(ws.root), **result}, _apk_human(op, result))
    return 0 if ok else 1


def _apk_human(op: str, result: dict) -> str:
    if op == "recon":
        recon = result.get("recon", {})
        return (
            f"classes : {recon.get('classes', {}).get('count')}\n"
            f"package : {recon.get('manifest', {}).get('package')}\n"
            f"dex/libs: {len(recon.get('inventory', {}).get('dex', []))}/"
            f"{len(recon.get('inventory', {}).get('libs', []))}"
        )
    if op == "extract":
        counts = ", ".join(f"{k}={v}" for k, v in result.get("counts", {}).items() if v)
        return (
            f"extracted: {result.get('total')} ({counts})\n"
            f"out      : {result.get('out')}\n"
            f"unsafe   : {len(result.get('skipped_unsafe', []))} "
            f"duplicate {len(result.get('skipped_duplicate', []))}"
        )
    if op in ("decompile", "export"):
        counts = result.get("counts", {})
        return (
            f"ok/miss/fail: {counts.get('ok')}/{counts.get('miss')}/{counts.get('fail')}\n"
            f"out         : {result.get('out')}"
        )
    if op == "findrefs":
        return f"{result.get('count')} reference(s); artifact {result.get('artifact')}"
    return json.dumps(result, ensure_ascii=False, indent=2)


def cmd_emu(args: argparse.Namespace) -> int:
    from . import emulate

    ws = _workspace(args)
    params = {
        "mode": args.mode,
        "code": args.code,
        "base": args.base,
        "start": args.start,
        "until": args.until,
        "args": args.arg,
        "regs": _parse_regs(args.reg),
        "max_steps": args.max_steps,
        "timeout_ms": args.timeout_ms,
        "stack": args.stack,
        "trace": not args.no_trace,
        "dump": args.dump or args.compare_stack,
        "watch_writes": args.watch_writes,
        "watch_regs": [item.strip() for item in (args.watch_regs or "").split(",") if item.strip()],
        "reads": args.reads,
        "writes": args.writes,
        "engine": args.engine,
        "bits": args.bits,
    }
    if args.mode == "code" and args.stack and args.reg:
        raise XaError("--stack and --reg rsp=... are mutually exclusive", code="cli.args")
    if args.action == "run":
        result = emulate.run(ws, **params)
        inferred = result["result"].get("inferred_imports") or []
        human = (
            f"stop  : {result['result'].get('stop_reason')} after {result['result'].get('steps')} steps\n"
            f"ret   : {result['result'].get('return_value')}\n"
            f"gate  : {result['gate']}\n"
            f"run   : {result['run_id']}"
        )
        if inferred:
            human += f"\nimport: {len(inferred)} signature(s) inferred"
        emit(args, {"ok": result["ok"], "ws": str(ws.root), **result}, human)
        if result["ok"]:
            return 0
        return 3 if result["result"].get("stop_reason") in ("invalid", "unsupported", "import") else 1

    second = dict(params)
    if args.diff_until is not None:
        second["until"] = args.diff_until
    result = emulate.diff(ws, params, second, compare_stack=args.compare_stack)
    lines = [f"matches: {result['matches']}"]
    lines.extend(f"  {line}" for line in result["differences"])
    emit(args, {"ok": result["ok"], "ws": str(ws.root), **result}, "\n".join(lines))
    return 0 if result["ok"] else 1


def _parse_regs(items: list[str]) -> dict[str, int]:
    regs: dict[str, int] = {}
    for item in items:
        if "=" not in item:
            raise XaError(f"--reg needs NAME=VALUE, got {item!r}", code="cli.args")
        name, raw = item.split("=", 1)
        try:
            regs[name.strip().lower()] = int(raw, 0)
        except ValueError as exc:
            raise XaError(f"--reg {item!r}: {exc}", code="cli.args") from exc
    return regs


def _int(raw: str) -> int:
    try:
        return int(raw, 0)
    except ValueError:
        return int(raw, 10)


def cmd_devirt(args: argparse.Namespace) -> int:
    from . import devirt

    ws = _workspace(args)
    if args.action == "scan":
        result = devirt.scan(ws, timeout=args.timeout or 900)
        scan = result["scan"]
        human = (
            f".tvm0: {scan['tvm0']}\nroots : {len(scan['roots'])}\n"
            + "\n".join(f"  {root}" for root in scan["roots"][:20])
        )
        emit(args, {"ok": result["ok"], "ws": str(ws.root), **result}, human)
        return 0 if result["ok"] else 1
    if args.action == "run":
        result = devirt.run(
            ws,
            args.root,
            steps=args.steps,
            blocks=args.blocks,
            timeout=args.timeout or 3600,
        )
        entries = result["run"].get("roots") or []
        human = "\n".join(
            f"  {entry['root']}  {entry['lines']} lines  {entry['blocks']} blocks  "
            f"{entry['unresolved']} unresolved{'  TRUNCATED' if entry['truncated'] else ''}"
            for entry in entries
        )
        emit(
            args,
            {"ok": result["ok"], "ws": str(ws.root), **result},
            f"listings: {result['listings']}\n{human}",
        )
        return 0 if result["ok"] else 1
    result = devirt.verify(
        ws,
        opt=args.opt,
        mem=args.mem,
        timeout=args.timeout,
        allow_host_exec=args.allow_host_exec,
    )
    emit(
        args,
        {"ok": result["ok"], "ws": str(ws.root), **result},
        f"verdict: {result['verdict']}\nout: {result['out']}\nlog: {result['log']}",
    )
    return 0 if result["ok"] else 1


def cmd_unpack(args: argparse.Namespace) -> int:
    from . import unpack as unpack_mod

    ws = _workspace(args)
    result = unpack_mod.unpack(
        ws,
        args.tool,
        license_file=args.license_file,
        trace=args.trace,
        timeout=args.timeout,
    )
    if result["ok"]:
        lines = [
            f"unpacked with {result['summary']['tool']} {result['summary'].get('version') or 'unknown'}",
            f"dump    : {result['summary']['dump']}",
            f"active  : {result['active']}",
            f"dump triage: {result['dump_triage']['format']} {result['dump_triage']['arch']} "
            f"-> {result['dump_triage']['recommended_route']}",
            f"verify  : {result['stage']['verification']['detail']}",
            "",
        ]
        for action in result["next"]:
            lines.append(f"next: {action['stage']} ({action['tool']}) - {action['reason']}")
        if result.get("note"):
            lines.append(f"note: {result['note']}")
        emit(args, result, "\n".join(lines))
        return 0
    emit(args, result, f"unpack failed: {result['stage']['verification']['detail']}")
    return 1


def cmd_fd(args: argparse.Namespace) -> int:
    from . import decompile

    ws = _workspace(args)
    if args.op == "open":
        session, info = decompile.open(ws, jobs=args.jobs)
        try:
            payload = {
                "ok": True,
                "ws": str(ws.root),
                "info": info,
                "token": session.token,
                "project": str(session.project_dir),
            }
            human = (
                f"session open: {info.get('functions')} functions, format {info.get('format')}, "
                f"token {session.token}\nproject: {session.project_dir}"
            )
            emit(args, payload, human)
        finally:
            session.close()
        return 0

    params = _parse_params(args.param)
    records = _read_records(args.records) if args.records else None
    session, info = decompile.open(ws, jobs=args.jobs, record_stage=False)
    try:
        if args.op == "info":
            result = info
        elif args.op == "annotate":
            if records is None and not params:
                raise XaError("annotate needs --records FILE or --param record=.../types=...", code="cli.args")
            result = decompile.annotate(
                ws,
                session,
                records=records,
                record=params.pop("record", None),
                types=params.pop("types", None),
                dry_run=bool(params.pop("dry_run", False)),
            )
        else:
            result = decompile.call(session, args.op, params)
    finally:
        session.close()
    emit(args, {"ok": True, "ws": str(ws.root), "op": args.op, "result": result})
    return 0


def _parse_params(items: list[str]) -> dict:
    out: dict = {}
    for item in items:
        if "=" not in item:
            raise XaError(f"--param needs K=V, got {item!r}", code="cli.args")
        key, raw = item.split("=", 1)
        out[key] = _coerce(raw)
    return out


def _coerce(raw: str):
    if raw.lower() in ("true", "false"):
        return raw.lower() == "true"
    try:
        return int(raw, 10)
    except ValueError:
        return raw


def _read_records(path: str) -> list[dict]:
    records = []
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            records.append(json.loads(stripped))
        except json.JSONDecodeError as exc:
            raise XaError(f"bad JSON on {path}:{number}: {exc}", code="cli.args") from exc
    if not records:
        raise XaError(f"no records in {path}", code="cli.args")
    return records


def _json_flag(parser: argparse.ArgumentParser) -> None:
    # SUPPRESS keeps a global --json (before the subcommand) intact
    parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS)


def _ws_flag(parser: argparse.ArgumentParser, required: bool = True) -> None:
    parser.add_argument("--ws", required=required, help="workspace directory")


def cmd_doctor(args: argparse.Namespace) -> int:
    code, report = doctor(strict=args.strict)
    if getattr(args, "json", False):
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_report(report))
    return code


def cmd_init(args: argparse.Namespace) -> int:
    from .workspace import Workspace

    root = args.ws_root or Settings.load().workspaces
    ws = Workspace.create(args.sample, root, force=args.force)
    payload = {
        "ok": True,
        "ws": str(ws.root),
        "sample": ws.manifest["sample"],
        "sha256": ws.sample_sha,
    }
    emit(args, payload, f"workspace: {ws.root}\nsample   : {ws.manifest['sample']['workspace_path']}\nsha256   : {ws.sample_sha}")
    return 0


def cmd_triage(args: argparse.Namespace) -> int:
    from . import triage
    from .workspace import Workspace

    ws = _workspace(args)
    parsed = triage.run(ws)
    emit(args, {"ok": parsed["parse_ok"], "triage": parsed, "ws": str(ws.root)}, triage.summary_text(parsed))
    return 0 if parsed["parse_ok"] else 1


def cmd_strings(args: argparse.Namespace) -> int:
    from . import strings as strings_mod

    ws = _workspace(args)
    result = strings_mod.run(ws, min_len=args.min_len, limit=args.limit)
    payload = {
        "ok": True,
        "ws": str(ws.root),
        "artifact": "artifacts/strings.json",
        "total": result["total"],
        "ascii": result["ascii"],
        "utf16": result["utf16"],
        "truncated": result["truncated"],
        "dropped": result["dropped"],
        # full table lives in the artifact; stdout only carries a preview
        "entries_preview": result["entries"][:50],
    }
    emit(args, payload, strings_mod.summary(result))
    return 0


def cmd_route(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    next_actions = ws.manifest.get("next") or []
    note = ws.manifest.get("next_note")
    lines = [f"{a['stage']} ({a['tool']}, {'required' if a.get('required') else 'optional'}): {a['reason']}" for a in next_actions]
    if note:
        lines.append(f"note: {note}")
    if not lines:
        lines.append("nothing to do")
    emit(args, {"ok": True, "next": next_actions, "note": note}, "\n".join(lines))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    from .stages import latest_stages

    ws = _workspace(args)
    sample = ws.manifest["sample"]
    stages = latest_stages(ws.manifest)
    rows = [
        {
            "id": record["id"],
            "status": record["status"],
            "gate": (record.get("verification") or {}).get("gate"),
            "result": (record.get("verification") or {}).get("result"),
            "summary": record.get("summary"),
        }
        for record in sorted(stages.values(), key=lambda r: r.get("started_at", ""))
    ]
    payload = {
        "ok": True,
        "ws": str(ws.root),
        "sample": sample,
        "active_sample": ws.active_rel(),
        "stages": rows,
        "next": ws.manifest.get("next") or [],
        "note": ws.manifest.get("next_note"),
    }
    human = [
        f"workspace: {ws.root}",
        f"sample   : {sample['workspace_path']} ({sample['format'] or '?'} {sample['arch'] or '?'})",
        f"active   : {ws.active_rel()}",
        f"sha256   : {sample['sha256']}",
        "",
    ]
    if rows:
        human.append(f"{'stage':<20} {'status':<8} {'gate':<18} {'result':<8} summary")
        for row in rows:
            human.append(
                f"{row['id']:<20} {row['status']:<8} {str(row['gate'] or '-'):<18} "
                f"{str(row['result'] or '-'):<8} {(row['summary'] or '')[:70]}"
            )
    else:
        human.append("no stages recorded")
    human.append("")
    for action in payload["next"]:
        human.append(f"next: {action['stage']} ({action['tool']}) - {action['reason']}")
    if payload["note"]:
        human.append(f"note: {payload['note']}")
    emit(args, payload, "\n".join(human))
    return 0


def _workspace(args: argparse.Namespace):
    from .workspace import Workspace

    sample = getattr(args, "sample", None)
    if getattr(args, "ws", None):
        return Workspace.open(args.ws)
    if sample:
        return Workspace.create(sample, Settings.load().workspaces)
    raise XaError("either --ws or --sample is required", code="cli.args")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except XaError as exc:
        payload = exc.to_dict()
        if getattr(args, "json", False):
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"error [{exc.code}]: {exc.message}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


def emit(args: argparse.Namespace, payload: Any, human: str | None = None) -> None:
    """Single place deciding JSON vs human output."""
    if getattr(args, "json", False):
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    elif human is not None:
        print(human)
    else:
        print(json.dumps(payload, ensure_ascii=False, indent=2))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
