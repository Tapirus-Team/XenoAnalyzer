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


def _profile_choices() -> list[str]:
    try:
        from .registry import Registry

        return list(Registry.load().profile_names())
    except Exception:  # noqa: BLE001 - parser must load even with broken config
        return ["auto", "native", "vmp", "themida", "tvm", "apk"]


def _driver_choices() -> list[str]:
    try:
        from .harness import list_drivers

        names = [row["name"] for row in list_drivers()]
        return names or ["deterministic", "scripted"]
    except Exception:  # noqa: BLE001
        return ["deterministic", "scripted"]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="xa", description="XenoAnalyzer reverse-engineering toolflow")
    parser.add_argument("--version", action="version", version=f"xa {__version__}")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    sub = parser.add_subparsers(dest="command", required=True)

    p_doctor = sub.add_parser("doctor", help="probe toolchain and report capabilities")
    _json_flag(p_doctor)
    p_doctor.add_argument("--strict", action="store_true", help="optional tools must also be present")
    p_doctor.set_defaults(func=cmd_doctor)

    p_catalog = sub.add_parser("catalog", help="list plugins, tools, stages, backends, profiles, actions")
    _json_flag(p_catalog)
    p_catalog.add_argument(
        "--section",
        default="all",
        choices=["all", "tools", "stages", "backends", "profiles", "actions", "plugins"],
    )
    p_catalog.add_argument("--refresh", action="store_true", help="force a fresh toolchain probe")
    p_catalog.set_defaults(func=cmd_catalog)

    p_init = sub.add_parser("init", help="create a workspace for a sample")
    _json_flag(p_init)
    p_init.add_argument("sample", help="path to the sample file")
    p_init.add_argument("--force", action="store_true", help="create a second workspace instead of failing")
    p_init.add_argument(
        "--ws-root",
        help="workspace root (default: sample's directory unless XA_WORKSPACES/config sets one)",
    )
    p_init.set_defaults(func=cmd_init)

    p_status = sub.add_parser("status", help="manifest summary and stage table")
    _ws_flag(p_status)
    _json_flag(p_status)
    p_status.set_defaults(func=cmd_status)

    p_route = sub.add_parser("route", help="show the recommended next stages")
    _ws_flag(p_route)
    _json_flag(p_route)
    p_route.set_defaults(func=cmd_route)

    p_pipeline = sub.add_parser("pipeline", help="run a whole profile end to end")
    _json_flag(p_pipeline)
    p_pipeline.add_argument("sample")
    p_pipeline.add_argument("--profile", default="auto", choices=_profile_choices())
    p_pipeline.add_argument("--baseline", action="append", default=[], help="YARA baseline file/dir (repeatable)")
    p_pipeline.add_argument("--verify", action="store_true", help="run devirt differential verification")
    p_pipeline.add_argument("--allow-host-exec", action="store_true", help="authorise patched-image execution")
    p_pipeline.add_argument("--skip-capabilities", action="store_true", help="record the capabilities stage as not_run")
    p_pipeline.add_argument("--ws-root", help="workspace root")
    p_pipeline.set_defaults(func=cmd_pipeline)

    p_stage = sub.add_parser("stage", help="run one registered stage")
    _json_flag(p_stage)
    p_stage.add_argument("stage", help="stage id (see `xa catalog`)")
    p_stage.add_argument("--ws", help="workspace directory")
    p_stage.add_argument("--sample", help="create a workspace for this sample first")
    p_stage.add_argument("--param", action="append", default=[], metavar="K=V", help="stage parameter (repeatable)")
    p_stage.add_argument("--params-file", help="JSON object with stage parameters")
    p_stage.add_argument("--allow-host-exec", action="store_true", help="authorise host execution")
    p_stage.set_defaults(func=cmd_stage)

    p_query = sub.add_parser("query", help="run a query domain operation")
    _json_flag(p_query)
    p_query.add_argument("domain", help="query domain (decompile, emu, apk, yara)")
    p_query.add_argument("op", help="operation name")
    _ws_flag(p_query, required=False)
    p_query.add_argument("--param", action="append", default=[], metavar="K=V", help="op parameter (repeatable)")
    p_query.add_argument("--params-file", help="JSON object with op parameters")
    p_query.add_argument("--records", help="JSONL records (decompile annotate)")
    p_query.set_defaults(func=cmd_query)

    p_report = sub.add_parser("report", help="render reports/report.md from the manifest")
    _ws_flag(p_report)
    _json_flag(p_report)
    p_report.set_defaults(func=cmd_report)

    p_skill = sub.add_parser("skill", help="load skill references for a route or stage")
    _json_flag(p_skill)
    p_skill.add_argument("--route")
    p_skill.add_argument("--stopped-at")
    p_skill.add_argument("--stage")
    p_skill.add_argument("--skill", help="load a bundled skill by name (e.g. vmprotect_devirt)")
    p_skill.add_argument("--reference", help="load one reference manual of --skill by name")
    p_skill.add_argument("--entry", action="store_true", help="include SKILL.md text")
    p_skill.add_argument("--list", action="store_true", help="list skills and references without contents")
    p_skill.set_defaults(func=cmd_skill)

    p_harness = sub.add_parser("harness", help="internal harness drivers and sessions")
    _json_flag(p_harness)
    p_harness.add_argument(
        "action", choices=["drivers", "run", "chat", "transcript", "notebook", "archive", "ui"]
    )
    p_harness.add_argument("--ws", help="workspace directory")
    p_harness.add_argument("--sample", help="create a workspace for this sample first")
    p_harness.add_argument("--driver", choices=_driver_choices())
    p_harness.add_argument("--profile", default="auto", choices=_profile_choices())
    p_harness.add_argument("--steps-file", help="JSON list of {action, params} steps for scripted")
    p_harness.add_argument("--session-id", "--session", dest="session_id")
    p_harness.add_argument("--role", choices=["user", "assistant", "tool"])
    p_harness.add_argument("--query")
    p_harness.add_argument("--offset", type=int, default=0)
    p_harness.add_argument("--limit", type=int, default=100)
    p_harness.add_argument("--export", choices=["markdown", "json", "jsonl"])
    p_harness.add_argument("--out")
    p_harness.add_argument(
        "--messages",
        help="JSON array of {role,content} prior turns, or path to a JSON file",
    )
    p_harness.add_argument(
        "--resume",
        action="store_true",
        help="resume an existing session (defaults to workspace last_session)",
    )
    p_harness.add_argument("--max-steps", type=int)
    p_harness.add_argument("--allow-host-exec", action="store_true")
    p_harness.add_argument("--goal", help="agent investigation goal")
    p_harness.add_argument("--mode", default="freehand", choices=["freehand", "crew", "solo"])
    p_harness.add_argument("--model")
    p_harness.add_argument("--provider", choices=["openai", "anthropic"])
    p_harness.add_argument("--base-url")
    p_harness.add_argument("--reasoning-effort")
    p_harness.add_argument("--max-tokens-budget", type=int, help="per-role input/output token budget")
    p_harness.add_argument("--max-tool-calls", type=int, help="per-role tool-call budget")
    p_harness.add_argument("--max-wall-sec", type=int, help="per-role wall-clock budget in seconds")
    boot = p_harness.add_mutually_exclusive_group()
    boot.add_argument("--bootstrap", dest="bootstrap", action="store_true", default=None)
    boot.add_argument("--no-bootstrap", dest="bootstrap", action="store_false")
    verify_group = p_harness.add_mutually_exclusive_group()
    verify_group.add_argument(
        "--verify-findings", dest="verify_findings", action="store_true", default=None
    )
    verify_group.add_argument(
        "--no-verify",
        "--no-verify-findings",
        dest="verify_findings",
        action="store_false",
        help="skip blind verifier review of findings",
    )
    compact_group = p_harness.add_mutually_exclusive_group()
    compact_group.add_argument(
        "--auto-compact", dest="auto_compact", action="store_true", default=None
    )
    compact_group.add_argument(
        "--no-auto-compact", dest="auto_compact", action="store_false"
    )
    p_harness.add_argument("--hard-budget", action="store_true")
    p_harness.add_argument("--skip-capabilities", action="store_true")
    p_harness.add_argument("--allow-decode-script", action="store_true")
    p_harness.add_argument("--no-tty", action="store_true", help="run the UI in plain output mode")
    p_harness.add_argument(
        "--mouse",
        action="store_true",
        help="enable native Tern pointer/caret editing support in the UI",
    )
    p_harness.add_argument("--workspaces-root", help="root directory for workspace listing")
    p_harness.set_defaults(func=cmd_harness)

    p_workspace = sub.add_parser("workspace", help="list, migrate, or clean workspaces")
    workspace_sub = p_workspace.add_subparsers(dest="workspace_action", required=True)

    p_ws_list = workspace_sub.add_parser("list", help="list discovered workspaces")
    _json_flag(p_ws_list)
    p_ws_list.add_argument("--root", help="workspace root")
    p_ws_list.set_defaults(func=cmd_workspace)

    p_ws_migrate = workspace_sub.add_parser(
        "migrate", help="move or copy workspaces beside their original samples"
    )
    _json_flag(p_ws_migrate)
    p_ws_migrate.add_argument("--from-root", dest="from_root", help="workspace root to scan")
    p_ws_migrate.add_argument("--apply", action="store_true", help="mutate disk (default is dry-run)")
    p_ws_migrate.add_argument("--copy", action="store_true", help="copy instead of moving")
    p_ws_migrate.add_argument("--force", action="store_true", help="rename conflicts with a suffix")
    p_ws_migrate.set_defaults(func=cmd_workspace)

    p_ws_clean = workspace_sub.add_parser("clean", help="delete temporary, orphaned, or old workspaces")
    _json_flag(p_ws_clean)
    p_ws_clean.add_argument("--root", help="workspace root")
    p_ws_clean.add_argument("--only-temp", action="store_true")
    p_ws_clean.add_argument("--orphans", action="store_true")
    p_ws_clean.add_argument("--older-than-days", type=int)
    p_ws_clean.add_argument("--apply", action="store_true", help="mutate disk (default is dry-run)")
    p_ws_clean.set_defaults(func=cmd_workspace)

    p_install = sub.add_parser(
        "install",
        help="install MCP config, the agent skill, or native tools",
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

    p_install_tern = install_sub.add_parser("tern", help="install the Tern harness plugin")
    _json_flag(p_install_tern)
    p_install_tern.add_argument("--path", help="Tern plugins directory (default: Tern config plugins dir)")
    p_install_tern.add_argument("--check", action="store_true", help="report plugin installation without writing")
    p_install_tern.add_argument("--force", action="store_true", help="overwrite an existing plugin")
    p_install_tern.add_argument("--dry-run", action="store_true", help="print the plan without writing")
    p_install_tern.set_defaults(func=cmd_install)

    return parser


def cmd_doctor(args: argparse.Namespace) -> int:
    code, report = doctor(strict=args.strict)
    if getattr(args, "json", False):
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_report(report))
    return code


def cmd_catalog(args: argparse.Namespace) -> int:
    from .runtime import WorkflowRuntime

    rt = WorkflowRuntime(Settings.load())
    try:
        catalog = rt.catalog(include_schemas=True, refresh=args.refresh)
    finally:
        rt.close()
    if args.section == "all":
        payload = {"ok": True, **catalog}
        human = "\n".join(
            [
                f"schema  : {catalog['schema']}",
                f"plugins : {', '.join(p['name'] for p in catalog['plugins']) or 'none'}",
                f"stages  : {', '.join(s['id'] for s in catalog['stages'])}",
                f"domains : {', '.join(catalog['backends'])}",
                f"profiles: {', '.join(catalog['profiles'])}",
            ]
        )
    else:
        if args.section == "tools":
            value = (catalog.get("doctor") or {}).get("tools", [])
        else:
            value = catalog.get(args.section)
        payload = {"ok": True, "schema": catalog["schema"], "section": args.section, args.section: value}
        human = json.dumps(value, ensure_ascii=False, indent=2)
    emit(args, payload, human)
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    from .workspace import Workspace

    root = Settings.load().workspace_root_for(args.sample, args.ws_root)
    ws = Workspace.create(args.sample, root, force=args.force)
    payload = {
        "ok": True,
        "ws": str(ws.root),
        "sample": ws.manifest["sample"],
        "sha256": ws.sample_sha,
    }
    emit(
        args,
        payload,
        f"workspace: {ws.root}\nsample   : {ws.manifest['sample']['workspace_path']}\nsha256   : {ws.sample_sha}",
    )
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    from .runtime import WorkflowRuntime

    rt = WorkflowRuntime(Settings.load())
    try:
        payload = rt.invoke("workspace.status", {"ws_path": args.ws})
    finally:
        rt.close()
    sample = payload["sample"]
    rows = payload["stages"]
    human = [
        f"workspace: {payload['ws']}",
        f"sample   : {sample['workspace_path']} ({sample.get('format') or '?'} {sample.get('arch') or '?'})",
        f"active   : {payload['active']}",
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
    if payload.get("note"):
        human.append(f"note: {payload['note']}")
    emit(args, payload, "\n".join(human))
    return 0


def cmd_route(args: argparse.Namespace) -> int:
    from .runtime import WorkflowRuntime

    rt = WorkflowRuntime(Settings.load())
    try:
        payload = rt.invoke("workspace.route", {"ws_path": args.ws})
    finally:
        rt.close()
    lines = [
        f"{action['stage']} ({action['tool']}, {'required' if action.get('required') else 'optional'}): {action['reason']}"
        for action in payload["next"]
    ]
    if payload.get("note"):
        lines.append(f"note: {payload['note']}")
    if not lines:
        lines.append("nothing to do")
    emit(args, payload, "\n".join(lines))
    return 0


def cmd_pipeline(args: argparse.Namespace) -> int:
    from . import pipeline as pipeline_mod

    result = pipeline_mod.run(
        args.sample,
        profile=args.profile,
        baseline=args.baseline,
        verify=args.verify,
        allow_host_exec=args.allow_host_exec,
        skip_capabilities=args.skip_capabilities,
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


def cmd_stage(args: argparse.Namespace) -> int:
    from .runtime import WorkflowRuntime

    ws = _workspace(args)
    params = _load_params(args)
    rt = WorkflowRuntime(Settings.load())
    try:
        result = rt.run_stage(
            ws, args.stage, params, allow_host_exec=args.allow_host_exec
        )
    finally:
        rt.close()
    emit(
        args,
        result,
        f"stage   : {args.stage}\nstatus  : {result.get('status')}\n"
        f"exit    : {result.get('exit_code')}\nok      : {result.get('ok')}",
    )
    return 0 if result.get("ok") else 1


def cmd_query(args: argparse.Namespace) -> int:
    from .runtime import WorkflowRuntime

    ws = _workspace(args)
    params = _load_params(args)
    if args.records:
        params["records"] = _read_records(args.records)
    rt = WorkflowRuntime(Settings.load())
    try:
        result = rt.query(ws, args.domain, args.op, params)
    finally:
        rt.close()
    human = None
    if args.domain == "emu" and args.op == "run":
        payload = result.get("result") or {}
        inferred = payload.get("inferred_imports") or []
        human = (
            f"stop  : {payload.get('stop_reason')} after {payload.get('steps')} steps\n"
            f"ret   : {payload.get('return_value')}\n"
            f"gate  : {result.get('gate')}\n"
            f"run   : {result.get('run_id')}"
        )
        if inferred:
            human += f"\nimport: {len(inferred)} signature(s) inferred"
    elif args.domain == "emu" and args.op == "diff":
        human = "\n".join(
            [f"matches: {result.get('matches')}"]
            + [f"  {line}" for line in result.get("differences") or []]
        )
    emit(args, result, human)
    if args.domain == "emu" and args.op == "run":
        if result.get("ok"):
            return 0
        stop_reason = (result.get("result") or {}).get("stop_reason")
        return 3 if stop_reason in ("invalid", "unsupported", "import") else 1
    return 0 if result.get("ok", True) else 1


def cmd_report(args: argparse.Namespace) -> int:
    from .runtime import WorkflowRuntime

    ws = _workspace(args)
    rt = WorkflowRuntime(Settings.load())
    try:
        result = rt.invoke("report.build", {"ws_path": str(ws.root)})
    finally:
        rt.close()
    lines = [
        f"report  : {result['path']}",
        f"evidence: {'ok' if result['ok'] else 'MISMATCH'}",
    ]
    lines.extend(f"  {problem}" for problem in result["problems"][:10])
    emit(args, {"ws": str(ws.root), **result}, "\n".join(lines))
    return 0 if result["ok"] else 1


def cmd_skill(args: argparse.Namespace) -> int:
    from .runtime import WorkflowRuntime

    rt = WorkflowRuntime(Settings.load())
    try:
        bundle = rt.load_skill_bundle(
            route=args.route,
            stopped_at=args.stopped_at,
            stage=args.stage,
            include_entry=args.entry,
            skill=args.skill,
            reference=args.reference,
        )
    finally:
        rt.close()
    if args.list:
        payload = {
            "ok": True,
            "entry": bundle.get("entry"),
            "skills": bundle.get("skills", []),
            "references": [
                {
                    "name": ref["name"],
                    "path": ref["path"],
                    "summary": ref["summary"],
                }
                for ref in bundle["references"]
            ],
        }
        human = "\n".join(
            [f"skill: {item['name']:<24} {item['description']}" for item in payload["skills"]]
            + [f"{ref['name']:<20} {ref['summary']}" for ref in payload["references"]]
        )
    else:
        payload = bundle
        skill = bundle.get("skill")
        human = "\n".join(
            ([f"skill: {skill['name']} {skill['path']}"] if skill else [])
            + [f"{ref['name']:<20} {ref['path']}" for ref in payload["references"]]
        )
    emit(args, payload, human)
    return 0


def cmd_harness(args: argparse.Namespace) -> int:
    from .harness import HarnessSession, create_driver, list_drivers
    from .runtime import ExecutionPolicy, WorkflowRuntime

    if args.action == "ui":
        from .ui import UiLaunchOptions, run_ui

        options = UiLaunchOptions(
            ws=args.ws,
            sample=args.sample,
            autorun=bool(args.sample),
            goal=args.goal,
            mode=args.mode,
            profile=args.profile,
            driver=args.driver or "agent",
            model=args.model,
            provider=args.provider,
            base_url=args.base_url,
            reasoning_effort=args.reasoning_effort,
            max_tokens_budget=args.max_tokens_budget,
            max_tool_calls=args.max_tool_calls,
            max_wall_sec=args.max_wall_sec,
            max_steps=args.max_steps,
            session_id=args.session_id,
            messages=args.messages,
            resume=args.resume,
            allow_decode_script=args.allow_decode_script,
            allow_host_exec=args.allow_host_exec,
            bootstrap=args.bootstrap,
            verify_findings=args.verify_findings,
            hard_budget=args.hard_budget,
            auto_compact=args.auto_compact,
            workspaces_root=args.workspaces_root,
            no_tty=args.no_tty,
            mouse=args.mouse,
        )
        return run_ui(options)

    if args.action == "drivers":
        drivers = list_drivers()
        emit(
            args,
            {"ok": True, "drivers": drivers},
            "\n".join(f"{row['name']:<16} {row['description']}" for row in drivers),
        )
        return 0

    if args.action == "transcript":
        if not args.ws:
            raise XaError("transcript needs --ws", code="cli.args")
        from .harness_archive import resolve_session_dir
        from .workspace import Workspace

        ws = Workspace.open(args.ws)
        session_id, session_dir = resolve_session_dir(
            ws, args.session_id, error_code="harness.transcript"
        )
        rel = f"artifacts/harness/{session_dir.name}/transcript.jsonl"
        path = session_dir / "transcript.jsonl"
        if not path.is_file():
            raise XaError(f"transcript not found: {rel}", code="harness.transcript")
        events = [
            json.loads(line)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        payload = {
            "ok": True,
            "ws": str(ws.root),
            "session_id": session_id,
            "transcript": rel,
            "events": events,
        }
        emit(args, payload)
        return 0

    if args.action == "notebook":
        if not args.ws:
            raise XaError("notebook needs --ws", code="cli.args")
        from .harness_archive import resolve_session_dir
        from .workspace import Workspace

        ws = Workspace.open(args.ws)
        session_id, session_dir = resolve_session_dir(
            ws, args.session_id, error_code="harness.notebook"
        )
        rel = f"artifacts/harness/{session_dir.name}/notebook.json"
        path = session_dir / "notebook.json"
        if not path.is_file():
            raise XaError(f"notebook not found: {rel}", code="harness.notebook")
        loaded = json.loads(path.read_text(encoding="utf-8"))
        payload = {
            "ok": True,
            "ws": str(ws.root),
            "session_id": session_id,
            "notebook": rel,
            "data": loaded,
            "findings": loaded.get("findings") or [],
        }
        emit(args, payload)
        return 0

    if args.action == "archive":
        if not args.ws:
            raise XaError("archive needs --ws", code="cli.args")
        from .harness_archive import export_archive, load_archive_messages
        from .workspace import Workspace

        ws = Workspace.open(args.ws)
        if args.export:
            result = export_archive(
                ws,
                args.session_id,
                fmt=args.export,
                out_path=args.out,
                role=args.role,
                query=args.query,
            )
            human = (
                f"session: {result['session_id']}\n"
                f"format : {result['format']}\n"
                f"count  : {result['count']}\n"
                + (f"out    : {result['out']}" if result.get("out") else "")
            )
        else:
            result = load_archive_messages(
                ws,
                args.session_id,
                role=args.role,
                query=args.query,
                offset=args.offset,
                limit=args.limit,
            )
            human = "\n".join(
                [
                    f"session: {result['session_id']}",
                    f"source : {result['source']}",
                    f"total  : {result['total']} matched: {result['matched']}",
                    f"slice  : offset={result['offset']} limit={result['limit']}",
                    f"skipped: {result['skipped_lines']}",
                ]
                + [
                    f"[{msg['index']}] {msg['role']}: {(msg.get('content') or '')[:120]}"
                    for msg in result["messages"]
                ]
            )
        emit(args, result, human)
        return 0

    from .workspace import Workspace

    if args.ws:
        ws = Workspace.open(args.ws)
    elif args.sample:
        ws = Workspace.create(
            args.sample, Settings.load().workspace_root_for(args.sample)
        )
    else:
        raise XaError("harness run needs --ws or --sample", code="cli.args")
    if args.action == "chat":
        from .harness_chat import run_chat_repl

        rt = WorkflowRuntime(Settings.load())
        try:
            ws.record_plugins(rt.registry)
            kwargs = {
                "goal": None,
                "messages": args.messages,
                "resume": False,
                "mode": args.mode,
                "profile": args.profile,
                "baseline": None,
                "verify": False,
                "bootstrap": args.bootstrap,
                "verify_findings": args.verify_findings,
                "skip_capabilities": args.skip_capabilities,
                "hard_budget": args.hard_budget,
                "auto_compact": args.auto_compact,
                "model": args.model,
                "provider": args.provider,
                "base_url": args.base_url,
                "api_key": None,
                "reasoning_effort": args.reasoning_effort,
                "max_tokens_budget": args.max_tokens_budget,
                "max_tool_calls": args.max_tool_calls,
                "max_wall_sec": args.max_wall_sec,
                "max_steps": args.max_steps,
                "registry": rt.registry,
                "settings": rt.settings,
            }
            policy = ExecutionPolicy(
                allow_host_exec=args.allow_host_exec,
                max_steps=args.max_steps or rt.policy.max_steps,
                allow_decode_script=args.allow_decode_script,
            )
            return run_chat_repl(
                rt,
                ws,
                driver_kwargs=kwargs,
                policy=policy,
                session_id=args.session_id,
                resume=bool(args.resume),
                initial_goal=args.goal,
                json_mode=bool(getattr(args, "json", False)),
            )
        finally:
            rt.close()
    resume = bool(getattr(args, "resume", False))
    if resume and not args.session_id:
        args.session_id = (ws.manifest.get("harness") or {}).get("last_session")
    if resume and not args.session_id:
        raise XaError(
            "--resume requires --session-id or a workspace with a recorded harness session",
            code="cli.args",
        )
    driver_name = args.driver or "deterministic"
    rt = WorkflowRuntime(Settings.load())
    try:
        ws.record_plugins(rt.registry)
        kwargs: dict[str, Any] = {}
        if driver_name == "deterministic":
            kwargs = {"profile": args.profile, "registry": rt.registry}
        elif driver_name == "scripted":
            steps: list[dict] = []
            if args.steps_file:
                loaded = json.loads(
                    Path(args.steps_file).read_text(encoding="utf-8")
                )
                steps = loaded.get("steps") if isinstance(loaded, dict) else loaded
            kwargs = {"steps": steps}
        elif driver_name == "agent":
            kwargs = {
                "goal": args.goal,
                "messages": args.messages,
                "resume": resume,
                "mode": args.mode,
                "profile": args.profile,
                "baseline": None,
                "verify": False,
                "bootstrap": args.bootstrap,
                "verify_findings": args.verify_findings,
                "skip_capabilities": args.skip_capabilities,
                "hard_budget": args.hard_budget,
                "auto_compact": args.auto_compact,
                "model": args.model,
                "provider": args.provider,
                "base_url": args.base_url,
                "api_key": None,
                "reasoning_effort": args.reasoning_effort,
                "max_tokens_budget": args.max_tokens_budget,
                "max_tool_calls": args.max_tool_calls,
                "max_wall_sec": args.max_wall_sec,
                "max_steps": args.max_steps,
                "registry": rt.registry,
                "settings": rt.settings,
            }
        driver = create_driver(driver_name, **kwargs)
        policy = ExecutionPolicy(
            allow_host_exec=args.allow_host_exec,
            max_steps=args.max_steps or rt.policy.max_steps,
            allow_decode_script=args.allow_decode_script,
        )
        result = HarnessSession(
            rt, driver, ws=ws, policy=policy, session_id=args.session_id
        ).run()
    finally:
        rt.close()
    human_lines = [
        f"session : {result['session_id']}",
        f"driver  : {result['driver']}",
        f"profile : {result['profile']}",
        f"stages  : {' -> '.join(result['stages_run'])}",
        f"stopped : {result['stopped_at'] or 'complete'}",
        f"report  : {result['report']}",
        f"transcript: {result['transcript']}",
    ]
    if result.get("analysis"):
        human_lines.append(f"analysis: {result['analysis']}")
    if result.get("notebook"):
        human_lines.append(f"notebook: {result['notebook']}")
    human = "\n".join(human_lines)
    emit(args, result, human)
    return int(result.get("exit_code", 0))


def cmd_workspace(args: argparse.Namespace) -> int:
    from . import workspace_migrate as wm
    from .config import Settings

    settings = Settings.load()
    action = args.workspace_action
    if action == "list":
        root = Path(args.root).expanduser() if args.root else settings.workspaces
        items = wm.discover_workspaces(root)
        payload = {
            "ok": True,
            "root": str(root),
            "count": len(items),
            "workspaces": items,
        }
        lines = [f"root : {root}"]
        for item in items:
            lines.append(
                f"{item['status']:<20} {item['path']} -> {item.get('dest') or '-'}"
            )
        if not items:
            lines.append("no workspaces discovered")
        emit(args, payload, "\n".join(lines))
        return 0
    if action == "migrate":
        root = (
            Path(args.from_root).expanduser() if args.from_root else settings.workspaces
        )
        result = wm.migrate_workspaces(
            root,
            dry_run=not args.apply,
            copy_only=args.copy,
            force=args.force,
        )
        lines = [
            f"from    : {result['from_root']}",
            f"dry-run : {result['dry_run']}",
            f"migrated: {len(result['migrated'])}",
            f"skipped : {len(result['skipped'])}",
        ]
        for item in result["items"]:
            lines.append(
                f"{item['action']:<12} {item['src']} -> {item.get('dest') or '-'} "
                f"({item.get('reason') or item.get('status')})"
            )
        emit(args, result, "\n".join(lines))
        return 0
    root = Path(args.root).expanduser() if args.root else settings.workspaces
    result = wm.clean_workspaces(
        root,
        dry_run=not args.apply,
        only_temp=args.only_temp,
        orphans=args.orphans,
        older_than_days=args.older_than_days,
    )
    lines = [
        f"root    : {result['root']}",
        f"dry-run : {result['dry_run']}",
        f"deleted : {result['deleted_count']}",
        f"freed   : {result['freed_bytes']}",
        f"reclaim : {result['reclaimable_bytes']}",
    ]
    for item in result["items"]:
        lines.append(
            f"{item['action']:<13} {item['path']} ({item['bytes']} bytes) [{item['kind']}]"
        )
    emit(args, result, "\n".join(lines))
    return 0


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

    if args.install_target == "tern":
        target = (
            Path(args.path).expanduser()
            if args.path
            else install_mod.default_tern_plugins_dir()
        )
        result = install_mod.install_tern_plugin(
            repo,
            target,
            check=args.check,
            force=args.force,
            dry_run=args.dry_run,
        )
        lines = [
            f"repo   : {result['repo']}",
            f"source : {result['source']}",
            f"target : {result['target']}",
            f"plugin : {result['plugin_id']}",
        ]
        if args.check:
            state = "installed" if result["installed"] else "not-installed"
            linked = "linked" if result.get("linked") else "copied"
            flag = "ok" if result["valid"] else "INVALID"
            lines.append(f"{result['plugin_id']:<24} {state:<14} {linked:<8} {flag}")
            for problem in result.get("problems") or []:
                lines.append(f"problem: {problem}")
        else:
            if result.get("dry_run"):
                lines.append("dry-run: no files written")
            elif result.get("action"):
                lines.append(f"{result['action']} {result['plugin_id']} -> {result.get('path')}")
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


def _load_params(args: argparse.Namespace) -> dict:
    params: dict = {}
    if getattr(args, "params_file", None):
        path = Path(args.params_file)
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise XaError(f"cannot read params file {path}: {exc}", code="cli.args") from exc
        if not isinstance(loaded, dict):
            raise XaError("params file must contain a JSON object", code="cli.args")
        params.update(loaded)
    params.update(_parse_params(getattr(args, "param", []) or []))
    return params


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
    if raw[:1] in "[{":
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            pass
    try:
        return int(raw, 0)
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


def _workspace(args: argparse.Namespace):
    from .workspace import Workspace

    sample = getattr(args, "sample", None)
    if getattr(args, "ws", None):
        return Workspace.open(args.ws)
    if sample:
        settings = Settings.load()
        return Workspace.create(sample, settings.workspace_root_for(sample))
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
