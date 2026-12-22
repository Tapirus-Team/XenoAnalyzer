"""Declarative toolflow registry: specs, plugins, backend selection."""

from __future__ import annotations

import importlib.metadata
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .errors import GateError, XaError
from .stages import TOOLS as STAGE_TOOLS
from .util import ensure_under, read_json, run_process

TOOL_TEMPLATE_TOKENS = frozenset({"exe", "sample", "ws", "artifact", "log"})
_TOKEN_RE = re.compile(r"\{([^{}]*)\}")


@dataclass(frozen=True)
class ToolSpec:
    name: str
    config_key: str
    env_vars: tuple[str, ...] = ()
    auto_paths: tuple[str, ...] = ()
    required: bool = False
    probe_args: tuple[str, ...] | None = ("--version",)
    custom_probe: Callable[[Any, Any], Any] | None = None
    feature_checks: dict[str, Callable[[Any], bool]] = field(default_factory=dict)


@dataclass(frozen=True)
class BackendSpec:
    domain: str
    name: str
    priority: int
    feature: str | None
    supports: Callable[[dict], bool]
    handler: Any
    description: str = ""


@dataclass(frozen=True)
class StageSpec:
    id: str
    tool: str
    category: str
    description: str
    runner: Callable[["StageContext", dict[str, Any]], dict[str, Any]]
    requires_features: tuple[str, ...] = ()
    requires_host_exec: bool = False
    optional_in_chain: bool = False
    routes: tuple[str, ...] = ()
    after: str | None = None
    skill_ref: str | None = None
    host_exec_gate: str | None = None


@dataclass(frozen=True)
class RouteRule:
    name: str
    priority: int
    match: Callable[[dict, dict[str, dict]], bool]
    plan: Callable[[dict, dict[str, dict], "Registry"], tuple[list[dict], str | None]]
    profile: str | None = None
    profile_plan: tuple[str, ...] = ()
    profile_applies: Callable[[dict], bool] | None = None


@dataclass(frozen=True)
class ReportSectionSpec:
    id: str
    order: int
    title: str
    render: Callable[[Any, dict[str, dict], "Registry"], list[str]]


@dataclass(frozen=True)
class QueryDomainSpec:
    name: str
    description: str
    ops: tuple[str, ...]
    handler: Callable[[Any, Any, str, dict[str, Any]], dict[str, Any]]


@dataclass(frozen=True)
class ActionSpec:
    name: str
    description: str
    input_schema: dict[str, Any]
    handler: Callable[[Any, dict[str, Any]], dict[str, Any]]
    mutating: bool = True
    requires_ws: bool = True
    requires_host_exec: bool = False


@dataclass(frozen=True)
class SkillRefSpec:
    name: str
    path: Path
    summary: str
    routes: tuple[str, ...] = ()
    stages: tuple[str, ...] = ()


@dataclass(frozen=True)
class ToolflowPlugin:
    name: str
    version: str
    description: str = ""
    tools: tuple[ToolSpec, ...] = ()
    backends: tuple[BackendSpec, ...] = ()
    stages: tuple[StageSpec, ...] = ()
    routes: tuple[RouteRule, ...] = ()
    report_sections: tuple[ReportSectionSpec, ...] = ()
    query_domains: tuple[QueryDomainSpec, ...] = ()
    actions: tuple[ActionSpec, ...] = ()
    skill_refs: tuple[SkillRefSpec, ...] = ()


@dataclass
class StageContext:
    ws: Any
    toolchain: Any
    registry: "Registry"
    runtime: Any
    allow_host_exec: bool
    verify: bool
    baseline: list[str] | None
    profile: str


class Registry:
    """Ordered collection of toolflow definitions with conflict checks."""

    def __init__(self) -> None:
        self._plugins: dict[str, ToolflowPlugin] = {}
        self._tools: dict[str, ToolSpec] = {}
        self._backends: dict[str, dict[str, BackendSpec]] = {}
        self._stages: dict[str, StageSpec] = {}
        self._routes: list[RouteRule] = []
        self._report_sections: list[ReportSectionSpec] = []
        self._query_domains: dict[str, QueryDomainSpec] = {}
        self._actions: dict[str, ActionSpec] = {}
        self._skill_refs: dict[str, SkillRefSpec] = {}
        self.plugin_errors: list[dict[str, str]] = []

    def register(self, plugin: ToolflowPlugin) -> None:
        if not isinstance(plugin, ToolflowPlugin):
            raise XaError("plugin must be a ToolflowPlugin", code="plugin.invalid")
        if plugin.name in self._plugins:
            raise XaError(f"duplicate plugin {plugin.name!r}", code="plugin.conflict")
        for tool in plugin.tools:
            if tool.name in self._tools:
                raise XaError(f"duplicate tool name {tool.name!r}", code="plugin.conflict")
        for backend in plugin.backends:
            if backend.name in self._backends.get(backend.domain, {}):
                raise XaError(
                    f"duplicate backend {backend.domain}.{backend.name}", code="plugin.conflict"
                )
        for stage in plugin.stages:
            if stage.id in self._stages:
                raise XaError(f"duplicate stage id {stage.id!r}", code="plugin.conflict")
        for domain in plugin.query_domains:
            if domain.name in self._query_domains:
                raise XaError(f"duplicate query domain {domain.name!r}", code="plugin.conflict")
        for action in plugin.actions:
            if action.name in self._actions:
                raise XaError(f"duplicate action {action.name!r}", code="plugin.conflict")
        for skill in plugin.skill_refs:
            if skill.name in self._skill_refs:
                raise XaError(f"duplicate skill ref {skill.name!r}", code="plugin.conflict")

        self._plugins[plugin.name] = plugin
        for tool in plugin.tools:
            self._tools[tool.name] = tool
        for backend in plugin.backends:
            self._backends.setdefault(backend.domain, {})[backend.name] = backend
        for stage in plugin.stages:
            self._stages[stage.id] = stage
            STAGE_TOOLS[stage.id] = stage.tool
        self._routes.extend(plugin.routes)
        self._report_sections.extend(plugin.report_sections)
        for domain in plugin.query_domains:
            self._query_domains[domain.name] = domain
        for action in plugin.actions:
            self._actions[action.name] = action
        for skill in plugin.skill_refs:
            self._skill_refs[skill.name] = skill

    # -- accessors -------------------------------------------------------
    def plugins(self) -> list[ToolflowPlugin]:
        return list(self._plugins.values())

    def tools(self) -> list[ToolSpec]:
        return list(self._tools.values())

    def tool(self, name: str) -> ToolSpec | None:
        return self._tools.get(name)

    def backends(self, domain: str) -> list[BackendSpec]:
        items = self._backends.get(domain, {})
        return sorted(items.values(), key=lambda b: (-b.priority, b.name))

    def backend_domains(self) -> list[str]:
        return sorted(self._backends)

    def backend(self, domain: str, name: str) -> BackendSpec | None:
        return self._backends.get(domain, {}).get(name)

    def stages(self) -> list[StageSpec]:
        return list(self._stages.values())

    def stage(self, stage_id: str) -> StageSpec | None:
        return self._stages.get(stage_id)

    def routes(self) -> list[RouteRule]:
        return sorted(self._routes, key=lambda r: (-r.priority, r.name))

    def report_sections(self) -> list[ReportSectionSpec]:
        return sorted(self._report_sections, key=lambda s: (s.order, s.id))

    def query_domains(self) -> list[QueryDomainSpec]:
        return list(self._query_domains.values())

    def query_domain(self, name: str) -> QueryDomainSpec | None:
        return self._query_domains.get(name)

    def actions(self) -> list[ActionSpec]:
        return list(self._actions.values())

    def action(self, name: str) -> ActionSpec | None:
        return self._actions.get(name)

    def skill_refs(self) -> list[SkillRefSpec]:
        return list(self._skill_refs.values())

    def skill_ref(self, name: str) -> SkillRefSpec | None:
        return self._skill_refs.get(name)

    def profile_names(self) -> tuple[str, ...]:
        names = ["auto"]
        for rule in self.routes():
            if rule.profile and rule.profile not in names:
                names.append(rule.profile)
        return tuple(names)

    # -- backend selection ----------------------------------------------
    def select_backend(
        self,
        domain: str,
        facts: dict,
        toolchain: Any,
        *,
        requested: str = "auto",
    ) -> BackendSpec:
        domain_specs = self.backends(domain)
        if requested != "auto":
            spec = next((item for item in domain_specs if item.name == requested), None)
            if spec is None:
                raise XaError(
                    f"unknown {domain} backend {requested!r}", code=f"{domain}.unknown_backend"
                )
            if not spec.supports(facts) or (
                spec.feature is not None and not toolchain.features.get(spec.feature)
            ):
                raise GateError(
                    f"{domain}.{requested}_unavailable",
                    f"{domain} backend {requested} unavailable for this sample",
                    result="not_run",
                    code=f"{domain}.{requested}_unavailable",
                )
            return spec

        matching = [spec for spec in domain_specs if spec.supports(facts)]
        if not matching:
            raise GateError(
                f"{domain}.unsupported",
                f"no {domain} backend supports this sample",
                result="not_run",
                code=f"{domain}.unsupported",
            )
        for spec in matching:
            if spec.feature is None or toolchain.features.get(spec.feature):
                return spec
        best = matching[0]
        raise GateError(
            f"{domain}.{best.name}_unavailable",
            f"feature {best.feature or best.name} unavailable (tool missing)",
            result="not_run",
            code=f"{domain}.{best.name}_unavailable",
        )

    # -- loading ---------------------------------------------------------
    @classmethod
    def load(
        cls,
        settings: Any = None,
        *,
        include_entry_points: bool = True,
        include_toml: bool = True,
    ) -> "Registry":
        if include_toml and settings is None:
            from .config import Settings

            settings = Settings.load()
        registry = cls()
        from .flows import builtin_plugins

        for plugin in builtin_plugins():
            registry.register(plugin)
        if include_entry_points:
            try:
                entry_points = importlib.metadata.entry_points(group="xenoanalyzer.plugins")
            except Exception as exc:  # noqa: BLE001 - discovery failure is data
                entry_points = ()
                registry.plugin_errors.append(
                    {"source": "entry_points", "error": f"{type(exc).__name__}: {exc}"}
                )
            for ep in entry_points:
                try:
                    plugin = ep.load()()
                    registry.register(plugin)
                except Exception as exc:  # noqa: BLE001 - isolate plugin failures
                    registry.plugin_errors.append({"source": ep.name, "error": str(exc)})
        if include_toml and settings is not None:
            try:
                plugin = _build_toml_plugin(settings, known_tools=frozenset(registry._tools))
                if plugin is not None:
                    registry.register(plugin)
            except Exception as exc:  # noqa: BLE001 - config errors are surfaced, not fatal
                registry.plugin_errors.append(
                    {"source": "config/xenoanalyzer.toml", "error": str(exc)}
                )
        return registry


_DEFAULT_REGISTRY: Registry | None = None


def builtin_registry() -> Registry:
    """Built-in-only registry cached for helpers called without a Toolchain."""
    global _DEFAULT_REGISTRY
    if _DEFAULT_REGISTRY is None:
        _DEFAULT_REGISTRY = Registry.load(
            include_entry_points=False, include_toml=False
        )
    return _DEFAULT_REGISTRY


# -- TOML-declared external CLI toolflows --------------------------------
def _gate_text(record: dict) -> str:
    result = (record.get("verification") or {}).get("result", "not_run")
    if result == "pass":
        return "verification: pass"
    if result == "fail":
        return "verification: FAIL"
    return f"verification: {result} (not a pass)"


def _make_toml_runner(
    *,
    stage_id: str,
    tool: str,
    argv_tpl: list[str],
    artifact_rel: str,
    gate: str,
    feature: str | None,
    requires_host_exec: bool,
    timeout_sec: int,
) -> Callable[[StageContext, dict[str, Any]], dict[str, Any]]:
    def runner(ctx: StageContext, params: dict[str, Any]) -> dict[str, Any]:
        ws = ctx.ws
        if requires_host_exec and not ctx.allow_host_exec:
            raise GateError(
                f"{gate}.host_exec",
                "requires --allow-host-exec",
                result="not_run",
                code="plugin.host_exec_denied",
            )
        if feature and not ctx.toolchain.features.get(feature):
            raise GateError(
                f"tool.{tool}",
                f"{tool} unavailable",
                result="not_run",
                code=f"tool.{tool}",
            )
        exe = ctx.toolchain.path(tool)
        sample = ws.active_sample_path()
        artifact_path = ws.artifact_path(artifact_rel)
        log_path = ws.log_path(stage_id)
        values = {
            "exe": str(exe),
            "sample": str(sample),
            "ws": str(ws.root),
            "artifact": str(artifact_path),
            "log": str(log_path),
        }

        def substitute(arg: str) -> str:
            return _TOKEN_RE.sub(lambda match: values[match.group(1)], arg)

        argv = [substitute(arg) for arg in argv_tpl]
        run = run_process(
            argv,
            cwd=ws.root,
            timeout=timeout_sec,
            log_path=log_path,
        )
        exists = artifact_path.is_file()
        summary = ""
        if exists:
            try:
                parsed = read_json(artifact_path)
            except (OSError, ValueError):
                parsed = None
            if isinstance(parsed, dict) and isinstance(parsed.get("summary"), str):
                summary = parsed["summary"]
        ok = run.exit_code == 0 and exists
        if not summary:
            summary = (
                f"{stage_id}: exit {run.exit_code}, "
                f"artifact {'written' if exists else 'missing'}"
            )
        detail = (
            "exit 0 and artifact written"
            if ok
            else f"exit {run.exit_code}; artifact {'present' if exists else 'missing'}"
        )
        spec = ctx.registry.tool(tool)
        ws.record_stage(
            {
                "id": stage_id,
                "status": "ok" if ok else "failed",
                "tool": spec.name if spec is not None else tool,
                "argv": argv,
                "exit_code": run.exit_code,
                "summary": summary,
                "artifacts": [artifact_rel] if exists else [],
                "verification": {
                    "gate": gate,
                    "result": "pass" if ok else "fail",
                    "detail": detail,
                },
                "error": None if ok else {"message": detail, "code": "plugin.stage"},
                "data": {"artifact": artifact_rel, "exit_code": run.exit_code},
            }
        )
        return {"ok": ok, "artifact": artifact_rel, "exit_code": run.exit_code}

    return runner


def _make_toml_render(
    stage_id: str, artifact_rel: str
) -> Callable[[Any, dict[str, dict], Registry], list[str]]:
    def render(ws: Any, stages: dict[str, dict], registry: Registry) -> list[str]:
        record = stages.get(stage_id)
        if record is None:
            return ["- NOT_RUN (not attempted)", ""]
        return [
            f"- status: {record['status']} ({_gate_text(record)})",
            f"- summary: {record.get('summary')}",
            f"- artifact: `{artifact_rel}`",
            "",
        ]

    return render


def _build_toml_plugin(
    settings: Any, *, known_tools: frozenset[str] = frozenset()
) -> ToolflowPlugin | None:
    raw = getattr(settings, "raw_toml", {}) or {}
    tools_table = raw.get("tools") or {}
    toolflows = raw.get("toolflows") or []
    if not isinstance(tools_table, dict):
        raise XaError("config [tools] must be a table", code="plugin.schema")
    if not isinstance(toolflows, list):
        raise XaError("config [[toolflows]] must be an array of tables", code="plugin.schema")

    tools: list[ToolSpec] = []
    for name, entry in tools_table.items():
        if name in known_tools or not isinstance(entry, dict):
            continue
        env = entry.get("env", ())
        if isinstance(env, str):
            env = (env,)
        probe_args = entry.get("probe_args")
        if probe_args is None:
            parsed_probe: tuple[str, ...] | None = ("--version",)
        elif isinstance(probe_args, str):
            parsed_probe = (probe_args,)
        else:
            parsed_probe = tuple(str(item) for item in probe_args)
        feature = entry.get("feature")
        feature_checks: dict[str, Callable[[Any], bool]] = {}
        if feature:
            feature_checks[str(feature)] = (
                lambda tc, tool_name=name: tc.tools.get(tool_name) is not None
                and tc.tools[tool_name].status == "ok"
            )
        tools.append(
            ToolSpec(
                name=str(name),
                config_key=str(entry.get("config_key") or str(name).replace("-", "_")),
                env_vars=tuple(str(item) for item in env),
                auto_paths=(),
                required=bool(entry.get("required", False)),
                probe_args=parsed_probe,
                feature_checks=feature_checks,
            )
        )

    timeout_default = int(getattr(settings, "timeout_sec", 300) or 300)
    stages: list[StageSpec] = []
    report_sections: list[ReportSectionSpec] = []
    skill_refs: list[SkillRefSpec] = []
    repo = Path(getattr(settings, "repo", None) or Path.cwd())

    for entry in toolflows:
        if not isinstance(entry, dict):
            raise XaError("toolflow entry must be a table", code="plugin.schema")
        stage_id = entry.get("id")
        tool = entry.get("tool")
        argv_tpl = entry.get("argv")
        artifact_rel = entry.get("artifact")
        gate = entry.get("gate")
        missing = [
            field_name
            for field_name, value in (
                ("id", stage_id),
                ("tool", tool),
                ("argv", argv_tpl),
                ("artifact", artifact_rel),
                ("gate", gate),
            )
            if not value
        ]
        if missing:
            raise XaError(
                f"toolflow {stage_id or '?'} missing required fields: {', '.join(missing)}",
                code="plugin.schema",
            )
        if not isinstance(argv_tpl, list) or not all(isinstance(arg, str) for arg in argv_tpl):
            raise XaError(f"toolflow {stage_id} argv must be a list of strings", code="plugin.schema")
        for arg in argv_tpl:
            for token in _TOKEN_RE.findall(arg):
                if token not in TOOL_TEMPLATE_TOKENS:
                    raise XaError(
                        f"unsupported template token in toolflow {stage_id}: {token}",
                        code="plugin.template",
                    )
        stage_id = str(stage_id)
        tool_name = str(tool)
        artifact_rel = str(artifact_rel)
        gate_name = str(gate)
        feature = entry.get("feature")
        routes = tuple(str(item) for item in (entry.get("routes") or ()))
        after = entry.get("after")
        optional_in_chain = bool(entry.get("optional_in_chain", True))
        requires_host_exec = bool(entry.get("requires_host_exec", False))
        timeout_sec = int(entry.get("timeout_sec") or timeout_default)
        report_title = entry.get("report_title")
        skill_ref = entry.get("skill_ref")
        runner = _make_toml_runner(
            stage_id=stage_id,
            tool=tool_name,
            argv_tpl=list(argv_tpl),
            artifact_rel=artifact_rel,
            gate=gate_name,
            feature=str(feature) if feature else None,
            requires_host_exec=requires_host_exec,
            timeout_sec=timeout_sec,
        )
        stages.append(
            StageSpec(
                id=stage_id,
                tool=tool_name,
                category=str(entry.get("category", "plugin")),
                description=str(entry.get("description", "")),
                runner=runner,
                requires_host_exec=requires_host_exec,
                optional_in_chain=optional_in_chain,
                routes=routes,
                after=str(after) if after else None,
                skill_ref=str(skill_ref) if skill_ref else None,
                host_exec_gate=f"{gate_name}.host_exec" if requires_host_exec else None,
            )
        )
        if report_title:
            report_sections.append(
                ReportSectionSpec(
                    id=f"toml:{stage_id}",
                    order=75,
                    title=str(report_title),
                    render=_make_toml_render(stage_id, artifact_rel),
                )
            )
        if skill_ref:
            path = ensure_under(repo, str(skill_ref))
            skill_refs.append(
                SkillRefSpec(
                    name=path.stem,
                    path=path,
                    summary=str(entry.get("description") or report_title or f"toolflow {stage_id}"),
                    routes=routes,
                    stages=(stage_id,),
                )
            )

    if not tools and not stages:
        return None
    return ToolflowPlugin(
        name="toml-toolflows",
        version="1",
        description="CLI toolflows declared in config/xenoanalyzer.toml",
        tools=tuple(tools),
        stages=tuple(stages),
        report_sections=tuple(report_sections),
        skill_refs=tuple(skill_refs),
    )


__all__ = [
    "ActionSpec",
    "BackendSpec",
    "QueryDomainSpec",
    "Registry",
    "ReportSectionSpec",
    "RouteRule",
    "SkillRefSpec",
    "StageContext",
    "StageSpec",
    "ToolflowPlugin",
    "ToolSpec",
    "builtin_registry",
]
