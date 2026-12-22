"""Tool registry: version probes, capability features, doctor report."""

from __future__ import annotations

import importlib.util
import json
import platform
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import __version__
from .config import Settings
from .errors import GateError, ToolError
from .util import run_process

PROBE_TIMEOUT = 15

PYTHON_DEPS = ("lief", "capstone", "mcp", "yara_x", "unicorn")


@dataclass
class Tool:
    name: str
    path: Path | None
    required: bool
    version_cmd: list[str] | None = None
    status: str = "missing"  # ok | missing | failed
    version: str | None = None
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "path": str(self.path) if self.path else None,
            "version": self.version,
            "status": self.status,
            "required": self.required,
            "detail": self.detail,
        }


@dataclass
class Toolchain:
    settings: Settings
    registry: Any = None
    tools: dict[str, Tool] = field(default_factory=dict)
    features: dict[str, bool] = field(default_factory=dict)
    _capabilities: dict = field(default_factory=dict)
    _probed: bool = False

    def __post_init__(self) -> None:
        if self.registry is None:
            from .registry import Registry

            self.registry = Registry.load(self.settings)

    # -- probing ---------------------------------------------------------
    def probe(self, force: bool = False) -> dict:
        if self._probed and not force:
            return self.report()
        self.tools = {}
        for spec in self.registry.tools():
            path = self.settings.resolve_tool(spec)
            if spec.custom_probe is not None:
                base = Tool(
                    name=spec.name,
                    path=path,
                    required=spec.required,
                    version_cmd=None,
                )
                self.tools[spec.name] = spec.custom_probe(self.settings, base)
            else:
                version_args = (
                    list(spec.probe_args) if spec.probe_args is not None else None
                )
                self.tools[spec.name] = self._probe_tool(
                    spec.name, path, spec.required, version_args
                )
        features: dict[str, bool] = {}
        for spec in self.registry.tools():
            for feat, check in spec.feature_checks.items():
                try:
                    features[feat] = bool(check(self))
                except Exception:  # noqa: BLE001 - a failed check is just false
                    features[feat] = False
        self.features = features
        self._probed = True
        return self.report()

    def _probe_tool(
        self, name: str, path: Path | None, required: bool, version_args: list[str] | None
    ) -> Tool:
        tool = Tool(name=name, path=path, required=required, version_cmd=version_args)
        if path is None:
            tool.detail = "not found"
            return tool
        if not path.is_file():
            tool.detail = "path is not a file"
            return tool
        if version_args is None:
            # vmp-unpack accepts neither --help nor --version
            tool.status = "ok"
            tool.version = "unknown"
            return tool
        try:
            run = run_process(
                [str(path), *version_args], cwd=self.settings.repo, timeout=PROBE_TIMEOUT
            )
        except ToolError as exc:
            tool.status = "failed"
            tool.detail = f"{exc.code}: {exc.message}"
            return tool
        if run.exit_code != 0:
            # The tool accepts no --help/--version (rust_ASC errors out): the
            # binary exists and runs, so keep it but report no version.
            if not (run.stdout.strip() or run.stderr.strip()):
                tool.status = "failed"
                tool.detail = f"probe exited {run.exit_code} with no output"
                return tool
            tool.status = "ok"
            tool.version = "unknown"
            tool.detail = f"no version flag (probe exited {run.exit_code})"
            return tool
        tool.version = _first_line(run.stdout) or _first_line(run.stderr) or "unknown"
        tool.status = "ok"
        return tool

    def _emu_capabilities(self) -> dict:
        if self._capabilities:
            return self._capabilities
        tool = self.tools.get("xa-emu")
        path = tool.path if tool is not None else None
        if path is None:
            return {}
        try:
            run = run_process(
                [str(path), "--capabilities", "--json"],
                cwd=self.settings.repo,
                timeout=PROBE_TIMEOUT,
            )
            self._capabilities = json.loads(run.stdout)
        except (ToolError, json.JSONDecodeError):
            self._capabilities = {}
        return self._capabilities

    # -- report ----------------------------------------------------------
    def report(self) -> dict:
        tools = [t.to_dict() for t in self.tools.values()]
        return {
            "ok": is_ok(tools),
            "strict_ok": all(t["status"] == "ok" for t in tools),
            "python": platform.python_version(),
            "version": __version__,
            "repo": str(self.settings.repo),
            "tools": tools,
            "features": dict(self.features),
            "plugins": [
                {"name": plugin.name, "version": plugin.version}
                for plugin in self.registry.plugins()
            ],
            "plugin_errors": list(self.registry.plugin_errors),
        }

    # -- adapter helpers -------------------------------------------------
    def path(self, name: str) -> Path:
        """Tool path, or a GateError naming the missing tool."""
        self.probe()
        tool = self.tools.get(name)
        if tool is None or tool.path is None or tool.status != "ok":
            reason = tool.detail if tool else "unknown tool"
            raise GateError(
                f"tool.{name}",
                f"{name} unavailable ({reason})",
                result="not_run",
                code="tool.missing",
            )
        return tool.path

    def require_feature(self, feature: str) -> None:
        self.probe()
        if not self.features.get(feature, False):
            raise GateError(
                f"feature.{feature}",
                f"feature {feature} unavailable",
                result="not_run",
                code="feature.missing",
            )


def is_ok(tools: list[dict]) -> bool:
    return all(t["status"] == "ok" for t in tools if t["required"])


def _first_line(text: str) -> str:
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:120]
    return ""


# -- custom probes used by builtin ToolSpecs -----------------------------
def probe_python_deps(settings: Any, base: Tool) -> Tool:
    tool = Tool(name="python-deps", path=None, required=True)
    missing = [dep for dep in PYTHON_DEPS if importlib.util.find_spec(dep) is None]
    if missing:
        tool.status = "failed"
        tool.detail = "missing: " + ", ".join(missing)
        return tool
    tool.status = "ok"
    tool.version = platform.python_version()
    return tool


def probe_tvm(settings: Any, base: Tool) -> Tool:
    py = settings.tvm_python
    tool = Tool(name="tvm-python", path=py, required=False)
    if py is None or not py.is_file():
        tool.detail = "tvm venv python not found"
        return tool
    code = "import capstone,llvmlite;print(capstone.__version__)"
    try:
        run = run_process(
            [str(py), "-c", code], cwd=settings.repo, timeout=PROBE_TIMEOUT
        )
    except ToolError as exc:
        tool.status = "failed"
        tool.detail = f"{exc.code}: {exc.message}"
        return tool
    if run.exit_code != 0:
        tool.status = "failed"
        tool.detail = f"import failed: {_first_line(run.stderr)}"
        return tool
    tool.status = "ok"
    tool.version = f"capstone {run.stdout.strip()}"
    return tool


def probe_yara(settings: Any, base: Tool) -> Tool:
    tool = Tool(name="yara-x", path=None, required=True, version_cmd=None)
    try:
        from importlib.metadata import version

        import yara_x

        tool.version = version("yara-x")
        yara_x.Compiler()  # binding sanity check
    except Exception as exc:  # noqa: BLE001 - any import/binding failure disqualifies
        tool.status = "failed"
        tool.detail = f"{type(exc).__name__}: {exc}"
        return tool
    tool.status = "ok"
    return tool


def doctor(settings: Settings | None = None, strict: bool = False) -> tuple[int, dict]:
    tc = Toolchain(settings or Settings.load())
    report = tc.probe()
    code = 0
    if not report["ok"]:
        code = 1
    elif strict and not report["strict_ok"]:
        code = 1
    return code, report


def format_report(report: dict) -> str:
    lines = [
        f"xenoanalyzer {report.get('version')} (python {report.get('python')})",
        f"repo: {report.get('repo')}",
        f"ok: {report.get('ok')}  strict: {report.get('strict_ok')}",
        "",
        "tools:",
    ]
    for tool in report.get("tools", []):
        flag = "required" if tool.get("required") else "optional"
        state = tool.get("status")
        version = tool.get("version") or ""
        detail = f" - {tool['detail']}" if tool.get("detail") else ""
        lines.append(f"  {tool['name']:<16} {state:<8} {flag:<8} {version}{detail}")
    lines.append("")
    lines.append("features:")
    for name, enabled in report.get("features", {}).items():
        lines.append(f"  {name:<20} {enabled}")
    if report.get("plugins"):
        lines.append("")
        lines.append("plugins:")
        for plugin in report["plugins"]:
            lines.append(f"  {plugin['name']} {plugin['version']}")
    for error in report.get("plugin_errors", []):
        lines.append(f"  plugin error [{error.get('source')}]: {error.get('error')}")
    return "\n".join(lines)


def default_settings() -> Settings:
    return Settings.load()


__all__ = [
    "PYTHON_DEPS",
    "Tool",
    "Toolchain",
    "default_settings",
    "doctor",
    "format_report",
    "probe_python_deps",
    "probe_tvm",
    "probe_yara",
]
