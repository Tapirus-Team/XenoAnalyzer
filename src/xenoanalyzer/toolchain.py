"""Tool registry: version probes, capability features, doctor report."""

from __future__ import annotations

import importlib.util
import json
import platform
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .config import Settings
from .errors import GateError, ToolError
from .tools import ghidra
from .util import run_process

PROBE_TIMEOUT = 15

# name, Settings attribute, required, version probe args (None = existence only)
_PROBES: list[tuple[str, str, bool, list[str] | None]] = [
    ("fast-decomp", "fast_decomp", True, ["--version"]),
    ("xa-emu", "xa_emu", True, ["--version"]),
    ("rust_ASC", "rust_asc", False, ["--help"]),
    ("vmp-unpack", "vmp_unpack", False, None),
    ("unthemidator", "unthemidator", False, ["--help"]),
]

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
    tools: dict[str, Tool] = field(default_factory=dict)
    features: dict[str, bool] = field(default_factory=dict)
    _capabilities: dict = field(default_factory=dict)
    _probed: bool = False

    # -- probing ---------------------------------------------------------
    def probe(self, force: bool = False) -> dict:
        if self._probed and not force:
            return self.report()
        self.tools = {}
        for name, attr, required, version_args in _PROBES:
            path = getattr(self.settings, attr)
            self.tools[name] = self._probe_tool(name, path, required, version_args)
        self.tools["tvm-python"] = self._probe_tvm()
        self.tools["ghidra"] = self._probe_ghidra()
        self.tools["yara-x"] = self._probe_yara()
        self.tools["python-deps"] = self._probe_python_deps()
        self.features = self._compute_features()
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
            run = run_process([str(path), *version_args], cwd=self.settings.repo, timeout=PROBE_TIMEOUT)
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

    def _probe_tvm(self) -> Tool:
        py = self.settings.tvm_python
        tool = Tool(name="tvm-python", path=py, required=False)
        if py is None or not py.is_file():
            tool.detail = "tvm venv python not found"
            return tool
        code = "import capstone,llvmlite;print(capstone.__version__)"
        try:
            run = run_process([str(py), "-c", code], cwd=self.settings.repo, timeout=PROBE_TIMEOUT)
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

    def _probe_ghidra(self) -> Tool:
        install = self.settings.ghidra
        tool = Tool(name="ghidra", path=install, required=False)
        if install is None:
            tool.detail = "not found; xa fd downloads it into tools/ghidra on first PE32 use"
            return tool
        launcher = ghidra.launcher(install)
        if not launcher.is_file():
            tool.status = "failed"
            tool.detail = f"{launcher} is missing"
            return tool
        java = ghidra.find_java(self.settings)
        tool.status = "ok"
        tool.version = ghidra.version(install) or "unknown"
        local = (self.settings.repo / ghidra.LOCAL_REL).resolve()
        notes = [
            "package-local tools/ghidra"
            if install.resolve() == local
            else "from XA_GHIDRA/GHIDRA_HOME"
        ]
        if java is None:
            notes.append("JDK 21+ missing; first PE32 run downloads it into tools/jdk")
        tool.detail = "; ".join(notes)
        return tool

    def _probe_yara(self) -> Tool:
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

    def _probe_python_deps(self) -> Tool:
        import importlib.util

        tool = Tool(name="python-deps", path=None, required=True)
        missing = [dep for dep in PYTHON_DEPS if importlib.util.find_spec(dep) is None]
        if missing:
            tool.status = "failed"
            tool.detail = "missing: " + ", ".join(missing)
            return tool
        tool.status = "ok"
        tool.version = platform.python_version()
        return tool

    # -- features --------------------------------------------------------
    def _compute_features(self) -> dict[str, bool]:
        s = self.settings
        vmp_path = self.tools["vmp-unpack"].path
        vmp_catalogs: list[Path] = []
        if vmp_path is not None:
            vmp_catalogs.append(vmp_path.parent / "vmp-unpack" / "catalog")
        vmp_catalogs += [
            s.repo / "bin" / "vmp-unpack" / "catalog",
            s.repo / "3rdparty" / "vmp-lazy-unpack" / "catalog",
        ]
        vmp_catalog = _first_dir(*vmp_catalogs)
        unthemidator_dir = (
            self.tools["unthemidator"].path.parent
            if self.tools["unthemidator"].path
            else None
        )
        emu_pe = False
        if self.tools["xa-emu"].status == "ok" and self.tools["xa-emu"].path:
            emu_pe = bool(self._emu_capabilities().get("pe"))

        return {
            "native_decompile": self.tools["fast-decomp"].status == "ok",
            "emu_pe": emu_pe,
            "emu_unicorn": importlib.util.find_spec("unicorn") is not None,
            "pe_unpack_vmp": self.tools["vmp-unpack"].status == "ok"
            and vmp_catalog is not None
            and (vmp_catalog / "catalog.json").is_file()
            and (vmp_catalog / "ntdll.dll").is_file(),
            "pe_unpack_themida": self.tools["unthemidator"].status == "ok"
            and unthemidator_dir is not None
            and (unthemidator_dir / "catalog.json").is_file()
            and (unthemidator_dir / "catalog_32.json").is_file(),
            "tvm_devirt": self.tools["tvm-python"].status == "ok",
            "android": self.tools["rust_ASC"].status == "ok",
            "yara": self.tools["yara-x"].status == "ok",
        }

    def _emu_capabilities(self) -> dict:
        if self._capabilities:
            return self._capabilities
        path = self.tools["xa-emu"].path
        if path is None:
            return {}
        try:
            run = run_process(
                [str(path), "--capabilities", "--json"], cwd=self.settings.repo, timeout=PROBE_TIMEOUT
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
        }

    # -- adapter helpers -------------------------------------------------
    def path(self, name: str) -> Path:
        """Tool path, or a GateError naming the missing tool."""
        self.probe()
        tool = self.tools.get(name)
        if tool is None or tool.path is None or tool.status != "ok":
            reason = tool.detail if tool else "unknown tool"
            raise GateError(f"tool.{name}", f"{name} unavailable ({reason})", result="not_run", code="tool.missing")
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


def _first_dir(*candidates: Path) -> Path | None:
    return next((path for path in candidates if path.is_dir()), None)


def _first_line(text: str) -> str:
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:120]
    return ""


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
        f"xenoanalyzer {report['version']}  python {report['python']}",
        f"repo: {report['repo']}",
        "",
        f"{'tool':<16} {'status':<8} {'req':<4} {'version':<34} path",
    ]
    for tool in report["tools"]:
        lines.append(
            f"{tool['name']:<16} {tool['status']:<8} {'yes' if tool['required'] else 'no':<4} "
            f"{(tool['version'] or '-'):<34} {tool['path'] or tool['detail'] or '-'}"
        )
    lines.append("")
    lines.append("features:")
    for name, value in report["features"].items():
        lines.append(f"  {name:<18} {'on' if value else 'off'}")
    lines.append("")
    lines.append("ok" if report["ok"] else "MISSING REQUIRED TOOLS")
    return "\n".join(lines)


def default_settings() -> Settings:
    return Settings.load()


__all__ = [
    "Tool",
    "Toolchain",
    "doctor",
    "format_report",
    "is_ok",
    "default_settings",
]
