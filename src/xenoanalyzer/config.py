"""Settings: env > config/xenoanalyzer.toml > auto-discovery > built-in defaults."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

try:  # Python 3.11+ has tomllib; pyproject requires 3.12
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

DEFAULT_TIMEOUT = 300
DEFAULT_UNPACK_TIMEOUT = 900
DEFAULT_DEVIRT_VERIFY_TIMEOUT = 1800

TOOL_SPEC_DEFAULTS: dict[str, dict[str, Any]] = {
    "rust_ASC": {
        "config_key": "rust_asc",
        "env_vars": ("XA_RUST_ASC",),
        "auto_paths": (
            "bin/rust_ASC{exe}",
            "3rdparty/rust_ASC/target/release/rust_ASC{exe}",
        ),
    },
    "vmp-unpack": {
        "config_key": "vmp_unpack",
        "env_vars": ("XA_VMP_UNPACK",),
        "auto_paths": (
            "bin/vmp-unpack{exe}",
            "3rdparty/vmp-lazy-unpack/artifacts/release/vmp-unpack{exe}",
            "3rdparty/vmp-lazy-unpack/target/release/vmp-unpack{exe}",
        ),
    },
    "unthemidator": {
        "config_key": "unthemidator",
        "env_vars": ("XA_UNTHEMIDATOR",),
        "auto_paths": (
            "bin/unthemidator{exe}",
            "rglob:3rdparty/unthemidator/build:unthemidator{exe}",
        ),
    },
    "xa-emu": {
        "config_key": "xa_emu",
        "env_vars": ("XA_EMU",),
        "auto_paths": (
            "bin/xa-emu{exe}",
            "tools/xa-emu/target/release/xa-emu{exe}",
        ),
    },
    "xa-harness": {
        "config_key": "xa_harness",
        "env_vars": ("XA_HARNESS",),
        "auto_paths": (
            "bin/xa-harness{exe}",
            "tools/xa-harness/target/release/xa-harness{exe}",
        ),
    },
    "tvm-python": {
        "config_key": "tvm_python",
        "env_vars": ("XA_TVM_PYTHON",),
        "auto_paths": (
            ".venvs/tvm/Scripts/python.exe",
            ".venvs/tvm/bin/python",
        ),
    },
    "tvm-root": {
        "config_key": "tvm_root",
        "env_vars": ("XA_TVM_ROOT",),
        "auto_paths": ("3rdparty/tvm-recover",),
    },
    "capa": {
        "config_key": "capa",
        "env_vars": ("XA_CAPA",),
        "auto_paths": (
            "bin/capa_cli{exe}",
            "bin/capa{exe}",
            "3rdparty/capa-rs/target/release/examples/capa_cli{exe}",
            "3rdparty/capa-rs/target/release/capa_cli{exe}",
        ),
    },
    "capa-rules": {
        "config_key": "capa_rules",
        "env_vars": ("XA_CAPA_RULES",),
        "auto_paths": (
            "3rdparty/capa-rs/rules",
            "3rdparty/capa-rs/rules-files",
            "bin/capa-rules",
            "rules/capa",
        ),
    },
    "capa-sigs": {
        "config_key": "capa_sigs",
        "env_vars": ("XA_CAPA_SIGS",),
        "auto_paths": (
            "3rdparty/capa-rs/flirt-sigs",
            "3rdparty/capa-rs/sigs",
            "bin/flirt-sigs",
        ),
    },
    "mashbox-decomp": {
        "config_key": "mashbox_decomp",
        "env_vars": ("XA_MASHBOX_DECOMP",),
        "auto_paths": (
            "bin/mashbox-decomp{exe}",
            "3rdparty/mashbox-decomp/target/release/fast-decomp{exe}",
        ),
    },
    "droidsaw": {
        "config_key": "droidsaw",
        "env_vars": ("XA_DROIDSAW",),
        "auto_paths": (
            "bin/droidsaw{exe}",
            "3rdparty/droidsaw/target/release/droidsaw{exe}",
        ),
    },
    "apkparser": {
        "config_key": "apkparser",
        "env_vars": ("XA_APKPARSER",),
        "auto_paths": (
            "bin/apkparser{exe}",
            "3rdparty/apk-parser/apkparser-rs/target/release/apkparser{exe}",
        ),
    },
}


def _repo_root() -> Path:
    # <repo>/src/xenoanalyzer/config.py
    return Path(__file__).resolve().parents[2]


def _exe_suffix() -> str:
    return ".exe" if sys.platform == "win32" else ""


@dataclass(frozen=True)
class Settings:
    repo: Path
    workspaces: Path
    timeout_sec: int
    unpack_timeout_sec: int
    devirt_verify_timeout_sec: int
    raw_toml: dict[str, Any] = field(default_factory=dict)
    tool_paths: dict[str, Path | None] = field(
        default_factory=dict, repr=False, compare=False
    )
    workspaces_explicit: bool = True

    def workspace_root_for(
        self, sample: str | Path, override: str | Path | None = None
    ) -> Path:
        if override:
            return Path(override).expanduser()
        if self.workspaces_explicit:
            return self.workspaces
        return Path(sample).expanduser().resolve().parent

    @classmethod
    def load(cls) -> "Settings":
        root = _repo_root()
        # A wheel install has no pyproject.toml beside the package; keep user
        # workspaces and tool defaults out of the ephemeral site-packages tree.
        installed = not (root / "pyproject.toml").is_file()
        default_base = Path.home() / ".xenoanalyzer" if installed else root
        home = _path(os.environ.get("XA_HOME"))
        base = home or default_base
        toml = _read_toml(base / "config" / "xenoanalyzer.toml")
        repo = _path(os.environ.get("XA_HOME") or toml.get("repo")) or base
        repo = repo.resolve()
        if installed and home is None:
            repo.mkdir(parents=True, exist_ok=True)

        explicit_workspaces = _path(
            os.environ.get("XA_WORKSPACES") or toml.get("workspaces")
        )
        workspaces = explicit_workspaces or (repo / "workspaces")

        return cls(
            repo=repo,
            workspaces=workspaces,
            timeout_sec=_int(
                os.environ.get("XA_TIMEOUT_SEC") or toml.get("timeout_sec"),
                DEFAULT_TIMEOUT,
            ),
            unpack_timeout_sec=_int(
                os.environ.get("XA_UNPACK_TIMEOUT_SEC")
                or toml.get("unpack_timeout_sec"),
                DEFAULT_UNPACK_TIMEOUT,
            ),
            devirt_verify_timeout_sec=_int(
                os.environ.get("XA_DEVIRT_VERIFY_TIMEOUT_SEC")
                or toml.get("devirt_verify_timeout_sec"),
                DEFAULT_DEVIRT_VERIFY_TIMEOUT,
            ),
            raw_toml=toml,
            workspaces_explicit=explicit_workspaces is not None,
        )

    # -- generic resolution ----------------------------------------------
    def resolve_tool(self, spec: Any) -> Path | None:
        name = str(getattr(spec, "name"))
        if name in self.tool_paths:
            return self.tool_paths[name]
        candidates: list[Any] = []
        for var in getattr(spec, "env_vars", ()) or ():
            value = os.environ.get(var)
            if value:
                candidates.append(value)
        config_key = getattr(spec, "config_key", None)
        if config_key:
            candidates.append(self.raw_toml.get(config_key))
        tools_cfg = self.raw_toml.get("tools") or {}
        if isinstance(tools_cfg, dict):
            entry = tools_cfg.get(name)
            if isinstance(entry, dict):
                candidates.append(entry.get("path"))
        for entry in getattr(spec, "auto_paths", ()) or ():
            for path in self._expand_auto(str(entry)):
                candidates.append(path)
        result = _pick(*candidates)
        self.tool_paths[name] = result
        return result

    def resolve_dir(
        self,
        config_key: str,
        env_vars: tuple[str, ...],
        auto_paths: tuple[str, ...],
    ) -> Path | None:
        cache_key = f"dir:{config_key}"
        if cache_key in self.tool_paths:
            return self.tool_paths[cache_key]
        candidates: list[Any] = []
        for var in env_vars:
            value = os.environ.get(var)
            if value:
                candidates.append(value)
        candidates.append(self.raw_toml.get(config_key))
        for entry in auto_paths:
            for path in self._expand_auto(str(entry)):
                candidates.append(path)
        result = None
        for raw in candidates:
            path = _path(raw)
            if path is not None and path.is_dir():
                result = path
                break
        self.tool_paths[cache_key] = result
        return result

    def _expand_auto(self, entry: str) -> list[Path]:
        exe = _exe_suffix()
        if entry.startswith("rglob:"):
            parts = entry.split(":", 2)
            if len(parts) == 3:
                root = self.repo / parts[1]
                name = parts[2].replace("{exe}", exe)
                return _rglob_first(root, name)
        return [self.repo / entry.replace("{exe}", exe)]

    # -- typed accessors -------------------------------------------------
    def _resolve_named_tool(self, name: str) -> Path | None:
        defaults = TOOL_SPEC_DEFAULTS[name]
        spec = SimpleNamespace(
            name=name,
            config_key=defaults["config_key"],
            env_vars=tuple(defaults["env_vars"]),
            auto_paths=tuple(defaults["auto_paths"]),
        )
        return self.resolve_tool(spec)

    def _resolve_named_dir(self, name: str) -> Path | None:
        defaults = TOOL_SPEC_DEFAULTS[name]
        return self.resolve_dir(
            defaults["config_key"],
            tuple(defaults["env_vars"]),
            tuple(defaults["auto_paths"]),
        )

    @property
    def rust_asc(self) -> Path | None:
        return self._resolve_named_tool("rust_ASC")

    @property
    def vmp_unpack(self) -> Path | None:
        return self._resolve_named_tool("vmp-unpack")

    @property
    def unthemidator(self) -> Path | None:
        return self._resolve_named_tool("unthemidator")

    @property
    def xa_emu(self) -> Path | None:
        return self._resolve_named_tool("xa-emu")

    @property
    def xa_harness(self) -> Path | None:
        return self._resolve_named_tool("xa-harness")

    @property
    def tvm_root(self) -> Path | None:
        return self._resolve_named_dir("tvm-root")

    @property
    def tvm_python(self) -> Path | None:
        return self._resolve_named_tool("tvm-python")

    @property
    def tvm_msvc_bin(self) -> Path | None:
        return _path(
            os.environ.get("TVM_MSVC_BIN") or self.raw_toml.get("tvm_msvc_bin")
        )

    @property
    def capa(self) -> Path | None:
        return self._resolve_named_tool("capa")

    @property
    def capa_rules(self) -> Path | None:
        return self._resolve_named_dir("capa-rules")

    @property
    def capa_sigs(self) -> Path | None:
        return self._resolve_named_dir("capa-sigs")

    @property
    def mashbox_decomp(self) -> Path | None:
        return self._resolve_named_tool("mashbox-decomp")

    @property
    def droidsaw(self) -> Path | None:
        return self._resolve_named_tool("droidsaw")

    @property
    def apkparser(self) -> Path | None:
        return self._resolve_named_tool("apkparser")


def _read_toml(path: Path) -> dict:
    if tomllib is None or not path.is_file():
        return {}
    try:
        with open(path, "rb") as fh:
            loaded = tomllib.load(fh)
    except (OSError, ValueError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def _path(value: str | Path | None) -> Path | None:
    if not value:
        return None
    return Path(str(value)).expanduser()


def _pick(*candidates: str | Path | None) -> Path | None:
    """First candidate that names an existing path; else None."""
    for raw in candidates:
        p = _path(raw)
        if p is not None and p.exists():
            return p
    return None


def _rglob_first(root: Path, name: str) -> list[Path]:
    if not root.is_dir():
        return []
    try:
        return sorted(root.rglob(name))
    except OSError:
        return []


def _int(value, default: int) -> int:
    try:
        out = int(value)
    except (TypeError, ValueError):
        return default
    return out
