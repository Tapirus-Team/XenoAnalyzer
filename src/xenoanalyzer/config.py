"""Settings: env > config/xenoanalyzer.toml > auto-discovery > built-in defaults."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

try:  # Python 3.11+ has tomllib; pyproject requires 3.12
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

DEFAULT_TIMEOUT = 300
DEFAULT_UNPACK_TIMEOUT = 900
DEFAULT_DEVIRT_VERIFY_TIMEOUT = 1800


def _repo_root() -> Path:
    # <repo>/src/xenoanalyzer/config.py
    return Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Settings:
    repo: Path
    workspaces: Path
    fast_decomp: Path | None
    rust_asc: Path | None
    vmp_unpack: Path | None
    unthemidator: Path | None
    xa_emu: Path | None
    ghidra: Path | None
    tvm_root: Path | None
    tvm_python: Path | None
    tvm_msvc_bin: Path | None
    timeout_sec: int
    unpack_timeout_sec: int
    devirt_verify_timeout_sec: int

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

        workspaces = _path(os.environ.get("XA_WORKSPACES") or toml.get("workspaces")) or (
            repo / "workspaces"
        )

        fast_decomp = _pick(
            os.environ.get("XA_FASTDECOMP"),
            toml.get("fast_decomp"),
            repo / "bin" / "fast-decomp.exe",
            repo / "3rdparty" / "fast-decomp" / "target" / "release" / "fast-decomp.exe",
        )
        rust_asc = _pick(
            os.environ.get("XA_RUST_ASC"),
            toml.get("rust_asc"),
            repo / "bin" / "rust_ASC.exe",
            repo / "3rdparty" / "rust_ASC" / "target" / "release" / "rust_ASC.exe",
        )
        vmp_unpack = _pick(
            os.environ.get("XA_VMP_UNPACK"),
            toml.get("vmp_unpack"),
            repo / "bin" / "vmp-unpack.exe",
            repo / "3rdparty" / "vmp-lazy-unpack" / "artifacts" / "release" / "vmp-unpack.exe",
            repo / "3rdparty" / "vmp-lazy-unpack" / "target" / "release" / "vmp-unpack.exe",
        )
        unthemidator = _pick(
            os.environ.get("XA_UNTHEMIDATOR"),
            toml.get("unthemidator"),
            repo / "bin" / "unthemidator.exe",
            *_rglob_first(
                repo / "3rdparty" / "unthemidator" / "build", "unthemidator.exe"
            ),
        )
        xa_emu = _pick(
            os.environ.get("XA_EMU"),
            toml.get("xa_emu"),
            repo / "bin" / "xa-emu.exe",
            repo / "tools" / "xa-emu" / "target" / "release" / "xa-emu.exe",
        )
        ghidra = _pick(
            os.environ.get("XA_GHIDRA"),
            os.environ.get("GHIDRA_HOME"),
            os.environ.get("GHIDRA_INSTALL_DIR"),
            toml.get("ghidra"),
            repo / "tools" / "ghidra",
        )
        tvm_root = _pick(
            os.environ.get("XA_TVM_ROOT"),
            toml.get("tvm_root"),
            repo / "3rdparty" / "tvm-recover",
        )
        tvm_python = _pick(
            os.environ.get("XA_TVM_PYTHON"),
            toml.get("tvm_python"),
            repo / ".venvs" / "tvm" / "Scripts" / "python.exe",
        )
        tvm_msvc_bin = _path(os.environ.get("TVM_MSVC_BIN") or toml.get("tvm_msvc_bin"))

        return cls(
            repo=repo,
            workspaces=workspaces,
            fast_decomp=fast_decomp,
            rust_asc=rust_asc,
            vmp_unpack=vmp_unpack,
            unthemidator=unthemidator,
            xa_emu=xa_emu,
            ghidra=ghidra,
            tvm_root=tvm_root if tvm_root and tvm_root.is_dir() else None,
            tvm_python=tvm_python,
            tvm_msvc_bin=tvm_msvc_bin,
            timeout_sec=_int(os.environ.get("XA_TIMEOUT_SEC") or toml.get("timeout_sec"), DEFAULT_TIMEOUT),
            unpack_timeout_sec=_int(
                os.environ.get("XA_UNPACK_TIMEOUT_SEC") or toml.get("unpack_timeout_sec"),
                DEFAULT_UNPACK_TIMEOUT,
            ),
            devirt_verify_timeout_sec=_int(
                os.environ.get("XA_DEVIRT_VERIFY_TIMEOUT_SEC")
                or toml.get("devirt_verify_timeout_sec"),
                DEFAULT_DEVIRT_VERIFY_TIMEOUT,
            ),
        )


def _read_toml(path: Path) -> dict:
    if tomllib is None or not path.is_file():
        return {}
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    except (OSError, ValueError):
        return {}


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
