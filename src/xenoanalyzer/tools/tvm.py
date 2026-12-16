"""tvm-recover runner: venv python, engine/ cwd, MSVC link.exe ahead of Git's."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from ..errors import GateError, ToolError
from ..util import ToolRun, run_process

BRIDGE = Path(__file__).with_name("tvm_bridge.py")
BRIDGE_TIMEOUT = 3600
SCAN_TIMEOUT = 900


def python_path(settings) -> Path:
    py = settings.tvm_python
    if py is None or not py.is_file():
        raise GateError(
            "tvm.python",
            f"tvm venv python not found ({py}); run scripts/build_tools.py",
            result="not_run",
            code="tvm.python",
        )
    return py


def engine_dir(settings) -> Path:
    root = settings.tvm_root
    if root is None:
        raise GateError("tvm.root", "tvm-recover checkout not found", result="not_run", code="tvm.root")
    engine = Path(root) / "engine"
    if not engine.is_dir():
        raise GateError(
            "tvm.root", f"engine/ missing under {root}", result="not_run", code="tvm.root"
        )
    return engine


def msvc_bin(settings) -> Path | None:
    configured = settings.tvm_msvc_bin
    if configured is not None and Path(configured).is_dir():
        return Path(configured)
    return _find_msvc_bin()


def base_env(settings, *, require_msvc: bool = False) -> dict[str, str]:
    """PYTHONPATH=engine, venv Scripts and (optionally) MSVC bin first on PATH."""
    env = dict(os.environ)
    py = python_path(settings)
    engine = engine_dir(settings)
    env["PYTHONPATH"] = str(engine) + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    path_parts = [str(py.parent)]
    msvc = msvc_bin(settings)
    if msvc is None and require_msvc:
        raise GateError(
            "tvm.msvc",
            "MSVC bin not found (vswhere); set TVM_MSVC_BIN",
            result="not_run",
            code="tvm.msvc",
        )
    if msvc is not None:
        path_parts.append(str(msvc))
    env["PATH"] = os.pathsep.join(path_parts + [env.get("PATH", "")])
    env["TVM_ROOT"] = str(settings.tvm_root or "")
    # Git ships a link.exe; make sure the one on PATH is MSVC's.
    if require_msvc:
        found = shutil.which("link.exe", path=env["PATH"])
        if not found or "Microsoft Visual Studio" not in found:
            raise GateError(
                "tvm.msvc",
                f"link.exe resolves to {found!r}, not MSVC's",
                result="not_run",
                code="tvm.msvc",
            )
    return env


def run_bridge(
    settings,
    args: list[str],
    *,
    timeout: int = BRIDGE_TIMEOUT,
    log_path=None,
    steps: int | None = None,
    blocks: int | None = None,
    env_extra: dict[str, str] | None = None,
) -> ToolRun:
    """Run tvm_bridge.py inside the tvm venv with ``engine/`` as cwd."""
    env = base_env(settings)
    if steps:
        env["TVM_STEPS"] = str(int(steps))
    if blocks:
        env["TVM_BLOCKS"] = str(int(blocks))
    if env_extra:
        env.update(env_extra)
    argv = [str(python_path(settings)), str(BRIDGE), *args]
    return run_process(
        argv,
        cwd=engine_dir(settings),
        timeout=timeout,
        env=env,
        log_path=log_path,
        check=False,
    )


def run_write_devirt(
    settings,
    module: str | Path,
    listings: str | Path,
    out: str | Path,
    *,
    opt: int = 0,
    mem: str = "sealed",
    timeout: int = 1800,
    log_path=None,
) -> ToolRun:
    """Call write-devirt.ps1 (payload -> inject -> miniload -> differential)."""
    if mem not in ("sealed", "absolute"):
        raise GateError("tvm.mem", f"mem must be sealed|absolute, got {mem!r}", code="bad-param")
    if opt not in (0, 1, 2, 3):
        raise GateError("tvm.opt", f"opt must be 0..3, got {opt!r}", code="bad-param")
    env = base_env(settings, require_msvc=True)
    script = Path(settings.tvm_root) / "write-devirt.ps1"
    if not script.is_file():
        raise GateError("tvm.write_devirt", f"missing {script}", result="not_run", code="tvm.write_devirt")
    argv = [
        "powershell",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(script),
        "-Module",
        str(module),
        "-Listings",
        str(listings),
        "-Out",
        str(out),
        "-Opt",
        str(opt),
        "-Mem",
        mem,
    ]
    return run_process(
        argv,
        cwd=settings.tvm_root,
        timeout=timeout,
        env=env,
        log_path=log_path,
        check=False,
    )


def _find_msvc_bin() -> Path | None:
    candidates = []
    for name in ("ProgramFiles(x86)", "ProgramFiles"):
        base = os.environ.get(name)
        if base:
            candidates.append(Path(base) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe")
    vswhere = next((path for path in candidates if path.is_file()), None)
    if vswhere is None:
        return None
    try:
        run = run_process(
            [str(vswhere), "-latest", "-products", "*", "-property", "installationPath"], timeout=30
        )
    except ToolError:
        return None
    lines = [line.strip() for line in run.stdout.splitlines() if line.strip()]
    if not lines:
        return None
    msvc_root = Path(lines[0]) / "VC" / "Tools" / "MSVC"
    if not msvc_root.is_dir():
        return None
    for version in sorted((p for p in msvc_root.iterdir() if p.is_dir()), reverse=True):
        host = version / "bin" / "Hostx64" / "x64"
        if host.is_dir():
            return host
    return None
