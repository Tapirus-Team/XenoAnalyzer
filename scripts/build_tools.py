#!/usr/bin/env python3
"""Build the bundled native tools and copy them into bin/."""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "bin"
EXE = ".exe"
YARA_PIN = "yara-x==1.23.0"
LLVMLITE_PIN = "llvmlite==0.50.0"


class BuildError(RuntimeError):
    pass


def run(argv: list[object], cwd: Path = ROOT, *, capture: bool = False) -> subprocess.CompletedProcess:
    command = [str(part) for part in argv]
    try:
        result = subprocess.run(
            command,
            cwd=str(cwd),
            text=True,
            capture_output=capture,
            check=False,
        )
    except FileNotFoundError as exc:
        raise BuildError(f"{command[0]} not found") from exc
    if result.returncode != 0 and not capture:
        raise BuildError(f"{' '.join(command)} exited {result.returncode}")
    return result


def venv_python(repo: Path) -> Path:
    return repo / ".venv" / "Scripts" / "python.exe"


def copy_tool(source: Path, name: str) -> None:
    if not source.is_file():
        raise BuildError(f"{source} not found after build")
    BIN.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, BIN / name)


def build_rust_asc() -> None:
    work = ROOT / "3rdparty" / "rust_ASC"
    run(["git", "submodule", "update", "--init", "--recursive"], work)
    run(["cargo", "build", "--release"], work)
    copy_tool(work / "target" / "release" / f"rust_ASC{EXE}", f"rust_ASC{EXE}")


VMP_PROJECT_ROOT_OLD = """pub fn project_root() -> PathBuf {
    return PathBuf::from(env!("CARGO_MANIFEST_DIR"));
}"""
VMP_PROJECT_ROOT_NEW = """pub fn project_root() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.join("vmp-unpack");
        }
    }
    return PathBuf::from(env!("CARGO_MANIFEST_DIR"));
}"""


def build_vmp_unpack() -> None:
    work = ROOT / "3rdparty" / "vmp-lazy-unpack"
    patched = ROOT / "build" / "vmp-lazy-unpack"
    if patched.exists():
        shutil.rmtree(patched)
    shutil.copytree(
        work,
        patched,
        ignore=shutil.ignore_patterns(".git", "artifacts", "scratch", "target"),
    )
    run_rs = patched / "source" / "run.rs"
    text = run_rs.read_text(encoding="utf-8")
    if VMP_PROJECT_ROOT_OLD not in text:
        raise BuildError(f"vmp-unpack project_root changed: {run_rs}")
    run_rs.write_text(text.replace(VMP_PROJECT_ROOT_OLD, VMP_PROJECT_ROOT_NEW), encoding="utf-8")
    # vmp-unpack bakes CARGO_MANIFEST_DIR into the binary; patch the copy so the
    # bundled binary reads <exe>/vmp-unpack/catalog instead of the build checkout.
    run(["cargo", "build", "--release", "--manifest-path", str(patched / "Cargo.toml")])
    candidates = (
        patched / "artifacts" / "release" / f"vmp-unpack{EXE}",
        patched / "target" / "release" / f"vmp-unpack{EXE}",
    )
    source = next((path for path in candidates if path.is_file()), None)
    if source is None:
        raise BuildError(f"vmp-unpack{EXE} not found after build")
    copy_tool(source, f"vmp-unpack{EXE}")
    catalog = BIN / "vmp-unpack" / "catalog"
    if catalog.exists():
        shutil.rmtree(catalog)
    shutil.copytree(work / "catalog", catalog)


def x86rc_sources() -> list[str]:
    result = run(
        ["cargo", "tree", "--manifest-path", str(ROOT / "tools" / "xa-emu" / "Cargo.toml")],
        capture=True,
    )
    sources: set[str] = set()
    for line in (result.stdout or "").splitlines():
        if "x86rc-emu v" not in line:
            continue
        match = re.search(r"x86rc-emu v[0-9][^ ]* \(([^)]+)\)", line)
        sources.add(match.group(1) if match else "crates.io/git")
    return sorted(sources)


def build_xa_harness() -> None:
    work = ROOT / "tools" / "xa-harness"
    run(["cargo", "build", "--release"], work)
    copy_tool(work / "target" / "release" / f"xa-harness{EXE}", f"xa-harness{EXE}")


def build_xa_emu() -> None:
    work = ROOT / "tools" / "xa-emu"
    try:
        run(["cargo", "build", "--release"], work)
    except BuildError:
        print("    warning: xa-emu PE build failed; retrying --no-default-features (code-only)")
        run(["cargo", "build", "--release", "--no-default-features"], work)
        print("    warning: xa-emu is code-only: features.emu_pe will be false")
    sources = x86rc_sources()
    if len(sources) > 1:
        raise BuildError(f"x86rc-emu resolved from multiple sources: {', '.join(sources)}")
    if sources:
        print(f"    ok: x86rc-emu source: {sources[0]}")
    copy_tool(work / "target" / "release" / f"xa-emu{EXE}", f"xa-emu{EXE}")


def _find_unthemidator(work: Path) -> Path | None:
    build = work / "build"
    if not build.is_dir():
        return None
    return next(build.rglob(f"unthemidator{EXE}"), None)


def build_unthemidator(rebuild: bool) -> None:
    work = ROOT / "3rdparty" / "unthemidator"
    target = _find_unthemidator(work)
    if target is None or rebuild:
        run(
            ["cmake", "-S", str(work), "-B", str(work / "build"), "-DCMAKE_BUILD_TYPE=Release"],
            ROOT,
        )
        run(["cmake", "--build", str(work / "build"), "--config", "Release", "--parallel"], ROOT)
        target = _find_unthemidator(work)
    else:
        print(f"    skip: reusing {target} (pass --rebuild to force)")
    if target is None:
        raise BuildError(f"unthemidator{EXE} not found after build")
    copy_tool(target, f"unthemidator{EXE}")
    static = work / "static"
    if static.is_dir():
        BIN.mkdir(parents=True, exist_ok=True)
        for path in static.glob("*.json"):
            shutil.copy2(path, BIN / path.name)


def build_capa() -> None:
    work = ROOT / "3rdparty" / "capa-rs"
    if not work.is_dir():
        raise BuildError(f"capa-rs checkout missing: {work}")
    run(["cargo", "build", "--release", "--example", "capa_cli"], work)
    candidates = (
        work / "target" / "release" / "examples" / f"capa_cli{EXE}",
        work / "target" / "release" / f"capa_cli{EXE}",
    )
    source = next((path for path in candidates if path.is_file()), None)
    if source is None:
        raise BuildError(f"capa_cli{EXE} not found after build")
    copy_tool(source, f"capa_cli{EXE}")


def build_mashbox() -> None:
    work = ROOT / "3rdparty" / "mashbox-decomp"
    if not work.is_dir():
        raise BuildError(f"mashbox-decomp checkout missing: {work}")
    run(["cargo", "build", "--release", "-p", "fd-cli"], work)
    copy_tool(work / "target" / "release" / f"fast-decomp{EXE}", f"mashbox-decomp{EXE}")


def build_droidsaw() -> None:
    work = ROOT / "3rdparty" / "droidsaw"
    if not work.is_dir():
        raise BuildError(f"droidsaw checkout missing: {work}")
    install_root = ROOT / "build" / "droidsaw-install"
    run(["cargo", "install", "--locked", "droidsaw", "--root", install_root], ROOT)
    copy_tool(install_root / "bin" / f"droidsaw{EXE}", f"droidsaw{EXE}")


def build_apkparser() -> None:
    work = ROOT / "3rdparty" / "apk-parser" / "apkparser-rs"
    if not work.is_dir():
        raise BuildError(f"apk-parser checkout missing: {work}")
    run(["cargo", "build", "--release"], work)
    copy_tool(work / "target" / "release" / f"apkparser{EXE}", f"apkparser{EXE}")


def install_yara_x() -> None:
    python = venv_python(ROOT)
    if not python.is_file():
        raise BuildError(f"venv python missing: {python} (run scripts/bootstrap.py)")
    try:
        run(["uv", "pip", "install", "--python", python, YARA_PIN], ROOT)
    except BuildError:
        print("    warning: wheel install failed; building yara-x from 3rdparty/yara-x/py")
        run(
            ["uv", "pip", "install", "--python", python, ROOT / "3rdparty" / "yara-x" / "py"],
            ROOT,
        )


def resolve_msvc_bin() -> Path | None:
    candidates = []
    for variable in ("ProgramFiles(x86)", "ProgramFiles"):
        base = os.environ.get(variable)
        if base:
            candidates.append(Path(base) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe")
    vswhere = next((path for path in candidates if path.is_file()), None)
    if vswhere is None:
        return None
    result = run(
        [vswhere, "-latest", "-products", "*", "-property", "installationPath"],
        ROOT,
        capture=True,
    )
    lines = (result.stdout or "").splitlines()
    if not lines or not lines[0].strip():
        return None
    msvc_root = Path(lines[0].strip()) / "VC" / "Tools" / "MSVC"
    if not msvc_root.is_dir():
        return None
    versions = sorted((path for path in msvc_root.iterdir() if path.is_dir()), key=lambda path: path.name, reverse=True)
    if not versions:
        return None
    host = versions[0] / "bin" / "Hostx64" / "x64"
    return host if host.is_dir() else None


def install_tvm_venv() -> None:
    venv = ROOT / ".venvs" / "tvm"
    python = venv / "Scripts" / "python.exe"
    if not python.is_file():
        run(["uv", "venv", "--python", "3.13", venv], ROOT)
    requirements = ROOT / "3rdparty" / "tvm-recover" / "requirements.txt"
    run(
        ["uv", "pip", "install", "--python", python, "-r", requirements, LLVMLITE_PIN, "z3-solver"],
        ROOT,
    )
    msvc = resolve_msvc_bin()
    if msvc is not None:
        print(f"    ok: MSVC bin: {msvc} (export TVM_MSVC_BIN to use it)")
    else:
        print("    warning: MSVC bin not found: devirt verify will report NOT_RUN")


CHECKS = (
    ("mashbox-decomp", True, ["--version"]),
    ("xa-emu", True, ["--version"]),
    ("xa-harness", False, ["--version"]),
    ("rust_ASC", False, ["--help"]),
    ("vmp-unpack", False, None),
    ("unthemidator", False, ["--help"]),
    ("capa_cli", False, ["--version"]),
    ("droidsaw", False, ["--version"]),
    ("apkparser", False, ["--help"]),
)


def check_binaries() -> int:
    BIN.mkdir(parents=True, exist_ok=True)
    missing_required = 0
    for name, required, argv in CHECKS:
        path = BIN / f"{name}{EXE}"
        if not path.is_file():
            label = "MISSING (required)" if required else "missing (optional)"
            print(f"{name:<14} {label}")
            if required:
                missing_required += 1
            continue
        version = "unknown"
        if argv:
            try:
                result = subprocess.run(
                    [str(path), *argv],
                    cwd=str(ROOT),
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                result = None
            if result is not None:
                lines = (result.stdout or "").splitlines() + (result.stderr or "").splitlines()
                first = next((line.strip() for line in lines if line.strip()), "")
                if first:
                    version = first
        print(f"{name:<14} ok    {version}")
    return 1 if missing_required else 0


REBUILD = False

STEPS = (
    ("mashbox-decomp", True, lambda: build_mashbox()),
    ("xa-emu", True, lambda: build_xa_emu()),
    ("xa-harness", False, lambda: build_xa_harness()),
    ("yara-x", True, lambda: install_yara_x()),
    ("rust_ASC", False, lambda: build_rust_asc()),
    ("vmp-unpack", False, lambda: build_vmp_unpack()),
    ("unthemidator", False, lambda: build_unthemidator(REBUILD)),
    ("tvm-venv", False, lambda: install_tvm_venv()),
    ("capa", False, lambda: build_capa()),
    ("droidsaw", False, lambda: build_droidsaw()),
    ("apkparser", False, lambda: build_apkparser()),
)


def main(argv: list[str] | None = None) -> int:
    global REBUILD

    parser = argparse.ArgumentParser(description="Build XenoAnalyzer's bundled native tools.")
    parser.add_argument("--strict", action="store_true", help="fail when an optional tool is unavailable")
    parser.add_argument("--check", action="store_true", help="only inspect bin/")
    parser.add_argument("--rebuild", action="store_true", help="rebuild unthemidator even if it exists")
    parser.add_argument("--only", action="append", default=[], help="comma-separated step names")
    args = parser.parse_args(argv)
    if os.name != "nt":
        parser.error("XenoAnalyzer build scripts currently support Windows x64 only; macOS/Linux are not supported yet")
    REBUILD = args.rebuild

    BIN.mkdir(parents=True, exist_ok=True)
    if args.check:
        return check_binaries()

    only = {item.strip() for group in args.only for item in group.split(",") if item.strip()}
    failures: list[str] = []
    for name, required, action in STEPS:
        if only and name not in only:
            print(f"    skip: {name} (not selected)")
            continue
        print(f"==> {name}")
        try:
            action()
        except BuildError as exc:
            print(f"    warning: {name} failed: {exc}")
            if required:
                print(f"\nbuild_tools failed: {name}", file=sys.stderr)
                return 1
            failures.append(name)
        else:
            print(f"    ok: {name}")

    print(f"\nbin: {BIN}")
    if failures:
        print(f"warning: optional tools unavailable: {', '.join(failures)}")
        print("warning: xa doctor will report the matching features as false; those stages must be NOT_RUN.")
        if args.strict:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
