#!/usr/bin/env python3
"""Package the prebuilt Windows x64 native tools as a download bundle."""

from __future__ import annotations

import argparse
import hashlib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT / "dist" / "xenoanalyzer-tools-win64-complete.zip"
TVM_ROOT = ROOT / "3rdparty" / "tvm-recover"
TVM_IGNORE = {".git", "__pycache__", ".venv", "artifacts", "scratch"}
CAPA_RULES_ROOT = ROOT / "3rdparty" / "capa-rs" / "rules"
CAPA_RULES_IGNORE = {".git", ".github", "__pycache__"}
CAPA_SIGS_ROOT = ROOT / "3rdparty" / "capa-rs" / "flirt-sigs"
CAPA_SIGS_IGNORE = {".git", "__pycache__"}
FILES = (
    "bin/mashbox-decomp.exe",
    "bin/xa-emu.exe",
    "bin/xa-harness.exe",
    "bin/rust_ASC.exe",
    "bin/vmp-unpack.exe",
    "bin/unthemidator.exe",
    "bin/apkparser.exe",
    "bin/capa_cli.exe",
    "bin/droidsaw.exe",
    "bin/catalog.json",
    "bin/catalog_32.json",
    "bin/vmp-unpack/catalog/catalog.json",
    "bin/vmp-unpack/catalog/catalog_32.json",
    "bin/vmp-unpack/catalog/ntdll.dll",
    "bin/vmp-unpack/catalog/ntdll_32.dll",
)


def tree_files(source: Path, arc_root: str, ignore: set[str]) -> list[tuple[Path, str]]:
    if not source.is_dir():
        raise FileNotFoundError(f"{source} is not a directory")
    files = []
    for path in sorted(source.rglob("*")):
        if not path.is_file() or path.suffix == ".pyc":
            continue
        relative = path.relative_to(source)
        if ignore.intersection(relative.parts):
            continue
        files.append((path, f"{arc_root}/{relative.as_posix()}"))
    return files


def tvm_files() -> list[tuple[Path, str]]:
    return tree_files(TVM_ROOT, "tvm-recover", TVM_IGNORE)


def capa_rule_files() -> list[tuple[Path, str]]:
    return tree_files(CAPA_RULES_ROOT, "bin/capa-rules", CAPA_RULES_IGNORE)


def capa_sig_files() -> list[tuple[Path, str]]:
    return tree_files(CAPA_SIGS_ROOT, "bin/flirt-sigs", CAPA_SIGS_IGNORE)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Package XenoAnalyzer's native tools.")
    parser.add_argument(
        "--out",
        type=Path,
        default=DEFAULT_OUT,
        help=f"bundle path (default: {DEFAULT_OUT})",
    )
    parser.add_argument("--force", action="store_true", help="overwrite an existing bundle")
    args = parser.parse_args(argv)

    out = args.out.resolve()
    paths = [ROOT / name for name in FILES]
    missing = [name for name, path in zip(FILES, paths) if not path.is_file()]
    if missing:
        parser.error("missing files (build them first): " + ", ".join(missing))

    if out.exists() and not args.force:
        parser.error(f"{out} exists; pass --force to overwrite")
    try:
        tvm = tvm_files()
        capa_rules = capa_rule_files()
        capa_sigs = capa_sig_files()
    except FileNotFoundError as exc:
        parser.error(str(exc))
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, path in zip(FILES, paths):
            archive.write(path, name)
        modules = ROOT / "bin" / "modules"
        if modules.is_dir():
            entries = [path for path in sorted(modules.rglob("*")) if path.is_file()]
            for path in entries:
                archive.write(path, path.relative_to(ROOT).as_posix())
            if not entries:
                archive.writestr("bin/modules/", "")
        for path, arcname in (*capa_rules, *capa_sigs, *tvm):
            archive.write(path, arcname)

    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    print(f"bundle: {out}")
    print(f"bytes : {out.stat().st_size}")
    print(f"sha256: {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
