#!/usr/bin/env python3
"""Package the prebuilt Windows x64 native tools as a download bundle."""

from __future__ import annotations

import argparse
import hashlib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT / "vendor" / "xanalyzer-tools-win64.zip"
TVM_ROOT = ROOT / "3rdparty" / "tvm-recover"
TVM_IGNORE = {".git", "__pycache__", ".venv", "artifacts", "scratch"}
FILES = (
    "bin/fast-decomp.exe",
    "bin/xa-emu.exe",
    "bin/rust_ASC.exe",
    "bin/vmp-unpack.exe",
    "bin/unthemidator.exe",
    "bin/catalog.json",
    "bin/catalog_32.json",
    "bin/vmp-unpack/catalog/catalog.json",
    "bin/vmp-unpack/catalog/catalog_32.json",
    "bin/vmp-unpack/catalog/ntdll.dll",
    "bin/vmp-unpack/catalog/ntdll_32.dll",
)


def tvm_files() -> list[tuple[Path, str]]:
    if not (TVM_ROOT / "requirements.txt").is_file():
        raise FileNotFoundError(f"{TVM_ROOT} is not a tvm-recover checkout")
    files = []
    for path in sorted(TVM_ROOT.rglob("*")):
        if not path.is_file() or path.suffix == ".pyc":
            continue
        relative = path.relative_to(TVM_ROOT)
        if TVM_IGNORE.intersection(relative.parts):
            continue
        files.append((path, f"tvm-recover/{relative.as_posix()}"))
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Package XenoAnalyzer's native tools.")
    parser.add_argument(
        "--out",
        type=Path,
        default=DEFAULT_OUT,
        help=f"bundle path (default: {DEFAULT_OUT})",
    )
    parser.add_argument("--force", action="store_true", help="overwrite a custom --out bundle")
    args = parser.parse_args(argv)

    out = args.out.resolve()
    if out == DEFAULT_OUT.resolve():
        # Old clients download this path with a pinned sha256; never replace it.
        parser.error(
            f"{out} is the published legacy bundle; pass --out with a new file name "
            "(restore it with: git checkout -- vendor/xanalyzer-tools-win64.zip)"
        )

    paths = [ROOT / name for name in FILES]
    missing = [name for name, path in zip(FILES, paths) if not path.is_file()]
    if missing:
        parser.error("missing files (build them first): " + ", ".join(missing))

    if out.exists() and not args.force:
        parser.error(f"{out} exists; publish a new path or pass --force")
    try:
        tvm = tvm_files()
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
        for path, arcname in tvm:
            archive.write(path, arcname)

    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    print(f"bundle: {out}")
    print(f"bytes : {out.stat().st_size}")
    print(f"sha256: {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
