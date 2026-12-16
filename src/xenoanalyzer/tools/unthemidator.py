"""unthemidator adapter: argv, version detection, imports/vms JSON parsing.

The tool opens ``catalog*.json`` relative to its working directory, so every
run uses ``cwd = <exe dir>`` (the build script copies the catalogs there).
"""

from __future__ import annotations

import re
from pathlib import Path

from ..util import ToolRun, read_json, run_process

NOTE = "unthemidator does not devirtualize; vms.json lists VM entry points"
VERSION_RE = re.compile(r"Detected Themida version:\s*(.+)")


def build_args(
    exe: str | Path,
    sample: str | Path,
    out: str | Path,
    imports_file: str | Path,
    vms_file: str | Path,
    *,
    license_file: str | Path | None = None,
    vm_depth: int = 0,
    no_loader: bool = False,
    no_imp: bool = False,
    no_startup: bool = False,
) -> list[str]:
    argv = [
        str(exe),
        str(sample),
        "--out-file",
        str(out),
        "--imports-file",
        str(imports_file),
        "--vms-file",
        str(vms_file),
    ]
    if license_file:
        argv += ["--license-file", str(license_file)]
    if vm_depth:
        argv += ["--vm-depth", str(int(vm_depth))]
    if no_loader:
        argv.append("--no-loader")
    if no_imp:
        argv.append("--no-imp")
    if no_startup:
        argv.append("--no-startup")
    return argv


def run(
    exe: str | Path,
    sample: str | Path,
    out: str | Path,
    imports_file: str | Path,
    vms_file: str | Path,
    *,
    license_file: str | Path | None = None,
    vm_depth: int = 0,
    no_loader: bool = False,
    no_imp: bool = False,
    no_startup: bool = False,
    log_path: str | Path | None = None,
    timeout: int = 900,
) -> ToolRun:
    exe_path = Path(exe)
    argv = build_args(
        exe_path,
        sample,
        out,
        imports_file,
        vms_file,
        license_file=license_file,
        vm_depth=vm_depth,
        no_loader=no_loader,
        no_imp=no_imp,
        no_startup=no_startup,
    )
    return run_process(
        argv,
        cwd=exe_path.parent,
        timeout=timeout,
        log_path=log_path,
        check=False,
    )


def parse_version(stdout: str) -> str | None:
    match = VERSION_RE.search(stdout or "")
    if not match:
        return None
    return match.group(1).strip() or None


def read_json_array(path: str | Path, what: str) -> dict:
    """Read a JSON array written by unthemidator."""
    target = Path(path)
    if not target.is_file():
        return {"ok": False, "rows": [], "error": f"{what} missing: {target}"}
    try:
        data = read_json(target)
    except (OSError, ValueError) as exc:
        return {"ok": False, "rows": [], "error": f"{what} unreadable: {exc}"}
    if not isinstance(data, list):
        return {"ok": False, "rows": [], "error": f"{what} is not a JSON array"}
    return {"ok": True, "rows": data, "error": None}


def summarize_imports(rows: list[dict]) -> dict:
    modules = {row.get("module", "?") for row in rows}
    ordinals = sum(1 for row in rows if row.get("is_ordinal"))
    return {
        "count": len(rows),
        "modules": len(modules),
        "ordinals": ordinals,
        "named": len(rows) - ordinals,
    }


def summarize_vms(rows: list[dict]) -> dict:
    versions: dict[str, int] = {}
    packed = 0
    for row in rows:
        version = str(row.get("engine_version", "unknown"))
        versions[version] = versions.get(version, 0) + 1
        if row.get("is_packed"):
            packed += 1
    return {
        "count": len(rows),
        "packed": packed,
        "unpacked": len(rows) - packed,
        "versions": versions,
    }
