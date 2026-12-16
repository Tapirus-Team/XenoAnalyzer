"""Install the MCP server entry and the bundled agent skill."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sysconfig
import tempfile
import urllib.request
import zipfile
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

from .errors import XaError
from .util import read_json, sha256_file, write_json

MCP_TIMEOUT_MS = 600_000
SKILLS_DIR = "skills"
SKILL_PREFIX = "xenoanalyzer"
# Pre-rename installs ("xanalyzer") and older split skills ("xenoanalyzer-*") are stale.
LEGACY_PREFIXES = ("xanalyzer", "xenoanalyzer-")
_NAME_RE = re.compile(r"(?m)^name:\s*(\S+)\s*$")
TOOLS = (
    ("fast-decomp.exe", True),
    ("xa-emu.exe", True),
    ("rust_ASC.exe", False),
    ("vmp-unpack.exe", False),
    ("unthemidator.exe", False),
)
TOOL_DATA = ("catalog.json", "catalog_32.json", "modules", "vmp-unpack")
TOOLS_BUNDLE_FILE = "xenoanalyzer-tools-win64.zip"
# The bundle was renamed, so the URL follows main; TOOLS_BUNDLE_SHA256 pins the content.
TOOLS_BUNDLE_URL = (
    "https://raw.githubusercontent.com/Tapirus-Team/XenoAnalyzer/"
    f"main/vendor/{TOOLS_BUNDLE_FILE}"
)
TOOLS_BUNDLE_SHA256 = "e178e41b0607c3881d40eb4a6fc1ea5434a0be5b91baf8347658d2f673f6fffe"
TVM_PYTHON = "3.13"
TVM_LLVMLITE_PIN = "llvmlite==0.50.0"
TVM_EXTRA = ("z3-solver",)


def default_mcp_path() -> Path:
    return Path.home() / ".omp" / "agent" / "mcp.json"


def default_skills_dir() -> Path:
    return Path.home() / ".omp" / "agent" / "skills"


def _ephemeral_python(python: Path) -> bool:
    # uvx installs interpreters under uv/cache/archive-v0; that cache is disposable.
    return "archive-v0" in {part.lower() for part in Path(python).parts}


def mcp_entry(*, python: Path, repo: Path) -> dict[str, Any]:
    return {
        "type": "stdio",
        "command": str(python),
        "args": ["-m", "xenoanalyzer.mcp_server"],
        "env": {"XA_HOME": str(repo)},
        "timeout": MCP_TIMEOUT_MS,
    }


def install_mcp(
    path: Path,
    *,
    python: Path,
    repo: Path,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Merge the xenoanalyzer entry into mcp.json, preserving other servers."""
    path = Path(path).expanduser()
    document: dict[str, Any] = {}
    if path.exists():
        try:
            loaded = read_json(path)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise XaError(f"cannot read {path}: {exc}", code="install.mcp") from exc
        if not isinstance(loaded, dict):
            raise XaError(f"{path} must contain a JSON object", code="install.mcp")
        document = loaded

    servers = document.setdefault("mcpServers", {})
    if not isinstance(servers, dict):
        raise XaError(f"{path}: mcpServers must be an object", code="install.mcp")

    others = sorted(name for name in servers if name != "xenoanalyzer")
    entry = mcp_entry(python=python, repo=repo)
    servers["xenoanalyzer"] = entry
    warning = (
        "interpreter is inside uv's ephemeral cache; install with "
        "`uv tool install` or pass --python"
        if _ephemeral_python(python)
        else None
    )

    backup: Path | None = None
    try:
        if path.exists() and not dry_run:
            backup = path.with_name(f"{path.name}.bak-{datetime.now():%Y%m%d-%H%M%S}")
            shutil.copy2(path, backup)
        if not dry_run:
            write_json(path, document)
    except OSError as exc:
        raise XaError(f"cannot write {path}: {exc}", code="install.mcp") from exc

    return {
        "ok": True,
        "path": str(path),
        "dry_run": dry_run,
        "backup": str(backup) if backup else None,
        "other_servers": others,
        "redundant": [name for name in others if name in {"fast-decomp", "rust_ASC"}],
        "warning": warning,
        "entry": entry,
        "merged": document,
    }


def _extract_zip(archive: Path, dest: Path) -> None:
    root = dest.resolve()
    with zipfile.ZipFile(archive) as bundle:
        for info in bundle.infolist():
            target = (root / info.filename).resolve()
            if target != root and root not in target.parents:
                raise XaError(f"unsafe bundle member: {info.filename}", code="install.tools")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with bundle.open(info) as source, target.open("wb") as output:
                shutil.copyfileobj(source, output)


@contextmanager
def _downloaded_tools(url: str, digest: str) -> Iterator[Path]:
    with tempfile.TemporaryDirectory(prefix="xa-tools-") as tmp:
        archive = Path(tmp) / "tools.zip"
        try:
            with urllib.request.urlopen(url, timeout=120) as response, archive.open("wb") as out:
                shutil.copyfileobj(response, out)
        except (OSError, ValueError) as exc:
            raise XaError(f"cannot download {url}: {exc}", code="install.tools") from exc
        actual = sha256_file(archive)
        if actual != digest:
            raise XaError(
                f"tools bundle sha256 mismatch: expected {digest}, got {actual}",
                code="install.tools",
            )
        root = Path(tmp) / "bundle"
        root.mkdir()
        try:
            _extract_zip(archive, root)
        except (OSError, zipfile.BadZipFile) as exc:
            raise XaError(f"invalid tools bundle: {exc}", code="install.tools") from exc
        yield root


def _source_root(source: Path) -> Path:
    source = Path(source).expanduser()
    if (source / "bin").is_dir():
        return source
    if source.name == "bin" and (source / "fast-decomp.exe").is_file():
        return source.parent
    raise XaError(
        f"tools not found: {source / 'bin'} or {source / 'fast-decomp.exe'}",
        code="install.tools",
    )


def _tvm_source(root: Path) -> Path | None:
    for candidate in (Path(root) / "tvm-recover", Path(root) / "3rdparty" / "tvm-recover"):
        if (candidate / "requirements.txt").is_file():
            return candidate
    return None


def inspect_tools(repo: Path) -> dict[str, Any]:
    repo = Path(repo).expanduser()
    bin_dir = repo / "bin"
    tools = []
    for name, required in TOOLS:
        path = bin_dir / name
        tools.append(
            {"name": name, "required": required, "path": str(path), "present": path.is_file()}
        )
    missing_required = [row["name"] for row in tools if row["required"] and not row["present"]]
    tvm_source = repo / "3rdparty" / "tvm-recover"
    tvm_python = repo / ".venvs" / "tvm" / "Scripts" / "python.exe"
    return {
        "ok": not missing_required,
        "repo": str(repo),
        "bin": str(bin_dir),
        "tools": tools,
        "missing_required": missing_required,
        "missing_optional": [
            row["name"] for row in tools if not row["required"] and not row["present"]
        ],
        "tvm": {
            "source": str(tvm_source),
            "source_present": (tvm_source / "requirements.txt").is_file(),
            "python": str(tvm_python),
            "python_present": tvm_python.is_file(),
        },
    }


def install_tvm_venv(
    repo: Path, *, source: Path | None = None, dry_run: bool = False
) -> dict[str, Any]:
    """Create the Python 3.13 TVM venv and install its pinned dependencies."""
    repo = Path(repo).expanduser()
    source = Path(source).expanduser() if source is not None else repo / "3rdparty" / "tvm-recover"
    requirements = source / "requirements.txt"
    if not requirements.is_file():
        raise XaError(f"tvm source missing: {requirements}", code="install.tvm")
    venv = repo / ".venvs" / "tvm"
    python = venv / "Scripts" / "python.exe"
    probe = [str(python), "-c", "import capstone, llvmlite, z3"]
    if not dry_run and python.is_file():
        run = subprocess.run(probe, capture_output=True, text=True, timeout=120, check=False)
        if run.returncode == 0:
            return {"ok": True, "status": "ready", "venv": str(venv), "python": str(python)}

    uv = shutil.which("uv")
    if uv is None:
        raise XaError("uv not found; install uv or set XA_TVM_PYTHON", code="install.tvm")
    commands = []
    if not python.is_file():
        commands.append([uv, "venv", "--python", TVM_PYTHON, str(venv)])
    commands.append(
        [
            uv,
            "pip",
            "install",
            "--python",
            str(python),
            "-r",
            str(requirements),
            TVM_LLVMLITE_PIN,
            *TVM_EXTRA,
        ]
    )
    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "status": "would-install",
            "venv": str(venv),
            "python": str(python),
            "commands": commands,
        }

    for argv in commands:
        try:
            run = subprocess.run(argv, capture_output=True, text=True, timeout=1800, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise XaError(f"tvm venv command failed: {exc}", code="install.tvm") from exc
        if run.returncode != 0:
            detail = (run.stderr or run.stdout).strip().splitlines()
            raise XaError(
                f"tvm venv command failed: {' '.join(argv)}: {detail[-1] if detail else ''}",
                code="install.tvm",
            )
    run = subprocess.run(probe, capture_output=True, text=True, timeout=120, check=False)
    if run.returncode != 0:
        detail = (run.stderr or run.stdout).strip().splitlines()
        raise XaError(
            f"tvm venv import check failed: {detail[-1] if detail else ''}",
            code="install.tvm",
        )
    return {"ok": True, "status": "installed", "venv": str(venv), "python": str(python)}


def _tvm_plan(
    tvm_source: Path | None, tvm_dest: Path, *, force: bool
) -> tuple[bool, bool, list[Path]]:
    """Return (copy, reuse, conflicts) for installing the TVM source."""
    if tvm_source is None:
        return False, False, []
    if tvm_source.resolve() == tvm_dest.resolve():
        return False, True, []
    if not tvm_dest.exists():
        return True, False, []
    if (tvm_dest / "requirements.txt").is_file() and not force:
        return False, True, []
    if force:
        return True, False, []
    return False, False, [tvm_dest]


def install_ghidra(repo: Path, *, check: bool = False) -> dict[str, Any]:
    """Download Ghidra and Temurin 21 into ``repo/tools`` when missing."""
    from .tools import ghidra

    repo = Path(repo).expanduser()
    local = repo / ghidra.LOCAL_REL
    java = repo / ghidra.JDK_REL / "bin" / ghidra.JAVA_NAME
    present = ghidra.launcher(local).is_file()
    if check:
        return {
            "ok": present,
            "repo": str(repo),
            "ghidra": str(local),
            "ghidra_present": present,
            "version": ghidra.version(local) if present else "",
            "java": str(java),
            "java_present": java.is_file(),
        }
    try:
        installed = ghidra.install(repo)
        java_exe = ghidra.install_java(repo)
    except XaError as exc:
        raise XaError(f"ghidra install failed: {exc.message}", code="install.ghidra") from exc
    return {
        "ok": True,
        "repo": str(repo),
        "ghidra": str(installed),
        "version": ghidra.version(installed),
        "java": str(java_exe),
    }


def install_tools(
    source: Path | None,
    repo: Path,
    *,
    url: str | None = None,
    sha256: str | None = None,
    check: bool = False,
    force: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Copy native tools from a checkout, bundle, or download into ``<repo>/bin``."""
    repo = Path(repo).expanduser()
    if check:
        source_label: str | None = None
        if source is not None:
            try:
                source_label = str(_source_root(source))
            except XaError:
                pass
        return {"dry_run": dry_run, "source": source_label, **inspect_tools(repo)}

    bundle_url: str | None = None
    digest: str | None = None
    if source is None:
        bundle_url = url or TOOLS_BUNDLE_URL
        digest = sha256 or TOOLS_BUNDLE_SHA256
        if url and not sha256:
            raise XaError("--url requires --sha256", code="install.tools")

    with ExitStack() as stack:
        if source is None:
            root = stack.enter_context(_downloaded_tools(bundle_url, digest))
            source_label = bundle_url
        else:
            root = _source_root(source)
            source_label = str(root)
        source_bin = root / "bin"
        tvm_source = _tvm_source(root)
        missing_required = [
            name for name, required in TOOLS if required and not (source_bin / name).is_file()
        ]
        if missing_required:
            raise XaError(
                f"required tools missing under {source_bin}: {', '.join(missing_required)}",
                code="install.tools",
            )

        entries = [
            (name, source_bin / name) for name, _ in TOOLS if (source_bin / name).is_file()
        ]
        entries += [(name, source_bin / name) for name in TOOL_DATA if (source_bin / name).exists()]
        target = repo / "bin"
        tvm_dest = repo / "3rdparty" / "tvm-recover"
        copy_tvm, reuse_tvm, tvm_conflicts = _tvm_plan(tvm_source, tvm_dest, force=force)
        installed = []
        missing = [
            name for name, required in TOOLS if not required and not (source_bin / name).exists()
        ]
        if tvm_source is None:
            missing.append("tvm-recover")

        existing = list(tvm_conflicts)
        if target.resolve() != source_bin.resolve():
            existing += [target / name for name, _ in entries if (target / name).exists()]
        if existing and not force:
            joined = ", ".join(str(path) for path in existing)
            raise XaError(
                f"already installed: {joined}; rerun with --force", code="install.tools"
            )

        try:
            if target.resolve() != source_bin.resolve():
                if not dry_run:
                    target.mkdir(parents=True, exist_ok=True)
                for name, origin in entries:
                    dest = target / name
                    action = "would-install"
                    if not dry_run:
                        if dest.exists():
                            _remove(dest)
                        if origin.is_dir():
                            shutil.copytree(origin, dest)
                        else:
                            shutil.copy2(origin, dest)
                        action = "installed"
                    installed.append({"name": name, "path": str(dest), "action": action})
            if tvm_source is not None:
                if copy_tvm:
                    action = "would-install" if dry_run else "installed"
                    if not dry_run:
                        if tvm_dest.exists():
                            _remove(tvm_dest)
                        tvm_dest.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copytree(tvm_source, tvm_dest)
                else:
                    action = "reused"
                installed.append(
                    {"name": "tvm-recover", "path": str(tvm_dest), "action": action}
                )
        except OSError as exc:
            raise XaError(f"tool install failed: {exc}", code="install.tools") from exc

        if tvm_source is None:
            tvm = None
        else:
            venv_source = (
                tvm_dest if reuse_tvm or (copy_tvm and not dry_run) else tvm_source
            )
            tvm = install_tvm_venv(repo, source=venv_source, dry_run=dry_run)

        return {
            "ok": True,
            "dry_run": dry_run,
            "repo": str(repo),
            "source": source_label,
            "bin": str(target),
            "installed": installed,
            "missing": missing,
            "tvm": tvm,
        }


def _skills_root(repo: Path) -> Path:
    local = Path(repo) / SKILLS_DIR
    if local.is_dir():
        return local
    # The wheel installs skills under <prefix>/share/xenoanalyzer; a source checkout wins.
    bundled = Path(sysconfig.get_path("data")) / "share" / "xenoanalyzer" / SKILLS_DIR
    if bundled.is_dir():
        return bundled
    raise XaError(
        f"skills directory not found: {local} or {bundled}",
        code="install.skills",
    )


def _source_skills(repo: Path) -> list[Path]:
    root = _skills_root(repo)
    skills = sorted(
        child for child in root.iterdir() if child.is_dir() and child.name.startswith(SKILL_PREFIX)
    )
    if not skills:
        raise XaError(f"no {SKILL_PREFIX}* skill under {root}", code="install.skills")
    return skills


def _skill_name(skill: Path) -> str | None:
    skill_md = skill / "SKILL.md"
    if not skill_md.is_file():
        return None
    match = _NAME_RE.search(skill_md.read_text(encoding="utf-8"))
    return match.group(1) if match else None


def _legacy_dirs(target: Path) -> list[Path]:
    if not target.is_dir():
        return []
    return sorted(
        child
        for child in target.iterdir()
        if child.is_dir() and child.name.startswith(LEGACY_PREFIXES)
    )


def inspect_skills(repo: Path, target: Path) -> dict[str, Any]:
    """Report source frontmatter, installed state, and legacy top-level skills."""
    repo = Path(repo).expanduser()
    target = Path(target).expanduser()
    skills = _source_skills(repo)
    target_valid = not (target.exists() and not target.is_dir())
    rows = []
    for skill in skills:
        name = _skill_name(skill)
        rows.append(
            {
                "name": skill.name,
                "frontmatter_name": name,
                "valid": name == skill.name,
                "installed": (target / skill.name / "SKILL.md").is_file(),
            }
        )
    legacy = [path.name for path in _legacy_dirs(target)]
    return {
        "ok": target_valid and all(row["valid"] for row in rows) and not legacy,
        "repo": str(repo),
        "target": str(target),
        "target_valid": target_valid,
        "skills": rows,
        "legacy": legacy,
    }


def _remove(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink()


def install_skills(
    repo: Path,
    target: Path,
    *,
    check: bool = False,
    force: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Copy skills/xenoanalyzer* into target and remove legacy top-level skills."""
    repo = Path(repo).expanduser()
    target = Path(target).expanduser()
    if check:
        return {"dry_run": dry_run, **inspect_skills(repo, target)}

    skills = _source_skills(repo)
    invalid = [skill.name for skill in skills if _skill_name(skill) != skill.name]
    if invalid:
        raise XaError(
            f"invalid skill frontmatter: {', '.join(invalid)}",
            code="install.skills",
            detail={"skills": invalid},
        )
    if target.exists() and not target.is_dir():
        raise XaError(f"skills target is not a directory: {target}", code="install.skills")

    existing = [target / skill.name for skill in skills if (target / skill.name).exists()]
    if existing and not force:
        joined = ", ".join(str(path) for path in existing)
        raise XaError(f"already installed: {joined}; rerun with --force", code="install.skills")

    legacy = _legacy_dirs(target)
    installed = []
    try:
        if not dry_run:
            target.mkdir(parents=True, exist_ok=True)
            for stale in legacy:
                _remove(stale)
        for skill in skills:
            dest = target / skill.name
            if dry_run:
                installed.append({"name": skill.name, "path": str(dest), "action": "would-install"})
                continue
            if dest.exists():
                _remove(dest)
            shutil.copytree(skill, dest)
            installed.append({"name": skill.name, "path": str(dest), "action": "installed"})
    except OSError as exc:
        raise XaError(f"skill install failed: {exc}", code="install.skills") from exc

    return {
        "ok": True,
        "dry_run": dry_run,
        "repo": str(repo),
        "target": str(target),
        "installed": installed,
        "legacy": [path.name for path in legacy],
        "removed_legacy": [] if dry_run else [path.name for path in legacy],
    }
