"""Ghidra headless backend: parallel decompilation for non-x86-64 samples.

fast-decomp refuses PE32/ELF32 at load time, so those samples go here: one
analyzeHeadless run with ``scripts/ghidra/XaDecompileParallel.java`` writes an
``inventory.json`` shaped like fast-decomp's, and the report reads either.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import sys
import sysconfig
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Callable

from ..errors import GateError, ToolError, XaError
from ..util import read_json, run_process, write_json

DEFAULT_TIMEOUT = 1800
SCRIPT_REL = Path("scripts") / "ghidra" / "XaDecompileParallel.java"
PROJECT_NAME = "Xa"
SUPPORTED_OPS = ("info", "functions", "decompile")
_SUMMARY = re.compile(r"xa-ghidra: (\d+)/(\d+) decompiled, (\d+) ms, threads=(\d+), workers=(\d+)")

# Pinned release; the sha256 is GitHub's asset digest. Bump both together.
GHIDRA_VERSION = "12.1.2"
GHIDRA_BUILD = "20260605"
GHIDRA_ZIP = f"ghidra_{GHIDRA_VERSION}_PUBLIC_{GHIDRA_BUILD}.zip"
GHIDRA_URL = (
    "https://github.com/NationalSecurityAgency/ghidra/releases/download/"
    f"Ghidra_{GHIDRA_VERSION}_build/{GHIDRA_ZIP}"
)
GHIDRA_SHA256 = "b62e81a0390618466c019c60d8c2f796ced2509c4c1aea4a37644a77272cf99d"
LOCAL_REL = Path("tools") / "ghidra"

# Temurin 21 LTS; Ghidra refuses to start below JDK 21 (application.java.min=21).
JDK_VERSION = "21.0.13.1+2"
JDK_ZIP = "OpenJDK21U-jdk_x64_windows_hotspot_21.0.13.1_2.zip"
JDK_URL = (
    "https://github.com/adoptium/temurin21-binaries/releases/download/"
    f"jdk-21.0.13.1%2B2/{JDK_ZIP}"
)
JDK_SHA256 = "bbebea1469996b276683c9299c227b294f85c847039c82633218186a4ad4fbf2"
JDK_REL = Path("tools") / "jdk"
JAVA_NAME = "java.exe" if sys.platform == "win32" else "java"


def launcher(install: Path) -> Path:
    """The headless launcher inside a Ghidra install."""
    name = "analyzeHeadless.bat" if sys.platform == "win32" else "analyzeHeadless"
    return install / "support" / name


def script_path(repo: Path) -> Path:
    """The postScript in a checkout, else the copy installed with the wheel."""
    local = Path(repo) / SCRIPT_REL
    if local.is_file():
        return local
    bundled = Path(sysconfig.get_path("data")) / "share" / "xenoanalyzer" / SCRIPT_REL
    return bundled


def _log(message: str) -> None:
    # stdout carries JSON (`xa fd --json`) and the MCP stdio transport
    print(message, file=sys.stderr, flush=True)


MIN_JAVA = 21


def java_exe() -> Path | None:
    """JAVA_HOME/bin/java first, then PATH."""
    home = os.environ.get("JAVA_HOME")
    if home:
        exe = Path(home) / "bin" / JAVA_NAME
        if exe.is_file():
            return exe
    found = shutil.which("java")
    return Path(found) if found else None


def java_major(exe: Path) -> int | None:
    """Major version reported by ``exe -version``; None when missing or unparsable."""
    try:
        run = run_process([str(exe), "-version"], timeout=30)
    except ToolError:
        return None
    match = re.search(r'version "(\d+)', (run.stdout or "") + (run.stderr or ""))
    return int(match.group(1)) if match else None


def find_java(settings) -> Path | None:
    """First JDK >= 21 among JAVA_HOME/PATH and the package-local tools/jdk."""
    for exe in (java_exe(), settings.repo / JDK_REL / "bin" / JAVA_NAME):
        if exe is not None and exe.is_file() and (java_major(exe) or 0) >= MIN_JAVA:
            return exe
    return None


def resolve_java(settings) -> Path:
    """Use a JDK 21+, or download Temurin 21 into ``tools/jdk`` and use that."""
    exe = find_java(settings)
    if exe is not None:
        return exe
    try:
        return install_java(settings.repo)
    except ToolError as exc:
        raise GateError(
            "native.ghidra_java",
            f"{exc.message}; install a JDK {MIN_JAVA}+ and set JAVA_HOME",
            result="not_run",
            code="native.ghidra_java",
        ) from exc


def install_java(repo: Path, *, log: Callable[[str], None] | None = _log) -> Path:
    """Download the pinned Temurin 21 JDK under ``repo/tools/jdk``."""
    if sys.platform != "win32":
        raise ToolError(
            "automatic JDK download is Windows-only; install a JDK 21+ and set JAVA_HOME",
            code="ghidra.java",
        )
    dest = repo / JDK_REL
    exe = dest / "bin" / JAVA_NAME
    if exe.is_file() and (java_major(exe) or 0) >= MIN_JAVA:
        return exe
    _unpack_release(JDK_URL, JDK_SHA256, JDK_ZIP, dest, log=log)
    if not exe.is_file() or (java_major(exe) or 0) < MIN_JAVA:
        raise ToolError(
            f"{JDK_ZIP} has no bin/{JAVA_NAME} >= {MIN_JAVA}",
            code="ghidra.java",
        )
    if log:
        log(f"jdk: installed {JDK_VERSION} at {dest}")
    return exe


def resolve(settings) -> Path:
    """Env var install, else the package-local copy, else a fresh download.

    The environment wins so a system Ghidra (GHIDRA_HOME / GHIDRA_INSTALL_DIR)
    is used as-is; without one the pinned release is unpacked under tools/ghidra.
    """
    local = settings.repo / LOCAL_REL
    for candidate in (settings.ghidra, local):
        if candidate is not None and launcher(candidate).is_file():
            return candidate
    try:
        return install(settings.repo)
    except ToolError as exc:
        raise GateError(
            "native.ghidra_missing",
            f"{exc.message}; set GHIDRA_HOME or place a Ghidra install at {local}",
            result="not_run",
            code="native.ghidra_missing",
        ) from exc


def install(repo: Path, *, log: Callable[[str], None] | None = _log) -> Path:
    """Download and unpack the pinned Ghidra release under ``repo/tools/ghidra``."""
    dest = repo / LOCAL_REL
    if launcher(dest).is_file():
        return dest
    _unpack_release(GHIDRA_URL, GHIDRA_SHA256, GHIDRA_ZIP, dest, log=log)
    if not launcher(dest).is_file() or not (
        dest / "Ghidra" / "application.properties"
    ).is_file():
        raise ToolError(
            f"{GHIDRA_ZIP} is not a complete Ghidra install",
            code="ghidra.download",
        )
    if log:
        log(f"ghidra: installed {GHIDRA_VERSION} at {dest}")
    return dest


def _unpack_release(
    url: str,
    digest: str,
    filename: str,
    dest: Path,
    *,
    log: Callable[[str], None] | None,
) -> None:
    """Download, sha256-check, strip the single root dir, replace ``dest``."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="xa-release-", dir=dest.parent))
    try:
        archive = work / filename
        if log:
            log(f"downloading {url} -> {dest}")
        _fetch(url, archive, log=log)
        found = _sha256(archive)
        if found != digest:
            raise ToolError(f"sha256 mismatch for {filename}: {found}", code="ghidra.download")
        staged = work / "install"
        staged.mkdir()
        try:
            _extract(archive, staged)
        except zipfile.BadZipFile as exc:
            raise ToolError(f"cannot unpack {filename}: {exc}", code="ghidra.download") from exc
        if dest.exists():
            shutil.rmtree(dest)
        os.replace(staged, dest)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _fetch(url: str, dest: Path, *, log: Callable[[str], None] | None) -> None:
    try:
        with urllib.request.urlopen(url, timeout=60) as response, open(dest, "wb") as fh:
            total = int(response.headers.get("Content-Length") or 0)
            done = 0
            while True:
                chunk = response.read(1 << 20)
                if not chunk:
                    break
                fh.write(chunk)
                done += len(chunk)
                if log and total and done % (64 << 20) < (1 << 20):
                    log(f"ghidra: {done // (1 << 20)}/{total // (1 << 20)} MiB")
    except OSError as exc:
        raise ToolError(f"cannot download {url}: {exc}", code="ghidra.download") from exc


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _extract(archive: Path, dest: Path) -> None:
    """Unpack the release, dropping its single top-level directory."""
    with zipfile.ZipFile(archive) as zf:
        members = [item for item in zf.infolist() if not item.is_dir()]
        roots = {item.filename.split("/", 1)[0] for item in members}
        if len(roots) != 1:
            raise ToolError(
                f"{archive.name} has {len(roots)} top-level entries, expected 1",
                code="ghidra.download",
            )
        prefix = roots.pop() + "/"
        for item in members:
            relative = item.filename[len(prefix):]
            if not relative:
                continue
            target = dest / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(item) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)


def require(install: Path | None, repo: Path) -> tuple[Path, Path]:
    """Gate on a usable install plus the postScript; returns (launcher, script)."""
    if install is None or not install.is_dir():
        raise GateError(
            "native.ghidra_missing",
            "ghidra install not found; set XA_GHIDRA or config ghidra=",
            result="not_run",
            code="native.ghidra_missing",
        )
    exe = launcher(install)
    if not exe.is_file():
        raise GateError(
            "native.ghidra_missing",
            f"{exe} is missing (Ghidra install incomplete?)",
            result="not_run",
            code="native.ghidra_missing",
        )
    script = script_path(repo)
    if not script.is_file():
        raise GateError(
            "native.ghidra_script",
            f"postScript not found at {script}",
            result="not_run",
            code="native.ghidra_script",
        )
    return exe, script


def version(install: Path) -> str:
    """``application.version`` from the install; empty when unreadable."""
    path = install / "Ghidra" / "application.properties"
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("application.version="):
                return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return ""


class GhidraSession:
    """Batch backend exposed through the fast-decomp session surface.

    There is no resident process: :meth:`run` executes one headless pass and
    leaves the inventory on disk, and the read ops answer from it.
    """

    def __init__(
        self,
        binary: str | Path,
        project_dir: str | Path,
        *,
        launcher: Path,
        script: Path,
        out_dir: str | Path,
        limit: int = 8,
        threads: int = 0,
        timeout: int = DEFAULT_TIMEOUT,
        log_path: str | Path | None = None,
        java: Path | None = None,
        script_dir: str | Path | None = None,
    ) -> None:
        self.binary = Path(binary)
        self.project_dir = Path(project_dir)
        self.launcher = Path(launcher)
        self.script = Path(script)
        self.out_dir = Path(out_dir)
        self.limit = limit
        self.threads = threads
        self.timeout = timeout
        self.log_path = Path(log_path) if log_path else None
        self.java = Path(java) if java else None
        self.script_dir = Path(script_dir) if script_dir else None
        self.token: str = "ghidra"
        self.info: dict | None = None
        self.argv: list[str] = []
        self.inventory: dict | None = None
        self._closed = False

    # -- lifecycle -------------------------------------------------------
    def _script_path(self) -> Path:
        """Per-JDK copy: Ghidra caches compiled classes by source directory, not JDK,
        so a bundle built by another JDK would fail with UnsupportedClassVersionError."""
        if self.java is None or not self.script.is_file():
            return self.script
        major = java_major(self.java) or 0
        base = self.script_dir or self.out_dir
        target_dir = base / (f"jdk{major}" if self.script_dir else f"script-jdk{major}")
        target = target_dir / self.script.name
        source = self.script.read_bytes()
        target_dir.mkdir(parents=True, exist_ok=True)
        if not target.is_file() or target.read_bytes() != source:
            target.write_bytes(source)
        return target

    def run(self) -> dict:
        """Import on first use, then decompile; returns the parsed info."""
        self.project_dir.mkdir(parents=True, exist_ok=True)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        script = self._script_path()
        cached = (self.project_dir / f"{PROJECT_NAME}.gpr").is_file()
        argv = [str(self.launcher), str(self.project_dir), PROJECT_NAME]
        if cached:
            argv += ["-process", self.binary.name, "-noanalysis"]
        else:
            argv += ["-import", str(self.binary)]
        argv += [
            "-scriptPath",
            str(script.parent),
            "-postScript",
            script.name,
            str(self.out_dir),
            str(self.limit),
            str(self.threads),
        ]
        self.argv = argv
        env = None
        if self.java is not None:
            # Ghidra's launcher prefers PATH over JAVA_HOME; put the chosen JDK first.
            env = {
                **os.environ,
                "JAVA_HOME": str(self.java.parent.parent),
                "PATH": str(self.java.parent)
                + os.pathsep
                + os.environ.get("PATH", ""),
            }
        run = run_process(
            argv,
            cwd=self.project_dir.parent,
            timeout=self.timeout,
            log_path=self.log_path,
            env=env,
        )
        inventory_path = self.out_dir / "inventory.json"
        summary = _SUMMARY.search(run.stdout or "")
        if not inventory_path.is_file() or summary is None:
            raise ToolError(
                "ghidra produced no inventory"
                + (f": {run.stdout.strip().splitlines()[-1]}" if run.stdout.strip() else ""),
                code="ghidra.inventory",
                argv=argv,
                exit_code=run.exit_code,
                stdout=run.stdout,
                stderr=run.stderr,
            )
        self.inventory = read_json(inventory_path)
        ok, total, elapsed, threads, workers = summary.groups()
        self.info = {
            "backend": "ghidra",
            "functions": int(self.inventory.get("total") or 0),
            "decompiled": int(ok),
            "requested": int(total),
            "threads": int(threads),
            "workers": int(workers),
            "elapsed_ms": int(elapsed),
            "entry": self.inventory.get("entry"),
            "project": str(self.project_dir),
            "cached": cached,
            "exe": str(self.launcher),
        }
        return self.info

    def close(self) -> None:
        self._closed = True

    # -- read ops --------------------------------------------------------
    def request(self, op: str, params: dict | None = None) -> Any:
        if op not in SUPPORTED_OPS:
            raise XaError(
                f"ghidra backend supports {', '.join(SUPPORTED_OPS)}; {op!r} needs a "
                "resident decompiler (x86-64 fast-decomp, or IDA)",
                code="ghidra.op",
            )
        inventory = self.inventory or {}
        params = params or {}
        if op == "info":
            return self.info or {}
        if op == "functions":
            listing = [
                {key: item.get(key) for key in ("address", "name", "size")}
                for item in inventory.get("functions") or []
            ]
            limit = int(params.get("limit") or len(listing) or 0)
            return {"total": inventory.get("total"), "functions": listing[:limit]}
        address = params.get("address")
        if not address:
            raise XaError("ghidra decompile needs an address", code="bad-param")
        for body in inventory.get("decompiled") or []:
            if _same_address(body.get("address"), address):
                return body
        for item in inventory.get("unresolved") or []:
            if _same_address(item.get("address"), address):
                raise XaError(
                    f"decompile failed at {address}: {item.get('error') or 'unknown'}",
                    code="ghidra.decompile",
                )
        raise XaError(f"{address} is not in the ghidra inventory", code="ghidra.address")


def _same_address(left: Any, right: Any) -> bool:
    try:
        return int(str(left), 16) == int(str(right), 16)
    except (TypeError, ValueError):
        return False


def write_inventory(path: str | Path, inventory: dict, *, oep: str | None = None) -> dict:
    """Add the keys fast-decomp's inventory carries and store it."""
    entry = inventory.get("entry")
    out = {
        "backend": "ghidra",
        "entry": entry,
        "oep": oep,
        "priorities": [value for value in (oep, entry) if value],
        "total": inventory.get("total"),
        "threads": inventory.get("threads"),
        "workers": inventory.get("workers"),
        "elapsed_ms": inventory.get("elapsed_ms"),
        "functions": inventory.get("functions") or [],
        "decompiled": [
            {
                **item,
                "text": str(item.get("text") or "")
                .replace("\r\n", "\n")
                .replace("\r", "\n"),
            }
            for item in inventory.get("decompiled") or []
        ],
        "unresolved": inventory.get("unresolved") or [],
        "thunks": inventory.get("thunks") or [],
    }
    write_json(path, out)
    return out
