"""APK container audit adapters: droidsaw and apkparser-rs."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from ..errors import ToolError
from ..util import run_process, write_json

DROIDSAW_TIMEOUT = 300
APKPARSER_TIMEOUT = 180

_MANIFEST_KEYS = {
    "package": "package",
    "versioncode": "versionCode",
    "versionname": "versionName",
    "minsdkversion": "minSdkVersion",
    "targetsdkversion": "targetSdkVersion",
}


def _signing_schemes(signing: Any) -> list[str]:
    if not isinstance(signing, dict):
        return []
    schemes: set[str] = set()
    for key, value in signing.items():
        match = re.match(
            r"^v([1-4])(?:_present|\s*\([^)]*\))?$", str(key).strip().lower()
        )
        if not match:
            continue
        if value not in (None, False, "", "false", "none"):
            schemes.add(f"v{match.group(1)}")
    return sorted(schemes)


def _count(value: Any) -> int:
    try:
        return len(value)
    except TypeError:
        return 0


def run_droidsaw(
    exe: str | Path,
    apk: str | Path,
    out_dir: str | Path,
    *,
    cwd: str | Path | None = None,
    timeout: int = DROIDSAW_TIMEOUT,
    log_path: str | Path | None = None,
) -> dict[str, Any]:
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    def one(name: str, argv: list[str], *, required: bool) -> dict | None:
        try:
            run = run_process(argv, cwd=cwd, timeout=timeout, log_path=log_path)
        except ToolError:
            if required:
                raise
            return None
        text = (run.stdout or "").strip()
        if run.exit_code not in (0, 1):
            if not required:
                return None
            raise ToolError(
                f"droidsaw {name} exited {run.exit_code}",
                code="droidsaw.failed",
                argv=run.argv,
                exit_code=run.exit_code,
                stdout=run.stdout,
                stderr=run.stderr,
            )
        try:
            data = json.loads(text) if text else None
        except json.JSONDecodeError as exc:
            if not required:
                return None
            raise ToolError(
                f"droidsaw {name} wrote non-JSON: {exc}",
                code="droidsaw.failed",
                argv=run.argv,
                exit_code=run.exit_code,
                stdout=run.stdout,
                stderr=run.stderr,
            ) from exc
        if not isinstance(data, dict):
            if not required:
                return None
            raise ToolError(
                f"droidsaw {name} returned non-object JSON",
                code="droidsaw.failed",
                argv=run.argv,
                exit_code=run.exit_code,
                stdout=run.stdout,
                stderr=run.stderr,
            )
        write_json(out_path / f"{name}.json", data)
        return data

    info = one("info", [str(exe), "info", str(apk)], required=True) or {}
    audit = one("audit", [str(exe), "audit", str(apk), "--mode=basic"], required=True) or {}
    elf = one("elf", [str(exe), "inspect", "elf", str(apk)], required=False)
    resources = one(
        "resources", [str(exe), "inspect", "resources", str(apk)], required=False
    )
    manifest_doc = one("manifest", [str(exe), "manifest", str(apk)], required=False) or {}
    signing_doc = one("signing", [str(exe), "signing", str(apk)], required=False) or {}

    manifest = manifest_doc.get("manifest")
    if not isinstance(manifest, dict):
        manifest = info.get("manifest")
    if not isinstance(manifest, dict):
        info_block = info.get("info") if isinstance(info.get("info"), dict) else info
        manifest = {}
        for key, alias in (
            ("package", "package"),
            ("versionCode", "version_code"),
            ("versionName", "version_name"),
            ("permissions", "permissions"),
        ):
            if key in info_block:
                manifest[alias] = info_block[key]
    signing = signing_doc.get("signing")
    if not isinstance(signing, dict):
        signing = info.get("signing")
    if not isinstance(signing, dict):
        signing = audit.get("signing") if isinstance(audit.get("signing"), dict) else {}
    findings = audit.get("findings")
    if not isinstance(findings, list):
        findings = audit.get("issues") if isinstance(audit.get("issues"), list) else []
    taint_flows = audit.get("taint_flows")
    if not isinstance(taint_flows, list):
        taint_flows = []
    elf_libs: Any = None
    if isinstance(elf, dict):
        libs = elf.get("libs")
        if libs is None:
            libs = elf.get("libraries")
        if libs is None:
            libs = elf.get("elf_libs")
        elf_libs = libs if isinstance(libs, (list, dict)) else elf
    high_or_critical = sum(
        1
        for finding in findings
        if isinstance(finding, dict)
        and str(finding.get("severity", "")).lower() in ("high", "critical", "error")
    )
    return {
        "backend": "droidsaw",
        "manifest": manifest,
        "signing": signing,
        "elf_libs": elf_libs,
        "resources": resources if isinstance(resources, dict) else None,
        "findings": findings,
        "taint_flows": taint_flows,
        "summary_counts": {
            "findings": len(findings),
            "high_or_critical": high_or_critical,
            "elf_libs": _count(elf_libs),
            "signing_schemes": _signing_schemes(signing),
        },
    }


def _sig_value(raw: str) -> Any:
    value = raw.strip().strip('"').strip("'")
    lowered = value.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    return value


def parse_apkparser_stdout(text: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "kind": None,
        "is_apk": None,
        "files": None,
        "manifest": {},
        "signature": {},
        "signing_schemes": [],
    }
    manifest: dict[str, Any] = result["manifest"]
    signature: dict[str, Any] = result["signature"]
    section: str | None = None
    pending_permission = False
    for raw_line in (text or "").splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        lower_line = stripped.lower()
        if lower_line in ("manifest:", "signature:"):
            section = lower_line[:-1]
            pending_permission = False
            continue
        if section == "manifest" and pending_permission and stripped.startswith("-"):
            item = stripped.lstrip("-").strip()
            if item:
                manifest.setdefault("uses-permission", []).append(item)
            continue
        if section == "manifest" and pending_permission and ":" not in stripped:
            manifest.setdefault("uses-permission", []).append(stripped)
            continue
        if ":" not in stripped:
            continue
        key, raw_value = stripped.split(":", 1)
        key = key.strip()
        value = raw_value.strip()
        lower_key = key.lower()
        if lower_key == "kind":
            result["kind"] = value
            pending_permission = False
            continue
        if lower_key == "is_apk":
            result["is_apk"] = value.lower() in ("true", "1", "yes")
            pending_permission = False
            continue
        if lower_key == "files":
            match = re.search(r"(\d+)", value)
            result["files"] = int(match.group(1)) if match else value
            pending_permission = False
            continue
        if section == "manifest":
            if lower_key == "uses-permission":
                permissions = manifest.setdefault("uses-permission", [])
                if re.match(r"^\d+\s+item", value, re.IGNORECASE):
                    pending_permission = True
                elif value:
                    permissions.append(value.strip('"').strip("'"))
                    pending_permission = False
                else:
                    pending_permission = True
                continue
            canonical = _MANIFEST_KEYS.get(lower_key, key)
            manifest[canonical] = value.strip('"').strip("'")
            pending_permission = False
            continue
        if section == "signature":
            signature[key] = _sig_value(value)
            continue
        if lower_key in _MANIFEST_KEYS:
            manifest[_MANIFEST_KEYS[lower_key]] = value.strip('"').strip("'")
            continue
        result.setdefault(key, value)
    result["signing_schemes"] = _signing_schemes(signature)
    result["permissions"] = list(manifest.get("uses-permission") or [])
    return result


def run_apkparser(
    exe: str | Path,
    apk: str | Path,
    *,
    cwd: str | Path | None = None,
    timeout: int = APKPARSER_TIMEOUT,
    log_path: str | Path | None = None,
) -> dict[str, Any]:
    argv = [
        str(exe),
        str(apk),
        "--axml",
        "true",
        "--signature",
        "true",
        "--fingerprints",
        "--verbose",
    ]
    run = run_process(argv, cwd=cwd, timeout=timeout, log_path=log_path)
    if run.exit_code != 0:
        raise ToolError(
            f"apkparser exited {run.exit_code}",
            code="apkparser.failed",
            argv=argv,
            exit_code=run.exit_code,
            stdout=run.stdout,
            stderr=run.stderr,
        )
    parsed = parse_apkparser_stdout(run.stdout)
    signing = parsed.get("signature") or {}
    return {
        "backend": "apkparser",
        "manifest": parsed.get("manifest") or {},
        "signing": signing,
        "elf_libs": None,
        "resources": None,
        "findings": [],
        "taint_flows": [],
        "summary_counts": {
            "findings": 0,
            "high_or_critical": 0,
            "elf_libs": 0,
            "signing_schemes": parsed.get("signing_schemes") or _signing_schemes(signing),
        },
        "notes": [
            "apkparser covers lenient ZIP, manifest, permissions, and v1-v3 signing; "
            "ARSC/ELF hardening requires droidsaw"
        ],
    }


__all__ = [
    "APKPARSER_TIMEOUT",
    "DROIDSAW_TIMEOUT",
    "parse_apkparser_stdout",
    "run_apkparser",
    "run_droidsaw",
]
