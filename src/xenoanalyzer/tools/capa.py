"""capa-rs adapter: argv, subprocess run, normalized JSON output."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .. import triage
from ..errors import XaError
from ..util import ToolRun, read_json, run_process

SUPPORTED_FORMATS = frozenset({triage.FORMAT_PE, triage.FORMAT_ELF, triage.FORMAT_MACHO})
ARTIFACT_REL = "artifacts/capabilities/capa.json"
DEFAULT_TIMEOUT = 300


def build_argv(
    exe: str | Path,
    sample: str | Path,
    rules_dir: str | Path,
    out_json: str | Path,
    *,
    signatures_dir: str | Path | None = None,
    verbose: bool = False,
) -> list[str]:
    argv = [
        str(exe),
        "--rules-path",
        str(rules_dir),
        "--output",
        str(out_json),
    ]
    if signatures_dir is not None:
        argv += ["--signatures", str(signatures_dir)]
    if verbose:
        argv.append("--verbose")
    argv.append(str(sample))
    return argv


def run(
    exe: str | Path,
    sample: str | Path,
    rules_dir: str | Path,
    out_json: str | Path,
    *,
    signatures_dir: str | Path | None = None,
    verbose: bool = False,
    cwd: str | Path | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    log_path: str | Path | None = None,
) -> ToolRun:
    argv = build_argv(
        exe,
        sample,
        rules_dir,
        out_json,
        signatures_dir=signatures_dir,
        verbose=verbose,
    )
    return run_process(argv, cwd=cwd, timeout=timeout, log_path=log_path)


def parse_output(out_json: str | Path) -> dict[str, Any]:
    path = Path(out_json)
    if not path.is_file():
        raise XaError("capa wrote no output file", code="capa.failed")
    try:
        raw = read_json(path)
    except (OSError, ValueError) as exc:
        raise XaError(f"capa output unreadable: {exc}", code="capa.failed") from exc
    if not isinstance(raw, dict):
        raise XaError("capa output is not a JSON object", code="capa.failed")
    properties = raw.get("properties")
    if not isinstance(properties, dict):
        properties = {}
    pdb = None
    if any(key in properties for key in ("pdb_guid", "pdb_filename", "pdb_age")):
        pdb = {
            "guid": properties.get("pdb_guid"),
            "age": properties.get("pdb_age"),
            "filename": properties.get("pdb_filename"),
        }
    elif isinstance(raw.get("pdb"), dict):
        pdb = raw["pdb"]
    features_count = raw.get("features_count")
    if not isinstance(features_count, int):
        feature_counts = raw.get("feature_counts")
        features = raw.get("features")
        capabilities = raw.get("capabilities")
        if isinstance(feature_counts, dict):
            features_count = sum(
                value for value in feature_counts.values() if isinstance(value, int)
            )
        elif isinstance(features, (dict, list)):
            features_count = len(features)
        elif isinstance(capabilities, (dict, list)):
            features_count = len(capabilities)
        else:
            features_count = 0
    return {
        "properties": properties,
        "security_checks": raw.get("security_checks") or [],
        "attacks": raw.get("attacks") or [],
        "mbc": raw.get("mbc") or [],
        "capability_namespaces": raw.get("capability_namespaces") or [],
        "tags": raw.get("tags") or [],
        "features_count": features_count,
        "pdb": pdb,
    }


def classify_failure(output: str, exit_code: int) -> tuple[str, str]:
    del exit_code
    text = (output or "").lower()
    if (
        "smdaerror" in text
        or "invalid utf8" in text
        or "packed binary" in text
        or "malformed" in text
    ):
        return (
            "packed_or_malformed_pe",
            "capa/SMDA could not parse the PE layout (often packed or obfuscated). "
            "Unpack first or inspect strings/decompile directly; pass --skip-capabilities to skip.",
        )
    if "timed out" in text or "timeout" in text:
        return (
            "timeout",
            "capa timed out; retry with --param timeout=<sec> or pass --skip-capabilities.",
        )
    if "rule" in text and any(
        token in text for token in ("parse", "syntax", "yaml", "directory")
    ):
        return ("rules_error", "Check XA_CAPA_RULES directory and rule syntax.")
    return (
        "tool_error",
        "Inspect logs/capabilities.log; pass --skip-capabilities to bypass.",
    )


__all__ = [
    "ARTIFACT_REL",
    "DEFAULT_TIMEOUT",
    "SUPPORTED_FORMATS",
    "build_argv",
    "classify_failure",
    "parse_output",
    "run",
]
