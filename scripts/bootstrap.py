#!/usr/bin/env python3
"""One-shot setup: venv, editable install, native tools, doctor."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class BootstrapError(RuntimeError):
    pass


def run(argv: list[object]) -> None:
    command = [str(part) for part in argv]
    try:
        result = subprocess.run(command, cwd=str(ROOT), text=True, check=False)
    except FileNotFoundError as exc:
        raise BootstrapError(f"{command[0]} not found") from exc
    if result.returncode != 0:
        raise BootstrapError(f"{' '.join(command)} exited {result.returncode}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Set up XenoAnalyzer's .venv and native tools.")
    parser.add_argument("--skip-tools", action="store_true", help="skip native tool builds")
    parser.add_argument("--strict", action="store_true", help="fail when an optional tool is unavailable")
    args = parser.parse_args(argv)
    if os.name != "nt":
        parser.error("XenoAnalyzer build scripts currently support Windows x64 only; macOS/Linux are not supported yet")
    if shutil.which("uv") is None:
        print("error: uv not found on PATH; install uv first", file=sys.stderr)
        return 1

    python = ROOT / ".venv" / "Scripts" / "python.exe"
    try:
        if not python.is_file():
            print("==> creating .venv (python 3.12)")
            run(["uv", "venv", "--python", "3.12", ROOT / ".venv"])
        print("==> installing package (editable, dev extras)")
        run(["uv", "pip", "install", "--python", python, "-e", ".[dev]"])
        if args.skip_tools:
            print("==> skipping tool builds (--skip-tools)")
        else:
            command: list[object] = [python, ROOT / "scripts" / "build_tools.py"]
            if args.strict:
                command.append("--strict")
            run(command)
        print("==> xa doctor")
        run([python, ROOT / "scripts" / "check_env.py"])
    except BootstrapError as exc:
        print(f"bootstrap failed: {exc}", file=sys.stderr)
        return 1

    print("\nbootstrap complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
