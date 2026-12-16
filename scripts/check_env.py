#!/usr/bin/env python3
"""Run xa doctor and fail unless every required tool is ok."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main(argv: list[str] | None = None) -> int:
    argparse.ArgumentParser(description="Run xa doctor and print the toolchain.").parse_args(argv)
    result = subprocess.run(
        [sys.executable, "-m", "xenoanalyzer.cli", "doctor", "--json"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError:
        print("xa doctor did not return JSON:", file=sys.stderr)
        print((result.stdout or result.stderr).strip(), file=sys.stderr)
        return 1

    for tool in report.get("tools") or []:
        status = tool.get("status", "?")
        flag = "ok  " if status == "ok" else "FAIL"
        version = (tool.get("version") or "").strip()
        print(f"{flag} {tool.get('name', ''):<14} {status:<8} {version}")
    print()
    for name, enabled in (report.get("features") or {}).items():
        print(f"feature {name:<19} {'on ' if enabled else 'off'}")

    if not report.get("ok"):
        print("\nrequired tools missing; see `xa doctor` for paths", file=sys.stderr)
        return 1
    print("\ntoolchain ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
