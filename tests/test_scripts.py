"""Smoke-test the Python build entry points."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _help(script: str) -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / script), "--help"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "usage" in result.stdout.lower()


def test_bootstrap_help():
    _help("bootstrap.py")


def test_build_tools_help():
    _help("build_tools.py")


def test_check_env_help():
    _help("check_env.py")


def test_package_tools_help():
    _help("package_tools.py")


def test_package_tools_defaults_to_dist():
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "package_tools.py"), "--help"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0
    assert "dist" in result.stdout
    assert "xenoanalyzer-tools-" in result.stdout
