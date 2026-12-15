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


def test_package_tools_refuses_published_bundle():
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "package_tools.py")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 2
    assert "published legacy bundle" in result.stderr


def test_package_tools_refuses_missing_legacy_bundle(tmp_path):
    script = tmp_path / "scripts" / "package_tools.py"
    script.parent.mkdir()
    script.write_text(
        (ROOT / "scripts" / "package_tools.py").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    result = subprocess.run(
        [sys.executable, str(script)],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 2
    assert "published legacy bundle" in result.stderr
    assert not (tmp_path / "vendor" / "xanalyzer-tools-win64.zip").exists()
