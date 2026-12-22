from __future__ import annotations

import json
from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parent / "fixtures"
NEEDED = (
    "mov_rax_42.bin",
    "mov_eax_42.bin",
    "mov_eax_42_sse.bin",
    "ud2.bin",
    "pe-gnu-marker.exe",
    "fake_pe_vmp0.exe",
    "fake_pe_tvm0.exe",
    "pe32-synthetic.exe",
    "pe32-stdcall.exe",
    "pe32-unknown.exe",
    "pe32-unknown-cdecl.exe",
    "pe32-unknown-pop.exe",
    "pe32-unknown-noargs.exe",
    "pe32-unknown-frame.exe",
    "pe32-unknown-saved.exe",
    "pe32-unknown-tail.exe",
    "pe32-unknown-slot.exe",
    "pe32-unknown-multi.exe",
    "push_pop_rax.bin",
    "xor_rax.bin",
)


@pytest.fixture(scope="session", autouse=True)
def generated_fixtures():
    if not all((FIXTURES / name).is_file() for name in NEEDED):
        import make_fixtures

        assert make_fixtures.main() == 0, "fixture generation failed"
    return FIXTURES


def pe_gnu_marker() -> Path:
    return FIXTURES / "pe-gnu-marker.exe"


def thunks_exe() -> Path:
    """Clean generated PE fixture used as a YARA baseline."""
    return FIXTURES / "pe32-synthetic.exe"


def fake_pe(name: str) -> Path:
    return FIXTURES / name


def write_manifest(path: Path, stages: list[dict]) -> Path:
    manifest = {
        "schema": 2,
        "plugins": [],
        "harness": {"mode": "external", "driver": None, "last_session": None},
        "stages": stages,
        "sample": {"sha256": "0" * 64},
    }
    (path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return path


class FakeToolchain:
    """Duck-typed Toolchain for tests: fixed features, no probing."""

    def __init__(self, features=None, exe=None, settings=None):
        from types import SimpleNamespace

        self.features = features or {
            "pe_unpack_vmp": True,
            "pe_unpack_themida": True,
            "native_decompile": True,
            "emu_pe": True,
            "emu_unicorn": True,
            "tvm_devirt": True,
            "android": True,
            "apk_audit_droidsaw": True,
            "apk_audit_apkparser": True,
            "apk_audit": True,
            "capabilities": True,
            "yara": True,
        }
        self.settings = settings or SimpleNamespace(
            unpack_timeout_sec=60,
            devirt_verify_timeout_sec=60,
            timeout_sec=60,
            tvm_python=None,
            tvm_root=None,
            tvm_msvc_bin=None,
            repo=None,
            capa=None,
            capa_rules=None,
            capa_sigs=None,
            mashbox_decomp=None,
            droidsaw=None,
            apkparser=None,
        )
        self.exe = exe
        self.tools = {}
        self.registry = None

    def probe(self, force: bool = False) -> dict:
        return {}

    def path(self, name: str):
        return self.exe or f"{name}.exe"
