"""mashbox-decomp flow: the default multi-arch decompiler backend."""

from __future__ import annotations

from .. import decompile, triage
from ..config import TOOL_SPEC_DEFAULTS
from ..registry import BackendSpec, ToolSpec, ToolflowPlugin


def _supports_mashbox(facts: dict) -> bool:
    fmt = facts.get("format")
    arch = facts.get("arch")
    if fmt in (triage.FORMAT_PE, triage.FORMAT_ELF):
        return arch in ("x86-64", "x86", "aarch64")
    if fmt == triage.FORMAT_MACHO:
        return arch in ("aarch64", "x86-64")
    return False


def _mashbox_feature(tc) -> bool:
    tool = tc.tools.get("mashbox-decomp")
    return bool(tool is not None and tool.status == "ok")


def plugin() -> ToolflowPlugin:
    defaults = TOOL_SPEC_DEFAULTS["mashbox-decomp"]
    tools = (
        ToolSpec(
            name="mashbox-decomp",
            config_key=defaults["config_key"],
            env_vars=tuple(defaults["env_vars"]),
            auto_paths=tuple(defaults["auto_paths"]),
            required=True,
            probe_args=("--version",),
            feature_checks={"native_decompile": _mashbox_feature},
        ),
    )
    backends = (
        BackendSpec(
            domain="decompile",
            name="mashbox-decomp",
            priority=100,
            feature="native_decompile",
            supports=_supports_mashbox,
            handler=decompile.open_mashbox_backend,
            description="default multi-arch and deobfuscation decompiler backend",
        ),
    )
    return ToolflowPlugin(
        name="mashbox",
        version="1.0",
        description="mashbox-decomp default native decompiler backend",
        tools=tools,
        backends=backends,
    )
