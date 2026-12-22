"""Built-in toolflow plugin modules."""

from __future__ import annotations

import sysconfig
from pathlib import Path

from ..registry import ToolflowPlugin


def skill_path(name: str) -> Path:
    source = (
        Path(__file__).resolve().parents[3]
        / "skills"
        / "xenoanalyzer"
        / "references"
        / f"{name}.md"
    )
    if source.is_file():
        return source
    return (
        Path(sysconfig.get_path("data"))
        / "share"
        / "xenoanalyzer"
        / "skills"
        / "xenoanalyzer"
        / "references"
        / f"{name}.md"
    )


def builtin_plugins() -> tuple[ToolflowPlugin, ...]:
    from . import (
        apk,
        apkaudit,
        capa,
        core,
        decompile,
        devirt,
        emulate,
        mashbox,
        unpack,
        yara,
    )

    return (
        core.plugin(),
        unpack.plugin(),
        devirt.plugin(),
        decompile.plugin(),
        mashbox.plugin(),
        emulate.plugin(),
        apk.plugin(),
        apkaudit.plugin(),
        capa.plugin(),
        yara.plugin(),
    )
