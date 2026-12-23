"""One-shot pipeline: init -> triage -> route/profile chain -> report."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .config import Settings
from .errors import XaError
from .harness import DeterministicDriver, HarnessSession
from .registry import Registry
from .runtime import ExecutionPolicy, WorkflowRuntime
from .toolchain import Toolchain
from .workspace import Workspace

MAX_STEPS = 40


def run(
    sample: str | Path,
    *,
    profile: str = "auto",
    baseline: list[str] | None = None,
    verify: bool = False,
    allow_host_exec: bool = False,
    skip_capabilities: bool = False,
    ws_root: str | Path | None = None,
    toolchain: Any = None,
    registry: Registry | None = None,
    runtime: WorkflowRuntime | None = None,
) -> dict:
    owns_runtime = runtime is None
    if runtime is None:
        settings = None
        if toolchain is not None:
            candidate = getattr(toolchain, "settings", None)
            if isinstance(candidate, Settings):
                settings = candidate
            registry = registry or getattr(toolchain, "registry", None)
        if settings is None and (toolchain is None or not isinstance(getattr(toolchain, "settings", None), Settings)):
            settings = Settings.load()
        if registry is None:
            registry = Registry.load(settings)
        if toolchain is None:
            toolchain = Toolchain(settings, registry=registry)
            toolchain.probe()
        runtime = WorkflowRuntime(
            settings,
            registry=registry,
            toolchain=toolchain,
            policy=ExecutionPolicy(allow_host_exec=allow_host_exec),
        )
    try:
        profiles = runtime.registry.profile_names()
        if profile not in profiles:
            raise XaError(f"unknown profile {profile!r}", code="bad-param")
        root = runtime.settings.workspace_root_for(sample, ws_root)
        ws = Workspace.create(sample, root)
        ws.record_plugins(runtime.registry)
        driver = DeterministicDriver(
            profile=profile,
            baseline=baseline,
            verify=verify,
            registry=runtime.registry,
            skip_capabilities=skip_capabilities,
        )
        policy = ExecutionPolicy(
            allow_host_exec=allow_host_exec,
            max_steps=runtime.policy.max_steps or MAX_STEPS,
            workspace_root=runtime.policy.workspace_root,
        )
        session = HarnessSession(runtime, driver, ws=ws, policy=policy)
        return session.run()
    finally:
        if owns_runtime:
            runtime.close()


__all__ = ["MAX_STEPS", "run"]
