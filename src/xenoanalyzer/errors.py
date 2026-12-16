"""Error types. Every failure crossing a module boundary is one of these."""

from __future__ import annotations

from typing import Any


class XaError(Exception):
    """Base error: a stable machine-readable ``code`` plus optional detail."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "error",
        detail: Any = None,
        artifacts: list[str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.detail = detail
        self.artifacts = artifacts or []

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"ok": False, "code": self.code, "message": self.message}
        if self.detail is not None:
            out["detail"] = self.detail
        if self.artifacts:
            out["artifacts"] = self.artifacts
        return out


class ToolError(XaError):
    """A subprocess adapter failed (non-zero exit, spawn failure or timeout)."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "tool.failed",
        argv: list[str] | None = None,
        exit_code: int | None = None,
        stdout: str = "",
        stderr: str = "",
        detail: Any = None,
    ) -> None:
        super().__init__(message, code=code, detail=detail)
        self.argv = argv or []
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr

    def to_dict(self) -> dict[str, Any]:
        out = super().to_dict()
        out.update(
            {
                "argv": self.argv,
                "exit_code": self.exit_code,
                "stderr": _tail(self.stderr),
                "stdout": _tail(self.stdout),
            }
        )
        return out


class GateError(XaError):
    """A hard verification gate did not pass; ``result`` is pass/fail/not_run."""

    def __init__(
        self,
        gate: str,
        detail: str = "",
        *,
        result: str = "fail",
        code: str = "gate.failed",
    ) -> None:
        message = f"gate {gate} {result}" + (f": {detail}" if detail else "")
        super().__init__(message, code=code, detail={"gate": gate, "result": result, "detail": detail})
        self.gate = gate
        self.result = result

    def to_dict(self) -> dict[str, Any]:
        out = super().to_dict()
        out["gate"] = self.gate
        out["result"] = self.result
        return out


def _tail(text: str, lines: int = 50) -> str:
    if not text:
        return ""
    parts = text.splitlines()
    return "\n".join(parts[-lines:])
