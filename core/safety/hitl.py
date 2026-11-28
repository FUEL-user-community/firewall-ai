"""
Human-in-the-Loop (HITL) terminal confirmation gate.

Fail-closed when stdin is non-interactive. Used for high-impact operations such as
unbounded `show session all` dumps when active session count exceeds 2,000.
"""

import logging
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Optional

logger = logging.getLogger(__name__)

__all__ = [
    "ApprovalRequest",
    "ApprovalResult",
    "TerminalHITLProvider",
    "set_hitl_provider",
    "get_hitl_provider",
    "confirm_unbounded_session_dump",
]


@dataclass
class ApprovalRequest:
    tool_name: str
    tool_args: dict
    user_id: str = "ssh-operator"
    trace_id: str = "cli"
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())

    @property
    def summary(self) -> str:
        args_str = ", ".join(f"{k}={v}" for k, v in self.tool_args.items())
        return f"{self.tool_name}({args_str})"


@dataclass
class ApprovalResult:
    approved: bool
    approver_id: str = ""
    reason: str = ""
    latency_ms: int = 0


class TerminalHITLProvider:
    """Direct stdin `[y/N]` approval gate (fail-closed when stdin is not a TTY)."""

    def __init__(self, prompt_fn: Optional[Callable[[ApprovalRequest], bool]] = None):
        self._prompt_fn = prompt_fn

    def request_approval(self, request: ApprovalRequest) -> ApprovalResult:
        t0 = time.time()
        approved = False
        reason = "Operator rejected at terminal prompt"
        try:
            if callable(self._prompt_fn):
                approved = bool(self._prompt_fn(request))
            elif sys.stdin is not None and sys.stdin.isatty():
                ans = input(f"\n[HITL] Approve action '{request.summary}'? [y/N]: ").strip().lower()
                approved = ans in ("y", "yes")
            else:
                reason = "Non-interactive stdin (fail-closed)"
        except (EOFError, KeyboardInterrupt):
            approved = False
            reason = "Interrupted at terminal prompt (fail-closed)"

        latency_ms = int((time.time() - t0) * 1000)
        if approved:
            return ApprovalResult(
                approved=True,
                approver_id="terminal-operator",
                reason="Approved in terminal",
                latency_ms=latency_ms,
            )
        return ApprovalResult(
            approved=False,
            approver_id="terminal-operator",
            reason=reason,
            latency_ms=latency_ms,
        )

    def get_mode(self) -> str:
        return "terminal"


_PROVIDER_LOCK = threading.Lock()
_ACTIVE_PROVIDER: TerminalHITLProvider = TerminalHITLProvider()


def set_hitl_provider(provider: Optional[TerminalHITLProvider]) -> None:
    """Register the active `TerminalHITLProvider` (with optional TTY guard prompt)."""
    global _ACTIVE_PROVIDER
    with _PROVIDER_LOCK:
        _ACTIVE_PROVIDER = provider or TerminalHITLProvider()


def get_hitl_provider(**_kwargs) -> TerminalHITLProvider:
    """Return the active `TerminalHITLProvider`."""
    with _PROVIDER_LOCK:
        return _ACTIVE_PROVIDER


def confirm_unbounded_session_dump(
    cmd: str,
    active_count: int,
    target_device: Optional[str] = None,
) -> bool:
    """
    Prompt the operator before dumping an unfiltered session table on >2,000 sessions.
    Always returns False in non-interactive shells.
    """
    req = ApprovalRequest(
        tool_name="unbounded_session_dump",
        tool_args={
            "cmd": cmd,
            "active_sessions": active_count if active_count >= 0 else "unknown",
            "target_device": target_device or "default",
        },
    )
    return get_hitl_provider().request_approval(req).approved
