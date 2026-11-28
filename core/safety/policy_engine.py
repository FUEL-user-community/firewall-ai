"""
Tool-level execution policy gate.

Defaults to `READ_ONLY` and blocks state-mutating tool names or prefixes before execution.
"""

import logging
import os
from typing import ClassVar, Optional, Set, Tuple

logger = logging.getLogger(__name__)

__all__ = ["PolicyEngine", "PolicyViolationError"]


class PolicyViolationError(Exception):
    """Raised when a tool call violates the active execution policy."""


class PolicyEngine:
    """Enforces read-only defaults across tool calls before execution."""

    # Fail-closed prefixes prevent newly added mutating tools from running under READ_ONLY.
    WRITE_PREFIXES: ClassVar[Tuple[str, ...]] = (
        "clear_",
        "delete_",
        "set_",
        "apply_",
        "remove_",
        "restart_",
        "force_",
        "kill_",
        "update_",
        "modify_",
        "commit_",
        "push_",
        "create_",
        "disable_",
        "reset_",
        "reboot_",
        "shutdown_",
        "override_",
        "install_",
        "upgrade_",
        "purge_",
        "erase_",
        "halt_",
        "reload_",
        "drop_",
        "test_vpn_",
    )

    DANGEROUS_ACTIONS: ClassVar[Set[str]] = {
        "reboot",
        "shutdown",
        "commit",
        "push",
        "reload",
        "reset",
        "erase",
        "halt",
        "drop",
    }

    def __init__(self, mode: Optional[str] = None):
        self._default_mode = (mode or os.getenv("POLICY_MODE", "READ_ONLY")).strip().upper() or "READ_ONLY"
        logger.info(f"[POLICY] Engine initialized: mode={self._default_mode}")

    @property
    def mode(self) -> str:
        return self._default_mode

    @mode.setter
    def mode(self, val: str) -> None:
        self._default_mode = str(val or "READ_ONLY").strip().upper() or "READ_ONLY"

    def is_write_tool(self, tool_name: str) -> bool:
        """Return True if `tool_name` matches a known dangerous action or mutating prefix."""
        if not tool_name or not isinstance(tool_name, str):
            return False
        clean_name = tool_name.strip()
        return bool(
            clean_name in self.DANGEROUS_ACTIONS
            or any(clean_name.startswith(p) for p in self.WRITE_PREFIXES)
        )

    def check(self, tool_name: str) -> bool:
        """Validate whether `tool_name` is permitted under the current policy mode."""
        if not tool_name or not isinstance(tool_name, str):
            raise PolicyViolationError("Tool name must be a non-empty string.")
        clean_name = tool_name.strip()
        if self.is_write_tool(clean_name):
            if self.mode == "READ_ONLY":
                raise PolicyViolationError(
                    f"Tool '{clean_name}' requires WRITE permission. Current mode: {self.mode}."
                )
            logger.warning(f"[POLICY] WRITE tool '{clean_name}' authorized under {self.mode} mode.")
        return True
