"""
Tool-level execution policy gate.

Defaults to `READ_ONLY` and blocks state-mutating tool names or prefixes before execution.
"""

import logging
import os
from pathlib import Path
from typing import AbstractSet, ClassVar, Optional, Set, Tuple

import yaml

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

    NATIVE_READ_ONLY_TOOLS: ClassVar[frozenset[str]] = frozenset({
        "get_device_profile",
        "test_security_policy",
        "test_nat_policy",
        "test_routing_fib",
        "test_pbf_policy",
        "test_packet_walk",
        "get_device_inventory",
        "get_telemetry_snapshot",
        "get_registered_tags",
        "inspect_app_id",
        "get_rule_hit_counts",
        "execute_operational_command",
        "get_counter_delta",
        "get_live_config",
        "execute_log_query",
    })

    @classmethod
    def default_read_only_allowlist(cls) -> frozenset[str]:
        """Return verified native + `config/commands.yaml` read-only tool names."""
        names = set(cls.NATIVE_READ_ONLY_TOOLS)
        cmd_cfg = Path(__file__).resolve().parent.parent.parent / "config" / "commands.yaml"
        if cmd_cfg.is_file():
            try:
                loaded = yaml.safe_load(cmd_cfg.read_text(encoding="utf-8")) or {}
                if isinstance(loaded, dict):
                    names.update(
                        k.strip().lower()
                        for k, v in loaded.items()
                        if isinstance(k, str) and isinstance(v, dict) and (v.get("cmd") or v.get("commands"))
                    )
            except Exception as exc:
                logger.warning(f"[POLICY] Could not load commands.yaml allowlist: {exc}")
        return frozenset(names)

    def __init__(self, mode: Optional[str] = None, allowed_tools: Optional[AbstractSet[str]] = None):
        requested = (mode or os.getenv("POLICY_MODE", "READ_ONLY")).strip().upper() or "READ_ONLY"
        if requested != "READ_ONLY":
            logger.warning(f"[POLICY] Non-READ_ONLY mode '{requested}' rejected; NEO enforces READ_ONLY.")
        self._default_mode = "READ_ONLY"
        self._allowed_tools: frozenset[str] = (
            frozenset(t.strip().lower() for t in allowed_tools if isinstance(t, str) and t.strip())
            if allowed_tools is not None
            else self.default_read_only_allowlist()
        )
        logger.info(f"[POLICY] Engine initialized: mode={self._default_mode}, allowlist={len(self._allowed_tools)}")

    @property
    def mode(self) -> str:
        return self._default_mode

    @mode.setter
    def mode(self, val: str) -> None:
        requested = str(val or "READ_ONLY").strip().upper() or "READ_ONLY"
        if requested != "READ_ONLY":
            logger.warning(f"[POLICY] Non-READ_ONLY mode '{requested}' rejected; NEO enforces READ_ONLY.")
        self._default_mode = "READ_ONLY"

    def is_write_tool(self, tool_name: str) -> bool:
        """Return True if `tool_name` matches a known dangerous action or mutating prefix (case-insensitive)."""
        if not tool_name or not isinstance(tool_name, str):
            return False
        clean_name = tool_name.strip().lower()
        return bool(
            clean_name in self.DANGEROUS_ACTIONS
            or any(clean_name.startswith(p) for p in self.WRITE_PREFIXES)
        )

    def check(self, tool_name: str) -> bool:
        """Validate whether `tool_name` is permitted under the enforced `READ_ONLY` allowlist + denylist."""
        if not tool_name or not isinstance(tool_name, str) or not tool_name.strip():
            raise PolicyViolationError("Tool name must be a non-empty string.")
        clean_display = tool_name.strip()
        clean_low = clean_display.lower()
        if self.is_write_tool(clean_low):
            raise PolicyViolationError(
                f"Tool '{clean_display}' requires WRITE permission. Current mode: {self.mode}."
            )
        if clean_low not in self._allowed_tools:
            raise PolicyViolationError(
                f"Tool '{clean_display}' is not in the READ_ONLY allowlist."
            )
        return True
