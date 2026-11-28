"""
Operational CLI command allowlist.

Validates operational CLI commands against injection characters, blocked config/debug verbs,
and read-only prefix allowlists before passing commands to PAN-OS XML-API.
"""

import logging
import re
from typing import Tuple

logger = logging.getLogger(__name__)

__all__ = ["CommandFilter"]


class CommandFilter:
    """Allowlist and safety filter for PAN-OS operational CLI strings."""

    ALLOWED_PREFIXES = (
        "show ",
        "test ",
        "find command ",
        "ping ",
        "traceroute ",
    )

    ELEVATED_WRITE_PREFIXES = (
        "clear counter interface ",
        "clear session id ",
        "clear session all filter ",
        "clear user-cache ",
        "request wildfire upload-log",
        "test vpn ike-sa gateway ",
        "test vpn ipsec-sa tunnel ",
    )
    ELEVATED_WRITE_EXACT = (
        "clear user-cache all",
    )

    ALLOWED_EXACT = (
        "show",
        "test",
        "request license info",
        "request system software check",
        "request system info",
        "show config diff",
        "show config list changes",
    )

    # Read-only XML queries required where `panos.string_to_xml` cannot express PAN-OS table syntax.
    ALLOWED_XML_EXACT = (
        "<show><interface>all</interface></show>",
        "<show><interface><hardware/></interface></show>",
        "<show><arp><entry name='all'/></arp></show>",
        "<show><mac>all</mac></show>",
        "<show><config><diff/></config></show>",
        "<show><config><list><changes/></list></config></show>",
    )

    BLOCKED_PATTERNS = (
        r"^\s*show\s+config\b",
        r"\brequest\s+restart\b",
        r"\brequest\s+system\s+private-data-reset\b",
        r"\bdebug\b",
        r"^\s*set\b",
        r"\bset\s+",
        r"^\s*delete\b",
        r"\bdelete\s+",
        r"^\s*configure\b",
        r"\bconfigure\s+",
        r"\btest\s+vpn\s+(?:ike-sa|ipsec-sa)\b",
        r"\breboot\b",
        r"\bshutdown\b",
    )

    @classmethod
    def is_write_command(cls, cmd: str) -> bool:
        """Return True when `cmd` is a state-mutating operational command."""
        if not cmd or not isinstance(cmd, str):
            return False
        cmd_lower = cmd.strip().lower()
        return cmd_lower in cls.ELEVATED_WRITE_EXACT or any(
            cmd_lower.startswith(p) for p in cls.ELEVATED_WRITE_PREFIXES
        )

    @classmethod
    def is_allowed(cls, cmd: str, policy_mode: str = "READ_ONLY") -> Tuple[bool, str]:
        """Validate `cmd` against chaining operators, XML tags, blocks, and read-only prefixes."""
        if not cmd or not isinstance(cmd, str):
            return False, "Command must be a non-empty string."

        cmd_clean = cmd.strip()
        cmd_lower = cmd_clean.lower()

        if re.search(r"[\r\n;&`$]", cmd_clean):
            logger.warning(f"[CMDFILTER] BLOCKED command chaining or line break: {cmd_clean[:80]}")
            return False, "Commands must not contain line breaks or command chaining operators (; & ` $)."

        if cmd_lower in cls.ALLOWED_XML_EXACT:
            logger.info(f"[CMDFILTER] ALLOWED (verified XML): {cmd_clean[:80]}")
            return True, "Allowed (verified XML operational command)"

        if "<" in cmd_lower or ">" in cmd_lower:
            logger.warning(f"[CMDFILTER] BLOCKED XML in command: {cmd_clean[:80]}")
            return False, "Commands must not contain XML tags."

        if cls.is_write_command(cmd_clean):
            logger.warning(f"[CMDFILTER] BLOCKED write-tier operational command: {cmd_clean[:80]}")
            return False, "Write-tier operational command is blocked in read-only mode."

        if cmd_lower in cls.ALLOWED_EXACT:
            return True, "Allowed (exact match)"

        for pattern in cls.BLOCKED_PATTERNS:
            if re.search(pattern, cmd_lower):
                logger.warning(f"[CMDFILTER] BLOCKED: {cmd_clean[:80]} (matched: {pattern})")
                return False, f"Command contains blocked pattern: {pattern}"

        if cmd_lower.startswith("ping "):
            cnt_m = re.search(r"\bcount\s+(\S+)", cmd_lower)
            if cnt_m:
                cnt_val = cnt_m.group(1).strip("'\"")
                if not cnt_val.isdigit() or not (1 <= int(cnt_val) <= 20):
                    return False, "Ping count must be an integer between 1 and 20."
            size_m = re.search(r"\bsize\s+(\S+)", cmd_lower)
            if size_m:
                size_val = size_m.group(1).strip("'\"")
                if not size_val.isdigit() or not (1 <= int(size_val) <= 1500):
                    return False, "Ping size must be an integer between 1 and 1500."

        for prefix in cls.ALLOWED_PREFIXES:
            if cmd_lower.startswith(prefix):
                return True, "Allowed"

        logger.warning(f"[CMDFILTER] DENIED (not in allowlist): {cmd_clean[:80]}")
        return False, "Command prefix not in allowlist (must start with 'show', 'test', etc.)"
