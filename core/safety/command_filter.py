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
        "find command ",
        "ping ",
        "traceroute ",
        "test security-policy-match ",
        "test nat-policy-match ",
        "test pbf-policy-match ",
        "test routing fib-lookup ",
        "test url ",
        "test url-info-cloud ",
        "test url-info-host ",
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
        "request license info",
        "request system info",
        "show config list changes",
    )

    # Read-only XML queries required where `panos.string_to_xml` cannot express PAN-OS table syntax.
    ALLOWED_XML_EXACT = (
        "<show><interface>all</interface></show>",
        "<show><interface>hardware</interface></show>",
        "<show><arp><entry name='all'/></arp></show>",
        "<show><mac>all</mac></show>",
        "<show><config><list><changes/></list></config></show>",
    )

    WRITE_VERBS = frozenset({
        "clear",
        "set",
        "delete",
        "configure",
        "commit",
        "debug",
        "load",
        "save",
        "scp",
        "tftp",
        "ftp",
        "reboot",
        "shutdown",
    })

    BLOCKED_PATTERNS = (
        r"^show config\b",
        r"^show running-config\b",
        r"^show system state\b",
        r"^show tech-support\b",
        r"\brequest restart\b",
        r"\brequest shutdown\b",
        r"\brequest system private-data-reset\b",
        r"\bdebug\b",
        r"(?:^|\s)(?:set|delete|configure)\b",
        r"\btest vpn (?:ike-sa|ipsec-sa)\b",
        r"\btest authentication\b",
        r"\breboot\b",
        r"\bshutdown\b",
    )

    @staticmethod
    def _norm(cmd: str) -> str:
        return " ".join(cmd.split()).lower()

    @classmethod
    def is_write_command(cls, cmd: str) -> bool:
        """Return True when `cmd` is a state-mutating operational command."""
        if not cmd or not isinstance(cmd, str):
            return False
        norm = cls._norm(cmd)
        if not norm or norm in cls.ALLOWED_EXACT:
            return False
        head = norm.split(" ", 1)[0]
        if head in cls.WRITE_VERBS or head == "request":
            return True
        if norm in cls.ELEVATED_WRITE_EXACT or any(norm.startswith(p) for p in cls.ELEVATED_WRITE_PREFIXES):
            return True
        return norm.startswith(("test vpn ", "test authentication"))

    @staticmethod
    def _validate_int_param(cmd_norm: str, name: str, lo: int, hi: int, required: bool = False) -> Tuple[bool, str]:
        vals = re.findall(rf"(?:^|\s){re.escape(name)}\s+(\S+)", cmd_norm)
        if len(vals) > 1:
            return False, f"Duplicate '{name}' parameter is not permitted."
        if not vals:
            return (False, f"Requires explicit '{name} <{lo}-{hi}>' to prevent unbounded probes.") if required else (True, "")
        raw = vals[0].strip("'\"")
        if not re.fullmatch(r"[0-9]+", raw) or not (lo <= int(raw) <= hi):
            return False, f"Parameter '{name}' must be an integer between {lo} and {hi}."
        return True, ""

    @classmethod
    def is_allowed(cls, cmd: str, policy_mode: str = "READ_ONLY") -> Tuple[bool, str]:
        """Validate `cmd` against chaining operators, XML tags, blocks, and read-only prefixes."""
        _ = policy_mode
        if not cmd or not isinstance(cmd, str):
            return False, "Command must be a non-empty string."

        cmd_clean = cmd.strip()
        cmd_norm = cls._norm(cmd_clean)

        if re.search(r"[\r\n;&`$]", cmd_clean):
            logger.warning(f"[CMDFILTER] BLOCKED command chaining or line break: {cmd_clean[:80]}")
            return False, "Commands must not contain line breaks or command chaining operators (; & ` $)."

        if cmd_clean.lower() in cls.ALLOWED_XML_EXACT:
            logger.info(f"[CMDFILTER] ALLOWED (verified XML): {cmd_clean[:80]}")
            return True, "Allowed (verified XML operational command)"

        if "<" in cmd_norm or ">" in cmd_norm:
            logger.warning(f"[CMDFILTER] BLOCKED XML in command: {cmd_clean[:80]}")
            return False, "Commands must not contain XML tags."

        if cls.is_write_command(cmd_clean):
            logger.warning(f"[CMDFILTER] BLOCKED write-tier operational command: {cmd_clean[:80]}")
            return False, "Write-tier operational command is blocked in read-only mode."

        if cmd_norm in cls.ALLOWED_EXACT:
            return True, "Allowed (exact match)"

        for pattern in cls.BLOCKED_PATTERNS:
            if re.search(pattern, cmd_norm):
                logger.warning(f"[CMDFILTER] BLOCKED: {cmd_clean[:80]} (matched: {pattern})")
                return False, f"Command contains blocked pattern: {pattern}"

        if cmd_norm.startswith("ping "):
            for param, lo, hi, req in (("count", 1, 20, True), ("size", 1, 1500, False), ("interval", 1, 10, False)):
                ok, reason = cls._validate_int_param(cmd_norm, param, lo, hi, required=req)
                if not ok:
                    return False, reason

        if cmd_norm.startswith("traceroute "):
            for param, lo, hi in (("max-ttl", 1, 30), ("count", 1, 5)):
                ok, reason = cls._validate_int_param(cmd_norm, param, lo, hi, required=False)
                if not ok:
                    return False, reason

        for prefix in cls.ALLOWED_PREFIXES:
            if cmd_norm.startswith(prefix):
                return True, "Allowed"

        logger.warning(f"[CMDFILTER] DENIED (not in allowlist): {cmd_clean[:80]}")
        return False, "Command prefix not in allowlist (must start with allowed read-only verb)"
