"""
Outcome classification — single source of truth for tool execution status.

Labels every tool receipt (`success`, `partial`, `failed`, `blocked`) using normalized prefixes
and XML/JSON error checks so empty or error responses never masquerade as success.
"""

import re
from typing import Optional

# Matched against the START of the output only so normal telemetry containing "error" isn't misclassified.
FAILURE_PREFIXES = (
    "Tool Error:",
    "ERROR:",
    "Error:",
    "Error ",
    "Argument validation error",
    "Input Validation Error:",
    "Conversion Error:",
    "CRITICAL: Telemetry Transformation Error",
    "Log Query Failed:",
    "Log Query Logic Failed:",
    "Report Query Failed:",
    "Report Query Logic Failed:",
    "Discovery Failed:",
    "Live Analytics Failed:",
    "PAN-OS API Error:",
)

BLOCKED_PREFIXES = (
    "ERROR: Security Policy Block",
    "POLICY BLOCKED:",
    "HITL DENIED:",
    "DENIED:",
    "OPERATOR DENIED",
    "SAFETY INTERCEPTOR:",
    "SECURITY INTERCEPTOR:",
    "BLOCKED BY",
)


def _classify_single_body(body: str) -> str:
    b = (body or "").lstrip()
    if not b or b.startswith("[EXECUTOR NOTE]"):
        return "failed"
    if b.startswith(BLOCKED_PREFIXES):
        return "blocked"
    if b.startswith(FAILURE_PREFIXES):
        return "failed"
    if b.startswith(("<?xml", "<response")) and re.search(r'status=[\'"]error[\'"]', b[:500], re.IGNORECASE):
        return "failed"
    if b.startswith("response:") and re.search(r'["\']?@status["\']?\s*:\s*["\']?error["\']?', b[:500], re.IGNORECASE):
        return "failed"
    if b.startswith("{") and re.search(r'["\']status["\']\s*:\s*["\']error["\']', b[:300], re.IGNORECASE):
        return "failed"
    return "success"


def _is_single_body_failed(body: str) -> bool:
    return _classify_single_body(body) != "success"


def classify_outcome(raw_output: str, blocked_by: str = "", is_macro: Optional[bool] = None) -> str:
    """Return one of `'success'`, `'partial'`, `'failed'`, or `'blocked'` for a tool receipt."""
    if blocked_by:
        return "blocked"
    text = (raw_output or "").lstrip()
    if not text or text.startswith("[EXECUTOR NOTE]"):
        return "failed"
    if (is_macro is True or (is_macro is None and text.startswith("--- CMD:"))) and text.startswith("--- CMD:"):
        blocks = [blk for blk in re.split(r"(?m)^--- CMD: ", text) if blk.strip()]
        if blocks:
            states = [
                "failed" if "(FAILED) ---" in blk.partition("\n")[0] else _classify_single_body(blk.partition("\n")[2])
                for blk in blocks
            ]
            if all(s == "blocked" for s in states):
                return "blocked"
            if all(s in ("failed", "blocked") for s in states):
                return "failed"
            if any(s in ("failed", "blocked") for s in states):
                return "partial"
            return "success"
    return _classify_single_body(text)
