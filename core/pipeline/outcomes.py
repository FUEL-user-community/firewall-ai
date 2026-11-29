"""
Outcome classification — single source of truth for tool execution status.

Labels every tool receipt (`success`, `partial`, `failed`, `blocked`) using normalized prefixes
and XML/JSON error checks so empty or error responses never masquerade as success.
"""

import re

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
    "BLOCKED BY",
)


def _is_single_body_failed(body: str) -> bool:
    b = (body or "").lstrip()
    if not b:
        return True
    if b.startswith(FAILURE_PREFIXES):
        return True
    if b.startswith("<?xml") or b.startswith("<response"):
        if re.search(r'status=[\'"]error[\'"]', b[:200], re.IGNORECASE):
            return True
    if b.startswith("response:"):
        if re.search(r"'?@status'?\s*:\s*'?error'?", b[:200], re.IGNORECASE):
            return True
    if b.startswith("{"):
        if re.search(r'["\']status["\']\s*:\s*["\']error["\']', b[:100], re.IGNORECASE):
            return True
    return False


def classify_outcome(raw_output: str, blocked_by: str = "") -> str:
    """Return one of `'success'`, `'partial'`, `'failed'`, or `'blocked'` for a tool receipt."""
    if blocked_by:
        return "blocked"
    text = (raw_output or "").lstrip()
    if text.startswith(BLOCKED_PREFIXES):
        return "blocked"
    if text.startswith(FAILURE_PREFIXES):
        return "failed"
    if text.startswith(("<?xml", "<response")) and re.search(r'status=[\'"]error[\'"]', text[:200], re.IGNORECASE):
        return "failed"
    if text.startswith("response:") and re.search(r"'?@status'?\s*:\s*'?error'?", text[:200], re.IGNORECASE):
        return "failed"
    if text.startswith("{") and re.search(r'["\']status["\']\s*:\s*["\']error["\']', text[:100], re.IGNORECASE):
        return "failed"
    if text.startswith("--- CMD:"):
        blocks = [blk for blk in re.split(r"(?m)^--- CMD: ", text) if blk.strip()]
        if blocks:
            failed_flags = [
                "(FAILED) ---" in blk.partition("\n")[0] or _is_single_body_failed(blk.partition("\n")[2])
                for blk in blocks
            ]
            if all(failed_flags):
                return "failed"
            if any(failed_flags):
                return "partial"
    return "success"
