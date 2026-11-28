"""
Gemini model configuration, mode classification, and thinking-level policy.
"""

import os
import re
from types import SimpleNamespace

GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.1-pro-preview").strip()
_VALID_MODEL_ID_RE = re.compile(r"^(?:models/)?[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?$")

THINKING_LEVEL_INVESTIGATE = "high"
THINKING_LEVEL_DIAGNOSTIC = "medium"
MAX_TURNS = 14

_INVESTIGATION_WORDS = (
    r"drop", r"dropped", r"block", r"blocked", r"deny", r"denied", r"reject", r"rejected",
    r"down", r"fail", r"failing", r"failed", r"unreachable", r"timeout", r"reset",
    r"asymmetric", r"slow", r"intermittent", r"latency", r"loop", r"flap", r"flapping",
    r"packet", r"walk", r"trace", r"route\s+to", r"fib",
    r"pbf", r"nat\s+match", r"policy\s+match", r"root\s+cause",
    r"threat", r"audit", r"compromise", r"exploit", r"anomaly", r"investigate",
)
_INVESTIGATION_PATTERN = re.compile(r"\b(?:" + "|".join(_INVESTIGATION_WORDS) + r")\b", re.IGNORECASE)
_DIRECTIONAL_PATTERN = re.compile(r"\b(?:to|reach|dest|destination|from|blocked)\b", re.IGNORECASE)
_IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def validate_model_id(model_id: str) -> tuple[bool, str]:
    """Reject empty, whitespace-contaminated, or malformed (`..`/`--`) model IDs."""
    cleaned = (model_id or "").strip()
    if not cleaned:
        return False, "Model ID cannot be empty."
    if ".." in cleaned or "--" in cleaned:
        return False, f"Malformed model ID '{cleaned}' (contains consecutive '..' or '--' typo)."
    if not _VALID_MODEL_ID_RE.match(cleaned):
        return False, f"Malformed model ID '{cleaned}' (invalid characters or trailing punctuation)."
    return True, cleaned


def get_gemini_model() -> str:
    """Resolve active `GEMINI_MODEL` after `.env` loading."""
    return (os.getenv("GEMINI_MODEL") or GEMINI_MODEL or "gemini-3.1-pro-preview").strip()


def classify_mode(query: str, target_mode: str = "default") -> str:
    """
    Classify query depth as `'investigate'` or `'diagnostic'`.
    Explicit `'diagnostic'` or `'investigate'` overrides heuristic escalation.
    """
    explicit = (target_mode or "default").strip().lower()
    if explicit in ("diagnostic", "investigate"):
        return explicit
    if not query or not isinstance(query, str):
        return "diagnostic"
    if _INVESTIGATION_PATTERN.search(query):
        return "investigate"
    if _IP_PATTERN.search(query) and _DIRECTIONAL_PATTERN.search(query):
        return "investigate"
    return "diagnostic"


def get_thinking_level(mode: str) -> str:
    """Map mode string to Gemini thinking level (`'high'` or `'medium'`)."""
    return THINKING_LEVEL_INVESTIGATE if mode == "investigate" else THINKING_LEVEL_DIAGNOSTIC


def get_generation_config(target_mode: str = "default") -> SimpleNamespace:
    """Return lightweight generation settings namespace consumed by `CoreBrain`."""
    return SimpleNamespace(max_output_tokens=16384, temperature=None)
