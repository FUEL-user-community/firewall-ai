"""
Gemini model configuration, mode classification, and thinking-level policy.
"""

import os
import re
from types import SimpleNamespace
from typing import Optional

DEFAULT_GEMINI_MODEL = "gemini-3.1-pro-preview"
_VALID_MODEL_ID_RE = re.compile(r"^(?:models/)?[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?$")

VALID_THINKING_LEVELS = frozenset({"low", "medium", "high", "xhigh"})
THINKING_LEVEL_DEFAULT_GEN4 = "high"
THINKING_LEVEL_DEFAULT_LEGACY = "medium"
MAX_TURNS = 30
DEFAULT_MAX_STEPS = 40


def _read_clamped_int_env(name: str, default: int, low: int, high: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return max(low, min(high, int(raw)))
    except ValueError:
        return default


def get_max_turns() -> int:
    """Resolve emergency turn cap from `NEO_MAX_TURNS` (clamped to `[5, 60]`), defaulting to `30`."""
    return _read_clamped_int_env("NEO_MAX_TURNS", MAX_TURNS, 5, 60)


def get_max_steps() -> int:
    """Resolve emergency tool-step cap from `NEO_MAX_STEPS` (clamped to `[10, 100]`), defaulting to `40`."""
    return _read_clamped_int_env("NEO_MAX_STEPS", DEFAULT_MAX_STEPS, 10, 100)

_EXPLICIT_MODES = frozenset({
    "low",
    "quick",
    "medium",
    "high",
    "xhigh",
    "deep",
    "diagnostic",
    "investigate",
})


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
    return (os.getenv("GEMINI_MODEL") or "").strip() or DEFAULT_GEMINI_MODEL


def classify_mode(query: str, target_mode: str = "default") -> str:
    """
    Resolve explicit effort/mode override (`low`/`quick`/`medium`/`high`/`xhigh`/`deep`/`diagnostic`/`investigate`).
    Returns `'default'` when unspecified so queries are never downgraded by keyword regex heuristics.
    """
    explicit = (target_mode or "default").strip().lower()
    if explicit in _EXPLICIT_MODES:
        return explicit
    return "default"


def get_thinking_level(mode: str = "default", model_name: Optional[str] = None) -> str:
    """
    Map explicit mode or `GEMINI_THINKING_LEVEL` to Gemini thinking effort.
    Gemini 4 models default to `'high'`; earlier models default to `'medium'` and clamp `'xhigh'` to `'high'`.
    """
    active_model = (model_name or get_gemini_model()).lower()
    is_gen4 = "gemini-4" in active_model
    norm_mode = (mode or "default").strip().lower()

    if norm_mode in ("deep", "xhigh"):
        return "xhigh" if is_gen4 else "high"
    if norm_mode in ("quick", "low"):
        return "low"
    if norm_mode in ("medium", "diagnostic"):
        return "medium"
    if norm_mode in ("high", "investigate"):
        return "high"

    env_level = os.getenv("GEMINI_THINKING_LEVEL", "").strip().lower()
    if env_level in VALID_THINKING_LEVELS:
        if env_level == "xhigh" and not is_gen4:
            return "high"
        return env_level

    return THINKING_LEVEL_DEFAULT_GEN4 if is_gen4 else THINKING_LEVEL_DEFAULT_LEGACY


def get_generation_config(target_mode: str = "default", model_name: Optional[str] = None) -> SimpleNamespace:
    """Return lightweight generation settings namespace consumed by `CoreBrain`."""
    active_model = (model_name or get_gemini_model()).lower()
    norm_mode = (target_mode or "default").strip().lower()
    if any(tag in active_model for tag in ("gemini-2.5", "gemini-3", "gemini-4")):
        max_tokens = 65536 if norm_mode in ("deep", "xhigh") else 32768
    else:
        max_tokens = 16384
    return SimpleNamespace(max_output_tokens=max_tokens, temperature=None)
