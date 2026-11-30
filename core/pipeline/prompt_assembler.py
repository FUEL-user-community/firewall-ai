"""
System prompt loader, SHA-256 integrity verifier, and per-query reality anchor builder.
"""

import hashlib
import logging
import os
from pathlib import Path
import re
import threading
from typing import Optional

import yaml

logger = logging.getLogger(__name__)

_PROMPTS_PATH = Path(__file__).resolve().parent.parent.parent / "config" / "prompts.yaml"
_EXPECTED_PROMPTS_SHA = "1f8215a394fa65edfd48a8e74fb141dd6e357b27c51d2a23b54c45ed5601778d"

PROMPT_ASSEMBLY_ORDER = (
    "voice_and_workflow",
    "panos_physics",
    "grounding_and_safety",
)

CIRCUIT_BREAKER_REFLECTION_PROMPT = (
    "[SYSTEM: LOOP DETECTED. Your investigation is being terminated for safety. "
    "Before shutdown, produce a PARTIAL REPORT: "
    "1) WHAT_TRIED: List every tool you called and key findings. "
    "2) WHY_STALLED: One sentence on why you were repeating actions. "
    "3) RECOMMENDATION: What the human should investigate manually.]"
)

EMERGENCY_WRAPUP_DIRECTIVE = (
    "\n\n[SYSTEM: Tool execution is complete for this turn. "
    "Synthesize your final answer now from the verified receipts already gathered.]"
)


def sanitize_circuit_breaker_reason(reason: str) -> str:
    """Map raw CircuitBreakerError text to a non-numeric category label for model prompts."""
    low = (reason or "").lower()
    if "maximum step count" in low or "maximum step budget" in low:
        return "MAXIMUM STEP BUDGET REACHED"
    if "failure spiral" in low:
        return "FAILURE SPIRAL DETECTED"
    if "cyclic loop" in low:
        return "CYCLIC LOOP DETECTED"
    if "alternating loop" in low:
        return "ALTERNATING LOOP DETECTED"
    if "loop detected" in low:
        return "LOOP DETECTED"
    return "SAFETY GOVERNOR TRIGGERED"


def build_circuit_breaker_reflection_prompt(reason: str) -> str:
    """Format safety-governor halt reflection prompt with a non-numeric halt category."""
    safe_reason = sanitize_circuit_breaker_reason(reason)
    return (
        f"[SYSTEM: SAFETY GOVERNOR HALTED EXECUTION ({safe_reason}). "
        "Do NOT call any further tools. Produce a PARTIAL REPORT: "
        "1) WHAT_TRIED: List key verified findings from SUCCESS steps. "
        "2) WHY_HALTED: One sentence on why execution stopped. "
        "3) RECOMMENDATION: What the human should investigate manually.]"
    )


def verify_prompt_integrity(path: Optional[Path] = None) -> None:
    """Fail-closed if `config/prompts.yaml` does not match the pinned SHA-256 checksum."""
    target = path or _PROMPTS_PATH
    expected_sha = (os.getenv("NEO_PROMPTS_SHA_OVERRIDE") or _EXPECTED_PROMPTS_SHA).strip().lower()
    if not expected_sha or set(expected_sha) == {"0"}:
        raise RuntimeError("CRITICAL: Prompt integrity SHA is unset.")
    raw_bytes = target.read_bytes()
    actual_sha = hashlib.sha256(raw_bytes.replace(b"\r\n", b"\n")).hexdigest().lower()
    raw_sha = hashlib.sha256(raw_bytes).hexdigest().lower()
    if actual_sha != expected_sha and raw_sha != expected_sha:
        raise RuntimeError(
            f"CRITICAL: prompts.yaml checksum mismatch. Expected: {expected_sha[:16]}... Got: {actual_sha[:16]}..."
        )


def load_system_prompt(persona: str = "neo") -> str:
    """Verify, parse, and assemble all 3 required sections of `config/prompts.yaml`."""
    if not _PROMPTS_PATH.exists():
        raise FileNotFoundError(f"CRITICAL: System prompt config missing at {_PROMPTS_PATH}.")

    verify_prompt_integrity(_PROMPTS_PATH)

    with open(_PROMPTS_PATH, "r", encoding="utf-8") as f:
        try:
            data = yaml.safe_load(f)
        except yaml.YAMLError as exc:
            raise ValueError(f"CRITICAL: YAML parse error in {_PROMPTS_PATH}: {exc}") from exc

    if persona not in data:
        raise KeyError(f"CRITICAL: Persona '{persona}' not found in {_PROMPTS_PATH}.")

    persona_data = data[persona]
    assembled = []
    for key in PROMPT_ASSEMBLY_ORDER:
        if key not in persona_data:
            raise KeyError(f"CRITICAL: Required section '{key}' missing from persona '{persona}'.")
        assembled.append(persona_data[key].strip())

    return "\n\n".join(assembled)


_SYSTEM_PROMPT_CACHE: Optional[str] = None
_prompt_lock = threading.Lock()


def get_system_prompt() -> str:
    """Return the cached verified system prompt string."""
    global _SYSTEM_PROMPT_CACHE
    if _SYSTEM_PROMPT_CACHE is None:
        with _prompt_lock:
            if _SYSTEM_PROMPT_CACHE is None:
                _SYSTEM_PROMPT_CACHE = load_system_prompt()
    return _SYSTEM_PROMPT_CACHE


_DEVICES_CONFIG_PATH = Path(__file__).resolve().parent.parent.parent / "config" / "devices.yaml"
_devices_cache: dict = {}
_devices_cached_path: Optional[Path] = None
_devices_last_mtime: float = 0.0
_devices_lock = threading.Lock()


def _resolve_devices_config_path() -> Path:
    """Prefer CWD `config/devices.yaml` when present so standalone installs work outside repo root."""
    cwd_cfg = Path.cwd() / "config" / "devices.yaml"
    if cwd_cfg.exists():
        return cwd_cfg
    return _DEVICES_CONFIG_PATH


def load_devices_config() -> dict:
    """Load `devices.yaml` with mtime caching."""
    global _devices_cache, _devices_cached_path, _devices_last_mtime
    cfg_path = _resolve_devices_config_path()
    if not cfg_path.exists():
        return {}
    try:
        current_mtime = cfg_path.stat().st_mtime
        if current_mtime != _devices_last_mtime or cfg_path != _devices_cached_path:
            with _devices_lock:
                if current_mtime != _devices_last_mtime or cfg_path != _devices_cached_path:
                    with open(cfg_path, "r", encoding="utf-8") as f:
                        _devices_cache = yaml.safe_load(f) or {}
                    _devices_cached_path = cfg_path
                    _devices_last_mtime = current_mtime
        return _devices_cache
    except Exception as exc:
        logger.warning(f"[FLEET] Error reading devices config: {exc}")
        return _devices_cache


def build_fleet_context() -> str:
    """Build compact managed-device inventory string for per-turn model grounding."""
    try:
        data = load_devices_config()
        if not data and not _resolve_devices_config_path().exists():
            return "FLEET_INVENTORY: Single device mode (no devices.yaml found)."

        firewalls = data.get("firewalls", {}) if data else {}
        if not firewalls:
            return "FLEET_INVENTORY: No firewalls configured."

        lines = ["FLEET_INVENTORY: Managed devices:"]
        for name, info in firewalls.items():
            label = info.get("label", "")
            marker = " <- DEFAULT" if info.get("default", False) else ""
            lines.append(f"  - {name}: {label}{marker}")
        lines.append('Use target_device="<alias>" in tool calls to target a specific device.')
        return "\n".join(lines)
    except Exception as exc:
        logger.warning(f"[FLEET] Failed to build fleet context: {exc}")
        return "FLEET_INVENTORY: Unable to load (using default device)."


def resolve_target_device(user_query: str, explicit_device: Optional[str] = None) -> Optional[str]:
    """Resolve target firewall alias from explicit flag or word-boundary match in `user_query`."""
    if explicit_device:
        return explicit_device
    try:
        fw_dict = load_devices_config().get("firewalls", {})
        low_q = (user_query or "").lower()
        for fw_alias in fw_dict:
            pattern = r"(?<![a-zA-Z0-9_-])" + re.escape(fw_alias.lower()) + r"(?![a-zA-Z0-9_-])"
            if re.search(pattern, low_q):
                return fw_alias
    except Exception as exc:
        logger.debug(f"[PROMPT] Device resolution failed: {exc}")
    return None


def build_reality_prompt(
    manifest_str: str,
    fleet_context: str = "",
    license_context: str = "",
    thinking_level: str = "medium",
) -> str:
    """Assemble per-query reality check listing active mounted tools and fleet aliases."""
    _ = thinking_level
    fleet = fleet_context or build_fleet_context()
    parts = [
        f"REALITY_CHECK: Active mounted tools: [{manifest_str}].\nVerify tool names against this list before every call.",
        fleet,
    ]
    if license_context:
        parts.append(license_context)
    return "\n\n".join(parts)


def get_ceiling_directive(outward_receipts_count: int, max_steps: int = 40) -> Optional[str]:
    """Force final synthesis only when the high emergency step ceiling is approached."""
    if outward_receipts_count >= max(1, max_steps - 2):
        return EMERGENCY_WRAPUP_DIRECTIVE
    return None
