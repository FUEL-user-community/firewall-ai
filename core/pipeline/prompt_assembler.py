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
_EXPECTED_PROMPTS_SHA = "114da6f0c25080b0a0769575fea5b303112371c6eb4780d097a47a0394d0e19b"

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


def verify_prompt_integrity(path: Optional[Path] = None) -> str:
    """Fail-closed if `config/prompts.yaml` does not match `_EXPECTED_PROMPTS_SHA`; returns verified UTF-8 text."""
    target = path or _PROMPTS_PATH
    expected_sha = _EXPECTED_PROMPTS_SHA.strip().lower()
    if not expected_sha or set(expected_sha) == {"0"}:
        raise RuntimeError("CRITICAL: Prompt integrity SHA is unset.")
    raw_bytes = target.read_bytes()
    actual_sha = hashlib.sha256(raw_bytes.replace(b"\r\n", b"\n")).hexdigest().lower()
    raw_sha = hashlib.sha256(raw_bytes).hexdigest().lower()
    if actual_sha != expected_sha and raw_sha != expected_sha:
        raise RuntimeError(
            f"CRITICAL: prompts.yaml checksum mismatch. Expected: {expected_sha[:16]}... Got: {actual_sha[:16]}..."
        )
    return raw_bytes.decode("utf-8")


def load_system_prompt(persona: str = "neo") -> str:
    """Verify, parse (from verified bytes with zero TOCTOU), and assemble `config/prompts.yaml`."""
    if not _PROMPTS_PATH.exists():
        raise FileNotFoundError(f"CRITICAL: System prompt config missing at {_PROMPTS_PATH}.")

    verified_text = verify_prompt_integrity(_PROMPTS_PATH)
    try:
        data = yaml.safe_load(verified_text)
    except yaml.YAMLError as exc:
        raise ValueError(f"CRITICAL: YAML parse error in {_PROMPTS_PATH}: {exc}") from exc

    if not isinstance(data, dict) or persona not in data or not isinstance(data[persona], dict):
        raise KeyError(f"CRITICAL: Persona '{persona}' not found in {_PROMPTS_PATH}.")

    persona_data = data[persona]
    assembled = []
    for key in PROMPT_ASSEMBLY_ORDER:
        if key not in persona_data or not isinstance(persona_data[key], str):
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
    """Resolve `devices.yaml` from explicit `NEO_DEVICES_CONFIG` env override or pinned package config."""
    explicit = (os.getenv("NEO_DEVICES_CONFIG") or "").strip()
    if explicit:
        return Path(explicit).expanduser()
    return _DEVICES_CONFIG_PATH


def load_devices_config() -> dict:
    """Load `devices.yaml` with locked mtime caching."""
    global _devices_cache, _devices_cached_path, _devices_last_mtime
    cfg_path = _resolve_devices_config_path()
    with _devices_lock:
        if not cfg_path.exists():
            _devices_cache = {}
            _devices_cached_path = None
            _devices_last_mtime = 0.0
            return {}
        try:
            current_mtime = cfg_path.stat().st_mtime
            if current_mtime != _devices_last_mtime or cfg_path != _devices_cached_path:
                with open(cfg_path, "r", encoding="utf-8") as f:
                    loaded = yaml.safe_load(f) or {}
                _devices_cache = loaded if isinstance(loaded, dict) else {}
                _devices_cached_path = cfg_path
                _devices_last_mtime = current_mtime
            return dict(_devices_cache)
        except Exception as exc:
            logger.warning(f"[FLEET] Error reading devices config: {exc}")
            return dict(_devices_cache) if isinstance(_devices_cache, dict) else {}


def build_fleet_context() -> str:
    """Build compact managed-device inventory string for per-turn model grounding."""
    try:
        from core.safety.scrubber import scrub, strip_prompt_injection_markers

        data = load_devices_config()
        if not data and not _resolve_devices_config_path().exists():
            return "FLEET_INVENTORY: Single device mode (no devices.yaml found)."

        firewalls = data.get("firewalls", {}) if isinstance(data, dict) else {}
        if not isinstance(firewalls, dict) or not firewalls:
            return "FLEET_INVENTORY: No firewalls configured."

        lines = ["FLEET_INVENTORY: Managed devices:"]
        for name, info in firewalls.items():
            info_dict = info if isinstance(info, dict) else {}
            safe_name = strip_prompt_injection_markers(scrub(str(name))).replace("\n", " ")[:64]
            safe_label = strip_prompt_injection_markers(scrub(str(info_dict.get("label", "")))).replace("\n", " ")[:120]
            marker = " <- DEFAULT" if info_dict.get("default", False) else ""
            lines.append(f"  - {safe_name}: {safe_label}{marker}")
        lines.append('Use target_device="<alias>" in tool calls to target a specific device.')
        return "\n".join(lines)
    except Exception as exc:
        logger.warning(f"[FLEET] Failed to build fleet context: {exc}")
        return "FLEET_INVENTORY: Unable to load (using default device)."


def resolve_target_device(user_query: str, explicit_device: Optional[str] = None) -> Optional[str]:
    """Resolve target firewall alias from explicit flag or word-boundary match in `user_query`."""
    if explicit_device and explicit_device.strip():
        return explicit_device.strip()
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
