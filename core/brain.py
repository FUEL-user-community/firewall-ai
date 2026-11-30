"""
Central agentic diagnostic loop (`CoreBrain`).

Connects `ToolKeeper`, `PromptAssembler`, `google-genai` v2 (`_GenaiV2CompatModel`),
`CircuitBreaker`, `ToolExecutor`, and `ResponseSynthesizer` into one request-scoped
turn loop.
"""

from dataclasses import dataclass, field
import logging
import math
import os
import random
import re
import threading
import time
from typing import Any, Callable, Dict, List, Optional
import uuid

from core.integrations.secrets import get_secret
from core.pipeline.genai_compat import (
    _GenaiV2CompatModel,
    _extract_usage_metadata,
    make_function_response_part,
)
from core.pipeline.model_config import (
    MAX_TURNS,
    classify_mode,
    get_gemini_model,
    get_generation_config,
    get_max_steps,
    get_max_turns,
    get_thinking_level,
    validate_model_id,
)
from core.pipeline.prompt_assembler import (
    EMERGENCY_WRAPUP_DIRECTIVE,
    build_circuit_breaker_reflection_prompt,
    build_fleet_context,
    build_reality_prompt,
    get_ceiling_directive,
    get_system_prompt,
    load_devices_config,
    resolve_target_device,
    sanitize_circuit_breaker_reason,
)
from core.pipeline.synthesizer import ResponseSynthesizer
from core.pipeline.tool_executor import ToolExecutor
from core.pipeline.tool_keeper import ToolKeeper
from core.safety.circuit_breaker import CircuitBreaker, CircuitBreakerError
from core.safety.hitl import get_hitl_provider, set_hitl_provider
from core.safety.policy_engine import PolicyEngine
from core.safety.scrubber import scrub, scrub_registered_secrets, strip_prompt_injection_markers

logger = logging.getLogger(__name__)

DEFAULT_TRACE_ID_LEN = 8


def _get_request_timeout() -> float:
    try:
        val = float(os.getenv("GEMINI_REQUEST_TIMEOUT", "180.0"))
        if not math.isfinite(val):
            return 180.0
        return max(5.0, min(600.0, val))
    except ValueError:
        return 180.0


def _canonical_device_key(device: Optional[str]) -> str:
    """Resolve `None` / `'default'` aliases to the canonical lowercased default firewall key."""
    raw = (device or "").strip()
    if raw and raw.lower() != "default":
        return raw.lower()
    cfg = load_devices_config()
    firewalls = cfg.get("firewalls", {}) if isinstance(cfg, dict) else {}
    if isinstance(firewalls, dict):
        for name, info in firewalls.items():
            if isinstance(info, dict) and info.get("default", False):
                return str(name).strip().lower()
        if firewalls:
            return str(next(iter(firewalls))).strip().lower()
    return "default"


@dataclass
class InvestigationState:
    """Request-scoped execution state for a single operator query."""

    trace_id: str
    manifest_str: str
    thinking_level: str
    base_config: Any
    circuit_breaker: CircuitBreaker
    tool_executor: ToolExecutor
    status_callback: Optional[Callable[[str], None]] = None
    receipt_callback: Optional[Callable[[int, Dict[str, Any]], None]] = None
    abort_event: Optional[threading.Event] = None
    prev_turn_tools: List[str] = field(default_factory=list)
    investigation_trace: List[Dict[str, Any]] = field(default_factory=list)
    receipts: List[Dict[str, Any]] = field(default_factory=list)
    user_query: str = ""
    ssh_context: Optional[str] = None
    sp3_overlay: Optional[str] = None
    target_device: Optional[str] = None
    max_turns: int = MAX_TURNS
    started_at: float = field(default_factory=time.monotonic)
    usage: Dict[str, int] = field(
        default_factory=lambda: {
            "input_tokens": 0,
            "cached_tokens": 0,
            "output_tokens": 0,
            "thought_tokens": 0,
        }
    )

    def emit(self, msg: str) -> None:
        if self.status_callback:
            try:
                self.status_callback(msg)
            except Exception as cb_err:
                logger.debug(f"[{self.trace_id}] Status callback error: {cb_err}")

    def is_aborted(self) -> bool:
        return self.abort_event is not None and self.abort_event.is_set()


def _accumulate_usage(state: InvestigationState, response: Any) -> None:
    """Sum token counts from a normalized `_GenaiV2ResponseView` or raw `usage_metadata` response."""
    if response is None:
        return
    raw_usage = getattr(response, "usage", None)
    if isinstance(raw_usage, dict):
        counts = raw_usage
    elif getattr(response, "usage_metadata", None) is not None:
        counts = _extract_usage_metadata(response)
    else:
        return
    for key in ("input_tokens", "cached_tokens", "output_tokens", "thought_tokens"):
        val = counts.get(key)
        if val is None or isinstance(val, bool):
            continue
        if isinstance(val, (int, float)) and val > 0:
            state.usage[key] = state.usage.get(key, 0) + int(val)


@dataclass
class TurnPartsResult:
    tool_parts: List[Any] = field(default_factory=list)


class CoreBrain:
    """Manages the Gemini v2 diagnostic loop, mounted PAN-OS tools, and rolling session memory."""

    def __init__(self):
        try:
            self.api_key: Optional[str] = get_secret("gemini_api_key")
        except Exception as exc:
            logger.error(f"[BRAIN] Failed to load Gemini API key: {exc}")
            self.api_key = None

        self.keeper = ToolKeeper()
        self.tools = self.keeper.get_tools()
        logger.info(f"[BRAIN] ToolKeeper mounted {len(self.tools)} read-only tools.")

        if not self.api_key:
            logger.error("[BRAIN] GEMINI_API_KEY not found — model unavailable.")
            self.model: Optional[_GenaiV2CompatModel] = None
        else:
            safety_level = os.getenv("GEMINI_SAFETY_LEVEL", "security_audit").lower().strip()
            if safety_level in ("security_audit", "off", "block_none"):
                safety_settings = [
                    {"category": "HARM_CATEGORY_HARASSMENT", "threshold": "BLOCK_NONE"},
                    {"category": "HARM_CATEGORY_HATE_SPEECH", "threshold": "BLOCK_NONE"},
                    {"category": "HARM_CATEGORY_SEXUALLY_EXPLICIT", "threshold": "BLOCK_NONE"},
                    {"category": "HARM_CATEGORY_DANGEROUS_CONTENT", "threshold": "BLOCK_NONE"},
                ]
            elif safety_level == "relaxed":
                safety_settings = [
                    {"category": "HARM_CATEGORY_HARASSMENT", "threshold": "BLOCK_ONLY_HIGH"},
                    {"category": "HARM_CATEGORY_HATE_SPEECH", "threshold": "BLOCK_ONLY_HIGH"},
                    {"category": "HARM_CATEGORY_SEXUALLY_EXPLICIT", "threshold": "BLOCK_ONLY_HIGH"},
                    {"category": "HARM_CATEGORY_DANGEROUS_CONTENT", "threshold": "BLOCK_ONLY_HIGH"},
                ]
            else:
                safety_settings = None

            active_model_name = get_gemini_model()
            ok_mid, mid_err = validate_model_id(active_model_name)
            if not ok_mid:
                logger.error(f"[BRAIN] Invalid GEMINI_MODEL: {mid_err}")
            self.model_name = active_model_name

            self.model = _GenaiV2CompatModel(
                api_key=self.api_key,
                model_name=active_model_name,
                tools=self.tools,
                system_instruction=get_system_prompt(),
                safety_settings=safety_settings,
            )
            logger.info(f"[BRAIN] Model initialized: {active_model_name} ({len(self.tools)} tools, safety={safety_level})")

        self.license_context = (
            "Subscriptions: unverified this session (use get_device_profile(include_licenses=True) for audits, "
            "or license_info for a single lookup, before assuming Threat/WildFire/URL enforcement)."
        )
        self.policy = PolicyEngine()
        self.hitl = get_hitl_provider()
        set_hitl_provider(self.hitl)
        self.synthesizer = ResponseSynthesizer()
        self._resident_memory: List[Dict[str, Any]] = []
        self._session_facts: Dict[str, Dict[str, Any]] = {}
        self._memory_lock = threading.Lock()

    def set_hitl(self, provider) -> None:
        """Update the HITL provider both on `CoreBrain` and in `core.safety.hitl`."""
        self.hitl = provider
        set_hitl_provider(provider)

    def reset_resident_session(self) -> None:
        from core.panos.posture import clear_device_profile_cache

        with self._memory_lock:
            self._resident_memory.clear()
            facts = getattr(self, "_session_facts", None)
            if isinstance(facts, dict):
                facts.clear()
        clear_device_profile_cache()
        logger.info("[RESIDENT] Session memory cleared.")

    def get_resident_memory_snapshot(self) -> List[Dict[str, Any]]:
        with self._memory_lock:
            return [dict(item) for item in self._resident_memory]

    def _format_resident_memory(self) -> str:
        with self._memory_lock:
            if not self._resident_memory:
                return ""
            items = list(self._resident_memory[-10:])
        lines = ["<resident_session_memory>"]
        for idx, turn_rec in enumerate(items, 1):
            tools_used = ", ".join(turn_rec.get("tools", [])) or "none"
            op_txt = strip_prompt_injection_markers(scrub(str(turn_rec.get("operator", "") or "")))
            reply_txt = strip_prompt_injection_markers(scrub(str(turn_rec.get("reply", "") or "")))
            if idx <= len(items) - 2 and len(reply_txt) > 1200:
                reply_txt = reply_txt[:1197] + "..."
            lines.append(
                f"[Exchange {idx}]\n"
                f"Operator: {op_txt}\n"
                f"Tools Executed: {tools_used}\n"
                f"Your Prior Response: {reply_txt}"
            )
        lines.append("</resident_session_memory>")
        lines.append(
            "[Static device facts in <peripheral_device_state> do not need re-polling unless a commit occurred; "
            "if the operator asks only to rewrite, reformat, or clarify your prior response above, answer directly without re-running tools; "
            "volatile runtime state (sessions, counters, logs, BGP/VPN) should be re-checked whenever relevant.]"
        )
        return "\n\n".join(lines)

    def _update_session_facts(self, device: Optional[str], receipts: list) -> None:
        """Passively extract compact peripheral device facts from `SUCCESS` tool receipts."""
        by_device_updates: Dict[str, Dict[str, Any]] = {}
        by_device_zones: Dict[str, List[str]] = {}

        for rec in receipts or []:
            if rec.get("status") != "success":
                continue
            raw = str(rec.get("raw_output") or "")
            tool_name = str(rec.get("tool") or "").lower()
            args = rec.get("args") or {}
            rec_dev = _canonical_device_key(args.get("target_device") or device)
            if not raw:
                continue

            updates = by_device_updates.setdefault(rec_dev, {})
            zones = by_device_zones.setdefault(rec_dev, [])

            if m := re.search(r"(?m)^\s*(?:sw[-_]version)\s*:\s*['\"]?([0-9]+\.[0-9]+[^\s'\"]*)", raw, re.IGNORECASE):
                updates["sw_version"] = m.group(1)
            if m := re.search(r"(?m)^\s*model\s*:\s*['\"]?([A-Za-z0-9._-]+)", raw, re.IGNORECASE):
                updates["model"] = m.group(1).strip()
            if tool_name == "license_info":
                updates["licenses_verified"] = "yes"
            if tool_name == "get_device_profile":
                if args.get("include_licenses") or re.search(
                    r"(?m)^\s*licenses(?:_summary)?\s*:", raw, re.IGNORECASE
                ):
                    updates["licenses_verified"] = "yes"
                if m := re.search(r"(?m)^\s*status\s*:\s*['\"]?([^\n'\"]{3,48})", raw, re.IGNORECASE):
                    updates["eol_status"] = m.group(1).strip()
                if m := re.search(r"(?m)^\s*panorama_managed\s*:\s*['\"]?(yes|no)\b", raw, re.IGNORECASE):
                    updates["panorama_managed"] = m.group(1).lower()
                if m := re.search(r"(?m)^\s*multi_vsys\s*:\s*['\"]?(on|off|yes|no)\b", raw, re.IGNORECASE):
                    updates["multi_vsys"] = m.group(1).lower()
                if m := re.search(r"(?m)^\s*pending_uncommitted_changes\s*:\s*['\"]?(yes|no)\b", raw, re.IGNORECASE):
                    updates["pending_uncommitted_changes"] = m.group(1).lower()
            if m := re.search(r"(?m)^\s*uptime\s*:\s*['\"]?([^\n'\"]{3,48})", raw, re.IGNORECASE):
                updates["uptime"] = m.group(1).strip()

            op_cmd_low = str(args.get("cmd") or args.get("command") or "").lower()
            is_ha_source = (
                tool_name.startswith("ha_")
                or tool_name in ("get_telemetry_snapshot", "get_device_profile")
                or (tool_name == "execute_operational_command" and "high-availability" in op_cmd_low)
            )
            if is_ha_source:
                ha_key_pat = (
                    r"(?:ha_role|ha_state|local_state|state)"
                    if (tool_name.startswith("ha_") or "high-availability" in op_cmd_low)
                    else r"(?:ha_role|ha_state|local_state)"
                )
                if m := re.search(
                    rf"(?m)^\s*{ha_key_pat}\s*:\s*['\"]?(active|passive|standalone|suspended|non-functional)\b",
                    raw,
                    re.IGNORECASE,
                ):
                    updates["ha_role"] = m.group(1).lower()
            if m := re.search(r"(?m)^\s*(?:active_sessions|num-active)\s*:\s*(\d+)", raw, re.IGNORECASE):
                updates["active_sessions"] = int(m.group(1))
            if m := re.search(r"(?m)^\s*cps\s*:\s*(\d+)", raw, re.IGNORECASE):
                updates["cps"] = int(m.group(1))
            if m := re.search(r"(?m)^\s*data_cpu\s*:\s*([0-9]+(?:\.[0-9]+)?)", raw, re.IGNORECASE):
                updates["data_cpu"] = float(m.group(1))

            for zm in re.findall(
                r"(?m)^\s*(?:from_zone|final_to_zone|egress_zone|evaluated_from_zone|evaluated_to_zone|zone)\s*:\s*['\"]?([A-Za-z0-9_.-]{1,31})",
                raw,
                re.IGNORECASE,
            ):
                if zm.lower() not in ("any", "unknown") and zm not in zones:
                    zones.append(zm)

        all_devs = set(by_device_updates) | set(by_device_zones)
        if not any(by_device_updates.get(d) or by_device_zones.get(d) for d in all_devs):
            return

        with self._memory_lock:
            if not hasattr(self, "_session_facts") or self._session_facts is None:
                self._session_facts = {}
            for dev_key in all_devs:
                upd = by_device_updates.get(dev_key) or {}
                zlist = by_device_zones.get(dev_key) or []
                if not upd and not zlist:
                    continue
                dev_facts = self._session_facts.setdefault(dev_key, {})
                dev_facts.update(upd)
                if zlist:
                    existing_zones = list(dev_facts.get("zones_seen") or [])
                    for z in zlist:
                        if z not in existing_zones:
                            existing_zones.append(z)
                    dev_facts["zones_seen"] = existing_zones[:12]

    def _format_peripheral_context(self, device: Optional[str]) -> str:
        """Format cached per-device peripheral state card (~150 tokens) for turn grounding."""
        facts_map = getattr(self, "_session_facts", None)
        if not isinstance(facts_map, dict):
            return ""
        dev_key = _canonical_device_key(device)
        with self._memory_lock:
            entry = dict(facts_map.get(dev_key) or {})
        if not entry:
            return ""
        safe_dev = strip_prompt_injection_markers(scrub(dev_key)).replace('"', "'")
        lines = [f'<peripheral_device_state device="{safe_dev}">']
        for k, v in entry.items():
            if k == "zones_seen" and isinstance(v, list):
                safe_zones = [strip_prompt_injection_markers(scrub(str(z))) for z in v]
                lines.append(f"zones_seen: [{', '.join(safe_zones)}]")
            else:
                lines.append(f"{k}: {strip_prompt_injection_markers(scrub(str(v)))}")
        lines.append("</peripheral_device_state>")
        return "\n".join(lines)

    def _record_resident_turn(self, query: str, receipts: list, reply: str) -> None:
        clean_reply = (reply or "").strip()
        if not clean_reply or clean_reply.startswith((
            "[ERROR]",
            "**Status:** Interrupted",
            "Error: Offline Mode",
            "[ABORTED]",
            "[TIMEOUT]",
        )):
            return
        tool_summaries = [f"{r.get('tool', 'unknown')}:{r.get('status', 'ok')}" for r in (receipts or [])[:100]]
        if len(clean_reply) > 4000:
            clean_reply = clean_reply[:3997] + "..."
        with self._memory_lock:
            self._resident_memory.append({
                "operator": (query or "").strip()[:400],
                "tools": tool_summaries,
                "reply": clean_reply,
            })
            if len(self._resident_memory) > 10:
                self._resident_memory = self._resident_memory[-10:]

    def _init_investigation_state(
        self,
        user_query: str,
        status_callback: Optional[Callable[[str], None]],
        target_mode: Optional[str],
        abort_event: Optional[threading.Event] = None,
        temperature: Optional[float] = None,
        target_device: Optional[str] = None,
        ssh_context: Optional[str] = None,
        sp3_overlay: Optional[str] = None,
        receipt_callback: Optional[Callable[[int, Dict[str, Any]], None]] = None,
    ) -> InvestigationState:
        trace_id = str(uuid.uuid4())[:DEFAULT_TRACE_ID_LEN]
        max_steps = get_max_steps()
        max_turns = get_max_turns()
        circuit_breaker = CircuitBreaker(max_steps=max_steps, max_loops=4, max_consecutive_failures=12)
        resolved_device = resolve_target_device(user_query, target_device)
        all_tools = self.tools or self.keeper.get_tools()
        manifest_str = ", ".join(t.__name__ for t in all_tools)

        tool_executor = ToolExecutor(
            policy=self.policy,
            hitl=self.hitl,
            circuit_breaker=circuit_breaker,
            tools=all_tools,
            default_target_device=resolved_device,
        )

        effective_mode = target_mode or "default"
        mode = classify_mode(user_query, target_mode=effective_mode)
        thinking_level = get_thinking_level(mode, model_name=getattr(self, "model_name", None))
        base_config = get_generation_config(
            target_mode=effective_mode,
            model_name=getattr(self, "model_name", None),
        )
        if temperature is not None:
            base_config.temperature = temperature

        logger.info(f"[{trace_id}] Investigation started: mode={mode}, thinking={thinking_level}, tools={len(all_tools)}")

        state = InvestigationState(
            trace_id=trace_id,
            manifest_str=manifest_str,
            thinking_level=thinking_level,
            base_config=base_config,
            circuit_breaker=circuit_breaker,
            tool_executor=tool_executor,
            status_callback=status_callback,
            receipt_callback=receipt_callback,
            abort_event=abort_event,
            user_query=user_query,
            ssh_context=(ssh_context or "").strip() or None,
            sp3_overlay=(sp3_overlay or "").strip() or None,
            target_device=resolved_device,
            max_turns=max_turns,
        )
        state.emit(f"Connecting to firewall -- {mode} mode...")
        return state

    def _build_reality_prompt(self, state: InvestigationState) -> str:
        dev_key = _canonical_device_key(state.target_device)
        facts_map = getattr(self, "_session_facts", None)
        licenses_verified = False
        if isinstance(facts_map, dict):
            with self._memory_lock:
                licenses_verified = (facts_map.get(dev_key) or {}).get("licenses_verified") == "yes"
        prompt = build_reality_prompt(
            manifest_str=state.manifest_str,
            fleet_context=build_fleet_context(),
            license_context="" if licenses_verified else self.license_context,
            thinking_level=state.thinking_level,
        )
        if state.target_device:
            prompt += (
                f"\n\nActive Target Firewall: '{state.target_device}' "
                f"(tool calls default to '{state.target_device}' unless target_device is explicitly overridden)."
            )
        return prompt

    def _execute_with_quota_retry(
        self,
        call_fn: Callable[[], Any],
        max_retries: int = 3,
        operation_name: str = "Model Call",
        abort_event: Optional[threading.Event] = None,
    ) -> Any:
        for attempt in range(max_retries + 1):
            if abort_event is not None and abort_event.is_set():
                raise InterruptedError("Aborted before model retry")
            try:
                return call_fn()
            except Exception as exc:
                err_str = str(exc)
                is_quota = "429" in err_str or "Quota exceeded" in err_str or "RESOURCE_EXHAUSTED" in err_str
                is_timeout = "504" in err_str or "Deadline" in err_str or "DEADLINE_EXCEEDED" in err_str or "timed out" in err_str.lower()
                if (not is_quota and not is_timeout) or attempt >= max_retries:
                    raise
                wait = (2**attempt) + random.uniform(0, 1)
                reason = "rate-limited" if is_quota else "deadline/timeout (504)"
                logger.warning(f"[RETRY] {get_gemini_model()} {reason} during {operation_name}; retrying in {wait:.1f}s...")
                if abort_event is not None:
                    if abort_event.wait(wait):
                        raise InterruptedError("Aborted during retry backoff") from None
                else:
                    time.sleep(wait)

    def _execute_initial_turn(self, chat: Any, reality_check: str, state: InvestigationState) -> tuple[Any, Optional[str]]:
        try:
            parts_out = [reality_check]
            periph = self._format_peripheral_context(state.target_device)
            if periph:
                parts_out.append(periph)
            session_mem = self._format_resident_memory()
            if session_mem:
                parts_out.append(session_mem)
            if state.ssh_context:
                clean_ssh = strip_prompt_injection_markers(scrub(state.ssh_context))
                parts_out.append(f"<ssh_pane_capture>\n{clean_ssh}\n</ssh_pane_capture>")
            if state.sp3_overlay:
                clean_sp3 = strip_prompt_injection_markers(scrub(state.sp3_overlay))
                parts_out.append(f"<sp3_cross_plane_verification>\n{clean_sp3}\n</sp3_cross_plane_verification>")
            parts_out.append(f"<operator_message>{state.user_query}</operator_message>")
            user_msg = "\n\n".join(parts_out)

            response = self._execute_with_quota_retry(
                lambda: chat.send_message([user_msg]),
                operation_name="initial turn",
                abort_event=state.abort_event,
            )
            return response, None
        except InterruptedError:
            return None, "[ABORTED] Cancelled by operator (Ctrl+C)."
        except Exception as exc:
            err_txt = str(exc)
            if "404" in err_txt and ("models/" in err_txt or "not found" in err_txt.lower()):
                bad_model = getattr(self, "model_name", get_gemini_model())
                detail = scrub_registered_secrets(scrub(" ".join(err_txt.split())[:220]))
                return None, (
                    f"[MODEL NOT FOUND] GEMINI_MODEL='{bad_model}' returned HTTP 404 ({detail}). "
                    "Run 'python3 neo_cli.py --models' to list valid models for your key and update GEMINI_MODEL in .env."
                )
            logger.exception(f"[{state.trace_id}] Initial investigation turn failed: {exc}")
            return None, "An internal error occurred during initial investigation. Run with --verbose for details."

    def _process_turn_parts(
        self,
        response: Any,
        state: InvestigationState,
        turn: int,
        turn_result: Optional[TurnPartsResult] = None,
    ) -> TurnPartsResult:
        result = turn_result if turn_result is not None else TurnPartsResult()
        try:
            parts = response.parts
        except (ValueError, AttributeError) as part_err:
            block_reason = getattr(getattr(response, "prompt_feedback", None), "block_reason", None)
            logger.warning(f"[{state.trace_id}] Response parts unavailable ({block_reason or part_err})")
            return result

        for part in parts:
            if state.is_aborted():
                break

            thought_txt = (getattr(part, "thought_text", None) or "").strip()
            if thought_txt:
                clean_thought = " | ".join(line.strip() for line in thought_txt.splitlines() if line.strip())
                state.emit(f"[THINKING] {clean_thought[:150]}...")
                state.investigation_trace.append({"turn": turn, "raw_reasoning": thought_txt})
            elif getattr(part, "text", None):
                match = re.search(r"<REASONING>(.*?)</REASONING>", part.text, re.DOTALL | re.IGNORECASE)
                if match:
                    reasoning_text = match.group(1).strip()
                    clean_line = " | ".join(line.strip() for line in reasoning_text.splitlines() if line.strip())
                    state.emit(f"[DIAGNOSTICS] {clean_line[:150]}...")
                    state.investigation_trace.append({"turn": turn, "raw_reasoning": reasoning_text})

            if part.function_call:
                if state.is_aborted():
                    break
                exec_result = state.tool_executor.execute_function_call(
                    part=part,
                    manifest_str=state.manifest_str,
                    trace_id=state.trace_id,
                    step_number=len(state.receipts) + 1,
                )
                result.tool_parts.append(exec_result.response_part)
                state.prev_turn_tools.append(exec_result.tool_name)
                receipt_dict = {
                    "tool": exec_result.tool_name,
                    "args": exec_result.tool_args,
                    "duration_ms": exec_result.duration_ms,
                    "status": exec_result.status,
                    "blocked_by": exec_result.blocked_by,
                    "raw_output": exec_result.raw_output or "",
                }
                state.receipts.append(receipt_dict)
                if state.receipt_callback:
                    try:
                        state.receipt_callback(len(state.receipts), receipt_dict)
                    except Exception as rcb_err:
                        logger.debug(f"[{state.trace_id}] Receipt callback error: {rcb_err}")
                if hasattr(state.circuit_breaker, "track_outcome"):
                    state.circuit_breaker.track_outcome(exec_result.status)

        return result

    def _step_tool_feedback(
        self,
        chat: Any,
        turn_result: TurnPartsResult,
        state: InvestigationState,
        turn: int,
    ) -> Any:
        tool_names_str = ", ".join(state.prev_turn_tools)
        n_tools = len(state.prev_turn_tools)
        label = f"{n_tools} tool results" if n_tools > 2 else tool_names_str
        logger.info(f"[{state.trace_id}] Turn {turn + 1}: feeding back {len(turn_result.tool_parts)} tool result(s) ({tool_names_str})")
        state.emit(f"Analyzing {label}...")

        message_payload = list(turn_result.tool_parts)
        ceiling_directive = get_ceiling_directive(
            len(state.receipts),
            max_steps=state.circuit_breaker.max_steps,
        )
        if not ceiling_directive and turn >= max(1, state.max_turns - 2):
            ceiling_directive = EMERGENCY_WRAPUP_DIRECTIVE

        disable_tools = bool(ceiling_directive)
        if ceiling_directive:
            message_payload.append(ceiling_directive)

        return self._execute_with_quota_retry(
            lambda: chat.send_message(message_payload, disable_tools=disable_tools),
            operation_name=f"turn {turn + 1} feedback",
            abort_event=state.abort_event,
        )

    def _finalize_investigation(self, response: Any, state: InvestigationState) -> str:
        state.emit("Finalizing response...")
        final_text = self.synthesizer.synthesize_final(response, state.trace_id, receipts=state.receipts)
        self._update_session_facts(state.target_device, state.receipts)
        self._record_resident_turn(state.user_query, state.receipts, final_text)
        return final_text

    def investigate(
        self,
        user_query: str,
        temperature: Optional[float] = None,
        status_callback: Optional[Callable[[str], None]] = None,
        target_mode: Optional[str] = None,
        abort_event: Optional[threading.Event] = None,
        return_details: bool = False,
        target_device: Optional[str] = None,
        ssh_context: Optional[str] = None,
        sp3_overlay: Optional[str] = None,
        receipt_callback: Optional[Callable[[int, Dict[str, Any]], None]] = None,
    ) -> Any:
        """Execute a diagnostic tool loop for `user_query` and return the synthesized verdict."""
        if (user_query or "").strip().lower() in ("/reset", "reset session"):
            self.reset_resident_session()
            msg = "Resident session memory cleared."
            return {"verdict": msg, "receipts": [], "reasoning": [], "trace_id": "reset"} if return_details else msg

        if not self.model:
            err = "Error: Offline Mode (No API Key or Model configured)."
            return {"verdict": err, "receipts": [], "reasoning": [], "trace_id": "offline"} if return_details else err

        state = self._init_investigation_state(
            user_query=user_query,
            status_callback=status_callback,
            target_mode=target_mode,
            abort_event=abort_event,
            temperature=temperature,
            target_device=target_device,
            ssh_context=ssh_context,
            sp3_overlay=sp3_overlay,
            receipt_callback=receipt_callback,
        )

        def _wrap_return(verdict_val: str) -> Any:
            if return_details:
                return {
                    "verdict": verdict_val,
                    "receipts": list(state.receipts),
                    "reasoning": list(state.investigation_trace),
                    "trace_id": state.trace_id,
                    "duration_s": round(max(0.0, time.monotonic() - state.started_at), 2),
                    "usage": dict(state.usage),
                }
            return verdict_val

        reality_check = self._build_reality_prompt(state)
        timeout_ms = int(_get_request_timeout() * 1000)
        chat = self.model.start_chat(
            thinking_level=state.thinking_level.upper(),
            timeout_ms=timeout_ms,
            temperature=getattr(state.base_config, "temperature", None),
            max_output_tokens=getattr(state.base_config, "max_output_tokens", 16384),
        )

        response, err = self._execute_initial_turn(chat, reality_check, state)
        if err:
            return _wrap_return(err)
        _accumulate_usage(state, response)

        for turn in range(state.max_turns):
            if state.is_aborted():
                return _wrap_return("[ABORTED] Cancelled by operator (Ctrl+C).")

            state.prev_turn_tools = []
            turn_result = TurnPartsResult()
            try:
                self._process_turn_parts(response, state, turn, turn_result=turn_result)

                if state.is_aborted():
                    return _wrap_return("[ABORTED] Cancelled by operator (Ctrl+C).")

                if turn_result.tool_parts:
                    response = self._step_tool_feedback(chat, turn_result, state, turn)
                    _accumulate_usage(state, response)
                    continue
            except CircuitBreakerError as cbe:
                logger.error(f"[{state.trace_id}] Circuit Breaker tripped at turn {turn + 1}: {cbe}")
                try:
                    safe_reason = sanitize_circuit_breaker_reason(str(cbe))
                    all_fcs = [
                        p.function_call
                        for p in (getattr(response, "parts", None) or [])
                        if getattr(p, "function_call", None)
                    ]
                    reflection_payload: List[Any] = list(turn_result.tool_parts)
                    for fc in all_fcs[len(turn_result.tool_parts):]:
                        reflection_payload.append(make_function_response_part(fc.name, f"[HALTED] {safe_reason}"))
                    reflection_payload.append(build_circuit_breaker_reflection_prompt(safe_reason))
                    partial = self._execute_with_quota_retry(
                        lambda rp=reflection_payload: chat.send_message(rp, disable_tools=True),
                        operation_name="circuit break reflection",
                        abort_event=state.abort_event,
                    )
                    _accumulate_usage(state, partial)
                    partial_text = self.synthesizer.synthesize_final(partial, state.trace_id, receipts=state.receipts).strip()
                    has_verified = any(
                        str(r.get("status") or "").lower() in ("success", "partial")
                        for r in state.receipts
                    )
                    if partial_text and not partial_text.startswith("**Status:** Interrupted") and has_verified:
                        self._update_session_facts(state.target_device, state.receipts)
                        self._record_resident_turn(
                            state.user_query,
                            state.receipts,
                            f"[PARTIAL — HALTED]\n{partial_text}",
                        )
                    return _wrap_return(f"[HALTED] Investigation halted by Safety Governor\n\n{partial_text}")
                except Exception as reflect_err:
                    logger.warning(f"[{state.trace_id}] Circuit-breaker reflection failed: {reflect_err}")
                    return _wrap_return(f"[HALTED] {scrub_registered_secrets(scrub(str(cbe)))}")
            except Exception as exc:
                if isinstance(exc, InterruptedError) or state.is_aborted():
                    return _wrap_return("[ABORTED] Cancelled by operator (Ctrl+C).")
                safe_exc = scrub_registered_secrets(scrub(str(exc)))
                logger.error(f"[{state.trace_id}] Investigation step error at turn {turn + 1}: {safe_exc}")
                return _wrap_return(f"[ERROR] Model call failed after {len(state.receipts)} tool step(s): {safe_exc}")

            return _wrap_return(self._finalize_investigation(response, state))

        if response is not None:
            try:
                if getattr(response, "parts", None) or getattr(response, "text", None):
                    return _wrap_return(self._finalize_investigation(response, state))
            except Exception as txt_err:
                logger.debug(f"[{state.trace_id}] Fallback response text check skipped: {txt_err}")
        return _wrap_return(f"[TIMEOUT] Maximum turns ({state.max_turns}) reached.")
