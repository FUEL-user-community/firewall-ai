"""
Safety-gated tool executor.

Runs every Gemini `function_call` through default-device resolution, `CircuitBreaker`,
ghost-tool verification, `PolicyEngine` / `CommandFilter`, short-lived read caching,
Pydantic schema / signature sanitization, and single-pass secret + IDPI scrubbing.
"""

from dataclasses import dataclass, field
import inspect
import json
import logging
import os
import time
from typing import Any, Dict, Optional

from core.pipeline.genai_compat import make_function_response_part
from core.pipeline.outcomes import classify_outcome
from core.pipeline.tool_schemas import TOOL_SCHEMAS
from core.safety.command_filter import CommandFilter
from core.safety.hitl import ApprovalRequest
from core.safety.policy_engine import PolicyViolationError
from core.safety.scrubber import scrub, strip_prompt_injection_markers

logger = logging.getLogger(__name__)

DEFAULT_MAX_TOOL_OUTPUT_CHARS = 32768


def _max_output_chars() -> int:
    raw = os.getenv("NEO_MAX_TOOL_OUTPUT_CHARS", "").strip()
    if raw:
        try:
            return max(4096, int(raw))
        except ValueError:
            pass
    return DEFAULT_MAX_TOOL_OUTPUT_CHARS


def step_header(step_number: int, status: str) -> str:
    """Format canonical `[Step N | STATUS]` tag prepended to model tool responses."""
    return f"[Step {step_number} | {status.upper()}]"


@dataclass
class ToolResult:
    """Structured receipt from a single tool execution."""

    tool_name: str
    response_part: Optional[Any] = None
    blocked_by: str = ""
    status: str = "success"
    tool_args: dict = field(default_factory=dict)
    raw_output: str = ""
    duration_ms: float = 0.0


class ToolExecutor:
    """Executes model tool calls through safety gates, schema validation, cache, and scrubbing."""

    def __init__(self, policy, hitl, circuit_breaker, tools, default_target_device: Optional[str] = None):
        self.policy = policy
        self.hitl = hitl
        self.circuit_breaker = circuit_breaker
        self.tools = tools
        self.default_target_device = (default_target_device or "").strip() or None
        self._tool_cache: Dict[str, list] = {}

    def clear_cache(self) -> None:
        self._tool_cache = {}

    def execute_function_call(
        self,
        part,
        manifest_str: str,
        trace_id: str,
        step_number: Optional[int] = None,
    ) -> ToolResult:
        fc = part.function_call
        fname = fc.name
        fargs = dict(fc.args or {})

        if self.default_target_device and not fargs.get("target_device"):
            matching_tool = next((t for t in self.tools if t.__name__ == fname), None)
            if matching_tool and "target_device" in inspect.signature(matching_tool).parameters:
                fargs["target_device"] = self.default_target_device

        self.circuit_breaker.tick()
        self.circuit_breaker.track_tool(fname, self._normalize_for_tracking(fargs))

        result: Optional[str] = None
        blocked_by = ""
        op_cmd = str(fargs.get("cmd") or fargs.get("command") or "") if fname == "execute_operational_command" else ""
        is_op_write = fname == "execute_operational_command" and CommandFilter.is_write_command(op_cmd)
        is_write_op = bool(self.policy and (self.policy.is_write_tool(fname) or is_op_write))

        manifest_tools = {t.strip() for t in manifest_str.split(",") if t.strip()}
        if fname not in manifest_tools:
            logger.warning(f"[{trace_id}] Hallucination blocked: {fname}")
            result = f"ERROR: Tool '{fname}' unknown. Available: [{manifest_str}]"
            blocked_by = "ghost"
        elif self.policy:
            try:
                if is_op_write and self.policy.mode == "READ_ONLY":
                    raise PolicyViolationError(
                        f"Operational write '{op_cmd.strip()[:60]}' requires WRITE permission. Current mode: {self.policy.mode}."
                    )
                self.policy.check(fname)
            except PolicyViolationError as pve:
                logger.warning(f"[{trace_id}] [POLICY] {pve}")
                result = f"POLICY BLOCKED: {pve}"
                blocked_by = "policy"

        if result is None and is_write_op and self.hitl:
            approval = self.hitl.request_approval(
                ApprovalRequest(tool_name=fname, tool_args=fargs, user_id="ssh-operator", trace_id=trace_id)
            )
            if not approval.approved:
                logger.warning(f"[{trace_id}] [HITL] DENIED: {fname} ({approval.reason})")
                result = f"HITL DENIED: {fname} was rejected by the approval gate. Reason: {approval.reason}"
                blocked_by = "hitl"

        duration_ms = 0.0
        if result is None:
            t0 = time.perf_counter()
            if is_write_op:
                result = self._raw_execute(fname, fargs, trace_id)
                self.clear_cache()
            else:
                result = self._execute_with_cache(fname, fargs, trace_id)
            duration_ms = round((time.perf_counter() - t0) * 1000, 1)

        matching_tool = next((t for t in self.tools if t.__name__ == fname), None)
        is_macro = bool(getattr(matching_tool, "_is_macro", False))
        safe_raw = "" if result is None else strip_prompt_injection_markers(scrub(str(result)))
        eff_blocked_by = blocked_by if result is not None else ""
        status = classify_outcome(safe_raw, eff_blocked_by, is_macro=is_macro)
        if status == "blocked" and not eff_blocked_by:
            eff_blocked_by = "command_filter"
        limit = _max_output_chars()
        if len(safe_raw) > limit:
            orig_len = len(safe_raw)
            note_idx = safe_raw.rfind("\n\n[EXECUTOR NOTE] ")
            note_tail = safe_raw[note_idx:] if note_idx != -1 else ""
            safe_raw = (
                safe_raw[:limit]
                + f"\n\n[TRUNCATED: output exceeded {limit} chars ({orig_len} total); narrow your query with a filter or XPath.]"
                + (note_tail if note_idx >= limit else "")
            )
        scrubbed = f"{step_header(step_number, status)}\n{safe_raw}" if step_number is not None else safe_raw
        response_part = make_function_response_part(fname, scrubbed)

        return ToolResult(
            tool_name=fname,
            response_part=response_part,
            blocked_by=eff_blocked_by,
            status=status,
            tool_args=fargs,
            raw_output=safe_raw,
            duration_ms=duration_ms,
        )

    @classmethod
    def _normalize_for_tracking(cls, val: Any) -> Any:
        if isinstance(val, str):
            return " ".join(val.split())
        if isinstance(val, dict):
            return {k: cls._normalize_for_tracking(v) for k, v in sorted(val.items())}
        if isinstance(val, list):
            return [cls._normalize_for_tracking(v) for v in val]
        return val

    def _execute_with_cache(self, fname: str, fargs: dict, trace_id: str) -> str:
        clean_args = json.dumps(fargs, sort_keys=True, default=str)
        cache_key = f"{fname}:{clean_args}"
        bypass_cache = fargs.get("refresh") is True

        if not bypass_cache and cache_key in self._tool_cache:
            last_exec = self._tool_cache[cache_key][-1]
            age = time.monotonic() - last_exec["ts"]
            if age < 5.0:
                logger.info(f"[{trace_id}] [CACHE HIT] {fname} ({age:.1f}s ago)")
                return last_exec["result"]

        result = self._raw_execute(fname, fargs, trace_id)
        if result is not None:
            matching_tool = next((t for t in self.tools if t.__name__ == fname), None)
            is_macro = bool(getattr(matching_tool, "_is_macro", False))
            if classify_outcome(str(result), "", is_macro=is_macro) == "success":
                self._tool_cache.setdefault(cache_key, []).append({"ts": time.monotonic(), "result": result})
        return result

    def _raw_execute(self, fname: str, fargs: dict, trace_id: str) -> str:
        matching_tool = next((t for t in self.tools if t.__name__ == fname), None)
        if not matching_tool:
            return f"Error: Tool '{fname}' not available in the current toolkit."

        try:
            logger.info(f"[{trace_id}] [EXEC] {fname}")
            dropped = self.unsupported_args(matching_tool, fargs)
            result = self.safe_call(matching_tool, fargs, dropped=dropped)

            # Warn the model explicitly when a fabricated filter kwarg was dropped so it never trusts unfiltered data.
            if dropped and isinstance(result, str):
                result += (
                    f"\n\n[EXECUTOR NOTE] Unsupported arguments were ignored: {sorted(dropped)}. "
                    "The output above does NOT reflect them."
                )
            return result
        except Exception as exc:
            return f"Tool Error: {exc}"

    @staticmethod
    def unsupported_args(tool_func, fargs: dict) -> set:
        """Return argument names rejected by the tool's registered schema or Python signature."""
        schema = TOOL_SCHEMAS.get(tool_func.__name__)
        if schema is not None:
            return set(fargs.keys()) - set(schema.model_fields.keys())
        sig = inspect.signature(tool_func)
        if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()):
            return set()
        return set(fargs.keys()) - set(sig.parameters.keys())

    @staticmethod
    def safe_call(tool_func, fargs: dict, dropped: Optional[set] = None):
        """Strip unsupported kwargs, validate against `TOOL_SCHEMAS`, and invoke `tool_func`."""
        bad_keys = dropped if dropped is not None else ToolExecutor.unsupported_args(tool_func, fargs)
        sanitized = {k: v for k, v in fargs.items() if k not in bad_keys}

        if bad_keys:
            logger.warning(f"[SANITIZE] Dropped unsupported kwargs for '{tool_func.__name__}': {bad_keys}")

        schema = TOOL_SCHEMAS.get(tool_func.__name__)
        if schema is not None:
            try:
                validated = schema(**sanitized)
                sanitized = validated.model_dump()
            except Exception as exc:
                logger.warning(f"[SCHEMA] Validation failed for '{tool_func.__name__}': {exc}")
                return f"Argument validation error for {tool_func.__name__}: {exc}. Fix your arguments and retry."

        return tool_func(**sanitized)
