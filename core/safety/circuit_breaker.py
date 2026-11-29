"""
Circuit breaker for the agentic tool loop.

Bounds total tool steps per turn sequence and aborts repeated identical calls or
periodic A->B / A->B->C->D tool oscillation cycles.
"""

import hashlib
import json
import logging
from typing import Any, List, Tuple

logger = logging.getLogger(__name__)

__all__ = ["CircuitBreaker", "CircuitBreakerError"]


class CircuitBreakerError(Exception):
    """Raised when maximum steps or a repeating tool loop is detected."""


class CircuitBreaker:
    """Enforces step limits and detects identical or cyclic tool call loops."""

    MAX_CYCLE_PERIOD = 4

    def __init__(self, max_steps: int = 40, max_loops: int = 4, max_consecutive_failures: int = 12):
        self.max_steps = max_steps
        self.max_loops = max_loops
        self.max_consecutive_failures = max_consecutive_failures
        self.step_count = 0
        self.consecutive_failures = 0
        self.tool_history: List[Tuple[str, str]] = []

    def tick(self) -> None:
        """Increment step counter and raise if `max_steps` is exceeded."""
        self.step_count += 1
        if self.step_count > self.max_steps:
            logger.error(f"[BREAKER] MAX STEPS EXCEEDED ({self.max_steps}). Terminating agent loop.")
            raise CircuitBreakerError(
                f"CRITICAL: Agent exceeded maximum step count ({self.max_steps}). "
                "Terminating to prevent runaway resource usage."
            )

    def track_tool(self, tool_name: str, tool_args: Any) -> None:
        """Record `(tool_name, args_hash)` and raise on identical repeats or periodic cycles."""
        try:
            args_str = json.dumps(tool_args, sort_keys=True)
            args_hash = hashlib.sha256(args_str.encode()).hexdigest()
        except Exception:
            args_hash = str(tool_args)

        self.tool_history.append((tool_name, args_hash))

        consecutive_count = 0
        for historic_name, historic_hash in reversed(self.tool_history):
            if historic_name == tool_name and historic_hash == args_hash:
                consecutive_count += 1
            else:
                break

        if consecutive_count >= self.max_loops:
            logger.error(f"[BREAKER] INFINITE LOOP DETECTED on tool '{tool_name}'.")
            raise CircuitBreakerError(
                f"LOOP DETECTED: Agent called '{tool_name}' with identical arguments {consecutive_count} times in a row."
            )

        # Check tail for any length-p block repeated `max_loops` times; O(P * p * k) per call.
        period = self._detect_cycle_period()
        if period == 2:
            pattern_a, pattern_b = self.tool_history[-2], self.tool_history[-1]
            logger.error(f"[BREAKER] ALTERNATING LOOP DETECTED between '{pattern_a[0]}' and '{pattern_b[0]}'.")
            raise CircuitBreakerError(
                f"ALTERNATING LOOP DETECTED: Agent oscillating between '{pattern_a[0]}' and '{pattern_b[0]}' repeatedly."
            )
        if period:
            names = " -> ".join(n for n, _ in self.tool_history[-period:])
            logger.error(f"[BREAKER] CYCLIC LOOP DETECTED (period {period}): {names}.")
            raise CircuitBreakerError(
                f"CYCLIC LOOP DETECTED: Agent repeated the cycle [{names}] {self.max_loops} times with identical arguments."
            )

    def track_outcome(self, status: str) -> None:
        """Reset on `success`/`partial` or trip when consecutive failed/blocked calls hit `max_consecutive_failures`."""
        if (status or "").strip().lower() in ("success", "partial"):
            self.consecutive_failures = 0
            return
        self.consecutive_failures += 1
        if self.max_consecutive_failures > 0 and self.consecutive_failures >= self.max_consecutive_failures:
            logger.error(f"[BREAKER] FAILURE SPIRAL DETECTED ({self.consecutive_failures} consecutive failures).")
            raise CircuitBreakerError(
                f"FAILURE SPIRAL DETECTED: {self.consecutive_failures} consecutive failed/blocked tool calls."
            )

    def _detect_cycle_period(self) -> int:
        """Return smallest period p in [2, MAX_CYCLE_PERIOD] repeated `max_loops` times at tail, else 0."""
        h = self.tool_history
        k = self.max_loops
        for p in range(2, self.MAX_CYCLE_PERIOD + 1):
            span = p * k
            if len(h) < span:
                break
            tail = h[-span:]
            block = tail[:p]
            if len(set(block)) == 1:
                continue
            if all(tail[i] == block[i % p] for i in range(span)):
                return p
        return 0
