"""
Final response extraction and prompt-wrapper stripping.
"""

import logging
import re

logger = logging.getLogger(__name__)


def strip_prompt_echo(text: str) -> str:
    """Strip internal `<REASONING>` blocks and any echoed prompt wrappers from final model prose."""
    if not text:
        return ""
    out = text
    out = re.sub(r"<REASONING>.*?</REASONING>", "", out, flags=re.DOTALL | re.IGNORECASE)
    out = re.sub(r"</?REASONING>", "", out, flags=re.IGNORECASE)
    out = re.sub(r"<ssh_pane_capture>.*?</ssh_pane_capture>", "", out, flags=re.DOTALL | re.IGNORECASE)
    out = re.sub(r"<resident_session_memory>.*?</resident_session_memory>", "", out, flags=re.DOTALL | re.IGNORECASE)
    out = re.sub(r"<operator_message>.*?</operator_message>", "", out, flags=re.DOTALL | re.IGNORECASE)
    out = re.sub(r"\[SYSTEM COGNITIVE BOUNDS:[^\]]*\]", "", out, flags=re.IGNORECASE)
    return out.strip()


class ResponseSynthesizer:
    """Extracts and cleans visible answer prose from Gemini responses."""

    def synthesize_final(self, response, trace_id: str) -> str:
        """Extract visible response text, handling blocked or empty model replies cleanly."""
        try:
            parts = getattr(response, "parts", None)
        except (ValueError, AttributeError):
            parts = None

        if not parts:
            finish_reason = "Unknown"
            candidates = getattr(response, "candidates", [])
            if candidates:
                finish_reason = getattr(candidates[0], "finish_reason", "Unknown")
            logger.warning(f"[{trace_id}] Model returned no content parts (Finish: {finish_reason}).")
            return (
                "**Status:** Interrupted (Silent Response)\n\n"
                "**Observation:** The model produced no output parts. Review executed steps or retry the query."
            )

        try:
            final_text = strip_prompt_echo(response.text if isinstance(response.text, str) else "")
            if not final_text.strip():
                logger.warning(f"[{trace_id}] Response text is empty.")
                return (
                    "**Status:** Interrupted (Empty Response)\n\n"
                    "**Observation:** The model completed without visible prose. Inspect the tool receipts above."
                )
            logger.info(f"[{trace_id}] Investigation complete.")
            return final_text
        except Exception as exc:
            logger.warning(f"[{trace_id}] Synthesis failed: {exc}")
            return "The investigation completed, but the final response could not be extracted."
