"""
Final response extraction and prompt-wrapper stripping.
"""

import logging
import re
from typing import List, Optional

from core.safety.scrubber import scrub_registered_secrets

logger = logging.getLogger(__name__)

_STEP_CITE_RE = re.compile(r"\[Steps?\s+([\d,\s\-]+?)(?:\s*\|[^\]]*)?\]", re.IGNORECASE)
_CANDIDATE_VERIFY_TOOLS = frozenset({"get_device_profile", "config_list_changes"})


def _expand_step_nums(spec: str) -> List[int]:
    """Expand step reference lists like `'1'`, `'1, 2'`, or `'1-3'` into ordered ints."""
    out: List[int] = []
    for chunk in (spec or "").split(","):
        tok = chunk.strip()
        if not tok:
            continue
        if "-" in tok:
            a_s, _, b_s = tok.partition("-")
            if a_s.strip().isdigit() and b_s.strip().isdigit():
                a, b = int(a_s.strip()), int(b_s.strip())
                if b >= a:
                    out.extend(range(a, min(b, a + 50) + 1))
                else:
                    out.extend((a, b))
        elif tok.isdigit():
            out.append(int(tok))
    return out


def strip_prompt_echo(text: str) -> str:
    """Strip internal `<REASONING>` blocks, prompt wrappers, and leaked secrets from model prose."""
    if not text:
        return ""
    out = text
    out = re.sub(r"<REASONING>.*?(?:</REASONING>|$)", "", out, flags=re.DOTALL | re.IGNORECASE)
    out = re.sub(r"</?REASONING>", "", out, flags=re.IGNORECASE)
    out = re.sub(r"<ssh_pane_capture>.*?</ssh_pane_capture>", "", out, flags=re.DOTALL | re.IGNORECASE)
    out = re.sub(r"<resident_session_memory>.*?</resident_session_memory>", "", out, flags=re.DOTALL | re.IGNORECASE)
    out = re.sub(r"<peripheral_device_state>.*?</peripheral_device_state>", "", out, flags=re.DOTALL | re.IGNORECASE)
    out = re.sub(r"<sp3_cross_plane_verification>.*?</sp3_cross_plane_verification>", "", out, flags=re.DOTALL | re.IGNORECASE)
    out = re.sub(r"<operator_message>.*?</operator_message>", "", out, flags=re.DOTALL | re.IGNORECASE)
    out = re.sub(r"\[SYSTEM COGNITIVE BOUNDS:[^\]]*\]", "", out, flags=re.IGNORECASE)
    return scrub_registered_secrets(out.strip())


def audit_grounded_response(text: str, receipts: Optional[list] = None) -> str:
    """
    Deterministic zero-cost grounding & safety check on final markdown:
    1. Flag out-of-range or non-success `[Step N]` citations.
    2. Warn if `permitted-ip` is advised without active admin session inspection (`show admins` / `deviceconfig/system`).
    3. Clarify when `get_live_config` ran without commit-state or running-policy verification.
    """
    if not text:
        return text

    recs = list(receipts or [])
    notes = []
    max_step = len(recs)

    bad_steps = []
    seen_steps = set()
    for m in _STEP_CITE_RE.finditer(text):
        for idx in _expand_step_nums(m.group(1)):
            if idx in seen_steps:
                continue
            seen_steps.add(idx)
            if idx < 1 or idx > max_step:
                bad_steps.append(f"Step {idx} (out of range 1..{max_step})" if max_step else f"Step {idx} (out of range; 0 steps executed)")
            else:
                st = str(recs[idx - 1].get("status") or "").lower()
                if st not in ("success", "partial"):
                    bad_steps.append(f"Step {idx} ({st or 'non-success'})")
    if bad_steps:
        notes.append(f"> [Verification Note] Unverified citation(s): {', '.join(bad_steps)}.")

    success_recs = [r for r in recs if str(r.get("status") or "").lower() in ("success", "partial")]

    if "permitted-ip" in text.lower():
        has_admin_check = False
        for r in success_recs:
            tname = str(r.get("tool") or "").lower()
            args = r.get("args") or {}
            if tname == "admin_sessions":
                has_admin_check = True
                break
            if tname == "execute_operational_command":
                cmd_val = str(args.get("cmd") or args.get("command") or "").lower()
                if "show admins" in cmd_val:
                    has_admin_check = True
                    break
            if tname == "get_live_config" and re.search(
                r"(?:^|/)deviceconfig/system(?:/|\[|$)", str(args.get("xpath") or "").lower()
            ):
                has_admin_check = True
                break
        if not has_admin_check:
            notes.append(
                "> [Safety Check] Run `show admins` before committing `permitted-ip` "
                "changes so active SSH/API management `/32` sessions are not locked out."
            )

    used_candidate_cfg = any(
        str(r.get("tool") or "").lower() == "get_live_config"
        and str((r.get("args") or {}).get("scope") or "running").strip().lower() == "candidate"
        for r in success_recs
    )
    if used_candidate_cfg:
        verified_state = False
        for r in success_recs:
            tname = str(r.get("tool") or "").lower()
            args = r.get("args") or {}
            if tname in _CANDIDATE_VERIFY_TOOLS:
                verified_state = True
                break
            if tname == "execute_operational_command":
                cmd_val = str(args.get("cmd") or args.get("command") or "").lower()
                if "config" in cmd_val and ("diff" in cmd_val or "changes" in cmd_val):
                    verified_state = True
                    break
        if not verified_state:
            notes.append(
                "> [Verification Note] `get_live_config` queried `scope='candidate'`; "
                "commit state vs. running config was not checked (`show config list changes` / `config_list_changes`)."
            )

    if not notes:
        return text
    return text.rstrip() + "\n\n" + "\n".join(notes)


class ResponseSynthesizer:
    """Extracts and cleans visible answer prose from Gemini responses."""

    def synthesize_final(self, response, trace_id: str, receipts: Optional[list] = None) -> str:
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
            final_text = audit_grounded_response(final_text, receipts=receipts)
            candidates = getattr(response, "candidates", None) or []
            if candidates and "MAX_TOKENS" in str(getattr(candidates[0], "finish_reason", "") or "").upper():
                logger.warning(f"[{trace_id}] Model reached max_output_tokens limit; output truncated.")
                final_text += "\n\n> [Truncated] Model reached max_output_tokens limit; ask to continue or narrow the scope."
            logger.info(f"[{trace_id}] Investigation complete.")
            return final_text
        except Exception as exc:
            logger.warning(f"[{trace_id}] Synthesis failed: {exc}")
            return "The investigation completed, but the final response could not be extracted."
