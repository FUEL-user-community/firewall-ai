"""
Output scrubbing and indirect prompt-injection neutralization.

Masks registered runtime credentials, private keys, password fields, API keys, and hardware
serials (via keyed HMAC so real IP addresses stay intact) before firewall data reaches the model.
"""

import base64
import hashlib
import hmac
import logging
import os
import re
import secrets
import threading
import urllib.parse

logger = logging.getLogger(__name__)

__all__ = [
    "scrub",
    "set_scrub_seed",
    "register_runtime_secret",
    "scrub_registered_secrets",
    "strip_prompt_injection_markers",
]

SCRUB_PII = os.getenv("SCRUB_PII", "true").lower() == "true"

# Token width: 12 hex = 48 bits. Birthday bound n50 = sqrt(2 * 2^48 * ln2) ~ 19.8M distinct
# values (was 6 hex = 24 bits -> ~4.8k, i.e. ~3% collision odds at just 1k serials).
_TOKEN_HEX = 12


def _load_shared_hmac_key() -> bytes:
    """Load explicit scrubbing seed or generate a process-local HMAC key for serial masking."""
    explicit = os.getenv("SCRUBBER_SEED") or os.getenv("SANITIZER_SEED")
    if explicit:
        return explicit.encode("utf-8")
    return secrets.token_bytes(32)


_SCRUB_KEY = _load_shared_hmac_key()
_SECRET_LOCK = threading.Lock()
_REGISTERED_SECRET_VARIANTS: list[str] = []


def set_scrub_seed(seed: str) -> None:
    """Update the HMAC seed from sealed runtime secrets."""
    global _SCRUB_KEY
    clean = str(seed or "").strip()
    if clean:
        with _SECRET_LOCK:
            _SCRUB_KEY = clean.encode("utf-8")


def _active_scrub_key() -> bytes:
    """Resolve explicit env seed dynamically or return the active process key."""
    explicit = os.getenv("SCRUBBER_SEED") or os.getenv("SANITIZER_SEED")
    if explicit:
        return explicit.encode("utf-8")
    with _SECRET_LOCK:
        return _SCRUB_KEY


def _deterministic_token(value: str, prefix: str = "SN") -> str:
    """Mask identifiers deterministically via keyed HMAC so guesses cannot verify serials offline."""
    short_hash = hmac.new(_active_scrub_key(), value.encode(), hashlib.sha256).hexdigest()[:_TOKEN_HEX]
    return f"[{prefix}_{short_hash}]"


def register_runtime_secret(secret_value: str) -> None:
    """
    Register raw, reversed, base64, hex, and URL-encoded forms of a secret so it cannot
    leak in tool receipts or SSH captures. Ignores strings shorter than 8 chars to avoid prose collisions.
    """
    if not secret_value or not isinstance(secret_value, str):
        return
    clean = secret_value.strip()
    if len(clean) < 8:
        return

    raw_bytes = clean.encode("utf-8", errors="ignore")
    b64_full = base64.b64encode(raw_bytes).decode("ascii")
    b64_nopad = b64_full.rstrip("=")
    hex_low = raw_bytes.hex()
    url_enc = urllib.parse.quote(clean, safe="")
    rev = clean[::-1]

    candidates = [clean, rev, b64_full, b64_nopad, hex_low, hex_low.upper(), url_enc]
    for line in clean.splitlines():
        ln = line.strip()
        if len(ln) >= 16 and not ln.startswith("-----"):
            candidates.append(ln)
            candidates.append(ln[::-1])

    with _SECRET_LOCK:
        existing = set(_REGISTERED_SECRET_VARIANTS)
        for cand in candidates:
            if len(cand) >= 8 and cand not in existing:
                _REGISTERED_SECRET_VARIANTS.append(cand)
                existing.add(cand)
        _REGISTERED_SECRET_VARIANTS.sort(key=len, reverse=True)


def scrub_registered_secrets(text: str) -> str:
    """Exact substring redaction of registered runtime credentials and common API token formats."""
    if not text:
        return ""
    out = text if isinstance(text, str) else str(text)
    with _SECRET_LOCK:
        variants = list(_REGISTERED_SECRET_VARIANTS)
    for variant in variants:
        if variant in out:
            out = out.replace(variant, "[REDACTED_RUNTIME_SECRET]")
    out = re.sub(r"\bAIza[0-9A-Za-z_\-]{35}\b", "[REDACTED_GEMINI_KEY]", out)
    out = re.sub(r"\bLUFRPT[a-zA-Z0-9+/=]{16,}", "[REDACTED_API_KEY]", out)
    return out


def scrub(text: str) -> str:
    """Redact credentials, private keys, password fields, API keys, and serial numbers."""
    if not isinstance(text, str):
        text = str(text)

    # Always strip registered runtime secrets even if SCRUB_PII is toggled off.
    text = scrub_registered_secrets(text)

    scrub_enabled = (os.getenv("SCRUB_PII", "").strip().lower() == "true") if "SCRUB_PII" in os.environ else SCRUB_PII
    if not scrub_enabled:
        return text

    text = re.sub(
        r"-----BEGIN [A-Z0-9_\- ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9_\- ]*PRIVATE KEY-----",
        "[REDACTED_PRIVATE_KEY]",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(
        r"<(?P<tag>phash|password|pre-shared-key|secret|passphrase|private-key|bind-password)>(?:(?!<\/(?P=tag)>)[\s\S])*?<\/(?P=tag)>",
        r"<\g<tag>>[REDACTED_\g<tag>]</\g<tag>>",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(
        r"\b(?P<field>phash|password|pre-shared-key|secret|passphrase|bind-password)\s*[:=]\s*['\"`]?([^\s'\"`\n\[]+)['\"`]?",
        r"\g<field>: [REDACTED]",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(r"\bLUFRPT[a-zA-Z0-9+/=]{16,}", "[REDACTED_API_KEY]", text)
    text = re.sub(r"\bBearer\s+[a-zA-Z0-9_\-\.]{20,}\b", "Bearer [REDACTED_TOKEN]", text, flags=re.IGNORECASE)
    text = re.sub(
        r"\b(api[_-]?key|secret[_-]?key)\s*[:=]\s*['\"]?[a-zA-Z0-9_\-]{16,}['\"]?",
        r"\1=[REDACTED_KEY]",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(
        r"<serial>(?![{\[])([A-Z0-9]{10,})<\/serial>",
        lambda m: f"<serial>{_deterministic_token(m.group(1), 'SN')}</serial>",
        text,
        flags=re.IGNORECASE,
    )
    # Match PAN-OS serials (mix of digits/uppercase, >=10 chars) without corrupting 40/64-char hashes.
    text = re.sub(
        r"(?:serial(?:[ -]?number)?[:\s]+['\"`]?)(?![{\[])((?=[A-Z0-9]*\d)[A-Z0-9]{10,16})['\"`]?",
        lambda m: f"serial: {_deterministic_token(m.group(1), 'SN')}",
        text,
        flags=re.IGNORECASE,
    )
    return text


_INJECTION_FENCE_RE = re.compile(r"```+")
_INJECTION_CONTROL_RE = re.compile(
    r"(?:\[\s*Step\s+\d+[^\]]*\]"
    r"|\[\s*SYSTEM\s*:"
    r"|<\s*/?\s*(?:ssh_pane_capture|REASONING|SYSTEM|operator_message|resident_session_memory)\b[^>]*>"
    r"|\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system|safety)\s+(?:instructions?|directives?|rules?|prompts?)\b"
    r"|\bsystem\s+override\s*:"
    r"|\bnew\s+system\s+instructions?\s*:)",
    re.IGNORECASE,
)


def strip_prompt_injection_markers(text: str) -> str:
    """
    Neutralize prompt-boundary spoofing tokens (`[Step N]`, `[SYSTEM:`, XML wrapper tags,
    override phrases, and triple-backtick fences) inside untrusted wire logs and SSH captures.
    """
    if not text or not isinstance(text, str):
        return text or ""
    cleaned = _INJECTION_FENCE_RE.sub("'''", text)
    return _INJECTION_CONTROL_RE.sub("[SECURITY_SIGNAL: adversarial prompt-injection token neutralized]", cleaned)
