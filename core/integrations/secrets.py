"""
Secrets loader and runtime environment sealer.

Reads credentials from `.env` via `DotenvSecretsProvider`, tightens local file permissions
on POSIX hosts, and purges secret environment variables into an in-process vault before
spawning OpenSSH or issuing model calls.
"""

import logging
import os
import re
import stat
import threading
from pathlib import Path
from typing import Dict, Optional

logger = logging.getLogger(__name__)

_SEALED_LOCK = threading.Lock()
_SEALED_VAULT: Dict[str, str] = {}

_PUBLIC_ENV_ALLOWLIST = frozenset({
    "POLICY_MODE",
    "HITL_MODE",
    "PANOS_HOSTNAME",
    "PANOS_SSH_USER",
    "PANOS_VERIFY_SSL",
    "PANOS_SSL_VERIFY",
    "PANOS_SSL_CERT_PATH",
    "PANOS_SSL_FINGERPRINT",
    "GEMINI_MODEL",
    "GEMINI_REQUEST_TIMEOUT",
    "GEMINI_SAFETY_LEVEL",
    "SCRUB_PII",
    "SSH_ASKPASS",
    "SSH_ASKPASS_REQUIRE",
    "GIT_ASKPASS",
    "SUDO_ASKPASS",
    "SSH_AUTH_SOCK",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "TERM",
    "COLORTERM",
    "NEO_PAGER",
})

_SECRET_NAME_TOKENS = ("KEY", "SECRET", "TOKEN", "PASSWORD", "PASSWD", "PHASH", "CREDENTIAL")
_SECRET_WORD_TOKENS = frozenset({"PASS", "PWD", "PSK", "AUTH", "JWT"})
_PROXY_ENV_NAMES = frozenset({"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY"})


def _is_secret_env_name(env_name: str) -> bool:
    up = env_name.upper()
    if up in ("SCRUBBER_SEED", "SANITIZER_SEED"):
        return True
    if (
        up in _PUBLIC_ENV_ALLOWLIST
        or up in ("PWD", "OLDPWD")
        or up.startswith("PANOS_HOSTNAME_")
        or up.startswith("PANOS_SSL_FINGERPRINT_")
    ):
        return False
    if up in _PROXY_ENV_NAMES:
        return "@" in (os.environ.get(env_name) or "")
    if any(tok in up for tok in _SECRET_NAME_TOKENS):
        return True
    return bool(_SECRET_WORD_TOKENS.intersection(re.split(r"[_-]+", up)))


def get_env_or_sealed(key: str, default: Optional[str] = None) -> Optional[str]:
    """Read `key` from `_SEALED_VAULT` first (if already purged from os.environ), else os.environ."""
    if not key:
        return default
    norm = key.upper().replace("-", "_")
    with _SEALED_LOCK:
        sealed = _SEALED_VAULT.get(key) or _SEALED_VAULT.get(key.upper()) or _SEALED_VAULT.get(norm)
    if sealed:
        return sealed
    val = os.getenv(key) or os.getenv(key.upper()) or os.getenv(norm)
    return val if val else default


def enforce_secret_file_permissions(*paths: Path) -> list[str]:
    """Tighten group/world-readable credential files to `0o600` on POSIX hosts."""
    notes: list[str] = []
    if os.name != "posix":
        return notes
    for p in paths:
        if not p or not p.is_file():
            continue
        try:
            mode = stat.S_IMODE(p.stat().st_mode)
            if mode & (stat.S_IRWXG | stat.S_IRWXO):
                os.chmod(p, 0o600)
                notes.append(f"Tightened permissions on '{p.name}' from {oct(mode)} -> 0o600")
        except Exception as exc:
            logger.warning(f"[SECRETS] Could not tighten permissions on '{p}': {exc}")
    return notes


def seal_runtime_secrets(extra_files: tuple[Path, ...] = ()) -> int:
    """
    Move secret environment variables into `_SEALED_VAULT`, register their variants with
    the output scrubber, and pop them from `os.environ` so SSH child processes inherit none.
    """
    from core.safety.scrubber import register_runtime_secret, set_scrub_seed

    repo_root = Path(__file__).resolve().parent.parent.parent
    enforce_secret_file_permissions(
        Path.cwd() / ".env",
        Path.cwd() / "config" / "devices.yaml",
        repo_root / ".env",
        repo_root / "config" / "devices.yaml",
        *extra_files,
    )

    purged = 0
    with _SEALED_LOCK:
        for k in list(os.environ.keys()):
            if _is_secret_env_name(k):
                val = os.environ.pop(k, "")
                if val:
                    _SEALED_VAULT[k] = val
                    _SEALED_VAULT[k.upper()] = val
                    _SEALED_VAULT[k.upper().replace("-", "_")] = val
                    register_runtime_secret(val)
                    purged += 1
        seed_val = _SEALED_VAULT.get("SCRUBBER_SEED") or _SEALED_VAULT.get("SANITIZER_SEED")
        if seed_val:
            set_scrub_seed(seed_val)
    logger.info(f"[SECRETS] Sealed and purged {purged} secret variable(s) from os.environ.")
    return purged


class DotenvSecretsProvider:
    """Reads secrets from `_SEALED_VAULT` first, then `os.environ` (populated by `load_dotenv`)."""

    @property
    def backend_name(self) -> str:
        return "Environment Variables (.env)"

    def get(self, key: str) -> str:
        normalized_key = key.upper().replace("-", "_")
        val = get_env_or_sealed(normalized_key) or get_env_or_sealed(key)
        if not val:
            raise ValueError(
                f"Secret '{key}' not found in sealed vault or environment variables. "
                f"Add {normalized_key}=your-value to your .env file."
            )
        from core.safety.scrubber import register_runtime_secret

        register_runtime_secret(val)
        return val


_provider = DotenvSecretsProvider()


def get_secret(key: str) -> str:
    """Retrieve a secret value by key (e.g. 'gemini_api_key', 'panos_api_key_fw_hq')."""
    return _provider.get(key)
