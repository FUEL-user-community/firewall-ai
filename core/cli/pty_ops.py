"""
OpenSSH POSIX PTY helpers (`core/cli/pty_ops.py`).

Handles `devices.yaml`/`.env` SSH target resolution, non-blocking `select()` PTY draining
for `| @` piped commands, and stdin paste-burst coalescing.
"""

import logging
import os
import re
import select
import sys
import time
from typing import Callable, List, Optional, Tuple

from core.cli.parsers import detect_panos_prompt_mode, strip_ansi

logger = logging.getLogger(__name__)


def _safe_pty_write(fd: int, payload: bytes) -> bool:
    """Write to PTY `master_fd`, returning False cleanly if the remote SSH socket closed."""
    try:
        os.write(fd, payload)
        return True
    except OSError:
        return False


def resolve_ssh_port(device_alias: Optional[str]) -> int:
    """Resolve optional `ssh_port` (default 22) for `device_alias` from `config/devices.yaml`."""
    if not device_alias:
        return 22
    from core.pipeline.prompt_assembler import load_devices_config

    firewalls = (load_devices_config() or {}).get("firewalls", {}) or {}
    info = firewalls.get(device_alias)
    if isinstance(info, dict):
        try:
            p = int(info.get("ssh_port", 22) or 22)
            if 1 <= p <= 65535:
                return p
        except (TypeError, ValueError):
            pass
    return 22


def _default_alias(firewalls: dict) -> Optional[str]:
    for name, info in firewalls.items():
        if isinstance(info, dict) and info.get("default"):
            return name
    return next(iter(firewalls), None)


def resolve_ssh_target(ssh_spec: str, explicit_device: Optional[str] = None) -> Tuple[str, Optional[str]]:
    """Resolve `--ssh <spec>` (`fw-hq`, `user@fw-hq`, `user@ip`) honoring `PANOS_HOSTNAME` overrides."""
    from core.pipeline.prompt_assembler import load_devices_config

    spec = (ssh_spec or "").strip()
    default_user = os.getenv("PANOS_SSH_USER", "admin").strip() or "admin"
    if "@" in spec:
        ssh_user, host_part = spec.split("@", 1)
    else:
        ssh_user, host_part = default_user, spec

    firewalls = (load_devices_config() or {}).get("firewalls", {}) or {}
    def_alias = _default_alias(firewalls)

    if host_part in firewalls and isinstance(firewalls[host_part], dict):
        norm = host_part.upper().replace("-", "_").replace(".", "_")
        env_host = os.getenv(f"PANOS_HOSTNAME_{norm}") or (
            os.getenv("PANOS_HOSTNAME") if host_part == def_alias else None
        )
        ip_val = (env_host or "").strip() or str(firewalls[host_part].get("ip") or host_part).strip()
        return f"{ssh_user}@{ip_val}", (explicit_device or host_part)

    matched_alias = explicit_device
    if not matched_alias:
        for alias, info in firewalls.items():
            if isinstance(info, dict) and str(info.get("ip") or "").strip() == host_part:
                matched_alias = alias
                break
    return f"{ssh_user}@{host_part}", matched_alias


def _drain_pty_loop(
    master_fd: int,
    max_wait: float,
    stop_fn: Callable[[str], bool],
    select_timeout: float = 0.08,
    echo_stdout: bool = False,
    more_reply_fn: Optional[Callable[[int], bytes]] = None,
) -> Tuple[str, bool]:
    """Read PTY output until `stop_fn(tail)` matches or `max_wait` expires."""
    collected: List[str] = []
    pages_seen = 0
    settled = False
    more_buf = ""
    deadline = time.time() + max_wait

    while time.time() < deadline:
        rlist, _, _ = select.select([master_fd], [], [], select_timeout)
        if not rlist:
            tail = "".join(collected)[-1024:]
            if tail and stop_fn(tail):
                settled = True
                break
            continue
        try:
            chunk = os.read(master_fd, 4096)
        except OSError:
            settled = True
            break
        if not chunk:
            settled = True
            break

        dec = chunk.decode("utf-8", errors="replace")
        if more_reply_fn is not None:
            more_buf = (more_buf + dec)[-64:]
            if "--more--" in strip_ansi(more_buf).lower():
                dec_clean = re.sub(r"(?:lines\s+\d+-\d+\s*)?--more--\s*", "", dec, flags=re.IGNORECASE)
                if dec_clean == dec and collected:
                    joined = collected[-1] + dec
                    cleaned = re.sub(r"(?:lines\s+\d+-\d+\s*)?--more--\s*", "", joined, flags=re.IGNORECASE)
                    if cleaned != joined:
                        collected[-1] = cleaned
                        dec_clean = ""
                dec = dec_clean
                pages_seen += 1
                _safe_pty_write(master_fd, more_reply_fn(pages_seen))
                more_buf = ""

        collected.append(dec)
        if echo_stdout and dec:
            os.write(sys.stdout.fileno(), dec.encode("utf-8", errors="replace"))

        if stop_fn("".join(collected)[-1024:]):
            settled = True
            break

    return "".join(collected), settled


def drain_pty_ssh_command(
    master_fd: int,
    max_wait: Optional[float] = None,
    max_pages: int = 25,
    echo_stdout: bool = True,
) -> str:
    """Run the staged SSH command (`\\r`), auto-paging `--more--` up to `max_pages`."""
    if max_wait is None:
        raw_to = os.getenv("NEO_SSH_DRAIN_TIMEOUT", "25.0").strip()
        try:
            eff_wait = max(3.0, float(raw_to))
        except ValueError:
            eff_wait = 25.0
    else:
        eff_wait = max(0.1, float(max_wait))

    if not _safe_pty_write(master_fd, b"\r"):
        return ""

    out, settled = _drain_pty_loop(
        master_fd,
        max_wait=eff_wait,
        stop_fn=lambda tail: detect_panos_prompt_mode(tail[-512:]) is not None,
        select_timeout=0.08,
        echo_stdout=echo_stdout,
        more_reply_fn=lambda pages: b" " if pages <= max_pages else b"q",
    )
    if not settled:
        _safe_pty_write(master_fd, b"\x03")
        tail_out, _ = _drain_pty_loop(
            master_fd,
            max_wait=0.8,
            stop_fn=lambda tail: detect_panos_prompt_mode(tail[-512:]) is not None,
            select_timeout=0.06,
            echo_stdout=echo_stdout,
        )
        out += tail_out + "\n[neo: non-terminating CLI stream stopped with Ctrl+C after timeout]\n"
    return out


def coalesce_pty_stdin_burst(
    stdin_fd: int,
    first_chunk: bytes,
    settle_window: float = 0.025,
    max_bytes: int = 65536,
) -> bytes:
    """Coalesce multi-byte pasted bursts without delaying single-byte keystrokes."""
    if len(first_chunk) <= 1:
        return first_chunk

    buf = bytearray(first_chunk)
    while len(buf) < max_bytes:
        try:
            rdy, _, _ = select.select([stdin_fd], [], [], settle_window)
        except Exception:
            break
        if not rdy:
            break
        try:
            more = os.read(stdin_fd, 4096)
        except OSError:
            break
        if not more:
            break
        buf.extend(more)
    return bytes(buf)
