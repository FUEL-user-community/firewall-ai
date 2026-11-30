"""
OpenSSH POSIX PTY helpers (`core/cli/pty_ops.py`).

Handles `devices.yaml`/`.env` SSH target resolution, non-blocking `select()` PTY draining
for `| @` piped commands, and stdin paste-burst coalescing.
"""

import codecs
import errno
import logging
import math
import os
import re
import select
import subprocess
import sys
import threading
import time
from typing import Callable, List, Optional, Tuple

from core.cli.parsers import detect_panos_prompt_mode, strip_ansi, validate_ssh_target

logger = logging.getLogger(__name__)


def _safe_pty_write(fd: int, payload: bytes) -> bool:
    """Write all bytes to PTY `master_fd`, handling partial writes and `EINTR`."""
    view = memoryview(payload)
    offset = 0
    while offset < len(view):
        try:
            written = os.write(fd, view[offset:])
            if written <= 0:
                return False
            offset += written
        except InterruptedError:
            continue
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            return False
    return True


def _spawn_ssh_with_ctty(argv: List[str], slave_fd: int) -> subprocess.Popen:
    """Spawn OpenSSH in a new session attached to `slave_fd` as its controlling `/dev/tty`."""
    preexec = None
    if os.name == "posix":
        def _attach_ctty() -> None:
            import fcntl
            import termios

            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        preexec = _attach_ctty
    return subprocess.Popen(
        argv,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        close_fds=True,
        start_new_session=True,
        preexec_fn=preexec,
    )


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
        ssh_user, host_part = spec.rsplit("@", 1)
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
        return validate_ssh_target(f"{ssh_user}@{ip_val}"), (explicit_device or host_part)

    matched_alias = explicit_device
    if not matched_alias:
        for alias, info in firewalls.items():
            if isinstance(info, dict) and str(info.get("ip") or "").strip() == host_part:
                matched_alias = alias
                break
    return validate_ssh_target(f"{ssh_user}@{host_part}"), matched_alias


_PAGER_TRIGGER_RE = re.compile(
    r"(?:--more--|lines\s+\d+-\d+(?:/\d+)?(?:\s*\(end\))?|\(end\))\s*",
    re.IGNORECASE,
)


def _drain_pty_loop(
    master_fd: int,
    max_wait: float,
    stop_fn: Callable[[str], bool],
    select_timeout: float = 0.08,
    echo_stdout: bool = False,
    more_reply_fn: Optional[Callable[[int], bytes]] = None,
    abort_event: Optional[threading.Event] = None,
) -> Tuple[str, bool]:
    """Read PTY output until `stop_fn(tail)` matches, `abort_event` fires, or `max_wait` expires."""
    collected: List[str] = []
    tail_buf = ""
    pages_seen = 0
    settled = False
    more_buf = ""
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    eff_wait = float(max_wait)
    if not math.isfinite(eff_wait):
        eff_wait = 25.0
    eff_wait = max(0.05, min(300.0, eff_wait))
    deadline = time.monotonic() + eff_wait

    while time.monotonic() < deadline:
        if abort_event is not None and abort_event.is_set():
            break
        rlist, _, _ = select.select([master_fd], [], [], select_timeout)
        if abort_event is not None and abort_event.is_set():
            break
        if not rlist:
            if tail_buf and stop_fn(tail_buf):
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

        dec = decoder.decode(chunk, final=False)
        if more_reply_fn is not None:
            more_buf = (more_buf + dec)[-64:]
            stripped_more = strip_ansi(more_buf)
            if _PAGER_TRIGGER_RE.search(stripped_more):
                dec_clean = _PAGER_TRIGGER_RE.sub("", dec)
                if dec_clean == dec and collected:
                    joined = collected[-1] + dec
                    cleaned = _PAGER_TRIGGER_RE.sub("", joined)
                    if cleaned != joined:
                        collected[-1] = cleaned
                        tail_buf = (tail_buf[:-len(joined) + len(dec)] + cleaned)[-2048:] if len(joined) > len(dec) else cleaned[-2048:]
                        dec_clean = ""
                dec = dec_clean
                if "(end)" in stripped_more.lower():
                    _safe_pty_write(master_fd, b"q")
                else:
                    pages_seen += 1
                    _safe_pty_write(master_fd, more_reply_fn(pages_seen))
                more_buf = ""

        if dec:
            collected.append(dec)
            tail_buf = (tail_buf + dec)[-2048:]
            if echo_stdout:
                os.write(sys.stdout.fileno(), dec.encode("utf-8", errors="replace"))

        if tail_buf and stop_fn(tail_buf):
            settled = True
            break

    tail_rem = decoder.decode(b"", final=True)
    if tail_rem:
        collected.append(tail_rem)
        if echo_stdout:
            os.write(sys.stdout.fileno(), tail_rem.encode("utf-8", errors="replace"))

    return "".join(collected), settled


def drain_pty_ssh_command(
    master_fd: int,
    max_wait: Optional[float] = None,
    max_pages: int = 25,
    echo_stdout: bool = True,
    abort_event: Optional[threading.Event] = None,
) -> str:
    """Run the staged SSH command (`\\r`), auto-paging `--more--` / `lines X-Y` up to `max_pages`."""
    if max_wait is None:
        raw_to = os.getenv("NEO_SSH_DRAIN_TIMEOUT", "25.0").strip()
        try:
            parsed = float(raw_to)
            eff_wait = max(3.0, min(300.0, parsed)) if math.isfinite(parsed) else 25.0
        except ValueError:
            eff_wait = 25.0
    else:
        parsed = float(max_wait)
        eff_wait = max(0.1, min(300.0, parsed)) if math.isfinite(parsed) else 25.0

    if not _safe_pty_write(master_fd, b"\r"):
        return ""

    out, settled = _drain_pty_loop(
        master_fd,
        max_wait=eff_wait,
        stop_fn=lambda tail: detect_panos_prompt_mode(tail[-512:]) is not None,
        select_timeout=0.08,
        echo_stdout=echo_stdout,
        more_reply_fn=lambda pages: b" " if pages <= max_pages else b"q",
        abort_event=abort_event,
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
        aborted = abort_event is not None and abort_event.is_set()
        note = "interrupted by Ctrl+C" if aborted else "stopped with Ctrl+C after timeout"
        out += tail_out + f"\n[neo: non-terminating CLI stream {note}]\n"
    return out


def coalesce_pty_stdin_burst(
    stdin_fd: int,
    first_chunk: bytes,
    settle_window: float = 0.025,
    max_bytes: int = 65536,
) -> bytes:
    """Coalesce multi-byte pasted bursts without delaying single-byte or single-CSI keystrokes."""
    if len(first_chunk) <= 1:
        return first_chunk
    if (
        len(first_chunk) <= 12
        and first_chunk.startswith((b"\x1b[", b"\x1bO"))
        and not first_chunk.startswith(b"\x1b[200~")
        and b"\n" not in first_chunk
        and b"\r" not in first_chunk
    ):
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
