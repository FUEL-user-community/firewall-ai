#!/usr/bin/env python3
"""
NEO — Read-only PAN-OS diagnostic console (`neo_cli.py`).

No listening network ports. Loads `.env` secrets once into an in-process store and purges
them from `os.environ` before spawning OpenSSH or invoking Gemini.

Modes:
  1. One-shot query (any OS):        python neo_cli.py -q "check mgt permitted-ip"
  2. Standalone REPL (any OS):       python neo_cli.py
  3. Symbiotic SSH PTY (Linux/macOS): python3 neo_cli.py --ssh fw-hq
  4. Preflight validation:           python neo_cli.py --check
"""

import argparse
from contextlib import contextmanager
import logging
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from dotenv import load_dotenv

from core.cli.meta_commands import (
    _brain_turn_signal_guard,
    _dispatch_shared_meta_command,
    _execute_brain_turn,
    _render_turn_output,
    parse_effort_prefix,
)
from core.cli.parsers import (
    C_BOLD,
    C_CYAN,
    C_DIM,
    C_GREEN,
    C_RED,
    C_RESET,
    C_YELLOW,
    build_hardened_ssh_argv,
    detect_panos_prompt_mode,
    detect_ssh_pager_truncation,
    extract_echoed_command_after_prompt,
    extract_panos_test_match_tuple,
    extract_raw_after_prompt,
    normalize_dual_neo_query,
    parse_dual_plane_split,
    sanitize_ssh_capture,
)
from core.cli.pty_ops import (
    _safe_pty_write,
    coalesce_pty_stdin_burst,
    drain_pty_ssh_command,
    resolve_ssh_port,
    resolve_ssh_target,
)

# Synchronize terminal HITL prompts behind any active `+ @` PTY drain so echo lines never collide.
_PTY_DRAIN_IDLE = threading.Event()
_PTY_DRAIN_IDLE.set()

REPO_ROOT = Path(__file__).resolve().parent
logger = logging.getLogger(__name__)


def read_coalesced_input(prompt_str: str) -> str:
    """Read operator prompt and coalesce pasted multi-line bursts on POSIX TTYs within 50ms."""
    first = input(prompt_str)
    if os.name != "posix" or not sys.stdin.isatty():
        return first
    import select

    lines = [first]
    while True:
        ready, _, _ = select.select([sys.stdin], [], [], 0.05)
        if not ready:
            break
        nxt = sys.stdin.readline()
        if not nxt:
            break
        lines.append(nxt.rstrip("\r\n"))
    return "\n".join(lines)


def _resolve_env_file() -> Path:
    """Prefer CWD `.env` when present so standalone or multi-checkout invocations pick up local config."""
    cwd_env = Path.cwd() / ".env"
    if cwd_env.is_file():
        return cwd_env
    return REPO_ROOT / ".env"


def _run_models_list() -> int:
    """List live Gemini `generateContent` model IDs available to the configured `GEMINI_API_KEY`."""
    from core.pipeline.model_config import get_gemini_model

    env_file = _resolve_env_file()
    load_dotenv(dotenv_path=env_file, override=True)
    current_model = get_gemini_model()
    print(f"ENV: {env_file} ({'found' if env_file.is_file() else 'missing'})")
    print(f"Configured GEMINI_MODEL: {current_model}")

    api_key = (os.getenv("GEMINI_API_KEY") or "").strip()
    if not api_key:
        print(f"{C_RED}[FAIL]{C_RESET} GEMINI_API_KEY is missing. Set it in {env_file}.")
        return 1

    try:
        from google import genai as genai_sdk

        client = genai_sdk.Client(api_key=api_key)
        models = sorted({
            str(getattr(m, "name", "")).removeprefix("models/")
            for m in client.models.list()
            if "generateContent" in (getattr(m, "supported_actions", None) or [])
            and "gemini" in str(getattr(m, "name", "")).lower()
        })
    except Exception as exc:
        err_msg = str(exc).replace(api_key, "[REDACTED]")
        print(f"{C_RED}[FAIL]{C_RESET} Could not list Gemini models: {err_msg}")
        return 1

    if not models:
        print(f"{C_YELLOW}No generateContent Gemini models returned for this API key.{C_RESET}")
        return 1

    print(f"\nAvailable Gemini models ({len(models)}):")
    for m_id in models:
        marker = f"  {C_GREEN}<- current{C_RESET}" if m_id == current_model else ""
        print(f"  {m_id}{marker}")
    print(f"\nSet GEMINI_MODEL=<id> in {env_file}")
    return 0


def _run_preflight_check() -> int:
    """Validate prompt integrity, Gemini config, mounted tool count, and firewall registry."""
    from core.integrations.secrets import get_secret
    from core.panos.client import PanOSClientPool
    from core.pipeline.model_config import get_gemini_model, validate_model_id
    from core.pipeline.prompt_assembler import verify_prompt_integrity
    from core.pipeline.tool_keeper import ToolKeeper

    ok = True
    try:
        verify_prompt_integrity()
        print(f"{C_GREEN}[OK]{C_RESET} prompts.yaml SHA-256 verified")
    except Exception as exc:
        print(f"{C_RED}[FAIL]{C_RESET} prompts.yaml check: {exc}")
        ok = False

    model_id = get_gemini_model()
    valid_m, detail_m = validate_model_id(model_id)
    if valid_m:
        print(f"{C_GREEN}[OK]{C_RESET} Gemini model ID: {detail_m}")
    else:
        print(f"{C_RED}[FAIL]{C_RESET} Gemini model ID: {detail_m}")
        ok = False

    try:
        get_secret("gemini_api_key")
        print(f"{C_GREEN}[OK]{C_RESET} GEMINI_API_KEY configured")
    except Exception as exc:
        print(f"{C_RED}[FAIL]{C_RESET} GEMINI_API_KEY: {exc}")
        ok = False

    try:
        tools = ToolKeeper().get_tools()
        print(f"{C_GREEN}[OK]{C_RESET} ToolKeeper mounted {len(tools)} read-only tools")
    except Exception as exc:
        print(f"{C_RED}[FAIL]{C_RESET} ToolKeeper init failed: {exc}")
        ok = False

    try:
        pool = PanOSClientPool.get_instance()
        devs = ", ".join(pool._registry.keys())
        print(f"{C_GREEN}[OK]{C_RESET} Firewall registry ({len(pool._registry)}): {devs}")
    except Exception as exc:
        print(f"{C_RED}[FAIL]{C_RESET} Device registry: {exc}")
        ok = False

    return 0 if ok else 1


def bootstrap_secure_runtime(
    quiet: bool = False,
    tty_guard_factory: Optional[Callable[[], Any]] = None,
):
    """Load `.env`, tighten permissions, initialize clients + `CoreBrain`, and seal secrets."""
    env_file = _resolve_env_file()
    load_dotenv(dotenv_path=env_file, override=True)
    os.environ["HITL_MODE"] = "terminal"

    from core.brain import CoreBrain
    from core.integrations.secrets import enforce_secret_file_permissions, seal_runtime_secrets
    from core.panos.client import PanOSClientPool
    from core.safety.hitl import ApprovalRequest, TerminalHITLProvider

    perm_notes = enforce_secret_file_permissions(env_file, REPO_ROOT / "config" / "devices.yaml")
    for note in perm_notes:
        if not quiet:
            print(f"{C_YELLOW}[security] {note}{C_RESET}")

    fw_label = "unconfigured"
    try:
        default_client = PanOSClientPool.get_instance().get_client()
        fw_label = f"{default_client.device_name} ({default_client.hostname})"
    except Exception as exc:
        fw_label = f"offline ({exc})"

    brain = CoreBrain()
    purged_count = seal_runtime_secrets()

    @contextmanager
    def _noop_ctx():
        yield

    guard_ctx = tty_guard_factory or _noop_ctx

    def _hitl_prompt(req: ApprovalRequest) -> bool:
        if not sys.stdin.isatty():
            return False
        _PTY_DRAIN_IDLE.wait()
        with guard_ctx():
            ans = input(f"\n{C_YELLOW}[HITL] Approve action '{req.summary}'? [y/N]: {C_RESET}").strip().lower()
            return ans in ("y", "yes")

    brain.set_hitl(TerminalHITLProvider(prompt_fn=_hitl_prompt))
    return brain, fw_label, purged_count


def _maybe_sp3_overlay(ssh_cmd: str, target_device: Optional[str]) -> str:
    """Attach a 6-stage SP3 packet walk when the operator runs `test *-policy-match` via `+ @` / `| @`."""
    tup = extract_panos_test_match_tuple(ssh_cmd)
    if not tup:
        return ""
    try:
        from core.panos.ops import test_packet_walk

        sp3_yaml = test_packet_walk(
            source=tup["source"],
            destination=tup["destination"],
            port=tup["port"],
            protocol=tup["protocol"],
            application=tup["application"] or None,
            target_device=target_device,
        )
        if sp3_yaml and not sp3_yaml.startswith("ERROR:"):
            return (
                f"\n\n<sp3_cross_plane_verification command={ssh_cmd!r}>\n"
                f"{sp3_yaml.strip()}\n"
                f"</sp3_cross_plane_verification>"
            )
    except Exception as exc:
        logger.debug(f"[SP3] Overlay skipped: {exc}")
    return ""


def execute_dual_plane_turn(
    ssh_cmd: str,
    op_char: str,
    neo_raw_cmd: str,
    master_fd: int,
    brain,
    state_box: Dict[str, Any],
    target_device: Optional[str],
    ssh_ring_snapshot: str,
) -> str:
    """Execute `<ssh_cmd> | @ <query>` (piped) or `<ssh_cmd> + @ <query>` (concurrent)."""
    if re.search(r"\bcommit\b", ssh_cmd or "", re.IGNORECASE):
        from core.panos.posture import clear_device_profile_cache

        clear_device_profile_cache(target_device)

    neo_cmd = normalize_dual_neo_query(neo_raw_cmd)
    if not neo_cmd:
        return drain_pty_ssh_command(master_fd, echo_stdout=True)

    if op_char == "|":
        raw_ssh_out = drain_pty_ssh_command(master_fd, echo_stdout=True)
        sys.stdout.write("\n")
        sys.stdout.flush()
        piped_ctx = sanitize_ssh_capture(f"$ {ssh_cmd}\n{raw_ssh_out}"[-8192:]) + _maybe_sp3_overlay(ssh_cmd, target_device)
        if not _dispatch_shared_meta_command(
            neo_cmd, brain=brain, state_box=state_box, symbiotic=True, target_device=target_device
        ):
            state_box["last_result"] = _execute_brain_turn(
                brain,
                neo_cmd,
                target_device=target_device,
                ssh_context=piped_ctx,
            )
        return raw_ssh_out

    first_tok = neo_cmd.lower().split()[0] if neo_cmd.split() else ""
    if first_tok in ("help", "reset", "mem", "why", "raw", "profile", "walk", "macro", "diff", "delta", "export"):
        raw_ssh_out = drain_pty_ssh_command(master_fd, echo_stdout=True)
        sys.stdout.write("\n")
        sys.stdout.flush()
        _dispatch_shared_meta_command(
            neo_cmd, brain=brain, state_box=state_box, symbiotic=True, target_device=target_device
        )
        return raw_ssh_out

    ssh_draining = [True]
    res_holder: Dict[str, Any] = {}
    err_holder: List[Exception] = []
    concurrent_ctx = ssh_ring_snapshot + _maybe_sp3_overlay(ssh_cmd, target_device)
    effort_mode, eff_query = parse_effort_prefix(neo_cmd)

    with _brain_turn_signal_guard(silent_flag=ssh_draining) as (abort_event, _buffered_status, latest_status):
        def _bg_worker() -> None:
            try:
                res_holder["res"] = brain.investigate(
                    eff_query,
                    status_callback=_buffered_status,
                    target_device=target_device,
                    target_mode=effort_mode,
                    abort_event=abort_event,
                    return_details=True,
                    ssh_context=concurrent_ctx,
                )
            except Exception as exc:
                err_holder.append(exc)

        worker = threading.Thread(target=_bg_worker, name="neo-dual-plane", daemon=True)
        _PTY_DRAIN_IDLE.clear()
        try:
            worker.start()
            raw_ssh_out = drain_pty_ssh_command(master_fd, echo_stdout=True)
            sys.stdout.write("\n")
            sys.stdout.flush()
        finally:
            ssh_draining[0] = False
            _PTY_DRAIN_IDLE.set()
        if worker.is_alive() and latest_status[0]:
            sys.stdout.write(f"\r\033[K{C_DIM}  ⟳ {latest_status[0]}{C_RESET}")
            sys.stdout.flush()
        while worker.is_alive():
            worker.join(timeout=0.1)

    if err_holder:
        print(f"{C_RED}[error] Concurrent query failed: {err_holder[0]}{C_RESET}\n")
        return raw_ssh_out

    res = res_holder.get("res")
    if isinstance(res, dict):
        state_box["last_result"] = res
        _render_turn_output(res)
    elif res is not None:
        state_box["last_result"] = {"verdict": str(res), "receipts": [], "reasoning": [], "trace_id": ""}
        print(f"{C_GREEN}{C_BOLD}neo >{C_RESET} {res}\n")
    return raw_ssh_out


def run_symbiotic_ssh(
    ssh_spec: str,
    explicit_device: Optional[str] = None,
    thinking_override: Optional[str] = None,
) -> int:
    """Wrap OpenSSH in a POSIX PTY with inline `@`, `+ @`, and `| @` XML-API diagnostics."""
    if os.name != "posix":
        print(f"{C_RED}Error: '--ssh' PTY mode requires Linux/macOS POSIX pty. Run 'python neo_cli.py' on Windows.{C_RESET}")
        return 1

    import fcntl
    import pty
    import select
    import struct
    import termios
    import tty

    load_dotenv(dotenv_path=_resolve_env_file(), override=True)
    ssh_target, resolved_dev = resolve_ssh_target(ssh_spec, explicit_device=explicit_device)
    stdin_fd = sys.stdin.fileno()
    is_tty = os.isatty(stdin_fd)
    orig_termios = termios.tcgetattr(stdin_fd) if is_tty else None
    raw_active = [False]

    def _enter_raw() -> None:
        if is_tty and orig_termios is not None and not raw_active[0]:
            tty.setraw(stdin_fd)
            raw_active[0] = True

    def _leave_raw() -> None:
        if is_tty and orig_termios is not None and raw_active[0]:
            termios.tcsetattr(stdin_fd, termios.TCSADRAIN, orig_termios)
            raw_active[0] = False

    @contextmanager
    def _cooked_guard():
        was_raw = raw_active[0]
        if was_raw:
            _leave_raw()
        try:
            yield
        finally:
            if was_raw:
                _enter_raw()

    brain, fw_label, purged_count = bootstrap_secure_runtime(quiet=False, tty_guard_factory=_cooked_guard)
    if thinking_override:
        os.environ["GEMINI_THINKING_LEVEL"] = thinking_override
    tool_count = len(getattr(brain, "tools", []) or [])
    alias_badge = f" [{resolved_dev}]" if resolved_dev else (f" [{fw_label}]" if fw_label.startswith("offline") else "")
    tls_unverified = os.getenv("PANOS_VERIFY_SSL", "true").strip().lower() in ("false", "0", "no")
    tls_badge = f"  {C_DIM}│{C_RESET}  {C_YELLOW}tls:unverified{C_RESET}" if tls_unverified else ""
    policy_mode = getattr(getattr(brain, "policy", None), "mode", "READ_ONLY")
    mode_col = C_GREEN if policy_mode == "READ_ONLY" else C_YELLOW

    print(
        f"{C_BOLD}{C_GREEN}NEO · PAN-OS SSH assistant{C_RESET}  {C_DIM}│{C_RESET}  "
        f"{ssh_target}{alias_badge}  {C_DIM}│{C_RESET}  tools:{tool_count}  {C_DIM}│{C_RESET}  "
        f"{mode_col}{policy_mode}{C_RESET}  {C_DIM}│{C_RESET}  keys-purged:{purged_count}{tls_badge}"
    )
    print(f"{C_DIM}At any PAN-OS '>' or '#' prompt, type '@' at column 0 to ask NEO ('@help' for commands).{C_RESET}\n")

    master_fd, slave_fd = pty.openpty()

    def _sync_winsize() -> None:
        if not is_tty:
            return
        try:
            packed = fcntl.ioctl(stdin_fd, termios.TIOCGWINSZ, struct.pack("HHHH", 0, 0, 0, 0))
            fcntl.ioctl(master_fd, termios.TIOCSWINSZ, packed)
        except OSError as ws_err:
            logger.debug(f"[SSH] Window size ioctl skipped: {ws_err}")

    _sync_winsize()
    proc = subprocess.Popen(
        build_hardened_ssh_argv(ssh_target, ssh_port=resolve_ssh_port(resolved_dev)),
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        close_fds=True,
        start_new_session=True,
    )
    os.close(slave_fd)

    prev_winch = signal.getsignal(signal.SIGWINCH)
    signal.signal(signal.SIGWINCH, lambda _s, _f: _sync_winsize())

    authenticated = False
    ssh_ring = ""
    tail_buf = ""
    state_box: Dict[str, Any] = {"last_result": {}}

    def _get_scrubbed_ring() -> str:
        if not authenticated:
            return ""
        base_txt = sanitize_ssh_capture(ssh_ring)[-8192:].strip() if ssh_ring else ""
        cur_m = detect_panos_prompt_mode(tail_buf) or "unknown"
        pager_trunc = detect_ssh_pager_truncation(ssh_ring[-2048:]) if ssh_ring else False
        hdr = f"[SSH_STATE: prompt_mode={cur_m}, pager_truncated=true]" if pager_trunc else f"[SSH_STATE: prompt_mode={cur_m}]"
        return f"{hdr}\n{base_txt}".strip() if base_txt else hdr

    def _flush_short_echo(wait_sec: float = 0.08) -> None:
        nonlocal tail_buf
        deadline = time.time() + wait_sec
        while time.time() < deadline:
            rdy, _, _ = select.select([master_fd], [], [], 0.02)
            if not rdy:
                break
            try:
                chunk = os.read(master_fd, 1024)
            except OSError:
                break
            if not chunk:
                break
            os.write(sys.stdout.fileno(), chunk)
            tail_buf = (tail_buf + chunk.decode("utf-8", errors="replace"))[-512:]

    try:
        _enter_raw()
        while proc.poll() is None:
            rlist, _, _ = select.select([master_fd, stdin_fd], [], [], 0.1)

            if master_fd in rlist:
                try:
                    data = os.read(master_fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                os.write(sys.stdout.fileno(), data)
                decoded = data.decode("utf-8", errors="replace")
                tail_buf = (tail_buf + decoded)[-512:]
                if detect_panos_prompt_mode(tail_buf) is not None:
                    authenticated = True
                if authenticated:
                    ssh_ring = (ssh_ring + decoded)[-16384:]

            if stdin_fd in rlist:
                try:
                    in_bytes = os.read(stdin_fd, 4096)
                except OSError:
                    break
                if not in_bytes:
                    break
                in_bytes = coalesce_pty_stdin_burst(stdin_fd, in_bytes)

                echo_mode, echoed_after_prompt = extract_echoed_command_after_prompt(tail_buf)
                _, raw_after_prompt = extract_raw_after_prompt(tail_buf)

                dual_split = (
                    parse_dual_plane_split(raw_after_prompt, in_bytes)
                    if authenticated and echo_mode is not None
                    else None
                )
                if dual_split is not None:
                    ssh_cmd = dual_split["ssh_cmd"]
                    op_char = dual_split["op"]
                    cancelled = False
                    neo_part = ""

                    if dual_split["kind"] == "interactive":
                        if not _safe_pty_write(master_fd, b"\x7f" * int(dual_split["erase_count"])):
                            break
                        _flush_short_echo()
                        prefill = dual_split["prefill"]
                        with _cooked_guard():
                            sys.stdout.write(f" {C_CYAN}{op_char} @{C_RESET} ")
                            sys.stdout.flush()
                            try:
                                rest = read_coalesced_input("") if not prefill or not dual_split["has_newline"] else ""
                                neo_part = (prefill + rest).strip()
                            except (EOFError, KeyboardInterrupt):
                                cancelled = True
                                print(f"\n{C_DIM}[dual-plane cancelled]{C_RESET}")
                    else:
                        if not _safe_pty_write(master_fd, ssh_cmd.encode("utf-8")):
                            break
                        _flush_short_echo()
                        with _cooked_guard():
                            pre_q = dual_split["neo_query"]
                            sys.stdout.write(f" {C_CYAN}{op_char} @{C_RESET} {pre_q}")
                            sys.stdout.flush()
                            if dual_split["has_newline"]:
                                sys.stdout.write("\n")
                                sys.stdout.flush()
                                neo_part = pre_q
                            else:
                                try:
                                    neo_part = (pre_q + read_coalesced_input("")).strip()
                                except (EOFError, KeyboardInterrupt):
                                    cancelled = True
                                    print(f"\n{C_DIM}[dual-plane cancelled]{C_RESET}")

                    if cancelled:
                        if not _safe_pty_write(master_fd, b"\x03"):
                            break
                        continue

                    with _cooked_guard():
                        ring_before = _get_scrubbed_ring()
                        try:
                            captured_ssh = execute_dual_plane_turn(
                                ssh_cmd=ssh_cmd,
                                op_char=op_char,
                                neo_raw_cmd=neo_part,
                                master_fd=master_fd,
                                brain=brain,
                                state_box=state_box,
                                target_device=resolved_dev,
                                ssh_ring_snapshot=ring_before,
                            )
                        except KeyboardInterrupt:
                            _safe_pty_write(master_fd, b"\x03")
                            print(f"\n{C_YELLOW}[neo] Dual-plane turn interrupted — SSH session preserved.{C_RESET}")
                            captured_ssh = ""
                        if captured_ssh:
                            ssh_ring = (ssh_ring + captured_ssh)[-16384:]
                            tail_buf = (tail_buf + captured_ssh)[-512:]
                    if not _safe_pty_write(master_fd, b"\r"):
                        with _cooked_guard():
                            print(f"\n{C_YELLOW}[ssh] Remote SSH session closed during turn.{C_RESET}")
                        break
                    continue

                if authenticated and echo_mode is not None and echoed_after_prompt == "" and in_bytes.startswith(b"@"):
                    prefill = in_bytes[1:].decode("utf-8", errors="replace").strip("\r\n")
                    with _cooked_guard():
                        sys.stdout.write(f"{C_CYAN}@{C_RESET} ")
                        sys.stdout.flush()
                        try:
                            rest = read_coalesced_input("") if not prefill or not in_bytes.endswith((b"\r", b"\n")) else ""
                            inline_cmd = (prefill + rest).strip()
                        except (EOFError, KeyboardInterrupt):
                            inline_cmd = ""
                            print()

                        if inline_cmd:
                            if not _dispatch_shared_meta_command(
                                inline_cmd,
                                brain=brain,
                                state_box=state_box,
                                symbiotic=True,
                                target_device=resolved_dev,
                            ):
                                state_box["last_result"] = _execute_brain_turn(
                                    brain,
                                    inline_cmd,
                                    target_device=resolved_dev,
                                    ssh_context=_get_scrubbed_ring(),
                                )
                    if not _safe_pty_write(master_fd, b"\r"):
                        with _cooked_guard():
                            print(f"\n{C_YELLOW}[ssh] Remote SSH session closed during turn.{C_RESET}")
                        break
                    continue

                if (
                    authenticated
                    and echo_mode is not None
                    and in_bytes.endswith((b"\r", b"\n"))
                    and re.search(r"\bcommit\b", echoed_after_prompt or "", re.IGNORECASE)
                ):
                    from core.panos.posture import clear_device_profile_cache

                    clear_device_profile_cache(resolved_dev)

                if not _safe_pty_write(master_fd, in_bytes):
                    break
    finally:
        _leave_raw()
        signal.signal(signal.SIGWINCH, prev_winch)
        try:
            os.close(master_fd)
        except OSError:
            pass
        if proc.poll() is None:
            proc.terminate()

    return proc.returncode or 0


def run_repl(brain, fw_label: str, purged_count: int, target_device: Optional[str] = None) -> int:
    """Run interactive standalone diagnostic REPL over PAN-OS XML-API."""
    tool_count = len(getattr(brain, "tools", []) or [])
    tls_unverified = os.getenv("PANOS_VERIFY_SSL", "true").strip().lower() in ("false", "0", "no")
    tls_badge = f"  {C_DIM}│{C_RESET}  {C_YELLOW}tls:unverified{C_RESET}" if tls_unverified else ""
    policy_mode = getattr(getattr(brain, "policy", None), "mode", "READ_ONLY")
    mode_col = C_GREEN if policy_mode == "READ_ONLY" else C_YELLOW
    print(
        f"{C_BOLD}{C_GREEN}NEO // PAN-OS DIAGNOSTIC{C_RESET}  {C_DIM}│{C_RESET}  "
        f"{fw_label}  {C_DIM}│{C_RESET}  tools:{tool_count}  {C_DIM}│{C_RESET}  "
        f"{mode_col}{policy_mode}{C_RESET}  {C_DIM}│{C_RESET}  keys-purged:{purged_count}{tls_badge}"
    )
    print(f"{C_DIM}Type '/help' for local commands ('/why', '/raw N', '/mem', '/reset', '/exit') or run '--ssh fw-hq'.{C_RESET}\n")

    state_box: Dict[str, Any] = {"last_result": {}}

    while True:
        mem_len = len(brain.get_resident_memory_snapshot())
        try:
            raw_in = read_coalesced_input(f"{C_CYAN}neo [{mem_len}/10]{C_RESET} > ")
        except EOFError:
            print()
            break
        except KeyboardInterrupt:
            print()
            continue

        q = raw_in.strip()
        if not q:
            continue
        if q.lower() in ("/exit", "/quit", "exit", "quit"):
            break

        if q.startswith("/") and _dispatch_shared_meta_command(
            q[1:], brain=brain, state_box=state_box, symbiotic=False, target_device=target_device
        ):
            continue

        state_box["last_result"] = _execute_brain_turn(brain, q, target_device=target_device)

    return 0


def main() -> int:
    if os.name == "posix":
        try:
            import readline  # noqa: F401
        except ImportError:
            pass
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            pass

    parser = argparse.ArgumentParser(description="NEO — Read-Only PAN-OS Diagnostic Console")
    parser.add_argument("--ssh", type=str, default=None, metavar="ALIAS_OR_HOST", help="Wrap OpenSSH in a POSIX PTY ('--ssh fw-hq')")
    parser.add_argument("--device", type=str, default=None, help="Target firewall alias from config/devices.yaml")
    parser.add_argument("--check", action="store_true", help="Run pre-flight configuration check and exit")
    parser.add_argument("--models", action="store_true", help="List available Gemini models for your API key and exit")
    parser.add_argument(
        "--thinking",
        choices=("low", "medium", "high", "xhigh"),
        default=None,
        help="Override Gemini thinking effort level (overrides GEMINI_THINKING_LEVEL)",
    )
    parser.add_argument("-q", "--query", type=str, default=None, help="Execute a single query and exit")
    parser.add_argument("--verbose", action="store_true", help="Show INFO-level internal pipeline logs")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.ERROR,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
        datefmt="%H:%M:%S",
    )

    if args.models:
        return _run_models_list()

    if args.check:
        load_dotenv(dotenv_path=_resolve_env_file(), override=True)
        return _run_preflight_check()

    if args.ssh:
        return run_symbiotic_ssh(args.ssh, explicit_device=args.device, thinking_override=args.thinking)

    brain, fw_label, purged_count = bootstrap_secure_runtime(quiet=bool(args.query))
    if args.thinking:
        os.environ["GEMINI_THINKING_LEVEL"] = args.thinking
    if args.query:
        _execute_brain_turn(brain, args.query, target_device=args.device)
        return 0

    return run_repl(brain, fw_label, purged_count, target_device=args.device)


if __name__ == "__main__":
    sys.exit(main())
