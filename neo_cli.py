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
import codecs
from contextlib import contextmanager
import ctypes
import getpass
import logging
import os
from pathlib import Path
import re
import signal
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from dotenv import load_dotenv

from core.cli.meta_commands import (
    _brain_turn_signal_guard,
    _dispatch_shared_meta_command,
    _execute_brain_turn,
    _print_quick_menu,
    _render_turn_output,
    _write_private_file,
    configure_readline_completion,
    is_meta_command,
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
    strip_ansi,
)
from core.cli.pty_ops import (
    _safe_pty_write,
    _spawn_ssh_with_ctty,
    coalesce_pty_stdin_burst,
    drain_pty_ssh_command,
    resolve_ssh_port,
    resolve_ssh_target,
)
from core.panos.client import resolve_verify_ssl

# Synchronize terminal HITL prompts behind any active `+ @` PTY drain and serialize concurrent HITL checks.
_PTY_DRAIN_IDLE = threading.Event()
_PTY_DRAIN_IDLE.set()
_HITL_LOCK = threading.Lock()
_ACTIVE_ABORT_LOCK = threading.Lock()
_ACTIVE_ABORT_EVENT: Optional[threading.Event] = None

REPO_ROOT = Path(__file__).resolve().parent
logger = logging.getLogger(__name__)


def _rl_prompt(prompt_str: str) -> str:
    """Wrap ANSI CSI sequences with `\\001...\\002` so POSIX `readline` computes column width accurately."""
    if os.name != "posix" or "\x1b[" not in prompt_str:
        return prompt_str
    return re.sub(r"(\x1b\[[0-9;]*m)", "\x01\\1\x02", prompt_str)


def _sync_readline_size() -> None:
    """Update GNU `readline` dimensions silently (`rl_set_screen_size`) without triggering `rl_redisplay()`."""
    if os.name != "posix":
        return
    rl = sys.modules.get("readline")
    rl_file = getattr(rl, "__file__", None) if rl is not None else None
    if not rl_file:
        return
    try:
        ts = os.get_terminal_size(sys.stdin.fileno())
        ctypes.CDLL(rl_file).rl_set_screen_size(int(ts.lines), int(ts.columns))
    except (OSError, ValueError, AttributeError):
        logger.debug("[CLI] Skipping readline terminal resize sync.")


def read_coalesced_input(prompt_str: str, prefill: str = "") -> str:
    """Read operator prompt and coalesce pasted multi-line bursts on POSIX TTYs within 50ms."""
    rl = sys.modules.get("readline") if (os.name == "posix" and sys.stdin.isatty()) else None
    used_hook = False
    if rl is not None:
        _sync_readline_size()
        if prefill and hasattr(rl, "set_startup_hook") and hasattr(rl, "insert_text"):
            rl.set_startup_hook(lambda: rl.insert_text(prefill))
            used_hook = True
    try:
        first = input(_rl_prompt(prompt_str))
    finally:
        if used_hook:
            rl.set_startup_hook(None)
    if prefill and not used_hook:
        first = prefill + first
    if os.name != "posix" or not sys.stdin.isatty():
        return first
    import select

    try:
        fd = sys.stdin.fileno()
    except (OSError, ValueError):
        return first

    extra = bytearray()
    while len(extra) < 65536:
        ready, _, _ = select.select([fd], [], [], 0.05)
        if not ready:
            break
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        extra.extend(chunk)
    if not extra:
        return first
    tail_lines = extra.decode("utf-8", errors="replace").replace("\r\n", "\n").rstrip("\r\n").split("\n")
    return "\n".join([first, *tail_lines])


def _is_source_checkout(root: Path) -> bool:
    """Return True only when running from a source checkout, never from `site-packages`."""
    return (root / "pyproject.toml").is_file() and "site-packages" not in root.parts


def _resolve_env_file() -> Path:
    """Prefer CWD `.env`; avoid falling back into `site-packages/.env` on non-editable installs."""
    cwd_env = Path.cwd() / ".env"
    if cwd_env.is_file():
        return cwd_env
    if _is_source_checkout(REPO_ROOT) and (REPO_ROOT / ".env").is_file():
        return REPO_ROOT / ".env"
    return cwd_env if not _is_source_checkout(REPO_ROOT) else (REPO_ROOT / ".env")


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


DEFAULT_PIPE_ANALYSIS_QUERY = "Analyze the piped command output for anomalies, health, and operational risks."


def _render_startup_banner(target_disp: str, brain, symbiotic: bool, quiet: bool = False) -> None:
    """Render compact 3-line NetSec Ops orientation card (or 1-line veteran mode with `--quiet`)."""
    from core.pipeline.model_config import get_gemini_model, get_thinking_level

    model_name = get_gemini_model()
    effort = get_thinking_level("default", model_name=model_name)
    policy_mode = getattr(getattr(brain, "policy", None), "mode", "READ_ONLY")
    mode_col = C_GREEN if policy_mode == "READ_ONLY" else C_YELLOW
    tls_unverified = not resolve_verify_ssl()
    tls_tag = f"  ·  {C_YELLOW}TLS:UNVERIFIED{C_RESET}" if tls_unverified else ""
    is_quiet = quiet or os.getenv("NEO_QUIET", "").strip().lower() in ("1", "true", "yes")

    if is_quiet:
        hint = "@? menu, @status runtime" if symbiotic else "/? menu, /status runtime"
        print(
            f"{C_BOLD}{C_GREEN}NEO{C_RESET} {C_DIM}·{C_RESET} {target_disp} {C_DIM}·{C_RESET} "
            f"{model_name} ({effort}) {C_DIM}·{C_RESET} {mode_col}{policy_mode}{C_RESET}{tls_tag}  "
            f"{C_DIM}({hint}){C_RESET}"
        )
        return

    action_line = (
        f"Ask: {C_CYAN}@ <anything>{C_RESET} {C_DIM}(sees SSH output){C_RESET}  ·  "
        f"Pipe: {C_CYAN}<cmd> | @{C_RESET}  ·  Help: {C_CYAN}@?{C_RESET}"
        if symbiotic
        else f"Ask anything about this firewall  ·  Menu: {C_CYAN}/?{C_RESET}  ·  {C_CYAN}/profile{C_RESET}"
    )
    print(
        f"{C_DIM}┌─ {C_BOLD}{C_GREEN}NEO · PAN-OS Read-Only{C_RESET}{C_DIM} ────────────────────────────────────{C_RESET}\n"
        f"{C_DIM}│{C_RESET} {target_disp}  {C_DIM}·{C_RESET}  {model_name} ({effort})  {C_DIM}·{C_RESET}  "
        f"{mode_col}{policy_mode}{C_RESET}{tls_tag}\n"
        f"{C_DIM}│{C_RESET} {action_line}\n"
        f"{C_DIM}└─────────────────────────────────────────────────────────────{C_RESET}\n"
    )


def _run_init_wizard(env_path: Optional[Path] = None, run_check: bool = True) -> int:
    """Interactive first-run `.env` credential setup (`0o600` on POSIX, masked keys)."""
    target_env = env_path or _resolve_env_file()
    print(
        f"\n{C_BOLD}── NEO Credential Bootstrap ({target_env}) ──{C_RESET}\n"
        f"{C_DIM}Writes local .env (mode 0600, gitignored). Secrets are purged from os.environ\n"
        f"before OpenSSH or Gemini calls. Use a read-only PAN-OS XML-API admin key.{C_RESET}\n"
    )
    try:
        fw_host = input("  1/4  Firewall host/IP [192.168.1.254]   : ").strip() or "192.168.1.254"
        panos_key = getpass.getpass("  2/4  PAN-OS read-only XML-API key (masked): ").strip()
        gemini_key = getpass.getpass("  3/4  Gemini API key (masked)              : ").strip()
        verify_ans = input("  4/4  Verify firewall TLS cert? [Y/n]      : ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print(f"\n{C_DIM}[init cancelled]{C_RESET}")
        return 1

    verify_ssl = "false" if verify_ans in ("n", "no", "false", "0") else "true"
    lines = [
        "# NEO — Read-Only PAN-OS Diagnostic Console Configuration",
        f"GEMINI_API_KEY={gemini_key}",
        f"PANOS_API_KEY={panos_key}",
        f"PANOS_HOSTNAME={fw_host}",
        f"PANOS_VERIFY_SSL={verify_ssl}",
        "GEMINI_MODEL=gemini-3.1-pro-preview",
    ]
    if not _write_private_file(target_env, "\n".join(lines) + "\n", interactive_overwrite=True, mkdir_parents=True):
        return 1

    print(f"\n{C_GREEN}[ok]{C_RESET} Wrote {target_env} ({'0600' if os.name == 'posix' else 'local'}).")
    if not run_check:
        return 0
    print(f"{C_DIM}Running preflight (--check)...{C_RESET}\n")
    load_dotenv(dotenv_path=target_env, override=True)
    return _run_preflight_check()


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
    purged_count = seal_runtime_secrets(extra_files=(env_file,))

    @contextmanager
    def _noop_ctx():
        yield

    guard_ctx = tty_guard_factory or _noop_ctx

    def _hitl_prompt(req: ApprovalRequest) -> bool:
        if sys.stdin is None or not sys.stdin.isatty():
            return False
        _PTY_DRAIN_IDLE.wait()
        with _HITL_LOCK, guard_ctx():
            prompt_txt = f"\n{C_YELLOW}[HITL] Approve action '{req.summary}'? [y/N]: {C_RESET}"
            if os.name == "posix":
                try:
                    import select

                    stdin_fd = sys.stdin.fileno()
                    stdout_fd = sys.stdout.fileno()
                    os.write(stdout_fd, prompt_txt.encode("utf-8", errors="replace"))
                    buf = bytearray()
                    while len(buf) < 128:
                        with _ACTIVE_ABORT_LOCK:
                            ab = _ACTIVE_ABORT_EVENT
                        if ab is not None and ab.is_set():
                            return False
                        rdy, _, _ = select.select([stdin_fd], [], [], 0.1)
                        if not rdy:
                            continue
                        ch = os.read(stdin_fd, 64)
                        if not ch:
                            return False
                        buf.extend(ch)
                        if b"\n" in buf or b"\r" in buf:
                            break
                    ans = buf.decode("utf-8", errors="replace").strip().lower()
                    return ans in ("y", "yes")
                except (OSError, ValueError):
                    pass
            ans = input(_rl_prompt(prompt_txt)).strip().lower()
            return ans in ("y", "yes")

    brain.set_hitl(TerminalHITLProvider(prompt_fn=_hitl_prompt))
    return brain, fw_label, purged_count


def _maybe_sp3_overlay(ssh_cmd: str, target_device: Optional[str]) -> str:
    """Return raw 6-stage SP3 packet-walk YAML when operator runs `test *-policy-match` via `+ @` / `| @`."""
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
            return f"cmd={ssh_cmd}\n{sp3_yaml.strip()}"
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
        if op_char == "|":
            neo_cmd = DEFAULT_PIPE_ANALYSIS_QUERY
        else:
            return drain_pty_ssh_command(master_fd, echo_stdout=True)

    if op_char == "|":
        raw_ssh_out = drain_pty_ssh_command(master_fd, echo_stdout=True)
        sys.stdout.write("\n")
        sys.stdout.flush()
        piped_ctx = sanitize_ssh_capture(f"$ {ssh_cmd}\n{raw_ssh_out}"[-8192:])
        sp3_ctx = _maybe_sp3_overlay(ssh_cmd, target_device)
        if not _dispatch_shared_meta_command(
            neo_cmd, brain=brain, state_box=state_box, symbiotic=True, target_device=target_device
        ):
            turn_kw: Dict[str, Any] = {"target_device": target_device, "ssh_context": piped_ctx}
            if sp3_ctx:
                turn_kw["sp3_overlay"] = sp3_ctx
            if (state_box.get("runtime_meta") or {}).get("show_tools"):
                turn_kw["show_tools"] = True
            state_box["last_result"] = _execute_brain_turn(brain, neo_cmd, **turn_kw)
        return raw_ssh_out

    if is_meta_command(neo_cmd, symbiotic=True):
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
    concurrent_ctx = ssh_ring_snapshot
    sp3_ctx = _maybe_sp3_overlay(ssh_cmd, target_device)
    effort_mode, eff_query = parse_effort_prefix(neo_cmd)

    with _brain_turn_signal_guard(silent_flag=ssh_draining) as (abort_event, _buffered_status, latest_status):
        global _ACTIVE_ABORT_EVENT
        with _ACTIVE_ABORT_LOCK:
            _ACTIVE_ABORT_EVENT = abort_event

        def _bg_worker() -> None:
            try:
                inv_kw: Dict[str, Any] = {
                    "status_callback": _buffered_status,
                    "target_device": target_device,
                    "target_mode": effort_mode,
                    "abort_event": abort_event,
                    "return_details": True,
                    "ssh_context": concurrent_ctx,
                }
                if sp3_ctx:
                    inv_kw["sp3_overlay"] = sp3_ctx
                res_holder["res"] = brain.investigate(eff_query, **inv_kw)
            except Exception as exc:
                err_holder.append(exc)

        worker = threading.Thread(target=_bg_worker, name="neo-dual-plane", daemon=True)
        _PTY_DRAIN_IDLE.clear()
        try:
            worker.start()
            raw_ssh_out = drain_pty_ssh_command(master_fd, echo_stdout=True, abort_event=abort_event)
            sys.stdout.write("\n")
            sys.stdout.flush()
        finally:
            ssh_draining[0] = False
            _PTY_DRAIN_IDLE.set()
            with _ACTIVE_ABORT_LOCK:
                _ACTIVE_ABORT_EVENT = None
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
        _render_turn_output(res, show_tools=bool((state_box.get("runtime_meta") or {}).get("show_tools")))
    elif res is not None:
        state_box["last_result"] = {"verdict": str(res), "receipts": [], "reasoning": [], "trace_id": ""}
        print(f"{C_GREEN}{C_BOLD}neo >{C_RESET} {res}\n")
    return raw_ssh_out


def run_symbiotic_ssh(
    ssh_spec: str,
    explicit_device: Optional[str] = None,
    thinking_override: Optional[str] = None,
    quiet: bool = False,
    show_tools: bool = False,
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
    try:
        ssh_target, resolved_dev = resolve_ssh_target(ssh_spec, explicit_device=explicit_device)
        ssh_argv = build_hardened_ssh_argv(ssh_target, ssh_port=resolve_ssh_port(resolved_dev))
    except ValueError as exc:
        print(f"{C_RED}Error: {exc}{C_RESET}")
        return 1
    stdin_fd = sys.stdin.fileno()
    is_tty = os.isatty(stdin_fd)
    orig_termios = termios.tcgetattr(stdin_fd) if is_tty else None
    prev_winch = signal.getsignal(signal.SIGWINCH)
    raw_active = [False]

    def _enter_raw() -> None:
        if is_tty and orig_termios is not None and not raw_active[0]:
            tty.setraw(stdin_fd)
            raw_active[0] = True

    def _leave_raw() -> None:
        if is_tty and orig_termios is not None and raw_active[0]:
            termios.tcsetattr(stdin_fd, termios.TCSADRAIN, orig_termios)
            raw_active[0] = False

    master_fd, slave_fd = pty.openpty()

    def _sync_winsize() -> None:
        if is_tty:
            try:
                packed = fcntl.ioctl(stdin_fd, termios.TIOCGWINSZ, struct.pack("HHHH", 0, 0, 0, 0))
                fcntl.ioctl(master_fd, termios.TIOCSWINSZ, packed)
            except OSError as ws_err:
                logger.debug(f"[SSH] Window size ioctl skipped: {ws_err}")
        _sync_readline_size()

    def _on_winch(_s, _f) -> None:
        _sync_winsize()

    @contextmanager
    def _cooked_guard():
        was_raw = raw_active[0]
        if was_raw:
            _leave_raw()
        signal.signal(signal.SIGWINCH, prev_winch)
        try:
            yield
        finally:
            signal.signal(signal.SIGWINCH, _on_winch)
            _sync_winsize()
            if was_raw:
                _enter_raw()

    is_quiet = quiet or os.getenv("NEO_QUIET", "").strip().lower() in ("1", "true", "yes")
    brain, fw_label, purged_count = bootstrap_secure_runtime(quiet=is_quiet, tty_guard_factory=_cooked_guard)
    if thinking_override:
        os.environ["GEMINI_THINKING_LEVEL"] = thinking_override
    configure_readline_completion(brain, prefix="")

    alias_badge = f" [{resolved_dev}]" if resolved_dev else (f" [{fw_label}]" if fw_label.startswith("offline") else "")
    target_disp = f"{ssh_target}{alias_badge}"
    tls_unverified = not resolve_verify_ssl()
    _render_startup_banner(target_disp=target_disp, brain=brain, symbiotic=True, quiet=quiet)

    _sync_winsize()
    proc = _spawn_ssh_with_ctty(ssh_argv, slave_fd)
    os.close(slave_fd)

    signal.signal(signal.SIGWINCH, _on_winch)

    authenticated = False
    ssh_ring = ""
    tail_buf = ""
    pty_decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    state_box: Dict[str, Any] = {
        "last_result": {},
        "runtime_meta": {
            "target": target_disp,
            "purged_count": purged_count,
            "tls_unverified": tls_unverified,
            "show_tools": bool(show_tools),
        },
    }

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
        deadline = time.monotonic() + wait_sec
        while time.monotonic() < deadline:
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
            tail_buf = (tail_buf + pty_decoder.decode(chunk, final=False))[-512:]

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
                decoded = pty_decoder.decode(data, final=False)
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
                            sys.stdout.write("\n")
                            sys.stdout.flush()
                            prompt_dp = f"  {C_CYAN}{op_char} @{C_RESET} "
                            if prefill and dual_split["has_newline"]:
                                sys.stdout.write(f"{prompt_dp}{prefill}\n")
                                sys.stdout.flush()
                                neo_part = prefill.strip()
                            else:
                                try:
                                    neo_part = read_coalesced_input(prompt_dp, prefill=prefill).strip()
                                except (EOFError, KeyboardInterrupt):
                                    cancelled = True
                                    print(f"\n{C_DIM}[dual-plane cancelled]{C_RESET}")
                    else:
                        if not _safe_pty_write(master_fd, ssh_cmd.encode("utf-8")):
                            break
                        _flush_short_echo()
                        with _cooked_guard():
                            pre_q = dual_split["neo_query"]
                            sys.stdout.write("\n")
                            sys.stdout.flush()
                            prompt_dp = f"  {C_CYAN}{op_char} @{C_RESET} "
                            if dual_split["has_newline"]:
                                sys.stdout.write(f"{prompt_dp}{pre_q}\n")
                                sys.stdout.flush()
                                neo_part = pre_q.strip()
                            else:
                                try:
                                    neo_part = read_coalesced_input(prompt_dp, prefill=pre_q).strip()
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
                    prompt_line = strip_ansi(tail_buf.rsplit("\n", 1)[-1]).rstrip("\r")
                    inline_prompt = f"{prompt_line}{C_CYAN}@{C_RESET} "
                    with _cooked_guard():
                        cancelled = False
                        if in_bytes.endswith((b"\r", b"\n")):
                            sys.stdout.write(f"\r\033[2K{inline_prompt}{prefill}\n")
                            sys.stdout.flush()
                            inline_cmd = prefill.strip()
                        else:
                            sys.stdout.write("\r\033[2K")
                            sys.stdout.flush()
                            try:
                                inline_cmd = read_coalesced_input(inline_prompt, prefill=prefill).strip()
                            except (EOFError, KeyboardInterrupt):
                                inline_cmd = ""
                                cancelled = True
                                print()

                        if inline_cmd:
                            try:
                                if not _dispatch_shared_meta_command(
                                    inline_cmd,
                                    brain=brain,
                                    state_box=state_box,
                                    symbiotic=True,
                                    target_device=resolved_dev,
                                ):
                                    inline_kw: Dict[str, Any] = {
                                        "target_device": resolved_dev,
                                        "ssh_context": _get_scrubbed_ring(),
                                    }
                                    if (state_box.get("runtime_meta") or {}).get("show_tools"):
                                        inline_kw["show_tools"] = True
                                    state_box["last_result"] = _execute_brain_turn(
                                        brain,
                                        inline_cmd,
                                        **inline_kw,
                                    )
                            except Exception as exc:
                                print(f"\n{C_RED}[error] NEO query failed — SSH session preserved: {exc}{C_RESET}\n")
                        elif not cancelled:
                            _print_quick_menu(symbiotic=True)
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


def run_repl(
    brain,
    fw_label: str,
    purged_count: int,
    target_device: Optional[str] = None,
    quiet: bool = False,
    show_tools: bool = False,
) -> int:
    """Run interactive standalone diagnostic REPL over PAN-OS XML-API."""
    configure_readline_completion(brain, prefix="/")
    tls_unverified = not resolve_verify_ssl()
    _render_startup_banner(target_disp=fw_label, brain=brain, symbiotic=False, quiet=quiet)

    state_box: Dict[str, Any] = {
        "last_result": {},
        "runtime_meta": {
            "target": fw_label,
            "purged_count": purged_count,
            "tls_unverified": tls_unverified,
            "show_tools": bool(show_tools),
        },
    }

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
        if q in ("/", "?"):
            _print_quick_menu(symbiotic=False)
            continue
        if q.lower() in ("/exit", "/quit", "exit", "quit"):
            break

        try:
            if q.startswith("/") and _dispatch_shared_meta_command(
                q[1:], brain=brain, state_box=state_box, symbiotic=False, target_device=target_device
            ):
                continue

            repl_kw: Dict[str, Any] = {"target_device": target_device}
            if (state_box.get("runtime_meta") or {}).get("show_tools"):
                repl_kw["show_tools"] = True
            state_box["last_result"] = _execute_brain_turn(brain, q, **repl_kw)
        except Exception as exc:
            print(f"\n{C_RED}[error] Turn failed: {exc}{C_RESET}\n")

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
    parser.add_argument("--init", action="store_true", help="Interactive first-run .env credential setup and preflight")
    parser.add_argument("--models", action="store_true", help="List available Gemini models for your API key and exit")
    parser.add_argument(
        "--thinking",
        choices=("low", "medium", "high", "xhigh"),
        default=None,
        help="Override Gemini thinking effort level (overrides GEMINI_THINKING_LEVEL)",
    )
    parser.add_argument("-q", "--query", type=str, default=None, help="Execute a single query and exit")
    parser.add_argument("--quiet", action="store_true", help="Collapse startup banner to 1 compact line (or set NEO_QUIET=1)")
    parser.add_argument("--show-tools", action="store_true", help="Print inline previews of tool outputs below receipt lines")
    parser.add_argument("--verbose", action="store_true", help="Show INFO-level internal pipeline logs")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.ERROR,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
        datefmt="%H:%M:%S",
    )

    if args.init:
        return _run_init_wizard()

    if args.models:
        return _run_models_list()

    if args.check:
        load_dotenv(dotenv_path=_resolve_env_file(), override=True)
        return _run_preflight_check()

    if not args.query and not _resolve_env_file().is_file() and sys.stdin.isatty() and sys.stdout.isatty():
        try:
            ans = input(f"{C_YELLOW}No .env found. Run quick credential setup now? [Y/n]: {C_RESET}").strip().lower()
        except (EOFError, KeyboardInterrupt):
            ans = "n"
            print()
        if ans in ("", "y", "yes"):
            rc_init = _run_init_wizard(run_check=True)
            if rc_init != 0:
                return rc_init

    if args.ssh:
        return run_symbiotic_ssh(
            args.ssh,
            explicit_device=args.device,
            thinking_override=args.thinking,
            quiet=args.quiet,
            show_tools=args.show_tools,
        )

    is_quiet = bool(args.query) or args.quiet or os.getenv("NEO_QUIET", "").strip().lower() in ("1", "true", "yes")
    brain, fw_label, purged_count = bootstrap_secure_runtime(quiet=is_quiet)
    if args.thinking:
        os.environ["GEMINI_THINKING_LEVEL"] = args.thinking
    if args.query:
        q_kw: Dict[str, Any] = {"target_device": args.device}
        if args.show_tools:
            q_kw["show_tools"] = True
        _execute_brain_turn(brain, args.query, **q_kw)
        return 0

    return run_repl(
        brain,
        fw_label,
        purged_count,
        target_device=args.device,
        quiet=args.quiet,
        show_tools=args.show_tools,
    )


if __name__ == "__main__":
    sys.exit(main())
