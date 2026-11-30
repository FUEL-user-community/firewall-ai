"""
CLI turn execution, receipt rendering, pager, and local inspection meta-commands.
"""

from contextlib import contextmanager
import logging
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
from typing import Any, Dict, List, Optional

from core.cli.parsers import (
    C_BOLD,
    C_CYAN,
    C_DIM,
    C_GREEN,
    C_RED,
    C_RESET,
    C_YELLOW,
    _extract_compact_self_trap,
    render_markdown_ansi,
)
from core.panos.client import resolve_verify_ssl

logger = logging.getLogger(__name__)


def _emit_or_page(block_text: str) -> None:
    """Print inline when short; pipe tall outputs through `less -RFX` on interactive TTYs."""
    if not block_text:
        return
    text_out = block_text if block_text.endswith("\n") else block_text + "\n"
    try:
        term_rows = shutil.get_terminal_size((100, 28)).lines
    except (OSError, ValueError):
        term_rows = 28

    use_pager = (
        os.getenv("NEO_PAGER", "1").strip() != "0"
        and sys.stdout.isatty()
        and sys.stdin.isatty()
        and text_out.count("\n") >= max(16, term_rows - 4)
        and bool(shutil.which("less"))
    )
    if use_pager:
        try:
            env = dict(os.environ)
            env["LESSSECURE"] = "1"
            subprocess.run(
                ["less", "-RFX"],
                input=text_out,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                check=False,
            )
            return
        except (OSError, subprocess.SubprocessError) as page_err:
            logger.debug(f"[CLI] Pager subprocess failed, writing directly: {page_err}")
    sys.stdout.write(text_out)
    sys.stdout.flush()


def _render_turn_output(result: Dict[str, Any]) -> None:
    """Print reasoning hint, receipt tree (`#idx tool ... ms ok|blocked|failed`), and ANSI answer."""
    reasoning = result.get("reasoning") or []
    receipts = result.get("receipts") or []
    verdict = str(result.get("verdict") or "").strip()

    buf_lines: List[str] = []
    trap_line = _extract_compact_self_trap(reasoning)
    if trap_line or receipts:
        if trap_line:
            buf_lines.append(f"{C_DIM}┌─ reasoning{C_RESET}")
            buf_lines.append(f"{C_DIM}│ {trap_line}{C_RESET}")
        total = len(receipts)
        for idx, rec in enumerate(receipts, 1):
            if trap_line:
                branch = "└─" if idx == total else "├─"
            elif total == 1:
                branch = "──"
            elif idx == 1:
                branch = "┌─"
            elif idx == total:
                branch = "└─"
            else:
                branch = "├─"
            tname = rec.get("tool", "unknown")
            dur = float(rec.get("duration_ms") or 0.0)
            status = str(rec.get("status") or "ok").lower()
            s_col = C_GREEN if status == "success" else (C_YELLOW if status in ("blocked", "partial") else C_RED)
            s_lbl = "ok" if status == "success" else status
            pad = "." * max(2, 38 - len(tname))
            buf_lines.append(
                f"{C_DIM}{branch} #{idx} {C_RESET}{tname} {C_DIM}{pad} {dur:.1f}ms{C_RESET}  {s_col}{s_lbl}{C_RESET}"
            )
        buf_lines.append("")

    buf_lines.append(f"{C_GREEN}{C_BOLD}neo >{C_RESET} {render_markdown_ansi(verdict)}")
    buf_lines.append("")
    _emit_or_page("\n".join(buf_lines))


def _print_help(symbiotic: bool = False) -> None:
    pfx = "@" if symbiotic else "/"
    ai_block = (
        f"  {C_BOLD}AI Planes{C_RESET}\n"
        f"    {C_CYAN}@ <query>{C_RESET}                   Ask NEO (sees scrubbed SSH scrollback)\n"
        f"    {C_CYAN}<cmd> | @ [query]{C_RESET}           Run SSH cmd, pipe output to NEO (empty auto-analyzes)\n"
        f"    {C_CYAN}<cmd> + @ <query>{C_RESET}           Run SSH cmd and NEO query in parallel\n"
        if symbiotic
        else ""
    )
    exit_tail = "" if symbiotic else f"  |  {C_CYAN}/exit{C_RESET}"
    print(
        f"\n{C_BOLD}── NEO Quick Reference ({'SSH' if symbiotic else 'standalone'}) ──{C_RESET}\n"
        f"  {C_BOLD}Orientation{C_RESET}\n"
        f"    {C_CYAN}{pfx}profile{C_RESET}                    EoL, HA, Panorama, uncommitted diffs, licenses\n"
        f"    {C_CYAN}{pfx}diff{C_RESET}                       List uncommitted candidate XML change paths\n"
        f"    {C_CYAN}{pfx}macro [name|list]{C_RESET}          Run read-only bundle (supports unique prefix)\n"
        f"  {C_BOLD}Dataplane ($0.00 local){C_RESET}\n"
        f"    {C_CYAN}{pfx}walk <src> <dst> [tcp/443]{C_RESET} 6-stage SP3 dp0 walk (FIB/PBF/NAT/Sec)\n"
        f"    {C_CYAN}{pfx}delta [drop|all] [sec]{C_RESET}     Live dp0 global counter delta window\n"
        f"{ai_block}"
        f"  {C_BOLD}Audit Trail{C_RESET}\n"
        f"    {C_CYAN}{pfx}raw <N>{C_RESET}  |  {C_CYAN}{pfx}why{C_RESET}  |  {C_CYAN}{pfx}export [file.md]{C_RESET}  |  "
        f"{C_CYAN}{pfx}status{C_RESET}  |  {C_CYAN}{pfx}mem{C_RESET}  |  {C_CYAN}{pfx}reset{C_RESET}{exit_tail}\n"
        f"  {C_DIM}Effort:{C_RESET} {C_CYAN}{pfx}deep <query>{C_RESET} (xhigh)  {C_DIM}|{C_RESET}  {C_CYAN}{pfx}quick <query>{C_RESET} (low)\n"
    )


_print_quick_menu = _print_help


@contextmanager
def _brain_turn_signal_guard(silent_flag: Optional[List[bool]] = None):
    """Bind `SIGINT` to `abort_event.set()` and render live spinner status on interactive terminals."""
    abort_event = threading.Event()
    latest_status = [""]
    prev_sigint = signal.getsignal(signal.SIGINT)

    def _on_sigint(_sig, _frame):
        abort_event.set()
        if not silent_flag or not silent_flag[0]:
            try:
                os.write(sys.stdout.fileno(), f"\r\033[K{C_YELLOW}[aborting turn...]{C_RESET}\n".encode("utf-8"))
            except (OSError, ValueError):
                logger.debug("[CLI] Skipping raw stdout abort marker during SIGINT.")

    def _on_status(msg: str) -> None:
        clean = str(msg or "").replace("\n", " ").strip()[:110]
        latest_status[0] = clean
        if not silent_flag or not silent_flag[0]:
            sys.stdout.write(f"\r\033[K{C_DIM}  ⟳ {clean}{C_RESET}")
            sys.stdout.flush()

    signal.signal(signal.SIGINT, _on_sigint)
    try:
        yield abort_event, _on_status, latest_status
    finally:
        signal.signal(signal.SIGINT, prev_sigint)
        sys.stdout.write("\r\033[K")
        sys.stdout.flush()


def parse_effort_prefix(query: str) -> tuple[str, str]:
    """Parse optional leading `deep <query>` / `quick <query>` (or `/deep` / `/quick`) effort modifier."""
    raw = (query or "").strip()
    m = re.match(r"^/?(deep|quick)\s+(.+)$", raw, flags=re.IGNORECASE | re.DOTALL)
    if m:
        return m.group(1).lower(), m.group(2).strip()
    return "default", raw


def _execute_brain_turn(
    brain,
    query: str,
    target_device: Optional[str],
    ssh_context: str = "",
    target_mode: str = "default",
    sp3_overlay: str = "",
) -> Dict[str, Any]:
    """Run one `CoreBrain.investigate()` turn with `SIGINT` cancellation and render output."""
    eff_mode = target_mode
    eff_query = query
    if eff_mode == "default":
        eff_mode, eff_query = parse_effort_prefix(query)

    with _brain_turn_signal_guard() as (abort_event, _on_status, _):
        investigate_kw: Dict[str, Any] = {
            "status_callback": _on_status,
            "target_device": target_device,
            "target_mode": eff_mode,
            "abort_event": abort_event,
            "return_details": True,
            "ssh_context": ssh_context,
        }
        if sp3_overlay:
            investigate_kw["sp3_overlay"] = sp3_overlay
        res = brain.investigate(eff_query, **investigate_kw)

    if isinstance(res, dict):
        _render_turn_output(res)
        return res
    print(f"{C_GREEN}{C_BOLD}neo >{C_RESET} {res}\n")
    return {"verdict": str(res), "receipts": [], "reasoning": [], "trace_id": ""}


def _handle_profile(target_device: Optional[str]) -> None:
    from core.panos.posture import get_device_profile

    out = get_device_profile(include_licenses=True, refresh=True, target_device=target_device)
    _emit_or_page(f"{C_BOLD}── DEVICE PROFILE ──{C_RESET}\n{out}\n")


_WALK_PROTO_MAP = {
    "tcp": "6",
    "udp": "17",
    "icmp": "1",
    "gre": "47",
    "esp": "50",
}


def parse_walk_args(tokens: List[str]) -> Optional[Dict[str, str]]:
    """Parse flexible network syntax (`src [->|to] dst [tcp/443 | 53/udp | udp 53 | 443 6]`)."""
    if not tokens or any(tok.strip().lower() in ("?", "-h", "--help") for tok in tokens):
        return None
    cleaned = [tok.strip() for tok in tokens if tok.strip() and tok.strip().lower() not in ("->", "to")]
    if len(cleaned) < 2:
        return None

    source, destination = cleaned[0], cleaned[1]
    port = "443"
    protocol = "6"
    bare_ints_seen = 0

    for raw_tok in cleaned[2:]:
        low_tok = raw_tok.lower()
        m_proto_port = re.fullmatch(r"(tcp|udp|icmp|gre|esp)/(\d+)", low_tok)
        if m_proto_port:
            protocol = _WALK_PROTO_MAP[m_proto_port.group(1)]
            port = m_proto_port.group(2)
            continue
        m_port_proto = re.fullmatch(r"(\d+)/(tcp|udp|icmp|gre|esp)", low_tok)
        if m_port_proto:
            port = m_port_proto.group(1)
            protocol = _WALK_PROTO_MAP[m_port_proto.group(2)]
            continue
        if low_tok in _WALK_PROTO_MAP:
            protocol = _WALK_PROTO_MAP[low_tok]
            continue
        if low_tok.isdigit():
            if bare_ints_seen == 0:
                port = low_tok
            elif bare_ints_seen == 1:
                protocol = low_tok
            bare_ints_seen += 1
            continue
        return None

    return {
        "source": source,
        "destination": destination,
        "port": port,
        "protocol": protocol,
    }


def _handle_walk(parts: List[str], target_device: Optional[str]) -> None:
    parsed = parse_walk_args(parts[1:])
    if not parsed:
        print(
            f"{C_YELLOW}Usage: walk <src_ip> [->|to] <dst_ip> [tcp/443 | 53/udp | port proto]{C_RESET}\n"
            f"{C_DIM}Examples: walk 10.0.1.5 8.8.8.8 tcp/443  |  walk 10.0.1.5 -> 8.8.8.8 53 udp{C_RESET}\n"
        )
        return
    from core.panos.ops import test_packet_walk

    out = test_packet_walk(
        source=parsed["source"],
        destination=parsed["destination"],
        port=parsed["port"],
        protocol=parsed["protocol"],
        target_device=target_device,
    )
    _emit_or_page(f"{C_BOLD}── SP3 PACKET WALK ──{C_RESET}\n{out}\n")


def _handle_macro(parts: List[str], brain, target_device: Optional[str]) -> None:
    cmds = getattr(getattr(brain, "keeper", None), "commands", {}) or {}
    macros = {
        k: v
        for k, v in cmds.items()
        if isinstance(v, dict) and (v.get("type") == "macro" or isinstance(v.get("commands"), list))
    }
    arg = parts[1].strip() if len(parts) > 1 else ""
    if not arg or arg.lower() in ("list", "?", "-h", "--help"):
        if not macros:
            print(f"{C_DIM}[macro] No macros configured in config/commands.yaml.{C_RESET}\n")
            return
        lines = [f"{C_BOLD}── AVAILABLE MACROS ({len(macros)}) ──{C_RESET}"]
        for name, details in macros.items():
            lines.append(f"  {C_CYAN}{name}{C_RESET}: {details.get('description', '')}")
        _emit_or_page("\n".join(lines) + "\n")
        return

    low_arg = arg.lower()
    match_key = next((k for k in macros if k.lower() == low_arg), None)
    if not match_key:
        prefix_matches = [k for k in macros if k.lower().startswith(low_arg)]
        if len(prefix_matches) == 1:
            match_key = prefix_matches[0]
        elif len(prefix_matches) > 1:
            print(f"{C_YELLOW}Ambiguous macro '{arg}': matches {', '.join(sorted(prefix_matches))}{C_RESET}\n")
            return
        else:
            print(f"{C_YELLOW}Unknown macro '{arg}'. Run 'macro list' to see available bundles.{C_RESET}\n")
            return

    from core.panos.ops import execute_operational_command

    blocks = [f"{C_BOLD}── MACRO: {match_key} ──{C_RESET}"]
    for cmd_str in macros[match_key].get("commands") or []:
        res = execute_operational_command(str(cmd_str), target_device=target_device)
        blocks.append(f"{C_CYAN}--- CMD: {cmd_str} ---{C_RESET}\n{res}")
    _emit_or_page("\n".join(blocks) + "\n")


def _handle_diff(target_device: Optional[str]) -> None:
    from core.panos.ops import execute_operational_command

    changes = execute_operational_command("<show><config><list><changes/></list></config></show>", target_device=target_device)
    _emit_or_page(
        f"{C_BOLD}── CANDIDATE CHANGES ──{C_RESET}\n{changes}\n\n"
        f"{C_DIM}Note: PAN-OS `show config diff` is SSH-CLI only; run it directly in the SSH pane "
        f"or compare specific safe XPaths with `get_live_config(scope='running'|'candidate')`.{C_RESET}\n"
    )


def _handle_delta(parts: List[str], target_device: Optional[str]) -> None:
    if any(tok.strip().lower() in ("?", "-h", "--help") for tok in parts[1:]):
        print(
            f"{C_YELLOW}Usage: delta [aspect=drop|all|pktproc|session] [window_sec=3.0]{C_RESET}\n"
            f"{C_DIM}Example: delta drop 5{C_RESET}\n"
        )
        return
    from core.panos.ops import get_counter_delta

    aspect = parts[1] if len(parts) > 1 else "drop"
    window_sec = 3.0
    if len(parts) > 2:
        try:
            window_sec = float(parts[2])
        except ValueError:
            print(f"{C_YELLOW}Usage: delta [aspect=drop] [window_sec=3.0]{C_RESET}\n")
            return
    out = get_counter_delta(aspect=aspect, window_sec=window_sec, target_device=target_device)
    _emit_or_page(f"{C_BOLD}── GLOBAL COUNTER DELTA ({aspect}, {window_sec}s) ──{C_RESET}\n{out}\n")


def _write_private_file(
    path: Path,
    content: str,
    *,
    interactive_overwrite: bool = False,
    mkdir_parents: bool = False,
) -> bool:
    """Write sensitive/report files with `0o600` POSIX mode (`O_NOFOLLOW`) and overwrite confirmation."""
    if interactive_overwrite and path.exists():
        if sys.stdin is not None and sys.stdin.isatty():
            try:
                ans = input(f"{C_YELLOW}Overwrite existing file '{path}'? [y/N]: {C_RESET}").strip().lower()
            except (EOFError, KeyboardInterrupt):
                return False
            if ans not in ("y", "yes"):
                print(f"{C_DIM}[cancelled]{C_RESET}\n")
                return False

    if mkdir_parents:
        path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if os.name == "posix":
        flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, 0o600)
    try:
        if os.name == "posix" and hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            fh.write(content)
    finally:
        if fd >= 0:
            os.close(fd)
    return True


def _handle_export(parts: List[str], last_result: Dict[str, Any]) -> None:
    if len(parts) > 1 and parts[1].strip().lower() in ("?", "-h", "--help"):
        print(
            f"{C_YELLOW}Usage: export [file.md]{C_RESET}\n"
            f"{C_DIM}Example: export audit.md{C_RESET}\n"
        )
        return
    verdict = str(last_result.get("verdict") or "").strip()
    if not verdict:
        print(f"{C_DIM}[export] No previous report available to export.{C_RESET}\n")
        return

    from core.safety.scrubber import scrub

    trace_id = str(last_result.get("trace_id") or "session").strip() or "session"
    out_path = Path(parts[1].strip()) if len(parts) > 1 and parts[1].strip() else Path(f"neo_report_{trace_id}.md")
    receipts = last_result.get("receipts") or []

    lines = [
        "# NEO Diagnostic Report",
        "",
        f"- **Trace ID:** `{trace_id}`",
        "",
        "## Verdict",
        "",
        scrub(verdict),
        "",
        "## Tool Receipts",
        "",
        "| # | Tool | Status | Duration (ms) |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for idx, rec in enumerate(receipts, 1):
        lines.append(
            f"| {idx} | `{rec.get('tool', 'unknown')}` | {rec.get('status', 'ok')} | {rec.get('duration_ms', 0.0)} |"
        )
    try:
        if _write_private_file(out_path, "\n".join(lines) + "\n", interactive_overwrite=True):
            print(f"{C_GREEN}[ok] Exported scrubbed report to {out_path}{C_RESET}\n")
    except OSError as exc:
        print(f"{C_RED}[error] Could not export report to {out_path}: {exc}{C_RESET}\n")


def _handle_status(brain, state_box: Dict[str, Any], target_device: Optional[str] = None) -> None:
    from core.pipeline.model_config import get_gemini_model, get_thinking_level

    meta = state_box.get("runtime_meta") or {}
    target_disp = str(meta.get("target") or target_device or "default")
    tls_unverified = bool(meta["tls_unverified"]) if "tls_unverified" in meta else (not resolve_verify_ssl())
    tls_str = f"{C_YELLOW}UNVERIFIED{C_RESET}" if tls_unverified else f"{C_GREEN}verified{C_RESET}"
    policy_mode = getattr(getattr(brain, "policy", None), "mode", "READ_ONLY")
    tool_count = len(getattr(brain, "tools", []) or [])
    model_name = get_gemini_model()
    effort = get_thinking_level("default", model_name=model_name)
    purged = meta.get("purged_count")
    purged_str = f"{purged} env key(s) purged before child spawn" if purged is not None else "sealed in memory"
    mem_len = len(brain.get_resident_memory_snapshot()) if hasattr(brain, "get_resident_memory_snapshot") else 0
    pager_str = "off" if os.getenv("NEO_PAGER", "1").strip() == "0" else "less -RFX"

    print(
        f"\n{C_BOLD}── NEO Runtime Status ──{C_RESET}\n"
        f"  Target   : {target_disp}   {C_DIM}|{C_RESET}   XML-API TLS: {tls_str}\n"
        f"  Guard    : {C_GREEN}{policy_mode}{C_RESET} (zero write/commit verbs mounted)\n"
        f"  Toolset  : {tool_count} read-only tools mounted\n"
        f"  Model    : {model_name} (thinking: {effort})\n"
        f"  Secrets  : {purged_str}\n"
        f"  Session  : {mem_len}/10 turns in memory   {C_DIM}|{C_RESET}   Pager: {pager_str}\n"
    )


def build_completion_candidates(
    text: str,
    line_buffer: str,
    macro_names: List[str],
    prefix: str = "/",
) -> List[str]:
    """Return sorted command or `macro <name>` completions for stdlib `readline`."""
    base_cmds = ["profile", "walk", "diff", "delta", "macro", "status", "raw", "why", "export", "mem", "reset", "help"]
    if prefix == "/":
        base_cmds.append("exit")

    stripped_left = (line_buffer or "").lstrip()
    low_text = (text or "").lower()

    if re.match(rf"^(?:{re.escape(prefix)})?macro\s+\S*$", stripped_left, re.IGNORECASE):
        return sorted(m for m in (macro_names or []) if m.lower().startswith(low_text))

    if " " not in stripped_left:
        if prefix and not stripped_left.startswith(prefix) and stripped_left:
            return []
        use_prefix = "" if (prefix and stripped_left.startswith(prefix) and not text.startswith(prefix)) else prefix
        candidates = [f"{use_prefix}{cmd}" for cmd in base_cmds]
        return sorted(c for c in candidates if c.lower().startswith(low_text))

    return []


def configure_readline_completion(brain, prefix: str = "/") -> None:
    """Register POSIX `readline` tab-completion for local commands and `commands.yaml` macros."""
    if os.name != "posix":
        return
    try:
        import readline
    except ImportError:
        return

    cmds = getattr(getattr(brain, "keeper", None), "commands", {}) or {}
    macro_names = sorted(
        k for k, v in cmds.items() if isinstance(v, dict) and (v.get("type") == "macro" or isinstance(v.get("commands"), list))
    )
    matches_cache: List[str] = []

    def _completer(text: str, state: int) -> Optional[str]:
        if state == 0:
            line_buf = readline.get_line_buffer()
            matches_cache[:] = build_completion_candidates(text, line_buf, macro_names, prefix=prefix)
        return matches_cache[state] if state < len(matches_cache) else None

    try:
        readline.set_completer(_completer)
        doc = getattr(readline, "__doc__", "") or ""
        if "libedit" in doc.lower():
            readline.parse_and_bind("bind ^I rl_complete")
        else:
            readline.parse_and_bind("tab: complete")
    except Exception as exc:
        logger.debug(f"[CLI] Readline completion setup skipped: {exc}")


def is_meta_command(cmd_body: str, symbiotic: bool = False) -> bool:
    """Return True only when `cmd_body` strictly matches a local inspection/audit command."""
    _ = symbiotic
    q = (cmd_body or "").strip()
    low = q.lower()
    if low in ("", "?", "help", "status", "reset", "mem", "why", "profile", "diff"):
        return True
    parts = q.split()
    head = parts[0].lower()
    if len(parts) == 2 and parts[1].lower() in ("?", "-h", "--help"):
        return head in ("help", "status", "reset", "mem", "why", "profile", "diff", "raw", "walk", "macro", "delta", "export")
    if head == "raw":
        return len(parts) == 1 or (len(parts) == 2 and parts[1].isdigit())
    if head == "walk":
        if len(parts) == 1:
            return True
        if len(parts) < 3:
            return False
        return any(
            re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?", p)
            or ":" in p
            or "=" in p
            or p.lower() in ("tcp", "udp", "icmp", "gre", "esp")
            for p in parts[1:]
        )
    if head == "delta":
        if len(parts) == 1:
            return True
        if len(parts) > 3:
            return False
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,32}", parts[1]):
            return False
        return len(parts) == 2 or bool(re.fullmatch(r"\d+(?:\.\d+)?", parts[2]))
    if head == "macro":
        if len(parts) == 1:
            return True
        return (
            len(parts) == 2
            and bool(re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", parts[1]))
            and parts[1].lower() not in ("is", "not", "for", "why", "how", "what", "are")
        )
    if head == "export":
        try:
            exp_parts = shlex.split(q, posix=(os.name != "nt"))
        except ValueError:
            exp_parts = parts
        if len(exp_parts) == 1:
            return True
        return len(exp_parts) == 2 and any(ch in exp_parts[1] for ch in (".", "/", "\\"))
    return False


def _dispatch_shared_meta_command(
    cmd_body: str,
    brain,
    state_box: Dict[str, Any],
    symbiotic: bool = False,
    target_device: Optional[str] = None,
) -> bool:
    """Dispatch local inspection meta-commands (`/cmd` in REPL, `@cmd` in SSH mode)."""
    if not is_meta_command(cmd_body, symbiotic=symbiotic):
        return False
    q = cmd_body.strip()
    low = q.lower()
    parts = q.split()
    head = parts[0].lower() if parts else ""
    last_result = state_box.get("last_result") or {}

    if low in ("", "?", "help") or (head == "help" and len(parts) == 2):
        _print_help(symbiotic=symbiotic)
        return True
    if head == "status":
        _handle_status(brain=brain, state_box=state_box, target_device=target_device)
        return True
    if head == "reset":
        brain.reset_resident_session()
        state_box["last_result"] = {}
        print(f"{C_GREEN}[ok] Resident session memory cleared.{C_RESET}\n")
        return True
    if head == "mem":
        snap = brain.get_resident_memory_snapshot()
        if not snap:
            print(f"{C_DIM}[mem] Session memory is empty (0/10 turns).{C_RESET}\n")
        else:
            print(f"{C_BOLD}── SESSION MEMORY ({len(snap)}/10) ──{C_RESET}")
            for idx, item in enumerate(snap, 1):
                tools_str = ", ".join(item.get("tools") or []) or "none"
                print(f"  {C_CYAN}#{idx:02d}{C_RESET} op   : {item.get('operator', '')[:100]}")
                print(f"      tools: {C_DIM}{tools_str}{C_RESET}")
                print(f"      neo  : {item.get('reply', '')[:140]}\n")
        return True
    if head == "why":
        r_list = last_result.get("reasoning") or []
        if not r_list:
            print(f"{C_DIM}[why] No <REASONING> trace recorded on the previous turn.{C_RESET}\n")
        else:
            why_blocks = [
                f"{C_BOLD}── REASONING (Turn {int(item.get('turn', 0)) + 1}) ──{C_RESET}\n{item.get('raw_reasoning', '').strip()}\n"
                for item in r_list
            ]
            _emit_or_page("\n".join(why_blocks))
        return True
    if head == "raw":
        receipts = last_result.get("receipts") or []
        if len(parts) < 2 or parts[1].strip().lower() in ("?", "-h", "--help") or not parts[1].isdigit():
            print(
                f"{C_YELLOW}Usage: raw <step_number> (1..{len(receipts)}){C_RESET}\n"
                f"{C_DIM}Example: raw 1{C_RESET}\n"
            )
            return True
        step_idx = int(parts[1]) - 1
        if step_idx < 0 or step_idx >= len(receipts):
            print(f"{C_YELLOW}Step #{parts[1]} out of range (1..{len(receipts)}).{C_RESET}\n")
            return True
        rec = receipts[step_idx]
        _emit_or_page(
            f"{C_BOLD}── RAW RECEIPT #{step_idx + 1}: {rec.get('tool')} "
            f"({rec.get('status')}, {rec.get('duration_ms')}ms) ──{C_RESET}\n"
            f"Args: {rec.get('args')}\n\n{rec.get('raw_output', '')}\n"
        )
        return True
    if head == "profile":
        _handle_profile(target_device=target_device)
        return True
    if head == "walk":
        _handle_walk(parts, target_device=target_device)
        return True
    if head == "macro":
        _handle_macro(q.split(maxsplit=1), brain=brain, target_device=target_device)
        return True
    if head == "diff":
        _handle_diff(target_device=target_device)
        return True
    if head == "delta":
        _handle_delta(parts, target_device=target_device)
        return True
    if head == "export":
        try:
            exp_parts = shlex.split(q, posix=(os.name != "nt"))
        except ValueError:
            exp_parts = q.split(maxsplit=1)
        _handle_export(exp_parts, last_result=last_result)
        return True

    return False
