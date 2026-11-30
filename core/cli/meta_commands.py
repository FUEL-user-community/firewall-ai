"""
CLI turn execution, receipt rendering, pager, and local inspection meta-commands.
"""

from contextlib import contextmanager
import logging
import os
from pathlib import Path
import re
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
            subprocess.run(["less", "-RFX"], input=text_out, text=True, check=False)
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
    extra = (
        f"  {C_CYAN}@ <question>{C_RESET}          Ask NEO (attaches scrubbed 8 KB SSH scrollback)\n"
        f"  {C_CYAN}<cmd> + @ <question>{C_RESET}  Run SSH command and NEO query in parallel\n"
        f"  {C_CYAN}<cmd> | @ <question>{C_RESET}  Run SSH command first, then pipe its output to NEO\n"
        if symbiotic
        else ""
    )
    print(
        f"\n{C_BOLD}NEO commands ({'SSH wrapper' if symbiotic else 'standalone'}):{C_RESET}\n"
        f"{extra}"
        f"  {C_CYAN}{pfx}profile{C_RESET}               Capture lean device profile (EoL, HA, Panorama, diffs, licenses)\n"
        f"  {C_CYAN}{pfx}walk <s> <d> [p] [pr]{C_RESET} Run local 6-stage SP3 packet walk ($0.00)\n"
        f"  {C_CYAN}{pfx}macro [name|list]{C_RESET}     Run a read-only bundle from config/commands.yaml\n"
        f"  {C_CYAN}{pfx}diff{C_RESET}                  List uncommitted candidate config changes\n"
        f"  {C_CYAN}{pfx}delta [aspect] [sec]{C_RESET}  Show read-only dp0 counter deltas over a short window\n"
        f"  {C_CYAN}{pfx}export [file.md]{C_RESET}      Save last report & receipts to scrubbed Markdown\n"
        f"  {C_CYAN}{pfx}why{C_RESET}                   Show the model's reasoning trace from the last answer\n"
        f"  {C_CYAN}{pfx}raw <N>{C_RESET}               Show the raw firewall output behind [Step N]\n"
        f"  {C_CYAN}{pfx}mem{C_RESET}                   Show rolling session memory (last 10 turns)\n"
        f"  {C_CYAN}{pfx}reset{C_RESET}                 Clear rolling session memory\n"
        f"  {C_CYAN}{pfx}help{C_RESET}                  Show this help message\n"
        f"  {C_DIM}Effort modifiers:{C_RESET} {C_CYAN}{pfx}deep <question>{C_RESET} (xhigh)  {C_DIM}|{C_RESET}  {C_CYAN}{pfx}quick <question>{C_RESET} (low)\n"
    )


@contextmanager
def _brain_turn_signal_guard(silent_flag: Optional[List[bool]] = None):
    """Bind `SIGINT` to `abort_event.set()` and render live spinner status on interactive terminals."""
    abort_event = threading.Event()
    latest_status = [""]
    prev_sigint = signal.getsignal(signal.SIGINT)

    def _on_sigint(_sig, _frame):
        abort_event.set()
        if not silent_flag or not silent_flag[0]:
            sys.stdout.write(f"\r\033[K{C_YELLOW}[aborting turn...]{C_RESET}\n")
            sys.stdout.flush()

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
    """Parse optional leading `deep <query>` / `quick <query>` effort modifier."""
    raw = (query or "").strip()
    m = re.match(r"^(deep|quick)\s+(.+)$", raw, flags=re.IGNORECASE | re.DOTALL)
    if m:
        return m.group(1).lower(), m.group(2).strip()
    return "default", raw


def _execute_brain_turn(
    brain,
    query: str,
    target_device: Optional[str],
    ssh_context: str = "",
    target_mode: str = "default",
) -> Dict[str, Any]:
    """Run one `CoreBrain.investigate()` turn with `SIGINT` cancellation and render output."""
    eff_mode = target_mode
    eff_query = query
    if eff_mode == "default":
        eff_mode, eff_query = parse_effort_prefix(query)

    with _brain_turn_signal_guard() as (abort_event, _on_status, _):
        res = brain.investigate(
            eff_query,
            status_callback=_on_status,
            target_device=target_device,
            target_mode=eff_mode,
            abort_event=abort_event,
            return_details=True,
            ssh_context=ssh_context,
        )

    if isinstance(res, dict):
        _render_turn_output(res)
        return res
    print(f"{C_GREEN}{C_BOLD}neo >{C_RESET} {res}\n")
    return {"verdict": str(res), "receipts": [], "reasoning": [], "trace_id": ""}


def _handle_profile(target_device: Optional[str]) -> None:
    from core.panos.posture import get_device_profile

    out = get_device_profile(include_licenses=True, refresh=True, target_device=target_device)
    _emit_or_page(f"{C_BOLD}── DEVICE PROFILE ──{C_RESET}\n{out}\n")


def _handle_walk(parts: List[str], target_device: Optional[str]) -> None:
    if len(parts) < 3:
        print(f"{C_YELLOW}Usage: walk <src_ip> <dst_ip> [port=443] [protocol=6]{C_RESET}\n")
        return
    from core.panos.ops import test_packet_walk

    port = parts[3] if len(parts) > 3 else "443"
    proto = parts[4] if len(parts) > 4 else "6"
    out = test_packet_walk(
        source=parts[1],
        destination=parts[2],
        port=port,
        protocol=proto,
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
    if not arg or arg.lower() == "list":
        if not macros:
            print(f"{C_DIM}[macro] No macros configured in config/commands.yaml.{C_RESET}\n")
            return
        lines = [f"{C_BOLD}── AVAILABLE MACROS ({len(macros)}) ──{C_RESET}"]
        for name, details in macros.items():
            lines.append(f"  {C_CYAN}{name}{C_RESET}: {details.get('description', '')}")
        _emit_or_page("\n".join(lines) + "\n")
        return

    match_key = next((k for k in macros if k.lower() == arg.lower()), None)
    if not match_key:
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


def _handle_export(parts: List[str], last_result: Dict[str, Any]) -> None:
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
        out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"{C_GREEN}[ok] Exported scrubbed report to {out_path}{C_RESET}\n")
    except OSError as exc:
        print(f"{C_RED}[error] Could not export report to {out_path}: {exc}{C_RESET}\n")


def _dispatch_shared_meta_command(
    cmd_body: str,
    brain,
    state_box: Dict[str, Any],
    symbiotic: bool = False,
    target_device: Optional[str] = None,
) -> bool:
    """Dispatch local inspection meta-commands (`/cmd` in REPL, `@cmd` in SSH mode)."""
    q = cmd_body.strip()
    low = q.lower()
    parts = q.split()
    head = parts[0].lower() if parts else ""
    last_result = state_box.get("last_result") or {}

    if low == "help":
        _print_help(symbiotic=symbiotic)
        return True
    if low == "reset":
        brain.reset_resident_session()
        state_box["last_result"] = {}
        print(f"{C_GREEN}[ok] Resident session memory cleared.{C_RESET}\n")
        return True
    if low == "mem":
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
    if low == "why":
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
        if len(parts) < 2 or not parts[1].isdigit():
            print(f"{C_YELLOW}Usage: raw <step_number> (1..{len(receipts)}){C_RESET}\n")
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
        _handle_export(q.split(maxsplit=1), last_result=last_result)
        return True

    return False
