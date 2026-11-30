"""
Stateless PAN-OS CLI, VT100, Markdown-to-ANSI, and SSH Capture Parsers.
"""

import re
from typing import Any, Dict, List, Optional, Tuple

# Keep stdout on the primary screen buffer so terminal mouse copy-paste stays intact.
C_RESET = "\033[0m"
C_DIM = "\033[2m"
C_BOLD = "\033[1m"
C_GREEN = "\033[32m"
C_CYAN = "\033[36m"
C_YELLOW = "\033[33m"
C_RED = "\033[31m"

_SSH_SECRET_LINE_RE = re.compile(
    r"(?:(?:phash|pre-shared-key|private-key|passphrase|bind-password|password|secret)\s*[:=]\s*\S+"
    r"|<(?P<t>phash|password|pre-shared-key|secret|passphrase|private-key|bind-password)>"
    r"|\b(?:set|password)\s+\S*\s*password\b"
    r"|\bLUFRPT[A-Za-z0-9+/=]{16,}"
    r"|\bAIza[0-9A-Za-z_\-]{35}\b"
    r"|-----BEGIN [A-Z0-9_ -]*PRIVATE KEY-----"
    r"|-----END [A-Z0-9_ -]*PRIVATE KEY-----)",
    re.IGNORECASE,
)
_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9_ -]*PRIVATE KEY-----", re.IGNORECASE)
_PEM_END_RE = re.compile(r"-----END [A-Z0-9_ -]*PRIVATE KEY-----", re.IGNORECASE)
_B64_KEY_LINE_RE = re.compile(r"^[A-Za-z0-9+/=]{20,}$")
_B64_SHORT_TAIL_RE = re.compile(r"^[A-Za-z0-9+/]{4,}={0,2}$")
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()/*+][A-Za-z0-9]|\x1b[>=78DEHM]"
)
_VT100_TOKEN_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[([0-9;?]*)([a-zA-Z])|\x1b[()/*+][A-Za-z0-9]|\x1b[>=78DEHM]"
)
_PAGER_ACTIVE_LINE_RE = re.compile(r"^(?:--more--|lines\s+\d+-\d+(?:/\d+)?)$", re.IGNORECASE)
_PAGER_FOOTER_LINE_RE = re.compile(r"^(?:--more--|lines\s+\d+-\d+(?:/\d+)?(?:\s+\(end\))?)$", re.IGNORECASE)

_PANOS_PROMPT_PREFIX_RE = r"(?:[A-Za-z0-9_.+-]+\\)?[A-Za-z0-9_.+-]+@[A-Za-z0-9_.-]+(?:\([^)]+\))*"
_PANOS_PROMPT_LINE_RE = re.compile(rf"^\s*{_PANOS_PROMPT_PREFIX_RE}([>#])(.*)$")
_PANOS_PROMPT_TAIL_RE = re.compile(rf"^\s*{_PANOS_PROMPT_PREFIX_RE}([>#])\s*$")


def strip_ansi(text: str) -> str:
    """Strip ANSI CSI/OSC escape sequences from terminal output."""
    return _ANSI_ESCAPE_RE.sub("", text or "")


def fold_vt100_line_edits(raw_text: str) -> str:
    """Replay VT100 backspaces, carriage returns, and line erases so `tail_buf` matches visible text."""
    if not raw_text:
        return ""
    normalized = raw_text.replace("\r\n", "\n")
    folded_lines: List[str] = []
    for raw_line in normalized.split("\n"):
        buf: List[str] = []
        pos = 0
        idx = 0
        n_len = len(raw_line)
        while idx < n_len:
            ch = raw_line[idx]
            if ch == "\x1b":
                m = _VT100_TOKEN_RE.match(raw_line, idx)
                if m:
                    params, code = m.group(1) or "", m.group(2) or ""
                    if code == "K":
                        if params == "2":
                            buf.clear()
                            pos = 0
                        elif params in ("", "0"):
                            del buf[pos:]
                    elif code in ("H", "f") or (code == "l" and "1049" in params):
                        buf.clear()
                        pos = 0
                    elif code == "D":
                        step = int(params) if params and params.isdigit() else 1
                        pos = max(0, pos - step)
                    elif code == "C":
                        step = int(params) if params and params.isdigit() else 1
                        pos = min(len(buf), pos + step)
                    elif code == "P":
                        cnt = int(params) if params and params.isdigit() else 1
                        del buf[pos : pos + cnt]
                    idx = m.end()
                    continue
                idx += 1
                continue
            if ch == "\r":
                pos = 0
            elif ch == "\x08":
                pos = max(0, pos - 1)
            elif ch == "\x7f":
                if pos > 0:
                    pos -= 1
                    del buf[pos : pos + 1]
            elif ch >= " " or ch == "\t":
                if pos < len(buf):
                    buf[pos] = ch
                else:
                    buf.append(ch)
                pos += 1
            idx += 1
        while len(buf) > pos and buf[-1] == " ":
            buf.pop()
        folded_lines.append("".join(buf))
    return "\n".join(folded_lines)


def _redact_pem_lines(lines: List[str]) -> List[str]:
    """Redact complete and truncated PEM private-key blocks before line-by-line scrubbing."""
    out = list(lines)
    n = len(out)
    i = 0
    while i < n:
        if _PEM_BEGIN_RE.search(out[i]):
            out[i] = "[REDACTED_PRIVATE_KEY]"
            j = i + 1
            while j < n:
                s = out[j].strip()
                if _PEM_END_RE.search(out[j]):
                    out[j] = "[REDACTED_PRIVATE_KEY]"
                    j += 1
                    break
                if _B64_KEY_LINE_RE.match(s) or (
                    _B64_SHORT_TAIL_RE.match(s) and j + 1 < n and _PEM_END_RE.search(out[j + 1])
                ):
                    out[j] = "[REDACTED_PRIVATE_KEY]"
                    j += 1
                    continue
                break
            i = j
            continue

        if _PEM_END_RE.search(out[i]):
            out[i] = "[REDACTED_PRIVATE_KEY]"
            j = i - 1
            while j >= 0:
                s = out[j].strip()
                if out[j] == "[REDACTED_PRIVATE_KEY]":
                    break
                if _B64_KEY_LINE_RE.match(s) or (j == i - 1 and _B64_SHORT_TAIL_RE.match(s)):
                    out[j] = "[REDACTED_PRIVATE_KEY]"
                    j -= 1
                    continue
                break
        i += 1
    return out


def detect_ssh_pager_truncation(raw_pane_text: str) -> bool:
    """Return True when the tail of raw PTY capture contains an un-finished PAN-OS pager footer."""
    if not raw_pane_text:
        return False
    clean = strip_ansi(raw_pane_text).replace("\r", "\n")
    non_empty = [ln.strip() for ln in clean.splitlines() if ln.strip()]
    return any(_PAGER_ACTIVE_LINE_RE.match(ln) for ln in non_empty[-6:])


def sanitize_ssh_capture(raw_pane_text: str) -> str:
    """Drop credential-bearing lines, pager footers, and scrub secrets + injection tokens from SSH scrollback."""
    from core.safety.scrubber import scrub, strip_prompt_injection_markers

    if not raw_pane_text:
        return ""
    raw_lines = strip_ansi(fold_vt100_line_edits(raw_pane_text)).replace("\r", "").splitlines()
    raw_lines = [line for line in raw_lines if not _PAGER_FOOTER_LINE_RE.match(line.strip())]
    pem_scrubbed = _redact_pem_lines(raw_lines)
    # Run multi-line scrub() BEFORE line-level drop so <private-key>/<phash> XML bodies are redacted intact.
    pre_scrubbed = scrub("\n".join(pem_scrubbed))
    kept = [
        line
        if line == "[REDACTED_PRIVATE_KEY]"
        else ("[REDACTED_CREDENTIAL_LINE]" if _SSH_SECRET_LINE_RE.search(line) else line)
        for line in pre_scrubbed.splitlines()
    ]
    return strip_prompt_injection_markers("\n".join(kept)).strip()


def detect_panos_prompt_mode(pane_tail: str) -> Optional[str]:
    """Return `'config'` at `user@host#`, `'op'` at `user@host>`, or None."""
    clean = strip_ansi(fold_vt100_line_edits(pane_tail))
    non_empty = [ln.rstrip() for ln in clean.splitlines() if ln.strip()]
    if not non_empty:
        return None
    last = non_empty[-1]
    low = last.lower()
    if "--more--" in low or "password:" in low or _PAGER_ACTIVE_LINE_RE.match(low.strip()):
        return None
    m_tail = _PANOS_PROMPT_TAIL_RE.search(last)
    if not m_tail:
        return None
    return "config" if m_tail.group(1) == "#" else "op"


def extract_echoed_command_after_prompt(line_buf: str) -> Tuple[Optional[str], str]:
    """Parse active PAN-OS prompt line into `('config'|'op'|None, trimmed_command)`."""
    clean = strip_ansi(fold_vt100_line_edits(line_buf)).split("\n")[-1]
    m = _PANOS_PROMPT_LINE_RE.match(clean)
    if not m:
        return None, ""
    mode = "config" if m.group(1) == "#" else "op"
    return mode, m.group(2).strip()


def extract_raw_after_prompt(line_buf: str) -> Tuple[Optional[str], str]:
    """Like `extract_echoed_command_after_prompt`, preserving trailing whitespace after `+` or `|`."""
    clean = strip_ansi(fold_vt100_line_edits(line_buf)).split("\n")[-1]
    m = _PANOS_PROMPT_LINE_RE.match(clean)
    if not m:
        return None, ""
    mode = "config" if m.group(1) == "#" else "op"
    after = m.group(2)
    if after.startswith(" "):
        after = after[1:]
    return mode, after


def normalize_dual_neo_query(raw_query: str) -> str:
    """Strip optional `@question` or `@ask` prefix from inline dual-plane queries."""
    q = (raw_query or "").strip()
    return re.sub(r"^(?:question|ask)\s+", "", q, flags=re.IGNORECASE).strip()


def parse_dual_plane_split(raw_after_prompt: str, in_bytes: bytes) -> Optional[Dict[str, Any]]:
    """Detect `<ssh_cmd> + @ <query>` (concurrent) or `<ssh_cmd> | @ <query>` (piped)."""
    if not in_bytes:
        return None

    if in_bytes.startswith(b"@") and raw_after_prompt.strip():
        if raw_after_prompt.count('"') % 2 == 0 and raw_after_prompt.count("'") % 2 == 0:
            m = re.match(r"^(.*\S)(\s+)([+|])(\s*)$", raw_after_prompt)
            if m:
                ssh_cmd, ws_pre, op_char, ws_post = m.group(1), m.group(2), m.group(3), m.group(4)
                return {
                    "kind": "interactive",
                    "ssh_cmd": ssh_cmd,
                    "op": op_char,
                    "erase_count": len(ws_pre) + 1 + len(ws_post),
                    "prefill": in_bytes[1:].decode("utf-8", errors="replace").strip("\r\n"),
                    "has_newline": in_bytes.endswith((b"\r", b"\n")),
                }

    if not raw_after_prompt.strip() and len(in_bytes) > 4:
        single = in_bytes.decode("utf-8", errors="replace").strip("\r\n")
        if "\n" not in single and "\r" not in single:
            m = re.match(r"^(.+?\S)\s+([+|])\s*@(.*)$", single)
            if m and m.group(1).count('"') % 2 == 0 and m.group(1).count("'") % 2 == 0:
                return {
                    "kind": "pasted",
                    "ssh_cmd": m.group(1).strip(),
                    "op": m.group(2),
                    "neo_query": normalize_dual_neo_query(m.group(3)),
                    "has_newline": in_bytes.endswith((b"\r", b"\n")),
                }

    return None


_SSH_USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")
_SSH_HOST_RE = re.compile(r"^(?:\[[0-9A-Fa-f:%._-]+\]|[A-Za-z0-9][A-Za-z0-9._:-]{0,252})$")


def validate_ssh_target(ssh_target: str) -> str:
    """Validate `[user@]host` rejecting empty parts, whitespace/control chars, multi-`@`, and leading `-`."""
    raw = (ssh_target or "").strip()
    if not raw or any(ch.isspace() or ord(ch) < 32 or ch == "\x7f" for ch in raw):
        raise ValueError("Invalid SSH target: empty or contains whitespace/control characters.")
    if raw.count("@") > 1:
        raise ValueError("Invalid SSH target: multiple '@' delimiters.")
    user, host = raw.split("@", 1) if "@" in raw else ("", raw)
    if "@" in raw and not _SSH_USER_RE.fullmatch(user):
        raise ValueError(f"Invalid SSH username: {user!r}")
    if not _SSH_HOST_RE.fullmatch(host) or host.startswith("-"):
        raise ValueError(f"Invalid SSH host: {host!r}")
    return raw


def build_hardened_ssh_argv(ssh_target: str, ssh_port: int = 22) -> List[str]:
    """Build OpenSSH argv disabling agent/port forwarding, local command execution, and option injection."""
    clean_target = validate_ssh_target(ssh_target)
    port_int = int(ssh_port or 22)
    if not (1 <= port_int <= 65535):
        raise ValueError(f"Invalid SSH port: {ssh_port!r}")
    argv = [
        "ssh",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "PermitLocalCommand=no",
        "-o",
        "ServerAliveInterval=30",
        "-o",
        "ServerAliveCountMax=3",
    ]
    if port_int != 22:
        argv.extend(["-p", str(port_int)])
    argv.extend(["--", clean_target])
    return argv


def extract_panos_test_match_tuple(cmd_text: str) -> Optional[Dict[str, str]]:
    """Extract 5-tuple fields from `test security-policy-match` or `test nat-policy-match`."""
    clean = (cmd_text or "").strip()
    if not re.match(r"^(?:run\s+)?test\s+(?:security|nat)-policy-match\b", clean, re.IGNORECASE):
        return None

    def _extract_field(key: str) -> str:
        m = re.search(rf'(?:^|\s){re.escape(key)}\s+(?:"([^"]+)"|\'([^\']+)\'|(\S+))', clean, re.IGNORECASE)
        if not m:
            return ""
        return (m.group(1) or m.group(2) or m.group(3) or "").strip()

    source = _extract_field("source")
    destination = _extract_field("destination")
    if not source or not destination:
        return None
    port = _extract_field("destination-port") or _extract_field("port") or "443"
    protocol = _extract_field("protocol") or "6"
    application = _extract_field("application")
    return {
        "source": source,
        "destination": destination,
        "port": port,
        "protocol": protocol,
        "application": application,
    }


def _extract_compact_self_trap(reasoning_list: List[Dict[str, Any]]) -> str:
    """Pull a one-line reasoning summary from native thoughts or legacy `<REASONING>` blocks."""
    for item in reasoning_list or []:
        raw = str(item.get("raw_reasoning", ""))
        m = re.search(r"SELF_TRAP\s*:\s*([^\n]+)", raw, re.IGNORECASE)
        if m and m.group(1).strip():
            return f"self_trap : {m.group(1).strip()[:120]}"
        m_init = re.search(r"INITIATIVE\s*:\s*([^\n]+)", raw, re.IGNORECASE)
        if m_init and m_init.group(1).strip():
            return f"initiative: {m_init.group(1).strip()[:120]}"
        for ln in raw.splitlines():
            cleaned = ln.strip().lstrip("#*- ").rstrip("*").strip()
            if cleaned:
                return f"thought   : {cleaned[:120]}"
    return ""


_SIGNAL_BADGE_MAP = {
    "[CRIT]": f"{C_BOLD}{C_RED}[CRIT]{C_RESET}",
    "[WARN]": f"{C_YELLOW}[WARN]{C_RESET}",
    "[INFO]": f"{C_DIM}[INFO]{C_RESET}",
    "⚠": f"{C_YELLOW}⚠{C_RESET}",
    "≠": f"{C_RED}≠{C_RESET}",
}
_SIGNAL_BADGE_RE = re.compile(r"\[CRIT\]|\[WARN\]|\[INFO\]|[⚠≠]")
_ITALIC_MD_RE = re.compile(r"(?<!\*)\*(?!\s)([^*\n]+?)(?<!\s)\*(?!\*)")


def _format_inline_md(line: str) -> str:
    # Stash inline code spans first so badges stay pure cyan and bold/italic spans can wrap code spans cleanly.
    code_spans: List[str] = []
    tmp = re.sub(r"`([^`\n]+)`", lambda m: code_spans.append(m.group(1)) or f"\x00NEO_C{len(code_spans) - 1}\x00", line)
    tmp = _SIGNAL_BADGE_RE.sub(lambda m: _SIGNAL_BADGE_MAP[m.group(0)], tmp)
    tmp = re.sub(r"\*\*([^*\n]+)\*\*", rf"{C_BOLD}\1{C_RESET}", tmp)
    tmp = _ITALIC_MD_RE.sub(rf"{C_DIM}\1{C_RESET}", tmp)
    if code_spans:
        tmp = re.sub(r"\x00NEO_C(\d+)\x00", lambda m: f"{C_CYAN}{code_spans[int(m.group(1))]}{C_RESET}", tmp)
    return tmp


def _split_md_table_row(line: str) -> Optional[List[str]]:
    s = line.strip()
    if "|" not in s:
        return None
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    cells = [c.strip() for c in s.split("|")]
    return cells if len(cells) >= 2 else None


def _render_md_table(table_lines: List[str]) -> List[str]:
    rows = [r for ln in table_lines if (r := _split_md_table_row(ln)) is not None]
    if len(rows) < 2:
        return [_format_inline_md(ln) for ln in table_lines]

    header = rows[0]
    body = rows[2:]  # skip separator row at rows[1]
    ncols = max(len(r) for r in [header, *body])
    norm_rows = [r + [""] * (ncols - len(r)) for r in [header, *body]]
    vis_widths = [max(len(_format_inline_md_plain(r[c])) for r in norm_rows) for c in range(ncols)]
    for c in range(max(0, ncols - 1)):
        vis_widths[c] = min(vis_widths[c], 34)

    rendered: List[str] = []
    for r_idx, row in enumerate(norm_rows):
        parts: List[str] = []
        for c in range(ncols):
            raw_cell = row[c]
            plain = _format_inline_md_plain(raw_cell)
            styled = f"{C_BOLD}{plain}{C_RESET}" if r_idx == 0 else _format_inline_md(raw_cell)
            if c < ncols - 1:
                pad = max(0, vis_widths[c] - len(plain))
                parts.append(f"{styled}{' ' * pad}")
            else:
                parts.append(styled)
        rendered.append("  ".join(parts).rstrip())
        if r_idx == 0:
            divider_len = min(96, sum(vis_widths[:-1]) + (len(norm_rows[0][-1]) if ncols else 0) + 2 * max(0, ncols - 1))
            rendered.append(f"{C_DIM}{'─' * max(16, divider_len)}{C_RESET}")
    return rendered


def _format_inline_md_plain(line: str) -> str:
    stripped = re.sub(r"\*\*([^*\n]+)\*\*|`([^`\n]+)`", lambda m: m.group(1) or m.group(2) or "", line)
    return _ITALIC_MD_RE.sub(r"\1", stripped)


def render_markdown_ansi(text: str) -> str:
    """Render Markdown headings, pipe tables, inline code, bold text, and fenced blocks to ANSI text."""
    if not text:
        return ""
    norm = re.sub(r"\n{3,}", "\n\n", text.replace("\r\n", "\n")).strip()
    lines = norm.split("\n")
    lines_out: List[str] = []
    in_fence = False
    i = 0
    while i < len(lines):
        raw_line = lines[i]
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            lang = stripped[3:].strip()
            if not in_fence:
                in_fence = True
                hdr = f"── {lang} ──" if lang else "──────"
                lines_out.append(f"{C_DIM}{hdr}{C_RESET}")
            else:
                in_fence = False
                lines_out.append(f"{C_DIM}──────{C_RESET}")
            i += 1
            continue
        if in_fence:
            lines_out.append(f"  {C_CYAN}{raw_line}{C_RESET}")
            i += 1
            continue

        heading_m = re.match(r"^(#{1,4})\s+(.*)$", raw_line)
        if heading_m:
            clean_hdr = _format_inline_md_plain(heading_m.group(2).strip())
            lines_out.append(f"{C_BOLD}{C_CYAN}{clean_hdr}{C_RESET}")
            i += 1
            continue

        if (
            i + 1 < len(lines)
            and _split_md_table_row(raw_line) is not None
            and re.match(
                r"^\s*\|?\s*(?::?-{2,}:?|:-:?|-:)\s*(?:\|\s*(?::?-{2,}:?|:-:?|-:)\s*)+\|?\s*$",
                lines[i + 1],
            )
        ):
            tbl = [raw_line, lines[i + 1]]
            j = i + 2
            while j < len(lines) and _split_md_table_row(lines[j]) is not None:
                tbl.append(lines[j])
                j += 1
            lines_out.extend(_render_md_table(tbl))
            i = j
            continue

        lines_out.append(_format_inline_md(raw_line))
        i += 1
    return "\n".join(lines_out)
