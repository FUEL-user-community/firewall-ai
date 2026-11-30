from types import SimpleNamespace

from core.cli import meta_commands, pty_ops
from core.cli.parsers import (
    _extract_compact_self_trap,
    build_hardened_ssh_argv,
    detect_panos_prompt_mode,
    detect_ssh_pager_truncation,
    extract_echoed_command_after_prompt,
    extract_panos_test_match_tuple,
    parse_dual_plane_split,
    sanitize_ssh_capture,
)


def test_detect_panos_prompt_mode_multi_vsys_and_ha() -> None:
    assert detect_panos_prompt_mode("admin@PA-VM> ") == "op"
    assert detect_panos_prompt_mode("admin@PA-VM(active)> ") == "op"
    assert detect_panos_prompt_mode("admin@PA-VM(active)(vsys1)> ") == "op"
    assert detect_panos_prompt_mode("admin@PA-VM(passive)(vsys2)# ") == "config"
    assert detect_panos_prompt_mode("--more--") is None
    assert detect_panos_prompt_mode("Password: ") is None


def test_extract_panos_test_match_tuple() -> None:
    tup = extract_panos_test_match_tuple(
        'run test security-policy-match source 10.1.1.5 destination "203.0.113.10" destination-port 8443 protocol 6 application ssl'
    )
    assert tup == {
        "source": "10.1.1.5",
        "destination": "203.0.113.10",
        "port": "8443",
        "protocol": "6",
        "application": "ssl",
    }
    assert extract_panos_test_match_tuple("show system info") is None


def test_sanitize_ssh_capture_handles_keys_and_truncated_pems() -> None:
    fake_panos_key = "LUFRPT" + "14MW5xOEo1R09KVlBZNnpnemh0"
    fake_gemini_key = "AIza" + ("B1c2D3e4F5" * 3) + "AbCdE"
    b64_line = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"

    capture = "\n".join(
        [
            "Authentication failed: invalid password",
            f"api_key={fake_panos_key}",
            f"token={fake_gemini_key}",
            b64_line,
            b64_line,
            "abcd==",
            "-----END RSA PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----",
            b64_line,
            "admin@PA-VM(active)(vsys1)> show system info",
        ]
    )
    sanitized = sanitize_ssh_capture(capture)
    assert "Authentication failed: invalid password" in sanitized
    assert fake_panos_key not in sanitized
    assert fake_gemini_key not in sanitized
    assert b64_line not in sanitized
    assert "abcd==" not in sanitized
    assert "admin@PA-VM(active)(vsys1)> show system info" in sanitized


def test_build_hardened_ssh_argv_and_dual_plane_split() -> None:
    argv = build_hardened_ssh_argv("admin@10.0.0.1", ssh_port=2222)
    assert "ServerAliveInterval=30" in argv
    assert "ForwardAgent=no" in argv
    assert "PermitLocalCommand=no" in argv
    assert "-p" in argv and "2222" in argv

    split_i = parse_dual_plane_split("show session all | ", b"@why dropped?\n")
    assert split_i is not None and split_i["kind"] == "interactive" and split_i["op"] == "|"

    split_p = parse_dual_plane_split("", b"show arp all + @check macs\n")
    assert split_p is not None and split_p["kind"] == "pasted" and split_p["op"] == "+"


def test_meta_commands_walk_macro_diff_delta_export(monkeypatch, tmp_path) -> None:
    emitted = []
    monkeypatch.setattr(meta_commands, "_emit_or_page", lambda txt: emitted.append(txt))

    import core.panos.ops as ops_mod

    monkeypatch.setattr(ops_mod, "test_packet_walk", lambda **kw: f"walk:{kw['source']}->{kw['destination']}")
    monkeypatch.setattr(ops_mod, "execute_operational_command", lambda cmd, target_device=None: f"op:{cmd}")
    monkeypatch.setattr(ops_mod, "get_counter_delta", lambda **kw: f"delta:{kw['aspect']}:{kw['window_sec']}")

    fake_brain = SimpleNamespace(
        keeper=SimpleNamespace(commands={"hw": {"type": "macro", "description": "Hardware", "commands": ["show system info"]}}),
        reset_resident_session=lambda: None,
        get_resident_memory_snapshot=lambda: [],
    )
    report_path = tmp_path / "out.md"
    state_box = {
        "last_result": {
            "trace_id": "abc123",
            "verdict": "All good",
            "receipts": [{"tool": "system_info", "status": "success", "duration_ms": 12.0}],
        }
    }

    assert meta_commands._dispatch_shared_meta_command("walk 10.0.0.1 1.1.1.1 443 6", fake_brain, state_box, target_device="fw1")
    assert meta_commands._dispatch_shared_meta_command("macro hw", fake_brain, state_box, target_device="fw1")
    assert meta_commands._dispatch_shared_meta_command("diff", fake_brain, state_box, target_device="fw1")
    assert meta_commands._dispatch_shared_meta_command("delta drop 2.0", fake_brain, state_box, target_device="fw1")
    assert meta_commands._dispatch_shared_meta_command(f"export {report_path}", fake_brain, state_box)
    assert meta_commands._dispatch_shared_meta_command(f"export {tmp_path / 'no_such_dir' / 'out.md'}", fake_brain, state_box)

    joined = "\n".join(emitted)
    assert "walk:10.0.0.1->1.1.1.1" in joined
    assert "op:show system info" in joined
    assert "op:<show><config><list><changes/></list></config></show>" in joined
    assert "<diff/>" not in joined
    assert "delta:drop:2.0" in joined
    assert report_path.is_file() and "All good" in report_path.read_text(encoding="utf-8")


def test_drain_pty_loop_handles_chunk_split_more(monkeypatch) -> None:
    chunks = iter(
        [
            b"line 1\n--mo",
            b"re-- ",
            b"line 2\nadmin@PA-VM(active)(vsys1)> ",
        ]
    )
    writes = []

    monkeypatch.setattr(pty_ops.select, "select", lambda r, *_a: (r, [], []))
    monkeypatch.setattr(pty_ops.os, "read", lambda _fd, _n: next(chunks, b""))
    monkeypatch.setattr(pty_ops, "_safe_pty_write", lambda _fd, payload: writes.append(payload) or True)

    out, settled = pty_ops._drain_pty_loop(
        master_fd=99,
        max_wait=2.0,
        stop_fn=lambda tail: detect_panos_prompt_mode(tail) is not None,
        echo_stdout=False,
        more_reply_fn=lambda _pages: b" ",
    )
    assert settled is True
    assert writes == [b" "]
    assert "--more--" not in out.lower()
    assert "line 1" in out and "line 2" in out


def test_extract_compact_self_trap_supports_native_thoughts() -> None:
    assert _extract_compact_self_trap([{"raw_reasoning": "**Check routing**\nNext look at NAT"}]) == "thought   : Check routing"
    assert _extract_compact_self_trap([{"raw_reasoning": "SELF_TRAP: Watch DNAT"}]) == "self_trap : Watch DNAT"
    assert _extract_compact_self_trap([]) == ""


def test_run_models_list_prints_available_models_without_leaking_key(monkeypatch, tmp_path, capsys) -> None:
    import google.genai as genai_sdk
    import neo_cli

    fake_secret = "AIzaTestSecretKeyDoNotPrint1234567890"
    env_file = tmp_path / ".env"
    env_file.write_text(f"GEMINI_API_KEY={fake_secret}\nGEMINI_MODEL=gemini-2.5-pro\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GEMINI_API_KEY", fake_secret)
    monkeypatch.setenv("GEMINI_MODEL", "gemini-2.5-pro")

    class _FakeModels:
        def list(self):
            return [
                SimpleNamespace(name="models/gemini-2.5-pro", supported_actions=["generateContent"]),
                SimpleNamespace(name="models/gemini-3.6-flash", supported_actions=["generateContent"]),
                SimpleNamespace(name="models/embedding-001", supported_actions=["embedContent"]),
            ]

    monkeypatch.setattr(genai_sdk, "Client", lambda api_key: SimpleNamespace(models=_FakeModels()))

    rc = neo_cli._run_models_list()
    out = capsys.readouterr().out
    assert rc == 0
    assert "gemini-2.5-pro" in out
    assert "gemini-3.6-flash" in out
    assert "embedding-001" not in out
    assert fake_secret not in out


def test_parse_effort_prefix() -> None:
    from core.cli.meta_commands import parse_effort_prefix

    assert parse_effort_prefix("deep check health") == ("deep", "check health")
    assert parse_effort_prefix("QUICK show arp") == ("quick", "show arp")
    assert parse_effort_prefix("check health against rules") == ("default", "check health against rules")
    assert parse_effort_prefix("deep") == ("default", "deep")


def test_post_less_pager_prompt_and_capture_hygiene() -> None:
    post_less_tail = "lines 1-33\r\x1b[K\x1b[?1049l\x1b[24;1H\x1b>\x1b(Badmin@firewall-a> "
    assert detect_panos_prompt_mode(post_less_tail) == "op"
    assert extract_echoed_command_after_prompt(post_less_tail) == ("op", "")
    assert detect_panos_prompt_mode("lines 1-33") is None
    assert detect_panos_prompt_mode("Output showed lines 1-33 earlier\nadmin@firewall-a> ") == "op"

    assert detect_ssh_pager_truncation("av-version: 5488\nlines 1-33\radmin@firewall-a> ") is True
    assert detect_ssh_pager_truncation("av-version: 5488\nlines 1-33 (END)\radmin@firewall-a> ") is False

    cleaned = sanitize_ssh_capture("show\x08\x08\x08\x08\x1b>\x1b(Bav-version: 5488\nlines 1-33\nadmin@firewall-a> ")
    assert "av-version: 5488" in cleaned
    assert "\x1b>" not in cleaned
    assert "(B" not in cleaned
    assert "lines 1-33" not in cleaned


def test_parse_walk_args_flexible_network_syntax() -> None:
    assert meta_commands.parse_walk_args(["10.0.1.5", "8.8.8.8", "tcp/443"]) == {
        "source": "10.0.1.5",
        "destination": "8.8.8.8",
        "port": "443",
        "protocol": "6",
    }
    assert meta_commands.parse_walk_args(["10.0.1.5", "->", "8.8.8.8", "53/udp"]) == {
        "source": "10.0.1.5",
        "destination": "8.8.8.8",
        "port": "53",
        "protocol": "17",
    }
    assert meta_commands.parse_walk_args(["10.0.1.5", "to", "8.8.8.8", "udp", "53"]) == {
        "source": "10.0.1.5",
        "destination": "8.8.8.8",
        "port": "53",
        "protocol": "17",
    }
    assert meta_commands.parse_walk_args(["10.0.1.5", "8.8.8.8", "icmp"]) == {
        "source": "10.0.1.5",
        "destination": "8.8.8.8",
        "port": "443",
        "protocol": "1",
    }
    assert meta_commands.parse_walk_args(["10.0.1.5", "8.8.8.8", "443", "6"]) == {
        "source": "10.0.1.5",
        "destination": "8.8.8.8",
        "port": "443",
        "protocol": "6",
    }
    assert meta_commands.parse_walk_args(["10.0.1.5", "?"]) is None
    assert meta_commands.parse_walk_args(["?"]) is None


def test_handle_macro_unique_prefix_ambiguous_and_question(monkeypatch, capsys) -> None:
    emitted = []
    monkeypatch.setattr(meta_commands, "_emit_or_page", lambda txt: emitted.append(txt))

    import core.panos.ops as ops_mod

    monkeypatch.setattr(ops_mod, "execute_operational_command", lambda cmd, target_device=None: f"op:{cmd}")

    fake_brain = SimpleNamespace(
        keeper=SimpleNamespace(
            commands={
                "vpn_comprehensive_status": {"type": "macro", "description": "VPN", "commands": ["show vpn flow"]},
                "ha_deep_audit": {"type": "macro", "description": "HA", "commands": ["show high-availability state"]},
                "hardware_telemetry": {"type": "macro", "description": "HW", "commands": ["show system info"]},
            }
        )
    )

    meta_commands._handle_macro(["macro", "vpn"], fake_brain, target_device="fw1")
    assert any("op:show vpn flow" in item for item in emitted)

    emitted.clear()
    meta_commands._handle_macro(["macro", "h"], fake_brain, target_device="fw1")
    out = capsys.readouterr().out
    assert "Ambiguous macro 'h'" in out
    assert "ha_deep_audit" in out and "hardware_telemetry" in out

    meta_commands._handle_macro(["macro", "?"], fake_brain, target_device="fw1")
    assert any("AVAILABLE MACROS (3)" in item for item in emitted)


def test_question_mark_reflex_status_and_unknown_passthrough(capsys) -> None:
    fake_brain = SimpleNamespace(
        tools=[object(), object()],
        policy=SimpleNamespace(mode="READ_ONLY"),
        keeper=SimpleNamespace(commands={}),
        reset_resident_session=lambda: None,
        get_resident_memory_snapshot=lambda: [{"operator": "hi"}],
    )
    state_box = {
        "last_result": {"receipts": [{"tool": "system_info"}]},
        "runtime_meta": {"target": "fw-hq (192.168.1.254)", "purged_count": 3, "tls_unverified": False},
    }

    for cmd in ("?", "", "walk ?", "delta ?", "raw ?", "export ?", "status"):
        assert meta_commands._dispatch_shared_meta_command(cmd, fake_brain, state_box, symbiotic=True) is True

    out = capsys.readouterr().out
    assert "NEO Quick Reference" in out
    assert "Usage: walk" in out
    assert "Usage: delta" in out
    assert "Usage: raw" in out
    assert "Usage: export" in out
    assert "NEO Runtime Status" in out
    assert "fw-hq (192.168.1.254)" in out

    # Typo-to-LLM must remain allowed (no local typo blocker).
    assert meta_commands._dispatch_shared_meta_command("profiel", fake_brain, state_box, symbiotic=True) is False


def test_execute_dual_plane_turn_empty_pipe_vs_concurrent(monkeypatch) -> None:
    import neo_cli

    captured_turns = []
    monkeypatch.setattr(neo_cli, "drain_pty_ssh_command", lambda _fd, echo_stdout=True: "uptime: 1d")
    monkeypatch.setattr(neo_cli, "_maybe_sp3_overlay", lambda _cmd, _dev: "")
    monkeypatch.setattr(
        neo_cli,
        "_execute_brain_turn",
        lambda _brain, query, target_device=None, ssh_context="": captured_turns.append((query, ssh_context))
        or {"verdict": "ok", "receipts": [], "reasoning": [], "trace_id": "t1"},
    )

    state_box = {"last_result": {}}
    neo_cli.execute_dual_plane_turn(
        ssh_cmd="show system info",
        op_char="|",
        neo_raw_cmd="",
        master_fd=1,
        brain=SimpleNamespace(),
        state_box=state_box,
        target_device="fw1",
        ssh_ring_snapshot="",
    )
    assert len(captured_turns) == 1
    assert captured_turns[0][0] == neo_cli.DEFAULT_PIPE_ANALYSIS_QUERY
    assert "uptime: 1d" in captured_turns[0][1]

    captured_turns.clear()
    neo_cli.execute_dual_plane_turn(
        ssh_cmd="show system info",
        op_char="+",
        neo_raw_cmd="",
        master_fd=1,
        brain=SimpleNamespace(),
        state_box=state_box,
        target_device="fw1",
        ssh_ring_snapshot="",
    )
    assert captured_turns == []


def test_build_completion_candidates_repl_ssh_and_macros() -> None:
    macros = ["vpn_comprehensive_status", "ha_deep_audit", "hardware_telemetry"]
    assert meta_commands.build_completion_candidates("/pr", "/pr", macros, prefix="/") == ["/profile"]
    assert meta_commands.build_completion_candidates("ha", "/macro ha", macros, prefix="/") == [
        "ha_deep_audit",
        "hardware_telemetry",
    ]
    assert meta_commands.build_completion_candidates("st", "st", macros, prefix="") == ["status"]
    assert meta_commands.build_completion_candidates("v", "macro v", macros, prefix="") == ["vpn_comprehensive_status"]


def test_render_startup_banner_standard_quiet_and_tls(monkeypatch, capsys) -> None:
    import neo_cli

    fake_brain = SimpleNamespace(policy=SimpleNamespace(mode="READ_ONLY"))
    monkeypatch.setenv("PANOS_VERIFY_SSL", "false")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-3.1-pro-preview")
    monkeypatch.delenv("NEO_QUIET", raising=False)

    neo_cli._render_startup_banner("fw-hq (192.168.1.254)", fake_brain, symbiotic=True, quiet=False)
    std_out = capsys.readouterr().out
    assert "NEO · PAN-OS Read-Only" in std_out
    assert "TLS:UNVERIFIED" in std_out
    assert "Pipe:" in std_out

    neo_cli._render_startup_banner("fw-hq (192.168.1.254)", fake_brain, symbiotic=True, quiet=True)
    quiet_out = capsys.readouterr().out
    assert len(quiet_out.strip().splitlines()) == 1
    assert "TLS:UNVERIFIED" in quiet_out


def test_run_init_wizard_writes_env_without_printing_secrets(monkeypatch, tmp_path, capsys) -> None:
    import neo_cli

    env_path = tmp_path / ".env"
    panos_secret = "LUFRPT_TEST_SECRET_DO_NOT_ECHO"
    gemini_secret = "AIzaTestInitSecretDoNotEcho999"

    inputs = iter(["10.10.10.254", "n"])
    secrets = iter([panos_secret, gemini_secret])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(inputs))
    monkeypatch.setattr(neo_cli.getpass, "getpass", lambda _prompt="": next(secrets))

    rc = neo_cli._run_init_wizard(env_path=env_path, run_check=False)
    out = capsys.readouterr().out

    assert rc == 0
    written = env_path.read_text(encoding="utf-8")
    assert "PANOS_HOSTNAME=10.10.10.254" in written
    assert f"PANOS_API_KEY={panos_secret}" in written
    assert f"GEMINI_API_KEY={gemini_secret}" in written
    assert "PANOS_VERIFY_SSL=false" in written
    assert panos_secret not in out
    assert gemini_secret not in out


def test_w5_ssh_validation_meta_dispatch_vt100_and_pty_pager(monkeypatch, tmp_path) -> None:
    import os
    import select
    import threading
    import pytest
    from core.cli import meta_commands, parsers, pty_ops

    with pytest.raises(ValueError):
        parsers.validate_ssh_target("-oProxyCommand=evil")
    argv = parsers.build_hardened_ssh_argv("admin@10.0.0.1", ssh_port=2222)
    assert "--" in argv and argv[-1] == "admin@10.0.0.1"

    assert meta_commands.is_meta_command("export logs not working", symbiotic=True) is False
    assert meta_commands.is_meta_command("export audit.md", symbiotic=True) is True
    assert meta_commands.is_meta_command("walk me through this", symbiotic=True) is False
    assert meta_commands.is_meta_command("walk 10.0.0.1 8.8.8.8 443", symbiotic=True) is True
    assert meta_commands.is_meta_command("diff between 1 and 2", symbiotic=True) is False
    assert meta_commands.is_meta_command("why is peer down", symbiotic=True) is False
    assert meta_commands.parse_effort_prefix("/deep why is BGP down") == ("deep", "why is BGP down")
    assert meta_commands.parse_effort_prefix("/quick check interfaces") == ("quick", "check interfaces")

    # Anchored prompt detection ignores <user@host> in MOTD output lines.
    assert parsers.detect_panos_prompt_mode("Welcome admin@fw>\nnormal line") is None
    assert parsers.detect_panos_prompt_mode("output line\nadmin@fw> ") == "op"
    assert parsers.fold_vt100_line_edits("abcd\x08\x08") == "abcd"
    assert parsers.fold_vt100_line_edits("shox\x08 \x08") == "sho"

    # Single arrow CSI bypasses coalesce wait; _drain_pty_loop handles lines X-Y, (END), and abort_event.
    assert pty_ops.coalesce_pty_stdin_burst(0, b"\x1b[A") == b"\x1b[A"
    sent_writes = []
    chunks = iter([b"line1\nlines 1-24 ", b"line2\n(END) ", b"admin@fw> "])
    monkeypatch.setattr(select, "select", lambda r, _w, _x, _t=None: (r, [], []))
    monkeypatch.setattr(pty_ops.os, "read", lambda _fd, _n: next(chunks, b""))
    monkeypatch.setattr(pty_ops, "_safe_pty_write", lambda _fd, data: sent_writes.append(data) or True)
    out, settled = pty_ops._drain_pty_loop(
        99,
        max_wait=2.0,
        stop_fn=lambda tail: parsers.detect_panos_prompt_mode(tail) is not None,
        more_reply_fn=lambda _p: b" ",
    )
    assert settled is True and b" " in sent_writes and b"q" in sent_writes and "line1" in out

    ev = threading.Event()
    ev.set()
    _, ab_settled = pty_ops._drain_pty_loop(99, max_wait=2.0, stop_fn=lambda _t: False, abort_event=ev)
    assert ab_settled is False

    secret_out = tmp_path / "export.md"
    assert meta_commands._write_private_file(secret_out, "ok\n", interactive_overwrite=False) is True
    assert secret_out.read_text(encoding="utf-8") == "ok\n"

    # UI glitch regressions: spinner clamps below terminal columns & headings/tables strip raw markdown syntax.
    monkeypatch.setattr(meta_commands.shutil, "get_terminal_size", lambda _fallback=None: os.terminal_size((40, 24)))
    with meta_commands._brain_turn_signal_guard() as (_ab, on_status, latest_status):
        on_status("[THINKING] **My Approach** | " + "x" * 100)
        assert len(latest_status[0]) <= 34
        assert "**" not in latest_status[0]

    rendered = parsers.render_markdown_ansi(
        "### Packet Walk (`fw-hq` / `lab-vr`) `[Step 4]`\n\n"
        "| Stage | Result |\n"
        "| :--- | :--- |\n"
        "| 1. Ingress | `ethernet1/2` |"
    )
    assert "`" not in rendered
    assert ":---" not in rendered
    assert "Packet Walk (fw-hq / lab-vr) [Step 4]" in parsers.strip_ansi(rendered)
    assert "1. Ingress" in parsers.strip_ansi(rendered)

    # Receipt inline telemetry, inspect <N|all>, and trace toggle/non-hijack regressions.
    assert meta_commands._summarize_receipt_meta("--- CMD: show a ---\nok\n--- CMD: show b ---\nok") == "(2 cmds, 45B)"
    assert meta_commands._summarize_receipt_meta("line1\nline2") == "(2 lines, 11B)"
    assert meta_commands._summarize_receipt_meta("   ") == "(empty)"

    assert meta_commands.is_meta_command("inspect 1", symbiotic=True) is True
    assert meta_commands.is_meta_command("inspect all", symbiotic=True) is True
    assert meta_commands.is_meta_command("trace on", symbiotic=True) is True
    assert meta_commands.is_meta_command("trace off", symbiotic=True) is True
    assert meta_commands.is_meta_command("inspect why bgp flapped", symbiotic=True) is False
    assert meta_commands.is_meta_command("trace 10.0.0.1 to 8.8.8.8", symbiotic=True) is False

    emitted_inspect = []
    monkeypatch.setattr(meta_commands, "_emit_or_page", lambda txt: emitted_inspect.append(txt))
    sb_trace = {
        "last_result": {
            "verdict": "ok",
            "receipts": [
                {"tool": "t1", "status": "success", "duration_ms": 10.0, "args": {}, "raw_output": "alpha\nbeta"},
                {"tool": "t2", "status": "success", "duration_ms": 20.0, "args": {}, "raw_output": "gamma"},
            ],
        },
        "runtime_meta": {},
    }
    assert meta_commands._dispatch_shared_meta_command("inspect all", object(), sb_trace, symbiotic=True) is True
    assert "STEP #1: t1" in emitted_inspect[-1] and "STEP #2: t2" in emitted_inspect[-1]
    assert meta_commands._dispatch_shared_meta_command("trace on", object(), sb_trace, symbiotic=True) is True
    assert sb_trace["runtime_meta"]["show_tools"] is True
    meta_commands._render_turn_output(sb_trace["last_result"], show_tools=True)
    assert "alpha" in emitted_inspect[-1] and "(2 lines, 10B)" in emitted_inspect[-1]

    # Receipt inline key-arg hints and single-line turn footer.
    assert (
        meta_commands._format_receipt_hint(
            "get_live_config",
            {"xpath": "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/nat", "scope": "running"},
        )
        == "[running: …/rulebase/nat]"
    )
    assert (
        meta_commands._format_receipt_hint(
            "get_live_config",
            {"xpath": "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/security", "scope": "candidate"},
        )
        == "[candidate: …/rulebase/security]"
    )
    assert (
        meta_commands._format_receipt_hint(
            "test_packet_walk",
            {"source": "192.168.1.10", "destination": "1.1.1.1", "port": 443, "target_device": "fw-hq"},
        )
        == "[@fw-hq 192.168.1.10->1.1.1.1:443]"
    )
    assert meta_commands._format_receipt_hint("get_counter_delta", {"aspect": "drop", "window_sec": 3.0}) == "[drop, 3.0s]"
    assert meta_commands._format_receipt_hint("get_device_profile", {}) == ""

    assert (
        meta_commands._format_turn_footer(
            {
                "duration_s": 3.84,
                "usage": {"input_tokens": 9200, "cached_tokens": 7800, "output_tokens": 540, "thought_tokens": 310},
            }
        )
        == "3.8s · 9.2k in (7.8k cached) / 540 out (+310 thought)"
    )
    assert (
        meta_commands._format_turn_footer(
            {"duration_s": 1.2, "usage": {"input_tokens": 500, "cached_tokens": 0, "output_tokens": 120, "thought_tokens": 0}}
        )
        == "1.2s · 500 in / 120 out"
    )
    assert meta_commands._format_turn_footer({"duration_s": 0.9, "usage": {"input_tokens": 0, "output_tokens": 0}}) == "0.9s"
    assert meta_commands._format_turn_footer({}) == ""

    meta_commands._render_turn_output(
        {
            "verdict": "NAT vs Security verified.",
            "receipts": [
                {
                    "tool": "get_live_config",
                    "status": "success",
                    "duration_ms": 120.5,
                    "args": {"xpath": "/config/devices/vsys/rulebase/nat", "scope": "running"},
                    "raw_output": "rule1\n",
                },
                {
                    "tool": "test_packet_walk",
                    "status": "success",
                    "duration_ms": 450.0,
                    "args": {"source": "10.0.0.1", "destination": "8.8.8.8", "port": "443"},
                    "raw_output": "allow\n",
                },
            ],
            "duration_s": 2.4,
            "usage": {"input_tokens": 2500, "cached_tokens": 1500, "output_tokens": 300, "thought_tokens": 0},
        }
    )
    rendered_plain = parsers.strip_ansi(emitted_inspect[-1])
    assert "[running: …/rulebase/nat]" in rendered_plain
    assert "[10.0.0.1->8.8.8.8:443]" in rendered_plain
    assert "2.4s · 2.5k in (1.5k cached) / 300 out" in rendered_plain

    # Streamed receipts skip duplicate rows while preserving verdict + footer, and read_coalesced_input supports prefill.
    import neo_cli

    meta_commands._render_turn_output(
        {
            "verdict": "Final streamed verdict.",
            "receipts": [{"tool": "get_device_profile", "status": "success", "duration_ms": 50.0, "args": {}, "raw_output": "ok\n"}],
            "duration_s": 1.5,
            "usage": {"input_tokens": 400, "cached_tokens": 0, "output_tokens": 80, "thought_tokens": 0},
        },
        receipts_streamed=True,
    )
    streamed_plain = parsers.strip_ansi(emitted_inspect[-1])
    assert "get_device_profile" not in streamed_plain
    assert "Final streamed verdict." in streamed_plain
    assert "1.5s · 400 in / 80 out" in streamed_plain

    with meta_commands._brain_turn_signal_guard() as (_ab2, on_status2, _latest2):
        assert callable(getattr(on_status2, "emit_line", None))
        on_status2.emit_line("├─ #1 dummy ...... 5.0ms  ok")

    captured_prompts = []
    monkeypatch.setattr("builtins.input", lambda p="": captured_prompts.append(p) or "rest")
    monkeypatch.setattr(neo_cli.sys.stdin, "isatty", lambda: False)
    assert neo_cli.read_coalesced_input("prompt> ", prefill="deep ") == "deep rest"
    assert captured_prompts == ["prompt> "]

    tbl_center = parsers.render_markdown_ansi(
        "| # | Rule |\n"
        "| :-: | :--- |\n"
        "| 1 | `allow-web` |"
    )
    assert ":-:" not in tbl_center and "allow-web" in parsers.strip_ansi(tbl_center)
    assert (
        meta_commands._format_receipt_hint(
            "get_live_config",
            {"xpath": "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/profiles", "scope": "running"},
        )
        == "[running: …/vsys1/profiles]"
    )
    assert (
        meta_commands._format_receipt_hint("get_device_profile", {"include_licenses": True})
        == "[include_licenses=True]"
    )

    sig_rendered = parsers.render_markdown_ansi(
        "[CRIT] config ≠ dataplane ⚠ caveat\n"
        "[WARN] check this\n"
        "[INFO] minor note\n"
        "Literal `[CRIT]` stays pure cyan"
    )
    assert f"{parsers.C_BOLD}{parsers.C_RED}[CRIT]{parsers.C_RESET}" in sig_rendered
    assert f"{parsers.C_YELLOW}[WARN]{parsers.C_RESET}" in sig_rendered
    assert f"{parsers.C_DIM}[INFO]{parsers.C_RESET}" in sig_rendered
    assert f"{parsers.C_YELLOW}⚠{parsers.C_RESET}" in sig_rendered
    assert f"{parsers.C_RED}≠{parsers.C_RESET}" in sig_rendered
    assert f"{parsers.C_CYAN}[CRIT]{parsers.C_RESET}" in sig_rendered

    bold_code = parsers.render_markdown_ansi("- **`vWire danger` (e1/4↔e1/5)**\n*Zero-rate drops:*\ntest * a * b")
    assert "**" not in bold_code
    assert "*Zero-rate" not in bold_code
    assert f"{parsers.C_DIM}Zero-rate drops:{parsers.C_RESET}" in bold_code
    assert "test * a * b" in parsers.strip_ansi(bold_code)
