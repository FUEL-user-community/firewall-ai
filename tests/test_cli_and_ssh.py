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
