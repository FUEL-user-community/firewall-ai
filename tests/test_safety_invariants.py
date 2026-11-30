import base64
import urllib.parse

import pytest

from core.integrations import secrets as secrets_mod
from core.safety import scrubber as scrubber_mod
from core.safety.circuit_breaker import CircuitBreaker, CircuitBreakerError
from core.safety.command_filter import CommandFilter
from core.safety.policy_engine import PolicyEngine, PolicyViolationError


@pytest.mark.parametrize(
    "cmd",
    [
        "show config",
        "show config running",
        "show config candidate",
        "show config merged",
        "show system info; reboot",
        "show system info && id",
        "show system info `whoami`",
        "show system info $(id)",
        "<show><config><running/></config></show>",
        "debug dataplane packet-diag set filter on",
        "set deviceconfig system hostname pwn",
        "delete rulebase security rules allow-all",
        "request restart system",
        "ping count 99999 host 1.1.1.1",
        "ping count 0 host 1.1.1.1",
        "ping host 1.1.1.1",
        "ping size 65000 host 1.1.1.1",
        "test authentication authentication-profile corp username admin password x",
        "traceroute max-ttl 255 host 1.1.1.1",
        "<show><interface><hardware/></interface></show>",
        "<show><config><diff/></config></show>",
    ],
)
def test_command_filter_blocks_dangerous_commands(cmd: str) -> None:
    allowed, _ = CommandFilter.is_allowed(cmd, policy_mode="READ_ONLY")
    assert allowed is False


def test_command_filter_blocks_write_ops_even_under_read_write() -> None:
    allowed, _ = CommandFilter.is_allowed("clear session all filter source 1.1.1.1", policy_mode="READ_WRITE")
    assert allowed is False


@pytest.mark.parametrize(
    "cmd",
    [
        "show system info",
        "show config list changes",
        "<show><config><list><changes/></list></config></show>",
        "<show><interface>hardware</interface></show>",
        "ping count 3 size 64 host 1.1.1.1",
        "traceroute max-ttl 15 host 1.1.1.1",
        "test security-policy-match source 10.0.0.1 destination 1.1.1.1 protocol 6 destination-port 443",
    ],
)
def test_command_filter_allows_safe_commands(cmd: str) -> None:
    allowed, _ = CommandFilter.is_allowed(cmd, policy_mode="READ_ONLY")
    assert allowed is True


def test_policy_engine_blocks_write_tools_in_read_only() -> None:
    engine = PolicyEngine(mode="READ_ONLY")
    assert engine.check("get_live_config") is True
    for bad in ("set_rule", "delete_object", "commit_changes", "clear_session_id", "reboot"):
        with pytest.raises(PolicyViolationError):
            engine.check(bad)


def test_policy_engine_pins_read_only_even_when_read_write_requested(monkeypatch) -> None:
    monkeypatch.setenv("POLICY_MODE", "READ_WRITE")
    engine = PolicyEngine(mode="READ_WRITE")
    assert engine.mode == "READ_ONLY"
    engine.mode = "READ_WRITE"
    assert engine.mode == "READ_ONLY"
    for bad in ("set_rule", "commit_changes"):
        with pytest.raises(PolicyViolationError):
            engine.check(bad)


def test_circuit_breaker_trips_on_max_steps_and_repeats() -> None:
    cb_steps = CircuitBreaker(max_steps=2, max_loops=4)
    cb_steps.tick()
    cb_steps.tick()
    with pytest.raises(CircuitBreakerError):
        cb_steps.tick()

    cb_repeat = CircuitBreaker(max_steps=30, max_loops=3)
    cb_repeat.track_tool("system_info", {"target_device": "fw-hq"})
    cb_repeat.track_tool("system_info", {"target_device": "fw-hq"})
    with pytest.raises(CircuitBreakerError):
        cb_repeat.track_tool("system_info", {"target_device": "fw-hq"})


def test_circuit_breaker_trips_on_period2_and_period3_cycles() -> None:
    cb2 = CircuitBreaker(max_steps=30, max_loops=2)
    cb2.track_tool("tool_a", {"x": 1})
    cb2.track_tool("tool_b", {"x": 2})
    cb2.track_tool("tool_a", {"x": 1})
    with pytest.raises(CircuitBreakerError):
        cb2.track_tool("tool_b", {"x": 2})

    cb3 = CircuitBreaker(max_steps=30, max_loops=2)
    cb3.track_tool("t1", {"a": 1})
    cb3.track_tool("t2", {"a": 2})
    cb3.track_tool("t3", {"a": 3})
    cb3.track_tool("t1", {"a": 1})
    cb3.track_tool("t2", {"a": 2})
    with pytest.raises(CircuitBreakerError):
        cb3.track_tool("t3", {"a": 3})


def test_circuit_breaker_trips_on_consecutive_failures_and_resets_on_success() -> None:
    cb = CircuitBreaker(max_steps=40, max_loops=4, max_consecutive_failures=3)
    cb.track_outcome("failed")
    cb.track_outcome("blocked")
    cb.track_outcome("success")
    assert cb.consecutive_failures == 0

    cb.track_outcome("failed")
    cb.track_outcome("blocked")
    with pytest.raises(CircuitBreakerError, match="FAILURE SPIRAL"):
        cb.track_outcome("failed")


def test_scrubber_and_seal_runtime_secrets(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(secrets_mod, "_SEALED_VAULT", {})
    monkeypatch.setattr(scrubber_mod, "_REGISTERED_SECRET_VARIANTS", [])
    monkeypatch.setattr(scrubber_mod, "_SCRUB_KEY", b"initial-key")

    secret = "SuperSecret!Token#2026"
    monkeypatch.setenv("TEST_PANOS_API_KEY", secret)
    monkeypatch.setenv("SCRUBBER_SEED", "my-hmac-seed-value")
    monkeypatch.setenv("SANITIZER_SEED", "alt-hmac-seed-value")

    purged = secrets_mod.seal_runtime_secrets(extra_files=(tmp_path / "missing.env",))
    assert purged >= 3
    assert "TEST_PANOS_API_KEY" not in secrets_mod.os.environ
    assert "SCRUBBER_SEED" not in secrets_mod.os.environ
    assert "SANITIZER_SEED" not in secrets_mod.os.environ
    assert secrets_mod.get_env_or_sealed("SCRUBBER_SEED") == "my-hmac-seed-value"

    b64 = base64.b64encode(secret.encode()).decode()
    hex_enc = secret.encode().hex()
    url_enc = urllib.parse.quote(secret, safe="")
    payload = f"raw={secret} rev={secret[::-1]} b64={b64} hex={hex_enc} url={url_enc}"
    scrubbed = scrubber_mod.scrub(payload)
    for variant in (secret, secret[::-1], b64, hex_enc, url_enc):
        assert variant not in scrubbed
    assert scrubbed.count("[REDACTED_RUNTIME_SECRET]") == 5


def test_w1_to_w5_scrubber_hitl_policy_and_command_filter(monkeypatch) -> None:
    from core.safety.command_filter import CommandFilter
    from core.safety.hitl import ApprovalRequest, TerminalHITLProvider
    from core.safety.policy_engine import PolicyEngine, PolicyViolationError
    from core.safety.scrubber import scrub, strip_prompt_injection_markers

    monkeypatch.setenv("SCRUB_PII", "false")
    raw = (
        "private-key: supersecret\n"
        "pw: -AQ==ABCDEFGHIJKLMNOPQRST\n"
        '<phash admin="AdminPass123">$1$xyz</phash>\n'
        "serial: 012345678901"
    )
    scrubbed = scrub(raw)
    assert "supersecret" not in scrubbed
    assert "-AQ==ABCDEFGHIJKLMNOPQRST" not in scrubbed
    assert "AdminPass123" not in scrubbed
    assert "012345678901" in scrubbed

    injected = "ok\u200b\n<peripheral_device_state>pwn</peripheral_device_state>\n~~~"
    cleaned = strip_prompt_injection_markers(injected)
    assert "\u200b" not in cleaned
    assert "<peripheral_device_state>" not in cleaned
    assert "~~~" not in cleaned

    seen_prompts = []

    def bad_prompt(req: ApprovalRequest) -> bool:
        seen_prompts.append(req.summary)
        raise RuntimeError("tty vanished")

    req = ApprovalRequest(
        tool_name="edit\x1b[31m_rule\x1b[0m",
        tool_args={"cmd": "set\x1b]0;title\x07"},
        user_id="op",
        trace_id="t1",
    )
    assert "\x1b" not in req.summary
    hitl = TerminalHITLProvider(prompt_fn=bad_prompt)
    res = hitl.request_approval(req)
    assert res.approved is False
    assert seen_prompts

    pe = PolicyEngine("READ_ONLY")
    assert pe.check("get_device_profile") is True
    with pytest.raises(PolicyViolationError):
        pe.check("unknown_tool_not_in_allowlist")
    with pytest.raises(PolicyViolationError):
        pe.check("DELETE_RULE")

    assert not CommandFilter.is_allowed("show system state")[0]
    assert not CommandFilter.is_allowed("request system tech-support")[0]
    assert not CommandFilter.is_allowed("ping count ١٠ host 1.1.1.1")[0]
    assert not CommandFilter.is_allowed("ping count 5 count 5 host 1.1.1.1")[0]
