from types import SimpleNamespace

from pydantic import ValidationError
import pytest

from core.brain import CoreBrain, InvestigationState
from core.panos import config as panos_config
from core.panos import ops as panos_ops
from core.panos import posture as panos_posture
from core.panos.client import normalize_panos_op_cli
from core.pipeline.genai_compat import _GenaiV2CompatChat, _GenaiV2PartView
from core.pipeline.model_config import classify_mode, get_thinking_level
from core.pipeline.outcomes import classify_outcome
from core.pipeline.prompt_assembler import build_reality_prompt
from core.pipeline.synthesizer import ResponseSynthesizer, audit_grounded_response
from core.pipeline.tool_executor import ToolExecutor
from core.pipeline.tool_keeper import ToolKeeper
from core.pipeline.tool_schemas import ExecuteLogQueryArgs, GetLiveConfigArgs
from core.safety.circuit_breaker import CircuitBreaker
from core.safety.hitl import TerminalHITLProvider
from core.safety.policy_engine import PolicyEngine


class _FakeClient:
    def __init__(self, op_fn=None, get_fn=None, show_fn=None, vsys="vsys1"):
        self.op_calls = []
        self.op_timeouts = []
        self.get_calls = []
        self.show_calls = []
        self._op_fn = op_fn or (lambda _cmd: (200, "<response status='success'><result/></response>"))
        self._get_fn = get_fn or (lambda _xpath: (200, "<response status='success'><result/></response>"))
        self._show_fn = show_fn or self._get_fn
        self.vsys = vsys
        self.virtual_router = "default"

    def execute_op(self, cmd: str, timeout: int = 15):
        self.op_calls.append(cmd)
        self.op_timeouts.append(timeout)
        return self._op_fn(cmd)

    def execute_get(self, xpath: str, timeout: int = 15):
        self.get_calls.append(xpath)
        return self._get_fn(xpath)

    def execute_show(self, xpath: str, timeout: int = 15):
        self.show_calls.append(xpath)
        return self._show_fn(xpath)


class _FakePool:
    def __init__(self, client):
        self._client = client

    def get_client(self, _target_device=None):
        return self._client


def test_get_live_config_blocks_sensitive_branches() -> None:
    for bad in (
        "/config/mgt-config/users",
        "/config/devices/entry/mgt-config/users/entry[@name='admin']/phash",
        "/config/shared/certificate/entry[@name='ca']/private-key",
        "/config/devices/entry/deviceconfig/system/../../..",
        "/config/devices/entry/vsys/entry/rulebase/security/ancestor::config",
        "/config/devices/entry/vsys/entry/rulebase/security | /config",
        "relative/xpath",
    ):
        res = panos_config.get_live_config(bad)
        assert res.startswith("ERROR: Security Policy Block")


def test_get_live_config_attaches_siblings_for_predicated_xpaths(monkeypatch) -> None:
    def fake_get(xpath: str):
        if xpath.endswith("/rulebase/security"):
            return 200, "<response status='success'><result><security><rules><entry name='r1'/></rules></security></result></response>"
        if xpath.endswith("/default-security-rules"):
            return 200, "<response status='success'><result><default-security-rules><rules><entry name='interzone-default'><action>allow</action></entry></rules></default-security-rules></result></response>"
        if xpath.endswith("/deviceconfig/system"):
            return 200, "<response status='success'><result><system><ip-address>10.10.10.5</ip-address><netmask>255.255.255.0</netmask></system></result></response>"
        if xpath.endswith("/network/interface/ethernet"):
            return 200, "<response status='success'><result><ethernet><entry name='ethernet1/1'><layer3><ip><entry name='10.10.10.1/24'/></ip></layer3></entry></ethernet></result></response>"
        return 200, "<response status='success'><result/></response>"

    client = _FakeClient(get_fn=fake_get)
    monkeypatch.setattr(panos_config, "_get_pool", lambda: _FakePool(client))

    sec_out = panos_config.get_live_config("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys2']/rulebase/security")
    assert "vsys/entry[@name='vsys2']/rulebase/default-security-rules" in sec_out
    assert "interzone-default" in sec_out

    sys_out = panos_config.get_live_config("/config/devices/entry[@name='localhost.localdomain']/deviceconfig/system")
    assert "SHARES L2 SUBNET 10.10.10.0/24 WITH MGT 10.10.10.5" in sys_out


def test_packet_walk_uses_pre_nat_ip_and_post_nat_zone(monkeypatch) -> None:
    def fake_op(cmd: str):
        if "<interface>all</interface>" in cmd:
            return 200, (
                "<response status='success'><result><ifnet>"
                "<entry><name>ethernet1/1</name><zone>untrust</zone></entry>"
                "<entry><name>ethernet1/2</name><zone>trust</zone></entry>"
                "<entry><name>ethernet1/3</name><zone>dmz</zone></entry>"
                "</ifnet></result></response>"
            )
        if "<pbf-policy-match>" in cmd:
            return 200, "<response status='success'><result>No rule matched</result></response>"
        if "<fib-lookup>" in cmd and "<ip>198.51.100.5</ip>" in cmd:
            return 200, "<response status='success'><result><interface>ethernet1/1</interface><nh>198.51.100.1</nh></result></response>"
        if "<fib-lookup>" in cmd and "<ip>203.0.113.10</ip>" in cmd:
            return 200, "<response status='success'><result><interface>ethernet1/2</interface><nh>ip</nh><ip>203.0.113.1</ip></result></response>"
        if "<fib-lookup>" in cmd and "<ip>10.20.30.40</ip>" in cmd:
            return 200, "<response status='success'><result><interface>ethernet1/3</interface><nh>ip</nh><ip>10.20.30.1</ip></result></response>"
        if "<nat-policy-match>" in cmd:
            return 200, (
                "<response status='success'><result><rules><entry>"
                "<rule>dnat-web</rule><destination-translation><translated-address>10.20.30.40</translated-address>"
                "<destination>10.20.30.40</destination></destination-translation>"
                "</entry></rules></result></response>"
            )
        if "<security-policy-match>" in cmd:
            return 200, "<response status='success'><result><rules><entry><rule>allow-dmz</rule><action>allow</action><index>3</index></entry></rules></result></response>"
        return 200, "<response status='success'><result/></response>"

    client = _FakeClient(op_fn=fake_op)
    monkeypatch.setattr(panos_ops, "_get_pool", lambda: _FakePool(client))

    out = panos_ops.test_packet_walk(source="198.51.100.5", destination="203.0.113.10", port="443", protocol="6")
    assert "final_to_zone: dmz" in out
    assert "evaluated_to_zone: dmz" in out
    assert "evaluated_destination_ip: 203.0.113.10" in out
    assert "effective_post_nat_destination: 10.20.30.40" in out
    assert "next_hop: 203.0.113.1" in out
    assert "next_hop: 10.20.30.1" in out
    sec_calls = [c for c in client.op_calls if "<security-policy-match>" in c]
    assert sec_calls and "<to>dmz</to>" in sec_calls[0] and "<destination>203.0.113.10</destination>" in sec_calls[0]


def test_get_counter_delta_subtracts_without_delta_yes(monkeypatch) -> None:
    samples = [
        "<response status='success'><result><counters>"
        "<entry><name>flow_policy_deny</name><value>100</value><category>flow</category><severity>drop</severity></entry>"
        "<entry><name>flow_idle</name><value>50</value><category>flow</category><severity>drop</severity></entry>"
        "</counters></result></response>",
        "<response status='success'><result><counters>"
        "<entry><name>flow_policy_deny</name><value>112</value><category>flow</category><severity>drop</severity></entry>"
        "<entry><name>flow_idle</name><value>50</value><category>flow</category><severity>drop</severity></entry>"
        "</counters></result></response>",
    ]
    idx = {"i": 0}

    def fake_op(cmd: str):
        assert "delta yes" not in cmd.lower()
        assert 'filter severity "drop"' in cmd
        res = samples[idx["i"]]
        idx["i"] += 1
        return 200, res

    client = _FakeClient(op_fn=fake_op)
    monkeypatch.setattr(panos_ops, "_get_pool", lambda: _FakePool(client))
    monkeypatch.setattr(panos_ops.time, "sleep", lambda _s: None)

    out = panos_ops.get_counter_delta(aspect="drop", window_sec=2.0)
    assert "flow_policy_deny" in out
    assert "delta: 12" in out
    assert "flow_idle" not in out


def test_session_all_broad_filter_triggers_hitl_while_narrow_bypasses(monkeypatch) -> None:
    def fake_op(cmd: str):
        if cmd == "show session info":
            return 200, "<response status='success'><result><num-active>5000</num-active></result></response>"
        return 200, "<response status='success'><result/></response>"

    client = _FakeClient(op_fn=fake_op)
    monkeypatch.setattr(panos_ops, "_get_pool", lambda: _FakePool(client))
    monkeypatch.setattr(panos_ops, "confirm_unbounded_session_dump", lambda *_a, **_kw: False)

    broad = panos_ops.execute_operational_command("show session all filter state active")
    assert broad.startswith("HITL DENIED:")

    narrow = panos_ops.execute_operational_command("show session all filter source 10.1.1.1")
    assert not narrow.startswith("HITL DENIED:")


def test_execute_log_query_schema_accepts_extended_types() -> None:
    for lt in ("decryption", "auth", "globalprotect", "userid", "traffic"):
        assert ExecuteLogQueryArgs(log_type=lt).log_type == lt


def test_tool_executor_gates_and_truncates(monkeypatch) -> None:
    def sample_tool(source: str, target_device: str = "") -> str:
        return "A" * 6000

    monkeypatch.setenv("NEO_MAX_TOOL_OUTPUT_CHARS", "4096")
    ex = ToolExecutor(
        policy=PolicyEngine("READ_ONLY", allowed_tools={"sample_tool"}),
        hitl=TerminalHITLProvider(prompt_fn=lambda _r: False),
        circuit_breaker=CircuitBreaker(max_steps=30, max_loops=4),
        tools=[sample_tool],
    )

    ghost_part = SimpleNamespace(function_call=SimpleNamespace(name="bogus_tool", args={}))
    res_ghost = ex.execute_function_call(ghost_part, "sample_tool", "t1", step_number=1)
    assert res_ghost.blocked_by == "ghost"

    kwarg_part = SimpleNamespace(function_call=SimpleNamespace(name="sample_tool", args={"source": "1.1.1.1", "bogus": "x"}))
    res_ok = ex.execute_function_call(kwarg_part, "sample_tool", "t1", step_number=2)
    assert res_ok.status == "success"
    assert "[TRUNCATED: output exceeded 4096 chars" in res_ok.raw_output


def test_core_brain_catches_circuit_breaker_from_tool_execution() -> None:
    def ping_host() -> str:
        return "ok"

    class _FakeChat:
        def send_message(self, payload, disable_tools=False):
            if disable_tools:
                return SimpleNamespace(text="partial report", parts=[SimpleNamespace(text="partial report", function_call=None)])
            return SimpleNamespace(
                text="",
                parts=[SimpleNamespace(text="", function_call=SimpleNamespace(name="ping_host", args={}))],
            )

    class _FakeModel:
        def start_chat(self, **_kw):
            return _FakeChat()

    brain = CoreBrain.__new__(CoreBrain)
    brain.api_key = "fake"
    brain.model = _FakeModel()
    brain.model_name = "gemini-3.1-pro-preview"
    brain.tools = [ping_host]
    brain.keeper = SimpleNamespace(get_tools=lambda: [ping_host])
    brain.policy = PolicyEngine("READ_ONLY", allowed_tools={"ping_host"})
    brain.hitl = None
    brain.synthesizer = ResponseSynthesizer()
    brain.license_context = ""
    brain._resident_memory = []
    import threading

    brain._memory_lock = threading.Lock()

    out = brain.investigate("check host", return_details=True)
    assert out["verdict"].startswith("[HALTED] Investigation halted by Safety Governor")
    assert "partial report" in out["verdict"]


def test_normalize_cli_and_rule_hit_counts_vsys(monkeypatch) -> None:
    assert normalize_panos_op_cli("show session all filter source 10.0.0.1") == 'show session all filter source "10.0.0.1"'
    assert normalize_panos_op_cli("ping 1.1.1.1") == 'ping host "1.1.1.1"'
    assert normalize_panos_op_cli("show interface hardware") == "<show><interface>hardware</interface></show>"
    assert normalize_panos_op_cli("show interface all") == "<show><interface>all</interface></show>"
    assert normalize_panos_op_cli("show user server-monitor state all") == 'show user server-monitor state "all"'
    assert normalize_panos_op_cli("show user user-id-agent state all") == 'show user user-id-agent state "all"'

    client = _FakeClient(vsys="vsys2")
    monkeypatch.setattr(panos_posture.PanOSClientPool, "get_instance", classmethod(lambda cls: _FakePool(client)))
    panos_posture.get_rule_hit_counts()
    assert client.op_calls and '<entry name="vsys2">' in client.op_calls[0]
    assert client.op_timeouts == [30]


def test_native_thoughts_peripheral_state_and_classify_mode(monkeypatch) -> None:
    thought_view = _GenaiV2PartView(SimpleNamespace(thought=True, text="**Plan**\nCheck FIB first", function_call=None))
    assert thought_view.text == ""
    assert "Check FIB first" in thought_view.thought_text

    monkeypatch.delenv("GEMINI_THINKING_LEVEL", raising=False)
    assert classify_mode("why is /opt/panlogs at 92%") == "default"
    assert classify_mode("check health against rules") == "default"
    assert classify_mode("check health", target_mode="deep") == "deep"
    assert classify_mode("show arp", target_mode="quick") == "quick"

    assert get_thinking_level("default", model_name="gemini-4-neon") == "high"
    assert get_thinking_level("deep", model_name="gemini-4-neon") == "xhigh"
    assert get_thinking_level("quick", model_name="gemini-4-neon") == "low"
    assert get_thinking_level("default", model_name="gemini-2.5-pro") == "medium"
    assert get_thinking_level("deep", model_name="gemini-2.5-pro") == "high"
    monkeypatch.setenv("GEMINI_THINKING_LEVEL", "low")
    assert get_thinking_level("default", model_name="gemini-4-neon") == "low"
    monkeypatch.setenv("GEMINI_THINKING_LEVEL", "xhigh")
    assert get_thinking_level("default", model_name="gemini-3-pro") == "high"
    monkeypatch.delenv("GEMINI_THINKING_LEVEL", raising=False)

    import threading

    brain = CoreBrain.__new__(CoreBrain)
    brain._resident_memory = []
    brain._session_facts = {}
    brain._memory_lock = threading.Lock()

    receipts = [
        {
            "tool": "get_telemetry_snapshot",
            "status": "success",
            "raw_output": "sw-version: 11.1.4\nha_role: active\nactive_sessions: 412\ncps: 19\ndata_cpu: 7.5\n",
        },
        {
            "tool": "test_packet_walk",
            "status": "success",
            "raw_output": "from_zone: trust\nfinal_to_zone: untrust\n",
        },
    ]
    brain._update_session_facts("fw-hq", receipts)
    card = brain._format_peripheral_context("fw-hq")
    assert '<peripheral_device_state device="fw-hq">' in card
    assert "sw_version: 11.1.4" in card
    assert "ha_role: active" in card
    assert "active_sessions: 412" in card
    assert "zones_seen: [trust, untrust]" in card

    state = InvestigationState(
        trace_id="t0",
        manifest_str="",
        thinking_level="medium",
        base_config=None,
        circuit_breaker=CircuitBreaker(),
        tool_executor=None,
    )
    brain._process_turn_parts(SimpleNamespace(parts=[thought_view]), state, turn=0)
    assert state.investigation_trace == [{"turn": 0, "raw_reasoning": "**Plan**\nCheck FIB first"}]

    brain.reset_resident_session()
    assert brain._format_peripheral_context("fw-hq") == ""


def test_get_device_profile_eol_panorama_and_cache(monkeypatch) -> None:
    panos_posture.clear_device_profile_cache()
    calls = []

    def fake_op(cmd: str):
        calls.append(cmd)
        if cmd == "show system info":
            return 200, (
                "<response status='success'><result><system>"
                "<hostname>fw-test</hostname><model>PA-VM</model>"
                "<sw-version>10.0.12-h3</sw-version>"
                "<time>Sat Nov 28 16:20:00 PST 2026</time>"
                "<uptime>0 days, 1:46:52</uptime>"
                "<ip-address>192.168.1.254</ip-address><netmask>255.255.255.0</netmask>"
                "<multi-vsys>off</multi-vsys>"
                "</system></result></response>"
            )
        if cmd == "show high-availability state":
            return 200, "<response status='success'><result><enabled>yes</enabled><group><mode>Active-Passive</mode><local-info><state>active</state></local-info></group></result></response>"
        if cmd == "show panorama-status":
            return 200, "<response status='success'><result><panorama-server><entry><server>10.0.0.10</server><connected>yes</connected></entry></panorama-server></result></response>"
        if "<changes/>" in cmd:
            return 200, "<response status='success'><result><journal><entry><xpath>/config/devices/entry/deviceconfig/system</xpath></entry></journal></result></response>"
        if cmd == "request license info":
            return 200, "<response status='success'><result><licenses><entry><feature>Threat Prevention</feature><expired>yes</expired><expires>May 21, 2026</expires></entry></licenses></result></response>"
        return 200, "<response status='success'><result/></response>"

    client = _FakeClient(op_fn=fake_op)
    monkeypatch.setattr(panos_posture, "_get_pool", lambda: _FakePool(client))

    first = panos_posture.get_device_profile(include_licenses=False, target_device="fw-test")
    assert "is_eol: true" in first
    assert "ha_state: active" in first
    assert "panorama_managed: 'yes'" in first or "panorama_managed: yes" in first
    assert "pending_uncommitted_changes: 'yes'" in first or "pending_uncommitted_changes: yes" in first

    call_count_after_first = len(calls)
    cached = panos_posture.get_device_profile(include_licenses=False, target_device="fw-test")
    assert cached == first
    assert len(calls) == call_count_after_first

    with_lic = panos_posture.get_device_profile(include_licenses=True, target_device="fw-test")
    assert "Threat Prevention (May 21, 2026)" in with_lic
    panos_posture.clear_device_profile_cache("fw-test")


def test_widened_config_hooks_and_audit_grounded_response(monkeypatch) -> None:
    def fake_get(xpath: str):
        if xpath.endswith("/rulebase/security/rules"):
            return 200, "<response status='success'><result><rules><entry name='r1'/></rules></result></response>"
        if xpath.endswith("/default-security-rules"):
            return 200, "<response status='success'><result><default-security-rules><rules><entry name='interzone-default'><action>allow</action></entry></rules></default-security-rules></result></response>"
        if xpath.endswith("/pre-rulebase/security"):
            return 200, "<response status='success'><result><security><rules><entry name='pan-r1'/></rules></security></result></response>"
        if xpath.endswith("/deviceconfig/system"):
            return 200, "<response status='success'><result><system><ip-address>192.168.1.254</ip-address><netmask>255.255.255.0</netmask></system></result></response>"
        return 200, "<response status='success'><result/></response>"

    def fake_op(cmd: str):
        if cmd == "show admins":
            return 200, "<response status='success'><result><admins><entry><admin>admin</admin><from>192.168.1.50</from><type>SSH</type></entry></admins></result></response>"
        return 200, "<response status='success'><result/></response>"

    client = _FakeClient(op_fn=fake_op, get_fn=fake_get)
    monkeypatch.setattr(panos_config, "_get_pool", lambda: _FakePool(client))

    rules_out = panos_config.get_live_config("/config/devices/entry/vsys/entry/rulebase/security/rules")
    assert rules_out.startswith("# config_scope: running\n")
    assert "interzone-default" in rules_out
    assert "/config/devices/entry/vsys/entry/rulebase/security/rules" in client.show_calls
    assert "/config/devices/entry/vsys/entry/rulebase/default-security-rules" in client.show_calls

    pan_out = panos_config.get_live_config(
        "/config/panorama/vsys/entry[@name='vsys1']/pre-rulebase/security",
        scope="candidate",
    )
    assert pan_out.startswith("# config_scope: candidate\n")
    assert "pan-r1" in pan_out
    assert "/config/panorama/vsys/entry[@name='vsys1']/pre-rulebase/security" in client.get_calls

    bad_scope = panos_config.get_live_config("/config/shared/address", scope="bogus")
    assert bad_scope.startswith("ERROR:")
    with pytest.raises(ValidationError):
        GetLiveConfigArgs(xpath="/config/shared/address", scope="bogus")

    sys_out = panos_config.get_live_config("/config/devices/entry/deviceconfig/system")
    assert "admin from 192.168.1.50 (SSH)" in sys_out

    audited_candidate = audit_grounded_response(
        "Configure permitted-ip [Step 1] and review [Step 9].",
        receipts=[
            {
                "tool": "get_live_config",
                "status": "success",
                "args": {"xpath": "/config/devices/entry/vsys/entry/rulebase/security", "scope": "candidate"},
            },
            {"tool": "license_info", "status": "failed", "args": {}},
        ],
    )
    assert "Step 9 (out of range" in audited_candidate
    assert "Run `show admins` before committing `permitted-ip`" in audited_candidate
    assert "scope='candidate'" in audited_candidate

    audited_running = audit_grounded_response(
        "Verified [Step 1].",
        receipts=[
            {"tool": "get_live_config", "status": "success", "args": {"xpath": "/config/devices/entry/vsys/entry/rulebase/security"}},
        ],
    )
    assert audited_running == "Verified [Step 1]."

    clean = audit_grounded_response(
        "Verified [Step 1] and [Step 2] with permitted-ip.",
        receipts=[
            {"tool": "get_device_profile", "status": "success", "args": {}},
            {"tool": "get_live_config", "status": "success", "args": {"xpath": "/config/devices/entry/deviceconfig/system"}},
        ],
    )
    assert clean == "Verified [Step 1] and [Step 2] with permitted-ip."

    def fake_show_absent(xpath: str):
        if xpath.endswith("/address"):
            return 400, "<response status='error'><msg>No such node</msg></response>"
        if xpath.endswith("/rulebase/security/rules"):
            return 200, "<response status='success'><result><rules><entry name='r1'/></rules></result></response>"
        if xpath.endswith("/default-security-rules"):
            return 400, "<response status='error'><msg>No such node</msg></response>"
        if xpath.endswith("/service"):
            return 400, "<response status='error'><msg>Invalid XPath syntax</msg></response>"
        return 200, "<response status='success'><result/></response>"

    absent_client = _FakeClient(show_fn=fake_show_absent)
    monkeypatch.setattr(panos_config, "_get_pool", lambda: _FakePool(absent_client))

    addr_out = panos_config.get_live_config("/config/devices/entry/vsys/entry/address")
    assert addr_out.startswith("# config_scope: running\n")
    assert "absent: true" in addr_out
    assert not addr_out.startswith("ERROR:")

    sec_absent_def = panos_config.get_live_config("/config/devices/entry/vsys/entry/rulebase/security/rules")
    assert "# No overrides configured (native PAN-OS defaults: intrazone-default=allow, interzone-default=deny)" in sec_absent_def

    bad_err = panos_config.get_live_config("/config/devices/entry/vsys/entry/service")
    assert bad_err.startswith("ERROR: [get_live_config]")


def test_open_minded_wall_allows_over_14_steps_without_turn_leak(monkeypatch) -> None:
    import threading

    monkeypatch.delenv("NEO_MAX_STEPS", raising=False)
    monkeypatch.delenv("NEO_MAX_TURNS", raising=False)

    def probe_item(idx: str) -> str:
        return f"ok:{idx}"

    sent_payloads = []

    class _FakeChat:
        def __init__(self):
            self.turn_idx = 0

        def send_message(self, payload, disable_tools=False):
            sent_payloads.append((payload, disable_tools))
            if self.turn_idx < 16:
                self.turn_idx += 1
                return SimpleNamespace(
                    text="",
                    parts=[
                        SimpleNamespace(
                            text="",
                            function_call=SimpleNamespace(name="probe_item", args={"idx": str(self.turn_idx)}),
                        )
                    ],
                )
            return SimpleNamespace(
                text="All 16 checks completed [Step 16].",
                parts=[SimpleNamespace(text="All 16 checks completed [Step 16].", function_call=None)],
            )

    class _FakeModel:
        def start_chat(self, **_kw):
            return _FakeChat()

    brain = CoreBrain.__new__(CoreBrain)
    brain.api_key = "fake"
    brain.model = _FakeModel()
    brain.model_name = "gemini-4-neon"
    brain.tools = [probe_item]
    brain.keeper = SimpleNamespace(get_tools=lambda: [probe_item])
    brain.policy = PolicyEngine("READ_ONLY", allowed_tools={"probe_item"})
    brain.hitl = None
    brain.synthesizer = ResponseSynthesizer()
    brain.license_context = ""
    brain._resident_memory = []
    brain._session_facts = {}
    brain._memory_lock = threading.Lock()

    out = brain.investigate("audit all planes", return_details=True)
    assert len(out["receipts"]) == 16
    assert len(brain.get_resident_memory_snapshot()[-1]["tools"]) == 16
    assert "All 16 checks completed [Step 16]." in out["verdict"]
    for payload, disable_tools in sent_payloads:
        assert disable_tools is False
        flat = "\n".join(str(item) for item in (payload if isinstance(payload, list) else [payload]))
        assert "Turn " not in flat
        assert "of 14" not in flat
        assert "EVIDENCE CEILING" not in flat

    brain._record_resident_turn("q1", [], "A" * 2500)
    brain._record_resident_turn("q2", [], "B" * 2500)
    brain._record_resident_turn("q3", [], "C" * 2500)
    mem_text = brain._format_resident_memory()
    assert ("A" * 1197 + "...") in mem_text
    assert ("A" * 1500) not in mem_text
    assert ("B" * 2500) in mem_text
    assert ("C" * 2500) in mem_text
    assert "answer directly without re-running tools" in mem_text


def test_emergency_wall_and_mid_turn_breaker_parity(monkeypatch) -> None:
    import threading

    monkeypatch.setenv("NEO_MAX_STEPS", "10")
    monkeypatch.delenv("NEO_MAX_TURNS", raising=False)

    def probe_item(idx: str) -> str:
        return f"ok:{idx}"

    sent_payloads = []

    class _CeilingChat:
        def __init__(self):
            self.call_num = 0

        def send_message(self, payload, disable_tools=False):
            sent_payloads.append((payload, disable_tools))
            if disable_tools:
                return SimpleNamespace(
                    text="Synthesized from 8 steps [Step 8].",
                    parts=[SimpleNamespace(text="Synthesized from 8 steps [Step 8].", function_call=None)],
                )
            self.call_num += 1
            return SimpleNamespace(
                text="",
                parts=[
                    SimpleNamespace(
                        text="",
                        function_call=SimpleNamespace(name="probe_item", args={"idx": str(self.call_num)}),
                    )
                ],
            )

    class _CeilingModel:
        def start_chat(self, **_kw):
            return _CeilingChat()

    brain = CoreBrain.__new__(CoreBrain)
    brain.api_key = "fake"
    brain.model = _CeilingModel()
    brain.model_name = "gemini-4-neon"
    brain.tools = [probe_item]
    brain.keeper = SimpleNamespace(get_tools=lambda: [probe_item])
    brain.policy = PolicyEngine("READ_ONLY", allowed_tools={"probe_item"})
    brain.hitl = None
    brain.synthesizer = ResponseSynthesizer()
    brain.license_context = ""
    brain._resident_memory = []
    brain._session_facts = {}
    brain._memory_lock = threading.Lock()

    out = brain.investigate("run ceiling test", return_details=True)
    assert len(out["receipts"]) == 8
    assert "Synthesized from 8 steps" in out["verdict"]
    last_payload, last_disabled = sent_payloads[-1]
    assert last_disabled is True
    assert any("Tool execution is complete for this turn" in str(x) for x in last_payload)
    assert not any(
        "Turn " in str(x) or "LIMIT" in str(x) or "8" in str(x)
        for x in last_payload
        if isinstance(x, str)
    )

    # Mid-turn CircuitBreakerError parity on 3 parallel calls where step 2 trips max_steps=10 via max_loops=2 or similar.
    # Force breaker failure spiral on 2nd of 3 parallel calls (with max_consecutive_failures via monkeypatch on CircuitBreaker default).
    monkeypatch.setenv("NEO_MAX_STEPS", "10")
    fail_sent = []

    def fail_probe(idx: str) -> str:
        return "ERROR: bad query"

    class _ParallelBreakerChat:
        def send_message(self, payload, disable_tools=False):
            fail_sent.append((payload, disable_tools))
            if disable_tools:
                return SimpleNamespace(
                    text="Halted partial report",
                    parts=[SimpleNamespace(text="Halted partial report", function_call=None)],
                )
            return SimpleNamespace(
                text="",
                parts=[
                    SimpleNamespace(text="", function_call=SimpleNamespace(name="fail_probe", args={"idx": "1"})),
                    SimpleNamespace(text="", function_call=SimpleNamespace(name="fail_probe", args={"idx": "2"})),
                    SimpleNamespace(text="", function_call=SimpleNamespace(name="fail_probe", args={"idx": "3"})),
                ],
            )

    class _ParallelBreakerModel:
        def start_chat(self, **_kw):
            return _ParallelBreakerChat()

    import core.brain as brain_mod

    orig_cb = brain_mod.CircuitBreaker
    monkeypatch.setattr(
        brain_mod,
        "CircuitBreaker",
        lambda **kw: orig_cb(max_steps=kw.get("max_steps", 10), max_loops=4, max_consecutive_failures=2),
    )

    brain2 = CoreBrain.__new__(CoreBrain)
    brain2.api_key = "fake"
    brain2.model = _ParallelBreakerModel()
    brain2.model_name = "gemini-4-neon"
    brain2.tools = [fail_probe]
    brain2.keeper = SimpleNamespace(get_tools=lambda: [fail_probe])
    brain2.policy = PolicyEngine("READ_ONLY", allowed_tools={"fail_probe"})
    brain2.hitl = None
    brain2.synthesizer = ResponseSynthesizer()
    brain2.license_context = ""
    brain2._resident_memory = []
    brain2._session_facts = {}
    brain2._memory_lock = threading.Lock()

    out2 = brain2.investigate("parallel break test", return_details=True)
    assert out2["verdict"].startswith("[HALTED] Investigation halted by Safety Governor")
    assert len(out2["receipts"]) == 2
    assert brain2.get_resident_memory_snapshot() == []
    reflection_payload, reflection_disabled = fail_sent[-1]
    assert reflection_disabled is True
    fn_resps = [p for p in reflection_payload if getattr(p, "function_response", None) is not None]
    assert len(fn_resps) == 3
    assert "[Step 1 | FAILED]" in fn_resps[0].function_response.response["result"]
    assert "[Step 2 | FAILED]" in fn_resps[1].function_response.response["result"]
    assert "[HALTED] FAILURE SPIRAL DETECTED" in fn_resps[2].function_response.response["result"]
    assert "FAILURE SPIRAL DETECTED" in str(reflection_payload[-1])
    assert "2 consecutive" not in str(reflection_payload[-1])

    # Verified max_steps mid-turn halt: records partial report to resident memory without numeric cap leaks.
    verified_sent = []

    def ok_probe(idx: str) -> str:
        return f"sw-version: 11.1.4\nok:{idx}"

    class _MaxStepsHaltChat:
        def send_message(self, payload, disable_tools=False):
            verified_sent.append((payload, disable_tools))
            if disable_tools:
                return SimpleNamespace(
                    text="Partial findings from steps 1-2; step 3 remaining.",
                    parts=[SimpleNamespace(text="Partial findings from steps 1-2; step 3 remaining.", function_call=None)],
                )
            return SimpleNamespace(
                text="",
                parts=[
                    SimpleNamespace(text="", function_call=SimpleNamespace(name="ok_probe", args={"idx": "1"})),
                    SimpleNamespace(text="", function_call=SimpleNamespace(name="ok_probe", args={"idx": "2"})),
                    SimpleNamespace(text="", function_call=SimpleNamespace(name="ok_probe", args={"idx": "3"})),
                ],
            )

    class _MaxStepsHaltModel:
        def start_chat(self, **_kw):
            return _MaxStepsHaltChat()

    monkeypatch.setattr(
        brain_mod,
        "CircuitBreaker",
        lambda **kw: orig_cb(max_steps=2, max_loops=4, max_consecutive_failures=12),
    )

    brain3 = CoreBrain.__new__(CoreBrain)
    brain3.api_key = "fake"
    brain3.model = _MaxStepsHaltModel()
    brain3.model_name = "gemini-4-neon"
    brain3.tools = [ok_probe]
    brain3.keeper = SimpleNamespace(get_tools=lambda: [ok_probe])
    brain3.policy = PolicyEngine("READ_ONLY", allowed_tools={"ok_probe"})
    brain3.hitl = None
    brain3.synthesizer = ResponseSynthesizer()
    brain3.license_context = ""
    brain3._resident_memory = []
    brain3._session_facts = {}
    brain3._memory_lock = threading.Lock()

    out3 = brain3.investigate("sweep all tools", return_details=True)
    assert out3["verdict"].startswith("[HALTED] Investigation halted by Safety Governor")
    assert len(out3["receipts"]) == 2
    mem3 = brain3.get_resident_memory_snapshot()
    assert len(mem3) == 1
    assert mem3[0]["tools"] == ["ok_probe:success", "ok_probe:success"]
    assert mem3[0]["reply"].startswith("[PARTIAL — HALTED]\nPartial findings from steps 1-2")
    from core.brain import _canonical_device_key
    assert brain3._session_facts[_canonical_device_key(None)]["sw_version"] == "11.1.4"

    halt_payload, halt_disabled = verified_sent[-1]
    assert halt_disabled is True
    halt_fn_resps = [p for p in halt_payload if getattr(p, "function_response", None) is not None]
    assert len(halt_fn_resps) == 3
    assert "[HALTED] MAXIMUM STEP BUDGET REACHED" in halt_fn_resps[2].function_response.response["result"]
    assert "(2)" not in halt_fn_resps[2].function_response.response["result"]
    assert "MAXIMUM STEP BUDGET REACHED" in str(halt_payload[-1])
    assert "(2)" not in str(halt_payload[-1])

    fake_types = SimpleNamespace(
        AutomaticFunctionCallingConfig=lambda **kw: ("AFC", kw),
        ToolConfig=lambda **kw: ("ToolConfig", kw),
        FunctionCallingConfig=lambda **kw: ("FCC", kw),
        ThinkingConfig=lambda **kw: ("Thinking", kw),
        GenerateContentConfig=lambda **kw: kw,
    )
    fake_client = SimpleNamespace(chats=SimpleNamespace(create=lambda **_kw: SimpleNamespace()))
    chat_with_tools = _GenaiV2CompatChat(
        client=fake_client,
        genai_types=fake_types,
        model_name="gemini-4-neon",
        tools=[fail_probe],
        system_instruction="sys",
        safety_settings=None,
    )
    cfg_disabled = chat_with_tools._build_config(disable_tools=True)
    assert cfg_disabled["tools"] == [fail_probe]
    assert cfg_disabled["tool_config"] == ("ToolConfig", {"function_calling_config": ("FCC", {"mode": "NONE"})})

    chat_no_tools = _GenaiV2CompatChat(
        client=fake_client,
        genai_types=fake_types,
        model_name="gemini-4-neon",
        tools=[],
        system_instruction="sys",
        safety_settings=None,
    )
    cfg_no_tools = chat_no_tools._build_config(disable_tools=True)
    assert "tools" not in cfg_no_tools
    assert "tool_config" not in cfg_no_tools


def test_macro_partial_outcome_and_app_tools_cleanup() -> None:
    partial_out = (
        "--- CMD: show session info ---\n"
        "<response status='success'><result><num-active>10</num-active></result></response>\n"
        "--- CMD: show running application setting ---\n"
        "<response status='success'><result><ok/></result></response>\n"
        "--- CMD: show system statistics application ---\n"
        "PAN-OS API Error: HTTP 400 - <response status='error'><msg>invalid client cli</msg></response>"
    )
    assert classify_outcome(partial_out) == "partial"

    all_failed = (
        "--- CMD: a ---\n"
        "PAN-OS API Error: HTTP 400 - bad\n"
        "--- CMD: b (FAILED) ---\n"
        "Error: boom"
    )
    assert classify_outcome(all_failed) == "failed"

    all_ok = (
        "--- CMD: a ---\n"
        "<response status='success'><result/></response>\n"
        "--- CMD: b ---\n"
        "uptime: 1d"
    )
    assert classify_outcome(all_ok) == "success"

    assert (
        audit_grounded_response(
            "Observed [Step 1].",
            receipts=[{"tool": "app_telemetry", "status": "partial", "args": {}}],
        )
        == "Observed [Step 1]."
    )

    keeper = ToolKeeper()
    mounted_names = {fn.__name__ for fn in keeper.get_tools()}
    assert "app_stats" not in mounted_names
    assert "app_cache_summary" not in mounted_names
    assert "routing_static" not in mounted_names
    assert "routing_bgp" not in mounted_names
    for removed in (
        "config_diff",
        "find_command",
        "test_wildfire_reg",
        "sdwan_status",
        "list_predefined_reports",
        "botnet_report",
        "user_group_members",
    ):
        assert removed not in mounted_names
    assert "app_telemetry" in mounted_names
    assert keeper.commands["interface_hardware"]["cmd"] == "<show><interface>hardware</interface></show>"
    assert keeper.commands["global_counters_filter"]["cmd"] == 'show counter global filter severity "{filter}"'
    assert keeper.commands["user_server_monitor"]["cmd"] == 'show user server-monitor state "all"'
    assert keeper.commands["userid_infrastructure_health"]["commands"][:2] == [
        'show user server-monitor state "all"',
        'show user user-id-agent state "all"',
    ]

    app_rec = panos_posture.parse_predefined_app_xml(
        "<entry name='ssl'><category>networking</category>"
        "<default><port><member>tcp/443</member></port></default>"
        "<references><entry name='Wikipedia'><link>https://en.wikipedia.org</link></entry></references>"
        "</entry>",
        app_name="ssl",
    )
    assert app_rec is not None
    assert app_rec["name"] == "ssl"
    assert "tcp/443" in app_rec["default_ports"]


def test_version_b_reality_prompt_and_state_aware_licenses(monkeypatch) -> None:
    import threading

    monkeypatch.setattr("core.brain.build_fleet_context", lambda: "FLEET_INVENTORY: mock")

    rp = build_reality_prompt("get_device_profile, license_info", thinking_level="high")
    assert "SYSTEM COGNITIVE BOUNDS" not in rp
    assert "REALITY_CHECK:" in rp

    brain = CoreBrain.__new__(CoreBrain)
    brain.license_context = (
        "Subscriptions: unverified this session (use get_device_profile(include_licenses=True) for audits, "
        "or license_info for a single lookup, before assuming Threat/WildFire/URL enforcement)."
    )
    brain._resident_memory = []
    brain._session_facts = {}
    brain._memory_lock = threading.Lock()

    st_fw1 = InvestigationState(
        trace_id="t1",
        manifest_str="get_device_profile, license_info",
        thinking_level="high",
        base_config=None,
        circuit_breaker=CircuitBreaker(),
        tool_executor=None,
        target_device="fw1",
    )
    st_fw2 = InvestigationState(
        trace_id="t2",
        manifest_str="get_device_profile, license_info",
        thinking_level="high",
        base_config=None,
        circuit_breaker=CircuitBreaker(),
        tool_executor=None,
        target_device="fw2",
    )

    assert "Subscriptions: unverified this session" in brain._build_reality_prompt(st_fw1)

    # Bare get_device_profile (include_licenses=False, no licenses block) must NOT mark licenses_verified.
    brain._update_session_facts(
        "fw1",
        [{"tool": "get_device_profile", "status": "success", "args": {"include_licenses": False}, "raw_output": "model: PA-VM\n"}],
    )
    assert "Subscriptions: unverified this session" in brain._build_reality_prompt(st_fw1)

    # get_device_profile with include_licenses=True marks fw1 verified, leaving fw2 unverified.
    brain._update_session_facts(
        "fw1",
        [{"tool": "get_device_profile", "status": "success", "args": {"include_licenses": True}, "raw_output": "model: PA-VM\nlicenses:\n  active_count: 0\n"}],
    )
    assert "Subscriptions: unverified this session" not in brain._build_reality_prompt(st_fw1)
    assert "Subscriptions: unverified this session" in brain._build_reality_prompt(st_fw2)

    # license_info on fw2 also marks fw2 verified.
    brain._update_session_facts(
        "fw2",
        [{"tool": "license_info", "status": "success", "args": {}, "raw_output": "Threat Prevention: valid"}],
    )
    assert "Subscriptions: unverified this session" not in brain._build_reality_prompt(st_fw2)

    # Reset clears verification state for both devices.
    brain.reset_resident_session()
    assert "Subscriptions: unverified this session" in brain._build_reality_prompt(st_fw1)
    assert "Subscriptions: unverified this session" in brain._build_reality_prompt(st_fw2)


def test_w3_w4_panos_plane_and_pipeline_contracts(monkeypatch, tmp_path) -> None:
    import inspect
    import yaml
    from panos.errors import PanURLError
    from core.panos.client import PanOSClient, normalize_fingerprint, resolve_verify_ssl
    from core.panos.logs import execute_report_query
    from core.pipeline.genai_compat import _GenaiV2CompatChat
    from core.pipeline.prompt_assembler import build_fleet_context, verify_prompt_integrity
    from core.pipeline.synthesizer import audit_grounded_response, strip_prompt_echo
    from core.pipeline.tool_keeper import ToolKeeper
    from core.pipeline.tool_schemas import ExecuteOperationalCommandArgs, TestPacketWalkArgs, TestSecurityPolicyArgs
    from core.utils.xml_to_yaml import ToxicXmlSanitizer

    assert normalize_fingerprint("invalid-fp") == ""
    monkeypatch.setenv("PANOS_SSL_VERIFY", "false")
    monkeypatch.delenv("PANOS_VERIFY_SSL", raising=False)
    assert resolve_verify_ssl() is False

    # Stale keep-alive retry recovers on PanURLError.
    attempts = {"n": 0, "resets": 0}
    c = PanOSClient.__new__(PanOSClient)
    c.device_name = "fw1"
    c._io_lock = __import__("threading").RLock()
    c._ssl_context = object()
    c.fw = SimpleNamespace(xapi=SimpleNamespace(ssl_context=c._ssl_context))
    c._apply_timeout = lambda _t: None
    c._reset_fw_transport = lambda: attempts.__setitem__("resets", attempts["resets"] + 1)

    def _flaky():
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise PanURLError("RemoteDisconnected: connection aborted")
        return "<response status='success'><result><ok/></result></response>"

    st, xml_ok = c._run_read_with_retry("test_op", 15, _flaky)
    assert st == 200 and attempts["resets"] == 1 and "<ok/>" in xml_ok

    assert normalize_panos_op_cli("show arp ethernet1/1") == "<show><arp><entry name='ethernet1/1'/></arp></show>"
    assert 'from "trust"' in normalize_panos_op_cli("test security-policy-match from trust to untrust")
    assert '"ha1"' not in normalize_panos_op_cli("show high-availability interface ha1")
    assert normalize_panos_op_cli("ping source 10.0.0.1 8.8.8.8") == 'ping source "10.0.0.1" host "8.8.8.8"'

    # Sibling <member> preservation & <?xml?> multi-root handling + secret redaction.
    sanitizer = ToxicXmlSanitizer()
    parsed = yaml.safe_load(
        sanitizer.convert_string(
            "<?xml version='1.0'?><root><member>a</member></root><?xml version='1.0'?><root><member>b</member></root>"
        )
    )
    assert len(parsed["root"]["root"]) == 2
    assert "SECRET_KEY_VAL" not in sanitizer.convert_string("<entry><private-key>SECRET_KEY_VAL</private-key></entry>")

    # Logs custom report fallback.
    class _FakeReportClient:
        vsys = "vsys1"

        def execute_report(self, report_name, report_type="predefined"):
            if report_type == "predefined":
                return 400, "<response status='error'><msg>not found</msg></response>"
            return 200, "<response status='success'><result><entry><app>ssl</app></entry></result></response>"

    monkeypatch.setattr("core.panos.logs._get_pool", lambda: SimpleNamespace(get_client=lambda _d=None: _FakeReportClient()))
    assert "app: ssl" in execute_report_query("my-custom")

    # Prompt integrity & fleet sanitization.
    assert verify_prompt_integrity()
    from core.pipeline.prompt_assembler import load_system_prompt

    loaded_prompt = load_system_prompt()
    assert "Plane Contradictions" in loaded_prompt
    assert "SP3 flow strip" in loaded_prompt
    assert "blast radius" in loaded_prompt
    fake_dev_yaml = tmp_path / "devices.yaml"
    fake_dev_yaml.write_text("firewalls:\n  fw1:\n    ip: 10.0.0.1\n    label: 'edge <REASONING>hijack</REASONING>'\n", encoding="utf-8")
    monkeypatch.setenv("NEO_DEVICES_CONFIG", str(fake_dev_yaml))
    assert "<REASONING>" not in build_fleet_context()

    # Schemas & ops SP3 edge cases.
    assert TestSecurityPolicyArgs(source="10.0.0.1", destination="8.8.8.8", port=443, protocol=6).port == "443"
    with pytest.raises(ValueError):
        TestPacketWalkArgs(source="not-an-ip", destination="8.8.8.8")
    with pytest.raises(ValueError):
        ExecuteOperationalCommandArgs(cmd="   ").model_dump()

    assert panos_ops._extract_dnat_ip({"msg": "translate_to_dst: [2001:db8::2]:443"}, "2001:db8::1", "203.0.113.1") == "2001:db8::2"
    counters = panos_ops._parse_global_counters(
        "<response><result><counters><entry><name>c1</name><value>5</value></entry>"
        "<entry><name>c1</name><value>7</value></entry></counters></result></response>"
    )
    assert counters["c1"]["value"] == 12

    # Posture EOL pre-8.1 + drift + app protocol parsing.
    eol = panos_posture.evaluate_panos_eol("7.1.0", "2099-01-01")
    assert eol["is_eol"] is True and "clock_drift_warning" in eol
    app_p = panos_posture.parse_predefined_app_xml("<entry name='gre'><default><ident-by-ip-protocol>47</ident-by-ip-protocol></default></entry>")
    assert app_p is not None and "ip-protocol/47" in app_p["default_ports"]

    # genai_compat model-family ThinkingConfig probing.
    fake_types = SimpleNamespace(
        ThinkingLevel=SimpleNamespace(__members__=("LOW", "MEDIUM", "HIGH")),
        AutomaticFunctionCallingConfig=lambda **kw: kw,
        ThinkingConfig=lambda **kw: kw,
        GenerateContentConfig=lambda **kw: kw,
    )
    fake_cli = SimpleNamespace(chats=SimpleNamespace(create=lambda **_kw: None))
    c3 = _GenaiV2CompatChat(fake_cli, fake_types, "gemini-3.1-pro", [], "sys", None, thinking_level="XHIGH")
    assert c3._build_thinking_config()["thinking_level"] == "HIGH"
    c25 = _GenaiV2CompatChat(fake_cli, fake_types, "gemini-2.5-pro", [], "sys", None, thinking_level="LOW")
    assert c25._build_thinking_config()["thinking_budget"] == 1024
    c20 = _GenaiV2CompatChat(fake_cli, fake_types, "gemini-2.0-flash", [], "sys", None)
    assert c20._build_thinking_config() is None

    # Synthesizer & ToolKeeper URL %26 / KEYWORD_ONLY.
    assert "unclosed" not in strip_prompt_echo("Visible prose.<REASONING>unclosed secret")
    audited_empty = audit_grounded_response("Saw [Steps 1-2 | SUCCESS].", receipts=[])
    assert "out of range" in audited_empty

    tk = ToolKeeper()
    url_fn = tk._create_function("test_url_probe", {"cmd": "test url {url}", "description": "url probe"})
    assert all(p.kind == inspect.Parameter.KEYWORD_ONLY for p in inspect.signature(url_fn).parameters.values())
    captured_cmds = []
    monkeypatch.setattr("core.pipeline.tool_keeper.execute_operational_command", lambda c, target_device=None: captured_cmds.append(c) or "ok")
    url_fn(url="https://example.com/?a=1&b=2")
    assert captured_cmds == ["test url https://example.com/?a=1%26b=2"]


def test_counter_delta_mounted_and_usage_accumulated(monkeypatch) -> None:
    import threading
    import core.brain as brain_mod
    from core.brain import CoreBrain
    from core.pipeline.genai_compat import _GenaiV2ResponseView
    from core.pipeline.synthesizer import ResponseSynthesizer
    from core.pipeline.tool_keeper import ToolKeeper
    from core.pipeline.tool_schemas import GetCounterDeltaArgs
    from core.safety.policy_engine import PolicyEngine

    tk = ToolKeeper()
    tools = tk.get_tools()
    tool_names = {t.__name__ for t in tools}
    assert "get_counter_delta" in tool_names
    assert len(tools) == 15 + len(tk.commands) == 68
    assert PolicyEngine("READ_ONLY").check("get_counter_delta") is True

    assert GetCounterDeltaArgs(aspect="DROP", window_sec="20").model_dump() == {
        "aspect": "drop",
        "window_sec": 10.0,
        "target_device": None,
    }
    assert GetCounterDeltaArgs(aspect=None, window_sec="0.2").window_sec == 1.0
    with pytest.raises(ValueError):
        GetCounterDeltaArgs(aspect="bad aspect!")
    with pytest.raises(ValueError):
        GetCounterDeltaArgs(window_sec="not-a-num")

    raw_with_usage = SimpleNamespace(
        candidates=[SimpleNamespace(content=SimpleNamespace(parts=[SimpleNamespace(text="done", thought=False, function_call=None)]))],
        prompt_feedback=None,
        usage_metadata=SimpleNamespace(
            prompt_token_count=1200,
            cached_content_token_count=800,
            candidates_token_count=350,
            thoughts_token_count=None,
        ),
    )
    view = _GenaiV2ResponseView(raw_with_usage)
    assert view.usage == {
        "input_tokens": 1200,
        "cached_tokens": 800,
        "output_tokens": 350,
        "thought_tokens": 0,
    }
    no_usage_view = _GenaiV2ResponseView(SimpleNamespace(candidates=[], prompt_feedback=None))
    assert no_usage_view.usage == {"input_tokens": 0, "cached_tokens": 0, "output_tokens": 0, "thought_tokens": 0}

    def dummy_probe() -> str:
        return "ok"

    turn_resps = iter([
        SimpleNamespace(
            text="",
            parts=[SimpleNamespace(text="", function_call=SimpleNamespace(name="dummy_probe", args={}))],
            usage={"input_tokens": 500, "cached_tokens": 200, "output_tokens": 40, "thought_tokens": 10},
        ),
        SimpleNamespace(
            text="All clear [Step 1].",
            parts=[SimpleNamespace(text="All clear [Step 1].", function_call=None)],
            usage_metadata=SimpleNamespace(
                prompt_token_count=600,
                cached_content_token_count=300,
                candidates_token_count=80,
                thoughts_token_count=True,
            ),
        ),
    ])

    class _UsageChat:
        def send_message(self, _payload, disable_tools=False):
            return next(turn_resps)

    class _UsageModel:
        def start_chat(self, **_kw):
            return _UsageChat()

    monkeypatch.setattr(brain_mod, "build_reality_prompt", lambda *_a, **_kw: "reality")
    monkeypatch.setattr(brain_mod, "build_fleet_context", lambda: "")

    brain = CoreBrain.__new__(CoreBrain)
    brain.api_key = "fake"
    brain.model = _UsageModel()
    brain.model_name = "gemini-4-neon"
    brain.tools = [dummy_probe]
    brain.keeper = SimpleNamespace(get_tools=lambda: [dummy_probe])
    brain.policy = PolicyEngine("READ_ONLY", allowed_tools={"dummy_probe"})
    brain.hitl = None
    brain.synthesizer = ResponseSynthesizer()
    brain.license_context = ""
    brain._resident_memory = []
    brain._session_facts = {}
    brain._memory_lock = threading.Lock()

    out = brain.investigate("usage check", return_details=True)
    assert isinstance(out["duration_s"], float) and out["duration_s"] >= 0.0
    assert out["usage"] == {
        "input_tokens": 1100,
        "cached_tokens": 500,
        "output_tokens": 120,
        "thought_tokens": 10,
    }

    # Live receipt_callback & concise count status label when > 2 tools execute in one turn.
    live_receipts = []
    statuses = []
    multi_resps = iter([
        SimpleNamespace(
            text="",
            parts=[
                SimpleNamespace(text="", function_call=SimpleNamespace(name="dummy_probe", args={})),
                SimpleNamespace(text="", function_call=SimpleNamespace(name="dummy_probe", args={})),
                SimpleNamespace(text="", function_call=SimpleNamespace(name="dummy_probe", args={})),
            ],
        ),
        SimpleNamespace(
            text="Done [Steps 1-3].",
            parts=[SimpleNamespace(text="Done [Steps 1-3].", function_call=None)],
        ),
    ])
    brain.model = SimpleNamespace(start_chat=lambda **_kw: SimpleNamespace(send_message=lambda _p, disable_tools=False: next(multi_resps)))
    brain.investigate(
        "multi tool test",
        status_callback=statuses.append,
        receipt_callback=lambda idx, rec: live_receipts.append((idx, rec["tool"], rec["status"])),
        return_details=True,
    )
    assert live_receipts == [(1, "dummy_probe", "success"), (2, "dummy_probe", "success"), (3, "dummy_probe", "success")]
    assert any("Analyzing 3 tool results..." in s for s in statuses)

    from core.pipeline.model_config import get_generation_config

    assert get_generation_config("deep", model_name="gemini-3.1-pro-preview").max_output_tokens == 65536
    assert get_generation_config("default", model_name="gemini-3.1-pro-preview").max_output_tokens == 32768
    trunc_resp = SimpleNamespace(
        text="partial table row",
        parts=[SimpleNamespace(text="partial table row", function_call=None)],
        candidates=[SimpleNamespace(finish_reason="MAX_TOKENS")],
    )
    trunc_out = ResponseSynthesizer().synthesize_final(trunc_resp, trace_id="trunc1", receipts=[])
    assert "> [Truncated]" in trunc_out


def test_compact_log_and_session_payloads(monkeypatch) -> None:
    import yaml
    from core.panos.logs import compact_log_or_session_xml

    log_xml = (
        "<response status='success'><result><log><logs count='2'>"
        "<entry><time_generated>2026/11/29 10:00:00</time_generated>"
        "<receive_time>2026/11/29 10:00:01</receive_time>"
        "<dg_hier_level_1>0</dg_hier_level_1><serial>00112233</serial>"
        "<imei></imei><tunnelid>0</tunnelid>"
        "<src>192.168.1.20</src><dst>192.168.50.53</dst><dport>53</dport>"
        "<from>inside</from><to>dmz</to><app>dns-base</app>"
        "<rule>interzone-default</rule><action>allow</action>"
        "<pkts_received>0</pkts_received><flag-nat>no</flag-nat>"
        "<session_end_reason>aged-out</session_end_reason><srcuser>alice</srcuser></entry>"
        "<entry><time_generated>2026/11/29 10:00:02</time_generated>"
        "<src>192.168.1.20</src><dst>192.168.50.53</dst><dport>53</dport>"
        "<from>inside</from><to>dmz</to><app>dns-base</app>"
        "<rule>interzone-default</rule><action>allow</action></entry>"
        "</logs></log></result></response>"
    )
    compact_doc = yaml.safe_load(compact_log_or_session_xml(log_xml, kind="log", log_type="traffic"))
    assert compact_doc["entry_count"] == 2
    assert compact_doc["flow_rollup"] == ["2x [interzone-default] inside->dmz 192.168.1.20->192.168.50.53:53 app=dns-base (allow)"]
    e0 = compact_doc["entries"][0]
    assert "dg_hier_level_1" not in e0 and "serial" not in e0 and "imei" not in e0 and "tunnelid" not in e0 and "receive_time" not in e0
    assert e0["pkts_received"] == "0" and e0["flag-nat"] == "no" and e0["session_end_reason"] == "aged-out" and e0["srcuser"] == "alice"

    sess_xml = (
        "<response status='success'><result>"
        "<entry><idx>34045</idx><vsys_id>1</vsys_id><source>192.168.1.20</source><dst>1.1.1.1</dst>"
        "<dport>443</dport><from>inside</from><to>outside</to><application>ssl</application>"
        "<security-rule>egress-outside</security-rule><state>ACTIVE</state><nat>False</nat></entry>"
        "</result></response>"
    )
    sess_doc = yaml.safe_load(compact_log_or_session_xml(sess_xml, kind="session"))
    assert sess_doc["flow_rollup"] == ["1x [egress-outside] inside->outside 192.168.1.20->1.1.1.1:443 app=ssl (ACTIVE)"]
    assert "vsys_id" not in sess_doc["entries"][0] and sess_doc["entries"][0]["nat"] == "False"

    monkeypatch.setenv("NEO_COMPACT_PAYLOADS", "0")
    raw_out = compact_log_or_session_xml(log_xml, kind="log", log_type="traffic")
    assert "dg_hier_level_1" in raw_out
    monkeypatch.delenv("NEO_COMPACT_PAYLOADS", raising=False)

    assert "result" in compact_log_or_session_xml("<response status='success'><result/></response>", kind="session")
