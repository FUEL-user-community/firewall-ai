from types import SimpleNamespace

from core.brain import CoreBrain, InvestigationState
from core.panos import config as panos_config
from core.panos import ops as panos_ops
from core.panos import posture as panos_posture
from core.panos.client import normalize_panos_op_cli
from core.pipeline.genai_compat import _GenaiV2PartView
from core.pipeline.model_config import classify_mode
from core.pipeline.synthesizer import ResponseSynthesizer
from core.pipeline.tool_executor import ToolExecutor
from core.pipeline.tool_schemas import ExecuteLogQueryArgs
from core.safety.circuit_breaker import CircuitBreaker
from core.safety.hitl import TerminalHITLProvider
from core.safety.policy_engine import PolicyEngine


class _FakeClient:
    def __init__(self, op_fn=None, get_fn=None, vsys="vsys1"):
        self.op_calls = []
        self.get_calls = []
        self._op_fn = op_fn or (lambda _cmd: (200, "<response status='success'><result/></response>"))
        self._get_fn = get_fn or (lambda _xpath: (200, "<response status='success'><result/></response>"))
        self.vsys = vsys
        self.virtual_router = "default"

    def execute_op(self, cmd: str, timeout: int = 15):
        self.op_calls.append(cmd)
        return self._op_fn(cmd)

    def execute_get(self, xpath: str, timeout: int = 15):
        self.get_calls.append(xpath)
        return self._get_fn(xpath)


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
            return 200, "<response status='success'><result><interface>ethernet1/2</interface><nh>0.0.0.0</nh></result></response>"
        if "<fib-lookup>" in cmd and "<ip>10.20.30.40</ip>" in cmd:
            return 200, "<response status='success'><result><interface>ethernet1/3</interface><nh>10.20.30.1</nh></result></response>"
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
        policy=PolicyEngine("READ_ONLY"),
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
    brain.policy = PolicyEngine("READ_ONLY")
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

    client = _FakeClient(vsys="vsys2")
    monkeypatch.setattr(panos_posture.PanOSClientPool, "get_instance", classmethod(lambda cls: _FakePool(client)))
    panos_posture.get_rule_hit_counts()
    assert client.op_calls and '<entry name="vsys2">' in client.op_calls[0]


def test_native_thoughts_peripheral_state_and_classify_mode() -> None:
    thought_view = _GenaiV2PartView(SimpleNamespace(thought=True, text="**Plan**\nCheck FIB first", function_call=None))
    assert thought_view.text == ""
    assert "Check FIB first" in thought_view.thought_text

    assert classify_mode("why is /opt/panlogs at 92%") == "diagnostic"
    assert classify_mode("what zone is 10.1.1.5 in") == "diagnostic"
    assert classify_mode("10.1.1.5 to 8.8.8.8 dropped") == "investigate"
    assert classify_mode("audit permitted-ip") == "investigate"
    assert classify_mode("intermittent packet loss on ethernet1/1") == "investigate"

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
