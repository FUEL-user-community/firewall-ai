"""
PAN-OS Read-Only Operational CLI Router & SP3 Dataplane Simulation Tools.

Provides `execute_operational_command` and live `dp0` SP3 match checks (`test_security_policy`,
`test_routing_fib`, `test_pbf_policy`, `test_nat_policy`, and 6-stage `test_packet_walk`).
"""

import ipaddress
import logging
import os
import re
import time
from typing import Any, Dict, Optional, Tuple
from xml.etree.ElementTree import Element, SubElement, fromstring, tostring
import yaml

from core.panos.client import PanOSClientPool, extract_panos_xml_error as _extract_panos_xml_error
from core.safety.command_filter import CommandFilter
from core.safety.hitl import confirm_unbounded_session_dump
from core.utils.xml_to_yaml import ToxicXmlSanitizer

logger = logging.getLogger(__name__)

_FQDN_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.\-]+$")
_PROTO_MAP = {
    "tcp": "6",
    "udp": "17",
    "icmp": "1",
    "gre": "47",
    "esp": "50",
    "icmpv6": "58",
    "ipv6-icmp": "58",
}
_PORTLESS_PROTOCOLS = frozenset({"1", "47", "50", "58"})
_COUNTER_ASPECT_RE = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")
_NARROW_SESSION_FILTER_RE = re.compile(
    r"\bfilter\s+(?P<k>source|destination|source-user|rule|nat-rule)\s+(?P<v>\"[^\"]+\"|'[^']+'|\S+)",
    re.IGNORECASE,
)


def _has_narrow_session_filter(cmd_lower: str) -> bool:
    for m in _NARROW_SESSION_FILTER_RE.finditer(cmd_lower):
        val = m.group("v").strip("'\"")
        if not val or val in ("any", "all", "0.0.0.0", "0.0.0.0/0", "::/0"):
            continue
        if m.group("k") in ("source", "destination") and "/" in val:
            try:
                net = ipaddress.ip_network(val, strict=False)
                if (net.version == 4 and net.prefixlen < 16) or (net.version == 6 and net.prefixlen < 48):
                    continue
            except ValueError:
                continue
        return True
    return False

__all__ = [
    "_route_operational_cli",
    "_extract_panos_xml_error",
    "execute_operational_command",
    "get_counter_delta",
    "test_security_policy",
    "test_routing_fib",
    "test_pbf_policy",
    "test_nat_policy",
    "test_packet_walk",
]

_LOG_QUERY_RE = re.compile(
    r"^show\s+log\s+(traffic|threat|system|config|userid|hipmatch|globalprotect|url|wildfire|data|corr|gtp|sctp|tunnel|auth|decryption)(?:\s+(.*))?$",
    re.IGNORECASE,
)
_REPORT_QUERY_RE = re.compile(r"^show\s+report\s+([a-z0-9_-]+)", re.IGNORECASE)
_LIVE_ANALYTICS_RE = re.compile(
    r"^(?:show\s+running\s+application-statistics|show\s+session\s+analytics)\b",
    re.IGNORECASE,
)


def _get_pool() -> PanOSClientPool:
    return PanOSClientPool.get_instance()


def _route_operational_cli(cmd: str) -> Tuple[str, dict]:
    """Route `show log` / `show report` / live session analytics CLI commands to native handlers."""
    if not cmd or not isinstance(cmd, str) or not cmd.strip():
        return ("operational", {"cmd": ""})
    cleaned = cmd.strip()
    m_log = _LOG_QUERY_RE.match(cleaned)
    if m_log:
        fq = (m_log.group(2) or "").strip() or None
        return ("log_query", {"log_type": m_log.group(1).lower(), "filter_query": fq})
    m_rep = _REPORT_QUERY_RE.match(cleaned)
    if m_rep:
        return ("report_query", {"report_type": m_rep.group(1).lower()})
    if _LIVE_ANALYTICS_RE.match(cleaned):
        return ("live_analytics", {})
    return ("operational", {"cmd": cleaned})


def _normalize_flow_params(
    fn_name: str,
    source: Optional[str],
    destination: Optional[str],
    port: Optional[str],
    protocol: Optional[str],
    allow_fqdn_any: bool = True,
):
    """Validate and normalize (source, destination, port, protocol) for SP3 match checks."""
    if not source or not str(source).strip():
        return None, f"ERROR: [{fn_name}] source IP address is required."
    if not destination or not str(destination).strip():
        return None, f"ERROR: [{fn_name}] destination IP address is required."

    source_clean = str(source).strip()
    destination_clean = str(destination).strip()
    port_clean = str(port).strip() if port else "443"

    for val, label in ((source_clean, "source"), (destination_clean, "destination")):
        try:
            ipaddress.ip_address(val)
            continue
        except ValueError:
            pass
        if (
            allow_fqdn_any
            and (
                val.lower() == "any"
                or ("." in val and _FQDN_RE.match(val) and not re.fullmatch(r"[\d.]+", val))
            )
        ):
            continue
        return None, f"ERROR: [{fn_name}] Invalid {label} IP address '{val}'."

    proto_raw = str(protocol).strip().lower() if protocol else "6"
    protocol_clean = _PROTO_MAP.get(proto_raw, proto_raw)
    if not re.match(r"^\d+$", protocol_clean) or not (1 <= int(protocol_clean) <= 255):
        return None, (
            f"ERROR: [{fn_name}] Invalid protocol '{protocol}'. "
            "Must be a valid protocol number (1-255) or name ('tcp', 'udp', 'icmp')."
        )

    if protocol_clean in _PORTLESS_PROTOCOLS:
        return (source_clean, destination_clean, None, protocol_clean), None

    if not re.match(r"^\d+$", port_clean) or not (1 <= int(port_clean) <= 65535):
        return None, f"ERROR: [{fn_name}] Invalid port number '{port_clean}'. Must be 1-65535."

    return (source_clean, destination_clean, port_clean, protocol_clean), None


def _run_xml_test_dict(
    fn_name: str,
    noun: str,
    xml_cmd: str,
    target_device: Optional[str],
    no_match_msg: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Execute `<test>` XML-API query and return `(parsed_dict, None)` or `(None, error_or_msg)`."""
    try:
        client = _get_pool().get_client(target_device)
        status, result = client.execute_op(xml_cmd)
        if status != 200:
            return None, f"ERROR: [{fn_name}] PAN-OS returned HTTP {status}. {result[:500]}. NO {noun} DATA WAS RETRIEVED."
        xml_err = _extract_panos_xml_error(result)
        if xml_err:
            return None, f"ERROR: [{fn_name}] PAN-OS error: {xml_err}"
        if no_match_msg and ("No rule matched" in result or "no rule" in result.lower()):
            return None, no_match_msg
        try:
            return ToxicXmlSanitizer().parse_to_dict(result), None
        except Exception as exc:
            logger.error(f"[{fn_name}] XML parse failed: {exc}")
            return None, f"Raw {noun} Result: {result[:1000]}"
    except Exception as exc:
        return None, f"ERROR: [{fn_name}] failed. Reason: {exc}. NO {noun} DATA WAS RETRIEVED."


def _dict_or_err_to_yaml(parsed: Optional[Dict[str, Any]], msg_or_err: Optional[str]) -> str:
    if parsed is None:
        return msg_or_err or "ERROR: Empty response."
    return yaml.safe_dump(parsed, sort_keys=False, default_flow_style=False, width=120, allow_unicode=True)


def _discover_virtual_router(client, failed_vr: Optional[str] = None) -> Optional[str]:
    """Auto-discover the active virtual router name from running config or routing summary."""
    cached = getattr(client, "_cached_vr", None)
    if cached and cached.lower() != "default" and (not failed_vr or cached != failed_vr):
        return cached

    try:
        _, res_xml = client.execute_get(xpath="/config/devices/entry/network/virtual-router")
        if res_xml and not _extract_panos_xml_error(res_xml):
            root = fromstring(res_xml)
            vr_entries = (
                root.findall("./entry")
                or root.findall("./result/entry")
                or root.findall("./result/virtual-router/entry")
                or root.findall(".//virtual-router/entry")
            )
            for entry in vr_entries:
                name = entry.get("name")
                if name and name.strip() and (not failed_vr or name.strip() != failed_vr):
                    client._cached_vr = name.strip()
                    if getattr(client, "virtual_router", None) in (None, "default"):
                        client.virtual_router = client._cached_vr
                    return client._cached_vr
    except Exception as exc:
        logger.debug(f"[PolicyMath] VR auto-discovery via config failed: {exc}")

    try:
        status, res_xml = client.execute_op("show routing summary")
        if status == 200 and res_xml and not _extract_panos_xml_error(res_xml):
            root = fromstring(res_xml)
            vr_entries = root.findall("./entry") or root.findall("./result/entry") or root.findall(".//entry")
            for entry in vr_entries:
                name = entry.get("name") or entry.findtext("name")
                if name and name.strip() and (not failed_vr or name.strip() != failed_vr):
                    client._cached_vr = name.strip()
                    if getattr(client, "virtual_router", None) in (None, "default"):
                        client.virtual_router = client._cached_vr
                    return client._cached_vr
    except Exception as exc:
        logger.debug(f"[PolicyMath] VR auto-discovery via op failed: {exc}")

    return None


def _run_security_policy_dict(
    source: Optional[str],
    destination: Optional[str],
    port: str = "443",
    protocol: str = "6",
    from_zone: Optional[str] = None,
    to_zone: Optional[str] = None,
    application: Optional[str] = None,
    target_device: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    norm, err = _normalize_flow_params("test_security_policy", source, destination, port, protocol)
    if err:
        return None, err
    source_clean, destination_clean, port_clean, protocol_clean = norm

    root = Element("test")
    spm = SubElement(root, "security-policy-match")
    if from_zone and str(from_zone).strip():
        SubElement(spm, "from").text = str(from_zone).strip()
    if to_zone and str(to_zone).strip():
        SubElement(spm, "to").text = str(to_zone).strip()
    SubElement(spm, "source").text = source_clean
    SubElement(spm, "destination").text = destination_clean
    SubElement(spm, "protocol").text = protocol_clean
    if port_clean is not None:
        SubElement(spm, "destination-port").text = port_clean
    if application and str(application).strip():
        SubElement(spm, "application").text = str(application).strip()
    xml_cmd = tostring(root, encoding="unicode")

    logger.info(
        f"[PolicyMath] Security match: {source_clean} -> {destination_clean}:{port_clean or 'any'}/proto={protocol_clean}"
    )
    return _run_xml_test_dict("test_security_policy", "POLICY", xml_cmd, target_device)


def test_security_policy(
    source: Optional[str] = None,
    destination: Optional[str] = None,
    port: str = "443",
    protocol: str = "6",
    from_zone: Optional[str] = None,
    to_zone: Optional[str] = None,
    application: Optional[str] = None,
    target_device: Optional[str] = None,
) -> str:
    """Evaluate a 5-tuple against the firewall's committed Security Policy rulebase."""
    parsed, err = _run_security_policy_dict(
        source=source,
        destination=destination,
        port=port,
        protocol=protocol,
        from_zone=from_zone,
        to_zone=to_zone,
        application=application,
        target_device=target_device,
    )
    return _dict_or_err_to_yaml(parsed, err)


def _run_routing_fib_dict(
    ip: Optional[str],
    virtual_router: str = "default",
    target_device: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if not ip or not str(ip).strip():
        return None, "ERROR: [test_routing_fib] IP address cannot be empty."
    ip_clean = str(ip).strip()

    try:
        client = _get_pool().get_client(target_device)

        configured_vr = getattr(client, "virtual_router", None) or getattr(client, "_cached_vr", None)
        if virtual_router and isinstance(virtual_router, str) and virtual_router.strip() and virtual_router.strip().lower() != "default":
            vr_clean = virtual_router.strip()
        elif isinstance(configured_vr, str) and configured_vr.strip():
            vr_clean = configured_vr.strip()
        else:
            vr_clean = "default"

        def _build_fib_xml(vr_name: str) -> str:
            root = Element("test")
            fib = SubElement(SubElement(root, "routing"), "fib-lookup")
            SubElement(fib, "virtual-router").text = vr_name
            SubElement(fib, "ip").text = ip_clean
            return tostring(root, encoding="unicode")

        logger.info(f"[PolicyMath] FIB lookup: IP={ip_clean} VR={vr_clean} on {target_device or 'default'}")
        status, result = client.execute_op(_build_fib_xml(vr_clean))

        if (status != 200 or _extract_panos_xml_error(result)) and (
            "invalid virtual-router" in result.lower() or "virtual-router is invalid" in result.lower()
        ):
            discovered_vr = _discover_virtual_router(client, failed_vr=vr_clean)
            if discovered_vr and discovered_vr != vr_clean:
                logger.info(f"[PolicyMath] Auto-resolved virtual-router '{discovered_vr}' (was '{vr_clean}')")
                status, result = client.execute_op(_build_fib_xml(discovered_vr))

        if status != 200:
            return None, f"ERROR: [test_routing_fib] PAN-OS returned HTTP {status}. {result[:500]}. NO ROUTE DATA WAS RETRIEVED."
        xml_err = _extract_panos_xml_error(result)
        if xml_err:
            return None, f"ERROR: [test_routing_fib] PAN-OS error: {xml_err}"
        return ToxicXmlSanitizer().parse_to_dict(result), None
    except Exception as exc:
        return None, f"ERROR: [test_routing_fib] failed. Reason: {exc}. NO ROUTE DATA WAS RETRIEVED."


def test_routing_fib(
    ip: Optional[str] = None,
    virtual_router: str = "default",
    target_device: Optional[str] = None,
) -> str:
    """Query the firewall's virtual-router FIB (`<test><routing><fib-lookup>`) for `ip`."""
    parsed, err = _run_routing_fib_dict(ip=ip, virtual_router=virtual_router, target_device=target_device)
    return _dict_or_err_to_yaml(parsed, err)


def _run_pbf_policy_dict(
    source: Optional[str],
    destination: Optional[str],
    destination_port: str = "443",
    protocol: str = "6",
    from_zone: Optional[str] = None,
    application: Optional[str] = None,
    target_device: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    norm, err = _normalize_flow_params("test_pbf_policy", source, destination, destination_port, protocol)
    if err:
        return None, err
    source_clean, destination_clean, port_clean, protocol_clean = norm

    root = Element("test")
    pbf = SubElement(root, "pbf-policy-match")
    if from_zone and str(from_zone).strip():
        SubElement(pbf, "from").text = str(from_zone).strip()
    SubElement(pbf, "source").text = source_clean
    SubElement(pbf, "destination").text = destination_clean
    SubElement(pbf, "protocol").text = protocol_clean
    if port_clean is not None:
        SubElement(pbf, "destination-port").text = port_clean
    if application and str(application).strip():
        SubElement(pbf, "application").text = str(application).strip()

    xml_cmd = tostring(root, encoding="unicode")
    return _run_xml_test_dict(
        "test_pbf_policy",
        "PBF",
        xml_cmd,
        target_device,
        no_match_msg="PBF Policy Match: No PBF rule matched. Traffic falls through to standard Virtual Router FIB routing.",
    )


def test_pbf_policy(
    source: Optional[str] = None,
    destination: Optional[str] = None,
    destination_port: str = "443",
    protocol: str = "6",
    from_zone: Optional[str] = None,
    application: Optional[str] = None,
    target_device: Optional[str] = None,
) -> str:
    """Evaluate a packet against Policy-Based Forwarding (`test pbf-policy-match`)."""
    parsed, err = _run_pbf_policy_dict(
        source=source,
        destination=destination,
        destination_port=destination_port,
        protocol=protocol,
        from_zone=from_zone,
        application=application,
        target_device=target_device,
    )
    return _dict_or_err_to_yaml(parsed, err)


def _run_nat_policy_dict(
    source: str,
    destination: str,
    port: str,
    protocol: str = "6",
    from_zone: Optional[str] = None,
    to_zone: Optional[str] = None,
    to_interface: Optional[str] = None,
    target_device: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    norm, err = _normalize_flow_params("test_nat_policy", source, destination, port, protocol)
    if err:
        return None, err
    source_clean, destination_clean, port_clean, protocol_clean = norm

    root = Element("test")
    npm = SubElement(root, "nat-policy-match")
    if from_zone and str(from_zone).strip():
        SubElement(npm, "from").text = str(from_zone).strip()
    if to_zone and str(to_zone).strip():
        SubElement(npm, "to").text = str(to_zone).strip()
    SubElement(npm, "source").text = source_clean
    SubElement(npm, "destination").text = destination_clean
    if port_clean is not None:
        SubElement(npm, "destination-port").text = port_clean
    SubElement(npm, "protocol").text = protocol_clean
    if to_interface and str(to_interface).strip():
        SubElement(npm, "to-interface").text = str(to_interface).strip()

    xml_cmd = tostring(root, encoding="unicode")
    return _run_xml_test_dict("test_nat_policy", "NAT", xml_cmd, target_device)


def test_nat_policy(
    source: str,
    destination: str,
    port: str,
    protocol: str = "6",
    from_zone: Optional[str] = None,
    to_zone: Optional[str] = None,
    to_interface: Optional[str] = None,
    target_device: Optional[str] = None,
) -> str:
    """Evaluate a packet against the NAT Policy rulebase (`test nat-policy-match`)."""
    parsed, err = _run_nat_policy_dict(
        source=source,
        destination=destination,
        port=port,
        protocol=protocol,
        from_zone=from_zone,
        to_zone=to_zone,
        to_interface=to_interface,
        target_device=target_device,
    )
    return _dict_or_err_to_yaml(parsed, err)


def _find_yaml_val(obj: Any, key: str) -> Any:
    if isinstance(obj, dict):
        if key in obj and obj[key] not in (None, ""):
            return obj[key]
        for v in obj.values():
            found = _find_yaml_val(v, key)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for item in obj:
            found = _find_yaml_val(item, key)
            if found is not None:
                return found
    return None


def _extract_ip_addr(raw: Any) -> Optional[str]:
    """Extract and validate IPv4/IPv6 from bare IP, CIDR, `v4:port`, or `[v6]:port`."""
    s = str(raw or "").strip()
    if not s:
        return None
    if s.startswith("["):
        end = s.find("]")
        if end > 1:
            s = s[1:end]
    if "/" in s:
        s = s.split("/", 1)[0].strip()
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        pass
    if s.count(":") == 1:
        host, maybe_port = s.split(":", 1)
        if maybe_port.isdigit():
            try:
                return str(ipaddress.ip_address(host.strip()))
            except ValueError:
                pass
    return None


_TRANSLATE_TO_DST_RE = re.compile(r"translate[_-]to[_-]dst\s*[:=]\s*([^\s,;]+)", re.IGNORECASE)


def _extract_dnat_ip(obj: Any, source_ip: str, dest_ip: str) -> Optional[str]:
    """Extract DNAT translated destination while ignoring SNAT subtrees and `translate_to_src`."""
    snat_skip = frozenset({
        "source-translation",
        "src-translation",
        "source_translation",
        "dynamic-ip-and-port",
        "dynamic-ip",
        "static-ip",
        "translated-source",
        "translate-to-src",
        "translate_to_src",
        "source",
        "src",
    })
    dnat_keys = ("translated-destination", "destination-translation", "destination", "dst", "ip")
    src_norm = _extract_ip_addr(source_ip) or source_ip
    dst_norm = _extract_ip_addr(dest_ip) or dest_ip

    def _valid_dnat(raw_val: Any) -> Optional[str]:
        ip_cand = _extract_ip_addr(raw_val)
        if ip_cand and ip_cand != dst_norm and ip_cand != src_norm:
            return ip_cand
        return None

    def _walk(node: Any) -> Optional[str]:
        if isinstance(node, dict):
            for dkey in dnat_keys:
                if dkey in node:
                    val = node[dkey]
                    if isinstance(val, str):
                        cand = _valid_dnat(val)
                        if cand:
                            return cand
            for k, v in node.items():
                if str(k).lower() in snat_skip:
                    continue
                found = _walk(v)
                if found:
                    return found
        elif isinstance(node, list):
            for item in node:
                found = _walk(item)
                if found:
                    return found
        elif isinstance(node, str):
            for m in _TRANSLATE_TO_DST_RE.finditer(node):
                cand = _valid_dnat(m.group(1))
                if cand:
                    return cand
        return None

    return _walk(obj)


def _fetch_interface_zone_map(target_device: Optional[str] = None) -> Dict[str, str]:
    if_to_zone: Dict[str, str] = {}
    try:
        client = _get_pool().get_client(target_device)
        status, xml_out = client.execute_op("<show><interface>all</interface></show>")
        if status == 200 and xml_out and not _extract_panos_xml_error(xml_out):
            root = fromstring(xml_out)
            for entry in root.findall(".//ifnet/entry"):
                name = entry.findtext("name")
                zone = entry.findtext("zone")
                if name and zone and name.strip() and zone.strip():
                    if_to_zone[name.strip()] = zone.strip()
    except Exception as exc:
        logger.debug(f"[PacketWalk] Interface-to-zone lookup skipped: {exc}")
    return if_to_zone


def _extract_rule_name(data: Any) -> Optional[str]:
    """Extract matched rule name across `<rule>`, `<rules><entry name=...>`, or `<entry name=...>` shapes."""
    if not isinstance(data, dict):
        return None
    for candidate_key in ("rule", "rules", "entry"):
        val = _find_yaml_val(data, candidate_key)
        if isinstance(val, str) and val.strip():
            return val.strip()
        if isinstance(val, list) and val:
            val = val[0]
        if isinstance(val, dict):
            nested = val.get("entry") or val
            if isinstance(nested, list) and nested:
                nested = nested[0]
            if isinstance(nested, dict):
                for name_key in ("@name", "name", "rule", "entry"):
                    nv = nested.get(name_key)
                    if isinstance(nv, str) and nv.strip():
                        return nv.strip()
    return None


def test_packet_walk(
    source: Optional[str] = None,
    destination: Optional[str] = None,
    port: str = "443",
    protocol: str = "6",
    from_zone: Optional[str] = None,
    to_zone: Optional[str] = None,
    application: Optional[str] = None,
    virtual_router: str = "default",
    target_device: Optional[str] = None,
) -> str:
    """
    Execute a live 6-stage PAN-OS SP3 packet walk across `dp0` simulation primitives:
    Ingress FIB -> PBF -> Pre-NAT FIB -> NAT -> Post-DNAT FIB Zone Re-Lookup ->
    Security Policy (Pre-NAT Destination IP + Post-NAT Destination Zone).
    """
    norm, err = _normalize_flow_params(
        "test_packet_walk", source, destination, port, protocol, allow_fqdn_any=False
    )
    if err:
        return err
    source_clean, destination_clean, port_clean, protocol_clean = norm

    if_to_zone = _fetch_interface_zone_map(target_device)

    ingress_fib_data, _ = _run_routing_fib_dict(ip=source_clean, virtual_router=virtual_router, target_device=target_device)
    ingress_intf = _find_yaml_val(ingress_fib_data, "interface") or _find_yaml_val(ingress_fib_data, "egress-interface")
    resolved_from_zone = (from_zone.strip() if from_zone and str(from_zone).strip() else None) or (
        if_to_zone.get(str(ingress_intf)) if ingress_intf else None
    )

    pbf_data, _ = _run_pbf_policy_dict(
        source=source_clean,
        destination=destination_clean,
        destination_port=port_clean,
        protocol=protocol_clean,
        from_zone=resolved_from_zone,
        application=application,
        target_device=target_device,
    )
    pbf_rule = _extract_rule_name(pbf_data)
    pbf_action = str(_find_yaml_val(pbf_data, "action") or "").strip().lower() if isinstance(pbf_data, dict) else ""
    pbf_egress_intf = (
        (_find_yaml_val(pbf_data, "egress-interface") or _find_yaml_val(pbf_data, "interface"))
        if isinstance(pbf_data, dict)
        else None
    )

    if pbf_action == "discard":
        walk_summary = {
            "packet_walk": {
                "flow": {
                    "source": source_clean,
                    "destination": destination_clean,
                    "effective_post_nat_destination": destination_clean,
                    "port": port_clean if port_clean is not None else "n/a",
                    "protocol": protocol_clean,
                    "application": application or "any",
                },
                "ingress_stage": {
                    "ingress_interface": ingress_intf or "unknown",
                    "from_zone": resolved_from_zone or "any",
                },
                "pbf_stage": {
                    "matched_rule": pbf_rule or "none",
                    "action": "discard",
                    "override_egress_interface": pbf_egress_intf or "none",
                },
                "security_policy_stage": {
                    "evaluated_from_zone": resolved_from_zone or "any",
                    "evaluated_to_zone": "none",
                    "evaluated_destination_ip": destination_clean,
                    "rule": f"halted-by-pbf-discard ({pbf_rule or 'unnamed'})",
                    "action": "discard",
                    "index": None,
                },
            }
        }
        return yaml.safe_dump(walk_summary, sort_keys=False)

    pre_fib_data, pre_fib_err = _run_routing_fib_dict(
        ip=destination_clean, virtual_router=virtual_router, target_device=target_device
    )
    if pre_fib_data is None and not pbf_egress_intf:
        return pre_fib_err or "ERROR: [test_packet_walk] Pre-NAT FIB lookup failed."
    pre_fib_intf = (
        (_find_yaml_val(pre_fib_data, "interface") or _find_yaml_val(pre_fib_data, "egress-interface"))
        if isinstance(pre_fib_data, dict)
        else None
    )
    pre_fib_nh = (
        (
            _find_yaml_val(pre_fib_data, "next-hop")
            or _find_yaml_val(pre_fib_data, "nexthop")
            or _find_yaml_val(pre_fib_data, "ip")
        )
        if isinstance(pre_fib_data, dict)
        else None
    )
    effective_pre_nat_intf = str(pbf_egress_intf or pre_fib_intf or "") or None
    pre_nat_to_zone = if_to_zone.get(effective_pre_nat_intf) if effective_pre_nat_intf else None

    nat_data, _ = _run_nat_policy_dict(
        source=source_clean,
        destination=destination_clean,
        port=port_clean,
        protocol=protocol_clean,
        from_zone=resolved_from_zone,
        to_zone=pre_nat_to_zone,
        to_interface=effective_pre_nat_intf,
        target_device=target_device,
    )
    nat_rule = _extract_rule_name(nat_data)

    translated_dst_ip = _extract_dnat_ip(nat_data, source_clean, destination_clean) if isinstance(nat_data, dict) else None

    post_fib_intf = effective_pre_nat_intf
    post_fib_nh = pre_fib_nh
    if translated_dst_ip:
        post_fib_data, _ = _run_routing_fib_dict(
            ip=translated_dst_ip, virtual_router=virtual_router, target_device=target_device
        )
        if post_fib_data is not None:
            post_fib_intf = (
                _find_yaml_val(post_fib_data, "interface")
                or _find_yaml_val(post_fib_data, "egress-interface")
                or effective_pre_nat_intf
            )
            post_fib_nh = (
                _find_yaml_val(post_fib_data, "next-hop")
                or _find_yaml_val(post_fib_data, "nexthop")
                or _find_yaml_val(post_fib_data, "ip")
                or pre_fib_nh
            )

    resolved_to_zone = (to_zone.strip() if to_zone and str(to_zone).strip() else None) or (
        if_to_zone.get(str(post_fib_intf)) if post_fib_intf else pre_nat_to_zone
    )

    sec_data, sec_err = _run_security_policy_dict(
        source=source_clean,
        destination=destination_clean,
        port=port_clean,
        protocol=protocol_clean,
        from_zone=resolved_from_zone,
        to_zone=resolved_to_zone,
        application=application,
        target_device=target_device,
    )
    if sec_data is None:
        return sec_err or "ERROR: [test_packet_walk] Security policy match failed."
    sec_rule = _extract_rule_name(sec_data)
    sec_action = _find_yaml_val(sec_data, "action")
    sec_index = _find_yaml_val(sec_data, "index") or _find_yaml_val(sec_data, "rule-idx")

    walk_summary = {
        "packet_walk": {
            "flow": {
                "source": source_clean,
                "destination": destination_clean,
                "effective_post_nat_destination": translated_dst_ip or destination_clean,
                "port": port_clean if port_clean is not None else "n/a",
                "protocol": protocol_clean,
                "application": application or "any",
            },
            "ingress_stage": {
                "ingress_interface": ingress_intf or "unknown",
                "from_zone": resolved_from_zone or "any",
            },
            "pbf_stage": {
                "matched_rule": pbf_rule or "none",
                "action": pbf_action or ("forward" if pbf_rule else "none"),
                "override_egress_interface": pbf_egress_intf or "none",
            },
            "pre_nat_fib_stage": {
                "egress_interface": pre_fib_intf or ("bypassed (pbf)" if pbf_egress_intf else "unknown"),
                "next_hop": pre_fib_nh or "0.0.0.0",
                "egress_zone": pre_nat_to_zone or "unknown",
            },
            "nat_stage": {
                "rule": nat_rule,
                "translated_destination": translated_dst_ip,
                "dnat_detected": bool(translated_dst_ip),
            },
            "post_nat_routing_stage": {
                "post_nat_fib_performed": bool(translated_dst_ip),
                "egress_interface": post_fib_intf or "unknown",
                "next_hop": post_fib_nh or "0.0.0.0",
                "final_to_zone": resolved_to_zone or "any",
            },
            "security_policy_stage": {
                "evaluated_from_zone": resolved_from_zone or "any",
                "evaluated_to_zone": resolved_to_zone or "any",
                "evaluated_destination_ip": destination_clean,
                "rule": sec_rule or "interzone-default/unmatched",
                "action": sec_action or "unknown",
                "index": sec_index,
            },
        }
    }
    return yaml.safe_dump(walk_summary, sort_keys=False)


def _parse_global_counters(xml_text: str) -> Dict[str, Dict[str, Any]]:
    """Parse `show counter global` XML into `{name: {value, category, severity, desc}}`, summing multi-DP entries."""
    counters: Dict[str, Dict[str, Any]] = {}
    root = fromstring(xml_text)
    for ent in root.findall(".//counters/entry") or root.findall(".//entry"):
        name = (ent.findtext("name") or ent.attrib.get("name") or "").strip()
        val_raw = (ent.findtext("value") or "").strip()
        if not name or not val_raw.isdigit():
            continue
        val_int = int(val_raw)
        if name in counters:
            counters[name]["value"] += val_int
            continue
        counters[name] = {
            "value": val_int,
            "category": (ent.findtext("category") or "").strip(),
            "severity": (ent.findtext("severity") or "").strip(),
            "desc": (ent.findtext("desc") or "").strip(),
        }
    return counters


def get_counter_delta(
    aspect: str = "drop",
    window_sec: float = 3.0,
    target_device: Optional[str] = None,
) -> str:
    """
    Compute read-only `t1 - t0` global counter deltas in Python without invoking PAN-OS
    `delta yes` (which mutates shared firewall delta state).
    """
    aspect_clean = (aspect or "drop").strip().lower()
    if not _COUNTER_ASPECT_RE.match(aspect_clean):
        return f"ERROR: [get_counter_delta] Invalid counter aspect '{aspect}'."
    try:
        win = max(1.0, min(10.0, float(window_sec)))
    except (TypeError, ValueError):
        return f"ERROR: [get_counter_delta] Invalid window_sec '{window_sec}'."

    filter_key = "severity" if aspect_clean in ("drop", "error", "warn", "info") else "aspect"
    cmd = f'show counter global filter {filter_key} "{aspect_clean}"'
    try:
        client = _get_pool().get_client(target_device)
        st0, xml0 = client.execute_op(cmd)
        if st0 != 200:
            return f"ERROR: [get_counter_delta] Initial poll failed: HTTP {st0} - {xml0[:200]}"
        err0 = _extract_panos_xml_error(xml0)
        if err0:
            return f"ERROR: [get_counter_delta] PAN-OS error: {err0}"
        c0 = _parse_global_counters(xml0)

        t0 = time.monotonic()
        time.sleep(win)

        st1, xml1 = client.execute_op(cmd)
        t1 = time.monotonic()
        if st1 != 200:
            return f"ERROR: [get_counter_delta] Second poll failed: HTTP {st1} - {xml1[:200]}"
        err1 = _extract_panos_xml_error(xml1)
        if err1:
            return f"ERROR: [get_counter_delta] PAN-OS error: {err1}"
        c1 = _parse_global_counters(xml1)
    except Exception as exc:
        return f"ERROR: [get_counter_delta] failed: {exc}"

    elapsed = t1 - t0
    denom = elapsed if elapsed >= 0.05 else win

    deltas = []
    for name, info1 in c1.items():
        v0 = c0.get(name, {}).get("value", 0)
        diff = info1["value"] - v0
        if diff > 0:
            entry: Dict[str, Any] = {
                "name": name,
                "delta": diff,
                "rate_per_sec": round(diff / denom, 2),
                "category": info1["category"],
                "severity": info1["severity"],
            }
            if info1["desc"]:
                entry["desc"] = info1["desc"]
            deltas.append(entry)

    deltas.sort(key=lambda item: item["delta"], reverse=True)
    if not deltas:
        return yaml.safe_dump(
            {
                "counter_delta": {
                    "aspect": aspect_clean,
                    "window_sec": win,
                    "nonzero_count": 0,
                    "note": "No counter increments observed during sampling window.",
                }
            },
            sort_keys=False,
        )

    return yaml.safe_dump(
        {
            "counter_delta": {
                "aspect": aspect_clean,
                "window_sec": win,
                "nonzero_count": len(deltas),
                "counters": deltas,
            }
        },
        sort_keys=False,
        width=120,
        allow_unicode=True,
    )


def execute_operational_command(cmd: str, target_device: Optional[str] = None) -> str:
    """
    Execute an allowlisted PAN-OS operational CLI command (`show`, `test`, `find command`, `ping`,
    `traceroute`) and return compact YAML output.
    """
    if not cmd or not isinstance(cmd, str):
        return "ERROR: [execute_operational_command] Command cannot be empty."

    from core.panos.logs import (
        compact_log_or_session_xml,
        execute_live_app_analytics,
        execute_log_query,
        execute_report_discovery,
        execute_report_query,
    )

    policy_mode = os.getenv("POLICY_MODE", "READ_ONLY").strip().upper() or "READ_ONLY"
    is_allowed, reason = CommandFilter.is_allowed(cmd, policy_mode=policy_mode)
    if not is_allowed:
        return f"SECURITY INTERCEPTOR: {reason}"

    route_kind, route_args = _route_operational_cli(cmd)
    if route_kind == "log_query":
        return execute_log_query(
            log_type=route_args["log_type"],
            filter_query=route_args.get("filter_query"),
            limit=20,
            target_device=target_device,
        )
    if route_kind == "report_query":
        rep = route_args["report_type"]
        if rep == "predefined":
            return execute_report_discovery(target_device=target_device)
        return execute_report_query(report_type=rep, target_device=target_device)
    if route_kind == "live_analytics":
        return execute_live_app_analytics(target_device=target_device)

    effective_cmd = route_args["cmd"]
    cmd_lower = effective_cmd.lower()

    if re.search(r"\bshow\s+session\s+all\b", cmd_lower) and not _has_narrow_session_filter(cmd_lower):
        active_cnt = -1
        try:
            probe_client = _get_pool().get_client(target_device)
            st_si, si_xml = probe_client.execute_op("show session info")
            if st_si == 200 and si_xml and not _extract_panos_xml_error(si_xml):
                na_el = fromstring(si_xml).find(".//num-active")
                if na_el is not None and na_el.text and na_el.text.strip().isdigit():
                    active_cnt = int(na_el.text.strip())
        except Exception as si_err:
            logger.debug(f"[Ops] Session count probe skipped: {si_err}")

        if active_cnt < 0 or active_cnt > 2000:
            if not confirm_unbounded_session_dump(effective_cmd, active_cnt, target_device):
                count_note = f"{active_cnt} active sessions > 2,000 limit" if active_cnt > 2000 else "session count unknown"
                return (
                    f"HITL DENIED: Unbounded 'show session all' ({count_note}) rejected. "
                    "Provide a filter (e.g. 'show session all filter source <ip>')."
                )

    is_unbounded_user_dump = bool(
        re.search(r"\bshow\s+user\s+ip-user-mapping\s+all\b", cmd_lower)
        or (
            re.search(r"\bshow\s+global-protect-gateway\s+(?:current-user|previous-user)\b", cmd_lower)
            and not re.search(r"\b(?:user|gateway)\s+\S+", cmd_lower)
        )
    )
    if is_unbounded_user_dump and not confirm_unbounded_session_dump(effective_cmd, -1, target_device):
        return f"HITL DENIED: Unbounded PII dump '{effective_cmd}' rejected."

    logger.info(f"Executing OP on {target_device or 'default'}: {effective_cmd}")

    try:
        client = _get_pool().get_client(target_device)
        status, result = client.execute_op(effective_cmd)
        if status != 200:
            return f"PAN-OS API Error: HTTP {status} - {result[:200]}"

        xml_err = _extract_panos_xml_error(result)
        if xml_err:
            return f"ERROR: [execute_operational_command] PAN-OS error for '{effective_cmd}': {xml_err}"

        try:
            if re.search(r"\bshow\s+session\s+all\b", cmd_lower):
                return compact_log_or_session_xml(result, kind="session")
            return ToxicXmlSanitizer().convert_string(result)
        except Exception as conv_err:
            logger.error(f"XML->YAML conversion failed: {conv_err}")
            return f"Conversion Error: {conv_err}"
    except Exception as exc:
        return f"ERROR: [execute_operational_command] for '{cmd}' failed. Reason: {exc}. NO OPERATIONAL DATA WAS RETRIEVED."
