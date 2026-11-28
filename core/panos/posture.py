"""
PAN-OS Read-Only Posture Inspection Tools.

Exposes fleet inventory, real-time session/CPU telemetry, RAM dynamic IP-to-tag bindings,
installed predefined/custom App-ID definitions, and rulebase hit counts.
"""

from datetime import datetime, timezone
import logging
import re
from typing import Any, Dict, List, Optional
import xml.etree.ElementTree as ET
from xml.etree.ElementTree import Element, SubElement, fromstring, tostring
import yaml

from core.panos.client import PanOSClientPool, extract_panos_xml_error

logger = logging.getLogger(__name__)

_VALID_HIT_COUNT_STYLES = frozenset({
    "security",
    "nat",
    "pbf",
    "decryption",
    "application-override",
    "dos",
    "qos",
    "sdwan",
    "authentication",
    "tunnel-inspect",
})


def parse_predefined_app_xml(xml_text: str, app_name: str = "") -> Optional[Dict[str, Any]]:
    """Parse `/config/predefined/application/entry` XML into default ports, `depends-on`, `implicit-use`, and risk."""
    if not xml_text or not str(xml_text).strip():
        return None
    try:
        root = fromstring(xml_text)
    except ET.ParseError:
        return None

    entry = root.find(".//entry")
    if entry is None:
        return None

    resolved_name = (entry.attrib.get("name") or app_name or "").strip()
    raw_ports: List[str] = [
        m.text.strip() for m in entry.findall("./default/port/member") if m.text and m.text.strip()
    ]
    depends_on = [m.text.strip() for m in entry.findall("./use-applications/member") if m.text and m.text.strip()]
    implicit_use = [m.text.strip() for m in entry.findall("./implicit-use-applications/member") if m.text and m.text.strip()]
    container_apps = [m.text.strip() for m in entry.findall("./functions/member") if m.text and m.text.strip()]

    return {
        "name": resolved_name,
        "is_container": bool(container_apps),
        "category": (entry.findtext("category") or "").strip(),
        "subcategory": (entry.findtext("subcategory") or "").strip(),
        "technology": (entry.findtext("technology") or "").strip(),
        "risk": (entry.findtext("risk") or "").strip(),
        "parent_app": (entry.findtext("parent-app") or "").strip(),
        "default_ports": raw_ports,
        "depends_on": depends_on,
        "implicit_use": implicit_use,
        "container_members": container_apps,
        "tunnel_other_app": (entry.findtext("tunnel-other-application") or "no").strip(),
        "evasive": (entry.findtext("evasive-behavior") or "no").strip(),
        "known_vulnerability": (entry.findtext("has-known-vulnerability") or "no").strip(),
    }


def get_device_inventory(target_device: Optional[str] = None) -> str:
    """Return the configured fleet inventory of managed firewalls and connection status."""
    try:
        devices = PanOSClientPool.get_instance().get_device_info()
    except Exception as exc:
        logger.error(f"[Inventory] Failed to load devices: {exc}", exc_info=True)
        return f"ERROR: [get_device_inventory] Failed to query device inventory: {exc}"

    if not devices:
        return "No firewalls registered. Add devices to config/devices.yaml."

    output = ["--- MANAGED FIREWALL INVENTORY ---"]
    for d in devices:
        status = "CONNECTED" if d.get("connected") else "AVAILABLE"
        default = " (DEFAULT)" if d.get("default") else ""
        output.append(f"  {d.get('name', 'unknown')}: {d.get('label', '')} @ {d.get('ip', 'unknown')} [{status}]{default}")
    output.append(f"\nTotal: {len(devices)} device(s)")
    output.append("Use target_device argument to specify which firewall to query.")
    return "\n".join(output)


def get_telemetry_snapshot(target_device: Optional[str] = None) -> str:
    """Capture a real-time YAML snapshot of active sessions, CPS, throughput, CPU, and HA role."""
    stats: Dict[str, Any] = {
        "active_sessions": 0,
        "mgmt_cpu": 0.0,
        "data_cpu": 0.0,
        "cps": 0,
        "throughput_kbps": 0,
    }

    try:
        client = PanOSClientPool.get_instance().get_client(target_device)

        sess_status, sess_xml = client.execute_op("show session info")
        if sess_status == 200 and sess_xml and not extract_panos_xml_error(sess_xml):
            try:
                root = fromstring(sess_xml)
                num_active = root.find(".//num-active")
                if num_active is not None and num_active.text:
                    stats["active_sessions"] = int(num_active.text.strip())
                cps = root.find(".//cps")
                if cps is not None and cps.text:
                    stats["cps"] = int(cps.text.strip())
                kbps = root.find(".//kbps")
                if kbps is not None and kbps.text:
                    stats["throughput_kbps"] = int(kbps.text.strip())
            except (ET.ParseError, ValueError, TypeError, AttributeError):
                pass

        res_status, res_out = client.execute_op("show system resources")
        if res_status == 200 and res_out:
            matches = re.findall(r"load average:\s*(\d+\.\d+)", res_out)
            if matches:
                stats["mgmt_cpu"] = float(matches[0])
            dp_matches = re.findall(r"Cpu\(s\):\s*(\d+\.\d+)%us", res_out)
            if dp_matches:
                stats["data_cpu"] = float(dp_matches[0])

        dp_status, dp_xml = client.execute_op(
            "<show><running><resource-monitor><second><last>1</last></second></resource-monitor></running></show>"
        )
        if dp_status == 200 and dp_xml and not extract_panos_xml_error(dp_xml):
            try:
                dp_root = fromstring(dp_xml)
                vals = [
                    float(v.text.strip())
                    for v in dp_root.findall(".//cpu-load-average/entry/value")
                    if v.text and v.text.strip().replace(".", "", 1).isdigit()
                ]
                if vals:
                    stats["data_cpu"] = round(max(vals), 1)
            except (ET.ParseError, ValueError, TypeError):
                pass

        if stats["active_sessions"] == 0:
            try:
                ha_st, ha_xml = client.execute_op("<show><high-availability><state/></high-availability></show>")
                if ha_st == 200 and ha_xml:
                    ha_root = fromstring(ha_xml)
                    ha_en = (ha_root.findtext(".//enabled") or "").strip().lower()
                    ha_role = (ha_root.findtext(".//local-info/state") or ha_root.findtext(".//state") or "").strip().lower()
                    if ha_en == "yes" and ha_role:
                        stats["ha_role"] = ha_role
            except (ET.ParseError, AttributeError, ValueError):
                pass

    except Exception as exc:
        logger.error(f"[Telemetry] Snapshot failed: {exc}", exc_info=True)
        return f"ERROR: [get_telemetry_snapshot] failed: {exc}"

    return yaml.safe_dump({"telemetry_snapshot": stats}, sort_keys=False)


def get_registered_tags(target_device: Optional[str] = None) -> str:
    """Read all active runtime IP-to-tag registrations (`show object registered-ip all`) in PAN-OS RAM."""
    try:
        client = PanOSClientPool.get_instance().get_client(target_device)
        status, xml_out = client.execute_op("<show><object><registered-ip><all/></registered-ip></object></show>")
        if status != 200:
            return f"ERROR: [get_registered_tags] PAN-OS returned status {status}: {xml_out[:400]}"
        xml_err = extract_panos_xml_error(xml_out)
        if xml_err:
            return f"ERROR: [get_registered_tags] PAN-OS error: {xml_err}"
        if not xml_out or ("<entry" not in xml_out and "<count>0</count>" in xml_out):
            return "Registered Dynamic Tags: 0 entries currently in RAM."
        try:
            root = fromstring(xml_out)
            entries = root.findall(".//entry")
            if not entries:
                return "Registered Dynamic Tags: 0 entries currently in RAM."
            lines = [f"Registered Dynamic Tags in RAM ({len(entries)} IP entries):"]
            for ent in entries[:250]:
                ip_attr = ent.attrib.get("ip", "unknown")
                members = [m.text.strip() for m in ent.findall(".//tag/member") if m.text and m.text.strip()]
                lines.append(f"  - {ip_attr}: [{', '.join(members)}]")
            if len(entries) > 250:
                lines.append(f"  ... (+{len(entries) - 250} additional registered IPs)")
            return "\n".join(lines)
        except Exception:
            return f"Registered Dynamic Tags (RAM XML):\n{xml_out[:8000]}"
    except Exception as exc:
        return f"ERROR: [get_registered_tags] failed. Reason: {exc}"


def inspect_app_id(app_names: str, target_device: Optional[str] = None) -> str:
    """Inspect installed PAN-OS App-ID definitions via targeted single-entry XML-API lookup."""
    names = [re.sub(r"[^A-Za-z0-9_.\-]", "", x.strip()) for x in (app_names or "").split(",") if x.strip()]
    names = [n for n in names if n][:10]
    if not names:
        return "ERROR: [inspect_app_id] Provide at least one valid App-ID name (e.g. 'slack-base')."

    try:
        client = PanOSClientPool.get_instance().get_client(target_device)
    except Exception as exc:
        return f"ERROR: [inspect_app_id] Failed to acquire client: {exc}"

    vsys_name = (getattr(client, "vsys", "vsys1") or "vsys1").strip()
    records = []
    missing = []
    for app_n in names:
        parsed_rec = None
        xpaths = [
            f"/config/predefined/application/entry[@name='{app_n}']",
            f"/config/predefined/application-container/entry[@name='{app_n}']",
            f"/config/devices/entry/vsys/entry[@name='{vsys_name}']/application/entry[@name='{app_n}']",
        ]
        if vsys_name == "vsys1":
            xpaths.append(f"/config/devices/entry/vsys/entry/application/entry[@name='{app_n}']")
        for xp in xpaths:
            try:
                st, xml_s = client.execute_get(xp)
                if st == 200 and xml_s and "<entry" in xml_s:
                    parsed_rec = parse_predefined_app_xml(xml_s, app_name=app_n)
                    if parsed_rec is not None:
                        parsed_rec["source_xpath"] = xp
                        break
            except Exception:
                continue
        if parsed_rec is not None:
            out_rec = {k: v for k, v in parsed_rec.items() if v not in ("", [], False)}
            explicit_req = [
                d for d in parsed_rec.get("depends_on", [])
                if d.lower() not in {i.lower() for i in parsed_rec.get("implicit_use", [])}
            ]
            if explicit_req:
                out_rec["explicit_rule_dependencies_required"] = explicit_req
            records.append(out_rec)
        else:
            missing.append(app_n)

    payload_doc: Dict[str, Any] = {"app_id_definitions": records}
    if missing:
        payload_doc["not_found"] = missing
    return yaml.safe_dump(payload_doc, sort_keys=False)


def _fmt_epoch_utc(raw_epoch: Optional[str]) -> str:
    txt = (raw_epoch or "").strip()
    if not txt or not txt.isdigit() or int(txt) <= 0:
        return "never"
    try:
        return datetime.fromtimestamp(int(txt), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return txt


def get_rule_hit_counts(
    rule_base: str = "security",
    rule_name: str = "",
    vsys: str = "",
    target_device: Optional[str] = None,
) -> str:
    """Query live PAN-OS rulebase hit counts and first/last-hit UTC timestamps (`<show><rule-hit-count>`)."""
    style = (rule_base or "security").strip().lower()
    if style not in _VALID_HIT_COUNT_STYLES:
        return (
            f"ERROR: [get_rule_hit_counts] Invalid rule_base '{rule_base}'. "
            f"Valid styles: {sorted(_VALID_HIT_COUNT_STYLES)}"
        )

    try:
        client = PanOSClientPool.get_instance().get_client(target_device)
    except Exception as exc:
        return f"ERROR: [get_rule_hit_counts] failed: {exc}"

    eff_vsys = (vsys or getattr(client, "vsys", "vsys1") or "vsys1").strip()
    vsys_clean = re.sub(r"[^A-Za-z0-9_.\-]", "", eff_vsys) or "vsys1"
    wanted_rules = [r.strip() for r in (rule_name or "").split(",") if r.strip()]

    cmd = Element("show")
    rhc = SubElement(cmd, "rule-hit-count")
    v_el = SubElement(rhc, "vsys")
    vn_el = SubElement(v_el, "vsys-name")
    ve_el = SubElement(vn_el, "entry", {"name": vsys_clean})
    rb_el = SubElement(ve_el, "rule-base")
    st_el = SubElement(rb_el, "entry", {"name": style})
    rules_el = SubElement(st_el, "rules")
    if wanted_rules:
        lst_el = SubElement(rules_el, "list")
        for r_nm in wanted_rules[:50]:
            SubElement(lst_el, "member").text = r_nm
    else:
        SubElement(rules_el, "all")
    xml_cmd = tostring(cmd, encoding="unicode")

    try:
        status, res_xml = client.execute_op(xml_cmd)
        if status != 200:
            return f"ERROR: [get_rule_hit_counts] PAN-OS returned HTTP {status}: {res_xml[:400]}"
        if not res_xml:
            return f"Rule Hit Counts ({style}, {vsys_clean}): empty response."
        xml_err = extract_panos_xml_error(res_xml)
        if xml_err:
            return f"ERROR: [get_rule_hit_counts] PAN-OS error: {xml_err}"

        root = fromstring(res_xml)
        rule_entries = root.findall(".//rule-base/entry/rules/entry") or root.findall(".//rules/entry")
        rows = []
        zero_hit_names = []
        for ent in rule_entries:
            rname = ent.attrib.get("name") or (ent.findtext("name") or "unnamed")
            hc_raw = (ent.findtext("hit-count") or "0").strip()
            hc_int = int(hc_raw) if hc_raw.isdigit() else 0
            state_val = (ent.findtext("rule-state") or "").strip()
            if hc_int == 0:
                zero_hit_names.append(rname)
            row: Dict[str, Any] = {
                "rule": rname,
                "hit_count": hc_int,
                "last_hit_utc": _fmt_epoch_utc(ent.findtext("last-hit-timestamp")),
                "first_hit_utc": _fmt_epoch_utc(ent.findtext("first-hit-timestamp")),
                "modified_utc": _fmt_epoch_utc(ent.findtext("rule-modification-timestamp")),
            }
            if state_val:
                row["rule_state"] = state_val
            rows.append(row)

        summary = {
            "rule_hit_counts": {
                "rule_base": style,
                "vsys": vsys_clean,
                "total_rules": len(rows),
                "zero_hit_rules_count": len(zero_hit_names),
                "zero_hit_rules": zero_hit_names[:25],
                "rules": rows,
            }
        }
        return yaml.safe_dump(summary, sort_keys=False)
    except Exception as exc:
        return f"ERROR: [get_rule_hit_counts] failed: {exc}"
