"""
PAN-OS Read-Only Posture Inspection Tools.

Exposes fleet inventory, real-time session/CPU telemetry, RAM dynamic IP-to-tag bindings,
installed predefined/custom App-ID definitions, and rulebase hit counts.
"""

from datetime import date, datetime, timezone
import logging
import re
import threading
import time
from typing import Any, Dict, List, Optional
import xml.etree.ElementTree as ET
from xml.etree.ElementTree import Element, SubElement, fromstring, tostring
import yaml

from core.panos.client import PanOSClientPool, extract_panos_xml_error

logger = logging.getLogger(__name__)

_PANOS_EOL_DATES: Dict[str, str] = {
    "8.1": "2022-03-01",
    "9.0": "2022-03-01",
    "9.1": "2024-05-31",
    "10.0": "2022-07-16",
    "10.1": "2025-08-31",
    "10.2": "2026-02-27",
    "11.0": "2024-11-17",
    "11.1": "2027-05-03",
    "11.2": "2028-05-03",
}

_PROFILE_CACHE_TTL_SEC = 60.0
_PROFILE_CACHE: Dict[str, Dict[str, Any]] = {}
_PROFILE_CACHE_LOCK = threading.Lock()


def _get_pool() -> PanOSClientPool:
    return PanOSClientPool.get_instance()


def _canonical_profile_key(target_device: Optional[str]) -> str:
    """Resolve `None` / `'default'` aliases to the pool's canonical lowercased device key."""
    raw = (target_device or "").strip()
    if not raw or raw.lower() == "default":
        try:
            default_dev = getattr(_get_pool(), "_default_device", None)
            if isinstance(default_dev, str) and default_dev.strip():
                raw = default_dev.strip()
        except Exception as exc:
            logger.debug(f"[Posture] Canonical profile key fallback: {exc}")
    return (raw or "default").lower()


def clear_device_profile_cache(target_device: Optional[str] = None) -> None:
    """Clear cached `get_device_profile` entries (single target alias or entire cache)."""
    with _PROFILE_CACHE_LOCK:
        if target_device is None:
            _PROFILE_CACHE.clear()
        else:
            key = _canonical_profile_key(target_device)
            _PROFILE_CACHE.pop(key, None)


def _parse_panos_date(raw_time: str) -> Optional[date]:
    """Parse PAN-OS clock string into a `date`, returning `None` if unavailable."""
    txt = (raw_time or "").strip()
    if txt:
        if m := re.search(r"(\d{4})[/-](\d{1,2})[/-](\d{1,2})", txt):
            try:
                return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
            except ValueError:
                pass
        if m := re.search(r"([A-Za-z]{3})\s+(\d{1,2})\s+\d{2}:\d{2}:\d{2}(?:\s+[A-Za-z0-9_+-]+)?\s+(\d{4})", txt):
            try:
                return datetime.strptime(f"{m.group(1)} {int(m.group(2))} {m.group(3)}", "%b %d %Y").date()
            except ValueError:
                pass
    return None


def evaluate_panos_eol(sw_version: str, device_time_str: str = "") -> Dict[str, Any]:
    """Evaluate PAN-OS `major.minor` End-of-Life status against host UTC today (with drift check)."""
    ver = (sw_version or "").strip()
    m = re.match(r"^(\d+)\.(\d+)", ver)
    branch = f"{m.group(1)}.{m.group(2)}" if m else ""
    host_today = datetime.now(timezone.utc).date()
    dev_dt = _parse_panos_date(device_time_str)
    drift_warn = None
    if dev_dt is not None and abs((dev_dt - host_today).days) > 2:
        drift_warn = (
            f"Device clock ({dev_dt.isoformat()}) differs from host UTC ({host_today.isoformat()}) "
            "by >2 days; EoL evaluated using host UTC."
        )

    eol_str = _PANOS_EOL_DATES.get(branch)
    if not eol_str:
        if m and (int(m.group(1)), int(m.group(2))) < (8, 1):
            out = {
                "branch": branch,
                "eol_date": "pre-2022-03-01",
                "is_eol": True,
                "status": f"EOL (legacy branch {branch} < 8.1)",
            }
            if drift_warn:
                out["clock_drift_warning"] = drift_warn
            return out
        out = {
            "branch": branch or "unknown",
            "eol_date": "unknown",
            "is_eol": False,
            "status": "unknown",
        }
        if drift_warn:
            out["clock_drift_warning"] = drift_warn
        return out

    eol_dt = date.fromisoformat(eol_str)
    is_eol = host_today > eol_dt
    out = {
        "branch": branch,
        "eol_date": eol_str,
        "is_eol": is_eol,
        "status": f"EOL (ended {eol_str})" if is_eol else f"supported (until {eol_str})",
    }
    if drift_warn:
        out["clock_drift_warning"] = drift_warn
    return out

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

    entry = root if root.tag == "entry" else root.find(".//entry")
    if entry is None:
        return None

    resolved_name = (entry.attrib.get("name") or app_name or "").strip()
    raw_ports: List[str] = [
        m.text.strip() for m in entry.findall("./default/port/member") if m.text and m.text.strip()
    ]
    ident_ip_proto = (entry.findtext("./default/ident-by-ip-protocol") or "").strip()
    if ident_ip_proto and ident_ip_proto not in raw_ports:
        raw_ports.append(f"ip-protocol/{ident_ip_proto}")
    for icmp_tag in ("ident-by-icmp-type", "ident-by-icmp6-type"):
        icmp_node = entry.find(f"./default/{icmp_tag}")
        if icmp_node is not None:
            itype = (icmp_node.findtext("type") or "").strip()
            icode = (icmp_node.findtext("code") or "").strip()
            if itype:
                label = f"{icmp_tag.replace('ident-by-', '')}:type={itype}" + (f"/code={icode}" if icode else "")
                raw_ports.append(label)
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


def get_device_profile(
    include_licenses: bool = False,
    refresh: bool = False,
    target_device: Optional[str] = None,
) -> str:
    """
    Capture a lean O(1) profile of any PAN-OS firewall (hardware/EoL, HA state, Panorama management,
    pending candidate changes, and optional license summary) using operational XML-API queries only.
    """
    cache_key = _canonical_profile_key(target_device)
    now_ts = time.monotonic()
    if not refresh:
        with _PROFILE_CACHE_LOCK:
            cached = _PROFILE_CACHE.get(cache_key)
            if (
                cached
                and (now_ts - cached.get("ts", 0.0)) < _PROFILE_CACHE_TTL_SEC
                and (cached.get("include_licenses", False) or not include_licenses)
            ):
                return str(cached["yaml"])

    try:
        client = _get_pool().get_client(target_device)
    except Exception as exc:
        return f"ERROR: [get_device_profile] failed: {exc}"

    profile: Dict[str, Any] = {}

    # 1. System info, EoL evaluation, MGT IP/netmask, content DB versions
    sys_st, sys_xml = client.execute_op("show system info")
    if sys_st != 200 or not sys_xml:
        return f"ERROR: [get_device_profile] 'show system info' failed (HTTP {sys_st})."
    sys_err = extract_panos_xml_error(sys_xml)
    if sys_err:
        return f"ERROR: [get_device_profile] PAN-OS error on 'show system info': {sys_err}"

    try:
        sys_root = fromstring(sys_xml)
    except ET.ParseError as exc:
        return f"ERROR: [get_device_profile] Invalid XML from 'show system info': {exc}"

    sw_version = (sys_root.findtext(".//sw-version") or "").strip()
    dev_time = (sys_root.findtext(".//time") or "").strip()
    eol_info = evaluate_panos_eol(sw_version, dev_time)

    profile.update({
        "hostname": (sys_root.findtext(".//hostname") or "unknown").strip(),
        "model": (sys_root.findtext(".//model") or "unknown").strip(),
        "sw_version": sw_version or "unknown",
        "eol": eol_info,
        "device_time": dev_time or "unknown",
        "uptime": (sys_root.findtext(".//uptime") or "unknown").strip(),
        "mgt_ip": (sys_root.findtext(".//ip-address") or "").strip(),
        "mgt_netmask": (sys_root.findtext(".//netmask") or "").strip(),
        "multi_vsys": (sys_root.findtext(".//multi-vsys") or "off").strip().lower(),
        "content_versions": {
            "app": (sys_root.findtext(".//app-version") or "unknown").strip(),
            "threat": (sys_root.findtext(".//threat-version") or "unknown").strip(),
            "av": (sys_root.findtext(".//av-version") or "unknown").strip(),
            "wildfire": (sys_root.findtext(".//wildfire-version") or "unknown").strip(),
            "url_filtering": (sys_root.findtext(".//url-filtering-version") or "unknown").strip(),
        },
    })

    # 2. HA state & Panorama status
    ha_enabled = False
    ha_state = "standalone"
    ha_mode = "disabled"
    ha_st, ha_xml = client.execute_op("show high-availability state")
    if ha_st == 200 and ha_xml and not extract_panos_xml_error(ha_xml):
        try:
            ha_root = fromstring(ha_xml)
            en_txt = (ha_root.findtext(".//enabled") or "").strip().lower()
            ha_enabled = en_txt == "yes"
            if ha_enabled:
                ha_state = (
                    ha_root.findtext(".//local-info/state")
                    or ha_root.findtext(".//state")
                    or "unknown"
                ).strip().lower()
                ha_mode = (ha_root.findtext(".//group/mode") or ha_root.findtext(".//mode") or "unknown").strip()
        except ET.ParseError:
            pass
    profile["ha_enabled"] = ha_enabled
    profile["ha_state"] = ha_state
    if ha_enabled:
        profile["ha_mode"] = ha_mode

    pan_managed = False
    _INVALID_PANORAMA_VALS = frozenset({"", "none", "0.0.0.0", "n/a", "not configured", "unconfigured"})
    pan_servers: List[str] = []
    pan_st, pan_raw = client.execute_op("show panorama-status")
    if pan_st == 200 and pan_raw and not extract_panos_xml_error(pan_raw):
        def _valid_pan_srv(raw_srv: str) -> str:
            cand = (raw_srv or "").strip()
            low = cand.lower()
            if not cand or low in _INVALID_PANORAMA_VALS or "not configured" in low or "unconfigured" in low:
                return ""
            return cand

        try:
            pan_root = fromstring(pan_raw)
            for ent in pan_root.findall(".//entry"):
                srv = _valid_pan_srv(ent.findtext("server") or ent.attrib.get("name") or "")
                conn = (ent.findtext("connected") or "").strip().lower()
                if srv:
                    pan_servers.append(f"{srv} ({'connected' if conn == 'yes' else conn or 'configured'})")
                    pan_managed = True
            if not pan_managed:
                res_txt = (pan_root.findtext(".//result") or "").strip()
                for line in res_txt.splitlines():
                    if "panorama server" in line.lower() and ":" in line:
                        srv = _valid_pan_srv(line.split(":", 1)[-1])
                        if srv:
                            pan_servers.append(srv)
                            pan_managed = True
        except ET.ParseError:
            for line in pan_raw.splitlines():
                if "panorama server" in line.lower() and ":" in line:
                    srv = _valid_pan_srv(line.split(":", 1)[-1])
                    if srv:
                        pan_servers.append(srv)
                        pan_managed = True
    profile["panorama_managed"] = "yes" if pan_managed else "no"
    if pan_servers:
        profile["panorama_servers"] = pan_servers[:4]
    if pan_managed:
        profile["panorama_note"] = (
            "Active rules may reside in Panorama pre-rulebase/post-rulebase; local set edits can be overridden"
        )

    # 3. Pending uncommitted candidate changes
    pending_changes = False
    change_summary: List[str] = []
    chg_st, chg_raw = client.execute_op("<show><config><list><changes/></list></config></show>")
    if chg_st == 200 and chg_raw and not extract_panos_xml_error(chg_raw):
        try:
            chg_root = fromstring(chg_raw)
            entries = chg_root.findall(".//entry")
            if entries:
                pending_changes = True
                for ent in entries[:5]:
                    xp = (ent.findtext("xpath") or ent.findtext("description") or ET.tostring(ent, encoding="unicode")).strip()
                    change_summary.append(xp[:120])
            else:
                res_txt = "".join(chg_root.itertext()).strip()
                if res_txt and "no changes" not in res_txt.lower():
                    lines = [ln.strip() for ln in res_txt.splitlines() if ln.strip()]
                    if lines:
                        pending_changes = True
                        change_summary = [ln[:120] for ln in lines[:5]]
        except ET.ParseError:
            if "no changes" not in chg_raw.lower() and chg_raw.strip():
                pending_changes = True
                change_summary = [ln.strip()[:120] for ln in chg_raw.splitlines() if ln.strip()][:5]

    profile["pending_uncommitted_changes"] = "yes" if pending_changes else "no"
    if change_summary:
        profile["pending_change_summary"] = change_summary

    # 4. Optional license summary
    if include_licenses:
        active_cnt = 0
        expired_features: List[str] = []
        lic_st, lic_xml = client.execute_op("request license info")
        if lic_st == 200 and lic_xml and not extract_panos_xml_error(lic_xml):
            try:
                lic_root = fromstring(lic_xml)
                for ent in lic_root.findall(".//licenses/entry"):
                    feat = (ent.findtext("feature") or ent.attrib.get("name") or "unknown").strip()
                    exp_flag = (ent.findtext("expired") or "").strip().lower()
                    exp_date = (ent.findtext("expires") or "").strip()
                    if exp_flag == "yes":
                        expired_features.append(f"{feat} ({exp_date})" if exp_date else feat)
                    else:
                        active_cnt += 1
            except ET.ParseError:
                pass
        profile["licenses_summary"] = {
            "active_count": active_cnt,
            "expired_count": len(expired_features),
            "expired_features": expired_features[:15],
        }

    rendered = yaml.safe_dump({"device_profile": profile}, sort_keys=False)
    with _PROFILE_CACHE_LOCK:
        _PROFILE_CACHE[cache_key] = {
            "ts": now_ts,
            "include_licenses": bool(include_licenses),
            "yaml": rendered,
        }
    return rendered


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
            load_m = re.search(r"load average:\s*(\d+\.\d+)", res_out)
            if load_m:
                stats["mgmt_load_1m"] = float(load_m.group(1))
            mp_cpu_m = re.search(
                r"%?Cpu\(s\):\s*(\d+(?:\.\d+)?)\s*(?:%|\s+)us(?:\s*,\s*(\d+(?:\.\d+)?)\s*(?:%|\s+)sy)?",
                res_out,
                re.IGNORECASE,
            )
            if mp_cpu_m:
                us_val = float(mp_cpu_m.group(1))
                sy_val = float(mp_cpu_m.group(2)) if mp_cpu_m.group(2) is not None else 0.0
                stats["mgmt_cpu"] = round(us_val + sy_val, 1)
            else:
                idle_m = re.search(r"%?Cpu\(s\):.*?(\d+(?:\.\d+)?)\s*(?:%|\s+)id\b", res_out, re.IGNORECASE)
                if idle_m:
                    stats["mgmt_cpu"] = round(max(0.0, 100.0 - float(idle_m.group(1))), 1)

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

    vsys_name = re.sub(r"[^A-Za-z0-9_.\-]", "", (getattr(client, "vsys", "vsys1") or "vsys1").strip()) or "vsys1"
    records = []
    missing = []
    for app_n in names:
        parsed_rec = None
        xpaths = [
            f"/config/predefined/application/entry[@name='{app_n}']",
            f"/config/predefined/application-container/entry[@name='{app_n}']",
            f"/config/shared/application/entry[@name='{app_n}']",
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
        status, res_xml = client.execute_op(xml_cmd, timeout=30)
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
