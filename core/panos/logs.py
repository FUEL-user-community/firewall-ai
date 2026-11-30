"""
PAN-OS Log, Report & Live App Analytics Queries.

Handles async XML-API log/report jobs (`type=log`, `type=report`) and session-table
application aggregation (`show session analytics`) with >2,000-session HITL gating.
"""

from collections import Counter
import logging
import re
import xml.etree.ElementTree as ET
from typing import Optional

from core.panos.client import PanOSClientPool, extract_panos_xml_error
from core.safety.hitl import confirm_unbounded_session_dump
from core.utils.xml_to_yaml import ToxicXmlSanitizer

logger = logging.getLogger(__name__)


def _get_pool() -> PanOSClientPool:
    return PanOSClientPool.get_instance()


def execute_log_query(
    log_type: str,
    filter_query: Optional[str] = None,
    limit: int = 20,
    target_device: Optional[str] = None,
) -> str:
    """Query the PAN-OS log database (`traffic`, `threat`, `system`, `config`, `url`, `wildfire`, `data`, `hipmatch`)."""
    try:
        client = _get_pool().get_client(target_device)
        clean_log_type = (log_type or "traffic").strip().lower()
        eff_filter = (filter_query or "").strip()
        if eff_filter.lower() in ("direction equal backward", "direction equal forward"):
            eff_filter = ""
        try:
            n_rows = max(1, min(int(limit or 20), 100))
        except (ValueError, TypeError):
            n_rows = 20

        status, result = client.execute_log(log_type=clean_log_type, query=eff_filter, nlogs=n_rows)
        if status == 200:
            xml_err = extract_panos_xml_error(result)
            if xml_err:
                return f"Log Query Failed: {xml_err}"
            return ToxicXmlSanitizer().convert_string(result)
        return f"Log Query Failed: {result[:200]}"
    except Exception as exc:
        logger.error(f"[Logs] Log query execution failed: {exc}", exc_info=True)
        return f"Log Query Logic Failed: {exc}"


def execute_report_query(
    report_type: str,
    target_device: Optional[str] = None,
    report_kind: str = "predefined",
) -> str:
    """Execute a predefined or custom PAN-OS report query via XML-API."""
    try:
        client = _get_pool().get_client(target_device)
        status, result = client.execute_report(report_type, report_type=report_kind)
        if report_kind == "predefined" and (status != 200 or extract_panos_xml_error(result)):
            st2, res2 = client.execute_report(report_type, report_type="custom")
            if st2 == 200 and not extract_panos_xml_error(res2):
                status, result = st2, res2
        if status == 200:
            xml_err = extract_panos_xml_error(result)
            if xml_err:
                return f"Report Query Failed: {xml_err}"
            return ToxicXmlSanitizer().convert_string(result)
        return f"Report Query Failed: {result[:200]}"
    except Exception as exc:
        return f"Report Query Logic Failed: {exc}"


def execute_report_discovery(target_device: Optional[str] = None) -> str:
    """Verify predefined report availability via a single probe plus custom report XPath lookup."""
    standard_reports = (
        "top-applications",
        "top-application-categories",
        "top-users",
        "top-attackers",
        "top-threats",
        "bandwidth-trend",
        "risk-trend",
        "botnet",
        "spyware-infected-hosts",
    )

    try:
        client = _get_pool().get_client(target_device)
    except Exception as exc:
        return f"Discovery Failed: {exc}"
    log_output = ["--- PREDEFINED REPORT DISCOVERY ---"]

    status, result = 500, ""
    probe_ok = False
    for probe_name in ("top-app-summary", "top-applications", "bandwidth-trend"):
        try:
            status, result = client.execute_report(probe_name)
        except Exception as exc:
            status, result = 500, str(exc)
            continue
        res_str = result or ""
        if (
            status == 200
            and res_str.strip()
            and "Illegal value" not in res_str
            and "Invalid" not in res_str
            and not re.search(r'status=[\'"]error[\'"]', res_str[:200], re.IGNORECASE)
        ):
            probe_ok = True
            break

    if not probe_ok:
        return "Discovery Failed: Predefined report engine unavailable or disabled on this appliance."

    for report in standard_reports:
        log_output.append(f"[+] FOUND: {report}")

    try:
        st_cust, cust_xml = client.execute_get("/config/devices/entry/vsys/entry/reports", timeout=10)
        if st_cust == 200 and cust_xml:
            c_root = ToxicXmlSanitizer()._parse_root(cust_xml)
            cust_entries = c_root.findall("./entry") if c_root.tag == "reports" else c_root.findall(".//reports/entry")
            for entry in cust_entries:
                cname = (entry.get("name") or "").strip()
                if cname:
                    log_output.append(f"[+] FOUND (custom): {cname}")
    except (ET.ParseError, OSError, RuntimeError, ValueError) as rep_err:
        logger.debug(f"[Logs] Custom reports query skipped: {rep_err}")

    return "\n".join(log_output) + "\n\nUse: 'show report <name>' to retrieve."


def execute_live_app_analytics(target_device: Optional[str] = None) -> str:
    """
    Aggregate active sessions by App-ID (`show session all`).
    Probes `show session info` first and requires terminal HITL confirmation above 2,000 sessions.
    """
    try:
        client = _get_pool().get_client(target_device)
    except Exception as exc:
        return f"Live Analytics Failed: {exc}"

    active_cnt = -1
    try:
        st_info, info_xml = client.execute_op("show session info")
        if st_info == 200 and info_xml:
            info_root = ET.fromstring(info_xml)
            num_el = info_root.find(".//num-active")
            if num_el is not None and num_el.text and num_el.text.strip().isdigit():
                active_cnt = int(num_el.text.strip())
    except (ET.ParseError, OSError, RuntimeError, ValueError) as si_err:
        logger.debug(f"[Logs] Session count probe failed: {si_err}")

    if active_cnt < 0 or active_cnt > 2000:
        if not confirm_unbounded_session_dump("show session analytics", active_cnt, target_device):
            count_note = f"{active_cnt} (>2,000 limit)" if active_cnt > 2000 else "unknown count"
            return (
                f"HITL DENIED: Active session count is {count_note} and operator rejected unbounded dump. "
                "Use 'app_telemetry' or filtered log queries instead."
            )

    try:
        status, result = client.execute_op("<show><session><all></all></session></show>")
        if status != 200:
            return f"Live Analytics Failed: HTTP {status}"
        if not result or not result.strip():
            return "Live Analytics Failed: Empty response received from device."

        root = ET.fromstring(result)
        if root.attrib.get("status") == "error":
            line_node = root.find(".//line")
            msg_node = root.find(".//msg") if line_node is None else None
            err_text = (
                line_node.text.strip()
                if line_node is not None and line_node.text
                else (msg_node.text.strip() if msg_node is not None and msg_node.text else "Unknown firewall error")
            )
            return f"Live Analytics Failed: {err_text}"

        apps = [
            entry.find("application").text.strip()
            for entry in root.findall(".//entry")
            if entry.find("application") is not None and entry.find("application").text
        ]

        if not apps:
            ha_note = ""
            try:
                st_ha, ha_xml = client.execute_op("<show><high-availability><state/></high-availability></show>")
                if st_ha == 200 and ha_xml:
                    ha_root = ET.fromstring(ha_xml)
                    ha_en = (ha_root.findtext(".//enabled") or "").strip().lower()
                    ha_st = (ha_root.findtext(".//local-info/state") or ha_root.findtext(".//state") or "").strip().lower()
                    if ha_en == "yes" and "passive" in ha_st:
                        ha_note = (
                            " [HA_NOTE: Appliance is HA PASSIVE — active dataplane sessions and live traffic "
                            "counters reside on the ACTIVE peer.]"
                        )
            except (ET.ParseError, OSError, RuntimeError, ValueError) as ha_err:
                logger.debug(f"[Logs] HA state check skipped: {ha_err}")
            return f"No active applications found in session table (0 sessions).{ha_note}"

        counts = Counter(apps).most_common(20)
        output = [
            "--- LIVE TOP APPLICATIONS (Active Sessions) ---",
            f"Total Sessions Analyzed: {len(apps)}",
            f"{'APPLICATION':<25} {'SESSIONS':<10}",
            "-" * 35,
        ]
        for app, count in counts:
            output.append(f"{app:<25} {count:<10}")
        return "\n".join(output)

    except Exception as exc:
        logger.error(f"[Logs] Live app analytics failed: {exc}", exc_info=True)
        return f"Live Analytics Failed: {exc}"
