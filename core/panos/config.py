"""
PAN-OS Read-Only Configuration Inspection (`get_live_config`).

Enforces strict XPath allowlisting (blocking private keys, password hashes, and `mgt-config`)
and deterministically attaches critical PAN-OS sibling branches (`default-security-rules` and
MGT/dataplane shared-L2 overlap warnings).
"""

import ipaddress
import logging
import re
from typing import Optional, Tuple
import xml.etree.ElementTree as ET

from core.panos.client import PanOSClientPool, extract_panos_xml_error
from core.utils.xml_to_yaml import ToxicXmlSanitizer

logger = logging.getLogger(__name__)

__all__ = ["get_live_config"]

SAFE_XPATH_PREFIXES = (
    "/config/devices/entry/vsys/entry/rulebase",
    "/config/devices/entry/vsys/entry/address",
    "/config/devices/entry/vsys/entry/address-group",
    "/config/devices/entry/vsys/entry/service",
    "/config/devices/entry/vsys/entry/service-group",
    "/config/devices/entry/vsys/entry/application",
    "/config/devices/entry/vsys/entry/application-group",
    "/config/devices/entry/vsys/entry/zone",
    "/config/devices/entry/vsys/entry/profiles",
    "/config/devices/entry/vsys/entry/profile-group",
    "/config/devices/entry/vsys/entry/tag",
    "/config/devices/entry/network/interface",
    "/config/devices/entry/network/virtual-router",
    "/config/devices/entry/network/tunnel",
    "/config/devices/entry/network/ike",
    "/config/devices/entry/network/profiles",
    "/config/devices/entry/network/virtual-wire",
    "/config/devices/entry/network/vlan",
    "/config/devices/entry/network/qos",
    "/config/devices/entry/vsys/entry/global-protect",
    "/config/devices/entry/deviceconfig/system",
    "/config/devices/entry/vsys/entry/server-profile/saml-idp",
    "/config/devices/entry/vsys/entry/authentication-profile",
    "/config/shared/rulebase",
    "/config/shared/address",
    "/config/shared/address-group",
    "/config/shared/service",
    "/config/shared/service-group",
    "/config/shared/application",
    "/config/shared/application-group",
    "/config/shared/profiles",
    "/config/shared/profile-group",
    "/config/shared/tag",
    "/config/shared/server-profile/saml-idp",
    "/config/shared/authentication-profile",
    "/config/panorama/vsys/entry/pre-rulebase",
    "/config/panorama/vsys/entry/post-rulebase",
    "/config/shared/pre-rulebase",
    "/config/shared/post-rulebase",
    "/config/predefined/application",
    "/config/predefined/application-container",
    "/config/predefined/service",
)

DISALLOWED_XPATH_KEYWORDS = (
    "mgt-config",
    "users",
    "password",
    "phash",
    "private-key",
    "secret",
    "pre-shared-key",
    "bind-password",
    "community",
    "passphrase",
    "config/shared/certificate",
    "vsys/entry/certificate",
)


def _get_pool() -> PanOSClientPool:
    return PanOSClientPool.get_instance()


def _normalize_xpath_for_match(xpath: str) -> str:
    """Strip explicit `@name` predicates on `devices/entry` and `vsys/entry` for prefix matching."""
    norm = re.sub(r"^/config/devices/entry\[@name=['\"][^'\"]+['\"]\]/", "/config/devices/entry/", xpath)
    return re.sub(r"/vsys/entry\[@name=['\"][A-Za-z0-9_.-]{1,31}['\"]\](?=/|$)", "/vsys/entry", norm)


_SAFE_NAME_PRED_RE = re.compile(r"\[@name=(?:'[^'\"\[\]/|]*'|\"[^'\"\[\]/|]*\")\]")


def _iter_tag(root: ET.Element, tag: str):
    if root.tag == tag:
        yield root
    yield from root.findall(f".//{tag}")


def _validate_xpath(xpath: str) -> Tuple[bool, str]:
    """Ensure `xpath` is absolute, allowlisted, and excludes credential/certificate subtrees."""
    if not xpath or not isinstance(xpath, str):
        return False, "XPath expression cannot be empty."

    clean_xpath = xpath.strip()
    if not clean_xpath.startswith("/"):
        return False, f"XPath must be absolute and start with '/', got: '{clean_xpath}'"

    if ".." in clean_xpath or "::" in clean_xpath or "|" in clean_xpath:
        return False, "XPath must not contain parent traversal ('..'), axes ('::'), or union ('|') operators."

    structural = _SAFE_NAME_PRED_RE.sub("", clean_xpath).lower()
    segments = {seg for seg in structural.split("/") if seg}
    for kw in DISALLOWED_XPATH_KEYWORDS:
        if ("/" in kw and kw in structural) or ("/" not in kw and (kw in segments or ("[" in structural and kw in structural))):
            return False, f"XPath contains disallowed sensitive branch or keyword '{kw}'."

    norm_for_prefix = _normalize_xpath_for_match(clean_xpath)
    if not any(norm_for_prefix == p or norm_for_prefix.startswith((p + "/", p + "[")) for p in SAFE_XPATH_PREFIXES):
        return False, f"XPath '{clean_xpath}' is not in the safe configuration allowlist."

    if clean_xpath.startswith("/config/predefined/") and "@name=" not in clean_xpath:
        return (
            False,
            "Queries under '/config/predefined/' must filter by explicit entry[@name='...'] "
            "(or use inspect_app_id) to avoid multi-megabyte full predefined catalog dumps.",
        )

    return True, clean_xpath


def _is_absent_config(xml_text: str) -> bool:
    """Return True when PAN-OS reports an absent optional config branch (`No such node` / `code='7'` / empty)."""
    if not xml_text or not xml_text.strip():
        return True
    err = (extract_panos_xml_error(xml_text) or "").lower()
    if any(tok in err for tok in ("no such node", "object doesn't exist", "object does not exist")):
        return True
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return False
    if root.attrib.get("code") == "7":
        return True
    res = root if root.tag == "result" else root.find("./result")
    return res is not None and len(res) == 0 and not (res.text or "").strip()


def _is_no_such_node(xml_text: str) -> bool:
    return _is_absent_config(xml_text)


def _fetch_config_xml(client, xpath: str, scope: str) -> Tuple[int, str]:
    """Fetch config XML from committed running (`execute_show`) or candidate (`execute_get`)."""
    if scope == "running" and hasattr(client, "execute_show"):
        return client.execute_show(xpath)
    return client.execute_get(xpath)


def _build_sibling_config_context(
    client,
    clean_xpath: str,
    primary_xml: str,
    sanitizer: ToxicXmlSanitizer,
    scope: str = "running",
) -> str:
    """
    Attach sibling PAN-OS config context where policy visibility splits across XPaths:
    1. `/rulebase/security` -> `/rulebase/default-security-rules` (surfaces `interzone-default: allow`).
    2. `/deviceconfig/system` -> L3 dataplane subnets & shared-L2 collision warnings with MGT IP.
    """
    norm_raw = clean_xpath.rstrip("/")
    norm = _normalize_xpath_for_match(norm_raw)

    if norm in (
        "/config/devices/entry/vsys/entry/rulebase/security",
        "/config/devices/entry/vsys/entry/rulebase/security/rules",
        "/config/shared/rulebase/security",
        "/config/shared/rulebase/security/rules",
    ):
        sibling_xpath = norm_raw.rsplit("/security", 1)[0] + "/default-security-rules"
        try:
            st, sib_xml = _fetch_config_xml(client, sibling_xpath, scope)
            header = f"\n# --- SIBLING BRANCH: {sibling_xpath} ---\n"
            if scope == "running" and _is_no_such_node(sib_xml):
                return (
                    header
                    + "# No overrides configured (native PAN-OS defaults: intrazone-default=allow, interzone-default=deny)\n"
                )
            if st != 200 or not sib_xml or sib_xml == primary_xml or extract_panos_xml_error(sib_xml):
                return ""
            sib_yaml = sanitizer.convert_string(sib_xml)
            if not sib_yaml or sib_yaml.strip() in (
                "response:\n  '@status': success\n  result: ''",
                "response:\n  result: ''",
                "response:\n  result: null",
                "result: ''",
            ):
                return (
                    header
                    + "# No overrides configured (native PAN-OS defaults: intrazone-default=allow, interzone-default=deny)\n"
                )
            return header + sib_yaml
        except Exception as exc:
            logger.debug(f"[Config] Optional sibling fetch skipped for {sibling_xpath}: {exc}")
            return ""

    if norm == "/config/devices/entry/deviceconfig/system":
        blocks = []
        dev_prefix = norm_raw.rsplit("/deviceconfig/system", 1)[0]
        eth_xpath = f"{dev_prefix}/network/interface/ethernet"
        try:
            mgt_ip: Optional[ipaddress.IPv4Address] = None
            mgt_net: Optional[ipaddress.IPv4Network] = None
            sys_root = ET.fromstring(primary_xml)
            for sys_node in _iter_tag(sys_root, "system"):
                ip_el = sys_node.find("./ip-address")
                mask_el = sys_node.find("./netmask")
                if ip_el is not None and ip_el.text:
                    mgt_ip = ipaddress.IPv4Address(ip_el.text.strip())
                    mask_txt = mask_el.text.strip() if (mask_el is not None and mask_el.text) else "255.255.255.0"
                    mgt_net = ipaddress.IPv4Network(f"{mgt_ip}/{mask_txt}", strict=False)
                    break

            st, eth_xml = _fetch_config_xml(client, eth_xpath, scope)
            if st == 200 and eth_xml and eth_xml != primary_xml:
                eth_root = ET.fromstring(eth_xml)
                dp_lines = []

                def _append_dp_cidrs(label: str, ip_nodes) -> None:
                    for ip_node in ip_nodes:
                        cidr = ip_node.attrib.get("name", "").strip()
                        if not cidr:
                            continue
                        overlap_note = ""
                        try:
                            iface_obj = ipaddress.IPv4Interface(cidr)
                            if (mgt_net and iface_obj.ip in mgt_net) or (mgt_ip and mgt_ip in iface_obj.network):
                                overlap_note = (
                                    f"  [WARNING: SHARES L2 SUBNET {iface_obj.network} WITH MGT {mgt_ip} — "
                                    f"a subnet-wide permitted-ip ({iface_obj.network}) WILL NOT isolate MGT from dataplane hosts; "
                                    f"use explicit /32 admin host IPs]"
                                )
                        except ValueError:
                            pass
                        dp_lines.append(f"#   {label}: {cidr}{overlap_note}")

                for eth_node in _iter_tag(eth_root, "ethernet"):
                    for entry in eth_node.findall("./entry"):
                        ifname = entry.attrib.get("name", "")
                        if not ifname:
                            continue
                        _append_dp_cidrs(ifname, entry.findall("./layer3/ip/entry"))
                        for sub_entry in entry.findall("./layer3/units/entry"):
                            _append_dp_cidrs(sub_entry.attrib.get("name", ""), sub_entry.findall("./ip/entry"))

                if dp_lines:
                    blocks.append(
                        f"\n# --- SIBLING CONTEXT: L3 Dataplane Subnets ({eth_xpath}) ---\n"
                        + "\n".join(dp_lines)
                        + "\n"
                    )
        except Exception as exc:
            logger.debug(f"[Config] Optional MGT/dataplane overlap check skipped: {exc}")

        try:
            adm_st, adm_xml = client.execute_op("show admins")
            if adm_st == 200 and adm_xml and not extract_panos_xml_error(adm_xml):
                adm_root = ET.fromstring(adm_xml)
                admin_lines = []
                for ent in adm_root.findall(".//admins/entry") or adm_root.findall(".//entry"):
                    user = (ent.findtext("admin") or ent.attrib.get("name") or "").strip()
                    src = (ent.findtext("from") or "").strip()
                    proto = (ent.findtext("type") or "").strip()
                    if user or src:
                        detail = f"{user or 'admin'} from {src or 'unknown'}"
                        if proto:
                            detail += f" ({proto})"
                        admin_lines.append(f"#   {detail}")
                if admin_lines:
                    blocks.append(
                        "\n# --- SIBLING CONTEXT: Active Admin Sessions "
                        "(include active /32 IPs in permitted-ip to avoid lockout) ---\n"
                        + "\n".join(admin_lines)
                        + "\n"
                    )
        except Exception as exc:
            logger.debug(f"[Config] Optional active admin session check skipped: {exc}")

        return "".join(blocks)

    return ""


def get_live_config(
    xpath: str,
    scope: str = "running",
    target_device: Optional[str] = None,
) -> str:
    """
    Fetch PAN-OS configuration at `xpath` as sanitized YAML.
    Reads committed running config (`type=config&action=show`) by default (`scope='running'`),
    or uncommitted candidate config (`type=config&action=get`) when `scope='candidate'`.
    """
    eff_scope = (scope or "running").strip().lower()
    if eff_scope not in ("running", "candidate"):
        return f"ERROR: [get_live_config] Invalid scope '{scope}'. Use 'running' or 'candidate'."

    is_valid, reason_or_clean = _validate_xpath(xpath)
    if not is_valid:
        logger.warning(f"[Config] Blocked XPath access: {xpath} - Reason: {reason_or_clean}")
        return f"ERROR: Security Policy Block - XPath '{xpath}' is not permitted. Reason: {reason_or_clean}"

    clean_xpath = reason_or_clean
    query_scope = "candidate" if clean_xpath.startswith("/config/predefined/") else eff_scope

    try:
        client = _get_pool().get_client(target_device)
        logger.info(f"Fetching config ({query_scope}) for xpath: {clean_xpath} on {target_device or 'default'}")

        status_code, result = _fetch_config_xml(client, clean_xpath, query_scope)
        xml_err = extract_panos_xml_error(result)
        if _is_absent_config(result):
            sanitizer = ToxicXmlSanitizer()
            sibling_ctx = _build_sibling_config_context(client, clean_xpath, "", sanitizer, scope=query_scope)
            return (
                f"# config_scope: {query_scope}\n"
                f"# Configuration branch '{clean_xpath}' is empty (not configured on device).\n"
                f"absent: true{sibling_ctx}"
            )
        if status_code != 200:
            return f"ERROR: [get_live_config] Failed to retrieve configuration at '{clean_xpath}': HTTP {status_code}"
        if xml_err:
            return f"ERROR: [get_live_config] PAN-OS error at '{clean_xpath}': {xml_err}"

        sanitizer = ToxicXmlSanitizer()
        converted = sanitizer.convert_string(result)
        sibling_ctx = _build_sibling_config_context(client, clean_xpath, result, sanitizer, scope=query_scope)
        scope_hdr = f"# config_scope: {query_scope}\n"
        if not converted or converted.strip() in ("response:\n  result: ''", "response:\n  result: null", "result: ''"):
            base_empty = f"# Configuration branch '{clean_xpath}' is empty (not configured on device).\nabsent: true"
            return scope_hdr + base_empty + sibling_ctx
        return scope_hdr + converted + sibling_ctx

    except Exception as exc:
        logger.error(f"Error fetching config for '{clean_xpath}': {exc}", exc_info=True)
        return (
            f"ERROR: [get_live_config] failed to retrieve XML from '{clean_xpath}'. "
            f"Reason: {str(exc)}. NO CONFIGURATION DATA WAS RETRIEVED."
        )
