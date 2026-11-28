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


def _validate_xpath(xpath: str) -> Tuple[bool, str]:
    """Ensure `xpath` is absolute, allowlisted, and excludes credential/certificate subtrees."""
    if not xpath or not isinstance(xpath, str):
        return False, "XPath expression cannot be empty."

    clean_xpath = xpath.strip()
    if not clean_xpath.startswith("/"):
        return False, f"XPath must be absolute and start with '/', got: '{clean_xpath}'"

    if ".." in clean_xpath or "::" in clean_xpath or "|" in clean_xpath:
        return False, "XPath must not contain parent traversal ('..'), axes ('::'), or union ('|') operators."

    lower_xpath = clean_xpath.lower()
    for kw in DISALLOWED_XPATH_KEYWORDS:
        if kw in lower_xpath:
            return False, f"XPath contains disallowed sensitive branch or keyword '{kw}'."

    norm_for_prefix = _normalize_xpath_for_match(clean_xpath)
    if not any(norm_for_prefix.startswith(prefix) for prefix in SAFE_XPATH_PREFIXES):
        return False, f"XPath '{clean_xpath}' is not in the safe configuration allowlist."

    if clean_xpath.startswith("/config/predefined/") and "@name=" not in clean_xpath:
        return (
            False,
            "Queries under '/config/predefined/' must filter by explicit entry[@name='...'] "
            "(or use inspect_app_id) to avoid multi-megabyte full predefined catalog dumps.",
        )

    return True, clean_xpath


def _build_sibling_config_context(
    client,
    clean_xpath: str,
    primary_xml: str,
    sanitizer: ToxicXmlSanitizer,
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
        "/config/shared/rulebase/security",
    ):
        sibling_xpath = norm_raw.rsplit("/", 1)[0] + "/default-security-rules"
        try:
            st, sib_xml = client.execute_get(sibling_xpath)
            if st != 200 or not sib_xml or sib_xml == primary_xml or extract_panos_xml_error(sib_xml):
                return ""
            sib_yaml = sanitizer.convert_string(sib_xml)
            header = f"\n# --- SIBLING BRANCH: {sibling_xpath} ---\n"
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
        dev_prefix = norm_raw.rsplit("/deviceconfig/system", 1)[0]
        eth_xpath = f"{dev_prefix}/network/interface/ethernet"
        try:
            mgt_ip: Optional[ipaddress.IPv4Address] = None
            mgt_net: Optional[ipaddress.IPv4Network] = None
            sys_root = ET.fromstring(primary_xml)
            ip_el = sys_root.find(".//system/ip-address")
            mask_el = sys_root.find(".//system/netmask")
            if ip_el is not None and ip_el.text:
                mgt_ip = ipaddress.IPv4Address(ip_el.text.strip())
                mask_txt = mask_el.text.strip() if (mask_el is not None and mask_el.text) else "255.255.255.0"
                mgt_net = ipaddress.IPv4Network(f"{mgt_ip}/{mask_txt}", strict=False)

            st, eth_xml = client.execute_get(eth_xpath)
            if st != 200 or not eth_xml or eth_xml == primary_xml:
                return ""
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

            for entry in eth_root.findall(".//ethernet/entry"):
                ifname = entry.attrib.get("name", "")
                if not ifname:
                    continue
                _append_dp_cidrs(ifname, entry.findall("./layer3/ip/entry"))
                for sub_entry in entry.findall("./layer3/units/entry"):
                    _append_dp_cidrs(sub_entry.attrib.get("name", ""), sub_entry.findall("./ip/entry"))

            if not dp_lines:
                return ""
            return (
                f"\n# --- SIBLING CONTEXT: L3 Dataplane Subnets ({eth_xpath}) ---\n"
                + "\n".join(dp_lines)
                + "\n"
            )
        except Exception as exc:
            logger.debug(f"[Config] Optional MGT/dataplane overlap check skipped: {exc}")
            return ""

    return ""


def get_live_config(xpath: str, target_device: Optional[str] = None) -> str:
    """Fetch PAN-OS configuration at `xpath` (`type=config&action=get`) as sanitized YAML."""
    is_valid, reason_or_clean = _validate_xpath(xpath)
    if not is_valid:
        logger.warning(f"[Config] Blocked XPath access: {xpath} - Reason: {reason_or_clean}")
        return f"ERROR: Security Policy Block - XPath '{xpath}' is not permitted. Reason: {reason_or_clean}"

    clean_xpath = reason_or_clean

    try:
        client = _get_pool().get_client(target_device)
        logger.info(f"Fetching config for xpath: {clean_xpath} on {target_device or 'default'}")

        status_code, result = client.execute_get(clean_xpath)
        if status_code != 200:
            return f"ERROR: [get_live_config] Failed to retrieve configuration at '{clean_xpath}': HTTP {status_code}"
        if not result:
            return f"# Configuration branch '{clean_xpath}' is empty (not configured on device).\nabsent: true"

        xml_err = extract_panos_xml_error(result)
        if xml_err:
            return f"ERROR: [get_live_config] PAN-OS error at '{clean_xpath}': {xml_err}"

        sanitizer = ToxicXmlSanitizer()
        converted = sanitizer.convert_string(result)
        sibling_ctx = _build_sibling_config_context(client, clean_xpath, result, sanitizer)
        if not converted or converted.strip() in ("response:\n  result: ''", "response:\n  result: null", "result: ''"):
            base_empty = f"# Configuration branch '{clean_xpath}' is empty (not configured on device).\nabsent: true"
            return base_empty + sibling_ctx
        return converted + sibling_ctx

    except Exception as exc:
        logger.error(f"Error fetching config for '{clean_xpath}': {exc}", exc_info=True)
        return (
            f"ERROR: [get_live_config] failed to retrieve XML from '{clean_xpath}'. "
            f"Reason: {str(exc)}. NO CONFIGURATION DATA WAS RETRIEVED."
        )
