"""
PAN-OS XML-API client transport, TLS leaf-pinning, CLI normalization, and connection pool.
"""

import hashlib
import hmac
import logging
import os
import re
import socket
import ssl
import threading
import xml.etree.ElementTree as _ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
from xml.sax.saxutils import escape

from panos.errors import PanDeviceError, PanURLError
from panos.firewall import Firewall
import yaml

__all__ = [
    "PanOSClient",
    "PanOSClientPool",
    "extract_panos_xml_error",
    "normalize_fingerprint",
    "get_peer_certificate_fingerprint",
    "normalize_panos_op_cli",
    "resolve_verify_ssl",
]

logger = logging.getLogger(__name__)

_BASE_DIR = Path(__file__).resolve().parent.parent.parent
_DEFAULT_REGISTRY_PATH = _BASE_DIR / "config" / "devices.yaml"


def resolve_verify_ssl() -> bool:
    """Return True unless TLS verification was explicitly disabled via env flags."""
    env_ssl = os.getenv("PANOS_VERIFY_SSL", os.getenv("PANOS_SSL_VERIFY", "true")).strip().lower()
    return env_ssl not in ("false", "0", "no", "off")


_resolve_verify_ssl = resolve_verify_ssl


if not _resolve_verify_ssl():
    logger.warning(
        "[CLIENT] SSL verification DISABLED (PANOS_VERIFY_SSL=false) — use only for lab self-signed certs."
    )


def normalize_fingerprint(fp: Optional[str]) -> str:
    """Normalize a SHA-256 certificate fingerprint to 64 uppercase hex chars, or `""` if invalid."""
    if not fp or not isinstance(fp, str):
        return ""
    body = re.sub(r"^(?:sha-?256):?", "", fp.strip(), flags=re.IGNORECASE).strip()
    if not body or not re.fullmatch(r"[0-9a-fA-F:\s-]+", body):
        return ""
    clean = re.sub(r"[:\s-]+", "", body).upper()
    return clean if len(clean) == 64 else ""


def get_peer_certificate_fingerprint(hostname: str, port: int = 443, timeout: float = 3.0) -> Optional[str]:
    """Probe the TLS peer and return its leaf certificate SHA-256 hex digest, or None."""
    try:
        ctx = ssl._create_unverified_context()
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)
                if not der_cert:
                    return None
                return hashlib.sha256(der_cert).hexdigest().upper()
    except Exception as exc:
        logger.debug(f"[SSL Fingerprint] Could not fetch peer cert from {hostname}:{port}: {exc}")
        return None


class _PinnedFingerprintSSLContext:
    """SSL context wrapper enforcing exact leaf SHA-256 pinning on every TLS handshake."""

    def __init__(self, allowed_fps: List[str], device_name: str):
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self._ctx.check_hostname = False
        self._ctx.verify_mode = ssl.CERT_NONE
        self._allowed_fps = tuple(allowed_fps)
        self._device_name = device_name

    def _verify_der(self, der_cert: Optional[bytes]) -> None:
        actual_fp = hashlib.sha256(der_cert).hexdigest().upper() if der_cert else ""
        if not actual_fp or not any(hmac.compare_digest(actual_fp, fp) for fp in self._allowed_fps):
            raise ssl.SSLCertVerificationError(
                f"[SECURITY ALERT] Certificate fingerprint mismatch for '{self._device_name}' "
                f"(received={actual_fp or 'NONE'})"
            )

    def wrap_socket(self, sock, *args, **kwargs):
        ssock = self._ctx.wrap_socket(sock, *args, **kwargs)
        try:
            self._verify_der(ssock.getpeercert(binary_form=True))
        except Exception:
            try:
                ssock.close()
            except OSError as close_err:
                logger.debug(f"[SSL Fingerprint] Close after mismatch failed: {close_err}")
            raise
        return ssock

    def __getattr__(self, name: str):
        return getattr(self._ctx, name)


def extract_panos_xml_error(xml_text: str) -> Optional[str]:
    """
    Extract the error message if PAN-OS returned an HTTP 200 `<response status='error'>` envelope.
    Returns None when the payload is not an XML error envelope.
    """
    if not xml_text or "error" not in xml_text[:250].lower():
        return None
    try:
        root = _ET.fromstring(xml_text)
    except _ET.ParseError:
        return None
    if (root.attrib.get("status") or "").strip().lower() != "error":
        return None
    lines = [(el.text or "").strip() for el in root.findall(".//msg//line") if (el.text or "").strip()]
    if lines:
        return "; ".join(lines)
    msg_el = root.find(".//msg")
    if msg_el is not None and (msg_el.text or "").strip():
        return msg_el.text.strip()
    return "PAN-OS returned status='error'"


def _format_error_xml(msg: Any) -> str:
    """Format an escaped PAN-OS-style XML error envelope."""
    clean_msg = (
        escape(str(msg), entities={'"': "&quot;", "'": "&apos;"})
        if msg is not None
        else "Unknown error"
    )
    return f"<response status='error'><msg>{clean_msg}</msg></response>"


_STALE_CONN_TOKENS = (
    "remotedisconnected",
    "badstatusline",
    "connection aborted",
    "connection reset by peer",
)


def _is_stale_keepalive_error(exc: Exception) -> bool:
    """Return True strictly for dropped TCP/keep-alive socket errors safe to retry on reads."""
    if isinstance(exc, (ConnectionResetError, BrokenPipeError)):
        return True
    low = str(exc or "").lower()
    return any(tok in low for tok in _STALE_CONN_TOKENS)


def _normalize_xml_response(result_xml: Any) -> str:
    """Normalize XML bytes/Element/str from pan-os-python to a Python string."""
    if result_xml is None:
        return ""
    if isinstance(result_xml, bytes):
        return result_xml.decode("utf-8", errors="replace")
    if hasattr(result_xml, "tag"):
        return _ET.tostring(result_xml, encoding="unicode")
    if isinstance(result_xml, str):
        return result_xml
    return str(result_xml)


_SCALAR_VALUE_PARENTS = frozenset({
    "id",
    "ip",
    "keyword",
    "url",
    "gateway",
    "tunnel",
    "virtual-router",
    "host",
    "count",
    "interval",
    "size",
    "tos",
    "ttl",
    "vsys",
})

_FILTER_SCALAR_PARENTS = frozenset({
    "source",
    "destination",
    "application",
    "protocol",
    "source-port",
    "destination-port",
    "from",
    "to",
    "rule",
    "nat-rule",
    "state",
    "type",
    "min-kb",
    "aspect",
    "category",
    "severity",
    "delta",
    "packet-filter",
    "value",
    "source-user",
    "egress-interface",
    "ingress-interface",
    "to-interface",
    "from-interface",
    "vsys",
})


def _tokenize_preserving_quotes(cmd: str) -> List[str]:
    """Split whitespace tokens while preserving double-quoted spans."""
    tokens: List[str] = []
    n = len(cmd)
    i = 0
    while i < n:
        while i < n and cmd[i].isspace():
            i += 1
        if i >= n:
            break
        if cmd[i] == '"':
            j = i + 1
            while j < n and cmd[j] != '"':
                j += 1
            if j < n:
                tokens.append(cmd[i : j + 1])
                i = j + 1
            else:
                tokens.append('"' + cmd[i + 1 :] + '"')
                i = n
        else:
            j = i
            while j < n and (not cmd[j].isspace()):
                j += 1
            tokens.append(cmd[i:j])
            i = j
    return tokens


def normalize_panos_op_cli(cli_cmd: str) -> str:
    """
    Translate PAN-OS SSH operational CLI strings into the double-quoted syntax expected by
    `panos.string_to_xml(cmd, quote='"')` (or canonical XML where PAN-OS table commands diverge).
    """
    clean = (cli_cmd or "").strip()
    if not clean or clean.startswith("<"):
        return clean

    low_exact = re.sub(r"\s+", " ", clean.lower())
    if low_exact == "show mac all":
        return "<show><mac>all</mac></show>"
    if low_exact == "show interface all":
        return "<show><interface>all</interface></show>"
    if low_exact == "show interface hardware":
        return "<show><interface>hardware</interface></show>"
    if low_exact == "show system disk-space files":
        return "show system disk-space"
    if low_exact == "show user server-monitor state all":
        return 'show user server-monitor state "all"'
    if low_exact == "show user user-id-agent state all":
        return 'show user user-id-agent state "all"'

    arp_m = re.fullmatch(r"show\s+arp\s+(\S+)", clean, re.IGNORECASE)
    if arp_m:
        arp_target = arp_m.group(1).strip('"\'')
        arp_safe = arp_target.replace("&", "&amp;").replace("<", "&lt;").replace("'", "&apos;")
        return f"<show><arp><entry name='{arp_safe}'/></arp></show>"

    tokens = _tokenize_preserving_quotes(clean)
    if not tokens:
        return clean

    is_ping_cmd = tokens[0].lower() in ("ping", "traceroute")
    has_host_kw = any(t.lower() == "host" for t in tokens[1:])
    if len(tokens) == 2 and is_ping_cmd:
        t1 = tokens[1].strip('"')
        if t1.lower() not in ("host", "source", "count", "size", "ttl", "tos", "interval"):
            return f'{tokens[0]} host "{t1}"'

    out: List[str] = []
    in_filter = len(tokens) >= 2 and tokens[0].lower() == "test" and tokens[1].lower().endswith("-policy-match")
    prev_was_quoted = False

    for idx, tok in enumerate(tokens):
        if idx == 0 or (tok.startswith('"') and tok.endswith('"')):
            out.append(tok)
            prev_was_quoted = tok.startswith('"') and tok.endswith('"')
            if idx > 0 and not prev_was_quoted and tok.lower() == "filter":
                in_filter = True
            continue

        low_tok = tok.lower()
        if low_tok == "filter":
            in_filter = True
            out.append(tok)
            prev_was_quoted = False
            continue

        prev_low = tokens[idx - 1].lower()
        prev2_low = tokens[idx - 2].lower() if idx >= 2 else ""

        if (
            is_ping_cmd
            and not has_host_kw
            and idx == len(tokens) - 1
            and prev_low not in _SCALAR_VALUE_PARENTS
            and low_tok not in ("host", "source", "count", "size", "ttl", "tos", "interval", "pattern")
        ):
            out.extend(["host", f'"{tok}"'])
            prev_was_quoted = True
            continue

        should_quote = False
        if not prev_was_quoted:
            if tok[0].isdigit() or any(ch in tok for ch in "/:.@\\="):
                should_quote = True
            elif prev_low in _SCALAR_VALUE_PARENTS:
                should_quote = True
            elif prev_low == "interface" and prev2_low != "high-availability":
                should_quote = True
            elif prev_low == "name" and prev2_low in ("group", "application", "profile", "rule", "vsys-name"):
                should_quote = True
            elif prev_low == "user" and prev2_low == "ip-user-mapping":
                should_quote = True
            elif in_filter and prev_low in _FILTER_SCALAR_PARENTS:
                should_quote = True

        if should_quote:
            out.append(f'"{tok}"')
            prev_was_quoted = True
        else:
            out.append(tok)
            prev_was_quoted = False

    return " ".join(out)


def _extract_xapi_xml(xapi: Any) -> Any:
    """Return full `<response>` root XML when supported (`xml_root()`), else `xml_result()`."""
    xml_root_fn = getattr(xapi, "xml_root", None)
    if callable(xml_root_fn):
        doc = xml_root_fn()
        if doc:
            return doc
    return xapi.xml_result()


class PanOSClient:
    """Thread-safe read-only XML-API wrapper for a single PAN-OS firewall (managed by PanOSClientPool)."""

    def __init__(
        self,
        device_name: str,
        hostname: str,
        api_key: str,
        label: str = "",
        verify_ssl: Optional[bool] = None,
        virtual_router: Optional[str] = None,
        ssl_fingerprint: Optional[Union[str, List[str]]] = None,
        port: int = 443,
        vsys: str = "vsys1",
    ):
        self.device_name = device_name
        self.hostname = hostname
        self.label = label
        self.verify_ssl = _resolve_verify_ssl() if verify_ssl is None else verify_ssl
        self.virtual_router = virtual_router
        self._cached_vr = virtual_router
        self.ssl_fingerprint = ssl_fingerprint

        port_int = int(port or 443)
        if not (1 <= port_int <= 65535):
            raise ValueError(f"Invalid port '{port}' for device '{device_name}' (must be 1..65535).")
        self.port = port_int
        self.vsys = str(vsys or "vsys1").strip() or "vsys1"
        self._io_lock = threading.RLock()
        self._ssl_context: Optional[ssl.SSLContext] = None
        self._fp_pinned = False

        try:
            fw_kwargs: Dict[str, Any] = {"hostname": hostname, "api_key": api_key}
            if self.port != 443:
                fw_kwargs["port"] = self.port
            if self.vsys != "vsys1":
                fw_kwargs["vsys"] = self.vsys
            self.fw = Firewall(**fw_kwargs)
            self._configure_ssl()
            vr_info = f", vr='{self.virtual_router}'" if self.virtual_router else ""
            fp_info = ", fp_pin=True" if self._fp_pinned else ""
            port_info = f":{self.port}" if self.port != 443 else ""
            vsys_info = f", vsys={self.vsys}" if self.vsys != "vsys1" else ""
            logger.info(
                f"[PanOSClient] Initialized: {device_name} ({label}) @ {hostname}{port_info} "
                f"(ssl_verify={self.verify_ssl}{vr_info}{fp_info}{vsys_info})"
            )
        except Exception as exc:
            logger.error(f"[PanOSClient] Failed to initialize {device_name}: {exc}")
            raise

    def _configure_ssl(self) -> None:
        """Configure pinned leaf SHA-256 context, CA bundle, system CAs, or lab unverified TLS."""
        if not hasattr(self.fw, "xapi") or self.fw.xapi is None:
            return

        self._fp_pinned = False
        raw_fps = self.ssl_fingerprint
        if raw_fps is None:
            normalized_name = self.device_name.upper().replace("-", "_").replace(".", "_")
            raw_fps = os.getenv(f"PANOS_SSL_FINGERPRINT_{normalized_name}") or os.getenv("PANOS_SSL_FINGERPRINT")

        allowed_fps: List[str] = []
        if raw_fps is not None:
            raw_list = [f.strip() for f in raw_fps.split(",")] if isinstance(raw_fps, str) else list(raw_fps)
            raw_list = [str(f).strip() for f in raw_list if str(f).strip()]
            if not raw_list:
                raise ValueError(f"Empty ssl_fingerprint configured for '{self.device_name}'.")
            for item in raw_list:
                norm = normalize_fingerprint(item)
                if not norm:
                    raise ValueError(
                        f"Invalid SHA-256 ssl_fingerprint for '{self.device_name}': {item!r} (expected 64 hex chars)."
                    )
                allowed_fps.append(norm)

        if allowed_fps:
            actual_fp = get_peer_certificate_fingerprint(self.hostname, port=self.port)
            if not actual_fp:
                raise ConnectionError(
                    f"[SECURITY ALERT] Unable to retrieve TLS certificate from {self.hostname}:{self.port} "
                    f"to verify pinned ssl_fingerprint for '{self.device_name}'."
                )
            if not any(hmac.compare_digest(actual_fp, fp) for fp in allowed_fps):
                formatted_actual = ":".join(actual_fp[i : i + 2] for i in range(0, len(actual_fp), 2))
                expected_str = ", ".join(":".join(fp[i : i + 2] for i in range(0, len(fp), 2)) for fp in allowed_fps)
                err_msg = (
                    f"[SECURITY ALERT] Certificate fingerprint mismatch for '{self.device_name}'!\n"
                    f"  Expected: {expected_str}\n"
                    f"  Received: {formatted_actual}\n"
                    f"Update 'ssl_fingerprint' in config/devices.yaml if the certificate rotated."
                )
                logger.error(err_msg)
                raise ValueError(err_msg)

            formatted_actual = ":".join(actual_fp[i : i + 2] for i in range(0, len(actual_fp), 2))
            logger.info(f"[PanOSClient] Verified SSL fingerprint for '{self.device_name}': SHA256:{formatted_actual}")
            self._ssl_context = _PinnedFingerprintSSLContext(allowed_fps, self.device_name)
            self._fp_pinned = True
            self.fw.xapi.ssl_context = self._ssl_context
            return

        if self.verify_ssl:
            cert_path = (os.getenv("PANOS_SSL_CERT_PATH") or "").strip()
            if cert_path:
                if not os.path.isfile(cert_path):
                    raise ValueError(f"PANOS_SSL_CERT_PATH '{cert_path}' does not exist.")
                self._ssl_context = ssl.create_default_context(cafile=cert_path)
            else:
                self._ssl_context = ssl.create_default_context()
        else:
            self._ssl_context = ssl._create_unverified_context()
        self.fw.xapi.ssl_context = self._ssl_context

    def _apply_timeout(self, timeout: Optional[int]) -> None:
        if timeout and timeout > 0:
            try:
                self.fw.timeout = timeout
                if hasattr(self.fw, "xapi") and self.fw.xapi is not None:
                    self.fw.xapi.timeout = timeout
            except Exception as exc:
                logger.debug(f"[PanOSClient] Could not set timeout: {exc}")

    def _ensure_ssl_context(self) -> None:
        """Fail closed if no verified TLS context is bound before issuing an XML-API call."""
        if self._ssl_context is None:
            raise RuntimeError(f"[{self.device_name}] Refusing XML-API call without configured TLS context.")
        if getattr(self.fw.xapi, "ssl_context", None) is not self._ssl_context:
            self.fw.xapi.ssl_context = self._ssl_context

    def _reset_fw_transport(self) -> None:
        """Atomically replace `xapi` with our verified TLS context intact so stale keep-alives cannot fail open."""
        if self._ssl_context is None:
            raise RuntimeError(f"[{self.device_name}] Cannot reset transport without configured TLS context.")
        new_xapi = self.fw.generate_xapi()
        new_xapi.ssl_context = self._ssl_context
        self.fw._xapi_private = new_xapi

    def _run_read_with_retry(
        self,
        op_label: str,
        timeout: int,
        fn,
        catch_pandevice_400: bool = False,
    ) -> Tuple[int, str]:
        """Run a read-only XML-API call under `_io_lock`, retrying once on dropped keep-alive sockets."""
        with self._io_lock:
            self._ensure_ssl_context()
            self._apply_timeout(timeout)
            for attempt in range(2):
                try:
                    return 200, _normalize_xml_response(fn())
                except Exception as exc:
                    retryable = (
                        attempt == 0
                        and (isinstance(exc, PanURLError) or not isinstance(exc, PanDeviceError))
                        and _is_stale_keepalive_error(exc)
                    )
                    if retryable:
                        logger.warning(f"[{self.device_name}] Stale keep-alive socket on {op_label}; retrying once.")
                        try:
                            self._reset_fw_transport()
                            self._apply_timeout(timeout)
                        except Exception as reset_exc:
                            logger.error(f"[{self.device_name}] Transport reset failed (fail-closed): {reset_exc}")
                            return 500, _format_error_xml(reset_exc)
                        continue
                    if isinstance(exc, PanDeviceError):
                        if catch_pandevice_400 and not isinstance(exc, PanURLError):
                            logger.warning(f"[{self.device_name}] PAN-OS {op_label} error: {exc}")
                            return 400, _format_error_xml(exc)
                        logger.error(f"[{self.device_name}] {op_label} failed: {exc}", exc_info=True)
                        return 500, _format_error_xml(exc)
                    logger.error(f"[{self.device_name}] {op_label} failed: {exc}", exc_info=True)
                    return 500, _format_error_xml(exc)
        return 500, _format_error_xml("Unexpected retry exhaustion")

    def execute_op(self, cli_cmd: str, timeout: int = 15) -> Tuple[int, str]:
        """Execute a PAN-OS operational command (`type=op`) via XML-API."""
        if not cli_cmd or not isinstance(cli_cmd, str):
            return 400, _format_error_xml("Empty or invalid CLI command provided")

        prepared_cmd = normalize_panos_op_cli(cli_cmd)

        def _run_op():
            if prepared_cmd.startswith("<"):
                return self.fw.op(prepared_cmd, cmd_xml=False, xml=True)
            return self.fw.op(prepared_cmd, xml=True)

        return self._run_read_with_retry("execute_op", timeout, _run_op, catch_pandevice_400=True)

    def execute_log(self, log_type: str = "traffic", query: str = "", nlogs: int = 50, timeout: int = 30) -> Tuple[int, str]:
        """Execute an async PAN-OS log query (`type=log`)."""
        clean_log_type = (log_type or "traffic").strip().lower()

        def _run_log():
            self.fw.xapi.log(log_type=clean_log_type, nlogs=nlogs, skip=0, filter=query or "", timeout=timeout)
            return _extract_xapi_xml(self.fw.xapi)

        return self._run_read_with_retry(f"execute_log({log_type})", timeout, _run_log)

    def execute_report(self, report_name: str, report_type: str = "predefined", timeout: int = 20) -> Tuple[int, str]:
        """Execute a PAN-OS report query (`type=report`)."""
        if not report_name or not isinstance(report_name, str) or not report_name.strip():
            return 400, _format_error_xml("Invalid or empty report name provided")

        clean_name = report_name.strip()
        clean_type = (report_type or "predefined").strip().lower()

        def _run_report():
            rep_kw: Dict[str, Any] = {"reporttype": clean_type, "reportname": clean_name, "timeout": timeout}
            if clean_type == "custom" or self.vsys != "vsys1":
                rep_kw["vsys"] = self.vsys
            self.fw.xapi.report(**rep_kw)
            return _extract_xapi_xml(self.fw.xapi)

        return self._run_read_with_retry(
            f"execute_report({report_name})",
            timeout,
            _run_report,
            catch_pandevice_400=True,
        )

    def execute_get(self, xpath: str, timeout: int = 15) -> Tuple[int, str]:
        """Execute a read-only configuration lookup (`type=config&action=get`)."""
        if not xpath or not isinstance(xpath, str):
            return 400, _format_error_xml("Invalid or empty XPath provided")

        clean_xpath = xpath.strip()

        def _run_get():
            self.fw.xapi.get(xpath=clean_xpath)
            return _extract_xapi_xml(self.fw.xapi)

        return self._run_read_with_retry("execute_get", timeout, _run_get, catch_pandevice_400=True)

    def execute_show(self, xpath: str, timeout: int = 15) -> Tuple[int, str]:
        """Execute a read-only active running configuration lookup (`type=config&action=show`)."""
        if not xpath or not isinstance(xpath, str):
            return 400, _format_error_xml("Invalid or empty XPath provided")

        clean_xpath = xpath.strip()

        def _run_show():
            self.fw.xapi.show(xpath=clean_xpath)
            return _extract_xapi_xml(self.fw.xapi)

        return self._run_read_with_retry("execute_show", timeout, _run_show, catch_pandevice_400=True)


class PanOSClientPool:
    """Lazy singleton connection pool managing PAN-OS firewalls declared in `config/devices.yaml`."""

    _instance: Optional["PanOSClientPool"] = None
    _lock = threading.Lock()

    def __init__(self, registry_path: Optional[Path] = None):
        self._connections: Dict[str, PanOSClient] = {}
        self._pool_lock = threading.Lock()
        self._registry_path = registry_path
        self._registry = self._load_registry()
        self._default_device = self._resolve_default()
        logger.info(f"[Pool] Registry loaded: {len(self._registry)} device(s), default='{self._default_device}'")

    @classmethod
    def get_instance(cls) -> "PanOSClientPool":
        """Return the singleton connection pool."""
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = cls()
        return cls._instance

    def _load_registry(self) -> dict:
        """Load device inventory from explicit `registry_path`, `NEO_DEVICES_CONFIG`, or package config."""
        if self._registry_path is not None:
            explicit = Path(self._registry_path)
            if not explicit.exists():
                raise FileNotFoundError(f"Device registry not found at explicit path: {explicit}")
            paths = [explicit]
        else:
            env_cfg = (os.getenv("NEO_DEVICES_CONFIG") or "").strip()
            paths = [Path(env_cfg).expanduser()] if env_cfg else [_DEFAULT_REGISTRY_PATH]

        for path in paths:
            if path.exists():
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        data = yaml.safe_load(f) or {}
                    devices = data.get("firewalls", {})
                    if not devices:
                        raise ValueError(f"No firewalls defined in {path}")
                    logger.info(f"[Pool] Loaded {len(devices)} device(s) from {path}")
                    return devices
                except Exception as exc:
                    raise RuntimeError(f"Failed to load device registry: {exc}") from exc

        raise FileNotFoundError("Device registry not found. Create config/devices.yaml with your firewall definitions.")

    def _resolve_default(self) -> str:
        for name, cfg in self._registry.items():
            if cfg.get("default", False):
                return name
        first = next(iter(self._registry))
        logger.warning(f"[Pool] No default device marked — using '{first}'")
        return first

    def _resolve_effective_hostname(self, device_name: str, cfg: dict) -> Optional[str]:
        normalized = device_name.upper().replace("-", "_").replace(".", "_")
        env_host = os.getenv(f"PANOS_HOSTNAME_{normalized}") or (
            os.getenv("PANOS_HOSTNAME") if device_name == self._default_device else None
        )
        return (env_host or "").strip() or cfg.get("ip")

    def get_client(self, device_name: Optional[str] = None) -> PanOSClient:
        """Return a cached or lazily initialized `PanOSClient` for `device_name` (or default device)."""
        if device_name is None or (isinstance(device_name, str) and device_name.lower() == "default"):
            device_name = self._default_device

        if device_name in self._connections:
            return self._connections[device_name]

        with self._pool_lock:
            if device_name in self._connections:
                return self._connections[device_name]

            if device_name not in self._registry:
                available = ", ".join(self._registry.keys())
                raise ValueError(f"Device '{device_name}' not found in registry. Available: {available}")

            cfg = self._registry[device_name]
            hostname = self._resolve_effective_hostname(device_name, cfg)
            label = cfg.get("label", device_name)

            if not hostname:
                raise ValueError(f"No IP address or PANOS_HOSTNAME configured for device '{device_name}'")

            from core.integrations.secrets import get_secret

            normalized_name = device_name.lower().replace("-", "_").replace(".", "_")
            secret_key = f"panos_api_key_{normalized_name}"

            api_key = None
            try:
                api_key = get_secret(secret_key)
            except Exception as exc:
                logger.debug(f"[Pool] Secret lookup '{secret_key}' skipped: {exc}")

            if not api_key and (device_name == self._default_device or len(self._registry) == 1):
                try:
                    api_key = get_secret("panos_api_key")
                except Exception:
                    api_key = os.getenv("PANOS_API_KEY")

            if not api_key:
                raise ValueError(
                    f"Failed to load API key for '{device_name}' (tried '{secret_key}' and 'panos_api_key')."
                )

            client = PanOSClient(
                device_name=device_name,
                hostname=hostname,
                api_key=api_key,
                label=label,
                verify_ssl=None,
                virtual_router=cfg.get("virtual_router"),
                ssl_fingerprint=cfg.get("ssl_fingerprint"),
                port=int(cfg.get("port", 443) or 443),
                vsys=str(cfg.get("vsys", "vsys1") or "vsys1"),
            )
            self._connections[device_name] = client
            return client

    def get_device_info(self) -> List[Dict[str, Any]]:
        """Return non-secret metadata dicts for all managed firewalls."""
        with self._pool_lock:
            devices = []
            for name, cfg in self._registry.items():
                conn = self._connections.get(name)
                devices.append({
                    "name": name,
                    "ip": conn.hostname if conn is not None else (self._resolve_effective_hostname(name, cfg) or "unknown"),
                    "port": int(cfg.get("port", 443) or 443),
                    "vsys": cfg.get("vsys", "vsys1"),
                    "label": cfg.get("label", name),
                    "default": cfg.get("default", False),
                    "virtual_router": cfg.get("virtual_router"),
                    "ssl_fingerprint": cfg.get("ssl_fingerprint"),
                    "connected": name in self._connections,
                })
            return devices
