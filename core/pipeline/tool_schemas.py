"""
Pydantic argument schemas for core native firewall tools.

Validates argument values (host IPs, CIDRs, XPaths, log types, `command` -> `cmd` normalization)
before executing XML-API calls.
"""

import ipaddress
import math
import re
from typing import Optional, Union

from pydantic import BaseModel, field_validator

_FQDN_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.\-]+$")
_PREFIX_RE = re.compile(r"^[^/]+/\d{1,3}$")
_COUNTER_ASPECT_RE = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")


def _validate_address(v: str, *, allow_cidr: bool, allow_any: bool = True, allow_fqdn: bool = True) -> str:
    """Validate host IP, CIDR prefix (rejecting dotted masks), FQDN, or `'any'`."""
    s = (v or "").strip()
    if allow_any and s in ("any", ""):
        return s
    try:
        ipaddress.ip_address(s)
        return s
    except ValueError:
        pass
    if allow_cidr and _PREFIX_RE.match(s):
        try:
            ipaddress.ip_network(s, strict=False)
            return s
        except ValueError:
            pass
    # Reject bare host labels without '.', CIDR slashes, or malformed numeric strings (e.g. 10.0.0.256).
    if allow_fqdn and "/" not in s and "." in s and _FQDN_RE.match(s) and not re.fullmatch(r"[\d.]+", s):
        return s
    parts = ["single IP address"]
    if allow_cidr:
        parts.append("CIDR (a.b.c.d/nn)")
    if allow_fqdn:
        parts.append("FQDN")
    kind = ", ".join(parts)
    suffix = " or 'any'" if allow_any else ""
    raise ValueError(f"'{v}' is not a valid {kind}{suffix}")


def _coerce_opt_str(v: Optional[str]) -> Optional[str]:
    if v is None:
        return None
    s = str(v).strip()
    return s or None


def _coerce_port_or_proto(v: Optional[Union[str, int]], default: str) -> str:
    if v is None:
        return default
    s = str(v).strip()
    return s or default


class TestSecurityPolicyArgs(BaseModel):
    source: str
    destination: str
    port: Optional[Union[str, int]] = "443"
    protocol: Optional[Union[str, int]] = "6"
    from_zone: Optional[str] = None
    to_zone: Optional[str] = None
    application: Optional[str] = None
    target_device: Optional[str] = None

    @field_validator("source", "destination")
    @classmethod
    def validate_ip_or_any(cls, v: str) -> str:
        return _validate_address(v, allow_cidr=False)

    @field_validator("port", mode="before")
    @classmethod
    def coerce_port(cls, v: Optional[Union[str, int]]) -> str:
        return _coerce_port_or_proto(v, "443")

    @field_validator("protocol", mode="before")
    @classmethod
    def coerce_protocol(cls, v: Optional[Union[str, int]]) -> str:
        return _coerce_port_or_proto(v, "6")

    @field_validator("from_zone", "to_zone", "application", "target_device")
    @classmethod
    def strip_opts(cls, v: Optional[str]) -> Optional[str]:
        return _coerce_opt_str(v)


class TestNatPolicyArgs(BaseModel):
    source: str
    destination: str
    port: Optional[Union[str, int]] = "443"
    protocol: Optional[Union[str, int]] = "6"
    from_zone: Optional[str] = None
    to_zone: Optional[str] = None
    to_interface: Optional[str] = None
    target_device: Optional[str] = None

    @field_validator("source", "destination")
    @classmethod
    def validate_ip_or_any(cls, v: str) -> str:
        return _validate_address(v, allow_cidr=False)

    @field_validator("port", mode="before")
    @classmethod
    def coerce_port(cls, v: Optional[Union[str, int]]) -> str:
        return _coerce_port_or_proto(v, "443")

    @field_validator("protocol", mode="before")
    @classmethod
    def coerce_protocol(cls, v: Optional[Union[str, int]]) -> str:
        return _coerce_port_or_proto(v, "6")

    @field_validator("from_zone", "to_zone", "to_interface", "target_device")
    @classmethod
    def strip_opts(cls, v: Optional[str]) -> Optional[str]:
        return _coerce_opt_str(v)


class TestPacketWalkArgs(BaseModel):
    source: str
    destination: str
    port: Optional[Union[str, int]] = "443"
    protocol: Optional[Union[str, int]] = "6"
    from_zone: Optional[str] = None
    to_zone: Optional[str] = None
    application: Optional[str] = None
    virtual_router: Optional[str] = "default"
    target_device: Optional[str] = None

    @field_validator("source", "destination")
    @classmethod
    def validate_single_ip(cls, v: str) -> str:
        return _validate_address(v, allow_cidr=False, allow_any=False, allow_fqdn=False)

    @field_validator("port", mode="before")
    @classmethod
    def coerce_port(cls, v: Optional[Union[str, int]]) -> str:
        return _coerce_port_or_proto(v, "443")

    @field_validator("protocol", mode="before")
    @classmethod
    def coerce_protocol(cls, v: Optional[Union[str, int]]) -> str:
        return _coerce_port_or_proto(v, "6")

    @field_validator("from_zone", "to_zone", "application", "virtual_router", "target_device")
    @classmethod
    def strip_opts(cls, v: Optional[str]) -> Optional[str]:
        return _coerce_opt_str(v)


class GetLiveConfigArgs(BaseModel):
    xpath: str
    scope: str = "running"
    target_device: Optional[str] = None

    @field_validator("xpath")
    @classmethod
    def validate_xpath(cls, v: str) -> str:
        clean = (v or "").strip()
        if not clean.startswith("/"):
            raise ValueError(f"xpath must start with '/', got: '{v}'")
        return clean

    @field_validator("scope")
    @classmethod
    def validate_scope(cls, v: str) -> str:
        clean = (v or "running").strip().lower()
        if clean not in ("running", "candidate"):
            raise ValueError(f"Invalid scope '{v}'. Must be 'running' or 'candidate'.")
        return clean

    @field_validator("target_device")
    @classmethod
    def strip_target(cls, v: Optional[str]) -> Optional[str]:
        return _coerce_opt_str(v)


class ExecuteLogQueryArgs(BaseModel):
    log_type: str
    filter_query: Optional[str] = None
    limit: int = 20
    target_device: Optional[str] = None

    @field_validator("log_type")
    @classmethod
    def validate_log_type(cls, v: str) -> str:
        clean = (v or "").strip().lower()
        valid = {
            "traffic",
            "threat",
            "system",
            "config",
            "userid",
            "hipmatch",
            "globalprotect",
            "url",
            "wildfire",
            "data",
            "corr",
            "gtp",
            "sctp",
            "tunnel",
            "auth",
            "decryption",
        }
        if clean not in valid:
            raise ValueError(f"'{v}' not in valid log types: {sorted(valid)}")
        return clean

    @field_validator("filter_query", "target_device")
    @classmethod
    def strip_opts(cls, v: Optional[str]) -> Optional[str]:
        return _coerce_opt_str(v)


class ExecuteOperationalCommandArgs(BaseModel):
    cmd: Optional[str] = None
    command: Optional[str] = None
    target_device: Optional[str] = None

    def model_dump(self, *args, **kwargs):
        data = super().model_dump(*args, **kwargs)
        effective_cmd = (data.get("cmd") or "").strip() or (data.get("command") or "").strip()
        if not effective_cmd:
            raise ValueError("Operational command ('cmd' or 'command') is required.")
        return {
            "cmd": effective_cmd,
            "target_device": _coerce_opt_str(data.get("target_device")),
        }


class TestRoutingFibArgs(BaseModel):
    ip: str
    virtual_router: Optional[str] = "default"
    target_device: Optional[str] = None

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        clean = v.strip() if v else ""
        if not clean:
            raise ValueError("IP address cannot be empty.")
        return _validate_address(clean, allow_cidr=True, allow_any=False, allow_fqdn=False)

    @field_validator("virtual_router", "target_device")
    @classmethod
    def strip_opts(cls, v: Optional[str]) -> Optional[str]:
        return _coerce_opt_str(v)


class TestPbfPolicyArgs(BaseModel):
    source: str
    destination: str
    destination_port: Optional[Union[str, int]] = "443"
    protocol: Optional[Union[str, int]] = "6"
    from_zone: Optional[str] = None
    application: Optional[str] = None
    target_device: Optional[str] = None

    @field_validator("source", "destination")
    @classmethod
    def validate_ip_or_any(cls, v: str) -> str:
        return _validate_address(v, allow_cidr=False)

    @field_validator("destination_port", mode="before")
    @classmethod
    def coerce_port(cls, v: Optional[Union[str, int]]) -> str:
        return _coerce_port_or_proto(v, "443")

    @field_validator("protocol", mode="before")
    @classmethod
    def coerce_protocol(cls, v: Optional[Union[str, int]]) -> str:
        return _coerce_port_or_proto(v, "6")

    @field_validator("from_zone", "application", "target_device")
    @classmethod
    def strip_opts(cls, v: Optional[str]) -> Optional[str]:
        return _coerce_opt_str(v)


class GetCounterDeltaArgs(BaseModel):
    aspect: str = "drop"
    window_sec: Optional[Union[float, int, str]] = 3.0
    target_device: Optional[str] = None

    @field_validator("aspect", mode="before")
    @classmethod
    def validate_aspect(cls, v: Optional[str]) -> str:
        clean = str(v if v is not None else "drop").strip().lower() or "drop"
        if not _COUNTER_ASPECT_RE.match(clean):
            raise ValueError(f"Invalid counter aspect '{v}'.")
        return clean

    @field_validator("window_sec", mode="before")
    @classmethod
    def coerce_window_sec(cls, v: Optional[Union[float, int, str]]) -> float:
        if v is None or (isinstance(v, str) and not v.strip()):
            return 3.0
        if isinstance(v, bool):
            raise ValueError(f"Invalid window_sec '{v}'.")
        try:
            val = float(v)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid window_sec '{v}'.") from exc
        if not math.isfinite(val):
            raise ValueError(f"Invalid window_sec '{v}'.")
        return max(1.0, min(10.0, val))

    @field_validator("target_device")
    @classmethod
    def strip_target(cls, v: Optional[str]) -> Optional[str]:
        return _coerce_opt_str(v)


TOOL_SCHEMAS = {
    "test_security_policy": TestSecurityPolicyArgs,
    "test_nat_policy": TestNatPolicyArgs,
    "test_packet_walk": TestPacketWalkArgs,
    "test_routing_fib": TestRoutingFibArgs,
    "test_pbf_policy": TestPbfPolicyArgs,
    "get_counter_delta": GetCounterDeltaArgs,
    "get_live_config": GetLiveConfigArgs,
    "execute_log_query": ExecuteLogQueryArgs,
    "execute_operational_command": ExecuteOperationalCommandArgs,
}
