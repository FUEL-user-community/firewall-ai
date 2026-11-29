"""
Pydantic argument schemas for core native firewall tools.

Validates argument values (host IPs, CIDRs, XPaths, log types, `command` -> `cmd` normalization)
before executing XML-API calls.
"""

import ipaddress
import re
from typing import Optional

from pydantic import BaseModel, field_validator

_FQDN_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.\-]+$")
_PREFIX_RE = re.compile(r"^[^/]+/\d{1,3}$")


def _validate_address(v: str, *, allow_cidr: bool, allow_any: bool = True) -> str:
    """Validate host IP, CIDR prefix (rejecting dotted masks), FQDN, or `'any'`."""
    if allow_any and v in ("any", ""):
        return v
    try:
        ipaddress.ip_address(v)
        return v
    except ValueError:
        pass
    if allow_cidr and _PREFIX_RE.match(v):
        try:
            ipaddress.ip_network(v, strict=False)
            return v
        except ValueError:
            pass
    # Reject malformed all-numeric strings (e.g. 10.0.0.256) instead of treating them as FQDNs.
    if "/" not in v and _FQDN_RE.match(v) and not re.fullmatch(r"[\d.]+", v):
        return v
    kind = "IP address, CIDR (a.b.c.d/nn), FQDN" if allow_cidr else "single IP address, FQDN"
    suffix = " or 'any'" if allow_any else ""
    raise ValueError(f"'{v}' is not a valid {kind}{suffix}")


class TestSecurityPolicyArgs(BaseModel):
    source: str
    destination: str
    port: str
    protocol: str = "6"
    from_zone: Optional[str] = None
    to_zone: Optional[str] = None
    application: Optional[str] = None
    target_device: Optional[str] = None

    @field_validator("source", "destination")
    @classmethod
    def validate_ip_or_any(cls, v: str) -> str:
        return _validate_address(v, allow_cidr=False)


class TestNatPolicyArgs(BaseModel):
    source: str
    destination: str
    port: str
    protocol: str = "6"
    from_zone: Optional[str] = None
    to_interface: Optional[str] = None
    target_device: Optional[str] = None

    @field_validator("source", "destination")
    @classmethod
    def validate_ip_or_any(cls, v: str) -> str:
        return _validate_address(v, allow_cidr=False)


class TestPacketWalkArgs(BaseModel):
    source: str
    destination: str
    port: str = "443"
    protocol: str = "6"
    from_zone: Optional[str] = None
    to_zone: Optional[str] = None
    application: Optional[str] = None
    virtual_router: Optional[str] = "default"
    target_device: Optional[str] = None

    @field_validator("source", "destination")
    @classmethod
    def validate_ip_or_any(cls, v: str) -> str:
        return _validate_address(v, allow_cidr=False)


class GetLiveConfigArgs(BaseModel):
    xpath: str
    scope: str = "running"
    target_device: Optional[str] = None

    @field_validator("xpath")
    @classmethod
    def validate_xpath(cls, v: str) -> str:
        if not v.startswith("/"):
            raise ValueError(f"xpath must start with '/', got: '{v}'")
        return v

    @field_validator("scope")
    @classmethod
    def validate_scope(cls, v: str) -> str:
        clean = (v or "running").strip().lower()
        if clean not in ("running", "candidate"):
            raise ValueError(f"Invalid scope '{v}'. Must be 'running' or 'candidate'.")
        return clean


class ExecuteLogQueryArgs(BaseModel):
    log_type: str
    filter_query: Optional[str] = None
    limit: int = 20
    target_device: Optional[str] = None

    @field_validator("log_type")
    @classmethod
    def validate_log_type(cls, v: str) -> str:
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
        if v.lower() not in valid:
            raise ValueError(f"'{v}' not in valid log types: {sorted(valid)}")
        return v.lower()


class ExecuteOperationalCommandArgs(BaseModel):
    cmd: Optional[str] = None
    command: Optional[str] = None
    target_device: Optional[str] = None

    def model_dump(self, *args, **kwargs):
        data = super().model_dump(*args, **kwargs)
        effective_cmd = data.get("cmd") or data.get("command")
        if not effective_cmd:
            raise ValueError("Operational command ('cmd' or 'command') is required.")
        return {
            "cmd": effective_cmd.strip(),
            "target_device": data.get("target_device"),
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
        return _validate_address(clean, allow_cidr=True, allow_any=False)


class TestPbfPolicyArgs(BaseModel):
    source: str
    destination: str
    destination_port: Optional[str] = "443"
    protocol: Optional[str] = "6"
    from_zone: Optional[str] = None
    application: Optional[str] = None
    target_device: Optional[str] = None

    @field_validator("source", "destination")
    @classmethod
    def validate_ip_or_any(cls, v: str) -> str:
        return _validate_address(v, allow_cidr=False)


TOOL_SCHEMAS = {
    "test_security_policy": TestSecurityPolicyArgs,
    "test_nat_policy": TestNatPolicyArgs,
    "test_packet_walk": TestPacketWalkArgs,
    "test_routing_fib": TestRoutingFibArgs,
    "test_pbf_policy": TestPbfPolicyArgs,
    "get_live_config": GetLiveConfigArgs,
    "execute_log_query": ExecuteLogQueryArgs,
    "execute_operational_command": ExecuteOperationalCommandArgs,
}
