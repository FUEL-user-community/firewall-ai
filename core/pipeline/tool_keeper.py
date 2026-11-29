"""
Tool registry loader.

Mounts all 13 native read-only PAN-OS tools plus every operational CLI wrapper/macro from
`config/commands.yaml` flat on Turn 0 with explicit Python `inspect.Signature` bindings.
"""

import inspect
import logging
import os
import string
from typing import Any, List, Optional

import yaml

from core.panos.config import get_live_config
from core.panos.logs import execute_log_query
from core.panos.ops import (
    execute_operational_command,
    test_nat_policy,
    test_packet_walk,
    test_pbf_policy,
    test_routing_fib,
    test_security_policy,
)
from core.panos.posture import (
    get_device_inventory,
    get_device_profile,
    get_registered_tags,
    get_rule_hit_counts,
    get_telemetry_snapshot,
    inspect_app_id,
)

logger = logging.getLogger(__name__)


class ToolKeeper:
    """Loads native PAN-OS tools and builds typed Python callables from `config/commands.yaml`."""

    def __init__(self):
        self.registry_path = self._resolve_path()
        self.commands = self._load_yaml()
        self._tools_cache: Optional[List[Any]] = None

    @staticmethod
    def _resolve_path() -> str:
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        return os.path.join(root, "config", "commands.yaml")

    def _load_yaml(self) -> dict:
        if not os.path.exists(self.registry_path):
            logger.error(f"[TOOLS] Registry not found: {self.registry_path}")
            return {}
        try:
            with open(self.registry_path, "r", encoding="utf-8") as f:
                return yaml.safe_load(f) or {}
        except Exception as exc:
            logger.error(f"[TOOLS] YAML Load Error: {exc}")
            return {}

    @staticmethod
    def _extract_template_params(templates) -> list[str]:
        seen: list[str] = []
        formatter = string.Formatter()
        for tmpl in templates:
            if not isinstance(tmpl, str):
                continue
            try:
                for _, field_name, _, _ in formatter.parse(tmpl):
                    if field_name and field_name not in seen and field_name != "target_device":
                        seen.append(field_name)
            except Exception:
                continue
        return seen

    @staticmethod
    def _bind_explicit_signature(fn, tool_id: str, param_names: list[str], doc_text: str):
        """
        Bind an explicit `inspect.Signature` (no `**kwargs`) so Gemini receives exact parameter
        declarations and `ToolExecutor.unsupported_args()` catches hallucinated filter arguments.
        """
        params = [
            inspect.Parameter(p, inspect.Parameter.POSITIONAL_OR_KEYWORD, annotation=str)
            for p in param_names
        ]
        params.append(
            inspect.Parameter(
                "target_device",
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                default=None,
                annotation=Optional[str],
            )
        )
        fn.__name__ = str(tool_id)
        fn.__doc__ = str(doc_text)
        fn.__signature__ = inspect.Signature(params, return_annotation=str)
        annotations = {p: str for p in param_names}
        annotations["target_device"] = Optional[str]
        annotations["return"] = str
        fn.__annotations__ = annotations
        return fn

    def _create_function(self, tool_id: str, details: dict):
        cmd = details.get("cmd")
        cmd_list = details.get("commands")
        desc = details.get("description")

        def _sanitize_kwargs(kw: dict) -> dict[str, str]:
            clean: dict[str, str] = {}
            for k, v in kw.items():
                val_str = str(v)
                if any(c in val_str for c in '<>|&;`\'\"$\\{}'):
                    raise ValueError(f"Invalid characters detected in argument '{k}'")
                clean[k] = val_str
            return clean

        if cmd_list and isinstance(cmd_list, list):
            param_names = self._extract_template_params(cmd_list)

            def macro_func(target_device=None, frozen_list=cmd_list, **kwargs):
                try:
                    safe_kwargs = _sanitize_kwargs(kwargs)
                except ValueError as ve:
                    return f"Input Validation Error: {ve}"
                results = []
                for c in frozen_list:
                    try:
                        final_c = c.format(**safe_kwargs)
                        out = execute_operational_command(final_c, target_device=target_device)
                        results.append(f"--- CMD: {final_c} ---\n{out}")
                    except Exception as exc:
                        results.append(f"--- CMD: {c} (FAILED) ---\nError: {exc}")
                return "\n".join(results)

            doc_str = str(desc or f"Execute PAN-OS macro: {', '.join(cmd_list)}")
            return self._bind_explicit_signature(macro_func, tool_id, param_names, doc_str)

        if cmd:
            param_names = self._extract_template_params([cmd])

            def tool_func(target_device=None, **kwargs):
                try:
                    safe_kwargs = _sanitize_kwargs(kwargs)
                    final_cmd = cmd.format(**safe_kwargs)
                    return execute_operational_command(final_cmd, target_device=target_device)
                except ValueError as ve:
                    return f"Input Validation Error: {ve}"
                except Exception as exc:
                    return f"Error: {exc}"

            base_doc = str(desc or f"Execute PAN-OS command: {cmd}").strip()
            if cmd and cmd not in base_doc:
                base_doc = f"{base_doc} (CLI: {cmd})"
            return self._bind_explicit_signature(tool_func, tool_id, param_names, base_doc)

        return None

    def get_tools(self) -> list:
        """Return the complete flat catalog of native + YAML read-only PAN-OS tools."""
        if self._tools_cache is not None:
            return list(self._tools_cache)

        tools: list = [
            get_device_profile,
            test_security_policy,
            test_nat_policy,
            test_routing_fib,
            test_pbf_policy,
            test_packet_walk,
            get_device_inventory,
            get_telemetry_snapshot,
            get_registered_tags,
            inspect_app_id,
            get_rule_hit_counts,
            execute_operational_command,
            get_live_config,
            execute_log_query,
        ]

        for tool_id, details in self.commands.items():
            if not isinstance(details, dict):
                continue
            func = self._create_function(tool_id, details)
            if func is not None:
                tools.append(func)

        self._tools_cache = tools
        logger.info(f"[TOOLS] Mounted flat read-only catalog: {len(tools)} tools.")
        return list(tools)
