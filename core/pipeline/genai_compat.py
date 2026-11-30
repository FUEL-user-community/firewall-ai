"""
Gemini SDK adapter (`google-genai` v2).

Presents `CoreBrain`'s minimal `start_chat` / `send_message` interface on top of
`google.genai`, hiding native `thought=True` tokens from visible output and avoiding
unnecessary per-turn `GenerateContentConfig` rebuilds.
"""

from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional


@dataclass(frozen=True)
class _CompatFunctionResponse:
    name: str
    response: Dict[str, Any]


@dataclass(frozen=True)
class _CompatFunctionResponsePart:
    function_response: _CompatFunctionResponse


def make_function_response_part(name: str, result_text: str) -> _CompatFunctionResponsePart:
    """Build a lightweight `function_response` part consumed by `_GenaiV2CompatChat`."""
    return _CompatFunctionResponsePart(
        function_response=_CompatFunctionResponse(
            name=name,
            response={"result": result_text},
        )
    )


class _GenaiV2PartView:
    """Expose visible `.text` and `.function_call` while keeping native model thoughts separate."""

    def __init__(self, raw_part: Any):
        self._raw = raw_part
        self.thought = bool(getattr(raw_part, "thought", False))
        raw_txt = getattr(raw_part, "text", None)
        self.thought_text = (raw_txt or "") if self.thought else ""
        self.text = "" if self.thought else (raw_txt or "")
        fc = getattr(raw_part, "function_call", None)
        self.function_call = fc if (fc is not None and getattr(fc, "name", None)) else None


def _extract_usage_metadata(raw_resp: Any) -> Dict[str, int]:
    """Safely normalize `usage_metadata` token counts to non-negative ints (ignoring `None`/bools)."""
    counts = {
        "input_tokens": 0,
        "cached_tokens": 0,
        "output_tokens": 0,
        "thought_tokens": 0,
    }
    meta = getattr(raw_resp, "usage_metadata", None)
    if meta is None:
        return counts
    field_map = (
        ("input_tokens", "prompt_token_count"),
        ("cached_tokens", "cached_content_token_count"),
        ("output_tokens", "candidates_token_count"),
        ("thought_tokens", "thoughts_token_count"),
    )
    for dst_key, src_attr in field_map:
        raw_val = meta.get(src_attr) if isinstance(meta, dict) else getattr(meta, src_attr, None)
        if raw_val is None or isinstance(raw_val, bool):
            continue
        if isinstance(raw_val, (int, float)):
            ival = int(raw_val)
            if ival > 0:
                counts[dst_key] = ival
    return counts


class _GenaiV2ResponseView:
    """Normalize `GenerateContentResponse` fields (`parts`, `text`, `candidates`, `prompt_feedback`, `usage`)."""

    def __init__(self, raw_resp: Any):
        self._raw = raw_resp
        self.prompt_feedback = getattr(raw_resp, "prompt_feedback", None)
        cands = getattr(raw_resp, "candidates", None) or []
        self.candidates = cands
        raw_parts = (cands[0].content.parts or []) if (cands and getattr(cands[0], "content", None)) else []
        self.parts = [_GenaiV2PartView(p) for p in raw_parts]
        self.usage = _extract_usage_metadata(raw_resp)

    @property
    def text(self) -> str:
        return "\n".join(p.text for p in self.parts if p.text).strip()


class _GenaiV2CompatChat:
    """Stateful `google.genai` chat session initialized upfront with request timeout and thinking level."""

    def __init__(
        self,
        client: Any,
        genai_types: Any,
        model_name: str,
        tools: List[Callable],
        system_instruction: str,
        safety_settings: Any,
        thinking_level: str = "HIGH",
        timeout_ms: Optional[int] = None,
        temperature: Optional[float] = None,
        max_output_tokens: int = 16384,
    ):
        self._client = client
        self._types = genai_types
        self._model_name = model_name
        self._tools = list(tools or [])
        self._system_instruction = system_instruction
        self._safety = self._convert_safety(safety_settings)
        norm_level = (thinking_level or "HIGH").strip().upper()
        self._thinking_level = norm_level if norm_level in ("LOW", "MEDIUM", "HIGH", "XHIGH") else "HIGH"
        self._timeout_ms = timeout_ms
        self._temperature = temperature
        self._max_output_tokens = int(max_output_tokens)
        self._chat = self._client.chats.create(
            model=self._model_name,
            config=self._build_config(),
        )

    def _convert_safety(self, raw_safety: Any) -> List[Any]:
        if not raw_safety:
            return []
        return [
            self._types.SafetySetting(category=item["category"], threshold=item["threshold"])
            for item in raw_safety
            if isinstance(item, dict) and item.get("category") and item.get("threshold")
        ]

    def _build_thinking_config(self) -> Any:
        model_low = (self._model_name or "").lower()
        if any(tag in model_low for tag in ("gemini-3", "gemini-4")):
            level = self._thinking_level
            thinking_enum = getattr(self._types, "ThinkingLevel", None)
            members = getattr(thinking_enum, "__members__", ()) if thinking_enum is not None else ()
            if members and level not in members:
                level = "HIGH" if "HIGH" in members else next(iter(members))
            return self._types.ThinkingConfig(include_thoughts=True, thinking_level=level)
        if "gemini-2.5" in model_low:
            budgets = {"LOW": 1024, "MEDIUM": 8192, "HIGH": 24576, "XHIGH": 24576}
            return self._types.ThinkingConfig(
                include_thoughts=True,
                thinking_budget=budgets.get(self._thinking_level, 8192),
            )
        if "thinking" in model_low:
            return self._types.ThinkingConfig(include_thoughts=True)
        return None

    def _build_config(self, disable_tools: bool = False) -> Any:
        kw: Dict[str, Any] = {
            "system_instruction": self._system_instruction,
            "automatic_function_calling": self._types.AutomaticFunctionCallingConfig(disable=True),
            "max_output_tokens": self._max_output_tokens,
        }
        if self._temperature is not None:
            kw["temperature"] = float(self._temperature)
        if self._timeout_ms is not None and hasattr(self._types, "HttpOptions"):
            kw["http_options"] = self._types.HttpOptions(timeout=int(self._timeout_ms))
        if self._tools:
            kw["tools"] = self._tools
            if disable_tools:
                kw["tool_config"] = self._types.ToolConfig(
                    function_calling_config=self._types.FunctionCallingConfig(mode="NONE")
                )
        if self._safety:
            kw["safety_settings"] = self._safety
        thinking_cfg = self._build_thinking_config()
        if thinking_cfg is not None:
            kw["thinking_config"] = thinking_cfg
        return self._types.GenerateContentConfig(**kw)

    def _convert_outbound_item(self, item: Any) -> Any:
        if isinstance(item, str):
            return self._types.Part.from_text(text=item)
        fr = getattr(item, "function_response", None)
        if fr is not None and getattr(fr, "name", None):
            resp_map = dict(fr.response) if getattr(fr, "response", None) is not None else {}
            return self._types.Part.from_function_response(name=str(fr.name), response=resp_map)
        txt = getattr(item, "text", None)
        if isinstance(txt, str):
            return self._types.Part.from_text(text=txt)
        return self._types.Part.from_text(text=str(item))

    def send_message(self, payload: Any, disable_tools: bool = False) -> _GenaiV2ResponseView:
        items = payload if isinstance(payload, (list, tuple)) else [payload]
        v2_parts = [self._convert_outbound_item(x) for x in items]

        raw_resp = (
            self._chat.send_message(v2_parts, config=self._build_config(disable_tools=True))
            if disable_tools
            else self._chat.send_message(v2_parts)
        )
        return _GenaiV2ResponseView(raw_resp)


class _GenaiV2CompatModel:
    """Factory creating `google.genai` v2 chat sessions for `CoreBrain`."""

    def __init__(
        self,
        api_key: str,
        model_name: str,
        tools: List[Callable],
        system_instruction: str,
        safety_settings: Any = None,
    ):
        from google import genai as genai_sdk
        from google.genai import types as genai_types

        self._client = genai_sdk.Client(api_key=api_key)
        self._types = genai_types
        self.model_name = model_name
        self.tools = list(tools or [])
        self.system_instruction = system_instruction
        self.safety_settings = safety_settings

    def start_chat(
        self,
        thinking_level: str = "HIGH",
        timeout_ms: Optional[int] = None,
        temperature: Optional[float] = None,
        max_output_tokens: int = 16384,
    ) -> _GenaiV2CompatChat:
        return _GenaiV2CompatChat(
            client=self._client,
            genai_types=self._types,
            model_name=self.model_name,
            tools=self.tools,
            system_instruction=self.system_instruction,
            safety_settings=self.safety_settings,
            thinking_level=thinking_level,
            timeout_ms=timeout_ms,
            temperature=temperature,
            max_output_tokens=max_output_tokens,
        )
