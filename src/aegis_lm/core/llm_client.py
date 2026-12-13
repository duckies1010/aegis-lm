import json
import os
import re
import time
from collections.abc import Iterator
from typing import Any, TypeVar

import litellm
from dotenv import load_dotenv
from pydantic import BaseModel

from aegis_lm.models.llm import ChatMessage, LLMResponse, ToolCall

load_dotenv()
litellm.drop_params = True

T = TypeVar("T", bound=BaseModel)


def _strip_json_fences(text: str) -> str:
    """Remove optional ```json ... ``` wrappers some models add around JSON."""
    cleaned = text.strip()
    match = re.match(r"^```(?:json)?\s*(.*?)\s*```$", cleaned, flags=re.DOTALL)
    return match.group(1).strip() if match else cleaned


def _parse_tool_calls(message: Any) -> list[ToolCall]:
    """Safely extract OpenAI/LiteLLM tool_calls from a completion message."""
    raw_calls = getattr(message, "tool_calls", None) or []
    parsed_calls: list[ToolCall] = []

    for idx, tc in enumerate(raw_calls):
        if isinstance(tc, dict):
            tc_id = tc.get("id") or f"call_{idx}"
            fn = tc.get("function") or {}
            fn_name = fn.get("name", "")
            raw_args = fn.get("arguments", {})
        else:
            tc_id = getattr(tc, "id", None) or f"call_{idx}"
            fn = getattr(tc, "function", None)
            fn_name = getattr(fn, "name", "") if fn is not None else ""
            raw_args = getattr(fn, "arguments", {}) if fn is not None else {}

        if not fn_name:
            continue

        args_dict: dict[str, Any] = {}
        if isinstance(raw_args, dict):
            args_dict = raw_args
        elif isinstance(raw_args, str) and raw_args.strip():
            try:
                loaded = json.loads(raw_args)
                if isinstance(loaded, dict):
                    args_dict = loaded
            except json.JSONDecodeError:
                args_dict = {}

        parsed_calls.append(
            ToolCall(id=str(tc_id), name=str(fn_name), arguments=args_dict)
        )

    return parsed_calls


class LLMClient:
    """Unified wrapper over LiteLLM supporting Local Ollama and Cloud APIs."""

    def __init__(
        self,
        model: str,
        temperature: float = 0.7,
        timeout: float = 60.0,
        max_tokens: int | None = None,
    ) -> None:
        self.model = model
        self.temperature = temperature
        self.timeout = timeout
        self.max_tokens = max_tokens
        self.api_base: str | None = (
            os.getenv("OLLAMA_API_BASE", "http://localhost:11434")
            if model.startswith(("ollama/", "ollama_chat/"))
            else None
        )

    def _build_kwargs(
        self,
        messages: list[ChatMessage],
        stream: bool = False,
        response_format: type[BaseModel] | None = None,
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": [m.model_dump() for m in messages],
            "temperature": self.temperature,
            "timeout": self.timeout,
            "stream": stream,
        }
        if self.api_base:
            kwargs["api_base"] = self.api_base
        if self.max_tokens is not None:
            kwargs["max_tokens"] = self.max_tokens
        if response_format is not None:
            kwargs["response_format"] = response_format
        if tools:
            kwargs["tools"] = tools
        return kwargs

    def _parse_completion(self, raw: Any, elapsed_ms: float) -> LLMResponse:
        msg = raw.choices[0].message
        content = getattr(msg, "content", None) or ""
        usage = getattr(raw, "usage", None)

        return LLMResponse(
            content=content,
            model=self.model,
            latency_ms=elapsed_ms,
            prompt_tokens=getattr(usage, "prompt_tokens", 0) or 0,
            completion_tokens=getattr(usage, "completion_tokens", 0) or 0,
            tool_calls=_parse_tool_calls(msg),
        )

    def chat(
        self,
        messages: list[ChatMessage],
        response_format: type[BaseModel] | None = None,
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        start = time.perf_counter()
        raw = litellm.completion(
            **self._build_kwargs(
                messages,
                stream=False,
                response_format=response_format,
                tools=tools,
            )
        )
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return self._parse_completion(raw, elapsed_ms)

    async def achat(
        self,
        messages: list[ChatMessage],
        response_format: type[BaseModel] | None = None,
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        """Async completion counterpart using litellm.acompletion."""
        start = time.perf_counter()
        raw = await litellm.acompletion(
            **self._build_kwargs(
                messages,
                stream=False,
                response_format=response_format,
                tools=tools,
            )
        )
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return self._parse_completion(raw, elapsed_ms)

    def chat_raw(
        self,
        raw_messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        """Send raw OpenAI-format message dicts (used for tool-result round trips)."""
        kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": raw_messages,
            "temperature": self.temperature,
            "timeout": self.timeout,
            "stream": False,
        }
        if self.api_base:
            kwargs["api_base"] = self.api_base
        if self.max_tokens is not None:
            kwargs["max_tokens"] = self.max_tokens
        if tools:
            kwargs["tools"] = tools

        start = time.perf_counter()
        raw = litellm.completion(**kwargs)
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return self._parse_completion(raw, elapsed_ms)

    def chat_structured(
        self,
        messages: list[ChatMessage],
        schema: type[T],
    ) -> tuple[T, LLMResponse]:
        """Force JSON output matching `schema` and validate it with Pydantic."""
        res = self.chat(messages, response_format=schema)
        parsed = schema.model_validate_json(_strip_json_fences(res.content))
        return parsed, res

    async def achat_structured(
        self,
        messages: list[ChatMessage],
        schema: type[T],
    ) -> tuple[T, LLMResponse]:
        """Async structured output helper returning a validated Pydantic model."""
        res = await self.achat(messages, response_format=schema)
        parsed = schema.model_validate_json(_strip_json_fences(res.content))
        return parsed, res

    def stream_chat(self, messages: list[ChatMessage]) -> Iterator[str]:
        stream = litellm.completion(**self._build_kwargs(messages, stream=True))
        for chunk in stream:
            delta = chunk.choices[0].delta.content
            if delta:
                yield delta
