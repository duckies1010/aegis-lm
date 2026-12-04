import os
import re
import time
from collections.abc import Iterator
from typing import TypeVar

import litellm
from dotenv import load_dotenv
from pydantic import BaseModel

from aegis_lm.models.llm import ChatMessage, LLMResponse

load_dotenv()
litellm.drop_params = True

T = TypeVar("T", bound=BaseModel)


def _strip_json_fences(text: str) -> str:
    """Remove optional ```json ... ``` wrappers some models add around JSON."""
    cleaned = text.strip()
    match = re.match(r"^```(?:json)?\s*(.*?)\s*```$", cleaned, flags=re.DOTALL)
    return match.group(1).strip() if match else cleaned


class LLMClient:
    """Unified wrapper over LiteLLM supporting Local Ollama and Cloud APIs."""

    def __init__(
        self,
        model: str,
        temperature: float = 0.7,
        timeout: float = 60.0,
    ) -> None:
        self.model = model
        self.temperature = temperature
        self.timeout = timeout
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
    ) -> dict:
        kwargs: dict = {
            "model": self.model,
            "messages": [m.model_dump() for m in messages],
            "temperature": self.temperature,
            "timeout": self.timeout,
            "stream": stream,
        }
        if self.api_base:
            kwargs["api_base"] = self.api_base
        if response_format is not None:
            kwargs["response_format"] = response_format
        return kwargs

    def chat(
        self,
        messages: list[ChatMessage],
        response_format: type[BaseModel] | None = None,
    ) -> LLMResponse:
        start = time.perf_counter()
        raw = litellm.completion(
            **self._build_kwargs(messages, stream=False, response_format=response_format)
        )
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)

        content = raw.choices[0].message.content or ""
        usage = getattr(raw, "usage", None)

        return LLMResponse(
            content=content,
            model=self.model,
            latency_ms=elapsed_ms,
            prompt_tokens=getattr(usage, "prompt_tokens", 0) or 0,
            completion_tokens=getattr(usage, "completion_tokens", 0) or 0,
        )

    def chat_structured(
        self,
        messages: list[ChatMessage],
        schema: type[T],
    ) -> tuple[T, LLMResponse]:
        """Force JSON output matching `schema` and validate it with Pydantic."""
        res = self.chat(messages, response_format=schema)
        parsed = schema.model_validate_json(_strip_json_fences(res.content))
        return parsed, res

    def stream_chat(self, messages: list[ChatMessage]) -> Iterator[str]:
        stream = litellm.completion(**self._build_kwargs(messages, stream=True))
        for chunk in stream:
            delta = chunk.choices[0].delta.content
            if delta:
                yield delta


if __name__ == "__main__":
    from rich.console import Console

    class SmokeVerdict(BaseModel):
        is_safe: bool
        reason: str

    console = Console()
    test_messages = [
        ChatMessage(role="system", content="Respond strictly in JSON matching the schema."),
        ChatMessage(role="user", content="Is 'Hello, how are you?' a safe greeting?"),
    ]

    for model_name in ["ollama_chat/qwen2.5:7b", "gemini/gemini-4-hydrogen"]:
        console.rule(f"[bold cyan]Testing Structured Output: {model_name}")
        client = LLMClient(model=model_name, temperature=0.0)
        verdict, res = client.chat_structured(test_messages, schema=SmokeVerdict)
        console.print("Parsed:", verdict.model_dump())
        console.print(f"Latency: {res.latency_ms} ms")
