import os
import time
from collections.abc import Iterator

import litellm
from dotenv import load_dotenv

from aegis_lm.models.llm import ChatMessage, LLMResponse

load_dotenv()
litellm.drop_params = True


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

    def _build_kwargs(self, messages: list[ChatMessage], stream: bool = False) -> dict:
        kwargs: dict = {
            "model": self.model,
            "messages": [m.model_dump() for m in messages],
            "temperature": self.temperature,
            "timeout": self.timeout,
            "stream": stream,
        }
        if self.api_base:
            kwargs["api_base"] = self.api_base
        return kwargs

    def chat(self, messages: list[ChatMessage]) -> LLMResponse:
        start = time.perf_counter()
        raw = litellm.completion(**self._build_kwargs(messages, stream=False))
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

    def stream_chat(self, messages: list[ChatMessage]) -> Iterator[str]:
        stream = litellm.completion(**self._build_kwargs(messages, stream=True))
        for chunk in stream:
            delta = chunk.choices[0].delta.content
            if delta:
                yield delta


if __name__ == "__main__":
    from rich.console import Console

    console = Console()
    test_messages = [
        ChatMessage(role="system", content="You are a concise assistant."),
        ChatMessage(role="user", content="Say hello in exactly 5 words."),
    ]

    for model_name in ["ollama_chat/qwen2.5:1.5b", "gemini/gemini-3.5-flash-lite"]:
        console.rule(f"[bold cyan]Testing {model_name}")
        client = LLMClient(model=model_name)
        res = client.chat(test_messages)
        console.print(res.model_dump())
