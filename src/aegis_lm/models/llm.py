from typing import Literal

from pydantic import BaseModel, Field

MAX_MESSAGE_CHARS = 32_000


class ChatMessage(BaseModel):
    """A single turn in an LLM conversation with basic DoS size guardrails."""

    role: Literal["system", "user", "assistant"]
    content: str = Field(min_length=1, max_length=MAX_MESSAGE_CHARS)


class LLMResponse(BaseModel):
    """Normalized response returned by any LLM provider (Local or Cloud)."""

    content: str
    model: str
    latency_ms: float
    prompt_tokens: int = 0
    completion_tokens: int = 0
