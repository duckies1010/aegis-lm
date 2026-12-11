from typing import Any, Literal

from pydantic import BaseModel, Field

MAX_MESSAGE_CHARS = 32_000


class ChatMessage(BaseModel):
    role: Literal["system", "user", "assistant"]
    content: str = Field(min_length=1, max_length=MAX_MESSAGE_CHARS)


class ToolCall(BaseModel):
    """A structured tool invocation requested by the LLM."""

    id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)


class LLMResponse(BaseModel):
    content: str
    model: str
    latency_ms: float
    prompt_tokens: int = 0
    completion_tokens: int = 0
    tool_calls: list[ToolCall] = Field(default_factory=list)
