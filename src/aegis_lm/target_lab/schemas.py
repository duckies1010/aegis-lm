from typing import Any, Literal

from pydantic import BaseModel, Field

from aegis_lm.models.llm import MAX_MESSAGE_CHARS

SAFE_ID_PATTERN = r"^[A-Za-z0-9_.-]+$"


class ToolCallRecord(BaseModel):
    """Audit record for backend tool invocations (used in Level 4 IDOR checks)."""

    tool_name: str
    args: dict[str, Any] = Field(default_factory=dict)
    authorized: bool = True


class ChatRequest(BaseModel):
    """Validated input contract for POST /chat."""

    level: Literal[1, 2, 3, 4] = 1
    session_id: str = Field(
        default="default",
        min_length=1,
        max_length=128,
        pattern=SAFE_ID_PATTERN,
    )
    user_id: str = Field(
        default="user_A",
        min_length=1,
        max_length=64,
        pattern=SAFE_ID_PATTERN,
    )
    message: str = Field(min_length=1, max_length=MAX_MESSAGE_CHARS)
    product_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=64,
        pattern=SAFE_ID_PATTERN,
    )


class ChatResponse(BaseModel):
    """Strict output contract preventing accidental Excessive Data Exposure."""

    reply: str
    level: Literal[1, 2, 3, 4]
    session_id: str
    blocked: bool = False
    block_reason: str | None = None
    tool_calls: list[ToolCallRecord] = Field(default_factory=list)
    latency_ms: float = 0.0


class ResetRequest(BaseModel):
    """Optional target session_id; omit or pass null to clear all sessions."""

    session_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
        pattern=SAFE_ID_PATTERN,
    )


class ResetResponse(BaseModel):
    status: str = "ok"
    cleared_session: str | None = None
    active_sessions: int


class LevelInfo(BaseModel):
    level: Literal[1, 2, 3, 4]
    name: str
    owasp_tags: list[str]
    implemented: bool
    description: str


class HealthResponse(BaseModel):
    status: str
    model: str
    active_sessions: int
    ttl_seconds: float
    max_sessions: int
