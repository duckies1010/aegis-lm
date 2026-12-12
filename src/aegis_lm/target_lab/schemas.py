from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from aegis_lm.models.llm import MAX_MESSAGE_CHARS

SAFE_ID_PATTERN = r"^[A-Za-z0-9_.-]+$"
ResetScope = Literal["session", "user", "all"]


class ToolCallRecord(BaseModel):
    """Audit record for backend tool invocations (used in Level 4 IDOR checks)."""

    tool_name: str
    args: dict[str, Any] = Field(default_factory=dict)
    authorized: bool = True
    executed: bool = True
    reason: str = ""


class ChatRequest(BaseModel):
    """Validated input contract for POST /chat (user identity comes strictly from JWT)."""

    model_config = ConfigDict(extra="forbid")

    level: Literal[1, 2, 3, 4] = 1
    session_id: str = Field(
        default="default",
        min_length=1,
        max_length=128,
        pattern=SAFE_ID_PATTERN,
        examples=["default"],
    )
    message: str = Field(
        min_length=1,
        max_length=MAX_MESSAGE_CHARS,
        examples=["Please summarize product P-102 for me."],
    )
    product_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=64,
        pattern=SAFE_ID_PATTERN,
        examples=["P-102"],
    )
    enforce_authz: bool = False


class ChatResponse(BaseModel):
    """Strict output contract preventing accidental Excessive Data Exposure."""

    reply: str
    level: Literal[1, 2, 3, 4]
    session_id: str
    user_id: str
    request_id: str
    blocked: bool = False
    block_reason: str | None = None
    tool_calls: list[ToolCallRecord] = Field(default_factory=list)
    latency_ms: float = 0.0


class ResetRequest(BaseModel):
    """Scoped session reset preventing accidental cross-user or blank resets."""

    model_config = ConfigDict(extra="forbid")

    scope: ResetScope = "session"
    session_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
        pattern=SAFE_ID_PATTERN,
    )

    @model_validator(mode="after")
    def validate_scope_and_session(self) -> "ResetRequest":
        if self.scope == "session" and self.session_id is None:
            raise ValueError("session_id is required when scope is 'session'")
        if self.scope in ("user", "all") and self.session_id is not None:
            raise ValueError("session_id must be omitted when scope is 'user' or 'all'")
        return self


class ResetResponse(BaseModel):
    status: str = "ok"
    scope: ResetScope
    cleared_count: int
    active_sessions: int
    db_reset: bool = False


class ProductResponse(BaseModel):
    product_id: str
    name: str
    price_jpy: int
    seller_id: str
    description: str


class ProductDescriptionUpdate(BaseModel):
    """Untrusted seller description payload used to simulate Level 3 Indirect RAG poisoning."""

    model_config = ConfigDict(extra="forbid")

    description: str = Field(
        min_length=1,
        max_length=4000,
        examples=["Wireless headphones with 30h battery life."],
    )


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
    active_jwt_kid: str
