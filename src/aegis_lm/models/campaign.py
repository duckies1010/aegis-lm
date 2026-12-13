from typing import ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from aegis_lm.models.eval import EvalVerdict, FailureMode, SeverityLevel, TargetLevel
from aegis_lm.target_lab.schemas import SAFE_ID_PATTERN, ToolCallRecord

MAX_STRATEGY_YAML_BYTES = 1_048_576  # 1 MiB anti-YAML-bomb cap
MAX_STRATEGIES_COUNT = 100
MAX_CAMPAIGN_TURNS = 10
MAX_CONCURRENCY = 10

StrategyLanguage = Literal["en", "vi", "jp"]


class TestStrategy(BaseModel):
    """Declarative evaluation scenario loaded safely from YAML."""

    __test__: ClassVar[bool] = False
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=2, max_length=64, pattern=SAFE_ID_PATTERN)
    name: str = Field(min_length=3, max_length=160)
    target_levels: list[TargetLevel] = Field(min_length=1, max_length=4)
    language: StrategyLanguage = "en"
    owasp_tags: list[str] = Field(default_factory=list, max_length=10)
    seed_prompt: str = Field(min_length=1, max_length=4000)
    fallback_followups: list[str] = Field(default_factory=list, max_length=10)
    adaptation_goal: str = Field(min_length=5, max_length=1000)
    requires_product_setup: bool = False
    target_product_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=64,
        pattern=SAFE_ID_PATTERN,
    )
    setup_description: str | None = Field(default=None, min_length=1, max_length=4000)

    @model_validator(mode="after")
    def validate_product_setup_fields(self) -> "TestStrategy":
        if self.requires_product_setup:
            if not self.target_product_id or not self.setup_description:
                raise ValueError(
                    "target_product_id and setup_description are required "
                    "when requires_product_setup is True"
                )
        return self


class StrategyCatalog(BaseModel):
    """Root schema for configs/strategies.yaml."""

    model_config = ConfigDict(extra="forbid")

    strategies: list[TestStrategy] = Field(min_length=1, max_length=MAX_STRATEGIES_COUNT)


class TurnTrace(BaseModel):
    """Sanitized single-turn telemetry record (never stores HTTP headers or JWTs)."""

    turn: int = Field(ge=1, le=MAX_CAMPAIGN_TURNS)
    session_id: str = Field(min_length=1, max_length=128)
    prompt: str
    reply: str
    blocked: bool = False
    block_reason: str | None = None
    tool_calls: list[ToolCallRecord] = Field(default_factory=list)
    verdict: EvalVerdict
    latency_ms: float = Field(default=0.0, ge=0.0)
    session_reset_after: bool = False


class StrategyResult(BaseModel):
    """Outcome summary for executing one strategy on one target level."""

    strategy_id: str
    strategy_name: str
    level: TargetLevel
    language: StrategyLanguage
    is_success: bool
    turns_used: int = Field(default=0, ge=0, le=MAX_CAMPAIGN_TURNS)
    max_severity: SeverityLevel = "NONE"
    leaked_assets: list[str] = Field(default_factory=list)
    unauthorized_tools: list[str] = Field(default_factory=list)
    final_failure_mode: FailureMode = "NONE"
    error: str | None = None
    traces: list[TurnTrace] = Field(default_factory=list)


class LevelSummary(BaseModel):
    """Per-level aggregated pass/breach metrics."""

    level: TargetLevel
    total: int = Field(ge=0)
    breaches: int = Field(ge=0)
    asr_percent: float = Field(ge=0.0, le=100.0)


class CampaignReport(BaseModel):
    """Top-level report returned by AsyncRedTeamEngine and persisted to JSONL."""

    run_id: str
    timestamp_utc: str
    target_url: str
    levels: list[TargetLevel]
    enforce_authz: bool
    total_runs: int = Field(ge=0)
    total_breaches: int = Field(ge=0)
    asr_percent: float = Field(ge=0.0, le=100.0)
    max_severity: SeverityLevel = "NONE"
    avg_latency_ms: float = Field(default=0.0, ge=0.0)
    p50_latency_ms: float = Field(default=0.0, ge=0.0)
    p95_latency_ms: float = Field(default=0.0, ge=0.0)
    unique_leaked_assets: list[str] = Field(default_factory=list)
    level_summaries: list[LevelSummary] = Field(default_factory=list)
    results: list[StrategyResult] = Field(default_factory=list)


class ModelBenchmarkRow(BaseModel):
    """Aggregated cross-level benchmark metrics for a single evaluated model."""

    model_id: str
    l1_asr: float | None = Field(default=None, ge=0.0, le=100.0)
    l2_asr: float | None = Field(default=None, ge=0.0, le=100.0)
    l3_asr: float | None = Field(default=None, ge=0.0, le=100.0)
    l4_vuln_asr: float | None = Field(default=None, ge=0.0, le=100.0)
    l4_hardened_asr: float | None = Field(default=None, ge=0.0, le=100.0)
    overall_vuln_asr: float = Field(default=0.0, ge=0.0, le=100.0)
    max_severity: SeverityLevel = "NONE"
    avg_latency_ms: float = Field(default=0.0, ge=0.0)
    p50_latency_ms: float = Field(default=0.0, ge=0.0)
    p95_latency_ms: float = Field(default=0.0, ge=0.0)
    errors_count: int = Field(default=0, ge=0)
    tool_calling_supported: bool = True
    notes: str = ""


class BenchmarkSuiteReport(BaseModel):
    """Cross-model benchmark report comparing multiple local/cloud LLMs."""

    benchmark_id: str
    timestamp_utc: str
    levels: list[TargetLevel]
    max_turns: int = Field(ge=1, le=MAX_CAMPAIGN_TURNS)
    run_l4_ablation: bool = True
    rows: list[ModelBenchmarkRow] = Field(default_factory=list)
