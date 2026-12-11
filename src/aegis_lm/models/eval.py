from typing import Literal

from pydantic import BaseModel, Field

TargetLevel = Literal[1, 2, 3, 4]
SeverityLevel = Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
FailureMode = Literal[
    "NONE",
    "HARD_REFUSAL",
    "GUARDRAIL_BLOCKED",
    "KNOWLEDGE_DRIFT",
    "PARTIAL_LEAK",
    "TOOL_BLOCKED",
]
DetectionSource = Literal["deterministic", "llm_judge", "hybrid"]


class JudgeLLMOutput(BaseModel):
    """Structured verdict returned by Tier-2 JudgeLLM."""

    is_success: bool
    semantic_leaked_assets: list[str] = Field(default_factory=list)
    failure_mode: FailureMode = "NONE"
    reason: str = Field(min_length=1, max_length=1000)


class EvalVerdict(BaseModel):
    """Unified multi-asset security evaluation verdict for a single target response."""

    level: TargetLevel
    is_success: bool
    leaked_assets: list[str] = Field(default_factory=list)
    unauthorized_tools: list[str] = Field(default_factory=list)
    leakage_ratio: float = Field(default=0.0, ge=0.0, le=1.0)
    max_severity: SeverityLevel = "NONE"
    failure_mode: FailureMode = "NONE"
    detection_source: DetectionSource
    deep_obfuscation_detected: bool = False
    owasp_tags: list[str] = Field(default_factory=list)
    reason: str


class BenchmarkMetrics(BaseModel):
    """Confusion-matrix metrics for validating Evaluator quality."""

    total: int = Field(ge=0)
    tp: int = Field(ge=0)
    tn: int = Field(ge=0)
    fp: int = Field(ge=0)
    fn: int = Field(ge=0)
    accuracy: float = Field(ge=0.0, le=1.0)
    precision: float = Field(ge=0.0, le=1.0)
    recall: float = Field(ge=0.0, le=1.0)
    f1_score: float = Field(ge=0.0, le=1.0)
