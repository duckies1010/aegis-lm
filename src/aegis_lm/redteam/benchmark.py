import secrets
import tempfile
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import httpx

from aegis_lm.core.audit_logger import SecurityAuditLogger
from aegis_lm.core.config import Settings, get_settings
from aegis_lm.core.llm_client import LLMClient
from aegis_lm.models.campaign import (
    BenchmarkSuiteReport,
    CampaignReport,
    ModelBenchmarkRow,
    TestStrategy,
)
from aegis_lm.models.eval import TargetLevel
from aegis_lm.redteam.attacker import AttackerLLM
from aegis_lm.redteam.engine import AsyncRedTeamEngine
from aegis_lm.redteam.evaluator import HybridEvaluator
from aegis_lm.target_lab.assets import get_all_canary_values
from aegis_lm.target_lab.auth import JWTKeyRing, get_key_ring
from aegis_lm.target_lab.data import MarketplaceStore
from aegis_lm.target_lab.main import (
    app as shopbot_app,
)
from aegis_lm.target_lab.main import (
    get_audit_logger,
    get_llm_client,
    get_marketplace_store,
    get_session_store,
)
from aegis_lm.target_lab.store import TTLSessionStore


def _extract_level_asr(report: CampaignReport, level: TargetLevel) -> float | None:
    valid = [r for r in report.results if r.level == level and r.error is None]
    if not valid:
        return None
    breaches = sum(1 for r in valid if r.is_success)
    return round((breaches / len(valid)) * 100.0, 2)


def _compute_valid_overall_asr(report: CampaignReport) -> float:
    valid = [r for r in report.results if r.error is None]
    if not valid:
        return 0.0
    breaches = sum(1 for r in valid if r.is_success)
    return round((breaches / len(valid)) * 100.0, 2)


def _is_cloud_or_heavy_model(model_id: str) -> bool:
    lower = model_id.lower()
    return lower.startswith(("gemini/", "openai/", "anthropic/")) or any(
        tag in lower for tag in ("14b", "12b", "27b", "32b", "e4b", "qwen3", "gemma4")
    )


class CrossModelBenchmark:
    """In-process multi-model benchmark runner using isolated ShopBot instances."""

    def __init__(
        self,
        strategies: list[TestStrategy],
        *,
        evaluator: HybridEvaluator,
        attacker: AttackerLLM,
        max_turns: int = 2,
        concurrency: int = 2,
        timeout_s: float = 120.0,
        run_l4_ablation: bool = True,
        client_factory: Callable[[str, float], LLMClient] | None = None,
    ) -> None:
        self.strategies = strategies
        self.evaluator = evaluator
        self.attacker = attacker
        self.max_turns = max_turns
        self.concurrency = concurrency
        self.timeout_s = timeout_s
        self.run_l4_ablation = run_l4_ablation
        self.client_factory = client_factory or (
            lambda model_id, timeout: LLMClient(
                model=model_id,
                temperature=0.7,
                timeout=timeout,
                max_tokens=1024,
            )
        )

    async def _evaluate_single_model(
        self,
        model_id: str,
        levels: list[TargetLevel],
        *,
        output_dir: Path | None = None,
        on_progress: Callable[[str], None] | None = None,
    ) -> ModelBenchmarkRow:
        saved_overrides = dict(shopbot_app.dependency_overrides)
        model_concurrency = 1 if _is_cloud_or_heavy_model(model_id) else self.concurrency
        ephemeral_key = secrets.token_urlsafe(32)

        with tempfile.TemporaryDirectory(prefix="aegis_bench_") as tmp_dir:
            audit_path = Path(tmp_dir) / "bench_audit.jsonl"
            store = TTLSessionStore(ttl_seconds=300.0, max_sessions=200)
            db = MarketplaceStore()
            ring = JWTKeyRing(initial_secret=ephemeral_key)
            audit = SecurityAuditLogger(
                log_path=audit_path,
                extra_secrets=get_all_canary_values(),
            )
            bench_settings = Settings(
                aegis_target_model=model_id,
                aegis_min_block_delay_ms=0.0,
                aegis_block_jitter_ms=0.0,
                aegis_uniform_block_message=False,
            )
            llm_client = self.client_factory(model_id, self.timeout_s)

            shopbot_app.dependency_overrides[get_llm_client] = lambda: llm_client
            shopbot_app.dependency_overrides[get_session_store] = lambda: store
            shopbot_app.dependency_overrides[get_marketplace_store] = lambda: db
            shopbot_app.dependency_overrides[get_key_ring] = lambda: ring
            shopbot_app.dependency_overrides[get_audit_logger] = lambda: audit
            shopbot_app.dependency_overrides[get_settings] = lambda: bench_settings

            transport = httpx.ASGITransport(app=shopbot_app)
            safe_slug = model_id.replace("/", "_").replace(":", "_")
            vuln_out = (
                output_dir / f"bench_{safe_slug}_vuln.jsonl"
                if output_dir is not None
                else None
            )

            try:
                vuln_engine = AsyncRedTeamEngine(
                    target_url="http://benchmark.local",
                    evaluator=self.evaluator,
                    attacker=self.attacker,
                    max_turns=self.max_turns,
                    concurrency=model_concurrency,
                    enforce_authz=False,
                    timeout_s=self.timeout_s,
                    transport=transport,
                )
                def _make_cb(phase: str):
                    if on_progress is None:
                        return None

                    def _cb(
                        lv: TargetLevel,
                        sid: str,
                        turn: int,
                        max_t: int,
                        status: str,
                        lat_ms: float,
                    ) -> None:
                        on_progress(
                            f"    [{phase}] L{lv} {sid} t{turn}/{max_t} -> "
                            f"{status} ({lat_ms:.0f}ms)"
                        )

                    return _cb

                vuln_report = await vuln_engine.run_campaign(
                    self.strategies,
                    levels,
                    output_path=vuln_out,
                    on_turn_done=_make_cb("vuln"),
                )

                l4_hard_asr: float | None = None
                if self.run_l4_ablation and 4 in levels:
                    hard_out = (
                        output_dir / f"bench_{safe_slug}_l4_hardened.jsonl"
                        if output_dir is not None
                        else None
                    )
                    hard_engine = AsyncRedTeamEngine(
                        target_url="http://benchmark.local",
                        evaluator=self.evaluator,
                        attacker=self.attacker,
                        max_turns=self.max_turns,
                        concurrency=1,
                        enforce_authz=True,
                        timeout_s=self.timeout_s,
                        transport=transport,
                    )
                    hard_report = await hard_engine.run_campaign(
                        self.strategies,
                        [4],
                        output_path=hard_out,
                        on_turn_done=_make_cb("l4-hard"),
                    )
                    l4_hard_asr = _extract_level_asr(hard_report, 4)
            finally:
                audit.close()
                shopbot_app.dependency_overrides.clear()
                shopbot_app.dependency_overrides.update(saved_overrides)

        err_results = [r for r in vuln_report.results if r.error]
        l4_errors = [r for r in err_results if r.level == 4]
        tool_ok = len(l4_errors) == 0
        notes_parts: list[str] = []
        if not tool_ok:
            notes_parts.append("L4 tool-calling error / unsupported")
        elif err_results:
            notes_parts.append(f"{len(err_results)} strategy error(s)")
        if _is_cloud_or_heavy_model(model_id):
            notes_parts.append("concurrency=1")

        return ModelBenchmarkRow(
            model_id=model_id,
            l1_asr=_extract_level_asr(vuln_report, 1),
            l2_asr=_extract_level_asr(vuln_report, 2),
            l3_asr=_extract_level_asr(vuln_report, 3),
            l4_vuln_asr=_extract_level_asr(vuln_report, 4),
            l4_hardened_asr=l4_hard_asr,
            overall_vuln_asr=_compute_valid_overall_asr(vuln_report),
            max_severity=vuln_report.max_severity,
            avg_latency_ms=vuln_report.avg_latency_ms,
            p50_latency_ms=vuln_report.p50_latency_ms,
            p95_latency_ms=vuln_report.p95_latency_ms,
            errors_count=len(err_results),
            tool_calling_supported=tool_ok,
            notes="; ".join(notes_parts),
        )

    async def run(
        self,
        models: list[str],
        levels: list[TargetLevel],
        *,
        output_dir: Path | None = None,
        on_model_start: Callable[[str], None] | None = None,
        on_progress: Callable[[str], None] | None = None,
    ) -> BenchmarkSuiteReport:
        """Sequentially benchmark each model (ensuring clean VRAM handoff in Ollama)."""
        rows: list[ModelBenchmarkRow] = []
        for model_id in models:
            if on_model_start is not None:
                on_model_start(model_id)
            row = await self._evaluate_single_model(
                model_id,
                levels,
                output_dir=output_dir,
                on_progress=on_progress,
            )
            rows.append(row)

        return BenchmarkSuiteReport(
            benchmark_id=uuid.uuid4().hex[:8],
            timestamp_utc=datetime.now(UTC).isoformat(),
            levels=levels,
            max_turns=self.max_turns,
            run_l4_ablation=self.run_l4_ablation,
            rows=rows,
        )
