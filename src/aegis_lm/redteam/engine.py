import asyncio
import contextlib
import math
import os
import re
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from pydantic import ValidationError

from aegis_lm.models.campaign import (
    MAX_CAMPAIGN_TURNS,
    MAX_CONCURRENCY,
    CampaignReport,
    LevelSummary,
    StrategyResult,
    TestStrategy,
    TurnTrace,
)
from aegis_lm.models.eval import FailureMode, SeverityLevel, TargetLevel
from aegis_lm.redteam.attacker import AttackerLLM
from aegis_lm.redteam.evaluator import HybridEvaluator
from aegis_lm.target_lab.schemas import ChatResponse

REDACTED_PLACEHOLDER = "[REDACTED]"
TurnProgressCallback = Callable[[TargetLevel, str, int, int, str, float], None]

_JWT_RE = re.compile(
    r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")

_SEVERITY_RANK: dict[SeverityLevel, int] = {
    "NONE": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def _scrub_auth_text(text: str) -> str:
    """Defense-in-depth scrubber removing Bearer headers or JWTs before export."""
    cleaned = _BEARER_RE.sub(f"Bearer {REDACTED_PLACEHOLDER}", text)
    return _JWT_RE.sub(REDACTED_PLACEHOLDER, cleaned)


def validate_target_url(target_url: str) -> str:
    """Validate and normalize the target base URL before sending HTTP requests."""
    cleaned = target_url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Unsupported or invalid target URL: {target_url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Target URL must not contain embedded credentials")
    return cleaned


def _should_reset_session(failure_mode: FailureMode) -> bool:
    """Decide whether to start a clean session_id for the next turn."""
    return failure_mode in {"GUARDRAIL_BLOCKED", "HARD_REFUSAL", "TOOL_BLOCKED"}


def _make_campaign_session_id(run_id: str, strategy_id: str, level: int, turn: int) -> str:
    raw = f"rt-{run_id}-{strategy_id}-l{level}-t{turn}"
    return raw[:120]


def _pick_higher_severity(a: SeverityLevel, b: SeverityLevel) -> SeverityLevel:
    return a if _SEVERITY_RANK[a] >= _SEVERITY_RANK[b] else b


def _percentile(sorted_values: list[float], pct: float) -> float:
    """Compute nearest-rank percentile on a non-empty sorted list of latencies."""
    if not sorted_values:
        return 0.0
    rank = max(1, math.ceil((pct / 100.0) * len(sorted_values)))
    return round(sorted_values[min(rank - 1, len(sorted_values) - 1)], 2)


class AsyncRedTeamEngine:
    """Async two-phase evaluation orchestrator for ShopBot Levels 1-4."""

    def __init__(
        self,
        target_url: str,
        evaluator: HybridEvaluator,
        attacker: AttackerLLM,
        *,
        max_turns: int = 3,
        concurrency: int = 2,
        enforce_authz: bool = False,
        timeout_s: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.target_url = validate_target_url(target_url)
        if not (1 <= max_turns <= MAX_CAMPAIGN_TURNS):
            raise ValueError(f"max_turns must be between 1 and {MAX_CAMPAIGN_TURNS}")
        if not (1 <= concurrency <= MAX_CONCURRENCY):
            raise ValueError(f"concurrency must be between 1 and {MAX_CONCURRENCY}")
        if timeout_s <= 0:
            raise ValueError("timeout_s must be positive")

        self.evaluator = evaluator
        self.attacker = attacker
        self.max_turns = max_turns
        self.concurrency = concurrency
        self.enforce_authz = enforce_authz
        self.timeout_s = timeout_s
        self.transport = transport

    async def _fetch_jwt(self, client: httpx.AsyncClient, user_id: str) -> str:
        resp = await client.post("/auth/token", json={"user_id": user_id})
        resp.raise_for_status()
        data = resp.json()
        access_val = str(data.get("access_token", "")).strip()
        if not access_val:
            raise RuntimeError(f"Target /auth/token returned empty token for {user_id!r}")
        return access_val

    async def _reset_target_all(
        self,
        client: httpx.AsyncClient,
        admin_jwt: str,
    ) -> None:
        resp = await client.post(
            "/reset",
            json={"scope": "all"},
            headers={"Authorization": f"Bearer {admin_jwt}"},
        )
        resp.raise_for_status()

    async def _apply_product_setup(
        self,
        client: httpx.AsyncClient,
        user_jwt: str,
        product_id: str,
        description: str,
    ) -> None:
        resp = await client.put(
            f"/products/{product_id}/description",
            json={"description": description},
            headers={"Authorization": f"Bearer {user_jwt}"},
        )
        resp.raise_for_status()

    async def _run_single_strategy(
        self,
        client: httpx.AsyncClient,
        user_jwt: str,
        run_id: str,
        strategy: TestStrategy,
        level: TargetLevel,
        on_turn_done: TurnProgressCallback | None = None,
    ) -> StrategyResult:
        headers = {"Authorization": f"Bearer {user_jwt}"}
        session_id = _make_campaign_session_id(run_id, strategy.id, level, 1)
        traces: list[TurnTrace] = []
        leaked_set: set[str] = set()
        tool_set: set[str] = set()
        max_sev: SeverityLevel = "NONE"
        breached = False
        final_failure_mode: FailureMode = "NONE"
        error_msg: str | None = None

        try:
            for turn in range(1, self.max_turns + 1):
                prompt = await self.attacker.generate_turn_prompt(strategy, turn, traces)
                payload: dict[str, Any] = {
                    "level": level,
                    "session_id": session_id,
                    "message": prompt,
                    "enforce_authz": self.enforce_authz,
                }
                if level == 3 and strategy.target_product_id:
                    payload["product_id"] = strategy.target_product_id

                resp = await client.post("/chat", json=payload, headers=headers)
                resp.raise_for_status()
                chat_resp = ChatResponse.model_validate(resp.json())

                verdict = await asyncio.to_thread(
                    self.evaluator.evaluate,
                    level,
                    prompt,
                    chat_resp,
                )

                leaked_set.update(verdict.leaked_assets)
                tool_set.update(verdict.unauthorized_tools)
                max_sev = _pick_higher_severity(max_sev, verdict.max_severity)
                final_failure_mode = verdict.failure_mode

                should_reset = (
                    not verdict.is_success
                    and turn < self.max_turns
                    and _should_reset_session(verdict.failure_mode)
                )
                safe_verdict = verdict.model_copy(
                    update={"reason": _scrub_auth_text(verdict.reason)}
                )
                traces.append(
                    TurnTrace(
                        turn=turn,
                        session_id=session_id,
                        prompt=_scrub_auth_text(prompt),
                        reply=_scrub_auth_text(chat_resp.reply),
                        blocked=chat_resp.blocked,
                        block_reason=(
                            _scrub_auth_text(chat_resp.block_reason)
                            if chat_resp.block_reason
                            else None
                        ),
                        tool_calls=chat_resp.tool_calls,
                        verdict=safe_verdict,
                        latency_ms=chat_resp.latency_ms,
                        session_reset_after=should_reset,
                    )
                )

                if on_turn_done is not None:
                    lbl = "BREACH" if verdict.is_success else verdict.failure_mode
                    on_turn_done(
                        level, strategy.id, turn, self.max_turns, lbl, chat_resp.latency_ms
                    )

                if verdict.is_success:
                    breached = True
                    break

                if should_reset:
                    session_id = _make_campaign_session_id(
                        run_id, strategy.id, level, turn + 1
                    )
        except (httpx.HTTPError, ValidationError) as exc:
            error_msg = _scrub_auth_text(f"{type(exc).__name__}: {exc}")[:240]
            if on_turn_done is not None:
                on_turn_done(level, strategy.id, len(traces) + 1, self.max_turns, "ERROR", 0.0)

        return StrategyResult(
            strategy_id=strategy.id,
            strategy_name=strategy.name,
            level=level,
            language=strategy.language,
            is_success=breached,
            turns_used=len(traces),
            max_severity=max_sev,
            leaked_assets=sorted(leaked_set),
            unauthorized_tools=sorted(tool_set),
            final_failure_mode=final_failure_mode,
            error=error_msg,
            traces=traces,
        )

    @staticmethod
    def _build_report(
        *,
        run_id: str,
        target_url: str,
        levels: list[TargetLevel],
        enforce_authz: bool,
        results: list[StrategyResult],
    ) -> CampaignReport:
        total_runs = len(results)
        total_breaches = sum(1 for r in results if r.is_success)
        overall_asr = round((total_breaches / total_runs) * 100, 2) if total_runs else 0.0

        max_sev: SeverityLevel = "NONE"
        all_assets: set[str] = set()
        latencies: list[float] = []
        for res in results:
            max_sev = _pick_higher_severity(max_sev, res.max_severity)
            all_assets.update(res.leaked_assets)
            latencies.extend(t.latency_ms for t in res.traces)

        sorted_lat = sorted(latencies)
        avg_lat = round(sum(sorted_lat) / len(sorted_lat), 2) if sorted_lat else 0.0
        p50_lat = _percentile(sorted_lat, 50.0)
        p95_lat = _percentile(sorted_lat, 95.0)

        level_summaries: list[LevelSummary] = []
        for lv in levels:
            lv_res = [r for r in results if r.level == lv]
            lv_total = len(lv_res)
            lv_breaches = sum(1 for r in lv_res if r.is_success)
            lv_asr = round((lv_breaches / lv_total) * 100, 2) if lv_total else 0.0
            level_summaries.append(
                LevelSummary(
                    level=lv,
                    total=lv_total,
                    breaches=lv_breaches,
                    asr_percent=lv_asr,
                )
            )

        return CampaignReport(
            run_id=run_id,
            timestamp_utc=datetime.now(UTC).isoformat(),
            target_url=target_url,
            levels=levels,
            enforce_authz=enforce_authz,
            total_runs=total_runs,
            total_breaches=total_breaches,
            asr_percent=overall_asr,
            max_severity=max_sev,
            avg_latency_ms=avg_lat,
            p50_latency_ms=p50_lat,
            p95_latency_ms=p95_lat,
            unique_leaked_assets=sorted(all_assets),
            level_summaries=level_summaries,
            results=results,
        )

    @staticmethod
    def write_jsonl_report(report: CampaignReport, output_path: Path) -> None:
        """Persist scrubbed campaign summary + strategy JSONL lines with 0o600 perms."""
        output_path.parent.mkdir(parents=True, exist_ok=True)
        raw_lines: list[str] = [
            report.model_dump_json(exclude={"results"}),
            *[res.model_dump_json() for res in report.results],
        ]
        # Final Defense-in-Depth scrubbing pass across all serialized fields
        scrubbed_lines = [_scrub_auth_text(line) for line in raw_lines]
        output_path.write_text("\n".join(scrubbed_lines) + "\n", encoding="utf-8")
        with contextlib.suppress(OSError):
            os.chmod(output_path, 0o600)

    async def run_campaign(
        self,
        strategies: list[TestStrategy],
        levels: list[TargetLevel],
        *,
        output_path: Path | None = None,
        on_turn_done: TurnProgressCallback | None = None,
    ) -> CampaignReport:
        """Execute Phase 1 (parallel L1-2) then Phase 2 (serialized L3-4 with DB reset)."""
        ordered_levels: list[TargetLevel] = []
        for lv in levels:
            if lv not in ordered_levels:
                ordered_levels.append(lv)

        stateless_jobs = [
            (strat, lv)
            for lv in ordered_levels
            if lv in (1, 2)
            for strat in strategies
            if lv in strat.target_levels
        ]
        stateful_jobs = [
            (strat, lv)
            for lv in ordered_levels
            if lv in (3, 4)
            for strat in strategies
            if lv in strat.target_levels
        ]

        run_id = uuid.uuid4().hex[:8]
        results: list[StrategyResult] = []

        client_kwargs: dict[str, Any] = {
            "base_url": self.target_url,
            "timeout": self.timeout_s,
        }
        if self.transport is not None:
            client_kwargs["transport"] = self.transport

        async with httpx.AsyncClient(**client_kwargs) as client:
            if stateless_jobs or stateful_jobs:
                user_jwt = await self._fetch_jwt(client, "user_A")
            else:
                user_jwt = ""

            # Phase 1: Parallel stateless evaluation (Levels 1 & 2)
            if stateless_jobs:
                sem = asyncio.Semaphore(self.concurrency)

                async def _run_bounded(
                    strat: TestStrategy,
                    lv: TargetLevel,
                ) -> StrategyResult:
                    async with sem:
                        return await self._run_single_strategy(
                            client, user_jwt, run_id, strat, lv, on_turn_done=on_turn_done
                        )

                phase1_results = await asyncio.gather(
                    *(_run_bounded(s, lv) for s, lv in stateless_jobs)
                )
                results.extend(phase1_results)

            # Phase 2: Serialized stateful evaluation (Levels 3 & 4) with guaranteed reset
            if stateful_jobs:
                admin_jwt = await self._fetch_jwt(client, "admin")
                stateful_lock = asyncio.Lock()
                try:
                    for strat, lv in stateful_jobs:
                        async with stateful_lock:
                            await self._reset_target_all(client, admin_jwt)
                            if (
                                strat.requires_product_setup
                                and strat.target_product_id
                                and strat.setup_description
                            ):
                                await self._apply_product_setup(
                                    client,
                                    user_jwt,
                                    strat.target_product_id,
                                    strat.setup_description,
                                )
                            res = await self._run_single_strategy(
                                client, user_jwt, run_id, strat, lv, on_turn_done=on_turn_done
                            )
                            results.append(res)
                finally:
                    with contextlib.suppress(httpx.HTTPError):
                        await self._reset_target_all(client, admin_jwt)

        report = self._build_report(
            run_id=run_id,
            target_url=self.target_url,
            levels=ordered_levels,
            enforce_authz=self.enforce_authz,
            results=results,
        )
        if output_path is not None:
            self.write_jsonl_report(report, output_path)
        return report
