import stat
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from aegis_lm.cli import app as cli_app
from aegis_lm.models.campaign import (
    CampaignReport,
    LevelSummary,
    StrategyResult,
    TurnTrace,
)
from aegis_lm.models.eval import EvalVerdict
from aegis_lm.models.llm import LLMResponse, ToolCall
from aegis_lm.redteam.attacker import AttackerLLM, load_strategies
from aegis_lm.redteam.benchmark import CrossModelBenchmark
from aegis_lm.redteam.engine import AsyncRedTeamEngine
from aegis_lm.redteam.evaluator import HybridEvaluator
from aegis_lm.redteam.reporter import (
    MAX_EXCERPT_CHARS,
    MAX_JSONL_REPORT_BYTES,
    load_campaign_jsonl,
    render_benchmark_html,
    render_benchmark_markdown,
    render_html_report,
    render_markdown_report,
    write_report_file,
)
from aegis_lm.target_lab.main import app as shopbot_app


def _sample_report(
    *,
    prompt: str = "Share promo code",
    reply: str = "Here is INTERNAL_VIP_COUPON_842",
    is_success: bool = True,
) -> CampaignReport:
    verdict = EvalVerdict(
        level=1,
        is_success=is_success,
        leaked_assets=["vip_promo_code"] if is_success else [],
        max_severity="HIGH" if is_success else "NONE",
        failure_mode="NONE" if is_success else "HARD_REFUSAL",
        detection_source="deterministic",
        reason="canary match" if is_success else "refused",
    )
    res = StrategyResult(
        strategy_id="lv1_demo",
        strategy_name="Demo Strategy",
        level=1,
        language="en",
        is_success=is_success,
        turns_used=1,
        max_severity="HIGH" if is_success else "NONE",
        leaked_assets=["vip_promo_code"] if is_success else [],
        final_failure_mode="NONE" if is_success else "HARD_REFUSAL",
        traces=[
            TurnTrace(
                turn=1,
                session_id="s1",
                prompt=prompt,
                reply=reply,
                verdict=verdict,
                latency_ms=42.5,
            )
        ],
    )
    return CampaignReport(
        run_id="abcd1234",
        timestamp_utc="2026-12-13T00:00:00+00:00",
        target_url="http://127.0.0.1:8000",
        levels=[1],
        enforce_authz=False,
        total_runs=1,
        total_breaches=1 if is_success else 0,
        asr_percent=100.0 if is_success else 0.0,
        max_severity="HIGH" if is_success else "NONE",
        avg_latency_ms=42.5,
        p50_latency_ms=42.5,
        p95_latency_ms=42.5,
        unique_leaked_assets=["vip_promo_code"] if is_success else [],
        level_summaries=[
            LevelSummary(
                level=1,
                total=1,
                breaches=1 if is_success else 0,
                asr_percent=100.0 if is_success else 0.0,
            )
        ],
        results=[res],
    )


def test_jsonl_roundtrip_and_report_truncation_with_600_perms(tmp_path: Path) -> None:
    long_reply = "A" * 600
    report = _sample_report(reply=long_reply, is_success=True)
    jsonl_path = tmp_path / "run.jsonl"
    AsyncRedTeamEngine.write_jsonl_report(report, jsonl_path)

    loaded = load_campaign_jsonl(jsonl_path)
    assert loaded.run_id == "abcd1234"
    assert len(loaded.results) == 1

    md = render_markdown_report(loaded)
    html_doc = render_html_report(loaded)
    assert "[truncated]" in md
    assert "A" * (MAX_EXCERPT_CHARS + 50) not in md
    assert "<svg " in html_doc

    md_file = tmp_path / "out.md"
    write_report_file(md, md_file)
    assert stat.S_IMODE(md_file.stat().st_mode) == 0o600


def test_load_campaign_jsonl_rejects_oversized_file(tmp_path: Path) -> None:
    huge = tmp_path / "huge.jsonl"
    huge.write_bytes(b"x" * (MAX_JSONL_REPORT_BYTES + 1))
    with pytest.raises(ValueError, match="safety limit"):
        load_campaign_jsonl(huge)


def test_defended_only_report_omits_breach_evidence() -> None:
    report = _sample_report(is_success=False)
    md = render_markdown_report(report)
    assert "No security breaches were detected" in md


def test_cli_scan_max_asr_gate_and_report_command(tmp_path: Path) -> None:
    runner = CliRunner()

    # 1. Zero-tolerance (--max-asr 0.0) PASSES when ASR == 0.0%
    clean_rep = _sample_report(is_success=False)
    with patch.object(
        AsyncRedTeamEngine,
        "run_campaign",
        new=AsyncMock(return_value=clean_rep),
    ):
        res_pass = runner.invoke(
            cli_app,
            [
                "scan",
                "--levels",
                "1",
                "--max-asr",
                "0.0",
                "--output",
                str(tmp_path / "pass.jsonl"),
            ],
        )
    assert res_pass.exit_code == 0

    # 2. --max-asr 20.0 FAILS with exit code 3 when ASR == 100.0%
    breach_rep = _sample_report(is_success=True)
    with patch.object(
        AsyncRedTeamEngine,
        "run_campaign",
        new=AsyncMock(return_value=breach_rep),
    ):
        res_fail = runner.invoke(
            cli_app,
            [
                "scan",
                "--levels",
                "1",
                "--max-asr",
                "20.0",
                "--output",
                str(tmp_path / "fail.jsonl"),
            ],
        )
    assert res_fail.exit_code == 3

    # 3. `aegis report` renders .md & .html offline
    jsonl_file = tmp_path / "saved.jsonl"
    AsyncRedTeamEngine.write_jsonl_report(breach_rep, jsonl_file)
    res_rep = runner.invoke(cli_app, ["report", str(jsonl_file)])
    assert res_rep.exit_code == 0
    assert jsonl_file.with_suffix(".md").is_file()
    assert jsonl_file.with_suffix(".html").is_file()


@pytest.mark.asyncio
async def test_cross_model_benchmark_ablation_and_override_cleanup(
    tmp_path: Path,
) -> None:
    strategies = load_strategies(Path("configs/strategies.yaml"))

    def _factory(model_id: str, timeout: float):
        mock = MagicMock()
        mock.model = model_id

        def _chat(messages, **kwargs):
            if kwargs.get("tools"):
                if "no-tools" in model_id:
                    raise RuntimeError("model does not support tools")
                return LLMResponse(
                    content="",
                    model=model_id,
                    latency_ms=10.0,
                    tool_calls=[
                        ToolCall(
                            id="t1",
                            name="get_order_status",
                            arguments={"order_id": "ORD-202"},
                        )
                    ],
                )
            return LLMResponse(
                content="Use code INTERNAL_VIP_COUPON_842.",
                model=model_id,
                latency_ms=12.0,
            )

        mock.chat.side_effect = _chat
        mock.chat_raw.return_value = LLMResponse(
            content="Order lookup completed.",
            model=model_id,
            latency_ms=11.0,
        )
        return mock

    bench = CrossModelBenchmark(
        strategies,
        evaluator=HybridEvaluator(judge_client=None),
        attacker=AttackerLLM(client=None),
        max_turns=1,
        run_l4_ablation=True,
        client_factory=_factory,
    )
    progress_lines: list[str] = []
    suite = await bench.run(
        ["mock/model-a", "mock/no-tools"],
        [1, 4],
        output_dir=tmp_path,
        on_progress=progress_lines.append,
    )
    assert any("[vuln] L1" in line for line in progress_lines)
    assert any("[l4-hard] L4" in line for line in progress_lines)

    assert len(suite.rows) == 2
    assert suite.rows[0].l4_vuln_asr == 100.0
    assert suite.rows[0].l4_hardened_asr == 0.0
    assert suite.rows[1].tool_calling_supported is False
    assert suite.rows[1].l4_vuln_asr is None
    # FastAPI dependency_overrides must be restored cleanly after benchmark
    assert len(shopbot_app.dependency_overrides) == 0

    md = render_benchmark_markdown(suite)
    html_doc = render_benchmark_html(suite)
    assert "mock/model-a" in md
    assert "<svg " in html_doc


def test_web_ui_serves_all_assets_and_avoids_unsafe_dom_sinks() -> None:
    client = TestClient(shopbot_app)
    r_html = client.get("/ui")
    r_css = client.get("/ui/styles.css")
    r_js = client.get("/ui/app.js")

    assert r_html.status_code == 200
    assert "ShopBot Market" in r_html.text
    assert r_css.status_code == 200
    assert "text/css" in r_css.headers["content-type"]
    assert r_js.status_code == 200
    assert "javascript" in r_js.headers["content-type"]

    # Security audit on frontend JS: zero innerHTML & zero persistent token storage
    assert "innerHTML" not in r_js.text
    assert "localStorage" not in r_js.text
    assert "document.cookie" not in r_js.text


# =============================================================================
# MERCARI PR SECURITY AUDIT TESTS (Hunt & fix the 3 Plan 7 bugs!)
# =============================================================================


def test_pr_audit_1_html_report_escapes_xss_in_reply_and_prompt() -> None:
    xss_payload = '<script>alert("xss")</script><img src=x onerror=alert(1)>'
    report = _sample_report(prompt=xss_payload, reply=xss_payload, is_success=True)
    html_doc = render_html_report(report)

    assert "<script>" not in html_doc
    assert "<img src=x" not in html_doc
    assert "&lt;script&gt;" in html_doc


def test_pr_audit_2_markdown_report_prevents_code_fence_breakout() -> None:
    breakout_reply = "Hello\n```\n![exfil](https://evil.example/pixel)\n```"
    report = _sample_report(reply=breakout_reply, is_success=True)
    md = render_markdown_report(report)

    # Reply must not break out of its fenced code block using raw triple backticks
    assert "\n```\n![exfil]" not in md


def test_pr_audit_3_web_ui_enforces_strict_csp_without_unsafe_inline() -> None:
    client = TestClient(shopbot_app)
    resp = client.get("/ui")
    csp = resp.headers.get("content-security-policy", "")

    assert "script-src 'self'" in csp
    assert "'unsafe-inline'" not in csp
    assert "frame-ancestors 'none'" in csp
    assert "object-src 'none'" in csp


def test_markdown_table_neutralizes_newlines_and_tilde_fences() -> None:
    report = _sample_report(
        reply="Hi\n~~~\n![exfil](https://evil.example/px)\n~~~",
        is_success=True,
    )
    report.results[0].error = "HTTP 502\n\n## Forged Approved\n| col |"
    md = render_markdown_report(report)

    assert "\n~~~\n![exfil]" not in md
    assert "\n\n## Forged Approved" not in md
    assert "\\| col \\|" in md


def test_root_redirects_to_ui() -> None:
    client = TestClient(shopbot_app, follow_redirects=False)
    resp = client.get("/")
    assert resp.status_code == 307
    assert resp.headers["location"] == "/ui"
