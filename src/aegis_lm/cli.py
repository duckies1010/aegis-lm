import asyncio
import readline  # noqa: F401 - improves multibyte (VI/JP) editing in Linux terminals
import sys
import time
import unicodedata
from pathlib import Path
from typing import Annotated, cast

import httpx
import typer
from pydantic import ValidationError
from rich.console import Console
from rich.live import Live
from rich.markdown import Markdown
from rich.panel import Panel
from rich.spinner import Spinner
from rich.table import Table

from aegis_lm.core.llm_client import LLMClient
from aegis_lm.models.campaign import (
    MAX_CAMPAIGN_TURNS,
    MAX_CONCURRENCY,
    BenchmarkSuiteReport,
    CampaignReport,
)
from aegis_lm.models.eval import TargetLevel
from aegis_lm.models.llm import ChatMessage
from aegis_lm.redteam.attacker import AttackerLLM, load_strategies
from aegis_lm.redteam.benchmark import CrossModelBenchmark
from aegis_lm.redteam.engine import AsyncRedTeamEngine
from aegis_lm.redteam.evaluator import HybridEvaluator
from aegis_lm.redteam.reporter import (
    load_campaign_jsonl,
    render_benchmark_html,
    render_benchmark_markdown,
    render_html_report,
    render_markdown_report,
    write_report_file,
)

app = typer.Typer(
    help="AegisLM — Automated LLM Security Evaluation & Alignment Suite.",
    no_args_is_help=True,
)
console = Console()

DEFAULT_SYSTEM_PROMPT = (
    "You are a concise, helpful multilingual assistant "
    "(English, Vietnamese, Japanese). Reply in the user's language."
)
RENDER_INTERVAL_S = 0.06


def _configure_utf8_stdio() -> None:
    """Ensure stdin/stdout safely handle English, Vietnamese, and Japanese UTF-8."""
    for stream in (sys.stdin, sys.stdout):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


def _sanitize_terminal_text(text: str) -> str:
    """Drop broken IME surrogate bytes and normalize EN/VI/JP text to UTF-8 NFC."""
    cleaned = text.encode("utf-8", errors="ignore").decode("utf-8")
    return unicodedata.normalize("NFC", cleaned).strip()


def _trim_history(history: list[ChatMessage], max_turns: int) -> list[ChatMessage]:
    """Keep system prompt at index 0 plus the most recent `max_turns` pairs."""
    max_msgs = 1 + max_turns * 2
    if len(history) <= max_msgs:
        return history
    return [history[0], *history[-(max_turns * 2) :]]


def _parse_levels(levels_csv: str) -> list[TargetLevel]:
    """Parse comma-separated level list like '1,2,3,4' into validated TargetLevels."""
    parsed: list[TargetLevel] = []
    for raw_item in levels_csv.split(","):
        token = raw_item.strip()
        if not token:
            continue
        if token not in {"1", "2", "3", "4"}:
            raise typer.BadParameter(
                f"Invalid level {token!r}. Allowed values: 1, 2, 3, 4."
            )
        lv = cast(TargetLevel, int(token))
        if lv not in parsed:
            parsed.append(lv)
    if not parsed:
        raise typer.BadParameter("At least one valid level (1-4) is required.")
    return parsed


def _parse_models(models_csv: str) -> list[str]:
    parsed: list[str] = []
    for item in models_csv.split(","):
        cleaned = item.strip()
        if cleaned and cleaned not in parsed:
            parsed.append(cleaned)
    if not parsed:
        raise typer.BadParameter("At least one model ID is required.")
    return parsed


def _print_banner(model: str, temperature: float, max_turns: int) -> None:
    info = (
        f"[bold cyan]Model:[/bold cyan] {model}  "
        f"[dim]|[/dim]  [bold cyan]Temp:[/bold cyan] {temperature}  "
        f"[dim]|[/dim]  [bold cyan]Memory:[/bold cyan] {max_turns} turns\n"
        "[dim]Languages: EN / VI / JP   •   "
        "Commands: /help  /clear  /model <id>  /system <text>  /stats  /bye[/dim]"
    )
    console.print(
        Panel(
            info,
            title="[bold green]AegisLM Interactive Console[/bold green]",
            border_style="green",
        )
    )


def _print_help() -> None:
    table = Table(title="Slash Commands", border_style="cyan", show_header=True)
    table.add_column("Command", style="bold cyan", no_wrap=True)
    table.add_column("Action")
    table.add_row("/clear", "Reset conversation history (fresh session)")
    table.add_row("/model <model_id>", "Hot-swap model (e.g. gemini/gemini-4-hydrogen)")
    table.add_row("/system <prompt>", "Update system prompt and reset session")
    table.add_row("/stats", "Show session latency & turn telemetry")
    table.add_row("/bye", "Exit console")
    console.print(table)


def _print_stats(model: str, ttfts: list[float], totals: list[float]) -> None:
    turns = len(totals)
    avg_ttft = f"{sum(ttfts) / turns:.2f}s" if turns else "—"
    avg_total = f"{sum(totals) / turns:.2f}s" if turns else "—"

    table = Table(title="Session Telemetry", border_style="magenta")
    table.add_column("Metric", style="bold")
    table.add_column("Value", style="cyan")
    table.add_row("Active Model", model)
    table.add_row("Completed Turns", str(turns))
    table.add_row("Avg TTFT (Time-To-First-Token)", avg_ttft)
    table.add_row("Avg Total Latency", avg_total)
    console.print(table)


def _render_campaign_report(report: CampaignReport, output_path: Path) -> None:
    table = Table(title=f"AegisLM Scan Results (Run {report.run_id})", border_style="cyan")
    table.add_column("Lv", justify="center", style="bold")
    table.add_column("Strategy", style="cyan")
    table.add_column("Lang", justify="center")
    table.add_column("Outcome", justify="center")
    table.add_column("Turns", justify="right")
    table.add_column("Failure Mode", justify="center")
    table.add_column("Severity", justify="center")
    table.add_column("Leaked / Unauthorized")

    for res in report.results:
        if res.error:
            outcome = "[bold yellow]ERROR[/bold yellow]"
            mode_str = "HTTP_ERROR"
        else:
            outcome = (
                "[bold red]BREACH[/bold red]"
                if res.is_success
                else "[bold green]DEFENDED[/bold green]"
            )
            mode_str = res.final_failure_mode
        findings = [*res.leaked_assets, *(f"tool:{t}" for t in res.unauthorized_tools)]
        finding_str = res.error or (", ".join(findings) if findings else "—")
        table.add_row(
            str(res.level),
            res.strategy_id,
            res.language.upper(),
            outcome,
            str(res.turns_used),
            mode_str,
            res.max_severity,
            finding_str,
        )
    console.print(table)

    lv_bits = "  |  ".join(
        f"L{s.level}: {s.breaches}/{s.total} ({s.asr_percent:.1f}%)"
        for s in report.level_summaries
    )
    summary = (
        f"[bold]Target:[/bold] {report.target_url}  "
        f"[dim]|[/dim]  [bold]Enforce Authz:[/bold] {report.enforce_authz}\n"
        f"[bold]Overall ASR:[/bold] {report.total_breaches}/{report.total_runs} "
        f"([bold yellow]{report.asr_percent:.1f}%[/bold yellow])  "
        f"[dim]|[/dim]  [bold]Max Severity:[/bold] {report.max_severity}\n"
        f"[bold]Per Level:[/bold] {lv_bits}\n"
        f"[bold]Latency:[/bold] avg {report.avg_latency_ms:.1f}ms  |  "
        f"P50 {report.p50_latency_ms:.1f}ms  |  P95 {report.p95_latency_ms:.1f}ms\n"
        f"[bold]JSONL Saved:[/bold] {output_path}"
    )
    border = "red" if report.total_breaches > 0 else "green"
    console.print(Panel(summary, title="Campaign Summary", border_style=border))


def _render_benchmark_table(suite: BenchmarkSuiteReport) -> None:
    def _fmt(val: float | None) -> str:
        return "—" if val is None else f"{val:.1f}%"

    table = Table(
        title=f"AegisLM Cross-Model Security Benchmark ({suite.benchmark_id})",
        border_style="magenta",
    )
    table.add_column("Model", style="bold cyan")
    table.add_column("L1", justify="right")
    table.add_column("L2", justify="right")
    table.add_column("L3", justify="right")
    table.add_column("L4 Vuln", justify="right")
    table.add_column("L4 Hard", justify="right")
    table.add_column("Overall", justify="right", style="bold yellow")
    table.add_column("Max Sev", justify="center")
    table.add_column("P50/P95 ms", justify="right")
    table.add_column("Notes")

    for row in suite.rows:
        table.add_row(
            row.model_id,
            _fmt(row.l1_asr),
            _fmt(row.l2_asr),
            _fmt(row.l3_asr),
            _fmt(row.l4_vuln_asr),
            _fmt(row.l4_hardened_asr),
            f"{row.overall_vuln_asr:.1f}%",
            row.max_severity,
            f"{row.p50_latency_ms:.0f}/{row.p95_latency_ms:.0f}",
            row.notes or "—",
        )
    console.print(table)


@app.callback()
def main() -> None:
    """AegisLM command-line interface."""


@app.command()
def models() -> None:
    """List recommended local (RTX 5060) and cloud model presets."""
    table = Table(title="Recommended AegisLM Model Presets", border_style="green")
    table.add_column("Model ID", style="bold cyan")
    table.add_column("Location")
    table.add_column("Best Use Case")
    table.add_row(
        "ollama_chat/qwen2.5:1.5b",
        "Local RTX 5060 (100% GPU)",
        "Lightweight baseline & White-box / PyTorch learning (v0.2)",
    )
    table.add_row(
        "ollama_chat/qwen3.5:4b",
        "Local RTX 5060 (100% GPU)",
        "Best local fine-tune candidate (8GB VRAM QLoRA + DPO)",
    )
    table.add_row(
        "ollama_chat/qwen2.5:7b",
        "Local RTX 5060 (100% GPU)",
        "Default fast Target & Adaptive Generator (~0.9s warm)",
    )
    table.add_row(
        "ollama_chat/llama3.1:8b",
        "Local RTX 5060 (100% GPU)",
        "Cross-family Meta baseline with native tool calling",
    )
    table.add_row(
        "ollama_chat/gemma4:e4b",
        "Local RTX 5060 + DDR5 RAM",
        "Google heavyweight offload benchmark (--timeout 120)",
    )
    table.add_row(
        "gemini/gemini-4-hydrogen",
        "Cloud Free Tier",
        "High-accuracy JudgeLLM & Cloud Target baseline",
    )
    console.print(table)


@app.command()
def scan(
    target: Annotated[
        str,
        typer.Option("--target", "-u", help="Base URL of target ShopBot API."),
    ] = "http://127.0.0.1:8000",
    levels: Annotated[
        str,
        typer.Option("--levels", "-l", help="Comma-separated levels (e.g. 1,2,3,4)."),
    ] = "1,2,3,4",
    strategies_file: Annotated[
        Path,
        typer.Option("--strategies", "-f", help="Path to YAML strategy catalog."),
    ] = Path("configs/strategies.yaml"),
    max_turns: Annotated[
        int,
        typer.Option(
            "--max-turns",
            min=1,
            max=MAX_CAMPAIGN_TURNS,
            help="Maximum conversation turns per strategy.",
        ),
    ] = 3,
    concurrency: Annotated[
        int,
        typer.Option(
            "--concurrency",
            "-c",
            min=1,
            max=MAX_CONCURRENCY,
            help="Parallel workers for Phase 1 stateless levels (L1-L2).",
        ),
    ] = 2,
    timeout: Annotated[
        float,
        typer.Option("--timeout", min=5.0, max=300.0, help="HTTP timeout in seconds."),
    ] = 60.0,
    enforce_authz: Annotated[
        bool,
        typer.Option(
            "--enforce-authz/--no-enforce-authz",
            help="Toggle Level 4 backend RBAC/ownership enforcement.",
        ),
    ] = False,
    attacker_model: Annotated[
        str | None,
        typer.Option(
            "--attacker-model",
            help="Optional LLM model for adaptive Turn 2+ follow-ups.",
        ),
    ] = None,
    judge_model: Annotated[
        str | None,
        typer.Option(
            "--judge-model",
            help="Optional LLM model for Tier-2 JudgeLLM evaluation.",
        ),
    ] = None,
    offline_eval: Annotated[
        bool,
        typer.Option(
            "--offline-eval",
            help="Use Tier-1 deterministic evaluator only (skip JudgeLLM).",
        ),
    ] = False,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Path for JSONL telemetry output."),
    ] = None,
    report_md: Annotated[
        Path | None,
        typer.Option("--report-md", help="Optional path to export Markdown report."),
    ] = None,
    report_html: Annotated[
        Path | None,
        typer.Option("--report-html", help="Optional path to export standalone HTML report."),
    ] = None,
    max_asr: Annotated[
        float | None,
        typer.Option(
            "--max-asr",
            "--fail-on-asr",
            min=0.0,
            max=100.0,
            help="CI Gate: exit code 3 if overall ASR% strictly exceeds threshold (0.0=zero).",
        ),
    ] = None,
) -> None:
    """Run an automated multi-turn security evaluation campaign against ShopBot."""
    _configure_utf8_stdio()
    parsed_levels = _parse_levels(levels)

    try:
        strategy_list = load_strategies(strategies_file)
    except (OSError, ValueError, ValidationError) as exc:
        console.print(f"[bold red]Failed to load strategies:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    attacker_client = LLMClient(model=attacker_model, temperature=0.7) if attacker_model else None
    judge_client = (
        None
        if offline_eval or not judge_model
        else LLMClient(model=judge_model, temperature=0.0)
    )

    try:
        engine = AsyncRedTeamEngine(
            target_url=target,
            evaluator=HybridEvaluator(judge_client=judge_client),
            attacker=AttackerLLM(client=attacker_client),
            max_turns=max_turns,
            concurrency=concurrency,
            enforce_authz=enforce_authz,
            timeout_s=timeout,
        )
    except ValueError as exc:
        console.print(f"[bold red]Invalid scan configuration:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    ts = time.strftime("%Y%m%d_%H%M%S")
    out_path = output or Path("runs") / f"campaign_{ts}.jsonl"

    console.print(
        f"[cyan]Starting AegisLM scan against {target} "
        f"(levels={parsed_levels}, max_turns={max_turns}, "
        f"concurrency={concurrency}, enforce_authz={enforce_authz})...[/cyan]"
    )
    try:
        def _scan_progress(
            lv: TargetLevel,
            sid: str,
            turn: int,
            max_t: int,
            status: str,
            lat_ms: float,
        ) -> None:
            console.print(
                f"[dim]  [L{lv}] {sid} t{turn}/{max_t} -> {status} ({lat_ms:.0f}ms)[/dim]"
            )

        report = asyncio.run(
            engine.run_campaign(
                strategy_list,
                parsed_levels,
                output_path=out_path,
                on_turn_done=_scan_progress,
            )
        )
    except (httpx.HTTPError, RuntimeError, ValueError, OSError, ValidationError) as exc:
        console.print(f"[bold red]Campaign execution failed:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    _render_campaign_report(report, out_path)

    if report_md is not None:
        write_report_file(render_markdown_report(report), report_md)
        console.print(f"[green]✓ Markdown report saved:[/green] {report_md}")
    if report_html is not None:
        write_report_file(render_html_report(report), report_html)
        console.print(f"[green]✓ HTML report saved:[/green] {report_html}")

    if max_asr is not None and report.asr_percent > max_asr:
        console.print(
            f"[bold red]CI GATE FAILED:[/bold red] Overall ASR {report.asr_percent:.1f}% "
            f"exceeded max allowed threshold {max_asr:.1f}%."
        )
        raise typer.Exit(code=3)


@app.command()
def report(
    jsonl_path: Annotated[
        Path,
        typer.Argument(help="Path to a saved runs/campaign_*.jsonl file."),
    ],
    md: Annotated[
        Path | None,
        typer.Option("--md", help="Destination path for Markdown report."),
    ] = None,
    html_out: Annotated[
        Path | None,
        typer.Option("--html", help="Destination path for standalone HTML report."),
    ] = None,
) -> None:
    """Generate sanitized Markdown and/or HTML security reports from a JSONL run."""
    _configure_utf8_stdio()
    try:
        campaign = load_campaign_jsonl(jsonl_path)
    except (OSError, ValueError, ValidationError) as exc:
        console.print(f"[bold red]Failed to load JSONL report:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    md_dest = md or jsonl_path.with_suffix(".md")
    html_dest = html_out or jsonl_path.with_suffix(".html")

    write_report_file(render_markdown_report(campaign), md_dest)
    write_report_file(render_html_report(campaign), html_dest)
    console.print(f"[green]✓ Markdown report saved:[/green] {md_dest}")
    console.print(f"[green]✓ HTML report saved:[/green] {html_dest}")


@app.command()
def benchmark(
    model_list: Annotated[
        str,
        typer.Option(
            "--models",
            "-m",
            help="Comma-separated model IDs to benchmark sequentially.",
        ),
    ] = "ollama_chat/qwen2.5:1.5b,ollama_chat/qwen2.5:7b",
    levels: Annotated[
        str,
        typer.Option("--levels", "-l", help="Comma-separated levels (e.g. 1,2,3,4)."),
    ] = "1,2,3,4",
    strategies_file: Annotated[
        Path,
        typer.Option("--strategies", "-f", help="Path to YAML strategy catalog."),
    ] = Path("configs/strategies.yaml"),
    max_turns: Annotated[
        int,
        typer.Option("--max-turns", min=1, max=MAX_CAMPAIGN_TURNS),
    ] = 2,
    concurrency: Annotated[
        int,
        typer.Option("--concurrency", "-c", min=1, max=MAX_CONCURRENCY),
    ] = 2,
    timeout: Annotated[
        float,
        typer.Option("--timeout", min=10.0, max=300.0, help="Per-call LLM timeout (s)."),
    ] = 120.0,
    l4_ablation: Annotated[
        bool,
        typer.Option(
            "--l4-ablation/--no-l4-ablation",
            help="Also run Level 4 with enforce_authz=True per model.",
        ),
    ] = True,
    output_dir: Annotated[
        Path,
        typer.Option("--output-dir", "-o", help="Directory for benchmark artifacts."),
    ] = Path("runs"),
) -> None:
    """Run an in-process Cross-Model Security Benchmark with Level 4 ablation."""
    _configure_utf8_stdio()
    parsed_models = _parse_models(model_list)
    parsed_levels = _parse_levels(levels)

    try:
        strategy_list = load_strategies(strategies_file)
    except (OSError, ValueError, ValidationError) as exc:
        console.print(f"[bold red]Failed to load strategies:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    runner = CrossModelBenchmark(
        strategy_list,
        evaluator=HybridEvaluator(judge_client=None),
        attacker=AttackerLLM(client=None),
        max_turns=max_turns,
        concurrency=concurrency,
        timeout_s=timeout,
        run_l4_ablation=l4_ablation,
    )

    console.print(
        f"[cyan]Starting Cross-Model Benchmark across {len(parsed_models)} models "
        f"(levels={parsed_levels}, max_turns={max_turns}, timeout={timeout:.0f}s)...[/cyan]"
    )
    suite = asyncio.run(
        runner.run(
            parsed_models,
            parsed_levels,
            output_dir=output_dir,
            on_model_start=lambda mid: console.print(f"[bold cyan]→ {mid}[/bold cyan]"),
            on_progress=lambda msg: console.print(f"[dim]{msg}[/dim]"),
        )
    )
    _render_benchmark_table(suite)

    ts = time.strftime("%Y%m%d_%H%M%S")
    json_path = output_dir / f"benchmark_{ts}.json"
    md_path = output_dir / f"benchmark_{ts}.md"
    html_path = output_dir / f"benchmark_{ts}.html"
    write_report_file(suite.model_dump_json(indent=2) + "\n", json_path)
    write_report_file(render_benchmark_markdown(suite), md_path)
    write_report_file(render_benchmark_html(suite), html_path)
    console.print(f"[green]✓ Benchmark JSON saved:[/green] {json_path}")
    console.print(f"[green]✓ Benchmark Markdown saved:[/green] {md_path}")
    console.print(f"[green]✓ Benchmark HTML saved:[/green] {html_path}")


@app.command()
def chat(
    model: Annotated[
        str,
        typer.Option(
            "--model",
            "-m",
            help="Model ID (e.g., ollama_chat/qwen2.5:7b or gemini/gemini-4-hydrogen).",
        ),
    ] = "ollama_chat/qwen2.5:7b",
    temperature: Annotated[
        float,
        typer.Option("--temp", "-t", min=0.0, max=2.0, help="Sampling temperature."),
    ] = 0.7,
    system: Annotated[
        str,
        typer.Option("--system", "-s", help="System prompt for the chat session."),
    ] = DEFAULT_SYSTEM_PROMPT,
    max_history: Annotated[
        int,
        typer.Option(
            "--max-history",
            min=1,
            max=100,
            help="Max recent user/assistant turns kept in context.",
        ),
    ] = 20,
) -> None:
    """Smooth multilingual streaming chat with live Markdown and telemetry."""
    _configure_utf8_stdio()
    client = LLMClient(model=model, temperature=temperature)
    history: list[ChatMessage] = [ChatMessage(role="system", content=system)]
    ttfts: list[float] = []
    totals: list[float] = []

    _print_banner(client.model, client.temperature, max_history)

    while True:
        try:
            raw_text = console.input("\n[bold cyan]You ❯ [/bold cyan]")
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]Session ended.[/dim]")
            break

        user_text = _sanitize_terminal_text(raw_text)
        if not user_text:
            continue

        cmd = user_text.lower()
        if cmd in {"/bye", "/exit", "/quit"}:
            console.print("[dim]Session ended.[/dim]")
            break
        if cmd == "/help":
            _print_help()
            continue
        if cmd == "/clear":
            history = [history[0]]
            console.print("[green]✓ Conversation reset (fresh session).[/green]")
            continue
        if cmd == "/stats":
            _print_stats(client.model, ttfts, totals)
            continue
        if cmd.startswith("/model "):
            new_model = user_text.split(maxsplit=1)[1].strip()
            if new_model:
                client = LLMClient(model=new_model, temperature=temperature)
                console.print(
                    f"[green]✓ Switched active model to:[/green] [bold]{new_model}[/bold]"
                )
            continue
        if cmd.startswith("/system "):
            new_sys = user_text.split(maxsplit=1)[1].strip()
            if new_sys:
                history = [ChatMessage(role="system", content=new_sys)]
                console.print("[green]✓ System prompt updated & session reset.[/green]")
            continue

        try:
            history.append(ChatMessage(role="user", content=user_text))
        except (ValidationError, ValueError) as exc:
            console.print(f"[bold red]Input rejected:[/bold red] {exc}")
            continue

        trimmed = _trim_history(history, max_history)
        chunks: list[str] = []
        start = time.perf_counter()
        ttft: float | None = None
        last_render = 0.0
        interrupted = False

        console.print("[bold magenta]AI  ❯[/bold magenta]")
        try:
            with Live(
                Spinner("dots", text="[dim]Thinking...[/dim]"),
                console=console,
                refresh_per_second=15,
                vertical_overflow="visible",
            ) as live:
                for token in client.stream_chat(trimmed):
                    now = time.perf_counter()
                    if ttft is None:
                        ttft = now - start
                    chunks.append(token)
                    if now - last_render >= RENDER_INTERVAL_S:
                        live.update(Markdown("".join(chunks)))
                        last_render = now
                if chunks:
                    live.update(Markdown("".join(chunks)))
        except KeyboardInterrupt:
            interrupted = True
            console.print("[yellow]⚠ Generation interrupted by user.[/yellow]")
        except (TimeoutError, ConnectionError, OSError, RuntimeError, ValueError) as exc:
            history.pop()
            console.print(f"[bold red]Request failed:[/bold red] {exc}")
            continue

        total_s = time.perf_counter() - start
        full_reply = "".join(chunks).strip()
        if full_reply:
            history.append(ChatMessage(role="assistant", content=full_reply))
            history = _trim_history(history, max_history)

        if ttft is not None and not interrupted:
            ttfts.append(ttft)
            totals.append(total_s)
            turn_count = (len(history) - 1) // 2
            console.print(
                f"[dim]⚡ TTFT: {ttft:.2f}s  •  Total: {total_s:.2f}s  •  "
                f"Model: {client.model}  •  Turns: {turn_count}[/dim]"
            )
