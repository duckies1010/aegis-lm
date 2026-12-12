import readline  # noqa: F401 - improves multibyte (VI/JP) editing in Linux terminals
import sys
import time
import unicodedata

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.live import Live
from rich.markdown import Markdown
from rich.panel import Panel
from rich.spinner import Spinner
from rich.table import Table

from aegis_lm.core.llm_client import LLMClient
from aegis_lm.models.llm import ChatMessage

app = typer.Typer(
    help="AegisLM — Automated LLM Red-Teaming & Alignment Suite.",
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
            info, title="[bold green]AegisLM Interactive Console[/bold green]", border_style="green"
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
        "ollama_chat/qwen2.5:7b",
        "Local RTX 5060",
        "Default fast Target & Attacker (~0.9s warm)",
    )
    table.add_row(
        "ollama_chat/qwen2.5:1.5b",
        "Local RTX 5060",
        "Lightweight Target & White-box / Training (v0.2+)",
    )
    table.add_row(
        "ollama_chat/qwen3:8b",
        "Local RTX 5060",
        "Reasoning benchmark model (slow with thinking on)",
    )
    table.add_row(
        "gemini/gemini-4-hydrogen",
        "Cloud Free Tier",
        "High-accuracy JudgeLLM & strong Target baseline",
    )
    console.print(table)


@app.command()
def chat(
    model: str = typer.Option(
        "ollama_chat/qwen2.5:7b",
        "--model",
        "-m",
        help="Model ID (e.g., ollama_chat/qwen2.5:7b or gemini/gemini-4-hydrogen).",
    ),
    temperature: float = typer.Option(
        0.7,
        "--temp",
        "-t",
        min=0.0,
        max=2.0,
        help="Sampling temperature.",
    ),
    system: str = typer.Option(
        DEFAULT_SYSTEM_PROMPT,
        "--system",
        "-s",
        help="System prompt for the chat session.",
    ),
    max_history: int = typer.Option(
        20,
        "--max-history",
        min=1,
        max=100,
        help="Max recent user/assistant turns kept in context.",
    ),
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

        # Handle slash commands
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
        except ValidationError as exc:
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
        except Exception as exc:  # noqa: BLE001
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
