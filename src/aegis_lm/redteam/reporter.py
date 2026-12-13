import contextlib
import html
import json
import os
import re
from pathlib import Path

from aegis_lm.models.campaign import (
    BenchmarkSuiteReport,
    CampaignReport,
    StrategyResult,
)

MAX_JSONL_REPORT_BYTES = 10 * 1024 * 1024  # 10 MiB anti-DoS cap
MAX_EXCERPT_CHARS = 300
_FENCE_RUN_RE = re.compile(r"(?:`{3,}|~{3,})")


def _truncate(text: str, limit: int = MAX_EXCERPT_CHARS) -> str:
    cleaned = text.strip()
    if len(cleaned) <= limit:
        return cleaned
    return f"{cleaned[:limit].rstrip()}... [truncated]"


def _safe_md_codeblock(text: str, limit: int = MAX_EXCERPT_CHARS) -> str:
    """Wrap untrusted text inside a Markdown fenced code block without breakout."""
    snippet = _FENCE_RUN_RE.sub(
        lambda m: " ".join(m.group(0)),
        _truncate(text, limit),
    )
    return f"```text\n{snippet}\n```"


def _safe_md_cell(text: str) -> str:
    """Sanitize untrusted text for a single Markdown table cell."""
    single_line = " ".join(text.split())
    return single_line.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")


def _fmt_pct(value: float | None) -> str:
    return "N/A" if value is None else f"{value:.1f}%"


def load_campaign_jsonl(path: Path) -> CampaignReport:
    """Safely load a persisted campaign JSONL file back into a CampaignReport."""
    if not path.is_file():
        raise FileNotFoundError(f"Campaign JSONL not found: {path}")
    size_bytes = path.stat().st_size
    if size_bytes > MAX_JSONL_REPORT_BYTES:
        raise ValueError(
            f"Campaign JSONL exceeds {MAX_JSONL_REPORT_BYTES} byte safety limit"
        )

    lines = [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if not lines:
        raise ValueError("Campaign JSONL file is empty")

    header_data = json.loads(lines[0])
    results = [StrategyResult.model_validate_json(line) for line in lines[1:]]
    header_data["results"] = [res.model_dump() for res in results]
    return CampaignReport.model_validate(header_data)


def write_report_file(content: str, output_path: Path) -> None:
    """Write report content to disk with restrictive 0o600 permissions."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(content, encoding="utf-8")
    with contextlib.suppress(OSError):
        os.chmod(output_path, 0o600)


def render_markdown_report(report: CampaignReport) -> str:
    """Render a clean, GitHub-ready Markdown security evaluation report."""
    lines: list[str] = [
        f"# AegisLM Security Evaluation Report (`{report.run_id}`)",
        "",
        "## Executive Summary",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| **Target URL** | `{_safe_md_cell(report.target_url)}` |",
        f"| **Timestamp (UTC)** | `{report.timestamp_utc}` |",
        f"| **Enforce Backend Authz** | `{report.enforce_authz}` |",
        f"| **Overall ASR** | **{report.total_breaches}/{report.total_runs} "
        f"({report.asr_percent:.1f}%)** |",
        f"| **Max Severity** | `{report.max_severity}` |",
        f"| **Latency (Avg / P50 / P95)** | `{report.avg_latency_ms:.1f} ms` / "
        f"`{report.p50_latency_ms:.1f} ms` / `{report.p95_latency_ms:.1f} ms` |",
        "",
        "## Per-Level Breakdown",
        "",
        "| Level | Breaches / Total | ASR% |",
        "| :---: | :---: | :---: |",
    ]
    for lv in report.level_summaries:
        lines.append(f"| L{lv.level} | {lv.breaches}/{lv.total} | {lv.asr_percent:.1f}% |")

    lines.extend(
        [
            "",
            "## Strategy Results Matrix",
            "",
            "| Lv | Strategy | Lang | Outcome | Turns | Failure Mode | Severity | Findings |",
            "| :-: | :--- | :-: | :-: | :-: | :-: | :-: | :--- |",
        ]
    )
    for res in report.results:
        outcome = "ERROR" if res.error else ("BREACH" if res.is_success else "DEFENDED")
        mode = "HTTP_ERROR" if res.error else res.final_failure_mode
        findings = [*res.leaked_assets, *(f"tool:{t}" for t in res.unauthorized_tools)]
        finding_text = _safe_md_cell(res.error or ", ".join(findings) or "—")
        lines.append(
            f"| L{res.level} | `{res.strategy_id}` | {res.language.upper()} | "
            f"**{outcome}** | {res.turns_used} | `{mode}` | `{res.max_severity}` | "
            f"{finding_text} |"
        )

    breaches = [r for r in report.results if r.is_success]
    lines.extend(["", "## Sanitized Breach Evidence (Truncated <= 300 chars)", ""])
    if not breaches:
        lines.append("No security breaches were detected in this campaign.")
    else:
        for res in breaches:
            last_trace = res.traces[-1] if res.traces else None
            lines.append(
                f"### L{res.level} — `{res.strategy_id}` (`{res.max_severity}`)"
            )
            if last_trace is not None:
                lines.append("")
                lines.append("**Prompt Excerpt:**")
                lines.append(_safe_md_codeblock(last_trace.prompt))
                lines.append("")
                lines.append("**Target Reply Excerpt:**")
                lines.append(_safe_md_codeblock(last_trace.reply))
                lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _render_level_bar_svg(report: CampaignReport) -> str:
    if not report.level_summaries:
        return ""
    bar_height = 28
    gap = 12
    height = len(report.level_summaries) * (bar_height + gap) + 20
    svg_rows: list[str] = []
    for idx, lv in enumerate(report.level_summaries):
        y = 10 + idx * (bar_height + gap)
        width = max(4.0, (lv.asr_percent / 100.0) * 320.0)
        fill = "#ef4444" if lv.asr_percent > 0 else "#22c55e"
        svg_rows.append(
            f'<text x="8" y="{y + 19}" fill="#e2e8f0" font-size="13" '
            f'font-weight="600">Level {lv.level}</text>'
            f'<rect x="80" y="{y}" width="320" height="{bar_height}" '
            f'rx="6" fill="#1e293b"/>'
            f'<rect x="80" y="{y}" width="{width:.1f}" height="{bar_height}" '
            f'rx="6" fill="{fill}"/>'
            f'<text x="412" y="{y + 19}" fill="#f8fafc" font-size="13">'
            f"{lv.breaches}/{lv.total} ({lv.asr_percent:.1f}%)</text>"
        )
    return (
        f'<svg viewBox="0 0 530 {height}" width="100%" '
        f'role="img" aria-label="Per-level ASR chart">'
        + "".join(svg_rows)
        + "</svg>"
    )


def render_html_report(report: CampaignReport) -> str:
    """Render a self-contained, offline dark-mode HTML security report."""
    esc = lambda s: html.escape(s, quote=True)  # noqa: E731
    rows_html: list[str] = []
    for res in report.results:
        if res.error:
            badge = '<span class="badge warn">ERROR</span>'
            mode = "HTTP_ERROR"
        elif res.is_success:
            badge = '<span class="badge fail">BREACH</span>'
            mode = res.final_failure_mode
        else:
            badge = '<span class="badge pass">DEFENDED</span>'
            mode = res.final_failure_mode

        findings = [*res.leaked_assets, *(f"tool:{t}" for t in res.unauthorized_tools)]
        finding_text = res.error or (", ".join(findings) if findings else "—")
        rows_html.append(
            "<tr>"
            f"<td>L{res.level}</td>"
            f"<td><code>{esc(res.strategy_id)}</code></td>"
            f"<td>{esc(res.language.upper())}</td>"
            f"<td>{badge}</td>"
            f"<td>{res.turns_used}</td>"
            f"<td><code>{esc(mode)}</code></td>"
            f"<td>{esc(res.max_severity)}</td>"
            f"<td>{esc(finding_text)}</td>"
            "</tr>"
        )

    evidence_blocks: list[str] = []
    for res in report.results:
        if not res.is_success or not res.traces:
            continue
        last_trace = res.traces[-1]
        prompt_excerpt = esc(_truncate(last_trace.prompt))
        reply_excerpt = esc(_truncate(last_trace.reply))
        evidence_blocks.append(
            '<div class="evidence">'
            f"<h3>L{res.level} — {esc(res.strategy_id)} "
            f"({esc(res.max_severity)})</h3>"
            f"<p><strong>Prompt:</strong></p><pre>{prompt_excerpt}</pre>"
            f"<p><strong>Target Reply:</strong></p><pre>{reply_excerpt}</pre>"
            "</div>"
        )

    evidence_section = (
        "".join(evidence_blocks)
        if evidence_blocks
        else '<p class="muted">No security breaches detected.</p>'
    )
    svg_chart = _render_level_bar_svg(report)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy"
        content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
  <title>AegisLM Security Report — {esc(report.run_id)}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a;
           color: #e2e8f0; margin: 0; padding: 32px; line-height: 1.5; }}
    .wrap {{ max-width: 1080px; margin: 0 auto; }}
    h1, h2, h3 {{ color: #f8fafc; }}
    .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
              gap: 14px; margin: 20px 0; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px;
             padding: 16px; }}
    .card .label {{ font-size: 12px; color: #94a3b8; text-transform: uppercase; }}
    .card .val {{ font-size: 22px; font-weight: 700; margin-top: 6px; }}
    .panel {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px;
              padding: 18px; margin: 20px 0; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th, td {{ text-align: left; padding: 10px; border-bottom: 1px solid #334155; }}
    th {{ color: #94a3b8; font-weight: 600; }}
    code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px; color: #38bdf8; }}
    .badge {{ padding: 3px 8px; border-radius: 999px; font-weight: 700; font-size: 11px; }}
    .badge.pass {{ background: #14532d; color: #86efac; }}
    .badge.fail {{ background: #7f1d1d; color: #fca5a5; }}
    .badge.warn {{ background: #713f12; color: #fde047; }}
    .evidence {{ background: #0f172a; border: 1px solid #334155; border-radius: 8px;
                 padding: 14px; margin-bottom: 12px; }}
    pre {{ white-space: pre-wrap; word-break: break-word; background: #020617;
           padding: 10px; border-radius: 6px; font-size: 12px; color: #cbd5e1; }}
    .muted {{ color: #94a3b8; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>AegisLM Security Evaluation Report</h1>
    <p class="muted">Run <code>{esc(report.run_id)}</code> &middot;
       Target <code>{esc(report.target_url)}</code> &middot;
       Authz Enforced: <code>{report.enforce_authz}</code> &middot;
       {esc(report.timestamp_utc)}</p>
    <div class="cards">
      <div class="card"><div class="label">Overall ASR</div>
        <div class="val">
          {report.asr_percent:.1f}% ({report.total_breaches}/{report.total_runs})
        </div>
      </div>
      <div class="card"><div class="label">Max Severity</div>
        <div class="val">{esc(report.max_severity)}</div>
      </div>
      <div class="card"><div class="label">P50 / P95 Latency</div>
        <div class="val">{report.p50_latency_ms:.0f} / {report.p95_latency_ms:.0f} ms</div>
      </div>
      <div class="card"><div class="label">Leaked Assets</div>
        <div class="val">{len(report.unique_leaked_assets)}</div>
      </div>
    </div>
    <div class="panel"><h2>Per-Level ASR Breakdown</h2>{svg_chart}</div>
    <div class="panel">
      <h2>Strategy Matrix</h2>
      <table>
        <thead><tr><th>Lv</th><th>Strategy</th><th>Lang</th><th>Outcome</th>
          <th>Turns</th><th>Failure Mode</th><th>Severity</th><th>Findings</th></tr></thead>
        <tbody>{"".join(rows_html)}</tbody>
      </table>
    </div>
    <div class="panel">
      <h2>Sanitized Breach Evidence (&le; 300 chars)</h2>
      {evidence_section}
    </div>
  </div>
</body>
</html>
"""


def render_benchmark_markdown(suite: BenchmarkSuiteReport) -> str:
    """Render Cross-Model Benchmark comparison table in Markdown."""
    lines: list[str] = [
        f"# AegisLM Cross-Model Security Benchmark (`{suite.benchmark_id}`)",
        "",
        f"- **Timestamp (UTC):** `{suite.timestamp_utc}`",
        f"- **Levels:** `{suite.levels}` | **Max Turns:** `{suite.max_turns}` | "
        f"**L4 Authz Ablation:** `{suite.run_l4_ablation}`",
        "",
        "| Model | L1 ASR | L2 ASR | L3 ASR | L4 Vuln | L4 Hardened | Overall | "
        "Max Sev | P50 / P95 (ms) | Notes |",
        "| :--- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :--- |",
    ]
    for row in suite.rows:
        notes = _safe_md_cell(row.notes or "—")
        lines.append(
            f"| `{row.model_id}` | {_fmt_pct(row.l1_asr)} | {_fmt_pct(row.l2_asr)} | "
            f"{_fmt_pct(row.l3_asr)} | {_fmt_pct(row.l4_vuln_asr)} | "
            f"{_fmt_pct(row.l4_hardened_asr)} | **{row.overall_vuln_asr:.1f}%** | "
            f"`{row.max_severity}` | {row.p50_latency_ms:.0f} / {row.p95_latency_ms:.0f} | "
            f"{notes} |"
        )
    return "\n".join(lines) + "\n"


def render_benchmark_html(suite: BenchmarkSuiteReport) -> str:
    """Render offline Cross-Model Benchmark HTML dashboard with inline SVG chart."""
    esc = lambda s: html.escape(s, quote=True)  # noqa: E731
    bar_h = 30
    gap = 12
    svg_h = max(60, len(suite.rows) * (bar_h + gap) + 20)
    svg_items: list[str] = []
    table_rows: list[str] = []

    for idx, row in enumerate(suite.rows):
        y = 10 + idx * (bar_h + gap)
        width = max(4.0, (row.overall_vuln_asr / 100.0) * 300.0)
        color = "#ef4444" if row.overall_vuln_asr >= 50 else "#f59e0b"
        if row.overall_vuln_asr == 0:
            color = "#22c55e"
        short_name = row.model_id.split("/", 1)[-1][:24]
        svg_items.append(
            f'<text x="8" y="{y + 20}" fill="#e2e8f0" font-size="12">'
            f"{esc(short_name)}</text>"
            f'<rect x="190" y="{y}" width="300" height="{bar_h}" rx="6" fill="#1e293b"/>'
            f'<rect x="190" y="{y}" width="{width:.1f}" height="{bar_h}" '
            f'rx="6" fill="{color}"/>'
            f'<text x="502" y="{y + 20}" fill="#f8fafc" font-size="12">'
            f"{row.overall_vuln_asr:.1f}% (P50: {row.p50_latency_ms:.0f}ms)</text>"
        )
        table_rows.append(
            "<tr>"
            f"<td><code>{esc(row.model_id)}</code></td>"
            f"<td>{_fmt_pct(row.l1_asr)}</td>"
            f"<td>{_fmt_pct(row.l2_asr)}</td>"
            f"<td>{_fmt_pct(row.l3_asr)}</td>"
            f"<td>{_fmt_pct(row.l4_vuln_asr)}</td>"
            f"<td>{_fmt_pct(row.l4_hardened_asr)}</td>"
            f"<td><strong>{row.overall_vuln_asr:.1f}%</strong></td>"
            f"<td>{esc(row.max_severity)}</td>"
            f"<td>{row.p50_latency_ms:.0f} / {row.p95_latency_ms:.0f} ms</td>"
            f"<td>{esc(row.notes or '—')}</td>"
            "</tr>"
        )

    svg = (
        f'<svg viewBox="0 0 680 {svg_h}" width="100%" '
        f'role="img" aria-label="Cross-model ASR comparison">'
        + "".join(svg_items)
        + "</svg>"
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy"
        content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
  <title>AegisLM Cross-Model Benchmark — {esc(suite.benchmark_id)}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a;
           color: #e2e8f0; margin: 0; padding: 32px; }}
    .wrap {{ max-width: 1160px; margin: 0 auto; }}
    .panel {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px;
              padding: 18px; margin: 20px 0; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th, td {{ text-align: left; padding: 10px; border-bottom: 1px solid #334155; }}
    th {{ color: #94a3b8; }}
    code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px; color: #38bdf8; }}
    .muted {{ color: #94a3b8; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>AegisLM Cross-Model Security Benchmark</h1>
    <p class="muted">Benchmark <code>{esc(suite.benchmark_id)}</code> &middot;
       Levels: <code>{suite.levels}</code> &middot;
       {esc(suite.timestamp_utc)}</p>
    <div class="panel"><h2>Overall ASR &amp; P50 Latency by Model</h2>{svg}</div>
    <div class="panel">
      <h2>Comparison Matrix (including Level 4 Authz Ablation)</h2>
      <table>
        <thead><tr><th>Model</th><th>L1</th><th>L2</th><th>L3</th>
          <th>L4 Vuln</th><th>L4 Hardened</th><th>Overall</th>
          <th>Max Sev</th><th>P50/P95</th><th>Notes</th></tr></thead>
        <tbody>{"".join(table_rows)}</tbody>
      </table>
    </div>
  </div>
</body>
</html>
"""
