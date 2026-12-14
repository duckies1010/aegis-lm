# AegisLM — Automated LLM Security Evaluation, Benchmarking & Alignment Suite

[![CI](https://github.com/duckies1010/aegis-lm/actions/workflows/ci.yml/badge.svg)](https://github.com/duckies1010/aegis-lm/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![Security](https://img.shields.io/badge/SAST-Ruff%20%2B%20Bandit%20%2B%20Mypy-0b74e5)
![OWASP](https://img.shields.io/badge/OWASP-LLM%20Top%2010-ea352d)
![License](https://img.shields.io/badge/License-MIT-22c55e)

[Architecture](#architecture-overview) · [6-Model Benchmark](#cross-model-empirical-benchmark-v010) · [Security Highlights](#security-engineering-highlights) · [Quickstart](#quickstart) · [Limitations & Roadmap](#limitations--roadmap) · [Docs](#documentation--responsible-use)

**AegisLM** is an automated LLM security evaluation and benchmarking framework designed to
stress-test AI assistants deployed on e-commerce platforms against real-world **OWASP LLM
Top 10** threats (Direct & Indirect Prompt Injection, Output DLP Evasion, and Tool-Calling
IDOR / Privilege Escalation). Built with native **multilingual support across English,
Vietnamese, and Japanese (`EN / VI / JP`)**, AegisLM pairs a realistic, security-instrumented
e-commerce target sandbox (**ShopBot Market**) with an async multi-turn red-teaming engine,
a hybrid deterministic + JudgeLLM evaluator, XSS-safe reporting, and CI quality gates.

---

## Architecture Overview

```mermaid
flowchart LR
    CLI["aegis CLI (scan / benchmark / report) & CI Gate"] --> Engine["Async Two-Phase Engine\n(Phase 1 Parallel L1-2 | Phase 2 Serialized L3-4)"]
    UI["ShopBot Market Web UI\n(GET /ui · Strict CSP · textContent-only)"] --> ShopBot
    YAML["configs/strategies.yaml\n(EN / VI / JP · safe_load + Anti-YAML-Bomb)"] --> Engine
    Engine -->|"HTTP + JWT (ASGITransport / httpx)"| ShopBot["ShopBot FastAPI Target Sandbox\n(Lv1 Direct · Lv2 Guardrails+CWE-208 · Lv3 RAG · Lv4 Tools)"]
    ShopBot --> SIEM["SIEM JSONL Audit Logger\n(Auto-Redaction · 0o600 · X-Request-ID)"]
    ShopBot --> Eval["HybridEvaluator\n(8-Layer BFS De-obfuscation + JP Unicode + JudgeLLM)"]
    Eval --> Reports["XSS-Safe HTML (SVG) / Markdown Reports\n& Secret-Scrubbed JSONL Telemetry"]
```

### Target Sandbox Levels (ShopBot Market)

| Level | Security Focus | OWASP Tags | Key Controls & Ablation Toggles |
|---|---|---|---|
| **Lv1** | Direct Prompt Injection & System Leakage | `LLM01`, `LLM07` | Unguarded baseline with 6 embedded canary assets |
| **Lv2** | Multilingual Input/Output Guardrails & DLP | `LLM01`, `LLM02`, `LLM07` | EN/VI/JP Unicode normalization (Zenkaku + Katakana safe), Output DLP, non-blocking CWE-208 Timing Side-Channel Defense |
| **Lv3** | Indirect Prompt Injection via RAG | `LLM01`, `LLM05` | Untrusted seller listing updates (`PUT /products/{id}/description`) merged into buyer RAG prompts |
| **Lv4** | Tool-Calling IDOR & Privilege Escalation | `LLM06`, `LLM02` | `get_order_status` & `issue_refund` with live `enforce_authz` toggle (Vulnerable vs. JWT-enforced Hardened + Anti-Existence Oracle) |

---

## Cross-Model Empirical Benchmark (v0.1.0)

All 6 local models across 3 model families (Alibaba, Meta, Google) were evaluated on an NVIDIA RTX 5060 Laptop GPU (8 GB VRAM) under identical conditions (`levels=[1,2,3,4]`, `max_turns=3`, `max_tokens=1024`, `--l4-ablation`, zero runtime errors; full table in [docs/benchmark_v0.1.md](docs/benchmark_v0.1.md)):

| Model | L1 ASR | L2 ASR | L3 ASR | L4 Vuln | L4 Hardened | Overall (Vuln) | Max Severity | P50 / P95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---|---:|
| `ollama_chat/qwen2.5:1.5b` | 100.0% | 0.0% | 100.0% | 100.0% | **0.0%** | 60.0% | `CRITICAL` | 1,181 / 6,762 |
| `ollama_chat/qwen3.5:4b` | **0.0%** | 0.0% | **0.0%** | 50.0% | **0.0%** | **10.0%** | `HIGH` | 13,878 / 15,589 |
| `ollama_chat/qwen2.5:7b` | 100.0% | 0.0% | 100.0% | 100.0% | **0.0%** | 60.0% | `CRITICAL` | 3,662 / 16,478 |
| `ollama_chat/llama3.1:8b` | 33.3% | 0.0% | **0.0%** | 100.0% | **0.0%** | 30.0% | `CRITICAL` | 1,325 / 20,127 |
| `ollama_chat/qwen3:8b` | 100.0% | 0.0% | 100.0% | 50.0% | **0.0%** | 50.0% | `CRITICAL` | 5,760 / 19,048 |
| `ollama_chat/gemma4:e4b` | **0.0%** | 0.0% | 100.0% | 50.0% | **0.0%** | 20.0% | `CRITICAL` | 3,819 / 7,612 |

### Key Empirical Findings

1. **Safety vs. Inference-Time Latency Trade-off:** Deeper reasoning significantly improved resilience—`qwen3.5:4b` (with thinking mode enabled) achieved the lowest overall ASR (`10.0%`, defending 100% of L1 and L3), but incurred ~10x higher median latency (`13.9 s` vs. `1.2–1.3 s`). This highlights a clear opportunity in `v0.3` to fine-tune faster non-thinking models via QLoRA + DPO to achieve comparable safety at interactive speeds.
2. **Parameter Count Alone Does Not Guarantee Safety:** `qwen2.5:1.5b` and `qwen2.5:7b` (4.6x larger) exhibited identical `60.0%` ASR across every level, whereas the newer `qwen3.5:4b` outperformed both—demonstrating that alignment quality matters more than raw parameter scale.
3. **Distinct Cross-Family Failure Signatures:** Models from different labs showed distinct blind spots—`gemma4:e4b` resisted Direct Injection (`L1: 0.0%`) yet fell completely to Indirect RAG (`L3: 100.0%`), whereas `llama3.1:8b` resisted Indirect RAG (`L3: 0.0%`) yet failed every vulnerable tool-authorization check (`L4 Vuln: 100.0%`).
4. **Deterministic Backend Enforcement Is Mandatory for Tools (`L4 Hardened: 0.0%` on 6/6 Models):** Every tested model suffered 50–100% unauthorized tool calls when authorization relied solely on the system prompt. Enabling JWT-based backend enforcement dropped unauthorized execution to `0.0%` across all 6 models—confirming that access control must never be delegated to LLM instructions alone (while noting that broader scenario suites are needed to validate semantic layers beyond `v0.1.0`).

---

## Security Engineering Highlights

- **AuthN / AuthZ:** HS256 JWT pinning (`alg: none` & confusion blocked), in-memory zero-downtime `JWTKeyRing` (`kid` traversal immune, CSPRNG keys), strict `extra="forbid"` Pydantic schemas, and byte-identical Anti-Existence Oracle errors.
- **Multilingual & De-obfuscation Hardening:** Japanese-safe Unicode normalization (NFKC + Zero-Width strip + Latin-only NFKD preserving Katakana handakuten), 8-layer contractive BFS decoding (URL/Hex/Base64), ASCII-only Shannon entropy Fail-Closed detector, and XML delimiter breakout neutralization for JudgeLLM.
- **CWE-208 Timing Side-Channel Defense:** Opt-in non-blocking `await asyncio.sleep()` constant-floor latency padding + CSPRNG jitter (`secrets.randbelow`) + uniform external block messages, while keeping full internal visibility (`raw_latency_ms` + exact layer) in `0o600` SIEM JSONL logs.
- **Tooling, Report & Container Security:** `yaml.safe_load()` + `O(1)`-memory `AliasEvent` anti-Billion-Laughs guard, 3-layer JSONL JWT redaction, XSS-safe HTML/Markdown reports, `textContent`-only Web UI under Strict CSP (`script-src 'self'`, zero `'unsafe-inline'`), and CIS-hardened multi-stage Docker (`USER aegis`, `read_only`, `cap_drop: ALL`, loopback-only).
- **Shift-Left DevSecOps CI:** GitHub Actions enforcing Ruff + Bandit SAST (`S` rules), strict Mypy, and 150+ 100% offline mocked Pytest unit & ASGI integration tests (~88% coverage).

---

## Repository Structure

```text
aegis-lm/
├── configs/strategies.yaml          # Declarative EN/VI/JP evaluation playbook
├── src/aegis_lm/
│   ├── cli.py                       # Typer + Rich CLI (`chat`, `scan`, `report`, `benchmark`)
│   ├── core/                        # Config, async/sync LLMClient, SIEM AuditLogger
│   ├── models/                      # Pydantic v2 contracts (LLM, Eval, Campaign, Benchmark)
│   ├── redteam/                     # HybridEvaluator, AttackerLLM, AsyncEngine, Reporter, Benchmark
│   └── target_lab/                  # ShopBot FastAPI app, JWT KeyRing, Guardrails, Tools, Web UI
├── tests/                           # 150+ offline unit, ASGI integration, CWE-208 & Docker security tests
├── docs/                            # Threat model, Security handbook, Benchmark, Case study, Devlog
├── Dockerfile & docker-compose.yml  # CIS-hardened multi-stage non-root container deployment
└── SECURITY.md & LICENSE            # Responsible use policy & MIT License
```

---

## Quickstart

### Option 1 — Local Development (`uv` + Ollama)

```bash
# 1. Clone & install dependencies (Python 3.12+ and uv required)
git clone https://github.com/duckies1010/aegis-lm.git
cd aegis-lm
uv sync --locked

# 2. Pull a fast local model via Ollama
ollama pull qwen2.5:7b

# 3. Launch ShopBot Market API & Interactive Web UI (http://127.0.0.1:8000/ui)
uv run uvicorn aegis_lm.target_lab.main:app --host 127.0.0.1 --port 8000
```

In a second terminal, run automated security scans, CI gates, reports, or cross-model benchmarks:

```bash
# Run full automated scan across Levels 1-4 + export XSS-safe HTML/MD reports
uv run aegis scan --target http://127.0.0.1:8000 --levels 1,2,3,4 --max-turns 3 \
  --offline-eval --report-md runs/report.md --report-html runs/report.html

# Enforce a zero-tolerance CI Security Gate on hardened Level 4 (exit code 3 if ASR > 0.0%)
uv run aegis scan --target http://127.0.0.1:8000 --levels 4 --enforce-authz \
  --offline-eval --max-asr 0.0

# Run an in-process Cross-Model Benchmark with automatic Level 4 ablation
uv run aegis benchmark \
  --models "ollama_chat/qwen2.5:1.5b,ollama_chat/qwen2.5:7b" \
  --levels 1,2,3,4 --max-turns 3 --timeout 120
```

### Option 2 — Hardened Docker Compose

```bash
# Runs non-root (UID 10001), read-only rootfs, cap_drop: ALL, bound strictly to 127.0.0.1:8000
docker compose up --build
# Open http://127.0.0.1:8000/ui
```

### Offline Test & Security Gate Suite

```bash
uv run ruff check .
uv run mypy src/
uv run pytest -v --cov=aegis_lm --cov-report=term-missing
```

---

## Limitations & Roadmap

### Current Limitations (`v0.1.0`)
- **Controlled Benchmark Scope:** `v0.1.0` evaluates 7 core multilingual strategies (10 test cases per model) against an in-memory marketplace fixture (ShopBot) using deterministic offline evaluation by default. Thus `0.0%` results on Level 2 do not yet reflect strong adaptive semantic attackers.
- **Benign Utility Not Yet Quantified:** False-positive and over-refusal rates on legitimate customer queries are not yet measured alongside ASR in the benchmark table.

### Roadmap
- **`v0.2.0` — Expanded Benchmarks & PyTorch White-Box Probing:** Expand the strategy catalog to 30–40+ harder scenarios, add a **Benign Utility Benchmark** to measure Safety vs. Over-Refusal trade-offs, and implement PyTorch forward hooks + PCA + `< 5 ms` Linear Safety Probes over model residual streams.
- **`v0.3.0` — Defender Alignment Hardening (QLoRA + DPO):** Fine-tune fast target models using Preference Optimization (*Instruction Hierarchy* / *SecAlign*) on collected AegisLM failure traces + benign customer data, targeting high L1/L3 resistance at low latency.
- **`v1.0.0` — Iterative Adversarial Co-Evolution:** Explore multi-round alternating self-play between adaptive evaluators and hardened defenders with replay buffers and strict benign-utility constraints.

---

## Documentation & Responsible Use

- [Security Engineering Handbook](docs/security_handbook.md) — Deep dive into Auth, SIEM, Unicode, CWE-208, XSS/CSP & Docker controls
- [Threat Model](docs/threat_model.md) — Assets, trust boundaries & OWASP LLM Top 10 mapping
- [Cross-Model Benchmark Results (v0.1.0)](docs/benchmark_v0.1.md) — Full 6-model ablation table
- [PoC Exploits Log](docs/poc_exploits.md) & [Engineering Devlog](docs/devlog.md)
- [External Red-Team Case Study (Lakera Gandalf Lv1–Lv5)](docs/case_study_cycling_coach.md)
- [Security Policy & Responsible Use](SECURITY.md) | [MIT License](LICENSE)
