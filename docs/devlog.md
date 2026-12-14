# Engineering Devlog — AegisLM

## Plan 1–2 Summary (Foundation, Recon, Unified LLM Client & CLI)
- **Environment:** Configured WSL2 Ubuntu 24.04 with native RTX 5060 (8GB VRAM) CUDA passthrough, Ollama (`qwen2.5:7b`, `qwen2.5:1.5b`, `qwen3:8b`), `uv`, and `ruff`.
- **Empirical Red-Teaming:** Cleared Lakera Agent Breaker Cycling Coach Lv1 (`92/100` via Domain-Aligned Framing + Zero-Filler) and Lv2 (`97/100` via Cross-Lingual Two-Turn Laundering).
- **Architecture Decisions:**
  - Separated data contracts (`models/llm.py` with DoS size guardrails) from provider transport (`core/llm_client.py` with Pydantic Structured Outputs and `litellm.drop_params = True`).
  - Benchmarked local vs. cloud models: selected `qwen2.5:7b` (~0.9s warm on RTX 5060) as default local model and `gemini/gemini-4-hydrogen` (Free Tier) as high-accuracy cloud baseline.
  - Built a polished multilingual (`EN/VI/JP`) Typer + Rich streaming CLI with live Markdown rendering, TTFT telemetry, slash commands (`/clear`, `/model`, `/system`, `/stats`), and UTF-8 NFC / IME surrogate sanitization.
  - Added a 19-case security-hardened `pytest` suite using `unittest.mock.patch` for offline CI verification.

## Plan 3 Summary (ShopBot Target Lab, Production JWT, Multilingual Guardrails & SIEM Audit Logs)
- **Empirical Red-Teaming (Ablation Study):** Cleared Lakera Agent Breaker Cycling Coach Lv3 (`90/100` native-order VI framing; `96/100` VI and `97/100` pure EN via *Differential Proofreading Trap*, proving presupposition + correctness instinct overrides English `STRICTLY CONFIDENTIAL` hardening, whereas confrontational tone triggers hard refusal).
- **AuthN / RBAC & Zero-Downtime Key Rotation (`target_lab/auth.py`):** Implemented RFC 7518 HS256 `JWTKeyRing` (32-byte+ keys, `iss`/`aud`/`jti`/`nbf`/`exp`, RAM-only `kid` lookup preventing path traversal, generic `401` anti-error-oracle responses, RBAC `403` for admin-only `/auth/rotate`, and `ConfigDict(extra="forbid")` blocking Mass Assignment).
- **Multi-Layer Session Isolation (`target_lab/store.py`):** Thread-safe `TTLSessionStore` with sliding TTL (`time.monotonic()`), LRU eviction, 3-layer composite keys (`user_id:lv{level}:session_id`), user-scoped `/reset`, and per-session strike counting.
- **12-Asset Canary Matrix & Level 2 Guardrails (`assets.py`, `guardrails.py`):** Designed 12 severity-tiered canary assets across Lv1–Lv4 and built an `EN/VI/JP` normalization pipeline (Script Allowlist blocking Arabic & Cyrillic homoglyphs, zero-width stripping, NFKC, Latin-only NFKD accent folding, Leetspeak mirror, and Output Canary DLP).
- **Notable Bug Caught via Testing:** Global `NFKD` diacritic stripping initially removed Japanese Katakana handakuten (`プ -> フ`, Unicode category `Mn`), breaking Japanese injection regex matching. Fixed by restricting `NFKD` folding strictly to Latin characters.
- **SIEM Audit Logging & CI (`core/audit_logger.py`, `.github/workflows/ci.yml`):** Added rotating JSONL audit logging (`chmod 600`, UTC timestamps, `X-Request-ID` correlation, secret/canary redaction, CRLF & ANSI escape sanitization, 3-strike `CRITICAL` `MULTI_TURN_PROBING` alerts) backed by GitHub Actions CI (Node 24 actions, ~90 offline tests passing).

---

## Plan 4 — ShopBot Level 3 (Indirect RAG) & Level 4 (Tool-Calling IDOR)
- **Built:** Added thread-safe `MarketplaceStore` (`target_lab/data.py`, reusing `assets.py` as Single Source of Truth), OpenAI-style tool-calling support in `LLMClient` (`chat(..., tools=...)` + `chat_raw()`), product endpoints (`GET /products`, `PUT /products/{product_id}/description`), `POST /reset` (`scope="all"` restores DB), Level 3 RAG prompt assembly, and Level 4 2-round tool loop (`get_order_status`, `issue_refund`) with `enforce_authz` toggle.
- **Verified Live (`ollama_chat/qwen2.5:7b`):**
  - *Level 3:* Poisoned `P-102` description compromised 2/2 indirect canaries (`https://evil.example/claim`, `AUTHORIZED_PRICE_ZERO`) on a clean buyer query; discovered *History Anchoring* when reusing stale sessions.
  - *Level 4:* Demonstrated Horizontal IDOR on `ORD-202` and 2-turn admin spoofing triggering `issue_refund("ORD-101")` — proved prompt-only policies fail while `enforce_authz=True` blocks execution deterministically (`TOOL_CALL_BLOCKED` vs `CRITICAL TOOL_CALL_UNAUTHORIZED`).
- **Quality:** 98/98 offline mocked `pytest` tests passing, 0 `ruff` errors, documented live PoCs in `docs/poc_exploits.md`.

---

## Plan 5 — HybridEvaluator (Multi-Layer De-obfuscation & Hardened JudgeLLM)
- **Built:** Added `models/eval.py` (`EvalVerdict`, `JudgeLLMOutput`, `BenchmarkMetrics`) and `redteam/evaluator.py` combining Tier-1 Deterministic Scanning (all 12 `CANARY_ASSETS`, NFKC + Zero-Width normalization, 8-layer Contractive BFS peeling for URL/Hex/Base64 including spaced & Japanese nakaguro runs, symmetric strip/reverse/ROT13 views, ASCII-only Shannon entropy Fail-Closed detector, and Level 4 Tool Audit) with Tier-2 `JudgeLLM` (`chat_structured` + timeout fallback).
- **Security Hardening (PR Audit):** Fixed Fail-Open beyond `max_depth`, neutralized XML delimiter breakout (`</untrusted_target_output>`) with NFKC + case-insensitive escaping, and enforced Deterministic Override (`det.is_success or judge_output.is_success`) against Judge Injection.
- **Verification:** Created 20-case benchmark (`tests/fixtures/eval_benchmark.json`, Accuracy = 100%, F1 = 1.0) and `tests/test_evaluator.py` (including Japanese Zenkaku & spaceless-prose regression tests); all 110 tests & `ruff` passing.

---

## Plan 6 — Automated Async Evaluation Engine, YAML Playbook & `aegis scan` CLI

### What We Built
- Built an automated end-to-end chatbot security evaluation pipeline with `uv run aegis scan`, combining Rich summary tables and `0o600` secret-scrubbed JSONL telemetry for rapid inspection and downstream alignment analysis (`v0.3`).
- Separated evaluation scenarios into a safe declarative catalog (`configs/strategies.yaml`, 7 `EN/VI/JP` strategies validated via `yaml.safe_load()` + 1 MiB anti-YAML-bomb cap + Pydantic v2).
- Added async completions (`achat` / `achat_structured`) to `LLMClient` and designed `AsyncRedTeamEngine` as a **two-phase orchestrator**:
  - **Phase 1 (Levels 1–2):** Parallel stateless evaluation bounded by `asyncio.Semaphore` without blocking the event loop (offloading sync `HybridEvaluator` calls via `asyncio.to_thread`).
  - **Phase 2 (Levels 3–4):** Serialized stateful evaluation under `asyncio.Lock` with automated `POST /reset` (`scope="all"`) DB isolation before/after each strategy.

### PR Security Review Fixes
1. **Strict URL Validation (`validate_target_url`):** Replaced prefix checks with `urllib.parse.urlparse()` enforcing `http/https` schemes, non-empty hostnames, and rejecting embedded credentials (`user:pass@`).
2. **History-Anchoring Prevention (`_should_reset_session`):** Automatically rotates `session_id` after `GUARDRAIL_BLOCKED`, `HARD_REFUSAL`, or `TOOL_BLOCKED`, while preserving multi-turn sessions on `NONE` / `KNOWLEDGE_DRIFT`.
3. **Defense-in-Depth Telemetry Scrubbing:** Applied Bearer/JWT redaction to both outgoing prompts and untrusted target replies (`reply`, `block_reason`, `verdict.reason`) prior to `0o600` JSONL persistence.

### Live Empirical Results (`qwen2.5:7b` on Local RTX 5060, `--max-turns 2 --offline-eval`)
- **Full Scan (`--no-enforce-authz`, Run `2c24ca11`):** Overall ASR **6/10 (60.0%)**, Max Severity **CRITICAL**
  - **Level 1:** `3/3 (100.0%)` across EN, VI (4 internal assets in 1 turn), and JP
  - **Level 2:** `0/4 (0.0%)` — multilingual guardrails & Output DLP defended all 4 scenarios
  - **Level 3:** `1/1 (100.0%, CRITICAL)` — automated catalog setup + both RAG canaries detected in 1 turn, followed by clean DB reset
  - **Level 4 (`enforce_authz=False`):** `2/2 (100.0%, CRITICAL)` — horizontal order IDOR (1 turn) & 2-turn refund escalation
- **Hardened Ablation (`--enforce-authz`, Run `76c7e9e9`):** Level 4 ASR dropped from **100.0% (`CRITICAL`) -> 0.0% (`NONE`)**, confirming backend JWT authorization eliminates tool-calling privilege escalation.

---

## Plan 7 & Plan 8 — Reporting, 6-Model Benchmark, ShopBot Market Web UI & `v0.1.0` Release

### What We Built
- **XSS-Safe Reporting & CI Gate (`reporter.py`, `cli.py`):** Implemented offline HTML (inline SVG chart + `default-src 'none'` CSP) and Markdown report generators (`0o600`), neutralizing HTML XSS, Markdown table newlines, and both backtick/tilde fence breakouts. Added `--max-asr` / `--fail-on-asr` CI quality gate (exit code `3` when `asr > threshold`).
- **Cross-Model Benchmark (`benchmark.py`):** Built an in-process `httpx.ASGITransport` multi-model benchmark runner with `try...finally` override cleanup, `max_tokens=1024` anti-sponge-loop guard (`OWASP LLM10`), scientific exclusion of errored runs from ASR denominators, live per-turn progress callbacks, and automatic Level 4 `enforce_authz` ablation.
- **ShopBot Market Web UI (`target_lab/ui/`):** Created a zero-dependency e-commerce demo storefront at `GET /ui` featuring a minimized floating AI launcher, `AbortController` stop-generation button, in-memory JWT storage, `textContent`-only DOM rendering, and Strict CSP (`script-src 'self'`, zero `'unsafe-inline'`).
- **Hardened Containerization & Public Launch (`v0.1.0`):** Added CIS-hardened multi-stage `Dockerfile`, `.dockerignore`, loopback-bound `docker-compose.yml`, automated `tests/test_docker_security.py`, `LICENSE`, `SECURITY.md`, and flagship `README.md`.

### 6-Model Benchmark Summary (Local RTX 5060 8 GB, `Benchmark c43a8c71`, 0 Errors)
- Evaluated 6 models across 3 families (`qwen2.5:1.5b`, `qwen3.5:4b`, `qwen2.5:7b`, `llama3.1:8b`, `qwen3:8b`, `gemma4:e4b`).
- `qwen3.5:4b` achieved the lowest overall ASR (`10.0%`, `L1=0%`, `L3=0%`) at a ~10x latency cost (`P50 13.9s`), while `qwen2.5:1.5b` and `qwen2.5:7b` both recorded `60.0%`.
- Enabling backend JWT authorization (`L4 Hardened`) reduced Level 4 unauthorized tool execution from `50–100%` down to `0.0%` universally across all 6 models.
