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
