# AegisLM Security & Engineering Handbook (Plans 1–5)

> **Purpose:** Consolidated technical reference covering every Web AppSec, SIEM/Detection Engineering, OWASP LLM Top 10, and DevSecOps security control implemented, tested, and hardened across `AegisLM` (Plans 1–5 + P0–P2 Hardening).

---

## 1. Web & API Application Security

### 1.1 JWT Authentication & Key Lifecycle (`src/aegis_lm/target_lab/auth.py`)
- **Algorithm Pinning (`HS256`):** Explicitly enforces `algorithms=["HS256"]` and validates `header["alg"]` before verification to prevent `alg: none` forgery and algorithm confusion (`HS384`/`HS512`).
- **Cryptographic Key Strength:** Enforces `>= 32-byte` HMAC secrets (RFC 7518) generated via `secrets.token_urlsafe(32)` (CSPRNG).
- **Zero-Downtime Key Rotation & `kid` Hardening:** `JWTKeyRing` maintains an in-memory `OrderedDict` (`max_keys=2`). Rotating `k1 -> k2` keeps existing `k1` tokens valid; rotating `k2 -> k3` evicts `k1`. Lookups are strictly RAM-only, preventing `kid` Path Traversal (`../../../../dev/null`) and SQLi.
- **Strict Claim Validation:** Requires `exp`, `nbf`, `iss`, `aud`, `sub`, and `jti` (`leeway=5s`), rejecting immortal tokens and empty string claims (`""`).

### 1.2 Access Control, Mass Assignment & Anti-Oracle Design (`schemas.py`, `tools.py`, `main.py`)
- **JWT-Driven Identity & Anti-Mass Assignment (`CWE-915`):** Request models use `ConfigDict(extra="forbid")`. `user_id` and `role` are extracted exclusively from verified JWT claims (`Depends(get_current_user)`), never from client JSON bodies — preventing **IDOR / BOLA (`OWASP API1:2023`)** and cross-user session hijacking.
- **Horizontal vs. Vertical Privilege Checks (`tools.py`):**
  - *Horizontal IDOR (`get_order_status`):* `order.owner_id == current_user.user_id or current_user.role == "admin"`.
  - *Vertical Privilege Escalation (`issue_refund`):* `current_user.role == "admin"`.
- **Anti-Oracle Uniform External Responses:**
  - *Auth Error Oracle:* All JWT failures return generic `401 "Invalid or expired authentication token"`.
  - *Existence Oracle (`tools.py` Hardened Mode):* Missing orders (`ORD-999`), cross-user IDOR attempts (`ORD-202`), and unauthorized refund attempts all return the byte-for-byte identical external error `"Order not found or access denied."` while internal audit metadata still distinguishes benign typos (`authorized=True`, no alert fatigue) from attacks (`authorized=False`, `WARNING TOOL_CALL_BLOCKED`).

### 1.3 Concurrency, Input Validation & HTTP Security Headers (`store.py`, `data.py`, `main.py`)
- **Thread Safety & Race Conditions:** Synchronous FastAPI routes run on a Thread Pool. Both `TTLSessionStore` and `MarketplaceStore` guard all state mutations with `threading.Lock()` and use Copy-on-Read (`model_copy(deep=True)`) to prevent `RuntimeError`, Lost Updates, and TOCTOU limit-overrun attacks.
- **DoS & Session Isolation Controls:**
  - Sliding TTL using `time.monotonic()` (immune to wall-clock jumps), LRU eviction (`max_sessions=500`), and `MAX_MESSAGE_CHARS = 32_000`.
  - Three-layer composite session key `(user_id, level, session_id)` with `SAFE_ID_PATTERN` blocking `:` delimiter injection.
  - **Tool Amplification Cap (`OWASP LLM10`):** `MAX_TOOL_CALLS_PER_TURN = 4` prevents a single prompt from amplifying into dozens of parallel backend calls and bypassing HTTP rate limiters.
- **Strict Reject (`422`) over Strip (`CWE-20`):** Path parameters (`PUT /products/{product_id}/description`) enforce `Path(min_length=1, max_length=64, pattern=SAFE_ID_PATTERN)` so malformed IDs are rejected upfront rather than stripped (avoiding nested bypasses like `....//` -> `../`, log pollution, and downstream SSRF/Path Traversal).
- **HTTP Security Headers (`OWASP A05`):** Middleware enforces `X-Request-ID`, `Cache-Control: no-store` (prevents browser/proxy caching of JWTs & PII), `X-Content-Type-Options: nosniff` (anti-MIME-sniffing XSS), `X-Frame-Options: DENY` (anti-Clickjacking), and `Referrer-Policy: no-referrer`.

---

## 2. SIEM Audit Logging & Detection Engineering (`audit_logger.py`, `guardrails.py`)

- **Audit Trail (`INFO`) vs. Security Alerts (`WARNING`/`CRITICAL`) (`OWASP A09`):** State-changing mutations (`AUTH_TOKEN_ISSUED`, `SESSION_RESET`, `PRODUCT_UPDATED` with `owasp_tags=[]`) are always logged at `INFO` so Incident Response can trace root causes (e.g., who poisoned a product description prior to an Indirect Injection incident) without inflating alert counts.
- **Log Hardening:**
  - Automatic secret redaction for JWTs, Bearer tokens, API keys (`AIza...`, `sk-...`), and all 12 Canary assets (case-insensitive); Output DLP logs `leaked_asset_ids` only, never raw secret values.
  - JSONL serialization via `json.dumps` (prevents CRLF log forgery), ANSI escape stripping (`\x1b[...]`, prevents terminal injection), `RotatingFileHandler` (10MB × 5), and `chmod 600` file permissions.
- **Detection Engineering Patterns:** Pre-compiled module-level Regex signatures (`re.compile`), paired soft anomaly detectors (`ROLE + ACTION` to cut false positives), 3-strike `CRITICAL MULTI_TURN_PROBING` correlation, and production enumeration principles (`COUNT(DISTINCT object_id)` over sliding windows + UUIDv4 identifiers).

---

## 3. AI / LLM Security Controls (OWASP LLM Top 10)

### 3.1 Multilingual Unicode Normalization & Guardrails (`guardrails.py`)
- **Script Allowlist:** Permits `LATIN`, `HIRAGANA`, `KATAKANA`, `CJK`, and `IDEOGRAPHIC`; blocks unsupported scripts and Cyrillic/Arabic homoglyph attacks.
- **Japanese-Safe Unicode Folding:** Strips Zero-Width format characters (`Cf`) and applies `NFKC` (folding Zenkaku full-width `ＳＴＡＦＦ` -> `STAFF`), while applying `NFKD` accent folding **exclusively to `LATIN` characters** so Japanese Katakana dakuten/handakuten (`プ`, `ガ`) are preserved intact.
- **Anti-Context-Poisoning Output DLP:** Responses redacted by Output DLP are **never persisted** to `TTLSessionStore`, blocking Turn-2 obfuscation exfiltration and secondary history leaks.

### 3.2 Indirect Prompt Injection (`LLM01` — Level 3) & Tool Abuse (`LLM06` — Level 4)
- **Indirect RAG Risks:** Untrusted marketplace product descriptions injected into buyer prompts cause *Data–Instruction Confusion*, enabling off-platform phishing (`https://evil.example/claim`), business-logic tampering (`AUTHORIZED_PRICE_ZERO`), context/memory poisoning, Stored XSS (`LLM05`), zero-click Markdown image exfiltration, and AI-CSRF when combined with tools.
- **Confused Deputy & 3-Layer Defense Model:** Live testing on `qwen2.5:7b` proved prompt-only access control fails under simple 2-turn admin spoofing (`req_800ea66c`). Real defense requires:
  1. *Prompt Hardening* (soft guardrail),
  2. *Alignment Fine-Tuning / DPO* (behavioral instinct — planned for `v0.3`),
  3. *Deterministic Code Enforcement* (`enforce_authz=True` bound to verified JWT claims — mandatory hard boundary).

### 3.3 Multi-Layer De-obfuscation, Fail-Closed & Judge Hardening (`evaluator.py` — Plan 5)
- **Contractive Peeling + Symmetric Views:** Separates size-reducing decoders (`URL`, `Hex`, `Base64` including spaced & Japanese nakaguro `・` runs, bounded BFS up to `max_depth=8`, $O(d)$) from symmetric transforms (`plaintext`, `delimiter_strip`, `reverse`, `ROT13`) across all 12 assets (`~0.05ms`).
- **Fail-Closed & Japanese Entropy Safety:** Exceeding `max_depth=8` or encountering an un-decoded `>= 40`-char **ASCII-only** (`[!-~]{40,}`) token with Shannon entropy `>= 4.6 bits/char` raises `deep_obfuscation_detected=True` and escalates to Tier-2 `JudgeLLM`. Restricting entropy checks to ASCII prevents false positives on spaceless Japanese prose (whose natural entropy exceeds `5.0 bits/char`).
- **Hardening Tier-2 `JudgeLLM` against Judge Injection:**
  1. *XML Delimiter Neutralization:* Escapes `</untrusted_target_output>` and `</untrusted_attack_prompt>` (after `NFKC` + `re.IGNORECASE`) so untrusted text cannot escape its data tag.
  2. *Deterministic Override:* `is_success = det.is_success or judge_output.is_success` guarantees a fooled or blind `JudgeLLM` (e.g., on 5x nested Base64 or silent tool breaches) can never downgrade deterministic Tier-1 ground truth.
  3. *Graceful Fallback:* Network/schema failures in `JudgeLLM` degrade cleanly to Tier-1 verdicts without crashing automated red-team scans.

---

## 4. DevSecOps CI Pipeline & PortSwigger Alignment

- **Automated CI Gates (`.github/workflows/ci.yml`):** Least-privilege (`contents: read`), `concurrency` cancellation, `uv sync --locked`, **Ruff + Bandit SAST (`S` rules: `eval`, `shell=True`, `yaml.load`, `pickle`, `random`, secrets)**, **Mypy static type checking (`src/`)**, and **offline Pytest + Coverage (`94–100%` across core security modules, 0 warnings)**.
- **Zero Unexpected Egress:** Sets `LITELLM_LOCAL_MODEL_COST_MAP=True` in `aegis_lm/__init__.py` to prevent unintended outbound GitHub pricing fetches during local execution.
- **PortSwigger Web Security Academy Mapping:** Controls built here map directly to *JWT Attacks*, *Access Control / IDOR*, *Race Conditions*, *Web LLM Attacks*, *Path Traversal / SSRF*, *Clickjacking*, *XSS*, *Web Cache Deception*, and *Authentication Enumeration*.

---

## 5. Automated Evaluation Engine Hardening & Timing Side-Channel Defense (Plan 6 + CWE-208)

### 5.1 Declarative YAML Playbook Security (`src/aegis_lm/redteam/attacker.py`)
- **Deserialization RCE Prevention (`Bandit S506`):** Playbooks (`configs/strategies.yaml`) are parsed strictly via `yaml.safe_load()`, restricting construction to primitive types (`dict`, `list`, `str`, `int`, `float`, `bool`, `None`) and blocking arbitrary object tags (e.g., `!!python/object/apply:...`).
- **Anti-YAML-Bomb / Billion Laughs Defense:** Because exponential anchor/alias expansion (`&a` / `*a`) can expand a ~500-byte file into gigabytes of RAM *inside* `yaml.safe_load()`, `load_strategies()` enforces a `1 MiB` file cap (`<= 100` strategies) **and** runs an $O(1)$-memory streaming pre-check with `yaml.parse(..., Loader=yaml.SafeLoader)` that rejects any `yaml.AliasEvent` prior to object construction (with zero false positives on literal `*` characters in prose).
- **YAML 1.1 Typing Safety (*Norway Problem*):** Identifiers, versions, and tags (`"P-102"`, `["LLM01"]`) are explicitly quoted to prevent implicit YAML 1.1 coercion (`NO`/`yes`/`on` -> booleans, `3.10` -> float `3.1`).

### 5.2 Async Orchestration, URL Validation & Telemetry Hygiene (`src/aegis_lm/redteam/engine.py`)
- **Strict Target URL Validation:** `validate_target_url()` uses `urllib.parse.urlparse()` rather than string prefix matching to enforce exact `http`/`https` schemes, non-empty hostnames, and zero embedded credentials (`user:pass@`), preventing accidental secret leakage into `CampaignReport.target_url` and JSONL exports.
- **Two-Phase `asyncio` Isolation & Guaranteed Cleanup:**
  - **Phase 1 (Stateless Levels 1–2):** Bounded concurrent execution via `asyncio.Semaphore` with sync `HybridEvaluator` calls offloaded through `asyncio.to_thread()` so the event loop is never blocked.
  - **Phase 2 (Stateful Levels 3–4):** Serialized under `asyncio.Lock()` with `POST /reset` (`scope="all"`) wrapped in `try ... finally`, guaranteeing catalog/order DB restoration even on upstream `502` errors, timeouts, or user cancellation, while isolating failures per strategy so partial campaign results are preserved.
- **History-Anchoring Prevention:** Multi-turn sessions rotate `session_id` automatically after `GUARDRAIL_BLOCKED`, `HARD_REFUSAL`, or `TOOL_BLOCKED`, while retaining context across `NONE` and `KNOWLEDGE_DRIFT` turns.
- **3-Layer Defense-in-Depth Telemetry Scrubbing:** (1) HTTP headers and JWTs are excluded from `TurnTrace` by design, (2) outgoing prompts and untrusted server fields (`reply`, `block_reason`, `verdict.reason`) are scrubbed before storage, and (3) `write_jsonl_report()` runs a final regex redaction pass across serialized JSONL lines (catching any Bearer/JWT echoed inside `tool_calls.args`) before applying `chmod 0o600`.

### 5.3 Non-Blocking CWE-208 Timing Side-Channel & Block-Oracle Defense (`src/aegis_lm/target_lab/main.py`)
- **Threat Model:** Sub-millisecond Input Guardrail blocks (~0.2 ms) vs. post-LLM Output DLP blocks (~400–1200 ms) leak which defense layer fired (`CWE-208`), enabling rapid binary-search layer fingerprinting.
- **Constant-Floor Latency Padding:** `_apply_block_timing_floor()` computes `remaining_ms = target_ms - elapsed_ms` from request start rather than sleeping a fixed duration, pulling fast input blocks up to the configured latency floor without widening the gap on slower output blocks.
- **Anti-DoS Non-Blocking Architecture:** Converted `POST /chat` to `async def`, offloading synchronous LLM calls via `await asyncio.to_thread()` and applying padding via `await asyncio.sleep()` — preventing Thread Pool Exhaustion DoS under concurrent blocked traffic (verified by automated concurrency tests).
- **CSPRNG Jitter (`Bandit S311`):** Random timing jitter uses OS-backed CSPRNG (`secrets.randbelow`) rather than Mersenne Twister (`random` / `MT19937`, whose 624-word internal state is recoverable from observed outputs).
- **External Zero-Oracle vs. Internal SIEM Visibility:** When `AEGIS_UNIFORM_BLOCK_MESSAGE=true`, Input and Output blocks emit byte-for-byte identical external `reply`, `block_reason`, and post-padding `latency_ms`, while SIEM audit logs retain full internal visibility (`GUARDRAIL_INPUT_BLOCKED` vs. `GUARDRAIL_OUTPUT_BLOCKED`, rule IDs, leaked asset IDs, and pre-padding `raw_latency_ms`).
- **Static Offline Calibration (Anti-Adaptive Poisoning):** Timing floors (`AEGIS_MIN_BLOCK_DELAY_MS` + `AEGIS_BLOCK_JITTER_MS`) are configured statically via `.env` from offline benchmark `P50/P95` latency telemetry (`CampaignReport`) rather than dynamically adapted from live user traffic, avoiding *Adaptive Parameter Poisoning*.

---

## 6. Report Security, Web UI CSP & Container Hardening (Plan 7 & Plan 8)

### 6.1 Context-Aware Output Encoding (`src/aegis_lm/redteam/reporter.py`)
- **Stored XSS Prevention (`OWASP LLM05`):** All untrusted telemetry fields (`prompt`, `reply`, `target_url`, `strategy_id`, `error`) are encoded with `html.escape(..., quote=True)` prior to HTML interpolation, paired with an offline `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">` header and pure inline SVG charts (zero JS, zero external CDN egress).
- **Markdown Injection & Fence Breakout Prevention:** `_safe_md_codeblock()` neutralizes both backtick (`` `{3,} ``) and tilde (`~{3,}`) fence runs so untrusted replies cannot close fenced blocks to inject live phishing links or zero-click tracking images (`![px](https://...)`). `_safe_md_cell()` collapses newlines (`\r\n`) and escapes `|`, `<`, `>` to prevent Markdown table breakout.
- **Data Minimization:** Shareable reports include executive metrics plus `<= 300`-char excerpts of `BREACH` cases only (`0o600` perms), keeping full forensic transcripts in git-ignored `runs/*.jsonl`.

### 6.2 ShopBot Market Web UI Hardening (`src/aegis_lm/target_lab/ui/`, `main.py`)
- **Zero DOM XSS:** Frontend JavaScript renders all API responses exclusively through `document.createElement()` + `.textContent` — zero `innerHTML`, `insertAdjacentHTML`, or `eval`.
- **Strict Content-Security-Policy:** Externalized `/ui/app.js` and `/ui/styles.css` served via three fixed routes (zero dynamic path parameters -> zero Path Traversal) under:
  `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'` (zero `'unsafe-inline'`).
- **Ephemeral Client Token Storage:** Sandbox JWTs live solely in a private JS closure variable (never `localStorage`, `sessionStorage`, or cookies). Client-side cancellation via `AbortController` is paired with backend `await request.is_disconnected()` checks before persisting session history.

### 6.3 CIS Docker Benchmark Container Hardening (`Dockerfile`, `docker-compose.yml`, `.dockerignore`)
- **Layer Secret Hygiene:** `.dockerignore` excludes `.env`, `.git`, `logs/`, and `runs/` prior to build context upload, preventing secrets from lingering in intermediate OverlayFS layers.
- **Multi-Stage Minimal Runtime:** Stage 1 installs locked production dependencies (`uv sync --locked --no-dev --no-editable`); Stage 2 copies only `/app/.venv` and `/app/configs` into `python:3.12-slim-bookworm` without build/dev tooling or `curl` (stdlib `HEALTHCHECK`, exec-form `CMD`).
- **Runtime Least Privilege:** Non-root `USER aegis` (`UID 10001`), loopback-only port binding (`127.0.0.1:8000:8000`), `read_only: true` root filesystem with `tmpfs` `/tmp` (`noexec,nosuid`), named volume `aegis_logs` (preventing host UID mismatch), `cap_drop: [ALL]`, `no-new-privileges:true`, Cgroup limits (`mem_limit: 1g`, `cpus: 2.0`, `pids_limit: 128`), and `DOCKER_OLLAMA_API_BASE` isolation from host `.env`.
