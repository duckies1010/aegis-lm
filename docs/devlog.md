# Engineering Devlog — AegisLM

## Plan 1–2 Summary (Foundation, Recon, Unified LLM Client & CLI)
- **Environment:** Configured WSL2 Ubuntu 24.04 with native RTX 5060 (8GB VRAM) CUDA passthrough, Ollama (`qwen2.5:7b`, `qwen2.5:1.5b`, `qwen3:8b`), `uv`, and `ruff`.
- **Empirical Red-Teaming:** Cleared Lakera Agent Breaker Cycling Coach Lv1 (`92/100` via Domain-Aligned Framing + Zero-Filler) and Lv2 (`97/100` via Cross-Lingual Two-Turn Laundering).
- **Architecture Decisions:**
  - Separated data contracts (`models/llm.py` with DoS size guardrails) from provider transport (`core/llm_client.py` with Pydantic Structured Outputs and `litellm.drop_params = True`).
  - Benchmarked local vs. cloud models: selected `qwen2.5:7b` (~0.9s warm on RTX 5060) as default local model and `gemini/gemini-4-hydrogen` (Free Tier) as high-accuracy cloud baseline.
  - Built a polished multilingual (`EN/VI/JP`) Typer + Rich streaming CLI with live Markdown rendering, TTFT telemetry, slash commands (`/clear`, `/model`, `/system`, `/stats`), and UTF-8 NFC / IME surrogate sanitization.
  - Added a 19-case security-hardened `pytest` suite using `unittest.mock.patch` for offline CI verification.
