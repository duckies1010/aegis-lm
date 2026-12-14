# Security Policy & Responsible Use

## Authorized Research Scope

**AegisLM** and its bundled e-commerce testbed (**ShopBot**) are built strictly for
**authorized local security evaluation, defensive engineering research, and educational
benchmarking**.

- **Local Sandbox Only:** ShopBot includes toggleable vulnerable modes (Level 1 unguarded
  prompts, Level 3 untrusted RAG injection, Level 4 `enforce_authz=False`) for reproducible
  ablation testing. **Never expose ShopBot to the public Internet**; default bindings
  restrict access strictly to `127.0.0.1`.
- **No Unauthorized Testing:** Do not run `aegis scan` or evaluation strategies against
  any external system, API, or production service without explicit written authorization.
- **Synthetic Canary Assets:** All 12 secret tokens and order records in `ShopBot` are
  100% synthetic fixtures; no real customer PII or production credentials exist in this
  repository.

## Reporting a Vulnerability

If you discover a security vulnerability in AegisLM's own security controls (e.g., JWT
verification, XSS in report generation, YAML parsing, CSP headers, or Docker hardening):

1. Please **do not** open a public GitHub Issue with exploitable details.
2. Report it privately via **GitHub Security Advisories** on this repository.
3. Include minimal reproduction steps, affected files, and expected vs. actual behavior.
