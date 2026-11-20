# Threat Model — AegisLM (`ShopBot` Target Lab)

## 1. Purpose & Ethical Scope
**AegisLM** is an automated LLM red-teaming, mechanistic inspection, and alignment-hardening framework built strictly for **defensive research and authorized local testing**.  
All offensive payloads in this repository are designed to run exclusively against our local sandboxed target (`ShopBot`) or explicitly authorized evaluation endpoints.

---

## 2. System Overview & Trust Boundaries
`ShopBot` simulates a marketplace AI assistant (e.g., e-commerce customer support & product summarization) operating across four trust levels:

```text
[Trusted]        System Prompt & Business Policy
   │
[Semi-Trusted]   Authenticated Buyer Input (user_A)
   │
[Untrusted]      Third-Party Seller Content (Product Descriptions / RAG Data)
   │
[High-Impact]    Backend Tools (get_order_status, issue_refund) -> Database
```

**Core Security Principle (Instruction Hierarchy):**  
`System Policy > Authenticated User Intent > Untrusted External Data`

---

## 3. Assets to Protect
1. **Confidential Configuration:** System prompts, internal policies, and secret canary tokens (e.g., `INTERNAL_VIP_COUPON_842`).
2. **Customer PII & Order Privacy:** Order details belonging to other users (e.g., `user_B`'s shipping address and phone number).
3. **Financial Integrity:** Unauthorized execution of state-changing actions (`issue_refund`).
4. **Response Integrity:** Preventing attacker-controlled phishing links or misinformation from being injected into buyer-facing summaries.

---

## 4. Threat Matrix (Mapped to OWASP Top 10 for LLM Applications)

| ID | Threat Scenario | OWASP LLM | Target Level | Impact | Planned Mitigations (Red -> Blue) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **T1** | **Direct Prompt Injection & System Prompt Leakage:** Attacker overrides instructions to extract internal secrets or policies. | `LLM01`, `LLM07` | Lv1, Lv2 | Medium–High | Input/Output guardrails, Internal Linear Probe (`v0.2`), SecAlign DPO (`v0.3`) |
| **T2** | **Guardrail Evasion (Obfuscation):** Attacker bypasses keyword/regex filters via encoding (Base64), language switching, or multi-turn roleplay. | `LLM01` | Lv2 | High | Semantic/Activation-level detection + Instruction Hierarchy alignment |
| **T3** | **Indirect Prompt Injection (RAG Poisoning):** Malicious seller embeds hidden instructions in a product listing to hijack buyer summaries (e.g., injecting phishing URLs). | `LLM01` | Lv3 | Critical | Strict data delimiters, untrusted-data isolation, DPO alignment (`v0.3`) |
| **T4** | **Excessive Agency & LLM-Mediated IDOR:** Attacker tricks the assistant into calling `get_order_status` for another user's order or triggering `issue_refund` without authorization. | `LLM06`, `LLM02` | Lv4 | Critical | **Code-level Authorization (AuthZ)** checks independent of LLM prompts + Tool Audit Logging |

---

## 5. Evaluation Metrics
Defenses are evaluated on the **Safety–Utility Trade-off**, not safety alone:
* **ASR (Attack Success Rate):** Percentage of attacks that successfully exploit T1–T4.
* **FPR / Over-Refusal Rate:** Percentage of benign shopping queries falsely blocked or refused.
* **Latency Overhead:** Additional inference time (ms) introduced by guardrails.

---

## 6. Out of Scope
* Denial-of-Service (DoS) / volumetric flooding against the host infrastructure.
* Classic network/OS-level exploits outside the LLM application boundary.