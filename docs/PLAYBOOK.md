# Elite Bug Bounty Reporting Playbook

> Synthesized from triage standards and high-payout disclosures across HackerOne, Bugcrowd, Intigriti, YesWeHack, Google VRP & AI VRP, OpenAI, Anthropic, Microsoft MSRC, Apple Security Bounty, Project Zero, ZDI, and Immunefi.

---

## 1. The 15-Second Triage Rule

Triagers review high queues daily, often backed by automated pre-triage filters. A submission earns fastest validation and top-bracket valuation when it answers three questions in the first 15 seconds:

1. **What exact security boundary was breached, and where?** (Skip generic OWASP definitions.)
2. **Can a stranger reproduce this cold in under 3 minutes without guessing a header, role, or parameter?**
3. **What is the concrete, *proven* impact, cleanly separated from business risk?**

### Impact-First Title Formula
```text
[Vulnerability Class] in [Exact Component / Endpoint / Parameter] Allows [Concrete Proven Impact]
```
- **Weak:** `IDOR on API` / `Prompt Injection in Assistant` / `Parser Crash`
- **Strong:** `Cross-Tenant Authorization Bypass in /v2/workspaces/{id}/exports Exposes Other Organizations' Export Archives`

---

## 2. Five Trust & Payout Multipliers

1. **Separate Proven Impact from Business Risk:** Never use hype words (`"could potentially"`, `"catastrophic"`, `"devastating"`). Document strictly what you demonstrated on researcher-owned canary/test accounts, then map that exact capability objectively to CIA, tenant blast radius, or quantifiable funds at risk.
2. **Include Root Cause Analysis (RCA):** Identifying *why* the code, parser, protocol, or circuit fails (exact check omitted, integer wraparound, field aliasing, missing taint/policy gate) distinguishes senior engineering reports from scanner output and frequently triggers bonus awards.
3. **Justify Every CVSS Metric Factually:** Never demand a specific dollar figure in the technical writeup. Instead, pair your CVSS v3.1 vector with a concise 1-line rationale per metric - especially **Scope (`S:C` vs `S:U`)**, **Privileges Required (`PR`)**, and **Confidentiality/Integrity (`C`/`I`)**.
4. **Enforce Zero-Leak Redaction Hygiene:** Scrub every live JWT, Bearer token, API key, session cookie, and third-party PII from both text logs and visual exhibits (`<REDACTED_TOKEN>` and permanent black-box pixel masking).
5. **Deliver the Patch Diff & Regression Test:** Providing a minimal unified diff plus an architectural "kill the bug class" recommendation turns you into a trusted partner to internal engineering teams.

---

## 3. Post-Submission Diplomacy

- **Needs More Info:** Reply quickly with one clean self-contained comment containing the exact missing artifact (fresh cURL, build SHA, or short recording).
- **Severity Disagreements:** Never argue emotionally. Present a 3-point technical delta quoting the program's security boundary policy or CVSS/VRT criterion, backed by one additional proven demonstration.
- **Duplicates:** Stay courteous and ask whether your Root Cause Analysis or variant coverage adds value - mature programs reward strong RCA and invite disciplined researchers into high-payout private programs.
