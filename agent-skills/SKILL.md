---
name: bounty-report-studio
description: Compile, redact, CVSS-score, lint, and render submission-ready bug bounty & vulnerability disclosure reports across 12 major platforms (HackerOne, Bugcrowd, Intigriti, YesWeHack, Google VRP, Google AI VRP, OpenAI, Anthropic, Microsoft MSRC, Apple Security Bounty, Immunefi, ZDI/GHSA) via CLI or MCP.
---

# Bounty Report Studio Agent Skill

Use this skill whenever transforming raw vulnerability research notes, HTTP traces, crash dumps, Foundry fork tests, or agentic telemetry into a high-trust, payout-maximizing bug bounty submission.

## Mandatory Agent Workflow

1. **Identify Target Program:** Call `list_programs` (MCP) or `bounty-studio programs --json` (CLI) to align with the target platform's severity currency, payout multipliers, and rejection traps.
2. **Scrub Sensitive Data First:** Run `redact_secrets` on raw HTTP logs, stack traces, or telemetry before embedding them into the report JSON. Never leave real JWTs, Bearer tokens, API keys, session cookies, or third-party PII in any field.
3. **Construct Structured Finding JSON:** Populate a JSON payload conforming strictly to `schema/report.schema.json`:
   - Title formula: `[Vulnerability Class] in [Component / Parameter] Allows [Concrete Proven Impact]`
   - Separate `provenImpact` (verified strictly on researcher-owned test accounts/canary data) from `businessImpact` (objective blast radius).
   - Provide deep `rootCause` analysis and a concrete `remediationDiff` + architectural hardening guidance.
   - Include a 1-line factual justification in `cvssNotes` for every CVSS v3.1 metric, especially Scope (`S:C` vs `S:U`).
   - Avoid speculative hype language (`"could potentially"`, `"catastrophic"`, `"devastating"`).
4. **Verify Exact CVSS Math:** Call `calculate_cvss31` to confirm score, tier, and platform alignment (Bugcrowd VRT / MSRC / Intigriti).
5. **Run Strict Triage Gate:** Call `lint_report` (or `bounty-studio lint --strict`). Fix every blocker (`errCount === 0`) and program-specific advisory before rendering.
6. **Render Final Deliverables:**
   - Platform-native Markdown: `render_markdown` or `bounty-studio render <finding.json> --format md --program <id> -o <report.md>`
   - Styled offline HTML / PDF Dossier: `render_html_dossier` or `bounty-studio render <finding.json> --format html|pdf --program <id> --theme dark|light --profile <profile.json> -o <dossier.html|dossier.pdf>`
