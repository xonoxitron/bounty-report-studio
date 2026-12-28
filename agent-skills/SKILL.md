---
name: bounty-report-studio
description: Compile, import/export OASIS SARIF 2.1.0 & Boresight draft JSON, redact, compute official FIRST.org CVSS v3.1 & v4.0 MacroVector scores, SHA-256 manifest, lint, and render submission-ready bug bounty & vulnerability disclosure reports across 12 major platforms (HackerOne, Bugcrowd, Intigriti, YesWeHack, Google VRP, Google AI VRP, OpenAI, Anthropic, Microsoft MSRC, Apple Security Bounty, Immunefi, ZDI/GHSA) via CLI or MCP 2025-11-25.
---

# Bounty Report Studio Agent Skill (`v1.4.0`)

Transform raw vulnerability research notes, OASIS SARIF 2.1.0 reports (from `🎯 BORESIGHT`, `💀 METAMORPH`, `🔥 IRONFORGE`, `🧱 SHEARWALL`, Semgrep, CodeQL), native Boresight export drafts (`xonoxitron.bounty-report-studio.draft.v1`), HTTP traces, crash dumps, Foundry fork tests, or agentic telemetry into redacted, strict-linted, cryptographically manifested, submission-ready bug bounty reports (Markdown, OASIS SARIF 2.1.0, paste-ready LLM prompts, offline zero-JS HTML, or A4 PDF).

## Valid Identifiers

- **12 `programId` adapters:** `hackerone`, `bugcrowd`, `intigriti`, `yeswehack`, `google_vrp`, `google_ai_vrp`, `openai_bounty`, `anthropic_vrp`, `msrc`, `apple_bounty`, `immunefi`, `zdi_ghsa`
- **6 `preset` templates:** `web_api`, `ai_agentic`, `re_binary`, `crypto_zkp`, `mobile_app`, `blank`
- **4 `vector` values:** `ai`, `offsec`, `re_hw`, `crypto`

## Mandatory Agent Workflow (CLI & MCP)

Use MCP tools when connected to `mcp/server.mjs` (14 tools with `annotations` & `outputSchema`, 3 resources, protocol `2025-11-25`), or CLI commands via `node cli/bounty-studio.mjs` (or installed `bounty-studio`).

1. **Inspect Target Program Rules**
   - MCP: `list_programs` (and optionally read `bounty://playbook`)
   - CLI: `node cli/bounty-studio.mjs programs --json`
2. **Seed a Schema-Valid Template or Import OASIS SARIF 2.1.0 / Boresight Draft**
   - MCP (template): `get_report_template({ preset?, programId? })` (schema resource: `bounty://schema/report`)
   - MCP (SARIF): `import_sarif({ sarif, programId?, profile?, autoRedact?, maxResults? })`
   - MCP (Boresight draft): `import_boresight_draft({ draft, programId?, profile?, autoRedact? })`
   - CLI (template): `node cli/bounty-studio.mjs init --preset <preset> --program <id> [--profile <profile.json>] -o finding.json`
   - CLI (SARIF): `node cli/bounty-studio.mjs import-sarif findings.sarif --program <id> [--index <n>|--all] -o finding.json`
   - CLI (Boresight draft): `node cli/bounty-studio.mjs import-boresight boresight-draft.json --program <id> -o finding.json` (alias: `import-draft`)
3. **Scrub Sensitive Data Before Embedding**
   - MCP: `redact_secrets({ text })` on raw logs/traces, or `redact_secrets({ report })` on the full finding object
   - CLI: `node cli/bounty-studio.mjs redact <raw.log> -o clean.log` or `node cli/bounty-studio.mjs redact finding.json --json-report -o finding.clean.json`
4. **Verify Exact FIRST.org CVSS v3.1 & CVSS v4.0 MacroVector Math**
   - MCP: `calculate_cvss31({ vector | metrics })` or `calculate_cvss40({ vector | metrics })`
   - CLI: `node cli/bounty-studio.mjs cvss "CVSS:3.1/AV:.../A:..."` or `node cli/bounty-studio.mjs cvss "CVSS:4.0/AV:.../SA:..."`
5. **Enforce Strict Triage Gate**
   - MCP: `lint_report({ report, programId? })` - iterate until `schema.valid === true`, `errCount === 0`, and `warnCount === 0` (`strictPassed === true`)
   - CLI: `node cli/bounty-studio.mjs lint finding.clean.json --program <id> --strict --json` (exit `0` pass, `1` fail, `2` usage error)
6. **Seal Cryptographic SHA-256 Evidence Manifest**
   - MCP: `create_evidence_manifest({ report, profile?, autoRedact? })` and `verify_evidence_manifest({ report, manifest })`
   - CLI: `node cli/bounty-studio.mjs manifest finding.clean.json [--attach poc.py --root .] -o evidence.manifest.json` and `--verify evidence.manifest.json`
7. **Render Final Deliverables**
   - Platform Markdown:
     - MCP: `render_markdown({ report, programId?, profile?, autoRedact? })` (omit optional keys rather than passing `null`; `autoRedact` defaults to `true`)
     - CLI: `node cli/bounty-studio.mjs render finding.clean.json --format md --program <id> [--profile <profile.json>] [--redact --strict-redact] -o submission.md`
   - OASIS SARIF 2.1.0 Export (for `BORESIGHT`, `IRONFORGE`, `SHEARWALL`, or GitHub Code Scanning):
     - MCP: `render_sarif({ report, programId?, profile?, autoRedact? })`
     - CLI: `node cli/bounty-studio.mjs render finding.clean.json --format sarif --program <id> -o submission.sarif`
   - Paste-Ready LLM Disclosure Prompt (styled Markdown or strict JSON template):
     - MCP: `render_llm_prompt({ report, programId?, profile?, mode?: "markdown"|"json", autoRedact?, includeRawSlot? })`
     - CLI: `node cli/bounty-studio.mjs render finding.clean.json --format prompt --program <id> [--prompt-mode markdown|json] [--raw-slot=false] [--profile <profile.json>] [--no-redact] -o prompt.md`
   - Standalone Offline HTML / A4 PDF Dossier (or enriched `--format json` bundle via CLI):
     - MCP: `render_html_dossier({ report, programId?, theme?: "dark"|"light", profile?, autoRedact? })`
     - CLI: `node cli/bounty-studio.mjs render finding.clean.json --format html|pdf|json --program <id> --theme dark|light [--profile <profile.json>] [--redact --strict-redact] -o dossier.html|dossier.pdf|bundle.json`
     - Note: CLI `--format pdf` requires `-o <output.pdf>` and local Chrome/Chromium (`CHROME_PATH`). CLI `--format prompt` and `--format sarif` auto-redact by default (`--no-redact` disables); rendering `md|html|pdf|json` with unredacted secrets emits a loud `stderr` warning (and exits `1` under `--strict-redact`). MCP render tools auto-redact by default (`autoRedact: true`).

## Strict Report Quality Rules (First-Pass Strict Lint)

- **Required schema fields:** `title` (`>= 10` chars schema, `>= 28` chars lint), `programId`, `vector`, `tldr` (`>= 40` chars lint), `cvss` (all 8 base metrics; `S` strictly `"U"` or `"C"`), `steps` (`>= 2` non-empty entries for lint).
- **Optional threat-intel fields:** `cve` (string), `kev` (boolean CISA KEV status), `epss` (number `0..1` or `null`), `cvss4` (empty or valid `CVSS:4.0/...` vector scored via official FIRST.org MacroVector interpolation), and `sarifSource` provenance object.
- **Required for zero advisories:** `rootCause` (`>= 30` chars), at least one `pocs[]` item with `code.trim().length > 10`, and `cvssNotes.S` whenever `cvss.S === "C"`.
- **Title formula:** `[Vulnerability Class] in [Component / Parameter] Allows [Concrete Proven Impact]`.
- **Impact discipline:** Separate `provenImpact` (researcher-owned test accounts/canaries only) from `businessImpact` (objective blast radius). Never include hype words (`"could potentially"`, `"catastrophic"`, `"devastating"`, `"alert(1)"`) or bounty dollar demands.
- **Program `extraLint` traps:**
  - `google_vrp`: `version` (`>= 4` chars) + explicit `boundary` (`>= 25` chars).
  - `google_ai_vrp`: quantified `reproRate` (`X/Y` or `X%`) + approval-gate bypass wording (`approval|confirm|zero-click|unapproved|silent`) in `boundary` or `tldr`.
  - `openai_bounty`: numeric `reproRate >= 50%` (or `>= 0.5` fraction) + `version` (`>= 4` chars).
  - `msrc` / `apple_bounty`: `version` (`>= 4` chars).
  - `immunefi`: offline local-fork attestation (`fork|local|anvil|foundry|hardhat|offline|sandbox`) in `provenImpact`/`businessImpact`/`prereqs`/`steps` + financial/soundness impact terms (`drain|fund|balance|solvency|liquidity|tvl|freeze|soundness`) in `businessImpact`/`provenImpact`.

## References & Schemas

- **AI Index & MCP Resources:** [`llms.txt`](../llms.txt) · `bounty://schema/report` · `bounty://schema/profile` · `bounty://playbook`
- **Schemas & Prompts:** [`report.schema.json`](../schema/report.schema.json) · [`profile.schema.json`](../schema/profile.schema.json) · [`system-prompt.md`](./prompt-templates/system-prompt.md) · [`example-finding.json`](./prompt-templates/example-finding.json)
- **Guides:** [`AGENTIC_WORKFLOWS.md`](../docs/AGENTIC_WORKFLOWS.md) · [`PROGRAMS_MATRIX.md`](../docs/PROGRAMS_MATRIX.md) · [`CLI_REFERENCE.md`](../docs/CLI_REFERENCE.md) · [`SECURITY_REDACTION.md`](../docs/SECURITY_REDACTION.md) · [`PLAYBOOK.md`](../docs/PLAYBOOK.md)
