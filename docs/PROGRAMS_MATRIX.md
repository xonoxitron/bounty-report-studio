# Supported Bug Bounty Programs Matrix (12 Adapters)

Bounty Report Studio (`v1.4.0`) adapts Markdown headers, metadata rows, collapsible PoC formatting, HTML dossier sub-badges, OASIS SARIF 2.1.0 imports/exports, paste-ready LLM disclosure prompts, and program-specific triage lint checks for **all 12 major global bug bounty platforms and flagship vendor VRPs** (source of truth: [`core/programs.mjs`](../core/programs.mjs)).

- [1. Master Comparison Matrix (12 Adapters)](#1-master-comparison-matrix-12-adapters)
- [2. Exact Program-Specific Validation Rules (`extraLint`)](#2-exact-program-specific-validation-rules-extralint)
- [3. Markdown and HTML Dossier Rendering Behavior](#3-markdown-and-html-dossier-rendering-behavior)
- [4. Domain Presets to Program Mapping (6 Presets)](#4-domain-presets-to-program-mapping-6-presets)

---

## 1. Master Comparison Matrix (12 Adapters)

| Adapter ID | Platform / Program | Category | Primary Severity Currency | Collapsible Long PoC (`> 18` lines) | Program `extraLint` Rules | Recommended Domain Preset ID(s) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `hackerone` | **HackerOne** | Managed Platform | CVSS v3.1 + Asset Criticality (`Critical` / `High` / `Medium` / `Low`) | **Yes** (`<details>`) | Universal rules only | `web_api` *(default)*, `mobile_app`, `re_binary`, `blank` *(default)* |
| `bugcrowd` | **Bugcrowd** | Managed Platform | Bugcrowd VRT Priority (`P1 Critical` – `P5 Informational`) | No (inline) | Universal rules only | `web_api`, `mobile_app`, `re_binary` |
| `intigriti` | **Intigriti** | Managed Platform | Intigriti Severity (`Exceptional` / `Critical` / `High` / `Medium` / `Low`) | **Yes** (`<details>`) | Universal rules only | `web_api`, `mobile_app` |
| `yeswehack` | **YesWeHack** | Managed Platform | CVSS v3.1 (`Critical` / `High` / `Medium` / `Low`) + Scope Tier | **Yes** (`<details>`) | Universal rules only | `web_api`, `mobile_app` |
| `google_vrp` | **Google VRP (Web / Cloud / Chrome / Android)** | Flagship Vendor VRP | Google VRP Reward Tier (Attack Scenario + Product Tier) | No (inline) | **2 rules** (`version`, `boundary`) | `re_binary` *(default)*, `mobile_app` *(default)*, `web_api` |
| `google_ai_vrp` | **Google AI VRP** | AI / Agentic VRP | AI VRP Tier (`Rogue Actions` / `Sensitive Data Exfil` / `Phishing Enablement` / `Model Theft`) | No (inline) | **2 rules** (`reproRate`, approval-gate clarity) | `ai_agentic` *(default)* |
| `openai_bounty` | **OpenAI Safety & Security Bug Bounty** | AI / Agentic VRP | OpenAI Tier (`$200` – `$100,000+` based on Agentic / Infra Security Impact) | No (inline) | **2 rules** (`reproRate >= 50%`, `version`) | `ai_agentic`, `web_api` |
| `anthropic_vrp` | **Anthropic Security & AI Disclosure** | AI / Agentic VRP | Severity by Security Boundary (Infrastructure / MCP / Agentic Tool Isolation) | No (inline) | Universal rules only | `ai_agentic`, `web_api` |
| `msrc` | **Microsoft MSRC** | Flagship Vendor VRP | MSRC Severity (`Critical` / `Important` / `Moderate` / `Low`) + Servicing Criteria | No (inline) | **1 rule** (`version`) | `re_binary`, `web_api` |
| `apple_bounty` | **Apple Security Bounty** | Flagship Vendor VRP | Apple Category (`Zero-Click` / `One-Click` / `Network` / `Lock Screen` / `Sandbox` / `Kernel`) | No (inline) | **1 rule** (`version`) | `mobile_app`, `re_binary` |
| `immunefi` | **Immunefi (Web3 / Smart Contracts / ZKP)** | Web3 & Cryptography | Immunefi Impact Tier (`Critical` / `High` / `Medium` / `Low` by Funds at Risk) | No (inline) | **2 rules** (offline local fork, funds-at-risk terms) | `crypto_zkp` *(default)* |
| `zdi_ghsa` | **ZDI / GitHub Security Advisory / Private Disclosure** | Coordinated Disclosure | CVSS v3.1 + Coordinated Disclosure SLA (90-Day Standard) | **Yes** (`<details>`) | Universal rules only | `re_binary`, `web_api`, `crypto_zkp` |

> Query live `payoutMultipliers` and `rejectionTraps` for all 12 adapters at any time via `node cli/bounty-studio.mjs programs --json`, the MCP `list_programs` tool, or automatically embedded inside `Copy Prompt`, `render --format prompt`, `render_llm_prompt`, and `renderLlmPrompt()`.

---

## 2. Exact Program-Specific Validation Rules (`extraLint`)

When `lintReport(report, programId)` runs (via Web Studio, CLI `lint`, or MCP `lint_report`), any triggered `extraLint` rule emits a warning finding with `lvl: "warn"` and `code: "PROGRAM_RULE"`. Each warning deducts `8` readiness points and fails `lint --strict` (exit code `1`, `strictPassed: false`).

**Six adapters** implement custom `extraLint` checks (**10 rules total**, verified verbatim from [`core/programs.mjs`](../core/programs.mjs)):

| Adapter ID | Field(s) Inspected | Exact Trigger Condition (Warning Fires When) | Exact Emitted Warning Message |
| :--- | :--- | :--- | :--- |
| `google_vrp` | `report.version` | `str(report.version).trim().length < 4` | `[GOOGLE VRP] Specify exact target build, release channel, or HEAD commit hash.` |
| `google_vrp` | `report.boundary` | `str(report.boundary).trim().length < 25` | `[GOOGLE VRP] Explicitly name the exact security boundary violated in Section 0x01.` |
| `google_ai_vrp` | `report.reproRate` | Does **not** match `/\d+\s*\/\s*\d+\|\d+\s*%/` | `[GOOGLE AI VRP] Quantify multi-run reproducibility (e.g., "9/10 fresh sessions (90%)").` |
| `google_ai_vrp` | `report.boundary` + `' '` + `report.tldr` | Does **not** match `/approval\|confirm\|zero-click\|unapproved\|silent/i` | `[GOOGLE AI VRP] Explicitly clarify whether user confirmation / approval gates were absent or bypassed.` |
| `openai_bounty` | `report.reproRate` | `hasHalfOrHigherRepro(report.reproRate)` is `false` *(see evaluation rules below)* | `[OPENAI BOUNTY] Document explicit reproducibility rate >= 50% (e.g., "8/10 sessions (80%)").` |
| `openai_bounty` | `report.version` | `str(report.version).trim().length < 4` | `[OPENAI BOUNTY] Specify exact model ID, connector, or platform build tested.` |
| `msrc` | `report.version` | `str(report.version).trim().length < 4` | `[MSRC] Include exact Windows/Product/Cloud build version and architecture.` |
| `apple_bounty` | `report.version` | `str(report.version).trim().length < 4` | `[APPLE BOUNTY] Specify exact OS version, build number, and hardware model tested.` |
| `immunefi` | `[provenImpact, businessImpact, prereqs, ...steps].join(' ')` | Does **not** match `/fork\|local\|anvil\|foundry\|hardhat\|offline\|sandbox/i` | `[IMMUNEFI] Explicitly confirm PoC was verified strictly offline on a local fork (Foundry/Hardhat/Anvil).` |
| `immunefi` | `report.businessImpact` + `' '` + `report.provenImpact` | Does **not** match `/drain\|fund\|balance\|solvency\|liquidity\|tvl\|freeze\|soundness/i` | `[IMMUNEFI] Quantify concrete Funds-at-Risk, permanent freeze, or protocol soundness impact.` |

### Notes on `extraLint` Mechanics

- **Non-string safety (`str(v)`):** All `extraLint` rules coerce non-string field values safely to `""`, and `immunefi` filters `report.steps` to string items only.
- **`openai_bounty` reproducibility parser (`hasHalfOrHigherRepro`):** Evaluates in strict priority order:
  1. First checks for a percentage `/(\d+(?:\.\d+)?)\s*%/` - if found, passes iff `Number(pct[1]) >= 50` (returns immediately without checking fractions).
  2. Otherwise checks for a fraction `/(\d+)\s*\/\s*(\d+)/` - if found with denominator `> 0`, passes iff `Number(frac[1]) / Number(frac[2]) >= 0.5`.
  3. Otherwise returns `false` (triggers the warning).
- **Adapters without `extraLint` (`hackerone`, `bugcrowd`, `intigriti`, `yeswehack`, `anthropic_vrp`, `zdi_ghsa`):** Still receive all **universal linter checks** on every run:
  - **Secret-leak blockers (`lvl: "err"`):** `SECRET_PRIVATE_KEY`, `SECRET_SESSION_COOKIE`, `SECRET_JWT`, `SECRET_BEARER`, `SECRET_HEADER_APIKEY`, `SECRET_API_KEY`, `SECRET_QUERY_SECRET` (see [`SECURITY_REDACTION.md`](./SECURITY_REDACTION.md)).
  - **Tone/hype advisories (`lvl: "warn"`, `TONE_HYPE`):** `"could potentially"`, hype adjectives (`catastrophic`, `devastating`, `apocalyptic`, `total pwnage`, `obviously critical`), `alert(1)`, and dollar bounty demands (`please pay`, `deserves $`, `$NNN bounty`).
  - **Structural advisories (`lvl: "warn"`):** `TITLE_SHORT` (`title.trim().length < 28`), `TLDR_MISSING` (`tldr.trim().length < 40`), `RCA_MISSING` (`rootCause.trim().length < 30`), `STEPS_FEW` (`< 2` non-empty steps), `POC_MISSING` (no PoC with `code.trim().length > 10`), and `CVSS_SCOPE_NOTE` (`cvss.S === "C"` without non-empty `cvssNotes.S`).

---

## 3. Markdown and HTML Dossier Rendering Behavior

### Collapsible Long PoC Code Blocks (`collapsibleLongCode`)

In [`core/renderers.mjs`](../core/renderers.mjs), `renderMarkdown()` checks each PoC block against the active adapter's `collapsibleLongCode` flag:

- **Collapsible adapters (4): `hackerone`, `intigriti`, `yeswehack`, `zdi_ghsa`**  
  When `b.code.split('\n').length > 18` (**19 or more lines**), the fenced code block is wrapped in an HTML `<details>` disclosure block:
  ````markdown
  <details>
  <summary><strong>Minimal Verification Request (Redacted)</strong> (click to expand)</summary>

  ```http
  ...
  ```

  </details>
  ````
  PoC blocks with 18 lines or fewer render inline under `### <label>`.
- **Always-inline adapters (8): `bugcrowd`, `google_vrp`, `google_ai_vrp`, `openai_bounty`, `anthropic_vrp`, `msrc`, `apple_bounty`, `immunefi`**  
  All PoC blocks render inline under `### <label>` regardless of line count, ensuring clean display in vendor portals and issue trackers that strip or misrender raw HTML `<details>` tags.

### Program-Specific Metadata Rows & HTML Dossier Sub-Badge

| Adapter ID | Injected Markdown Table Row(s) (`markdownExtraRows`) | HTML Dossier Severity Sub-Badge |
| :--- | :--- | :--- |
| `hackerone` | `HackerOne Severity Alignment`: `**<tier>** (<score>)` | Bugcrowd VRT (`P1`–`P5`) |
| `bugcrowd` | `Bugcrowd VRT Alignment`: `**<vrt>**` | Bugcrowd VRT (`P1`–`P5`) |
| `intigriti` | `Intigriti Tier Alignment`: `**<intigriti>** (<score>)` | Intigriti Tier (`Exceptional / Critical` .. `Informative`) |
| `yeswehack` | `YesWeHack Severity`: `**<tier>** (<score>)` | Bugcrowd VRT (`P1`–`P5`) |
| `google_vrp` | `Attack Scenario / Boundary`: `Verified software security boundary breach` | Bugcrowd VRT (`P1`–`P5`) |
| `google_ai_vrp` | `AI VRP Category`: `Indirect Data-to-Control Boundary / Rogue Action or Exfiltration` | Bugcrowd VRT (`P1`–`P5`) |
| `openai_bounty` | `OpenAI Security Track`: `Agentic Tool Boundary / Infrastructure Security` | Bugcrowd VRT (`P1`–`P5`) |
| `anthropic_vrp` | `Execution / MCP Boundary`: `Documented in Security Boundary section` | Bugcrowd VRT (`P1`–`P5`) |
| `msrc` | `MSRC Severity Alignment`: `**<msrc>** (CVSS <score>)` | MSRC (`Critical` / `Important` / `Moderate` / `Low` / `Low / Defense-in-Depth`) |
| `apple_bounty` | `Interaction Class`: `Zero-Click / No User Interaction` *(when `cvss.metrics.UI === "N"`)* or `User Interaction Required` | Bugcrowd VRT (`P1`–`P5`) |
| `immunefi` | 1. `Immunefi Severity Tier`: `**<tier>**`<br>2. `Network Safety Attestation`: `Verified strictly offline on local fork (zero live mainnet/testnet tx)` | Bugcrowd VRT (`P1`–`P5`) |
| `zdi_ghsa` | `Disclosure Model`: `Coordinated Vulnerability Disclosure (Private Advisory)` | Bugcrowd VRT (`P1`–`P5`) |

---

## 4. Domain Presets to Program Mapping (6 Presets)

All 6 built-in presets in [`core/presets.mjs`](../core/presets.mjs) seed a valid `programId` automatically and can be overridden with `--program <id>` (CLI) or `programId` (MCP):

| Preset ID | Display Label | Domain Vector | Built-In `defaultProgram` | Best-Fit Program Adapters |
| :--- | :--- | :--- | :--- | :--- |
| `web_api` | Web / API / Cloud | `offsec` | `hackerone` | `hackerone`, `bugcrowd`, `intigriti`, `yeswehack`, `google_vrp`, `msrc`, `zdi_ghsa` |
| `ai_agentic` | AI / Agentic VRP | `ai` | `google_ai_vrp` | `google_ai_vrp`, `openai_bounty`, `anthropic_vrp` |
| `re_binary` | Binary / RE / Hardware | `re_hw` | `google_vrp` | `google_vrp`, `msrc`, `apple_bounty`, `zdi_ghsa`, `hackerone`, `bugcrowd` |
| `crypto_zkp` | Cryptography / ZKP / Web3 | `crypto` | `immunefi` | `immunefi`, `zdi_ghsa` |
| `mobile_app` | Mobile (Android / iOS) | `offsec` | `google_vrp` | `google_vrp`, `apple_bounty`, `hackerone`, `bugcrowd`, `intigriti`, `yeswehack` |
| `blank` | Blank Skeleton | `ai` | `hackerone` | Any of the 12 adapters |

### Quick Usage

```bash
# Inspect all 12 adapters and 6 presets
node cli/bounty-studio.mjs programs --json
node cli/bounty-studio.mjs presets --json

# Seed a finding for OpenAI Bug Bounty from the AI/Agentic preset and strict-lint it
node cli/bounty-studio.mjs init --preset ai_agentic --program openai_bounty -o finding.json
node cli/bounty-studio.mjs lint finding.json --program openai_bounty --strict
```

**Related Guides:** [`AGENTIC_WORKFLOWS.md`](./AGENTIC_WORKFLOWS.md) · [`CLI_REFERENCE.md`](./CLI_REFERENCE.md) · [`SECURITY_REDACTION.md`](./SECURITY_REDACTION.md) · [`PLAYBOOK.md`](./PLAYBOOK.md)
