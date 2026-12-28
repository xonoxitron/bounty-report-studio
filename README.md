<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="./assets/logo-light.svg">
  <img alt="Bounty Report Studio" src="./assets/logo-dark.svg" width="860">
</picture>

<p><strong>Zero-dependency, offline-first Bug Bounty &amp; Vulnerability Disclosure Workbench for manual researchers and autonomous AI agents.</strong></p>

[![Version](https://img.shields.io/badge/version-1.4.0-c260ff?style=flat-square)](./VERSION)
[![CI](https://github.com/xonoxitron/bounty-report-studio/actions/workflows/ci.yml/badge.svg)](https://github.com/xonoxitron/bounty-report-studio/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-44f292?style=flat-square)](./LICENSE)
[![Runtime Deps: 0](https://img.shields.io/badge/runtime%20deps-0-48d8fc?style=flat-square)](./package.json)
[![Node >= 18](https://img.shields.io/badge/node-%3E%3D18-fcbc4e?style=flat-square)](./package.json)
[![OASIS SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0%20Bi--Directional-c260ff?style=flat-square)](#oasis-sarif-210--sha-256-evidence-manifests)
[![100% Offline · Zero Telemetry](https://img.shields.io/badge/privacy-100%25%20Offline%20%C2%B7%20Zero%20Telemetry-44f292?style=flat-square)](#security--privacy)

[Visual Tour](#visual-tour) · [Quickstart](#quickstart) · [SARIF 2.1.0 &amp; Manifests](#oasis-sarif-210--sha-256-evidence-manifests) · [Copy LLM Prompt](#1-click-copy-llm-prompt) · [12 Programs](#supported-bug-bounty-programs-12) · [Documentation](#documentation)

</div>

---

## Visual Tour

<p align="center">
  <img src="./assets/studio-dark.png" alt="Bounty Report Studio - Obsidian Dark Split Workbench" width="100%">
  <br>
  <em><strong>Obsidian Dark Split Workbench</strong> - Real-time vulnerability disclosure dossier editor, SARIF 2.1.0 import/export, 1-click Copy Prompt, live secret scanner &amp; 16-point triage gate.</em>
</p>

<p align="center">
  <img src="./assets/dossier-light.png" alt="Bounty Report Studio - Boardroom Light Print-Ready A4 Dossier" width="100%">
  <br>
  <em><strong>Boardroom Light A4 Dossier</strong> - Print-ready executive layout built for vendor triage &amp; full-bleed PDF export.</em>
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./assets/redaction-modal.png" alt="Burn-In Obsidian Mask Redaction Modal" width="100%">
      <br>
      <strong>Burn-In Obsidian Mask Redaction Modal</strong> - Permanently flatten <code>[REDACTED]</code> boxes into exhibit pixels (with EXIF/GPS stripping) before export.
    </td>
    <td width="50%" valign="top">
      <img src="./assets/cvss-brand-panel.png" alt="Live FIRST.org CVSS v3.1 Calculator and Cryptography/ZKP Prism Theme" width="100%">
      <br>
      <strong>Live FIRST.org CVSS v3.1 &amp; Prism Themes</strong> - Instant vector parser, CVSS v4.0 validation, CISA KEV / EPSS metadata &amp; Cryptography/ZKP cyan prism theme.
    </td>
  </tr>
</table>

---

## Why Bounty Report Studio?

Finding a critical vulnerability is half the battle; **how you package and prove it determines whether triage awards top bracket in 10 minutes or downgrades it to Medium/Informative.**

- **Zero-Dep ~344 KB Single-File Studio (`dist/bounty-report-studio.html`):** Open via `file://` or loopback `npm run serve` with strict build-time SHA-256 `script-src` and `connect-src 'none'` - undisclosed findings never leave your machine. Includes a **Multi-Finding SARIF Switcher** pill bar (preserving all imported findings with edit retention) and **1-Click Offline SHA-256 Manifest Verify** modal.
- **Real 4-Producer OASIS SARIF 2.1.0 & Native Boresight Draft Interop:** Import SARIF 2.1.0 directly from **`🎯 BORESIGHT`**, **`💀 METAMORPH`**, **`🔥 IRONFORGE`**, **`🧱 SHEARWALL`**, Semgrep, CodeQL, Trivy, or Nuclei (preserving `kevPriority`/`cisa-kev`, `rule.help.markdown`, `regulations`, `logicalLocations`, `kind: "review"`, `fullDescription.text` CVEs, `driver.semanticVersion`, exact CVSS v4.0 scores, `h1_precedents`, and `empirical_median_bounty_usd`), natively ingest `boresight export bounty-report-studio` (`xonoxitron.bounty-report-studio.draft.v1`) via `importBoresightDraft()`, and export clean SARIF 2.1.0 back out across Studio, CLI, MCP, and ESM.
- **Deterministic SHA-256 Evidence Manifests:** Compute and verify FIPS 180-4 `SHA-256` integrity manifests (`bounty-report-studio.manifest/v1`) covering canonical report JSON, every PoC block, every visual exhibit, and optional PoC attachment files - directly in CLI, MCP, ESM, and Web Studio's **Verify SHA-256** modal.
- **1-Click Copy LLM Prompt:** Export a paste-ready, auto-redacted disclosure prompt + styled template tailored to your active bug bounty program for ChatGPT, Claude, Cursor, Codex, Antigravity, or Gemini.
- **12 Bug Bounty Program Adapters & 6 Domain Presets:** Program-native Markdown structure, severity scales, payout multipliers, rejection traps, and custom triage gates across all 12 leading platforms and vendor VRPs.
- **Real FIRST.org CVSS v3.1 & CVSS v4.0 MacroVector Scorer + Threat Intel Metadata:** Spec-compliant CVSS v3.1 Appendix A integer `Roundup` plus the complete official FIRST.org CVSS v4.0 270-MacroVector + `EQ1`-`EQ6` distance-interpolation engine (`core/cvss40.mjs`, `CVSS-B/BT/BE/BTE`, live numeric score + severity badge + inline vector error feedback), Bugcrowd VRT (`P1`-`P5`), MSRC, and Intigriti mappings, plus first-class `CWE`, `CVE`, `CISA KEV`, and `EPSS` fields.
- **Hardened Secret/PII Scanner & Burn-In Canvas Redactor:** Linear-time `O(n)` ReDoS-free scrubbing for JWTs, Bearer/Basic/MCP headers, modern LLM/cloud/CI tokens (`OpenAI`, `Anthropic`, `HuggingFace`, `Groq`, `xAI`, `Perplexity`, `GitHub`, `GitLab`, `AWS`, `Stripe`, `Slack`, `npm`, `PyPI`, `Vault`, `Age`), DB connection URIs, cookies, PEM/PGP/OpenSSH/PuTTY private keys, and Luhn-verified payment cards - plus CLI `--strict-redact` / unredacted-secret stderr warnings and permanent pixel-level `[REDACTED]` screenshot masking.
- **Dual Manual + Agentic Architecture:** One pure zero-dependency `core/` ESM engine (9 subpaths, 67 exports) drives the Offline Web Studio, Unix CLI (`bounty-studio`, 15 subcommands), Native STDIO MCP Server (`bounty-studio-mcp`, 14 tools with `annotations` & `outputSchema`, 3 resources, MCP `2025-11-25` / `2025-06-18`), and strict JSON Schemas.

### Architecture

```mermaid
flowchart LR
  IN["Upstream SARIF 2.1.0 & Drafts<br/>BORESIGHT · METAMORPH · IRONFORGE<br/>SHEARWALL · Semgrep · CodeQL"]
  CORE["core/ (Zero-Dep ESM · 9 Subpaths · 67 Exports)<br/>cvss31 · cvss40(EQ1-EQ6) · programs(12) · presets(6)<br/>linter · validate · manifest(SHA-256) · renderers · sarif"]
  WEB["Offline Web Studio<br/>dist/bounty-report-studio.html"]
  CLI["Unix CLI (15 Subcommands)<br/>cli/bounty-studio.mjs"]
  MCP["Native STDIO MCP 2025-11-25<br/>mcp/server.mjs (14 Tools · 3 Resources)"]
  OUT["Outputs<br/>12-Program MD · OASIS SARIF 2.1.0 · SHA-256 Manifest<br/>LLM Prompt · Zero-JS HTML · Dark/Light A4 PDF"]

  IN --> CORE
  CORE --> WEB
  CORE --> CLI
  CORE --> MCP
  WEB --> OUT
  CLI --> OUT
  MCP --> OUT
```

---

## OASIS SARIF 2.1.0 & SHA-256 Evidence Manifests

Convert raw static/dynamic analysis, Boresight empirical drafts, or autonomous zero-day findings straight into disclosure-ready, redacted drafts, then seal and verify your submission bundle with a deterministic cryptographic digest:

```bash
# 1. Import SARIF 2.1.0 from BORESIGHT, METAMORPH, IRONFORGE, SHEARWALL, Semgrep, or CodeQL
node cli/bounty-studio.mjs import-sarif findings.sarif --program hackerone -o draft.json
node cli/bounty-studio.mjs import-sarif findings.sarif --all -o all-drafts.json

# 2. Import native BORESIGHT draft JSON (xonoxitron.bounty-report-studio.draft.v1)
node cli/bounty-studio.mjs import-boresight boresight-draft.json --program hackerone -o draft.json

# 3. Export validated, auto-redacted finding JSON back to OASIS SARIF 2.1.0
node cli/bounty-studio.mjs render draft.json --format sarif --program hackerone -o disclosure.sarif

# 4. Generate & deterministically verify a SHA-256 evidence manifest (including PoC attachments)
node cli/bounty-studio.mjs manifest draft.json --attach poc.py --root . -o evidence.manifest.json
node cli/bounty-studio.mjs manifest draft.json --verify evidence.manifest.json --attach poc.py --root .
```

Also built directly into the **Offline Web Studio** (`Import SARIF` with multi-finding switcher bar, `.SARIF`, `SHA-256`, `Verify SHA-256`, and `Load JSON` auto-detecting Boresight drafts), **Native MCP Server** (`import_sarif`, `import_boresight_draft`, `render_sarif`, `create_evidence_manifest`, `verify_evidence_manifest`), and **ESM API** (`bounty-report-studio/core/sarif`, `bounty-report-studio/core/manifest`).

---

## 1-Click Copy LLM Prompt

Turn raw Burp traces, crash dumps, or exploit notes into a submission-ready vulnerability dossier inside **any AI chat or coding agent** - without ever leaking live credentials:

1. Click **`Copy Prompt`** in the Web Studio (or run `bounty-studio render --format prompt`).
2. **Auto-Redaction runs by default:** live tokens, JWTs, LLM/cloud/MCP keys, DB passwords, cookies, and private keys are scrubbed before the prompt hits your clipboard.
3. Paste into **ChatGPT, Claude, Cursor, Codex, Antigravity, or Gemini** and drop your raw evidence into the `<<< PASTE YOUR RAW ... >>>` intake slot.
4. Receive a program-aligned styled dossier - or pass `--prompt-mode json` so the LLM outputs strict schema JSON ready to import back via Studio **`Load JSON`** or CLI `render --format pdf`.

```bash
# Default Markdown prompt: auto-redacted, program-aware & paste-ready for any LLM
node cli/bounty-studio.mjs init --preset ai_agentic --program google_ai_vrp \
  | node cli/bounty-studio.mjs render --format prompt -o prompt.md

# JSON round-trip prompt: LLM returns schema-valid JSON -> Studio Load JSON or CLI PDF
node cli/bounty-studio.mjs init --preset web_api --program hackerone \
  | node cli/bounty-studio.mjs render --format prompt --prompt-mode json -o prompt-json.md
```

Also exposed as MCP tool `render_llm_prompt` and ESM export `renderLlmPrompt`. See [Guide 2 in `docs/HOW_TO_GUIDES.md`](./docs/HOW_TO_GUIDES.md#guide-2-1-click-copy-prompt-with-any-ai-agent).

---

## Quickstart

### 1. Offline Browser Studio (Zero Install)

Double-click [`dist/bounty-report-studio.html`](./dist/bounty-report-studio.html) directly via `file://`, or launch the hardened local loopback server:

```bash
git clone https://github.com/xonoxitron/bounty-report-studio.git
cd bounty-report-studio
npm run serve
# -> http://127.0.0.1:4180/
```

See [`docs/WEB_STUDIO_GUIDE.md`](./docs/WEB_STUDIO_GUIDE.md) for 1-click **Copy Prompt**, **Import/Export SARIF**, **SHA-256 manifests**, themes, burn-in redaction, keyboard shortcuts, and `profile.json` branding.

### 2. Unix CLI (Node.js >= 18, Zero `npm install`)

```bash
# List all 12 supported bug bounty platforms
node cli/bounty-studio.mjs programs

# Create a structured finding JSON & reusable researcher branding profile
node cli/bounty-studio.mjs init --preset ai_agentic --program google_ai_vrp -o finding.json
node cli/bounty-studio.mjs profile-init -o profiles/me.local.json

# Calculate official FIRST.org CVSS v3.1 OR CVSS v4.0 MacroVector numeric score & mappings
node cli/bounty-studio.mjs cvss "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N"
node cli/bounty-studio.mjs cvss "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"

# Import native BORESIGHT draft JSON (or pipe directly into lint/render)
node cli/bounty-studio.mjs import-boresight boresight-draft.json --program hackerone -o draft.json

# Scrub secrets & run schema + program-specific strict triage gate
node cli/bounty-studio.mjs redact finding.json --json-report -o finding.clean.json
node cli/bounty-studio.mjs lint finding.clean.json --program google_ai_vrp --strict

# Render Markdown (supports STDIN piping), SARIF 2.1.0, LLM prompt, zero-JS HTML, or A4 PDF
cat finding.clean.json | node cli/bounty-studio.mjs render --program hackerone --format md --redact --strict-redact -o submission.md
node cli/bounty-studio.mjs render finding.clean.json --format sarif -o submission.sarif
node cli/bounty-studio.mjs render finding.clean.json --format prompt --program google_ai_vrp -o prompt.md
node cli/bounty-studio.mjs render finding.clean.json --format html --theme dark --profile profiles/me.local.json -o dossier.html
node cli/bounty-studio.mjs render finding.clean.json --format pdf --theme light --profile profiles/me.local.json -o dossier.pdf
```

> **PDF Export Note:** CLI `--format pdf` invokes a local Chrome/Chromium binary (override via `CHROME_PATH`), whereas the Offline Browser Studio uses native Print-to-PDF (`Export PDF`). See [`docs/CLI_REFERENCE.md`](./docs/CLI_REFERENCE.md) for all 15 subcommands, flags, exit codes, and CI gates.

### 3. Native MCP Server (14 Tools, 3 Resources, MCP `2025-11-25`)

Connect **Claude Code, Cursor, Antigravity, Codex, or Windsurf** directly over STDIO with zero external packages (negotiates MCP `2025-11-25`, `2025-06-18`, `2025-03-26`, and `2024-11-05`, exposing tool `annotations`, `outputSchema`, and `structuredContent`):

```json
{
  "mcpServers": {
    "bounty-report-studio": {
      "command": "node",
      "args": ["/absolute/path/to/bounty-report-studio/mcp/server.mjs"]
    }
  }
}
```

- **14 MCP Tools:** `list_programs`, `get_report_template`, `calculate_cvss31`, `calculate_cvss40`, `redact_secrets`, `lint_report`, `render_markdown`, `render_html_dossier`, `render_llm_prompt`, `import_sarif`, `import_boresight_draft`, `render_sarif`, `create_evidence_manifest`, `verify_evidence_manifest`
- **3 MCP Resources:** `bounty://schema/report`, `bounty://schema/profile`, `bounty://playbook`
- **AI Agent Index & Skill:** [`llms.txt`](./llms.txt) · [`agent-skills/SKILL.md`](./agent-skills/SKILL.md) · [`docs/AGENTIC_WORKFLOWS.md`](./docs/AGENTIC_WORKFLOWS.md)

### 4. Programmatic Node.js API (ESM)

Import any of the 9 zero-dependency ES modules directly (works both inside a cloned repo via Node ESM self-reference and as an installed package):

```js
import { calculateCVSS31 } from 'bounty-report-studio/core/cvss31';
import { calculateCVSS40 } from 'bounty-report-studio/core/cvss40';
import { createReportFromPreset } from 'bounty-report-studio/core/presets';
import { lintReport, redactReport } from 'bounty-report-studio/core/linter';
import { buildEvidenceManifest, verifyEvidenceManifest } from 'bounty-report-studio/core/manifest';
import { renderLlmPrompt, renderMarkdown } from 'bounty-report-studio/core/renderers';
import { importBoresightDraft, importSarifToReports, renderSarif } from 'bounty-report-studio/core/sarif';

const { score, tier } = calculateCVSS31('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N'); // 7.7 HIGH
const v4 = calculateCVSS40('CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'); // 7.7 HIGH (MV 110200)
const { report } = redactReport(createReportFromPreset('web_api', 'hackerone'));
const manifest = buildEvidenceManifest(report);
const verified = verifyEvidenceManifest(manifest, report); // { valid: true, ... }
const sarif = renderSarif(report); // OASIS SARIF 2.1.0 object
const imported = importSarifToReports(sarif); // Round-trip validated finding drafts
const md = lintReport(report).strictPassed ? renderMarkdown(report) : '';
const prompt = renderLlmPrompt(report);
```

See [`docs/API_REFERENCE.md`](./docs/API_REFERENCE.md) for all 9 exported subpaths and 67 exports (`core/cvss31`, `core/cvss40`, `core/programs`, `core/presets`, `core/linter`, `core/validate`, `core/manifest`, `core/renderers`, `core/sarif`).

---

## How-To Guides

Step-by-step cookbooks live in [`docs/HOW_TO_GUIDES.md`](./docs/HOW_TO_GUIDES.md):

| Guide | Workflow | Surface |
| :--- | :--- | :--- |
| [Guide 1](./docs/HOW_TO_GUIDES.md#guide-1-zero-to-submission-in-5-minutes-offline-web-studio) | **Zero-to-Submission in 5 Minutes** - Preset, CVSS paste, burn-in screenshot redaction, gate & PDF/MD export | Offline Web Studio |
| [Guide 2](./docs/HOW_TO_GUIDES.md#guide-2-1-click-copy-prompt-with-any-ai-agent) | **1-Click `Copy Prompt` with Any AI Agent** - Paste-anywhere workflow + `--prompt-mode json` Studio/PDF round-trip | Web Studio + CLI |
| [Guide 3](./docs/HOW_TO_GUIDES.md#guide-3-customizing-your-researcher-or-security-team-brand) | **Customizing Your Researcher or Team Brand** - Palettes, fonts, avatar & gitignored `profiles/me.local.json` | Web + CLI + MCP |
| [Guide 4](./docs/HOW_TO_GUIDES.md#guide-4-autonomous-bug-bounty-pipeline-via-native-mcp-server) | **Autonomous Bug Bounty Pipeline via Native MCP** - Host configs + end-to-end agent tool chain | Native MCP Server |
| [Guide 5](./docs/HOW_TO_GUIDES.md#guide-5-cicd-security-team-disclosure-gate) | **CI/CD Security-Team Disclosure Gate** - Automated leak blocking, strict triage exit codes & GitHub Actions | CLI + CI/CD |

---

## Supported Bug Bounty Programs (12)

Full severity scales, payout multipliers, rejection traps, and custom lint triggers are documented in [`docs/PROGRAMS_MATRIX.md`](./docs/PROGRAMS_MATRIX.md) (missing your target platform? [Propose a new program adapter](./.github/ISSUE_TEMPLATE/program_adapter.yml)):

- **Managed Platforms:** `hackerone` · `bugcrowd` · `intigriti` · `yeswehack`
- **AI / Agentic VRPs:** `google_ai_vrp` · `openai_bounty` · `anthropic_vrp`
- **Flagship Vendor VRPs:** `google_vrp` · `msrc` · `apple_bounty`
- **Web3 & Coordinated Disclosure:** `immunefi` · `zdi_ghsa`

---

## Standalone Markdown Templates

Prefer editing straight in Neovim, Obsidian, or Git? Pre-compiled starters live in [`templates/`](./templates/):

- [`templates/01-web-api-cloud.md`](./templates/01-web-api-cloud.md) · [`templates/02-ai-agentic-vrp.md`](./templates/02-ai-agentic-vrp.md) · [`templates/03-binary-re-hardware.md`](./templates/03-binary-re-hardware.md)
- [`templates/04-crypto-zkp-web3.md`](./templates/04-crypto-zkp-web3.md) · [`templates/05-mobile-app.md`](./templates/05-mobile-app.md)

Pair them with the distilled triage & payout field guide in [`docs/PLAYBOOK.md`](./docs/PLAYBOOK.md).

---

## Documentation

| Guide | Covers |
| :--- | :--- |
| [`llms.txt`](./llms.txt) | Machine-readable AI-agent index (API exports, CLI/MCP contracts, OASIS SARIF 2.1.0 interop) |
| [`docs/HOW_TO_GUIDES.md`](./docs/HOW_TO_GUIDES.md) | 5 step-by-step end-to-end workflows (Web Studio, Copy Prompt, Branding, MCP pipeline, CI/CD gate) |
| [`docs/WEB_STUDIO_GUIDE.md`](./docs/WEB_STUDIO_GUIDE.md) | Offline Browser Studio workbench, SARIF import/export, SHA-256 manifests, `Copy Prompt`, burn-in redaction & branding |
| [`docs/CLI_REFERENCE.md`](./docs/CLI_REFERENCE.md) | All 15 `bounty-studio` subcommands, flags, `import-sarif`, `import-boresight`, `manifest`, `--strict-redact`, exit codes, piping & `serve` |
| [`docs/API_REFERENCE.md`](./docs/API_REFERENCE.md) | All 9 zero-dependency Node.js ESM subpaths (67 exports), `core/cvss40`, `importBoresightDraft`, signatures & runnable snippets |
| [`docs/AGENTIC_WORKFLOWS.md`](./docs/AGENTIC_WORKFLOWS.md) | Native STDIO MCP `2025-11-25` server (14 tools with annotations & outputSchema, 3 resources), host configs & schema pipelines |
| [`docs/PROGRAMS_MATRIX.md`](./docs/PROGRAMS_MATRIX.md) | All 12 program adapters: severity scales, payout multipliers, rejection traps & `extraLint` triggers |
| [`docs/SECURITY_REDACTION.md`](./docs/SECURITY_REDACTION.md) | Offline SHA-256 CSP architecture, XSS/ReDoS hardening, complete secret/PII rulebook & human-review boundaries |
| [`docs/PLAYBOOK.md`](./docs/PLAYBOOK.md) | 15-second triage rule, impact-first title formula, payout multipliers & post-submission diplomacy |

---

## Security & Privacy

- **Zero Telemetry & Zero Network Calls:** `dist/bounty-report-studio.html` enforces `default-src 'none'; connect-src 'none'` with a build-time SHA-256 `script-src` hash, zero external CDNs, and local canvas rasterization that strips EXIF/GPS metadata from screenshots.
- **Gitignored Local Profiles:** Save personal researcher profiles to `profiles/*.local.json` (ignored automatically by `.gitignore`) so custom avatars, handles, and local drafts never enter version control.
- **Policy & Redaction Spec:** See [`SECURITY.md`](./SECURITY.md) for the security policy & private disclosure instructions, and [`docs/SECURITY_REDACTION.md`](./docs/SECURITY_REDACTION.md) for the complete CSP and credential-scrubbing specification.

---

## Development

```bash
npm run build   # Deterministically rebuilds dist/bounty-report-studio.html & templates/*.md from core/
npm test        # Runs CVSS v3.1/v4.0, SARIF 2.1.0, SHA-256 manifest, secret/ReDoS, CLI, MCP, CSP & link tests
```

---

## Community & Contributing

Contributions that add bug bounty platform adapters, refine triage/redaction rules, or strengthen agentic tooling are welcome:

- **Guidelines & Standards:** [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md) · [`SECURITY.md`](./SECURITY.md) · [`CHANGELOG.md`](./CHANGELOG.md)
- **GitHub Templates:** [Request a Program Adapter](./.github/ISSUE_TEMPLATE/program_adapter.yml) · [Report a Bug](./.github/ISSUE_TEMPLATE/bug_report.yml) · [Pull Request Checklist](./.github/PULL_REQUEST_TEMPLATE.md)

---

## License & Author

Created by **Matteo Pisani (`@xonoxitron`)** · [matteopisani.com](https://matteopisani.com)  
Released under the [MIT License](./LICENSE). Embedded display typeface `DotGothic16` is licensed under [SIL OFL 1.1](./OFL-DotGothic16.txt).
