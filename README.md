# Bounty Report Studio

**Zero-dependency, offline-first, customizable Bug Bounty & Vulnerability Disclosure Report Workbench** for **both manual security researchers and autonomous AI agents**.

Built in the minimalist **ELF64 / Visor-Prism** visual language, Bounty Report Studio transforms raw findings into executive-grade, triage-ready vulnerability dossiers across **all 12 major bug bounty platforms and flagship VRPs**, enforcing secret redaction, exact FIRST.org CVSS v3.1 math, and program-specific quality gates.

[![Version](https://img.shields.io/badge/version-1.1.1-c260ff?style=flat-square)](./VERSION)
[![License: MIT](https://img.shields.io/badge/license-MIT-44f292?style=flat-square)](./LICENSE)
[![Dependencies: 0](https://img.shields.io/badge/runtime%20dependencies-0-48d8fc?style=flat-square)](./package.json)
[![Node >= 18](https://img.shields.io/badge/node-%3E%3D18-fcbc4e?style=flat-square)](./package.json)
[![Offline First](https://img.shields.io/badge/privacy-100%25%20offline%20%7C%20zero%20telemetry-44f292?style=flat-square)](#security--privacy)

---

### Obsidian Dark Studio (Split Workbench)
![Bounty Report Studio - Obsidian Dark Workbench](./assets/studio-dark.png)

### Boardroom Light Mode (Print-Ready A4 Dossier)
![Bounty Report Studio - Boardroom Light Web/API Dossier (HackerOne)](./assets/dossier-light.png)

---

## Why Bounty Report Studio?

Finding a critical vulnerability is half the battle; **how you package and prove it dictates whether it gets triaged in 10 minutes at top bracket or downgraded to Medium/Informative.**

- **Single-File Offline Web Studio** (`dist/bounty-report-studio.html`, ~215 KB): Double-click via `file://` or serve locally. Enforces strict build-time SHA-256 `script-src` and `connect-src 'none'` CSP so undisclosed findings never leave your machine.
- **12 Top Bug Bounty Program Adapters:** Tailor Markdown structure, severity mapping, and automated lint rules for **HackerOne, Bugcrowd (VRT), Intigriti, YesWeHack, Google VRP, Google AI VRP, OpenAI Safety & Security Bug Bounty, Anthropic VRP, Microsoft MSRC, Apple Security Bounty, Immunefi, and ZDI / GitHub Security Advisory**.
- **6 Clean Domain Presets:** Web/API/Cloud, AI/Agentic VRP, Binary/RE/Hardware, Cryptography/ZKP/Web3, Mobile (iOS/Android), and Blank Skeleton.
- **Official FIRST.org CVSS v3.1 Engine:** Spec-compliant Appendix A integer `Roundup`, instant vector paste parser, per-metric factual justification table, Bugcrowd VRT (`P1`-`P5`), MSRC, and Intigriti mappings, plus optional CVSS v4.0 reference pill.
- **Live Secret-Leak Scanner & Burn-In Screenshot Redactor:** Flags unredacted JWTs, Bearer tokens, cloud/API keys, private keys, and session cookies in real time - with **1-click Auto-Redact** for text and an interactive **Obsidian Mask Canvas** that permanently burns `[REDACTED]` boxes into image pixels before export.
- **100% Customizable Branding (`Brand` Tab & `profile.json`):** Configure your researcher/team identity, upload a custom avatar/logo (or choose 3 geometric SVG marks), switch between **5 curated palettes + custom hex accent**, switch heading typography (`DotGothic16 Pixel`, `Technical Monospace`, or `Editorial Sans`), customize classification banners, and export `profile.json` to reuse across Web, CLI, and MCP.
- **Dual-Mode Architecture (Manual + Agentic):** One pure zero-dependency `core/` engine powers the **Offline Browser Studio**, **Unix CLI (`bounty-studio`)**, **Native STDIO MCP Server (`bounty-studio-mcp`)**, and **Strict JSON Schemas** for autonomous AI security agents.

---

## Architecture

```mermaid
flowchart LR
  CORE["core/ (Zero-Dep ES Modules)<br/>cvss31 · programs(12) · presets(6)<br/>linter · validate · renderers"]
  WEB["Offline Web Studio<br/>dist/bounty-report-studio.html"]
  CLI["Unix CLI<br/>cli/bounty-studio.mjs"]
  MCP["Native STDIO MCP Server<br/>mcp/server.mjs (7 Tools, 3 Resources)"]
  OUT["Outputs<br/>12-Program MD · Zero-JS HTML<br/>Dark/Light A4 PDF · JSON"]

  CORE --> WEB
  CORE --> CLI
  CORE --> MCP
  WEB --> OUT
  CLI --> OUT
  MCP --> OUT
```

---

## Quickstart

### 1. Manual Mode (Zero Install, 100% Offline)

Open [`dist/bounty-report-studio.html`](./dist/bounty-report-studio.html) directly in any modern browser, or launch the local no-cache server:

```bash
git clone https://github.com/xonoxitron/bounty-report-studio.git
cd bounty-report-studio
npm run serve
# -> http://127.0.0.1:4180/
```

See [`docs/WEB_STUDIO_GUIDE.md`](./docs/WEB_STUDIO_GUIDE.md) for themes, burn-in screenshot redaction, keyboard navigation, and `profile.json` branding.

### 2. CLI Mode (Manual Scripting & CI Pipelines)

Zero `npm install` required (pure Node.js >= 18):

```bash
# List all 12 supported bug bounty platforms
node cli/bounty-studio.mjs programs

# Create a structured finding JSON from a domain preset
node cli/bounty-studio.mjs init --preset ai_agentic --program google_ai_vrp -o finding.json

# Generate your reusable researcher branding & theme profile
node cli/bounty-studio.mjs profile-init -o profiles/me.local.json

# Calculate official FIRST.org CVSS v3.1 score & VRT/MSRC/Intigriti mappings
node cli/bounty-studio.mjs cvss "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N"

# Deterministically scrub any live tokens/secrets from a finding
node cli/bounty-studio.mjs redact finding.json --json-report -o finding.clean.json

# Run schema validation + secret scanner + program-specific triage gate
node cli/bounty-studio.mjs lint finding.clean.json --program google_ai_vrp --strict

# Render platform-native Markdown (supports STDIN -> STDOUT piping)
cat finding.clean.json | node cli/bounty-studio.mjs render --program hackerone --format md -o submission.md

# Render standalone zero-JS HTML dossier or full-bleed A4 PDF (Dark or Light)
node cli/bounty-studio.mjs render finding.clean.json --format html --theme dark --profile profiles/me.local.json -o dossier.html
node cli/bounty-studio.mjs render finding.clean.json --format pdf --theme light --profile profiles/me.local.json -o dossier.pdf
```

> **PDF Export Note:** CLI `--format pdf` invokes a local Chrome/Chromium binary (override via `CHROME_PATH`), whereas the Offline Browser Studio uses native browser Print-to-PDF (`Export PDF`). See [`docs/CLI_REFERENCE.md`](./docs/CLI_REFERENCE.md) for all 12 subcommands, flags, exit codes, and CI gates.

### 3. Agentic Mode (Native MCP Server & Agent Skill)

Add Bounty Report Studio directly to **Claude Code, Cursor, Antigravity, Codex, or Windsurf** via STDIO MCP (zero external packages):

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

- **7 MCP Tools:** `list_programs`, `get_report_template`, `calculate_cvss31`, `redact_secrets`, `lint_report`, `render_markdown`, `render_html_dossier`
- **3 MCP Resources:** `bounty://schema/report`, `bounty://schema/profile`, `bounty://playbook`
- **Drop-In Agent Skill:** See [`agent-skills/SKILL.md`](./agent-skills/SKILL.md) and [`docs/AGENTIC_WORKFLOWS.md`](./docs/AGENTIC_WORKFLOWS.md).

### 4. Programmatic Node.js API (ESM)

Import any of the 6 zero-dependency ES modules directly (works both inside a cloned repo via Node ESM self-reference and as an installed package):

```js
import { calculateCVSS31 } from 'bounty-report-studio/core/cvss31';
import { createReportFromPreset } from 'bounty-report-studio/core/presets';
import { lintReport, redactReport } from 'bounty-report-studio/core/linter';
import { renderMarkdown } from 'bounty-report-studio/core/renderers';

const { score, tier } = calculateCVSS31('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N'); // 7.7 HIGH
const { report } = redactReport(createReportFromPreset('web_api', 'hackerone'));
const md = lintReport(report).strictPassed ? renderMarkdown(report) : '';
```

See [`docs/API_REFERENCE.md`](./docs/API_REFERENCE.md) for all 6 exported subpaths (`core/cvss31`, `core/programs`, `core/presets`, `core/linter`, `core/validate`, `core/renderers`).

---

## Documentation

| Guide | Covers |
| :--- | :--- |
| [`docs/WEB_STUDIO_GUIDE.md`](./docs/WEB_STUDIO_GUIDE.md) | Offline Browser Studio workflows, burn-in screenshot redaction, keyboard navigation, and `profile.json` branding/themes |
| [`docs/CLI_REFERENCE.md`](./docs/CLI_REFERENCE.md) | All 12 `bounty-studio` subcommands, flags, exit codes, STDIN/STDOUT piping, PDF export, local `serve`, and CI gates |
| [`docs/API_REFERENCE.md`](./docs/API_REFERENCE.md) | All 6 zero-dependency Node.js ESM subpaths, signatures, return shapes, and runnable examples |
| [`docs/AGENTIC_WORKFLOWS.md`](./docs/AGENTIC_WORKFLOWS.md) | Native STDIO MCP server (7 tools, 3 resources), host configs, JSON-RPC contract, and LLM schema pipelines |
| [`docs/PROGRAMS_MATRIX.md`](./docs/PROGRAMS_MATRIX.md) | All 12 program adapters: severity scales, payout multipliers, rejection traps, and `extraLint` triggers |
| [`docs/SECURITY_REDACTION.md`](./docs/SECURITY_REDACTION.md) | Offline CSP architecture, XSS/ReDoS hardening, complete auto-redaction rulebook, and human-review boundaries |
| [`docs/PLAYBOOK.md`](./docs/PLAYBOOK.md) | 15-second triage rule, impact-first title formula, payout multipliers, and post-submission diplomacy |

**Project Governance & Releases:** [`CHANGELOG.md`](./CHANGELOG.md) · [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`SECURITY.md`](./SECURITY.md) · [`agent-skills/SKILL.md`](./agent-skills/SKILL.md)

---

## Supported Bug Bounty Programs (12)

See [`docs/PROGRAMS_MATRIX.md`](./docs/PROGRAMS_MATRIX.md) for the complete comparison of severity scales, payout multipliers, and program-specific lint rules:

- **Managed Platforms:** `hackerone` · `bugcrowd` · `intigriti` · `yeswehack`
- **AI / Agentic VRPs:** `google_ai_vrp` · `openai_bounty` · `anthropic_vrp`
- **Flagship Vendor VRPs:** `google_vrp` · `msrc` · `apple_bounty`
- **Web3 & Coordinated Disclosure:** `immunefi` · `zdi_ghsa`

---

## Standalone Markdown Templates

Prefer editing straight in Neovim, Obsidian, or Git? Pre-compiled Markdown templates live in [`templates/`](./templates/):

- [`templates/01-web-api-cloud.md`](./templates/01-web-api-cloud.md)
- [`templates/02-ai-agentic-vrp.md`](./templates/02-ai-agentic-vrp.md)
- [`templates/03-binary-re-hardware.md`](./templates/03-binary-re-hardware.md)
- [`templates/04-crypto-zkp-web3.md`](./templates/04-crypto-zkp-web3.md)
- [`templates/05-mobile-app.md`](./templates/05-mobile-app.md)

Also check [`docs/PLAYBOOK.md`](./docs/PLAYBOOK.md) for the distilled triage & payout-maximization field guide.

---

## Security & Privacy

- **Zero Telemetry & Zero Network Calls:** The Web Studio enforces `default-src 'none'; connect-src 'none'`. All fonts, icons, CVSS math, redaction, and exports run locally in memory.
- **Private Profiles Gitignored:** Save personal branding configs as `profiles/*.local.json` (excluded automatically by `.gitignore`) so custom avatars, PGP details, and local drafts never leak into version control.
- **Threat Model & Redaction Spec:** See [`SECURITY.md`](./SECURITY.md) for the security policy and threat-model summary, and [`docs/SECURITY_REDACTION.md`](./docs/SECURITY_REDACTION.md) for the full CSP breakdown and credential-scrubbing rulebook.

---

## Development & Verification

```bash
npm run build   # Rebuilds dist/bounty-report-studio.html & templates/*.md from core/
npm test        # Runs CVSS v3.1, 12-program, linter, CLI, MCP & doc-link tests
```

---

## License & Author

Created by **Matteo Pisani (`@xonoxitron`)** · [matteopisani.com](https://matteopisani.com)  
Released under the [MIT License](./LICENSE). Embedded display typeface `DotGothic16` is licensed under [SIL OFL 1.1](./OFL-DotGothic16.txt).
