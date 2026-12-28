# Changelog

All notable changes to **Bounty Report Studio** follow [Semantic Versioning](https://semver.org/).

## [1.3.0] - 2026-12-28

### Added - OASIS SARIF 2.1.0 Bi-Directional Interop, SHA-256 Evidence Manifests & 9-Pillar Suite Alignment
- **Native OASIS SARIF 2.1.0 Engine (`core/sarif.mjs`, exported as `bounty-report-studio/core/sarif`):** Zero-dependency bi-directional SARIF 2.1.0 importer (`parseSarif`, `importSarifToReports`) and exporter (`renderSarif`, `renderSarifJson`) seamlessly ingesting findings from `🎯 BORESIGHT`, `💀 METAMORPH`, `🔥 IRONFORGE`, `🧱 SHEARWALL`, Semgrep, CodeQL, Trivy, and Nuclei into schema-validated, auto-redacted, CVSS-scored disclosure drafts (preserving CWE, CVE, CISA KEV, EPSS, CVSS v3.1/v4.0, `codeFlows`, and `fixes`), and exporting deterministic SARIF 2.1.0 with SHA-256 `partialFingerprints`.
- **Deterministic Cryptographic Evidence Manifests (`core/manifest.mjs`, exported as `bounty-report-studio/core/manifest`):** Pure-JS zero-dependency FIPS 180-4 `sha256Hex`, `canonicalJson`, `buildEvidenceManifest`, and `verifyEvidenceManifest` (`bounty-report-studio.manifest/v1`) running identically across Node CLI, MCP Server, and Offline Web Studio to digest canonical reports, PoC blocks, visual exhibits, and external PoC file attachments.
- **CVSS v4.0 Validation & Threat Intelligence Metadata (`core/cvss31.mjs`, `core/validate.mjs`, `core/renderers.mjs`, `schema/report.schema.json`):** Added linear-time FIRST.org CVSS v4.0 vector parser/validator (`CVSS40_BASE_DEF`, `parseVector40`, `validateCvss40`) plus first-class `cve`, `kev` (CISA KEV badge), `epss` (0-1 probability), and `sarifSource` provenance fields across Schema, HTML Dossier, Markdown, and Web Studio.
- **Expanded Zero-ReDoS Secret & PII Redaction (`core/linter.mjs`):** Added linear-time `O(n)` detection and idempotent scrubbing for modern LLM/AI/MCP/cloud/CI tokens (`sk-svcacct-`, `sk-admin-`, `hf_`, `pplx-`, `gsk_`, `xai-`, `npm_`, `pypi-AgEI`, `dop_v1_`, `dapi`, `lin_api_`, `dp.pt.`, `SG.`, `sbp_`, `hvs.`, `AGE-SECRET-KEY-1`), MCP/LLM headers (`x-mcp-token`, `x-mcp-api-key`, `x-goog-api-key`, `x-openai-api-key`, `x-anthropic-api-key`, `x-session-token`, `x-csrf-token`, `private-token`, `ocp-apim-subscription-key`), database/broker connection URI passwords (`postgres://`, `mysql://`, `mongodb://`, `redis://`, `amqps://`), PuTTY private keys, Azure SAS `sig=`, and Luhn-verified payment card numbers (`<REDACTED_CARD>`).
- **CLI & MCP Expansion + Adversarial Hardening (`cli/bounty-studio.mjs`, `mcp/server.mjs`):**
  - Added CLI `import-sarif`, `manifest` (with `--verify`, `--attach`, and `--root` path-traversal enforcement), `render --format sarif`, `cvss` support for `CVSS:4.0/...`, `32 MiB` read caps, and NUL-byte path rejection.
  - Expanded MCP STDIO server to **12 tools** (added `import_sarif`, `render_sarif`, `create_evidence_manifest`, `verify_evidence_manifest`), added MCP `2025-06-18` negotiation, max JSON nesting depth (`32`), NUL-byte (`\u0000`) rejection, and path-traversal guards on `resources/read`.
- **Offline Web Studio Upgrades (`studio/build.mjs`, `dist/bounty-report-studio.html`):** Added 1-click **`Import SARIF`**, **`.SARIF`** export, **`SHA-256`** manifest export, and live `CVE` / `EPSS` / `CISA KEV` inputs while preserving strict build-time SHA-256 `script-src` CSP and `connect-src 'none'`.
- **AI-Agent Indexing & 9-Pillar Suite Harmonization (`llms.txt`, `README.md`, `agent-skills/SKILL.md`, `.github/workflows/ci.yml`):** Created root `llms.txt`, synced `agent-skills/SKILL.md` to `v1.3.0`, integrated the canonical 9-pillar `xonoxitron` cybersecurity suite table (Pillar 0D `🛡️`), pinned all GitHub Actions to verified Node-24 40-char commit SHAs with `persist-credentials: false`, and updated `assets/logo-dark.svg` & `assets/logo-light.svg`.

## [1.2.1] - 2026-12-14

### Changed - Universal Branding & Clean Default Placeholders
- **Universal Vulnerability-Disclosure Branding (`core/presets.mjs`, `README.md`, `docs/*.md`, `dist/bounty-report-studio.html`):** Replaced cryptic `ELF64` branding across default dossier metadata (`DEFAULT_PROFILE.dossierTag` -> `'VULNERABILITY DISCLOSURE DOSSIER'`), live documentation, and rebuilt assets with clear, universal vulnerability-disclosure / `STUDIO` terminology.
- **Universal Fictional Researcher Placeholder (`core/presets.mjs`, `templates/*.md`, `docs/*.md`, `dist/bounty-report-studio.html`):** Replaced the previous default sample researcher name in `DEFAULT_PROFILE.name` with the universal fictional placeholder `'Jane Doe'` (matching `@researcher` and `researcher.example.com`), and regenerated `dist/bounty-report-studio.html` and all 5 `templates/*.md` starters.
- **Refreshed Brand Logos, Social Preview & Live Screenshots (`assets/`):** Updated `logo-dark.svg` / `logo-light.svg` to `v1.2.1 // STUDIO`, re-rendered the `1280x640` `social-preview.png` OpenGraph card, and recaptured all 4 showcase screenshots (`studio-dark.png`, `dossier-light.png`, `redaction-modal.png`, `cvss-brand-panel.png`) against the v1.2.1 Offline Web Studio.

## [1.2.0] - 2026-12-14

### Added - Paste-Anywhere LLM Disclosure Prompt (`Copy Prompt`)
- **Program-Aware LLM Prompt Engine (`core/renderers.mjs`):** Added the 40th core ESM export `renderLlmPrompt(rawReport, rawProfile, programIdOverride, options)` compiling the active finding/template, target program severity scale, payout multipliers, rejection traps, 12 strict triage rules, 16-point `GATE_ITEMS` checklist, researcher branding table, and styled reference template into a paste-anywhere prompt for ChatGPT, Claude, Cursor, Codex, Antigravity, Gemini, or custom AI agents. Supports `mode: 'markdown' | 'json'`, default-on `redact: true` secret scrubbing, `includeRawSlot: true` raw-notes intake block, dynamic `fenceFor()` backtick protection, and null/malformed-input resilience.
- **1-Click `Copy Prompt` in Offline Web Studio (`studio/build.mjs`, `dist/bounty-report-studio.html`):** Added `Copy Prompt` (`#btnCopyPrompt`) alongside `Copy MD` in `.action-bar` with default-on secret auto-redaction, toast count feedback, clipboard fallback, and strict build-time SHA-256 `script-src` CSP.
- **CLI `--format prompt` Export (`cli/bounty-studio.mjs`):** Extended `bounty-studio render` with `--format prompt`, `--prompt-mode markdown|json`, `--raw-slot=false`, and automatic secret redaction by default (`--redact=false` to disable explicitly).
- **8th Native MCP Tool (`mcp/server.mjs`):** Added `render_llm_prompt` (`report`, optional `programId`, `profile`, `mode`, `autoRedact`, `includeRawSlot`) with full parameter validation and structured `{ isError: true }` errors.
- **Documentation & Automated Test Coverage (`README.md`, `docs/*.md`, `agent-skills/SKILL.md`, `tests/test.mjs`):** Synchronized all manuals, skill instructions, screenshots, and automated unit/CLI/MCP/CSP/link tests for v1.2.0.

### Added - Brand Identity, Visual Tour, How-To Cookbook & Community Scaffolding
- **Theme-Adaptive Brand Identity & Social Preview (`assets/`):** Added self-contained pure-vector logos (`logo-dark.svg`, `logo-light.svg`, `logo-mark.svg`) and a `1280x640` GitHub OpenGraph card (`social-preview.png`) in the ELF64 / Visor-Prism visual language.
- **Expanded Visual Tour Screenshots (`assets/`):** Added live Playwright showcase captures for the Burn-In Obsidian Mask Redaction Modal (`redaction-modal.png`) and the Live FIRST.org CVSS v3.1 Calculator & Cryptography/ZKP Prism theme (`cvss-brand-panel.png`).
- **Step-by-Step How-To Cookbook (`docs/HOW_TO_GUIDES.md`):** Added 5 end-to-end recipes covering Offline Web Studio submission, 1-click `Copy Prompt` + `--prompt-mode json` round-tripping, `profile.json` researcher/team branding, native MCP autonomous pipelines, and CI/CD disclosure gates.
- **GitHub Community Scaffolding (`.github/`, `CODE_OF_CONDUCT.md`):** Added structured GitHub Issue Forms (`.github/ISSUE_TEMPLATE/bug_report.yml`, `program_adapter.yml`, `config.yml`), `.github/PULL_REQUEST_TEMPLATE.md`, and `CODE_OF_CONDUCT.md`.
- **Flagship `README.md` & Media/Link Integrity Tests (`README.md`, `tests/test.mjs`):** Redesigned `README.md` with theme-adaptive `<picture>` hero branding, expanded visual tour showcase, `Copy LLM Prompt` spotlight, and 8-guide documentation hub; extended `tests/test.mjs` to verify all local `<img src>` / `<source srcset>` paths, `CODE_OF_CONDUCT.md`, `docs/HOW_TO_GUIDES.md`, and full 8-guide hub coverage.

## [1.1.1] - 2026-12-14

### Documentation & Quality Assurance
- **4 New Reference Manuals (`docs/`):** Added complete source-verified guides - `docs/CLI_REFERENCE.md` (all 12 CLI subcommands, flag grammar, exit codes, piping, PDF export, local `serve` hardening & CI quality gate), `docs/API_REFERENCE.md` (all 6 ESM subpaths & 39 exports with runnable Node.js examples), `docs/WEB_STUDIO_GUIDE.md` (offline Web Studio workbench, 5 palettes, burn-in screenshot redaction, branding & keyboard shortcuts), and `docs/SECURITY_REDACTION.md` (offline CSP comparison, XSS/Markdown hardening, `O(n)` ReDoS guarantees & full secret-redaction rulebook).
- **Upgraded Guides, Hub & Agent Skill:** Expanded and synchronized `docs/AGENTIC_WORKFLOWS.md`, `docs/PROGRAMS_MATRIX.md`, `agent-skills/SKILL.md`, `README.md` (central documentation hub), `CONTRIBUTING.md`, and `SECURITY.md` for 100% parity with the runtime codebase.
- **Automated Link & Hub Integrity Test (`tests/test.mjs`):** Added automated Markdown verification ensuring every relative link across all docs resolves within the repository and `README.md` links every `docs/*.md` manual.

## [1.1.0] - 2026-12-14

### Security & Reliability Hardening (4-Specialist Swarm Audit Pass)
- **Strict SHA-256 Script CSP (`studio/build.mjs`):** Replaced `script-src 'unsafe-inline'` in the Web Studio with a build-time `'sha256-...'` script hash plus `base-uri 'none'; form-action 'none'; object-src 'none'`; added `</script[\s/>]` build guard and callback replacement.
- **ReDoS Elimination & Unified Secret Engine (`core/linter.mjs`, `core/cvss31.mjs`):** Eliminated all three quadratic regexes (trailing-slash CVSS parser, PEM block matcher, and overlapping cookie regex); fixed unclosed `<REDACTED` cross-field blindspot, `<REDACTED>secret` lookahead bypass, inline `curl -H "Cookie: ..."` / `curl -b` redaction desync, quoted JSON/Python headers, short/unsigned JWTs, OAuth `#fragment` & form secrets, truncated PEM blocks, and cross-line `\s*` false positives; extended scanning to every report field.
- **`Object.prototype` Allowlist & CVSS Scope Validation (`core/cvss31.mjs`, `core/validate.mjs`, `core/programs.mjs`, `core/presets.mjs`, `core/renderers.mjs`):** Enforced explicit Scope (`U`/`C`) validation in `calculateCVSS31`, replaced all dictionary lookups with `Object.hasOwn()`, achieved 1:1 parity between `schema/*.json` and `validateReport()` / `validateProfile()`, and canonicalized `cvss` inside `normalizeReport()` to prevent corrupted-draft boot crashes and lowercase key desyncs.
- **Markdown Breakout Protection & Clean Tables (`core/renderers.mjs`, `core/programs.mjs`):** Added linear `fenceFor()` (no call-stack overflow), `escMdCode()` for backtick spans, backslash-before-pipe escaping, `\r` stripping, `b.lang` sanitization, `**Date (UTC):**` output, `H3` PoC headings, and removed duplicate program table rows.
- **Full JSON-RPC 2.0 & Multi-Header MCP Compliance (`mcp/server.mjs`):** Added JSON-RPC batch support, multi-header `Content-Type` + `Content-Length` parsing with strict `8 KB` header / `32 MiB` message caps, protocol version negotiation (`2024-11-05` / `2025-03-26`), proper `-32600` / `-32602` / `-32002` error codes, `programId` on `render_html_dossier`, and `EPIPE` guard.
- **CLI Hardening (`cli/bounty-studio.mjs`):** Fixed `--version` / `-v` precedence, `--` end-of-options, `--bool=false`, unknown-flag rejection, `--program` pass-through on HTML/PDF exports, async STDIN, private `0700`/`0600` PDF temp directory via `mkdtempSync` + `pathToFileURL` + timeout, clickjacking/Host/method hardening + graceful shutdown in `serve`, and signal forwarding in `mcp`.
- **Studio UX, Print/PDF & Mobile Perfection (`studio/build.mjs`, `core/renderers.mjs`):** Added dynamic `--topbar-h` via `ResizeObserver` (fixes desktop tab clipping & mobile viewport fit), fixed profile checkbox double-write, always rasterizes exhibits (stripping EXIF/GPS & fixing SVG/AVIF desync), hardened Redaction Modal (zero-box guard, Tab focus trap, clamped coordinates, backdrop close), fixed mobile 320px overflow & table widths, fixed long-code PDF pagination, and preserved clean focus restoration across keyboard controls.
- **Packaging & CI (`package.json`, `.github/workflows/ci.yml`):** Added `exports`, `prepublishOnly`, `assets/`/`CHANGELOG.md`/`SECURITY.md` to `files`, and least-privilege CI `permissions` + untracked-file drift checks.

## [1.0.2] - 2026-12-14

### Fixed & Hardened
- **Multi-Cookie Single-Line Scrubbing & PGP Key Detection (`core/linter.mjs`):** Fixed `Cookie:` / `Set-Cookie:` redaction to scrub ALL sensitive cookie pairs on the same header line in a single pass, added PGP & encrypted private key detection, extended scanning/redaction to `cvssNotes` and `evidence[].caption`, and hardened replacement closures against `$&` substitution quirks.
- **Strict CVSS v3.1 Suffix Validation (`core/cvss31.mjs`):** Rejects unknown/garbage metric keys while preserving valid CVSS v3.1 Temporal/Environmental suffixes and case-insensitive object metrics.
- **Empty-Collection Rendering Resilience (`core/renderers.mjs`):** Graceful fallbacks for empty `steps`, `pocs`, and `timeline` arrays in both Markdown and HTML dossiers (no empty table skeletons).
- **CLI Safety & `serve` Routes (`cli/bounty-studio.mjs`):** Added STDIN TTY guard so invoking `lint`/`render`/`redact` interactively without a file never hangs, added missing-value detection for `VALUE_FLAGS`, added `/health` endpoint & proper `404` handling in `serve`, and added `--disable-dev-shm-usage` for Docker/CI headless PDF generation.
- **Structured MCP Tool Errors (`mcp/server.mjs`):** Invalid tool parameters now return MCP `{ isError: true }` payloads so autonomous agents can self-correct without treating user input errors as fatal RPC failures.
- **Studio UX & Lighthouse 100/100/100 Accessibility (`studio/build.mjs`, `core/renderers.mjs`):** Added non-blocking export-time secret-leak warning toasts, automatic client-side scaling for oversized screenshots (`>1600px`), live `reportPrefix` synchronization for default report IDs, sequential `h1 -> h2` heading order, explicit `<label for>` / `aria-label` associations on all inputs and selects, and full ARIA tab/button state semantics.

## [1.0.1] - 2026-12-14

### Fixed & Hardened
- **XSS / Image URI Sanitization (`core/validate.mjs`, `core/renderers.mjs`):** Strictly allowlists base64 raster data URIs (`png/jpeg/webp/gif`) and trusted built-in SVG marks for both `evidence[].dataUrl` and `profile.avatarDataUrl`, blocking attribute injection, SVG script payloads, and external tracking pixels.
- **PDF Export From `Edit` Focus Mode (`studio/build.mjs`):** Fixed `@media print` so printing/exporting PDF while in `Edit` view mode renders the complete dossier instead of an empty page.
- **CLI Flag Parser (`cli/bounty-studio.mjs`):** Prevented boolean flags (`--redact`, `--strict`, `--json`, `--json-report`) from consuming a following positional file path, and added fail-fast validation for unknown `--preset` / `--program` flags and clean `HEAD` / `/favicon.ico` handling in `serve`.
- **Dual-Transport MCP Server (`mcp/server.mjs`):** Replaced line-only stdin parsing with a byte-buffered parser supporting both newline-delimited JSON-RPC and `Content-Length` LSP-style framed messages without trailing newlines.
- **Markdown Table & Fence Safety (`core/renderers.mjs`, `core/programs.mjs`):** Added pipe/newline escaping (`escMdCell`) for all Markdown table cells and dynamic backtick fence scaling (`fenceFor`) when PoC blocks contain triple backticks.
- **Expanded Secret Scanner (`core/linter.mjs`):** Added detection and deterministic idempotent scrubbing for `Authorization: Basic/Token`, `x-api-key` headers, `Set-Cookie`, Stripe `sk_live_`, GitLab `glpat-`, Anthropic `sk-ant-`, and URL query-string tokens across all fields including `asset` and `timeline`.
- **Studio UX Polish:** Grouped the 12-program dropdown into `<optgroup>` categories (zero truncation), balanced preset buttons, added `Escape` close & `touch-action: none` on the burn-in Redaction Canvas, and rejected non-v3.x prefixes in `parseVector31`.

## [1.0.0] - 2026-12-14

### Added
- **Single-File Offline Web Studio** (`dist/bounty-report-studio.html`) styled in the `01 · SHELL ZERO / ELF64` V4 aesthetic with embedded `DotGothic16` font, zero external dependencies, strict CSP (`connect-src 'none'`), and zero telemetry.
- **12 Bug Bounty Program Adapters:** HackerOne, Bugcrowd (VRT), Intigriti, YesWeHack, Google VRP, Google AI VRP, OpenAI Safety & Security Bug Bounty, Anthropic VRP, Microsoft MSRC, Apple Security Bounty, Immunefi, and ZDI / GitHub Security Advisory.
- **6 Clean Domain Presets:** Web/API/Cloud, AI/Agentic VRP, Binary/RE/Hardware, Cryptography/ZKP/Web3, Mobile (iOS/Android), and Blank Skeleton.
- **Official FIRST.org CVSS v3.1 Engine** (`core/cvss31.mjs`) with Appendix A integer `Roundup`, vector quick-parser, and cross-platform VRT / MSRC / Intigriti mappings.
- **Full User Brand & Theme Customizer:** Researcher identity, custom avatar/logo uploader (auto-resized to 128px WebP) + 3 built-in SVG marks, 5 palette presets + custom hex color picker, 3 heading typography modes (`DotGothic16`, `Monospace`, `Editorial Sans`), custom classification banners, and `profile.json` import/export shared across Web, CLI, and MCP.
- **Live Secret-Leak Scanner, Deterministic Scrubber & 16-Point Triage Gate** (`core/linter.mjs`).
- **Burn-In Exhibit Screenshot Redaction Canvas** inside the Web Studio.
- **4 Export Formats:** Full-bleed Obsidian Dark & Boardroom Light A4 PDF, 12-program Markdown, Standalone Zero-JS HTML Dossier, and JSON Drafts.
- **Dual-Mode Agentic Architecture:**
  - Zero-dependency CLI (`cli/bounty-studio.mjs`) with full Unix STDIN/STDOUT support.
  - Native JSON-RPC 2.0 STDIO MCP Server (`mcp/server.mjs`) exposing 7 tools & 3 resources.
  - Strict JSON Schemas (`schema/report.schema.json`, `schema/profile.schema.json`) and drop-in Agent Skill (`agent-skills/SKILL.md`).
