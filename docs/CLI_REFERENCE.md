# CLI Reference (`bounty-studio`)

Complete command, flag, exit-code, piping, SARIF & Boresight draft interop, SHA-256 manifest, PDF-export, and local-server reference for the **Bounty Report Studio v1.4.0** CLI ([`cli/bounty-studio.mjs`](../cli/bounty-studio.mjs)).

- **Runtime:** Node.js `>= 18.0.0`, zero external runtime dependencies.
- **Binaries:** `bounty-studio` (CLI) and `bounty-studio-mcp` (STDIO MCP server) declared in [`package.json`](../package.json).

## Contents

- [Invocation](#invocation)
- [Argument Parsing and Global Flags](#argument-parsing-and-global-flags)
- [Exit Codes](#exit-codes)
- [STDIN, STDOUT, and STDERR Contract](#stdin-stdout-and-stderr-contract)
- [Command Summary](#command-summary)
- [Subcommands](#subcommands)
  - [`init`](#init)
  - [`profile-init`](#profile-init)
  - [`cvss`](#cvss)
  - [`import-sarif`](#import-sarif)
  - [`import-boresight`](#import-boresight)
  - [`manifest`](#manifest)
  - [`redact`](#redact)
  - [`lint`](#lint)
  - [`render`](#render)
  - [`programs`](#programs)
  - [`presets`](#presets)
  - [`schema`](#schema)
  - [`serve`](#serve)
  - [`mcp`](#mcp)
  - [`version`](#version)
- [CI/CD GitHub Actions Quality Gate](#cicd-github-actions-quality-gate)
- [Related Documentation](#related-documentation)

---

## Invocation

Run directly from a cloned repository without `npm install`:

```bash
node cli/bounty-studio.mjs <command> [options]
```

If installed globally or linked (`npm link`), invoke the `bounty-studio` binary directly:

```bash
bounty-studio <command> [options]
```

Convenience `npm` scripts defined in [`package.json`](../package.json):

| Script | Equivalent Command |
| :--- | :--- |
| `npm run serve` | `node cli/bounty-studio.mjs serve` |
| `npm run mcp` | `node mcp/server.mjs` |

> All examples below use `node cli/bounty-studio.mjs` so they run directly from a repository checkout; replace with `bounty-studio` when installed on `PATH`.

---

## Argument Parsing and Global Flags

The parser in [`cli/bounty-studio.mjs`](../cli/bounty-studio.mjs) enforces strict POSIX-like option parsing:

| Syntax | Supported Flags | Behavior |
| :--- | :--- | :--- |
| Boolean flags | `--json`, `--strict`, `--redact`, `--no-redact`, `--strict-redact`, `--raw-slot`, `--json-report`, `--all`, `--help` (`-h`), `--version` (`-v`) | Bare `--flag` sets `true`. Explicit `--flag=true` or `--flag=false` is supported. Passing both `--redact` and `--no-redact` exits with code `2`. Any other value after `=` exits with code `2`. Boolean flags never consume a following positional argument. |
| Value flags | `--preset`, `--program`, `--profile`, `--format`, `--prompt-mode`, `--theme`, `--port`, `--out` (`-o`), `--index`, `--verify`, `--attach`, `--root` | Accepts `--flag <value>` or `--flag=<value>`. In space-separated form (`--flag <value>` or `-o <path>`), the value must be non-empty and must not start with `-`. In `=` form (`--flag=<value>`), the value must be non-empty. `-o` accepts space-separated syntax only. |
| End-of-options | `--` | Stops flag parsing; every subsequent token is treated as a positional argument (useful for filenames starting with `-`, such as `lint --strict -- -finding.json`). |
| STDIN token | `-` | Treated as a positional argument (not a flag) indicating `STDIN` on `redact`, `lint`, and `render`. |
| Unknown flags | Any unrecognized `--*` or `-*` | Immediately exits with code `2`. |

### Global Precedence

1. **Version (`-v`, `--version`, `version`)** is evaluated first and prints `1.4.0` to `STDOUT` with exit code `0`, even when combined with another subcommand (for example `node cli/bounty-studio.mjs init --version`).
2. **Help (`-h`, `--help`, `help`, or no arguments)** is evaluated second and prints CLI usage to `STDOUT` with exit code `0`.
3. **Unknown subcommands** exit with code `2`.

Flags may be placed before or after the subcommand and positional file argument (except tokens after `--`, which are always positional).

---

## Exit Codes

| Code | Meaning | Exact Trigger Conditions |
| :--- | :--- | :--- |
| `0` | Success | Command completed cleanly. For `lint`: schema valid, zero secret blockers (`passed === true`), and zero warnings when `--strict` is set (`strictPassed === true`). For `serve`: graceful `SIGINT`/`SIGTERM` shutdown. For `mcp`: child server exited `0`. |
| `1` | Gate, validation, or runtime failure | `lint` schema/blocker/strict-warning failure; `render` schema validation failure or Chrome headless PDF failure; `cvss` invalid CVSS v3.1 vector string; `redact --json-report` non-object JSON; invalid `--profile` JSON; unreadable file or malformed JSON; `serve` missing `dist/bounty-report-studio.html` or bind error (`EADDRINUSE`); `mcp` spawn failure, signal termination, or non-zero child exit (child exit code is forwarded when available). |
| `2` | CLI usage or prerequisite error | Unknown command or flag; missing value for `-o`/value flag; invalid `--bool=<val>` (not `true`/`false`); unknown `--preset`, `--program`, `--format`, `--prompt-mode`, `--theme`, or `schema` target; invalid `--port` (outside integer `0..65535`); missing vector on `cvss`; no file and interactive TTY `STDIN` on `redact`/`lint`/`render`; `render --format pdf` missing `-o` or missing local Chrome/Chromium binary. |

---

## STDIN, STDOUT, and STDERR Contract

- **Input (`[file|-]`):** `redact`, `lint`, and `render` accept a file path, `-`, or no file argument when data is piped on `STDIN`.
- **Interactive TTY Guard:** If no file path is given (or `-` is passed) and `process.stdin.isTTY` is true, the CLI exits immediately with code `2` rather than hanging.
- **Clean `STDOUT`:** Generated JSON, Markdown, LLM prompts, HTML, schemas, and `--json` lint output are written cleanly to `STDOUT` whenever `-o` / `--out` is omitted.
- **Diagnostic `STDERR`:** Status lines (`Wrote <path> (<bytes> bytes)`, `Redacted <N> sensitive pattern(s)...`, `Auto-redacted <N> secret(s) prior to render.`, `Auto-redacted <N> secret(s) prior to prompt render.`) and error messages always write to `STDERR` so pipelines stay machine-parseable.
- **Auto-mkdir on `-o` / `--out`:** Parent directories for the output path are created automatically (`fs.mkdirSync(..., { recursive: true })`).

```bash
# Full Unix pipeline: generate -> scrub -> render Markdown
node cli/bounty-studio.mjs init --preset web_api --program hackerone \
  | node cli/bounty-studio.mjs redact --json-report - \
  | node cli/bounty-studio.mjs render --format md --program bugcrowd -
```

---

## Command Summary

| Command | Purpose | Key Flags |
| :--- | :--- | :--- |
| [`init`](#init) | Generate a finding JSON from a domain preset | `--preset`, `--program`, `--profile`, `-o` |
| [`profile-init`](#profile-init) | Generate a default researcher branding profile JSON | `-o` |
| [`cvss`](#cvss) | Compute official FIRST.org CVSS v3.1 OR CVSS v4.0 MacroVector score & mappings | *(positional vector)* |
| [`import-sarif`](#import-sarif) | Convert OASIS SARIF 2.1.0 into validated, redacted finding draft(s) | `--program`, `--profile`, `--index`, `--all`, `--redact`, `--no-redact`, `-o` |
| [`import-boresight`](#import-boresight) | Import native BORESIGHT draft JSON (`xonoxitron.bounty-report-studio.draft.v1`; alias `import-draft`) | `--program`, `--profile`, `--redact`, `--no-redact`, `--json`, `-o` |
| [`manifest`](#manifest) | Generate or verify a deterministic SHA-256 cryptographic evidence manifest | `--verify`, `--attach`, `--root`, `--profile`, `--redact`, `-o` |
| [`redact`](#redact) | Scrub credentials & PII from plain text or finding JSON | `--json-report`, `-o` |
| [`lint`](#lint) | Validate schema + run secret, tone, and program triage gate (auto-detects Boresight drafts) | `--program`, `--strict`, `--json` |
| [`render`](#render) | Compile finding JSON (or Boresight draft) to Markdown, HTML, A4 PDF, JSON, SARIF 2.1.0, or LLM prompt | `--format`, `--program`, `--theme`, `--prompt-mode`, `--raw-slot`, `--profile`, `--redact`, `--no-redact`, `--strict-redact`, `-o` |
| [`programs`](#programs) | List all 12 supported bug bounty platform adapters | `--json` |
| [`presets`](#presets) | List all 6 domain presets | `--json` |
| [`schema`](#schema) | Print strict JSON Schema (`report` or `profile`) | *(positional `report\|profile`)* |
| [`serve`](#serve) | Launch hardened loopback-only Web Studio server | `--port` |
| [`mcp`](#mcp) | Start native STDIO MCP `2025-11-25` server | *(none)* |
| [`version`](#version) | Print version (`1.4.0`) | `-v`, `--version` |

---

## Subcommands

### `init`

Generate a structured finding JSON document seeded from one of the 6 domain presets.

```text
bounty-studio init [--preset <id>] [--program <id>] [--profile <file.json>] [-o <file.json>]
```

| Flag | Default | Allowed Values / Notes |
| :--- | :--- | :--- |
| `--preset <id>` | `web_api` | `web_api`, `ai_agentic`, `re_binary`, `crypto_zkp`, `mobile_app`, `blank` |
| `--program <id>` | Preset's `defaultProgram` | Any of the 12 IDs from `bounty-studio programs` |
| `--profile <file>` | Built-in `DEFAULT_PROFILE` | Validated against [`schema/profile.schema.json`](../schema/profile.schema.json); `reportPrefix` (sanitized to `[A-Za-z0-9_-]`, fallback `BRS`) replaces the `BRS-` prefix in `reportId` |
| `-o, --out <file>` | `STDOUT` | Output file path (parent directories auto-created) |

The generated JSON sets `dateUtc` to today's UTC date (`YYYY-MM-DD`), initializes `evidence: []`, sets all 4 `attest` flags to `true`, and initializes `gateChecks` with 16 booleans (first 12 `true`, last 4 `false`).

```bash
node cli/bounty-studio.mjs init --preset ai_agentic --program google_ai_vrp -o finding.json
```

---

### `profile-init`

Generate a neutral researcher branding profile JSON matching [`schema/profile.schema.json`](../schema/profile.schema.json).

```text
bounty-studio profile-init [-o <profile.json>]
```

| Flag | Default | Notes |
| :--- | :--- | :--- |
| `-o, --out <file>` | `STDOUT` | Save personal profiles as `profiles/<handle>.local.json` (excluded by `.gitignore`) |

```bash
node cli/bounty-studio.mjs profile-init -o profiles/researcher.local.json
```

See [`WEB_STUDIO_GUIDE.md`](./WEB_STUDIO_GUIDE.md) for all 5 palettes, 3 built-in SVG avatars, 3 heading fonts, and custom `#RRGGBB` accent options.

---

### `cvss`

Calculate official FIRST.org CVSS v3.1 base score (with Appendix A integer `Roundup`), exploitability/impact subscores, and cross-platform ratings (Bugcrowd VRT, Microsoft MSRC, Intigriti).

```text
bounty-studio cvss <CVSS:3.1/... | CVSS:4.0/...>
```

- Supports both FIRST.org **CVSS v3.1** (prefix optional, valid Temporal/Environmental suffixes accepted) AND official FIRST.org **CVSS v4.0 MacroVector** (`CVSS:4.0/...`, full `EQ1`-`EQ6` interpolation across Base, Threat, Environmental, and Supplemental metrics).
- Writes pretty-printed JSON to `STDOUT` (including `score`, `scoreNum`, `tier`, `nomenclature`, `macroVector`, and `eq` for CVSS v4.0).
- Missing vector argument exits `2`; invalid vector string exits `1`.

```bash
node cli/bounty-studio.mjs cvss "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N"
node cli/bounty-studio.mjs cvss "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
```

Example output:

```json
{
  "metrics": { "AV": "N", "AC": "L", "PR": "L", "UI": "N", "S": "C", "C": "H", "I": "N", "A": "N" },
  "score": "7.7",
  "scoreNum": 7.7,
  "tier": "HIGH",
  "cssClass": "d-sev-high",
  "vrt": "P2 (High)",
  "msrc": "Important",
  "intigriti": "High",
  "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N",
  "impact": "3.99",
  "exploitability": "3.11"
}
```

---

### `import-sarif`

Import an OASIS SARIF 2.1.0 document (from `BORESIGHT`, `METAMORPH`, `IRONFORGE`, `SHEARWALL`, Semgrep, CodeQL, Trivy, or Nuclei) via file path or STDIN (`-`) into schema-validated, auto-redacted finding draft(s).

```text
bounty-studio import-sarif [file|-] [--program <id>] [--profile <file.json>] [--index <n>|--all] [--redact|--no-redact] [-o <out.json>]
```

- By default outputs finding `--index 0` as a standalone finding JSON ready for `lint` / `render`; pass `--all` to emit the full `{ reports, skipped, summary }` JSON bundle.
- Auto-redacts secrets by default (`--no-redact` or `--redact=false` disables).

---

### `import-boresight`

Import a native BORESIGHT export JSON (`xonoxitron.bounty-report-studio.draft.v1`, emitted by `boresight export bounty-report-studio`) via file path or STDIN (`-`) into a schema-validated, auto-redacted Bounty Report Studio finding object. Also available under the alias `import-draft`, and auto-detected directly by `lint`, `render`, and `manifest`.

```text
bounty-studio import-boresight [file|-] [--program <id>] [--profile <file.json>] [--redact|--no-redact] [--json] [-o <out.json>]
```

- Infers `programId` from the draft's target program name when `--program` is omitted (defaults to `hackerone`).
- Auto-redacts secrets by default (`--no-redact` or `--redact=false` disables); pass `--json` to emit the full `{ report, sourceEngine, schema, redactedSecrets, priorArtCount, empiricalPayoutUsd, empiricalCvss }` wrapper.

---

### `manifest`

Generate or deterministically verify a FIPS 180-4 SHA-256 cryptographic evidence manifest (`bounty-report-studio.manifest/v1`) covering canonical report JSON, PoC blocks, visual exhibits, and optional external PoC attachment files.

```text
bounty-studio manifest [file|-] [--verify <manifest.json>] [--attach <file>] [--root <dir>] [--profile <file.json>] [--redact] [-o <manifest.json>]
```

- Pass `--root <dir>` with `--attach <file>` to enforce strict path-traversal containment (exits `2` if `--attach` escapes `--root`).
- Pass `--verify <manifest.json>` to verify integrity (prints `{ valid, mismatches, computedBundleDigest }` and exits `0` on match or `1` on mismatch).

---

### `redact`

Deterministically scrub live JWTs, `Authorization` / `Proxy-Authorization` headers, API keys, cloud credentials, cookies (`Cookie:`, `Set-Cookie:`, `curl -b`), URL query/fragment/form tokens, and complete or truncated PEM/PGP/OpenSSH private keys in linear `O(n)` time.

```text
bounty-studio redact [file|-] [--json-report] [-o <output>]
```

| Flag | Default | Notes |
| :--- | :--- | :--- |
| `--json-report` | `false` | Parse input as a finding JSON object (exits `1` if not a JSON object) and scrub all report text fields, `cvssNotes`, `steps`, `pocs[].label/code`, `evidence[].caption`, and `timeline[].date/event` while preserving JSON structure. Accepts `--json-report=true\|false`. |
| `-o, --out <file>` | `STDOUT` | Destination path for scrubbed text or JSON |

Redaction is strictly idempotent (running `redact` twice yields `0` replacements on the second pass). Replacement counts are logged to `STDERR`. See [`SECURITY_REDACTION.md`](./SECURITY_REDACTION.md) for the complete pattern table.

```bash
# Scrub raw HTTP capture via STDIN -> STDOUT
printf 'Authorization: Bearer liveTokenExample1234567890\n' \
  | node cli/bounty-studio.mjs redact -

# Scrub a structured finding JSON in place to a clean copy
node cli/bounty-studio.mjs redact finding.json --json-report -o finding.clean.json
```

---

### `lint`

Validate finding JSON against [`schema/report.schema.json`](../schema/report.schema.json) rules and run the unified secret-leak scanner, tone/hype detector, structural checks, CVSS `S:C` rationale check, and program-specific triage rules.

```text
bounty-studio lint [file|-] [--program <id>] [--strict] [--json]
```

| Flag | Default | Notes |
| :--- | :--- | :--- |
| `--program <id>` | `report.programId` (fallback `hackerone`) | Override target program adapter for program-specific `extraLint` checks. Unknown IDs exit `2`. |
| `--strict` | `false` | Fail with exit code `1` if **any** advisory (`warn`) is present in addition to schema errors and secret blockers. Accepts `--strict=true\|false`. |
| `--json` | `false` | Emit machine-readable JSON `{ schema, program, programName, passed, strictPassed, errCount, warnCount, checkedCount, totalGateItems, readiness, findings }` to `STDOUT`. Accepts `--json=true\|false`. |

Exit-code gate rule:
- Default mode: fails (`1`) when `!schema.valid || !passed` (schema invalid or `errCount > 0`).
- `--strict` mode: fails (`1`) when `!schema.valid || !passed || !strictPassed` (any schema error, secret blocker, or warning).

```bash
# Human-readable strict triage check
node cli/bounty-studio.mjs lint --strict agent-skills/prompt-templates/example-finding.json

# JSON output with explicit program override and -- end-of-options
node cli/bounty-studio.mjs lint --program google_ai_vrp --strict=true --json -- finding.json
```

---

### `render`

Compile a finding JSON into platform-native Markdown, a zero-JS standalone HTML dossier, an A4 PDF, an enriched JSON bundle, or a paste-ready, auto-redacted LLM vulnerability disclosure prompt.

```text
bounty-studio render [file|-] [--format md|html|pdf|json|prompt] [--program <id>] [--theme dark|light] [--prompt-mode markdown|json] [--raw-slot=false] [--profile <file.json>] [--redact|--redact=false] [-o <out>]
```

| Flag | Default | Allowed Values / Notes |
| :--- | :--- | :--- |
| `--format <fmt>` | `md` | `md` (alias `markdown`), `html`, `pdf`, `json`, `sarif`, `prompt`. Unknown values exit `2`. |
| `--program <id>` | `report.programId` | Overrides `report.programId` across **all** formats (`md`, `html`, `pdf`, `json`, and `prompt`), updating program badges, severity mappings, metadata rows, payout multipliers, rejection traps, and collapsible code behavior. Unknown IDs exit `2`. |
| `--theme <mode>` | `dark` | `dark` (Obsidian Dark) or `light` (Boardroom Light). Applies to `html` and `pdf`. Unknown values exit `2`. |
| `--prompt-mode <mode>` | `markdown` | `markdown` or `json` (case-insensitive). Applies to `--format prompt`: `markdown` embeds the complete styled Markdown report template; `json` embeds the normalized JSON template conforming to `schema/report.schema.json`. Unknown values exit `2`. |
| `--raw-slot` | `true` | Boolean (`--raw-slot=true\|false`). Applies to `--format prompt`: includes the `## RAW FINDING NOTES & EVIDENCE TO TRANSFORM` paste-slot marker by default; pass `--raw-slot=false` to omit it. Non-boolean values exit `2`. |
| `--profile <file>` | `DEFAULT_PROFILE` | Researcher branding JSON (validated & normalized before render; invalid profile exits `1`). |
| `--redact` | `false` (`true` for `--format prompt`) | Boolean (`--redact=true\|false`). For `md`, `html`, `pdf`, and `json`, opt-in: runs `redactReport()` **before** schema validation and logs `Auto-redacted <N> secret(s) prior to render.` to `STDERR` if `> 0`. For `--format prompt`, **enabled by default** (`flags.redact !== false`) so live credentials are scrubbed automatically before pasting into external LLMs (logs `Auto-redacted <N> secret(s) prior to prompt render.` to `STDERR` if `> 0`); pass `--redact=false` to disable explicitly. |
| `-o, --out <file>` | `STDOUT` | Output file path. **Required** when `--format pdf` (omitting exits `2`). |

**Processing Pipeline:**
1. Validates `--program`, `--format`, `--prompt-mode`, and `--theme` (invalid values exit `2`).
2. Reads and parses finding JSON from `[file|-]`.
3. For non-`prompt` formats, if `--redact` is enabled, scrubs secrets before validation and export.
4. Validates finding JSON with `validateReport()` - invalid reports print schema errors to `STDERR` and exit `1`.
5. Loads and validates `--profile` (if provided; invalid profiles exit `1`).
6. Applies `--program` override to `effectiveReport` and renders the requested format:
   - `prompt`: Paste-ready LLM / agent disclosure prompt (`renderLlmPrompt()`), auto-redacting secrets by default unless `--redact=false`, honoring `--prompt-mode markdown|json` and `--raw-slot=true|false`.
   - `md` / `markdown`: Platform-native Markdown (`renderMarkdown()`).
   - `html`: Zero-JS offline HTML dossier (`renderStandaloneHtml()`) with embedded `DotGothic16` WOFF2 font (from `studio/dotgothic16.woff2.b64` when present) and strict offline CSP.
   - `json`: Enriched bundle `{ report, cvss, lint, program }` (where `program` is the adapter's display name).
   - `pdf`: Headless Chrome/Chromium A4 PDF print of the rendered standalone HTML (see below).

```bash
# Platform Markdown via STDIN -> STDOUT
cat agent-skills/prompt-templates/example-finding.json \
  | node cli/bounty-studio.mjs render --program hackerone --format md -

# Paste-ready, auto-redacted LLM prompt + styled Markdown report template
node cli/bounty-studio.mjs render agent-skills/prompt-templates/example-finding.json \
  --format prompt --program google_ai_vrp -o prompt.md

# Pipe a preset straight into a strict JSON-mode LLM prompt without the raw paste slot
node cli/bounty-studio.mjs init --preset web_api \
  | node cli/bounty-studio.mjs render --format prompt --prompt-mode json --raw-slot=false -

# Standalone zero-JS Light HTML dossier with auto-redaction and custom program
node cli/bounty-studio.mjs render agent-skills/prompt-templates/example-finding.json \
  --redact --format html --theme light --program msrc -o dossier.html

# Enriched JSON bundle (report + CVSS + lint + program name)
node cli/bounty-studio.mjs render agent-skills/prompt-templates/example-finding.json \
  --format json -o bundle.json
```

#### Headless PDF Export (`--format pdf`)

CLI PDF rendering requires a local **Google Chrome** or **Chromium** binary and an explicit `-o <output.pdf>` path. *(Note: the offline Browser Studio in `dist/bounty-report-studio.html` exports A4 PDFs directly via native browser Print-to-PDF with no headless Chrome requirement.)*

- **Chrome/Chromium discovery order:**
  1. `CHROME_PATH` environment variable (if set)
  2. `google-chrome`
  3. `google-chrome-stable`
  4. `chromium`
  5. `chromium-browser`
  6. `/usr/bin/google-chrome`
  7. `/usr/bin/chromium`
  8. `/Applications/Google Chrome.app/Contents/MacOS/Google Chrome`

  Each candidate is verified with `<bin> --version` (`status === 0`). If none is found, the CLI exits with code `2` and instructs you to render `--format html` and print from a browser or set `CHROME_PATH`.
- **Private temporary directory & permissions:**
  - Creates a dedicated temporary directory via `fs.mkdtempSync(path.join(os.tmpdir(), 'brs-'))` (POSIX `0700` owner-only permissions) so intermediate report HTML is never exposed in a shared world-readable path.
  - Writes `report.html` inside that directory with `mode: 0o600` (owner read/write only) and passes it to Chrome as a properly encoded `file://` URL via `pathToFileURL()`.
  - Deletes the entire temporary directory unconditionally in a `finally` block (`fs.rmSync(tmpDir, { recursive: true, force: true })`).
- **Chrome flags & sandbox handling:**
  - Invokes Chrome with `--headless=new`, `--disable-gpu`, `--disable-dev-shm-usage`, `--no-pdf-header-footer`, `--print-to-pdf=<absPdf>`, and a `60000 ms` (60s) execution timeout.
  - Automatically appends `--no-sandbox` **only** when `BRS_CHROME_NO_SANDBOX=1`, `CI=true`, running as `root` (`uid === 0`), or inside Docker (`/.dockerenv` exists).
  - Non-zero Chrome exit, timeout, or missing output PDF exits with code `1`.

```bash
CHROME_PATH=/usr/bin/chromium \
  node cli/bounty-studio.mjs render finding.json --redact --format pdf --theme dark -o dossier.pdf
```

---

### `programs`

List all 12 supported bug bounty platforms and VRP adapters.

```text
bounty-studio programs [--json]
```

| Flag | Default | Notes |
| :--- | :--- | :--- |
| `--json` | `false` | Emit JSON array of `{ id, name, category, severityScale, payoutMultipliers, rejectionTraps }`. Default outputs `id \| category \| name` rows. |

```bash
node cli/bounty-studio.mjs programs
node cli/bounty-studio.mjs programs --json
```

See [`PROGRAMS_MATRIX.md`](./PROGRAMS_MATRIX.md) for the full adapter matrix and `extraLint` rules.

---

### `presets`

List all 6 built-in domain presets.

```text
bounty-studio presets [--json]
```

| Flag | Default | Notes |
| :--- | :--- | :--- |
| `--json` | `false` | Emit JSON array of `{ id, label, defaultProgram, vector }`. Default outputs `id \| vector \| defaultProgram \| label` rows. |

```bash
node cli/bounty-studio.mjs presets
node cli/bounty-studio.mjs presets --json
```

---

### `schema`

Print the strict JSON Schema (Draft 2020-12) for structured findings or researcher profiles to `STDOUT`.

```text
bounty-studio schema [report|profile]
```

- Default target: `report` ([`schema/report.schema.json`](../schema/report.schema.json)).
- `profile` prints [`schema/profile.schema.json`](../schema/profile.schema.json).
- Matching is case-insensitive (`report`, `profile`). Any other value exits with code `2`.

```bash
node cli/bounty-studio.mjs schema report
node cli/bounty-studio.mjs schema profile
```

---

### `serve`

Launch a hardened, zero-telemetry loopback HTTP server serving [`dist/bounty-report-studio.html`](../dist/bounty-report-studio.html).

```text
bounty-studio serve [--port <0-65535>]
```

| Flag | Default | Notes |
| :--- | :--- | :--- |
| `--port <n>` | `4180` | Must be an integer in `0..65535` (otherwise exits `2`). Pass `--port 0` to bind an OS-assigned ephemeral port on `127.0.0.1` and print the resolved URL to `STDOUT`. |

If `dist/bounty-report-studio.html` does not exist, `serve` exits with code `1` (run `npm run build` first).

#### Security Hardening

- **Loopback-only bind:** Listens strictly on `127.0.0.1` (never `0.0.0.0`).
- **DNS-rebinding (`Host`) validation:** Any request carrying a `Host` header that does not match `/^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/i` is rejected with `403 Forbidden` (`Forbidden Host`).
- **HTTP method allowlist:** Only `GET` and `HEAD` are permitted; all other methods (`POST`, `PUT`, `DELETE`, `PATCH`, `OPTIONS`, etc.) return `405 Method Not Allowed` with `Allow: GET, HEAD`.
- **Hardened security headers** applied to every handled route:

| Header | Value |
| :--- | :--- |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `Content-Security-Policy` | `frame-ancestors 'none'` |
| `Referrer-Policy` | `no-referrer` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Cache-Control` | `no-store, no-cache, must-revalidate` |

- **Routes** (matched on pathname before `?`):

| Path | Status | Content-Type / Response |
| :--- | :--- | :--- |
| `/`, `/index.html`, `/bounty-report-studio.html` | `200 OK` | `text/html; charset=utf-8` (fresh read of `dist/bounty-report-studio.html`; `500` if unreadable) |
| `/health` | `200 OK` | `application/json; charset=utf-8` (`{"status":"ok","version":"1.4.0"}`) |
| `/favicon.ico` | `204 No Content` | Empty body |
| Any other path | `404 Not Found` | `text/plain; charset=utf-8` (`Not Found`) |

- **Graceful shutdown:** Handles `SIGINT` and `SIGTERM` by closing the server cleanly (with a `1500 ms` unref'd fallback timer) and exiting `0`.

```bash
# Default port 4180
node cli/bounty-studio.mjs serve

# Ephemeral port for automated tests or parallel sessions
node cli/bounty-studio.mjs serve --port 0
```

---

### `mcp`

Start the native zero-dependency JSON-RPC 2.0 STDIO MCP server ([`mcp/server.mjs`](../mcp/server.mjs)) using `process.execPath` with inherited `stdio`.

```text
bounty-studio mcp
```

- Forwards `SIGINT` and `SIGTERM` to the child process and mirrors its exit status (`0` on clean exit, child exit code or `1` on signal/spawn error).
- See [`AGENTIC_WORKFLOWS.md`](./AGENTIC_WORKFLOWS.md) for host configs (Claude Code, Claude Desktop, Cursor, Codex, Antigravity, Windsurf), all 8 tools, 3 resources, and framing/error contracts.

---

### `version`

Print the installed CLI version (`1.4.0`) to `STDOUT` and exit `0`.

```bash
node cli/bounty-studio.mjs version
node cli/bounty-studio.mjs -v
node cli/bounty-studio.mjs --version
```

---

## CI/CD GitHub Actions Quality Gate

Gate vulnerability disclosure drafts in a private repository so unredacted tokens, hype wording, schema drift, or missing program-specific triage evidence fail CI before export or submission:

```yaml
name: Bounty Report Triage Gate

on:
  push:
    paths: ['reports/*.json']
  pull_request:
    paths: ['reports/*.json']

permissions:
  contents: read

jobs:
  lint-and-render:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: 22

      - name: Strict schema, secret-leak & program triage gate
        run: |
          shopt -s nullglob
          for f in reports/*.json; do
            echo "::group::Linting $f"
            node cli/bounty-studio.mjs lint --strict "$f"
            echo "::endgroup::"
          done

      - name: Render sanitized Markdown & HTML review artifacts
        run: |
          mkdir -p out
          shopt -s nullglob
          for f in reports/*.json; do
            base="$(basename "$f" .json)"
            node cli/bounty-studio.mjs render "$f" --redact --format md -o "out/${base}.md"
            node cli/bounty-studio.mjs render "$f" --redact --format html --theme light -o "out/${base}.html"
          done
```

> Use `--strict` to fail on both blockers (`err`) and advisories (`warn`, exit code `1`). Remove `--strict` if you only want CI to block on schema errors and live secret leaks.

---

## Related Documentation

- [`API_REFERENCE.md`](./API_REFERENCE.md) - Programmatic Node.js ESM API for all 6 `core/*` modules
- [`AGENTIC_WORKFLOWS.md`](./AGENTIC_WORKFLOWS.md) - Native MCP server setup, tools, resources, and agent pipelines
- [`WEB_STUDIO_GUIDE.md`](./WEB_STUDIO_GUIDE.md) - Offline browser workbench, burn-in screenshot redaction, and `profile.json` branding
- [`SECURITY_REDACTION.md`](./SECURITY_REDACTION.md) - Security architecture, CSP hardening, and complete credential-redaction rulebook
- [`PROGRAMS_MATRIX.md`](./PROGRAMS_MATRIX.md) - 12 bug bounty platform adapters, severity mappings, and `extraLint` rules
- [`PLAYBOOK.md`](./PLAYBOOK.md) - Triage and payout-maximization reporting guide
- [`README.md`](../README.md) - Project overview and quickstart
