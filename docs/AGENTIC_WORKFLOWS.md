# Agentic Workflows (MCP Server, CLI Piping & Structured Outputs)

Bounty Report Studio (`v1.4.0`) is engineered from the ground up to operate **both manually (offline Web Studio) and autonomously inside AI security agent pipelines** using zero external runtime dependencies (Node.js `>= 18`).

- [1. Native MCP Server Setup](#1-native-mcp-server-setup)
- [2. MCP Tools Reference (14 Tools)](#2-mcp-tools-reference-14-tools)
- [3. MCP Resources Reference (3 Resources)](#3-mcp-resources-reference-3-resources)
- [4. MCP Protocol and Error Contract](#4-mcp-protocol-and-error-contract)
- [5. End-to-End CLI Pipeline (Agents and CI Gates)](#5-end-to-end-cli-pipeline-agents-and-ci-gates)
- [6. LLM Structured Output Integration and Provider Caveats](#6-llm-structured-output-integration-and-provider-caveats)

---

## 1. Native MCP Server Setup

The built-in STDIO MCP server lives at [`mcp/server.mjs`](../mcp/server.mjs) and requires **no `npm install`**. All processing runs 100% locally in memory with zero outbound network calls.

### Local Launch Modes

| Method | Command | Notes |
| :--- | :--- | :--- |
| **Direct Node (Recommended for MCP hosts)** | `node /abs/path/to/bounty-report-studio/mcp/server.mjs` | Works from any working directory; zero shell wrapper overhead. |
| **npm Script (from repo root)** | `npm run mcp` | Executes `node mcp/server.mjs` (defined in [`package.json`](../package.json)). |
| **CLI Subcommand** | `node /abs/path/to/bounty-report-studio/cli/bounty-studio.mjs mcp` | Spawns `mcp/server.mjs` with inherited STDIO and forwards `SIGINT`/`SIGTERM`. |

Replace `/abs/path/to/bounty-report-studio` below with the absolute path to your local clone.

### Host Setup Snippets

#### Claude Code

Register via the Claude Code CLI:

```bash
claude mcp add bounty-report-studio -- node /abs/path/to/bounty-report-studio/mcp/server.mjs
```

Or add to project `.mcp.json` (or `~/.claude.json`):

```json
{
  "mcpServers": {
    "bounty-report-studio": {
      "command": "node",
      "args": ["/abs/path/to/bounty-report-studio/mcp/server.mjs"]
    }
  }
}
```

#### Claude Desktop

Add to `claude_desktop_config.json` (macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`, Linux: `~/.config/Claude/claude_desktop_config.json`, Windows: `%APPDATA%\Claude\claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "bounty-report-studio": {
      "command": "node",
      "args": ["/abs/path/to/bounty-report-studio/mcp/server.mjs"]
    }
  }
}
```

#### Cursor

Add to `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global):

```json
{
  "mcpServers": {
    "bounty-report-studio": {
      "command": "node",
      "args": ["/abs/path/to/bounty-report-studio/mcp/server.mjs"]
    }
  }
}
```

#### Codex (OpenAI Codex CLI)

Register via CLI:

```bash
codex mcp add bounty-report-studio -- node /abs/path/to/bounty-report-studio/mcp/server.mjs
```

Or add to `~/.codex/config.toml`:

```toml
[mcp_servers.bounty-report-studio]
command = "node"
args = ["/abs/path/to/bounty-report-studio/mcp/server.mjs"]
```

#### Antigravity

Add to your Antigravity MCP configuration (`~/.gemini/antigravity/mcp_config.json` or MCP Servers settings):

```json
{
  "mcpServers": {
    "bounty-report-studio": {
      "command": "node",
      "args": ["/abs/path/to/bounty-report-studio/mcp/server.mjs"]
    }
  }
}
```

#### Windsurf

Add to `~/.codeium/windsurf/mcp_config.json`:

```json
{
  "mcpServers": {
    "bounty-report-studio": {
      "command": "node",
      "args": ["/abs/path/to/bounty-report-studio/mcp/server.mjs"]
    }
  }
}
```

### Quick STDIO Smoke Test

Run from the repository root to verify protocol handshake and tool discovery:

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | node mcp/server.mjs
```

---

## 2. MCP Tools Reference (14 Tools)

Every registered tool declares MCP `2025-11-25` `annotations` (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`) and a strict `outputSchema`. Every successful `tools/call` returns both `content` and `structuredContent`:

```json
{
  "content": [{ "type": "text", "text": "<payload>" }],
  "structuredContent": { "...": "matches tool outputSchema" }
}
```

In addition to the 12 v1.3.0 tools, `v1.4.0` adds **`calculate_cvss40`** (official FIRST.org CVSS v4.0 MacroVector numeric scorer) and **`import_boresight_draft`** (native `xonoxitron.bounty-report-studio.draft.v1` importer).

- Tools 1–5 return pretty-printed JSON inside `content[0].text`.
- `render_markdown`, `render_html_dossier`, and `render_llm_prompt` return raw Markdown, standalone HTML, and paste-ready LLM prompt strings directly inside `content[0].text`.
- Domain or argument validation errors inside a known tool return `{ "isError": true, "content": [{ "type": "text", "text": "<error message>" }] }` rather than a JSON-RPC protocol error.

### Quick Summary

| Tool | Required Params | Optional Params (Defaults) | `content[0].text` Format |
| :--- | :--- | :--- | :--- |
| `list_programs` | *(none)* | *(none; `additionalProperties: false`)* | JSON array of 12 program specs |
| `get_report_template` | *(none)* | `preset` (`"web_api"`), `programId` (preset default) | JSON report template |
| `calculate_cvss31` | `vector` **or** `metrics` | *(if both set, `vector` takes precedence)* | JSON CVSS score & mappings |
| `redact_secrets` | `text` **or** `report` | *(if both set, `report` takes precedence)* | JSON `{ text\|report, replacements }` |
| `lint_report` | `report` | `programId` (`report.programId` or `"hackerone"`) | JSON schema + lint gate report |
| `render_markdown` | `report` | `programId`, `profile` (`DEFAULT_PROFILE`), `autoRedact` (`true`) | Raw platform-native Markdown |
| `render_html_dossier` | `report` | `programId`, `theme` (`"dark"`), `profile` (`DEFAULT_PROFILE`), `autoRedact` (`true`) | Raw standalone zero-JS HTML |
| `render_llm_prompt` | `report` | `programId`, `profile` (`DEFAULT_PROFILE`), `mode` (`"markdown"`), `autoRedact` (`true`), `includeRawSlot` (`true`) | Raw paste-ready LLM prompt |
| `import_sarif` | `sarif` | `programId` (`"hackerone"`), `profile`, `autoRedact` (`true`), `maxResults` (`500`) | JSON `{ reports, skipped, summary }` |
| `render_sarif` | `report` | `programId`, `profile`, `autoRedact` (`true`) | Raw OASIS SARIF 2.1.0 JSON |
| `create_evidence_manifest` | `report` | `profile`, `autoRedact` (`false`) | JSON SHA-256 manifest (`bounty-report-studio.manifest/v1`) |
| `verify_evidence_manifest` | `report`, `manifest` | *(none)* | JSON `{ valid, mismatches, computedBundleDigest }` |

Valid `programId` enum (12): `hackerone`, `bugcrowd`, `intigriti`, `yeswehack`, `google_vrp`, `google_ai_vrp`, `openai_bounty`, `anthropic_vrp`, `msrc`, `apple_bounty`, `immunefi`, `zdi_ghsa`. See [`PROGRAMS_MATRIX.md`](./PROGRAMS_MATRIX.md) for full adapter behavior.

Valid `preset` enum (6): `web_api`, `ai_agentic`, `re_binary`, `crypto_zkp`, `mobile_app`, `blank`.

---

### 2.1 `list_programs`

List all 12 supported bug bounty platforms and flagship VRPs along with severity scales, payout multipliers, and rejection traps.

| Parameter | Type | Required | Default | Constraints |
| :--- | :--- | :--- | :--- | :--- |
| *(none)* | - | - | - | Input schema sets `additionalProperties: false` |

**Return payload (`content[0].text`, JSON array of 12 objects):**

```json
[
  {
    "id": "hackerone",
    "name": "HackerOne",
    "category": "Managed Platform",
    "severityScale": "CVSS v3.1 + Asset Criticality (Critical / High / Medium / Low)",
    "payoutMultipliers": ["..."],
    "rejectionTraps": ["..."]
  }
]
```

---

### 2.2 `get_report_template`

Return a structured starter report JSON payload conforming to [`schema/report.schema.json`](../schema/report.schema.json) for a domain preset and target program.

| Parameter | Type | Required | Default | Constraints |
| :--- | :--- | :--- | :--- | :--- |
| `preset` | `string` | Optional | `"web_api"` | Enum: `web_api`, `ai_agentic`, `re_binary`, `crypto_zkp`, `mobile_app`, `blank` |
| `programId` | `string` | Optional | Preset's `defaultProgram` | Enum of 12 valid program IDs |

**Return payload (`content[0].text`, JSON object):**
A deep-cloned starter finding created via `createReportFromPreset(presetId, programId || null, DEFAULT_PROFILE)`. Includes `presetId`, `programId`, `dateUtc` (today UTC `YYYY-MM-DD`), `reportId` (prefixed `BRS-`), `vector`, `title`, `tldr`, `boundary`, `provenImpact`, `businessImpact`, `rootCause`, `rootCauseCode`, `prereqs`, `steps`, `pocs`, `evidence: []`, `remediationImmediate`, `remediationDiff`, `remediationArch`, `cvss`, `cvssNotes`, `cvss4`, `timeline`, `attest` (`{ scope: true, minimal: true, noPii: true, cleanup: true }`), and `gateChecks` (16 booleans; first 12 `true`, last 4 `false`). Internal preset metadata (`id`, `label`, `defaultProgram`) is stripped.

**Tool errors (`isError: true`):** Unknown `preset` or unknown `programId` (checked with `Object.hasOwn`, immune to prototype keys like `constructor`).

---

### 2.3 `calculate_cvss31`

Calculate official FIRST.org CVSS v3.1 base score (using Appendix A integer `Roundup`), severity tier, impact/exploitability subscores, and cross-platform Bugcrowd VRT, MSRC, and Intigriti mappings.

| Parameter | Type | Required | Default | Constraints |
| :--- | :--- | :--- | :--- | :--- |
| `vector` | `string` | Optional* | - | `CVSS:3.1/...` vector string (max 512 chars; optional valid Temporal/Environmental metrics allowed; rejects CVSS 2.0/3.0/4.0, empty `//` segments, duplicates, unknown keys) |
| `metrics` | `object` | Optional* | - | Base metrics object `{ AV, AC, PR, UI, S, C, I, A }` (case-insensitive keys/values; `S` is strictly required and must be `"U"` or `"C"`) |

*\*Provide at least one of `vector` or `metrics`. If both are supplied, `vector` takes precedence.*

**Return payload (`content[0].text`, JSON object):**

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

- `tier` values: `"NONE"`, `"LOW"`, `"MEDIUM"`, `"HIGH"`, `"CRITICAL"`.
- `intigriti` maps scores `>= 9.8` to `"Exceptional / Critical"`, `9.0–9.7` to `"Critical"`, `7.0–8.9` to `"High"`, `4.0–6.9` to `"Medium"`, `0.1–3.9` to `"Low"`, and `0.0` to `"Informative"`.

**Tool errors (`isError: true`):** Neither `vector` nor `metrics` provided, invalid vector syntax, missing/invalid Scope `S`, or out-of-range base metric values.

---

### 2.4 `redact_secrets`

Deterministically scrub live JWTs, Bearer/Basic/Token credentials, API key headers, cloud/SaaS API keys, URL query/fragment/body secrets, complete or truncated PEM/PGP/OpenSSH private keys, and session cookies in linear `O(n)` time. See [`SECURITY_REDACTION.md`](./SECURITY_REDACTION.md) for the full rule catalog.

| Parameter | Type | Required | Default | Constraints |
| :--- | :--- | :--- | :--- | :--- |
| `text` | `string` | Optional* | - | Raw HTTP request, cURL trace, stack trace, or log text to sanitize |
| `report` | `object` | Optional* | - | Plain JSON finding object to sanitize across all text fields, `cvssNotes`, `steps`, `pocs[].label/code`, `evidence[].caption`, and `timeline[].date/event` (deep-cloned; does not mutate caller input) |

*\*Provide either `text` or `report`. If `report` is present (not `undefined`), the `report` mode runs.*

**Return payload (`content[0].text`, JSON object):**

- With `text`: `{ "text": "<sanitized string>", "replacements": 2 }`
- With `report`: `{ "report": { "...": "sanitized finding object" }, "replacements": 2 }`

Redaction is strictly idempotent: calling `redact_secrets` again on already-scrubbed output returns `replacements: 0`.

**Tool errors (`isError: true`):** `report` is supplied but is not a plain JSON object (e.g., `null`, array, primitive), or `report` is omitted and `text` is not a string.

---

### 2.5 `lint_report`

Validate a finding JSON against [`schema/report.schema.json`](../schema/report.schema.json) and execute the unified secret-leak scanner, tone/hype detector, structural quality checks, and program-specific `extraLint` triage rules.

| Parameter | Type | Required | Default | Constraints |
| :--- | :--- | :--- | :--- | :--- |
| `report` | `object` | **Required** | - | Plain JSON finding object |
| `programId` | `string` | Optional | `report.programId` (fallback `"hackerone"`) | Enum of 12 valid program IDs |

**Return payload (`content[0].text`, JSON object):**

```json
{
  "schema": { "valid": true, "errors": [] },
  "program": "google_ai_vrp",
  "programName": "Google AI VRP",
  "passed": true,
  "strictPassed": true,
  "errCount": 0,
  "warnCount": 0,
  "checkedCount": 12,
  "totalGateItems": 16,
  "readiness": 89,
  "findings": []
}
```

- `passed`: `true` iff `errCount === 0` (note: always verify `schema.valid === true` as well).
- `strictPassed`: `true` iff `errCount === 0 && warnCount === 0`.
- `readiness`: `0`–`100` composite score combining `gateChecks` completion (45% weight, 16 items) and linter penalties (`-28` per blocker `err`, `-8` per advisory `warn` against a 55-point base).
- `findings[]`: array of `{ "lvl": "err" | "warn", "code": "<CODE>", "msg": "<human-readable guidance>" }`.
  - Blocker codes (`lvl: "err"`): `SECRET_PRIVATE_KEY`, `SECRET_SESSION_COOKIE`, `SECRET_JWT`, `SECRET_BEARER`, `SECRET_HEADER_APIKEY`, `SECRET_API_KEY`, `SECRET_QUERY_SECRET`.
  - Advisory codes (`lvl: "warn"`): `TONE_HYPE`, `TITLE_SHORT`, `TLDR_MISSING`, `RCA_MISSING`, `STEPS_FEW`, `POC_MISSING`, `CVSS_SCOPE_NOTE`, `PROGRAM_RULE`.

**Important:** Schema violations and lint findings inside `report` do **not** trigger `isError: true` - they are returned inside the structured JSON payload so an autonomous agent can inspect and repair them. `isError: true` is only returned if `report` is not a plain object or `programId` is unknown.

---

### 2.6 `render_markdown`

Compile a validated finding JSON into submission-ready platform-native Markdown for any of the 12 supported platforms.

| Parameter | Type | Required | Default | Constraints |
| :--- | :--- | :--- | :--- | :--- |
| `report` | `object` | **Required** | - | Plain JSON finding object passing `validateReport()` |
| `programId` | `string` | Optional | `report.programId` | Enum of 12 valid program IDs (overrides `report.programId` for Markdown adaptation) |
| `profile` | `object` | Optional | `DEFAULT_PROFILE` | Plain object conforming to [`schema/profile.schema.json`](../schema/profile.schema.json) |
| `autoRedact` | `boolean` | Optional | `true` | Runs `redactReport()` automatically before schema validation & rendering unless explicitly set to `false` |

**Return payload (`content[0].text`, raw Markdown string):**
Platform-native Markdown with dynamic fence lengths, escaped table cells/inline code, program-specific metadata rows, optional `<details>` wrapping for PoCs `> 18` lines on collapsible platforms (`hackerone`, `intigriti`, `yeswehack`, `zdi_ghsa`), CVSS rationale table, remediation diff, timeline, and optional safe-harbor attestation.

**Tool errors (`isError: true`):** Non-object `report`, unknown `programId`, invalid `profile` (`"Profile errors: ..."`), or invalid `report` (`"Validation errors: ..."`).

---

### 2.7 `render_html_dossier`

Compile a validated finding JSON into a standalone, zero-JS, offline V4-styled HTML dossier ready for direct browser viewing or full-bleed A4 PDF printing.

| Parameter | Type | Required | Default | Constraints |
| :--- | :--- | :--- | :--- | :--- |
| `report` | `object` | **Required** | - | Plain JSON finding object passing `validateReport()` |
| `programId` | `string` | Optional | `report.programId` | Enum of 12 valid program IDs (propagated into rendered dossier header, badge label, and metadata) |
| `theme` | `string` | Optional | `"dark"` | Enum: `"dark"` (Obsidian Dark) or `"light"` (Boardroom Light) |
| `profile` | `object` | Optional | `DEFAULT_PROFILE` | Researcher branding, palette (`v4_prism`, `mono_noir`, `cobalt_corp`, `phosphor_crt`, `crimson_ops`), avatar, custom `#RRGGBB` accent, and heading font (`pixel`, `mono`, `sans`) |
| `autoRedact` | `boolean` | Optional | `true` | Runs `redactReport()` automatically before validation & rendering unless explicitly set to `false` |

**Return payload (`content[0].text`, raw HTML string):**
Complete `<!doctype html>` document enforcing strict offline CSP (`default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; img-src data:; font-src data:; style-src 'unsafe-inline';`), embedded `DotGothic16` WOFF2 font (loaded from `studio/dotgothic16.woff2.b64` when present), zero `<script>` tags, and full-bleed A4 `@media print` styling.

**Tool errors (`isError: true`):** Non-object `report`, unknown `programId`, `theme` other than `"dark"`/`"light"`, invalid `profile`, or invalid `report`.

---

### 2.8 `render_llm_prompt`

Generate a self-contained, paste-ready, auto-redacted LLM / agent vulnerability disclosure prompt bundling target-program payout multipliers, rejection traps, 12 strict triage rules, the 16-point `GATE_ITEMS` checklist, active researcher branding, and a carefully styled Markdown or JSON report template.

| Parameter | Type | Required | Default | Constraints |
| :--- | :--- | :--- | :--- | :--- |
| `report` | `object` | **Required** | - | Plain JSON finding object (baseline or in-progress finding passing `validateReport()`) |
| `programId` | `string` | Optional | `report.programId` | Enum of 12 valid program IDs (`Object.keys(PROGRAMS)`); overrides target program rules and template adaptation |
| `profile` | `object` | Optional | `DEFAULT_PROFILE` | Plain object conforming to [`schema/profile.schema.json`](../schema/profile.schema.json) |
| `mode` | `string` | Optional | `"markdown"` | Enum: `"markdown"` (styled Markdown report template) or `"json"` (strict `schema/report.schema.json` JSON template) |
| `autoRedact` | `boolean` | Optional | `true` | Strict boolean when provided; scrubs live secrets via `redactReport()` before embedding unless explicitly set to `false` |
| `includeRawSlot` | `boolean` | Optional | `true` | Strict boolean when provided; appends `## RAW FINDING NOTES & EVIDENCE TO TRANSFORM` paste-slot marker unless set to `false` |

**Return payload (`content[0].text`, raw prompt string):**
Complete prompt starting with `# BOUNTY REPORT STUDIO - LLM / AGENT VULNERABILITY DISCLOSURE PROMPT` and wrapping the reference template inside a dynamically sized `fenceFor()` code fence so nested triple backticks never break the prompt.

**Tool errors (`isError: true`):** Non-object `report`, unknown `programId` (`Object.hasOwn` checked), invalid `profile` (`"Profile errors: ..."`), `mode` other than `"markdown"`/`"json"`, non-boolean `autoRedact`, non-boolean `includeRawSlot`, or invalid `report` (`"Validation errors: ..."`).

---

### 2.9 `import_sarif`

Convert an OASIS SARIF 2.1.0 payload (JSON string or object from `BORESIGHT`, `METAMORPH`, `IRONFORGE`, `SHEARWALL`, Semgrep, or CodeQL) into schema-validated, auto-redacted, CVSS-scored finding drafts (`{ reports, skipped, summary }`).

---

### 2.10 `render_sarif`

Export one validated finding JSON (or an array of up to 500 findings) into deterministic OASIS SARIF 2.1.0 JSON with SHA-256 `partialFingerprints` and default-on secret redaction (`autoRedact: true`).

---

### 2.11 `create_evidence_manifest` & 2.12 `verify_evidence_manifest`

Generate and verify deterministic FIPS 180-4 SHA-256 cryptographic evidence manifests (`bounty-report-studio.manifest/v1`) covering canonical report JSON, every PoC block, and every visual exhibit.

---

## 3. MCP Resources Reference (3 Resources)

Discover via `resources/list` and read via `resources/read` with `params: { "uri": "<uri>" }`. Each read returns:

```json
{
  "contents": [
    {
      "uri": "bounty://schema/report",
      "mimeType": "application/schema+json",
      "text": "..."
    }
  ]
}
```

| Resource URI | Display Name | MIME Type | Backing File | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `bounty://schema/report` | Report JSON Schema | `application/schema+json` | [`schema/report.schema.json`](../schema/report.schema.json) | Strict JSON Schema Draft 2020-12 contract for findings |
| `bounty://schema/profile` | Researcher Profile Schema | `application/schema+json` | [`schema/profile.schema.json`](../schema/profile.schema.json) | Schema for researcher identity, avatar, palette, and font branding |
| `bounty://playbook` | Elite Bug Bounty Reporting Playbook | `text/markdown` | [`docs/PLAYBOOK.md`](./PLAYBOOK.md) | 15-second triage framework, 5 payout multipliers, and post-submission diplomacy |

Reading an unknown URI returns JSON-RPC error **`-32002`** with `data: { "uri": "<requested>" }`.

---

## 4. MCP Protocol and Error Contract

### Supported JSON-RPC 2.0 Methods

| Method | Response |
| :--- | :--- |
| `initialize` | `{ protocolVersion, capabilities: { tools: {}, resources: {} }, serverInfo: { name: "bounty-report-studio", version: "1.4.0" } }` |
| `ping` | `{}` |
| `tools/list` | `{ tools: [ ...12 tool definitions... ] }` |
| `tools/call` | `CallToolResult` (`{ content: [...] }` or `{ isError: true, content: [...] }`) |
| `resources/list` | `{ resources: [ ...3 resource descriptors... ] }` |
| `resources/read` | `{ contents: [{ uri, mimeType, text }] }` |
| `notifications/*` (or any message omitting `id`) | No response emitted (silent notification) |

### Dual STDIO Transport Framing & Memory Limits

`mcp/server.mjs` uses a byte-buffered STDIO parser that auto-detects both framing styles:

1. **Newline-Delimited JSON-RPC (Default):** One JSON-RPC payload per `\n` (trailing unterminated payload is also processed on `stdin` EOF). Responses are emitted as single-line JSON terminated by `\n`.
2. **LSP `Content-Length` Framing:** Auto-activated whenever an incoming frame begins with `Content-Length:` or `Content-Type:` (case-insensitive). Once detected, all outgoing responses switch to `Content-Length: <utf8-byte-length>\r\n\r\n<payload>`.
   - **Multi-header support:** Accepts arbitrary headers in any order (e.g., `Content-Type: application/vscode-jsonrpc; charset=utf-8` before or after `Content-Length`), and both `\r\n\r\n` and `\n\n` header delimiters.
   - **Chunk-boundary safe:** Buffers raw `Buffer` bytes until exact byte length arrives, safely handling splits mid-UTF-8 multibyte character (e.g., 4-byte emoji).
   - **Header validation:** Rejects missing `Content-Length`, malformed header lines, non-digit lengths, conflicting duplicate `Content-Length` headers, and truncated bodies at EOF with `-32700`.

**Hard Memory & Security Bounds:**
- Maximum LSP header block: **8 KB** (`8,192` bytes, `MAX_HEADER_BYTES`)
- Maximum message body / line length: **32 MiB** (`33,554,432` bytes, `MAX_MESSAGE_BYTES`)
- Maximum aggregate incoming chunk buffer: **32 MiB + 8 KB** (`33,562,624` bytes)
- Maximum JSON nesting depth: **`32`** (`MAX_JSON_DEPTH`), NUL-byte (`\u0000`) rejection across all JSON-RPC params, and path-traversal (`..`, `\`) rejection on `resources/read`.
- `stdout` `EPIPE` exits cleanly with status `0`.

### JSON-RPC 2.0 Batching & `protocolVersion` Negotiation

- **Batching:** A non-empty JSON array of requests is evaluated in order and returned as a single JSON array of responses (notifications are omitted; if every item in the batch is a notification, no output is written). An empty array `[]` returns `-32600` (`Invalid Request: empty batch`).
- **`protocolVersion` Negotiation:** Supported MCP protocol versions are **`2024-11-05`**, **`2025-03-26`**, and **`2025-06-18`**. If the client supplies a supported `params.protocolVersion` in `initialize`, the server echoes that exact version; otherwise it defaults to **`2025-06-18`**.

### Structured Tool Errors vs. JSON-RPC Protocol Errors

Bounty Report Studio strictly separates **recoverable tool-level errors** from **JSON-RPC transport/protocol errors**:

- **Structured Tool Errors (`result.isError: true`):** Returned inside a normal JSON-RPC `result` when a known tool receives invalid domain input (e.g., unknown `preset`, unknown `programId`, malformed CVSS vector, missing `text`/`report` on `redact_secrets`, invalid `theme`, invalid `mode` / non-boolean `autoRedact` or `includeRawSlot` on `render_llm_prompt`, or report/profile schema validation failures on `render_*`). LLM agents can read `result.content[0].text` and retry without tearing down the MCP session.
- **JSON-RPC Protocol Errors (`error.code`):** Returned as a top-level JSON-RPC `error` object for framing, syntax, routing, or structural parameter failures:

| JSON-RPC Code | Meaning | Triggered In `mcp/server.mjs` When |
| :--- | :--- | :--- |
| **`-32700`** | Parse error | Invalid JSON, malformed/missing/conflicting `Content-Length`, header block `> 8 KB` or unterminated, message `> 32 MiB`, truncated body at EOF, or input buffer `> 32 MiB + 8 KB` |
| **`-32600`** | Invalid Request | Payload is not a plain object, `jsonrpc !== "2.0"`, missing/non-string/empty `method`, or empty batch `[]` |
| **`-32601`** | Method not found | Unrecognized JSON-RPC `method` |
| **`-32602`** | Invalid params | Non-object `params`, unknown/missing `params.name` in `tools/call`, non-object `params.arguments` in `tools/call`, or missing/non-string `params.uri` in `resources/read` |
| **`-32002`** | Resource not found | Unknown `uri` passed to `resources/read` (includes `error.data: { uri }`) |
| **`-32000`** | Server error | Fallback code if an unexpected internal exception without `rpcCode` is thrown |

---

## 5. End-to-End CLI Pipeline (Agents and CI Gates)

When running inside shell-capable agents or CI/CD workflows (see [`CLI_REFERENCE.md`](./CLI_REFERENCE.md) for all 12 subcommands, flags, and exit codes `0`/`1`/`2`), chain the Unix CLI directly via files or STDIN/STDOUT pipes:

```bash
# 1. Generate a structured finding skeleton and a reusable branding profile
node cli/bounty-studio.mjs init --preset ai_agentic --program google_ai_vrp -o finding.json
node cli/bounty-studio.mjs profile-init -o profile.json

# 2. Deterministically scrub live tokens/keys/cookies across the entire finding JSON
node cli/bounty-studio.mjs redact finding.json --json-report -o finding.clean.json

# 3. Run strict schema + secret-leak + program-specific triage gate
#    Exits 0 on pass, 1 on any schema error, blocker, or advisory warning
node cli/bounty-studio.mjs lint finding.clean.json --program google_ai_vrp --strict --json

# 4. Pipe JSON via STDIN ('-') into platform-native Markdown
cat finding.clean.json | node cli/bounty-studio.mjs render --program hackerone --format md - -o submission.md

# 5. Compile a standalone zero-JS Obsidian Dark HTML dossier (with optional --redact)
node cli/bounty-studio.mjs render finding.clean.json --format html --theme dark --profile profile.json --redact -o dossier.html

# 6. Export a paste-ready, auto-redacted LLM disclosure prompt (Markdown or strict JSON mode)
node cli/bounty-studio.mjs render finding.clean.json --format prompt --program google_ai_vrp --profile profile.json -o prompt.md
node cli/bounty-studio.mjs init --preset web_api \
  | node cli/bounty-studio.mjs render --format prompt --prompt-mode json --raw-slot=false - -o prompt-json.md
```

To export a full-bleed A4 PDF from CLI (requires local Chrome/Chromium or `CHROME_PATH` and `-o <file.pdf>`; see [`CLI_REFERENCE.md`](./CLI_REFERENCE.md)):

```bash
node cli/bounty-studio.mjs render finding.clean.json --format pdf --theme light --profile profile.json -o dossier.pdf
```

> **Redaction default difference (MCP vs. CLI):** MCP `render_markdown`, `render_html_dossier`, and `render_llm_prompt` all run `redactReport()` **by default** (`autoRedact: true`). In the CLI, `render --format prompt` also auto-redacts **by default** (pass `--redact=false` to disable), whereas `md`, `html`, `pdf`, and `json` only redact when you pass `--redact` or run `redact --json-report` beforehand.

For direct Node.js library embedding (ESM), see [`API_REFERENCE.md`](./API_REFERENCE.md).

---

## 6. LLM Structured Output Integration and Provider Caveats

Use [`schema/report.schema.json`](../schema/report.schema.json) together with [`agent-skills/prompt-templates/system-prompt.md`](../agent-skills/prompt-templates/system-prompt.md) and the strict-passing reference payload [`agent-skills/prompt-templates/example-finding.json`](../agent-skills/prompt-templates/example-finding.json).

### Provider Schema Adaptation Caveats

| Provider / Mode | Compatibility Requirement | Recommended Adaptation |
| :--- | :--- | :--- |
| **OpenAI Structured Outputs (`strict: true`)** | Requires `"additionalProperties": false` on every `object` schema and requires **every key** under `properties` to appear in `required`. Also rejects `$schema`/`$id` meta-keywords and certain JSON Schema Draft 2020-12 string constraints depending on endpoint/model. | Transform `schema/report.schema.json` into a strict-compatible copy (add `"additionalProperties": false`, list all properties in `required` with `["<type>", "null"]` or empty-string defaults for optional fields, strip `$schema`/`$id`), **or** use standard tool-calling paired with `lint_report`. |
| **Google Gemini REST (`responseSchema`)** | OpenAPI 3.0-based `responseSchema` rejects Draft 2020-12 meta-keywords (`$schema`, `$id`) and may reject unsupported validation keywords (`pattern`, `minLength`). | Strip `$schema` and `$id` (and unsupported keywords if using `responseSchema`), or use `responseJsonSchema` where supported by the Gemini API version. |

### Recommended Autonomous Agent Loop

1. Call `list_programs` (or `bounty-studio programs --json`) to load exact severity currency, payout multipliers, and rejection traps for the target program (see [`PROGRAMS_MATRIX.md`](./PROGRAMS_MATRIX.md)).
2. Call `redact_secrets` on raw captures/traces **before** embedding them into the report JSON (see [`SECURITY_REDACTION.md`](./SECURITY_REDACTION.md)).
3. Seed a valid structure with `get_report_template` and verify exact CVSS math via `calculate_cvss31`.
4. Populate all fields following [`agent-skills/SKILL.md`](../agent-skills/SKILL.md) and [`PLAYBOOK.md`](./PLAYBOOK.md) (impact-first title, explicit security boundary, proven vs. business impact split, deep root cause, atomic steps, concrete patch diff).
5. Call `lint_report` (or `bounty-studio lint --strict`) and iterate until `schema.valid === true`, `errCount === 0`, and `warnCount === 0` (`strictPassed === true`).
6. Compile final deliverables with `render_markdown`, `render_html_dossier`, and/or `render_llm_prompt` (or CLI `render --format md|html|pdf|prompt`). For human-in-the-loop drafting inside any external LLM chat UI, generate a self-contained prompt directly with `render_llm_prompt` (MCP), `bounty-studio render --format prompt` (CLI), or the Web Studio's 1-click **`Copy Prompt`** button.
