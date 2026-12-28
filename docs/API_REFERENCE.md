# Programmatic API Reference (Node.js ESM)

Complete reference for all **9 exported ES Module subpaths** (**67 exports**) in **Bounty Report Studio v1.4.0** ([`package.json`](../package.json)).

- **Runtime:** Node.js `>= 18.0.0`, native ESM (`"type": "module"`), zero external runtime dependencies.
- **Security Posture:** Prototype-pollution immune (`Object.hasOwn()` allowlists), linear-time `O(n)` ReDoS-free parsers/scanners, and strict data-URI / Markdown / HTML escaping.

## Contents

- [Exported Subpaths and Imports](#exported-subpaths-and-imports)
- [Error-Handling Contract](#error-handling-contract)
- [Subpath Reference](#subpath-reference)
  - [`./core/cvss31`](#corecvss31)
  - [`./core/cvss40`](#corecvss40)
  - [`./core/programs`](#coreprograms)
  - [`./core/presets`](#corepresets)
  - [`./core/linter`](#corelinter)
  - [`./core/validate`](#corevalidate)
  - [`./core/manifest`](#coremanifest)
  - [`./core/renderers`](#corerenderers)
  - [`./core/sarif`](#coresarif)
- [End-to-End Pipeline Example](#end-to-end-pipeline-example)
- [Related Documentation](#related-documentation)

---

## Exported Subpaths and Imports

[`package.json`](../package.json) declares 9 explicit subpath exports (no default root entry):

| Subpath Export | Source File | Responsibility |
| :--- | :--- | :--- |
| `bounty-report-studio/core/cvss31` | [`core/cvss31.mjs`](../core/cvss31.mjs) | FIRST.org CVSS v3.1 vector parser, Appendix A `Roundup`, base score, platform severity mappings, and backwards-compatible CVSS v4.0 re-exports |
| `bounty-report-studio/core/cvss40` | [`core/cvss40.mjs`](../core/cvss40.mjs) | Official FIRST.org CVSS v4.0 270-MacroVector table + `EQ1`-`EQ6` distance-interpolation numeric scorer (`calculateCVSS40`, `inspectVector40`, `computeMacroVector40`, `cvss40SeverityTier`) |
| `bounty-report-studio/core/programs` | [`core/programs.mjs`](../core/programs.mjs) | Registry of all 12 bug bounty platforms and VRP adapters (`extraLint`, `markdownExtraRows`) |
| `bounty-report-studio/core/presets` | [`core/presets.mjs`](../core/presets.mjs) | `VERSION`, 6 domain presets, 4 vectors, 5 palettes, 3 SVG avatars, `DEFAULT_PROFILE`, and preset factory |
| `bounty-report-studio/core/linter` | [`core/linter.mjs`](../core/linter.mjs) | 16-point triage gate, linear-time credential & PII scrubber, and program-aware report linter |
| `bounty-report-studio/core/validate` | [`core/validate.mjs`](../core/validate.mjs) | Schema-parity validators, normalizers, NUL-byte guard, image data-URI allowlist, and code language sanitizer |
| `bounty-report-studio/core/manifest` | [`core/manifest.mjs`](../core/manifest.mjs) | Pure-JS FIPS 180-4 SHA-256, canonical JSON serializer, and deterministic evidence manifest generator/verifier |
| `bounty-report-studio/core/renderers` | [`core/renderers.mjs`](../core/renderers.mjs) | Platform Markdown, paste-ready LLM disclosure prompts, standalone zero-JS HTML, inner dossier HTML, theme resolver, and escaping helpers |
| `bounty-report-studio/core/sarif` | [`core/sarif.mjs`](../core/sarif.mjs) | 4-producer OASIS SARIF 2.1.0 importer/exporter (`parseSarif`, `importSarifToReports`, `renderSarif`, `renderSarifJson`) and native Boresight draft importer (`isBoresightDraft`, `importBoresightDraft`) |

### Import Styles

When installed as an npm package (or executed inside the repository via Node's native package self-reference):

```js
import { calculateCVSS31 } from 'bounty-report-studio/core/cvss31';
import { lintReport, redactReport } from 'bounty-report-studio/core/linter';
import { renderLlmPrompt, renderMarkdown, renderStandaloneHtml } from 'bounty-report-studio/core/renderers';
```

When importing directly from a local git clone outside the package root, use relative file URLs/paths to `core/*.mjs`:

```js
import { calculateCVSS31 } from './core/cvss31.mjs';
```

---

## Error-Handling Contract

| Module / Function | Failure Behavior |
| :--- | :--- |
| `calculateCVSS31(metricsOrVector)` | **Throws `Error`** on invalid vector string, non-object input, missing/invalid Scope `S`, or missing/out-of-range base/CIA metric. |
| `parseVector31(vectorStr)` | Returns `null` on invalid input (never throws). |
| `validateReport(input)` / `validateProfile(input)` | Returns `{ valid: false, errors: string[] }` (never throws). |
| `normalizeReport`, `normalizeProfile`, `getProgram`, `createReportFromPreset`, `redactSecrets`, `redactReport`, `lintReport`, and `renderers` functions | **Never throw** on `null`, `undefined`, arrays, missing keys, or `Object.prototype` keys (`constructor`, `__proto__`, `toString`); safely fall back to defaults or empty strings. *(Exception: `renderStandaloneHtml`'s optional 3rd `options` argument must be an object or omitted/`undefined`; passing explicit `null` throws `TypeError`. By contrast, `renderLlmPrompt` safely handles `null`, arrays, or non-object `options`.)* |

---

## Subpath Reference

### `./core/cvss31`

Source: [`core/cvss31.mjs`](../core/cvss31.mjs)

#### Constants

- **`CVSS31_DEF`** - `Array<{ key: 'AV'|'AC'|'PR'|'UI'|'S'|'C'|'I'|'A', name: string, opts: Array<[string, string]> }>`  
  Ordered metadata for all 8 CVSS v3.1 base metrics and their valid `[code, label]` pairs.
- **`CVSS40_BASE_DEF`** - `Array<{ key: 'AV'|'AC'|'AT'|'PR'|'UI'|'VC'|'VI'|'VA'|'SC'|'SI'|'SA', name: string, opts: Array<[string, string]> }>`  
  Ordered metadata for all 11 mandatory FIRST.org CVSS v4.0 base metrics.

#### Functions

- **`parseVector40(vectorStr: string): { version: '4.0', vector: string, metrics: object, optional: object } | null`**  
  Linear-time (ReDoS-free) FIRST.org CVSS v4.0 vector parser. Requires `CVSS:4.0/` prefix and all 11 base metrics; supports valid Threat, Environmental, and Supplemental metrics; rejects NUL bytes, duplicate keys, empty `//` segments, or lengths `> 512`.
- **`validateCvss40(vectorStr: string): boolean`**  
  Returns `true` iff `parseVector40(vectorStr) !== null`.
- **`roundup31(input: number): number`**  
  Official FIRST.org CVSS v3.1 Appendix A integer-based `Roundup` (`Math.round(input * 100000)` modulo `10000`) eliminating IEEE-754 floating-point drift.

- **`parseVector31(vectorStr: string): CvssMetrics | null`**  
  Linear-time (ReDoS-free) CVSS v3.1 vector parser.
  - Accepts optional case-insensitive `CVSS:3.1/` prefix, optional single trailing `/`, and valid CVSS v3.1 Temporal/Environmental optional metrics (`E`, `RL`, `RC`, `CR`, `IR`, `AR`, `MAV`, `MAC`, `MPR`, `MUI`, `MS`, `MC`, `MI`, `MA`).
  - Returns `null` for non-strings, strings `> 512` chars, non-`3.1` prefixes (`CVSS:2.0/`, `CVSS:3.0/`, `CVSS:4.0/`), empty `//` segments, unknown keys, duplicate base or optional keys, or missing base metrics.
  - Return shape when valid: `{ AV, AC, PR, UI, S, C, I, A }` (uppercase canonical codes).

- **`calculateCVSS31(metricsOrVector: string | CvssMetrics): Cvss31Result`**  
  Computes CVSS v3.1 Base Score, subscores, canonical vector, and cross-platform severity mappings.
  - Accepts either a vector string (parsed via `parseVector31`) or a plain object with keys `AV, AC, PR, UI, S, C, I, A` (case-insensitive keys via `Object.hasOwn()`, trimmed case-insensitive string values).
  - **Throws `Error`** with exact messages:
    - `'Invalid CVSS v3.1 metrics or vector string'`
    - `'Missing or out-of-range CVSS v3.1 Scope (S) metric value'`
    - `'Missing or out-of-range CVSS v3.1 base metric value'`
    - `'Missing or out-of-range CVSS v3.1 CIA metric value'`
  - **Return shape (`Cvss31Result`):**

```js
{
  metrics: { AV: 'N', AC: 'L', PR: 'L', UI: 'N', S: 'C', C: 'H', I: 'N', A: 'N' },
  score: '7.7',            // 1-decimal string ("0.0" .. "10.0")
  scoreNum: 7.7,           // Numeric score
  tier: 'HIGH',            // 'NONE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'
  cssClass: 'd-sev-high',  // 'd-sev-none' | 'd-sev-low' | 'd-sev-medium' | 'd-sev-high' | 'd-sev-critical'
  vrt: 'P2 (High)',        // Bugcrowd VRT P1..P5 mapping
  msrc: 'Important',       // Microsoft MSRC severity mapping
  intigriti: 'High',       // Intigriti tier ('Exceptional / Critical' when scoreNum >= 9.8)
  vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N',
  impact: '3.99',          // 2-decimal string (clamped >= 0)
  exploitability: '3.11'   // 2-decimal string
}
```

| `scoreNum` Range | `tier` | `cssClass` | `vrt` | `msrc` | `intigriti` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0.0` | `NONE` | `d-sev-none` | `P5 (Informational)` | `Low / Defense-in-Depth` | `Informative` |
| `0.1` – `3.9` | `LOW` | `d-sev-low` | `P4 (Low)` | `Low` | `Low` |
| `4.0` – `6.9` | `MEDIUM` | `d-sev-medium` | `P3 (Medium)` | `Moderate` | `Medium` |
| `7.0` – `8.9` | `HIGH` | `d-sev-high` | `P2 (High)` | `Important` | `High` |
| `9.0` – `9.7` | `CRITICAL` | `d-sev-critical` | `P1 (Critical)` | `Critical` | `Critical` |
| `9.8` – `10.0` | `CRITICAL` | `d-sev-critical` | `P1 (Critical)` | `Critical` | `Exceptional / Critical` |

#### Example (`./core/cvss31`)

```js
import { CVSS31_DEF, calculateCVSS31, parseVector31, roundup31 } from 'bounty-report-studio/core/cvss31';

const parsed = parseVector31('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N/E:P/RL:O/RC:C');
const result = calculateCVSS31(parsed);
console.log({
  metricsDefined: CVSS31_DEF.length,
  score: result.score,
  tier: result.tier,
  vrt: result.vrt,
  msrc: result.msrc,
  intigriti: result.intigriti,
  roundupSample: roundup31(4.02)
});
```

---

### `./core/cvss40`

Source: [`core/cvss40.mjs`](../core/cvss40.mjs)

#### Exports (8)

- **`CVSS40_BASE_DEF`** - Ordered metadata for all 11 mandatory FIRST.org CVSS v4.0 base metrics (`AV`, `AC`, `AT`, `PR`, `UI`, `VC`, `VI`, `VA`, `SC`, `SI`, `SA`).
- **`CVSS40_MACROVECTOR_LOOKUP`** - Frozen official FIRST.org 270-entry MacroVector score table.
- **`inspectVector40(vectorStr: string)`** - Non-throwing linear-time parser/validator returning `{ valid: true, version: '4.0', vector, metrics, optional }` or `{ valid: false, error: string }`.
- **`parseVector40(vectorStr: string)`** - Linear-time FIRST.org CVSS v4.0 parser returning `{ version: '4.0', vector, metrics, optional } | null`.
- **`validateCvss40(vectorStr: string): boolean`** - Returns `true` iff `inspectVector40(vectorStr).valid`.
- **`computeMacroVector40(metrics, optional = {})`** - Computes the 6-digit MacroVector string (`EQ1..EQ6`), individual `eq` integers, and effective metric values.
- **`calculateCVSS40(metricsOrVector: string | object)`** - Computes the exact official FIRST.org CVSS v4.0 numeric score (`0.0`-`10.0`) via MacroVector + `EQ1`-`EQ6` distance interpolation across `CVSS-B`, `CVSS-BT`, `CVSS-BE`, and `CVSS-BTE` (including Safety `MSI:S`/`MSA:S`). Returns `{ valid: true, version: '4.0', nomenclature, vector, metrics, optional, score, scoreNum, tier, cssClass, vrt, msrc, intigriti, macroVector, eq }`. Throws descriptive `Error` on invalid input.
- **`cvss40SeverityTier(scoreNum: number)`** - Maps numeric score to `{ tier, cssClass, vrt, msrc, intigriti }`.

---

### `./core/programs`

Source: [`core/programs.mjs`](../core/programs.mjs)

#### Exports

- **`PROGRAMS`** - `Record<ProgramId, ProgramAdapter>`  
  Map of all 12 platform adapters keyed by ID.
- **`PROGRAM_LIST`** - `ProgramAdapter[]`  
  Ordered array (`Object.values(PROGRAMS)`, length 12).
- **`getProgram(id: unknown): ProgramAdapter`**  
  Prototype-safe adapter lookup (`Object.hasOwn(PROGRAMS, id)`). Falls back to `PROGRAMS.hackerone` for unknown, non-string, or prototype keys (`constructor`, `__proto__`).

#### `ProgramAdapter` Shape

```js
{
  id: 'google_ai_vrp',
  name: 'Google AI VRP',
  shortName: 'Google AI VRP',
  category: 'AI / Agentic VRP', // 'Managed Platform' | 'Flagship Vendor VRP' | 'AI / Agentic VRP' | 'Web3 & Cryptography' | 'Coordinated Disclosure'
  severityScale: '...',
  collapsibleLongCode: false,   // true for hackerone, intigriti, yeswehack, zdi_ghsa
  payoutMultipliers: ['...'],
  rejectionTraps: ['...'],
  markdownExtraRows: (report, cvss) => ['| **Key** | Value |'],
  extraLint: (report) => ['...'] // Optional; defined on 6 adapters below
}
```

| Program ID | Category | `collapsibleLongCode` | `extraLint` |
| :--- | :--- | :--- | :--- |
| `hackerone` | Managed Platform | `true` | No |
| `bugcrowd` | Managed Platform | `false` | No |
| `intigriti` | Managed Platform | `true` | No |
| `yeswehack` | Managed Platform | `true` | No |
| `google_vrp` | Flagship Vendor VRP | `false` | Yes |
| `google_ai_vrp` | AI / Agentic VRP | `false` | Yes |
| `openai_bounty` | AI / Agentic VRP | `false` | Yes |
| `anthropic_vrp` | AI / Agentic VRP | `false` | No |
| `msrc` | Flagship Vendor VRP | `false` | Yes |
| `apple_bounty` | Flagship Vendor VRP | `false` | Yes |
| `immunefi` | Web3 & Cryptography | `false` | Yes |
| `zdi_ghsa` | Coordinated Disclosure | `true` | No |

#### Example (`./core/programs`)

```js
import { PROGRAM_LIST, PROGRAMS, getProgram } from 'bounty-report-studio/core/programs';

const aiVrp = getProgram('google_ai_vrp');
const fallback = getProgram('constructor'); // Safe fallback -> hackerone
console.log({
  totalPrograms: PROGRAM_LIST.length,
  hasImmunefi: Object.hasOwn(PROGRAMS, 'immunefi'),
  selected: aiVrp.name,
  fallbackId: fallback.id
});
```

---

### `./core/presets`

Source: [`core/presets.mjs`](../core/presets.mjs)

#### Constants

- **`VERSION`** - `'1.4.0'` (`string`).
- **`VECTORS`** - `Record<'ai' | 'offsec' | 're_hw' | 'crypto', { id, label, short, colorDark, colorLight }>`.
- **`PALETTES`** - `Record<'v4_prism' | 'mono_noir' | 'cobalt_corp' | 'phosphor_crt' | 'crimson_ops', { id, name, dark: PaletteTokens, light: PaletteTokens }>` where `PaletteTokens` is `{ v, a, g, c, r, prism }`.
- **`BUILTIN_AVATARS`** - `Record<'prism_glider' | 'hex_badge' | 'minimal_shield', string>` (`data:image/svg+xml;utf8,...` URIs).
- **`GLIDER_DARK_SVG`** / **`GLIDER_LIGHT_SVG`** - `string` inline 20×20 `<svg>` footer marks.
- **`DEFAULT_PROFILE`** - Neutral default `Profile` object (`name: 'Jane Doe'`, `handle: '@researcher'`, `palette: 'v4_prism'`, `avatarStyle: 'prism_glider'`, `headingFont: 'pixel'`, `reportPrefix: 'BRS'`, `showAvatar/showGlider/showCvss4/showAttestation: true`).
- **`PRESETS`** - `Record<'web_api' | 'ai_agentic' | 're_binary' | 'crypto_zkp' | 'mobile_app' | 'blank', PresetTemplate>`. Raw entries include internal keys (`id`, `label`, `defaultProgram`) stripped by `createReportFromPreset()`.

| Preset ID | Vector | Default Program | Label |
| :--- | :--- | :--- | :--- |
| `web_api` | `offsec` | `hackerone` | Web / API / Cloud |
| `ai_agentic` | `ai` | `google_ai_vrp` | AI / Agentic VRP |
| `re_binary` | `re_hw` | `google_vrp` | Binary / RE / Hardware |
| `crypto_zkp` | `crypto` | `immunefi` | Cryptography / ZKP / Web3 |
| `mobile_app` | `offsec` | `google_vrp` | Mobile (Android / iOS) |
| `blank` | `ai` | `hackerone` | Blank Skeleton |

#### Functions

- **`createReportFromPreset(presetId = 'web_api', programOverride = null, profile = DEFAULT_PROFILE): Report`**  
  Deep-clones the selected preset (prototype-safe fallback to `web_api`), strips `id`/`label`/`defaultProgram`, sets `presetId`, `programId: programOverride || defaultProgram` (call `validateReport()` when accepting untrusted overrides), `dateUtc` (today's UTC `YYYY-MM-DD`), applies sanitized `profile.reportPrefix` (`[^A-Za-z0-9_-]` stripped, fallback `'BRS'`) to leading `BRS-` in `reportId`, and initializes `evidence: []`, `attest: { scope: true, minimal: true, noPii: true, cleanup: true }`, and `gateChecks` (16 booleans: first 12 `true`, last 4 `false`).

#### Example (`./core/presets`)

```js
import {
  BUILTIN_AVATARS,
  DEFAULT_PROFILE,
  GLIDER_DARK_SVG,
  GLIDER_LIGHT_SVG,
  PALETTES,
  PRESETS,
  VECTORS,
  VERSION,
  createReportFromPreset
} from 'bounty-report-studio/core/presets';

const profile = { ...DEFAULT_PROFILE, name: 'Elena Vance', reportPrefix: 'VRP' };
const report = createReportFromPreset('crypto_zkp', 'immunefi', profile);

console.log({
  version: VERSION,
  reportId: report.reportId,
  programId: report.programId,
  presetCount: Object.keys(PRESETS).length,
  vectorCount: Object.keys(VECTORS).length,
  paletteCount: Object.keys(PALETTES).length,
  avatarCount: Object.keys(BUILTIN_AVATARS).length,
  hasGliders: GLIDER_DARK_SVG.startsWith('<svg') && GLIDER_LIGHT_SVG.startsWith('<svg')
});
```

---

### `./core/linter`

Source: [`core/linter.mjs`](../core/linter.mjs)

#### Constants

- **`GATE_ITEMS`** - `string[]` (16 pre-submission quality-gate criteria).

#### Functions

- **`redactSecrets(text: unknown): { text: string, replacements: number }`**  
  Linear-time `O(n)` ReDoS-free credential scrubber. Coerces `text ?? ''` via `String(...)` and returns `{ text, replacements }`. Strictly idempotent: `redactSecrets(redactSecrets(x).text).replacements === 0`.

- **`redactReport(report: unknown): { report: object, replacements: number }`**  
  Returns a deep-cloned, scrubbed report without mutating the input (returns `{ report: {}, replacements: 0 }` for non-objects). Scans all 19 top-level text fields (`reportId`, `program`, `asset`, `version`, `cwe`, `reproRate`, `blastRadius`, `title`, `tldr`, `boundary`, `provenImpact`, `businessImpact`, `rootCause`, `rootCauseCode`, `prereqs`, `remediationImmediate`, `remediationDiff`, `remediationArch`, `cvss4`), `cvssNotes.*`, `steps[]`, `pocs[].label/code`, `evidence[].caption`, and `timeline[].date/event`.

- **`lintReport(rawReport: unknown, programIdOverride = null): LintResult`**  
  Runs secret-leak detection (identical engine to `redactSecrets()`), tone/hype detection, structural checks, CVSS `S:C` rationale check, and program-specific `extraLint` rules. Never throws on malformed/null inputs.

#### `LintResult` Shape

```js
{
  program: 'google_ai_vrp',      // Resolved program ID
  programName: 'Google AI VRP',  // Full adapter display name
  passed: true,                  // errCount === 0
  strictPassed: true,            // errCount === 0 && warnCount === 0
  errCount: 0,                   // Count of lvl === 'err' findings
  warnCount: 0,                  // Count of lvl === 'warn' findings
  checkedCount: 12,              // Clamped [0..16] from gateChecks (or max(0, 16 - warnCount - errCount*2) if omitted/empty)
  totalGateItems: 16,            // GATE_ITEMS.length
  readiness: 89,                 // Integer 0..100: round(round(checkedCount/16*100)*0.45 + max(0, 55 - (errCount*28 + warnCount*8)))
  findings: [                    // Array<{ lvl: 'err' | 'warn', code: string, msg: string }>
    // ...
  ]
}
```

#### Finding Codes

| Level | `code` | Trigger Condition |
| :--- | :--- | :--- |
| `err` | `SECRET_PRIVATE_KEY` | Complete or truncated PEM / PGP / OpenSSH private key block |
| `err` | `SECRET_SESSION_COOKIE` | Sensitive cookie value in `Cookie:`, `Set-Cookie:`, or `curl -b` line |
| `err` | `SECRET_JWT` | Unredacted JWT (`eyJ...` 3-segment token, including unsigned) |
| `err` | `SECRET_BEARER` | Live `Authorization` / `Proxy-Authorization` (`Bearer`/`Basic`/`Token`) value |
| `err` | `SECRET_HEADER_APIKEY` | Live `x-api-key`, `api-key`, `x-auth-token`, or `x-amz-security-token` value |
| `err` | `SECRET_API_KEY` | GitHub, GitLab, AWS (`AKIA`/`ASIA`), OpenAI/Anthropic, Stripe, Slack, or Google API key |
| `err` | `SECRET_QUERY_SECRET` | Sensitive URL query, `#fragment`, or form-body token parameter |
| `warn` | `TONE_HYPE` | Speculative/hype phrasing (`could potentially`, `catastrophic`, `alert(1)`, bounty dollar demand) |
| `warn` | `TITLE_SHORT` | Trimmed `title` length `< 28` |
| `warn` | `TLDR_MISSING` | Trimmed `tldr` length `< 40` |
| `warn` | `RCA_MISSING` | Trimmed `rootCause` length `< 30` |
| `warn` | `STEPS_FEW` | Fewer than `2` non-empty string items in `steps` |
| `warn` | `POC_MISSING` | No `pocs[]` block with `code.trim().length > 10` |
| `warn` | `CVSS_SCOPE_NOTE` | `cvss.S === 'C'` with empty or missing `cvssNotes.S` |
| `warn` | `PROGRAM_RULE` | Advisory emitted by the active adapter's `extraLint(report)` hook |

#### Example (`./core/linter`)

```js
import { GATE_ITEMS, lintReport, redactReport, redactSecrets } from 'bounty-report-studio/core/linter';
import { createReportFromPreset } from 'bounty-report-studio/core/presets';

const raw = redactSecrets('Authorization: Bearer liveDemoSecret1234567890');
const draft = createReportFromPreset('web_api', 'hackerone');
draft.pocs[0].code = 'Authorization: Bearer liveDemoSecret1234567890';

const before = lintReport(draft);
const { report: clean, replacements } = redactReport(draft);
const after = lintReport(clean);

console.log({
  gateItemCount: GATE_ITEMS.length,
  rawReplacements: raw.replacements,
  beforePassed: before.passed,
  redactedCount: replacements,
  afterPassed: after.passed,
  strictPassed: after.strictPassed
});
```

---

### `./core/validate`

Source: [`core/validate.mjs`](../core/validate.mjs) · Schemas: [`schema/report.schema.json`](../schema/report.schema.json), [`schema/profile.schema.json`](../schema/profile.schema.json)

#### Functions

- **`isSafeImageDataUrl(uri: unknown): boolean`**  
  Returns `true` only if `uri` is a non-empty string `<= 15 MiB` (`15 * 1024 * 1024`) that is either one of the 3 `BUILTIN_AVATARS` strings OR matches `/^data:image\/(?:png|jpe?g|webp|gif);base64,[A-Za-z0-9+/]+={0,2}$/i` with no quotes, `<`, `>`, or whitespace. Blocks arbitrary SVGs, `javascript:`, and remote URLs.

- **`sanitizeCodeLang(lang: unknown): string`**  
  Trims and lowercases `lang`; returns it when matching `/^[a-z0-9_+-]{1,24}$/i`, else `'text'`.

- **`validateReport(input: unknown): { valid: boolean, errors: string[] }`**  
  Zero-dependency validator mirroring [`schema/report.schema.json`](../schema/report.schema.json):
  - **Required:** `title` (string, trimmed length `>= 10`), `programId` (key in `PROGRAMS`), `vector` (key in `VECTORS`), `tldr` (string), `cvss` (plain object accepted by `calculateCVSS31()`), `steps` (string array).
  - **Optional (validated when defined):** `dateUtc` (`YYYY-MM-DD`), 18 optional string fields, `cvssNotes` (plain object of strings), `pocs` (array of `{ label: string, code: string, lang?: safeLang }`), `evidence` (array of `{ dataUrl: safeImageDataUrl, caption: string, redacted?: boolean }`), `timeline` (array of `{ date: string, event: string }`), `attest` (plain object with optional booleans `scope`, `minimal`, `noPii`, `cleanup`), `gateChecks` (boolean array).
  - *Note:* `validateReport()` accepts any `sanitizeCodeLang`-safe identifier (`^[a-z0-9_+-]{1,24}$`) for `pocs[].lang` (whereas `report.schema.json` enumerates 14 common languages for strict LLM structured outputs), and permits built-in SVG avatar URIs in addition to raster base64 data URIs via `isSafeImageDataUrl()`.

- **`validateProfile(input: unknown): { valid: boolean, errors: string[] }`**  
  Validates optional profile fields against [`schema/profile.schema.json`](../schema/profile.schema.json): 9 string fields (`name`, `handle`, `role`, `organization`, `website`, `pgp`, `reportPrefix`, `classification`, `dossierTag`), `avatarStyle` (`BUILTIN_AVATARS` key), `avatarDataUrl` (`''` or `isSafeImageDataUrl`), `palette` (`PALETTES` key), `customAccent` (`''` or `#RRGGBB`), `headingFont` (`'pixel' | 'mono' | 'sans'`), and 4 booleans (`showAvatar`, `showGlider`, `showCvss4`, `showAttestation`).

- **`normalizeProfile(raw = {}): Profile`**  
  Returns a complete, safe `Profile` object falling back to `DEFAULT_PROFILE` for invalid/missing/prototype keys and clearing unsafe `avatarDataUrl` or invalid `customAccent` to `''`.

- **`normalizeReport(raw = {}): Report`**  
  Returns a complete, render-safe `Report` object: canonicalizes `cvss` via `calculateCVSS31()` (fallback `{ AV:'N', AC:'L', PR:'N', UI:'N', S:'U', C:'H', I:'N', A:'N' }`), restricts `cvssNotes` to the 8 base metric keys, strips unsafe `evidence` entries, sanitizes `pocs[].lang`, defaults `programId` (`'hackerone'`), `vector` (`'offsec'`), `reportId` (`'BRS-2026-001'`), `title` (`'Untitled Vulnerability Report'`), `dateUtc` (today's UTC date), and `attest.*` (`true`), and coerces `gateChecks` to booleans.

#### Example (`./core/validate`)

```js
import {
  isSafeImageDataUrl,
  normalizeProfile,
  normalizeReport,
  sanitizeCodeLang,
  validateProfile,
  validateReport
} from 'bounty-report-studio/core/validate';

const profCheck = validateProfile({ name: 'Ada', palette: 'cobalt_corp', customAccent: '#38bdf8' });
const safeProf = normalizeProfile({ palette: 'constructor', customAccent: 'invalid' });
const safeRep = normalizeReport({ title: 'Minimal Normalized Draft Example' });
const repCheck = validateReport(safeRep);

console.log({
  profValid: profCheck.valid,
  safePalette: safeProf.palette,
  repValid: repCheck.valid,
  svgAllowed: isSafeImageDataUrl('data:image/svg+xml,<svg onload=alert(1)>'),
  sanitizedLang: sanitizeCodeLang('http\n' + '`'.repeat(3) + 'injected')
});
```

---

### `./core/manifest`

Source: [`core/manifest.mjs`](../core/manifest.mjs)

#### Exports (5)

- **`MANIFEST_SCHEMA_VERSION`** - `'bounty-report-studio.manifest/v1'`.
- **`sha256Hex(input: string | Uint8Array): string`** - Pure-JS zero-dependency FIPS 180-4 SHA-256 returning a 64-char lowercase hex digest (verified 1:1 against Node `node:crypto` and identical inside the offline browser Studio).
- **`canonicalJson(value: unknown): string`** - Deterministic JSON serialization with recursively sorted object keys.
- **`buildEvidenceManifest(rawReport, rawProfile = DEFAULT_PROFILE, options = {}): Manifest`** - Computes deterministic SHA-256 digests over the canonical report (`reportSha256`), every PoC block (`pocs[]`), every visual exhibit (`evidence[]`), optional external attachments (`options.attachments`), and the combined `bundleDigest`.
- **`verifyEvidenceManifest(manifest, rawReport, options = {}): { valid: boolean, mismatches: string[], computedBundleDigest: string }`** - Recomputes and verifies all digests, flagging any tampering or mismatch.

---

### `./core/renderers`

Source: [`core/renderers.mjs`](../core/renderers.mjs)

#### Primary Renderers

- **`renderMarkdown(rawReport, rawProfile = DEFAULT_PROFILE, programIdOverride = null): string`**  
  Normalizes report & profile, resolves `getProgram(programIdOverride || report.programId)`, computes CVSS v3.1, and renders platform-native Markdown with pipe/newline-safe tables, dynamically scaled code fences, `H3` PoC headings (or `<details><summary>` collapsible blocks when `program.collapsibleLongCode === true` and `poc.code.split('\n').length > 18`), program extra rows, exhibit index (`FIG-01..N`), timeline, and optional safe-harbor attestation.

- **`renderLlmPrompt(rawReport, rawProfile = DEFAULT_PROFILE, programIdOverride = null, options = {}): string`**  
  Compiles the active finding/template into a paste-anywhere, program-aware LLM / AI-agent vulnerability disclosure prompt (ChatGPT, Claude, Cursor, Codex, Antigravity, Gemini) embedding the target program's severity scale, CVSS v3.1 reference, payout multipliers, instant rejection traps, 12 strict engineering rules, 16-point `GATE_ITEMS` triage checklist, researcher branding table, and a carefully styled reference report template wrapped in a dynamic `fenceFor()` code block (preventing nested triple-backtick breakouts).
  - **Null & Malformed Safety:** Never throws on `null`, `undefined`, arrays, or non-object `rawReport`, `rawProfile`, or `options`; never mutates `rawReport`; prototype-safe `programIdOverride` lookup via `getProgram()`.
  - **`options` (optional object):**
    - `options.mode`: `'markdown'` (default; any invalid value safely falls back to `'markdown'`) or `'json'`.
      - `'markdown'` embeds the complete styled `renderMarkdown()` reference template and instructs the LLM to output **only** the completed disclosure report matching the exact layout.
      - `'json'` embeds the normalized report JSON and instructs the LLM to output **only** a single valid JSON object conforming to [`schema/report.schema.json`](../schema/report.schema.json) ready for `Load JSON` or `bounty-studio render`.
    - `options.redact`: `boolean` (default `true`). Runs `redactReport(normalized)` before embedding so live JWTs, Bearer tokens, cookies, API keys, and private keys are scrubbed to `<REDACTED_*>` before pasting into an external LLM. Pass `{ redact: false }` to disable scrubbing.
    - `options.includeRawSlot`: `boolean` (default `true`). Appends `## RAW FINDING NOTES & EVIDENCE TO TRANSFORM` ending with `<<< PASTE YOUR RAW NOTES, HTTP TRACES, CRASH DUMPS, CODE SNIPPETS, OR AGENT LOGS HERE >>>`. Pass `{ includeRawSlot: false }` to omit it.

- **`renderStandaloneHtml(rawReport, rawProfile = DEFAULT_PROFILE, options = {}): string`**  
  Renders a complete zero-JS offline `<!doctype html>` dossier with strict CSP `<meta>` (`default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; img-src data:; font-src data:; style-src 'unsafe-inline';`), `noindex,nofollow`, `DOSSIER_CSS`, and A4 `@media print` styling.
  - `options` (optional object; omit or pass `undefined` for defaults - do not pass `null`):
    - `options.theme`: `'dark'` (default) or `'light'`.
    - `options.woff2Base64`: Optional base64-encoded WOFF2 payload for `DotGothic16` (strictly checked against `/^[A-Za-z0-9+/=]+$/`; malformed values are silently ignored to block CSS/HTML injection).

- **`renderDossierInnerHtml(rawReport, rawProfile = DEFAULT_PROFILE): string`**  
  Returns the inner HTML fragment (`<div class="d-top-rail">...<footer class="d-foot">`) rendered inside `<article class="dossier">`.

#### Theme, Asset, and CSS Exports

- **`DOSSIER_CSS`** - `string` stylesheet for `.dossier` (Obsidian Dark, `[data-theme="light"]`, responsive `<= 700px` layout, diff/HTTP token classes).
- **`resolveThemeVars(profile, vector, theme): { v, a, g, c, r, prism, acc, accDim, accBg, headingStack }`** - Resolves palette colors, custom accent overrides, prism gradient, and heading font stack for `'dark' | 'light'` and domain vector (`'ai' | 'offsec' | 're_hw' | 'crypto'`).
- **`buildThemeStyleAttr(profile, vector, theme): string`** - Serializes `resolveThemeVars()` into a semicolon-delimited `--d-*` inline CSS custom-property string for `<article class="dossier" style="...">`.
- **`resolveAvatarSrc(profile): string`** - Returns validated `profile.avatarDataUrl` or the fallback `BUILTIN_AVATARS[profile.avatarStyle]` URI.
- **`hexToRgba(hex, alpha): string`** - Converts `#RRGGBB` (or `RRGGBB`) and `alpha` into `rgba(r,g,b,alpha)` (fallback `rgba(252,188,78,${alpha})`).

#### Escaping and Code Formatting Helpers

- **`escHtml(s): string`** - Escapes `&`, `<`, `>`, and `"` for HTML text and double-quoted attributes.
- **`escMdCell(s): string`** - Flattens `\r`/`\n` to spaces, escapes `\` before `|`, and trims for Markdown tables.
- **`escMdCode(s): string`** - Applies `escMdCell(s)` and wraps in a safe Markdown inline code span whose backtick fence exceeds any internal backtick run (with required padding spaces around leading/trailing backticks).
- **`fenceFor(code): string`** - Linear-time scanner returning a backtick string repeated `max(2, longestBacktickRun) + 1` times (minimum 3 backticks); safe on 150k+ backtick inputs without stack overflow.
- **`formatCodeHtml(code, lang): string`** - Escapes code to HTML with syntax spans for `'diff'` (`d-diff-hdr`, `d-diff-add`, `d-diff-del`) and `'http'` (request/status line and header names up to the first blank line only).

#### Example (`./core/renderers`)

```js
import { createReportFromPreset, DEFAULT_PROFILE } from 'bounty-report-studio/core/presets';
import {
  DOSSIER_CSS,
  buildThemeStyleAttr,
  escHtml,
  escMdCell,
  escMdCode,
  fenceFor,
  formatCodeHtml,
  hexToRgba,
  renderDossierInnerHtml,
  renderLlmPrompt,
  renderMarkdown,
  renderStandaloneHtml,
  resolveAvatarSrc,
  resolveThemeVars
} from 'bounty-report-studio/core/renderers';

const report = createReportFromPreset('web_api', 'hackerone');
const md = renderMarkdown(report, DEFAULT_PROFILE, 'bugcrowd');
const mdPrompt = renderLlmPrompt(report, DEFAULT_PROFILE, 'google_ai_vrp', {
  mode: 'markdown',
  redact: true,
  includeRawSlot: true
});
const jsonPrompt = renderLlmPrompt(report, DEFAULT_PROFILE, 'hackerone', {
  mode: 'json',
  includeRawSlot: false
});
const inner = renderDossierInnerHtml(report, DEFAULT_PROFILE);
const html = renderStandaloneHtml(report, DEFAULT_PROFILE, { theme: 'light' });
const vars = resolveThemeVars(DEFAULT_PROFILE, 'offsec', 'dark');
const styleAttr = buildThemeStyleAttr(DEFAULT_PROFILE, 'offsec', 'dark');

console.log({
  mdHasBugcrowd: md.includes('Bugcrowd'),
  mdPromptReady: mdPrompt.includes('Google AI VRP') && mdPrompt.includes('<<< PASTE YOUR RAW'),
  jsonPromptClean: jsonPrompt.includes('Output Mode:** `JSON`') && !jsonPrompt.includes('<<< PASTE YOUR RAW'),
  innerHasMasthead: inner.includes('d-masthead'),
  htmlHasCsp: html.includes("default-src 'none'"),
  cssLength: DOSSIER_CSS.length,
  accent: vars.acc,
  styleHasHead: styleAttr.includes('--d-head:'),
  avatarIsDataUri: resolveAvatarSrc(DEFAULT_PROFILE).startsWith('data:image/'),
  rgba: hexToRgba('#48d8fc', 0.5),
  escapedHtml: escHtml('<img "x">'),
  escapedCell: escMdCell('a|b\nc'),
  escapedCode: escMdCode('a`b'),
  fence: fenceFor('`'.repeat(3) + 'js\n1\n' + '`'.repeat(3)),
  httpFormatted: formatCodeHtml('GET / HTTP/2\nHost: example.com\n\nBody: raw', 'http').includes('d-diff-add')
});
```

---

### `./core/sarif`

Source: [`core/sarif.mjs`](../core/sarif.mjs)

#### Exports (11)

- **`SARIF_SCHEMA_URI`** - `'https://json.schemastore.org/sarif-2.1.0.json'`.
- **`SARIF_VERSION`** - `'2.1.0'`.
- **`BORESIGHT_DRAFT_SCHEMA`** - `'xonoxitron.bounty-report-studio.draft.v1'`.
- **`MAX_SARIF_BYTES`** - `16 * 1024 * 1024` (16 MiB default parser cap).
- **`MAX_SARIF_RESULTS`** - `500` (default max results imported per invocation).
- **`parseSarif(sarifInput: string | object, options = {}): object`** - Parses and validates OASIS SARIF 2.1.0 with NUL-byte rejection and size bounds.
- **`importSarifToReports(sarifInput: string | object, options = {}): { reports: Report[], skipped: number, summary: object }`** - Converts OASIS SARIF 2.1.0 findings from `BORESIGHT`, `METAMORPH`, `IRONFORGE`, `SHEARWALL`, Semgrep, CodeQL, Trivy, or Nuclei into schema-validated, auto-redacted (`redact !== false`), CVSS-scored disclosure drafts preserving CWE, CVE (including `rule.fullDescription.text`), CISA KEV / `kevPriority` / `cisa-kev`, EPSS, exact FIRST.org CVSS v3.1 & v4.0 MacroVector scores, `rule.help.markdown`, `regulations`, `logicalLocations`, `kind: "review"`, `h1_precedents`, `empirical_median_bounty_usd`, `codeFlows`, and `fixes`.
- **`isBoresightDraft(obj: unknown): boolean`** - Returns `true` iff `obj` is a plain object with `schema === BORESIGHT_DRAFT_SCHEMA`.
- **`importBoresightDraft(draftInput: string | object, options = {}): { report: Report, sourceEngine: string, schema: string, redactedSecrets: number, priorArtCount: number, empiricalPayoutUsd: object, empiricalCvss: object }`** - Natively ingests `xonoxitron.bounty-report-studio.draft.v1` JSON (emitted by `boresight export bounty-report-studio`) into a schema-validated, auto-redacted `BountyReportStudioFinding`.
- **`renderSarif(rawReportOrReports, rawProfile = DEFAULT_PROFILE, options = {}): object`** - Compiles one or more validated reports into deterministic OASIS SARIF 2.1.0 (auto-redacted by default, `ruleIndex`, `semanticVersion`, `invocations`, exact CVSS v4.0 properties, and SHA-256 `partialFingerprints`).
- **`renderSarifJson(rawReportOrReports, rawProfile = DEFAULT_PROFILE, options = {}): string`** - Pretty-printed JSON string wrapper around `renderSarif()`.

---

## End-to-End Pipeline Example

A self-contained ESM workflow combining all 6 subpaths (seed preset -> detect & scrub secrets -> validate -> compute CVSS -> render Markdown & offline HTML):

```js
import { calculateCVSS31 } from 'bounty-report-studio/core/cvss31';
import { getProgram } from 'bounty-report-studio/core/programs';
import { DEFAULT_PROFILE, createReportFromPreset } from 'bounty-report-studio/core/presets';
import { lintReport, redactReport } from 'bounty-report-studio/core/linter';
import { normalizeProfile, validateProfile, validateReport } from 'bounty-report-studio/core/validate';
import { renderLlmPrompt, renderMarkdown, renderStandaloneHtml } from 'bounty-report-studio/core/renderers';

// 1. Validate & normalize a custom researcher profile
const rawProfile = { ...DEFAULT_PROFILE, name: 'Jordan Lee', handle: '@jlee', palette: 'cobalt_corp', reportPrefix: 'SEC' };
const profCheck = validateProfile(rawProfile);
if (!profCheck.valid) throw new Error(profCheck.errors.join('; '));
const profile = normalizeProfile(rawProfile);

// 2. Seed finding from preset and simulate an accidentally pasted live token
const draft = createReportFromPreset('ai_agentic', 'google_ai_vrp', profile);
draft.pocs[1].code = '{"Authorization": "Bearer liveLeakedTokenExample987654321"}';

// 3. Lint catches the secret blocker; redactReport scrubs it deterministically
const preLint = lintReport(draft, draft.programId);
const { report: cleanReport, replacements } = redactReport(draft);
const postLint = lintReport(cleanReport, cleanReport.programId);
const schemaCheck = validateReport(cleanReport);

if (!schemaCheck.valid || !postLint.strictPassed) {
  throw new Error(`Gate failed: ${JSON.stringify({ schemaCheck, postLint })}`);
}

// 4. Compute CVSS v3.1 & render deliverables
const cvss = calculateCVSS31(cleanReport.cvss);
const program = getProgram(cleanReport.programId);
const markdown = renderMarkdown(cleanReport, profile, program.id);
const llmPrompt = renderLlmPrompt(cleanReport, profile, program.id, { mode: 'markdown', redact: true });
const htmlDossier = renderStandaloneHtml(cleanReport, profile, { theme: 'dark' });

console.log({
  reportId: cleanReport.reportId,
  program: program.name,
  cvss: `${cvss.score} (${cvss.tier})`,
  preLintPassed: preLint.passed,
  secretsScrubbed: replacements,
  postLintReadiness: postLint.readiness,
  markdownBytes: Buffer.byteLength(markdown, 'utf8'),
  promptBytes: Buffer.byteLength(llmPrompt, 'utf8'),
  htmlBytes: Buffer.byteLength(htmlDossier, 'utf8')
});
```

---

## Related Documentation

- [`CLI_REFERENCE.md`](./CLI_REFERENCE.md) - Command-line flags, exit codes, piping, PDF export, and `serve` hardening
- [`AGENTIC_WORKFLOWS.md`](./AGENTIC_WORKFLOWS.md) - Native STDIO MCP `2025-11-25` server (14 tools, 3 resources) and agent workflows
- [`WEB_STUDIO_GUIDE.md`](./WEB_STUDIO_GUIDE.md) - Offline browser workbench and `profile.json` customization guide
- [`SECURITY_REDACTION.md`](./SECURITY_REDACTION.md) - Offline CSP, XSS defenses, and credential-redaction rulebook
- [`PROGRAMS_MATRIX.md`](./PROGRAMS_MATRIX.md) - 12 bug bounty platform adapters and `extraLint` rules
- [`PLAYBOOK.md`](./PLAYBOOK.md) - Triage and payout-maximization field guide
- [`README.md`](../README.md) - Project overview and quickstart
