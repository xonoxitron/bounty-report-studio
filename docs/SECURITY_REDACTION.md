# Security Architecture & Secret-Redaction Rulebook

Authoritative security model, offline Content Security Policy (CSP), XSS/breakout hardening, linear-time `O(n)` ReDoS guarantees, and complete credential-redaction specification for **Bounty Report Studio v1.3.0**.

For vulnerability disclosure instructions regarding Bounty Report Studio itself, see [`SECURITY.md`](../SECURITY.md).

---

## 1. Offline-First Architecture & Content Security Policy

Bounty Report Studio runs **100% locally** with zero runtime dependencies, zero telemetry, and zero outbound network requests. Every surface enforces a deny-by-default security boundary.

### Built-In CSP Directives Comparison

| Directive | Web Studio (`dist/bounty-report-studio.html`) | Exported Zero-JS HTML Dossier (`renderStandaloneHtml`) | Security Effect |
| :--- | :--- | :--- | :--- |
| `default-src` | `'none'` | `'none'` | Denies all unlisted resource types (frames, media, workers, manifests, XHR/fetch fallback). |
| `base-uri` | `'none'` | `'none'` | Blocks `<base href>` injection hijacking relative URL resolution. |
| `form-action` | `'none'` | `'none'` | Blocks `<form>` submission exfiltration to any origin. |
| `object-src` | `'none'` | `'none'` | Disables legacy `<object>`, `<embed>`, and `<applet>` plugin execution. |
| `img-src` | `'self' data: blob:` | `data:` | Permits embedded raster data URIs and local canvas/blob handling while blocking remote `http(s)://` tracking pixels. |
| `font-src` | `data:` | `data:` | Permits only the embedded offline `DotGothic16` WOFF2 font (`data:font/woff2;base64,...`). |
| `style-src` | `'unsafe-inline'` | `'unsafe-inline'` | Permits embedded CSS and dynamic theme CSS variables; blocks external stylesheet loads. |
| `script-src` | `'sha256-<build-hash>'` | *(omitted - inherits `default-src 'none'`)* | **Web Studio:** Allows *only* the exact inline script verified at build time (zero `'unsafe-inline'`). **HTML Dossier:** Zero JavaScript execution permitted. |
| `connect-src` | `'none'` | *(omitted - inherits `default-src 'none'`)* | Hard-blocks `fetch()`, `XMLHttpRequest`, `WebSocket`, `EventSource`, and `sendBeacon()` egress. |

Both HTML outputs also include `<meta name="robots" content="noindex,nofollow">`.

#### Build-Time Script Integrity (`studio/build.mjs`)

1. Rejects any bundled script containing `</script[\s/>]` (HTML5 raw-text end-tag breakout guard) and uses callback `.replace()` substitution so `$&`/`$1` sequences inside core modules never corrupt the bundle.
2. Syntax-checks the assembled JS via `node --check` inside a private `fs.mkdtempSync()` temp directory (cleaned up in `finally`).
3. Computes `sha256` over the exact `<script>` body (`crypto.createHash('sha256').update(scriptBody, 'utf8').digest('base64')`) and injects `'sha256-<digest>'` into `script-src`. `npm test` independently recomputes and verifies this hash against `dist/bounty-report-studio.html`.

### Local Server, PDF & MCP Process Hardening

- **Local Web Studio Server (`bounty-studio serve`, [`cli/bounty-studio.mjs`](../cli/bounty-studio.mjs)):**
  - Binds strictly to loopback `127.0.0.1` (never `0.0.0.0`).
  - Validates the `Host` header against `/^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/i` (`403 Forbidden Host` against DNS rebinding).
  - Restricts HTTP methods to `GET` and `HEAD` (`405 Method Not Allowed`, `Allow: GET, HEAD`).
  - Emits hardening headers on served responses (`200`, `204`, `404`, `500`): `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `Cache-Control: no-store, no-cache, must-revalidate`.
- **Headless PDF Export (`bounty-studio render --format pdf`):** Writes intermediate HTML with `mode: 0o600` inside a private `fs.mkdtempSync()` (`0700` on POSIX) temp directory, passes it via `pathToFileURL()`, enforces a 60-second execution timeout, and removes the temp directory in a `finally` block.
- **MCP STDIO Transport ([`mcp/server.mjs`](../mcp/server.mjs)):** Enforces bounded memory caps (`8 KB` max header block, `32 MiB` max message body), max JSON nesting depth (`32`), NUL-byte (`\u0000`) rejection, path-traversal guards on `resources/read`, and rejects conflicting duplicate `Content-Length` headers (`-32700`).

---

## 2. HTML, Markdown, SVG, Image & Font XSS Hardening

| Attack Surface | Enforcement Location | Mitigation Mechanism |
| :--- | :--- | :--- |
| **HTML & Attribute Injection** | `escHtml()` in [`core/renderers.mjs`](../core/renderers.mjs) | Escapes `&`, `<`, `>`, and `"` across all report fields, profile fields, captions, code blocks, HTTP/diff highlighters, and `<details><summary>` labels. HTTP header highlighting stops after the first blank line so body content is never misclassified. |
| **SVG Script / Tracking Pixel / URI Breakout** | `isSafeImageDataUrl()` in [`core/validate.mjs`](../core/validate.mjs) | Enforces `<= 15 MiB` cap; rejects `"`, `'`, `<`, `>`, and any whitespace; allowlists **only** the 3 static built-in SVG marks (`BUILTIN_AVATARS`) or strict base64 raster URIs (`^data:image/(?:png|jpe?g|webp|gif);base64,[A-Za-z0-9+/]+={0,2}$`). Blocks `javascript:`, `https://`, `data:text/html`, and arbitrary `data:image/svg+xml`. |
| **Exhibit & Avatar Rasterization** | `addImageFile()`, `ingestCustomAvatar()` in [`studio/build.mjs`](../studio/build.mjs) | Browser Studio unconditionally redraws uploaded/pasted exhibits onto `<canvas>` as PNG (max `1600px` wide) and custom avatars as `128×128` WebP/PNG - stripping EXIF/GPS and neutralizing SVG/AVIF/BMP inputs. |
| **Embedded Font CSS Breakout** | `renderStandaloneHtml()` in [`core/renderers.mjs`](../core/renderers.mjs) | Validates `options.woff2Base64` strictly against `/^[A-Za-z0-9+/=]+$/`; malformed/injected payloads are dropped instead of interpolated into `@font-face`. |
| **Markdown Table & Inline Code Breakout** | `escMdCell()`, `escMdCode()` in [`core/renderers.mjs`](../core/renderers.mjs) | `escMdCell()` collapses `\r`/`\n` to spaces and escapes `\` **before** `|` (`\\` then `\|`). `escMdCode()` dynamically sizes backtick delimiters to `maxRun + 1` with CommonMark edge padding. |
| **Markdown Fence & Info-String Injection** | `fenceFor()`, `sanitizeCodeLang()` in [`core/renderers.mjs`](../core/renderers.mjs) & [`core/validate.mjs`](../core/validate.mjs) | `fenceFor()` dynamically emits `maxBacktickRun + 1` backticks (minimum 3) so PoCs containing triple backticks cannot close the fence. `sanitizeCodeLang()` allowlists `/^[a-z0-9_+-]{1,24}$/i` (fallback `text`), and titles/PoC labels strip `[\r\n]+` to prevent heading injection. |
| **`Object.prototype` Key Collisions** | [`core/validate.mjs`](../core/validate.mjs), [`core/programs.mjs`](../core/programs.mjs), [`core/presets.mjs`](../core/presets.mjs), [`core/cvss31.mjs`](../core/cvss31.mjs), [`core/renderers.mjs`](../core/renderers.mjs) | All allowlist lookups (`PROGRAMS`, `VECTORS`, `PALETTES`, `BUILTIN_AVATARS`, `PRESETS`, CVSS maps) use `Object.hasOwn()` or `Object.create(null)`, rejecting `constructor`, `__proto__`, and `toString`. |

---

## 3. Linear-Time `O(n)` ReDoS-Free Guarantees

Every scanner, parser, and Markdown escaper is designed for deterministic linear-time execution on untrusted/adversarial input:

| Component | Implementation | Adversarial Input Guarded |
| :--- | :--- | :--- |
| **PEM / PGP Key Scrubber** (`scrubPemKeys`) | Monotonic `lastIndex` advancement between `PEM_BEGIN_RE` and `PEM_END_RE` (`maxBlock = 32,768` bytes) with `indexOf('\n\n')` fallback for truncated keys - zero `[\s\S]*?` backtracking. | 10,000 repeated `-----BEGIN RSA PRIVATE KEY-----\n` lines execute in `< 150 ms`. |
| **Cookie Line Scrubber** (`scrubCookieLines`) | Splits input by `\n`, gates lines with `COOKIE_MARKER_RE`, then runs single-pass `COOKIE_PAIR_RE` with no overlapping `\s*` quantifiers. | `'Cookie: ' + ' '.repeat(30000) + 'session=...'` executes in `< 150 ms`. |
| **Inline Secret Rules** (`INLINE_SECRET_RULES`) | Horizontal-only whitespace `[ \t]` (no cross-line `\s*` matching), bounded character classes, and lookaround boundaries. | Prevents quadratic whitespace scans and cross-line false positives (e.g., `Authorization:\nNext line prose`). |
| **CVSS v3.1 Vector Parser** (`parseVector31`) | Hard 512-char input cap (`> 512` returns `null`) and linear `split('/')` + `indexOf(':')` parsing. | 50,000 trailing slashes execute in `< 100 ms`. |
| **Markdown Fence & Code Escapers** (`fenceFor`, `escMdCode`) | Iterative `for`-loop scanning `charCodeAt(i) === 96` (no regex backtracking and no `Math.max(...matches)` spread). | 150,000+ consecutive backticks succeed without `RangeError` stack overflow. |

---

## 4. Complete Secret-Redaction Rulebook

[`core/linter.mjs`](../core/linter.mjs) uses the **exact same unified engines** (`scrubPemKeys`, `scrubCookieLines`, `INLINE_SECRET_RULES`) in both `lintReport()` and `redactSecrets()` / `redactReport()`. Every secret flagged as a blocker by `lintReport()` is deterministically scrubbed by `redactReport()` to `0` secret blockers.

### Default-On Redaction Before External LLM Prompting

Because researchers routinely paste generated disclosure prompts into external AI models (ChatGPT, Claude, Cursor, Codex, Antigravity, Gemini), **all four LLM-prompt surfaces auto-redact secrets by default** via `redactReport()` before emitting the prompt:

| Surface | Invocation | Default Redaction Behavior |
| :--- | :--- | :--- |
| **Offline Web Studio** | **`Copy Prompt`** button (`#btnCopyPrompt`) | Always runs `redactReport()` before copying; toast explicitly reports how many secret(s) were auto-redacted. |
| **Unix CLI** | `bounty-studio render --format prompt` | Redacts automatically by default (`--redact` defaults to `true` for `--format prompt`; pass `--redact=false` to disable explicitly). |
| **Native MCP Server** | `render_llm_prompt` tool | `autoRedact` defaults to `true` (pass `autoRedact: false` to disable explicitly). |
| **Programmatic ESM** | `renderLlmPrompt(report, profile, programId, options)` | `options.redact` defaults to `true` (pass `{ redact: false }` to disable explicitly). |

### Execution Order & Scanned Report Fields

1. **Engine order in `redactSecrets()`:** (1) `scrubPemKeys()` -> (2) `scrubCookieLines()` -> (3) `scrubPaymentCards()` (Luhn-checked) -> (4) `INLINE_SECRET_RULES` (`jwt`, `bearer`, `header_apikey`, `api_key`, `connection_uri`, `query_secret`). Replacements use a function callback (`() => args[1]`) so literal `$&`/`$1` sequences in captured prefixes never corrupt text.
2. **Fields scanned & scrubbed by `lintReport()` and `redactReport()`:**
   - **20 top-level string fields:** `reportId`, `program`, `asset`, `version`, `cwe`, `cve`, `reproRate`, `blastRadius`, `title`, `tldr`, `boundary`, `provenImpact`, `businessImpact`, `rootCause`, `rootCauseCode`, `prereqs`, `remediationImmediate`, `remediationDiff`, `remediationArch`, `cvss4`.
   - **Nested collections:** all string values in `cvssNotes`, `steps[]`, `pocs[].label`, `pocs[].code`, `evidence[].caption`, `timeline[].date`, and `timeline[].event`.

### Auto-Detected & Auto-Scrubbed Credential Patterns

| Rule / Engine | Lint Code (`lvl`) | Matched Pattern & Scope | Replacement Placeholder |
| :--- | :--- | :--- | :--- |
| **PEM / PGP / OpenSSH Private Keys** (`scrubPemKeys`) | `SECRET_PRIVATE_KEY` (`err`) | `-----BEGIN (?:RSA \|EC \|OPENSSH \|DSA \|ENCRYPTED \|PGP )?PRIVATE KEY(?: BLOCK)?-----` through matching `-----END ...-----` within `32,768` bytes. **Truncated keys** (missing `END` footer or `> 32,768` bytes) scrub from `BEGIN` to the next blank line (`\n\n`) or end of text. | `<REDACTED_PRIVATE_KEY>` |
| **Session Cookies** (`scrubCookieLines`) | `SECRET_SESSION_COOKIE` (`err`) | Lines containing `Cookie:`, `Set-Cookie:`, or `curl -b` (`-b ` with optional quotes), including inline `curl -H "Cookie: ..."`. Scrubs **all** matching cookie pairs on the same line (preserving non-sensitive cookies like `theme=dark`) for names: `session`, `sessionid`, `jsessionid`, `phpsessid`, `sid`, `auth`, `auth_token`, `access_token`, `refresh_token`, `token`, `jwt`, `connect.sid`, `csrf_token`, `xsrf-token`, `__Secure-<name>`, `__Host-<name>` with value `>= 14` chars of `[A-Za-z0-9%._~+/=-]`. | `<name>=[quote]<REDACTED_COOKIE>` |
| **JWTs (Signed & Unsigned)** (`jwt`) | `SECRET_JWT` (`err`) | `(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*` - catches standard 3-segment signed JWTs and unsigned `alg: "none"` JWTs with an empty signature segment. | `<REDACTED_JWT>` |
| **Authorization / Proxy-Authorization Headers** (`bearer`) | `SECRET_BEARER` (`err`) | Case-insensitive `Authorization:` and `Proxy-Authorization:` (raw HTTP or quoted JSON/Python dict keys/values) with schemes `Bearer`, `Basic`, or `Token` (horizontal whitespace `[ \t]` only) and value `>= 14` chars of `[A-Za-z0-9._~+/=-]`. | `$1<REDACTED_TOKEN>` |
| **API Key & MCP Headers** (`header_apikey`) | `SECRET_HEADER_APIKEY` (`err`) | Case-insensitive `x-api-key`, `api-key`, `x-auth-token`, `x-amz-security-token`, `x-mcp-token`, `x-mcp-api-key`, `x-goog-api-key`, `x-openai-api-key`, `x-anthropic-api-key`, `x-session-token`, `x-csrf-token`, `x-xsrf-token`, `private-token`, and `ocp-apim-subscription-key` (raw HTTP or quoted JSON/Python dict entries, horizontal whitespace `[ \t]`) with value `>= 14` chars of `[A-Za-z0-9._~+/=-]`. | `$1<REDACTED_API_KEY>` |
| **LLM / Cloud / Package / Vault / Age Keys** (`api_key`) | `SECRET_API_KEY` (`err`) | GitHub (`gh[pousr]_`, `github_pat_`), GitLab (`glpat-`), AWS (`AKIA`/`ASIA`), OpenAI/Anthropic (`sk-`, `sk-ant-`, `sk-proj-`, `sk-svcacct-`, `sk-admin-`, `sk-live_`), Stripe (`sk_live_`, `rk_live_`, `whsec_`), Slack (`xox[baprs]-`), Google (`AIza`), Hugging Face (`hf_`), Perplexity (`pplx-`), Groq (`gsk_`), xAI (`xai-`), npm (`npm_`), PyPI (`pypi-AgEI`), DigitalOcean (`dop_v1_`), Databricks (`dapi`), Linear (`lin_api_`), Doppler (`dp.pt.`), SendGrid (`SG.`), Supabase (`sbp_`), Vault (`hvs.`), and Age (`AGE-SECRET-KEY-1`). | `<REDACTED_API_KEY>` |
| **Database / Broker Connection URIs** (`connection_uri`) | `SECRET_CONNECTION_URI` (`err`) | Inline credentials inside `postgres(ql)://`, `mysql://`, `mariadb://`, `mongodb(+srv)://`, `redis(s)://`, or `amqp(s)://` URIs (`user:password@host`, password `>= 8` chars). | `$1<REDACTED_PASSWORD>` |
| **Luhn-Verified Payment Cards** (`scrubPaymentCards`) | `SECRET_PAYMENT_CARD` (`err`) | Visa, Mastercard, Amex, and Discover 13-19 digit PAN candidates verified mathematically via Luhn checksum (zero false positives on random hashes/IDs). | `<REDACTED_CARD>` |
| **URL Query, Fragment & Form Parameters** (`query_secret`) | `SECRET_QUERY_SECRET` (`err`) | Case-insensitive `access_token=`, `id_token=`, `refresh_token=`, `api_key=`, `apikey=`, `client_secret=`, `client_assertion=`, `auth_token=`, `session_token=`, `mcp_token=`, `token=`, or Azure SAS `sig=` preceded by line start (`^`), `?`, `&`, or `#`, with value `>= 16` chars of `[A-Za-z0-9%._~+/=-]`. | `$1<REDACTED_SECRET>` |

### `<REDACTED_*>` Idempotency & Prefix-Bypass Protection

- **Closed Placeholder Grammar:** Only a single closed token matching `/^<REDACTED(?:_[A-Z0-9_-]{1,40})?>$/i` (no internal spaces or newlines) followed immediately by end-of-string or a safe delimiter (`\s ; " ' , & ) } ] \`) counts as already redacted.
- **Strict Idempotency:** Running `redactSecrets()` twice always yields `replacements === 0` on the second pass (`redactSecrets(redactSecrets(x).text).replacements === 0`).
- **No Unclosed-Tag Blindspot:** A malformed tag like `<REDACTED_FAKE Authorization: Bearer <live_token>` does **not** disable detection for tokens later on the line or in the report.
- **Prefix-Bypass Guard:** If live secret characters are appended directly onto a placeholder (e.g., `Authorization: Bearer <REDACTED>liveSecret1234567890`), `REDACTED_GUARD` fails the delimiter check and `REDACTED_OR_*` consumes and replaces the entire combined string with `<REDACTED_TOKEN>`.

---

## 5. Tone, Severity-Hype & Structural Lint Rules

Beyond secret blockers (`err`, `-28` readiness points each), `lintReport()` emits non-blocking advisories (`warn`, `-8` readiness points each; turned into exit code `1` failures under `bounty-studio lint --strict`):

### Tone & Hype Rules (`code: "TONE_HYPE"`, `lvl: "warn"`)

| Pattern (case-insensitive) | Guidance Triggered |
| :--- | :--- |
| `\bcould potentially\b` | State proven impact and objective risk cleanly instead of speculative hedging. |
| `\b(catastrophic\|devastating\|apocalyptic\|total pwnage\|obviously critical)\b` | Remove hype adjectives; calm peer-to-peer engineering tone builds triager trust. |
| `\balert[ \t]*\([ \t]*1[ \t]*\)` | Do not stop at `alert(1)`; demonstrate concrete security boundary impact (e.g., authenticated session or data access). |
| `(?:\b(?:please pay\|deserves?[ \t]+\$)\|(?<![A-Za-z0-9_])\$\d{3,}[ \t]+bounty\b)` | Never demand a specific dollar bounty figure inside the technical submission. |

### Structural & Program-Specific Advisories (`lvl: "warn"`)

| Lint Code | Trigger Condition |
| :--- | :--- |
| `TITLE_SHORT` | Trimmed `title` length `< 28` characters |
| `TLDR_MISSING` | Trimmed `tldr` length `< 40` characters |
| `RCA_MISSING` | Trimmed `rootCause` length `< 30` characters |
| `STEPS_FEW` | Fewer than 2 non-empty strings in `steps[]` |
| `POC_MISSING` | No entry in `pocs[]` with trimmed `code` length `> 10` characters |
| `CVSS_SCOPE_NOTE` | `cvss.S === "C"` (Changed) with empty `cvssNotes.S` |
| `PROGRAM_RULE` | Program-specific validation warnings from [`core/programs.mjs`](../core/programs.mjs) (see [Programs Matrix](./PROGRAMS_MATRIX.md)) |

---

## 6. Explicit Scope Limitations (What Still Requires Human Review)

Automated secret scanning and canvas masking eliminate the most common disclosure leaks, **not** every possible leak. Always verify the following manually before submitting:

1. **Unprefixed, Short, or Custom-Format Secrets:**
   - Values shorter than scanner length thresholds (`< 14` chars in headers/cookies, `< 16` chars in URL/form params).
   - Unprefixed 40-char **AWS Secret Access Keys** (only `AKIA`/`ASIA` Access Key IDs are auto-matched), Azure SAS/connection strings, GCP service-account JSON private strings outside PEM blocks, or proprietary vendor API keys without recognized prefixes.
   - Plaintext passwords in JSON/YAML/SQL/CLI commands (`"password": "..."`, `curl -u user:pass`, `postgres://user:pass@host/db`), custom auth/API-key header names outside the 6 tracked headers (`Authorization`, `Proxy-Authorization`, `x-api-key`, `api-key`, `x-auth-token`, `x-amz-security-token`), and custom cookie names outside the tracked session/auth/CSRF/`__Secure-`/`__Host-` set.
2. **PII & Proprietary Context:** Customer names, email addresses, phone numbers, internal IP addresses/hostnames, tenant UUIDs, or proprietary source code excerpts are domain-dependent and never auto-scrubbed.
3. **Pixels Inside Screenshots (No OCR):** `lintReport()` and `redactReport()` scan `evidence[].caption`, **not** image pixels in `evidence[].dataUrl`. Inspect every screenshot visually and permanently burn black boxes using the Web Studio's [Burn-In Obsidian Mask](./WEB_STUDIO_GUIDE.md#burn-in-obsidian-mask-modal) (or an offline image editor before CLI/MCP ingestion).
4. **Local Storage & Export Files at Rest:** Browser `localStorage` (`bounty_report_studio_v1_draft`) and saved `.json`/`.md`/`.html`/`.pdf` artifacts are stored unencrypted on local disk. Keep drafts inside gitignored `drafts/` or `private/` directories, use full-disk encryption, and clear browser storage on shared machines.
5. **Non-Blocking Web Studio Exports vs. Prompt Auto-Redaction:** Clicking `Copy MD`, `.MD`, `.HTML`, or `Export PDF` in the Browser Studio warns via toast when `errCount > 0` rather than hard-blocking, so work-in-progress drafts remain saveable. By contrast, **`Copy Prompt`**, CLI **`render --format prompt`**, MCP **`render_llm_prompt`**, and ESM **`renderLlmPrompt()`** scrub detected secrets automatically by default before prompt export (while human review still applies for unprefixed secrets and PII above). For automated enforcement in scripts and agents, run `bounty-studio lint --strict` (exits `1` on any blocker or advisory) and keep MCP's `autoRedact: true` default enabled.
6. **Headless Chrome `--no-sandbox` in Containers:** `bounty-studio render --format pdf` adds `--no-sandbox` when `CI=true`, `BRS_CHROME_NO_SANDBOX=1`, UID `0`, or `/.dockerenv` is present ([`cli/bounty-studio.mjs`](../cli/bounty-studio.mjs)). In untrusted multi-tenant environments, render `--format html` instead and print via a sandboxed browser.

---

## Related Documentation

- [Offline Web Studio & Branding Guide](./WEB_STUDIO_GUIDE.md)
- [CLI Reference](./CLI_REFERENCE.md)
- [Agentic Workflows & MCP Server](./AGENTIC_WORKFLOWS.md)
- [Supported Bug Bounty Programs Matrix](./PROGRAMS_MATRIX.md)
- [Security Policy](../SECURITY.md)
