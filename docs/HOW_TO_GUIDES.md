# How-To Cookbook (5 End-to-End Workflows)

Practical, step-by-step recipes for **Bounty Report Studio v1.3.0** covering offline manual drafting, paste-anywhere AI prompting, custom researcher/team branding, autonomous MCP pipelines, and CI/CD disclosure gates. Every button label, CLI flag, exit code, and MCP tool call matches v1.3.0 verbatim.

## Contents

| Guide | Workflow | Surface | Time |
| :--- | :--- | :--- | :--- |
| [Guide 1](#guide-1-zero-to-submission-in-5-minutes-offline-web-studio) | **Zero-to-Submission in 5 Minutes (Offline Web Studio)** | Browser (`file://` or `serve`) | ~5 min |
| [Guide 2](#guide-2-1-click-copy-prompt-with-any-ai-agent) | **1-Click `Copy Prompt` with Any AI Agent (ChatGPT, Claude, Cursor, Codex, Gemini)** | Web Studio + CLI | ~2 min |
| [Guide 3](#guide-3-customizing-your-researcher-or-security-team-brand) | **Customizing Your Researcher or Security Team Brand (`profile.json`)** | Web Studio + CLI + MCP | ~3 min |
| [Guide 4](#guide-4-autonomous-bug-bounty-pipeline-via-native-mcp-server) | **Autonomous Bug Bounty Pipeline via Native MCP Server** | MCP (`mcp/server.mjs`) | ~5 min |
| [Guide 5](#guide-5-cicd-security-team-disclosure-gate) | **CI/CD Security-Team Disclosure Gate (GitHub Actions & Local Scripting)** | CLI + GitHub Actions | ~5 min |

---

## Guide 1: Zero-to-Submission in 5 Minutes (Offline Web Studio)

**Goal:** Turn raw vulnerability evidence into a redacted, triage-gated Markdown submission and a print-ready A4 PDF dossier without sending a single byte over the network.

**Prerequisites:** Any modern browser. Node.js (`>= 18`) is optional (needed only if you prefer `npm run serve` over `file://`).

### Step 1 - Launch the Offline Web Studio

Choose either launch mode:

- **Direct `file://` (Zero Install):** Double-click [`dist/bounty-report-studio.html`](../dist/bounty-report-studio.html) in your file manager. The single-file bundle (~277 KB) enforces strict build-time SHA-256 `script-src` and `connect-src 'none'`.
- **Hardened Loopback Server:** Run from the repository root:

```bash
npm run serve
# -> Bounty Report Studio v1.3.0 running locally at http://127.0.0.1:4180/ (100% offline, zero telemetry)
```

**Expected topbar status:** `v1.3.0`, green `100% OFFLINE · ZERO TELEMETRY`, live `TRIAGE GATE XX%`, and `AUTOSAVED LOCAL`.

### Step 2 - Choose a Domain Preset and Program Adapter

1. In the topbar preset strip, click the matching domain preset: **`Web / API`**, **`AI / VRP`**, **`Binary / RE`**, **`Crypto / ZKP`**, **`Mobile`**, or **`Blank`**. For an API authorization bug, click **`Web / API`** (toast: `Loaded preset: Web / API / Cloud`).
2. In the topbar **Program Adapter** dropdown (next to **`Split`**; mirrored inside `Dossier`), select your target platform - for example **`HackerOne`**, **`Bugcrowd VRT`**, **`Intigriti`**, **`Google AI VRP`**, **`Microsoft MSRC`**, or **`Immunefi`** (toast: `Program adapter: HackerOne`).
3. Keep the **`Split`** view mode active so the live A4 dossier preview updates beside the editor as you type (switch to **`Edit`** for distraction-free writing or **`Preview`** for full-width layout review).

### Step 3 - Fill Core Finding Fields and Auto-Parse CVSS v3.1

1. In the **`Dossier`** tab, complete **Target & Scope Ledger** (`Executive Title` following `[Class] in [Component] Allows [Impact]`, `Affected Asset / Scope`, `Version / Build / Commit`, `Reproducibility`, `Blast Radius`, `Vulnerability Class / CWE`), then refine sections `0x00` through `0x07` using **`+ Step`**, **`+ PoC Block`**, and **`+ UTC Event`**.
2. Switch to the **`CVSS 3.1`** tab (or press `ArrowRight` while focused on the `Dossier` tab).
3. In **Quick-Paste Vector Parser**, paste a FIRST.org CVSS v3.1 vector string and click **`Apply`**:

```text
CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N
```

**Expected result:**
- Toast confirms `Applied CVSS v3.1 vector`.
- All 8 segmented base metrics (`AV:N`, `AC:L`, `PR:L`, `UI:N`, `S:C`, `C:H`, `I:N`, `A:N`) auto-populate.
- The CVSS hero updates live to **`7.7`** with **`HIGH · P2 (High) · MSRC Important`** and **`Exploitability: 3.11 | Impact: 3.99`** (switching the Program Adapter to **`Intigriti`** also maps the dossier severity badge and Markdown row to **`High`**).
- Enter a 1-line factual justification under **`Scope (S)`** whenever `S:C` is selected (clears the `CVSS_SCOPE_NOTE` advisory), and optionally paste a `CVSS:4.0/...` reference string under **CVSS v4.0 Reference (Optional)**.

### Step 4 - Attach a Burp Screenshot and Burn In Permanent `[REDACTED]` Masks

1. Switch back to **`Dossier`** and scroll to **`0x05 Proof of Concept & Exhibits`**.
2. Attach your Burp Suite or browser screenshot via any of the 3 input methods:
   - **Clipboard paste:** Copy the screenshot and press **`Ctrl+V`** (or **`Cmd+V`**) anywhere in the Studio (automatically ignored when pasting plain text into an input/textarea or when the redaction modal is open).
   - **Drag & Drop:** Drag one or more PNG/JPG/WebP/GIF files onto the dropzone.
   - **Browse:** Click the dropzone (or focus it and press `Enter` / `Space`).
3. **Expected result:** The Studio unconditionally rasterizes the image to PNG via an offscreen `<canvas>` (stripping EXIF/GPS metadata, neutralizing SVG active content, capping width at `1600px`), registers **`FIG-01`**, and shows toast `Added exhibit FIG-01`.
4. Click **`Redact`** on `FIG-01` to open **`EXHIBIT REDACTION TOOL // BURN-IN OBSIDIAN MASK`**.
5. Click and drag rectangles (`> 6px × 6px`) over `Authorization` headers, cookies, victim emails, or tenant IDs. Each drag draws a solid `#000000` obsidian box with a `#ff5c5c` border and centered `[REDACTED]` stamp. Use **`Undo Box (N)`** to pop the last rectangle if needed.
6. Click **`Burn Redaction & Save`**.

**Expected result:**
- Toast confirms `Redaction burned permanently into exhibit pixels`.
- The redaction masks are flattened directly into the PNG pixel buffer (non-reversible - not a CSS overlay), `FIG-01` gains the **`[REDACTED]`** label, and keyboard focus returns to the `Redact` button.

### Step 5 - Run 1-Click Auto-Redact and Pass the 16-Point Triage Gate

1. Open the **`Gate (12/16)`** tab (live count updates automatically).
2. Under **Secret & Triage Linter**, inspect any red blocker (`!`) or amber advisory (`*`) cards, then click **`Auto-Redact Secrets`**.
   - **Expected toast:** `Auto-redacted <N> secret(s)` (or `No live secrets found to redact`). All detected JWTs, Bearer/Basic/Token headers, API keys, cloud keys, session cookies, query/form tokens, and PEM/PGP private keys are replaced with closed `<REDACTED_*>` placeholders.
3. Review the active **`<Program> // Playbook`** (Payout Multipliers and Instant Rejection Traps) and check off your verified items in **16-Point Submission Flight Check**.

**Expected gate state:** `[PASS] Zero secret leaks, zero hype language, and all <Program> triage rules satisfied.` and a green **`TRIAGE GATE 100%`** pill in the topbar.

### Step 6 - Export Platform Markdown and Full-Bleed A4 PDF

1. **Platform Markdown:**
   - Click **`Copy MD`** to copy program-adapted Markdown directly to your clipboard (includes automatic `execCommand('copy')` and file-download fallback on `file://`).
   - Or click **`.MD`** to save `<dateUtc>_<reportId>_<programId>_<TIER>.md` (for example, `2026-12-14_BRS-2026-001_hackerone_HIGH.md`).
2. **Dark or Light A4 PDF:**
   - Click **`Dark`** (**Obsidian Dark**) or **`Light`** (**Boardroom Light**) in the topbar.
   - Click **`Export PDF`** (or press `Ctrl+P` / `Cmd+P` - works even while in **`Edit`** mode). In the browser print dialog, enable **Background graphics** and disable browser headers/footers. The Studio sets `document.title` to the sanitized report slug so your PDF defaults to a clean filename.
3. **Standalone HTML & Reusable JSON:**
   - Click **`.HTML`** for a standalone, zero-JS offline HTML dossier (`default-src 'none'`).
   - Click **`Save JSON`** to save a schema-validated finding JSON that loads 1:1 in the CLI and MCP server.

> **Pro Tips:**
> - `localStorage` is isolated per origin (`file://` vs. `http://127.0.0.1:4180`). Use **`Save JSON`** / **`Load JSON`** and **`Brand` -> `Export` / `Import`** to transfer drafts across origins.
> - Large base64 PNG screenshots can hit browser `localStorage` limits (~5 MB); if the topbar switches to `STORAGE FULL (USE SAVE JSON)`, your in-memory draft stays intact - immediately click **`Save JSON`**.
> - Automated linting scans `evidence[].caption`, not image pixels (no OCR). Visually verify every attached screenshot before exporting; see [`SECURITY_REDACTION.md`](./SECURITY_REDACTION.md#6-explicit-scope-limitations-what-still-requires-human-review).

---

## Guide 2: 1-Click `Copy Prompt` with Any AI Agent

**Goal:** Turn messy raw research notes, HTTP captures, crash dumps, or agent logs into a submission-ready, program-aligned report using **ChatGPT, Claude, Cursor, Codex, Antigravity, or Gemini** - and optionally round-trip structured JSON straight back into the Web Studio or CLI PDF renderer.

### Option A - 1-Click `Copy Prompt` in the Offline Web Studio

1. Open [`dist/bounty-report-studio.html`](../dist/bounty-report-studio.html) (or `npm run serve`), choose your domain preset (e.g., **`AI / VRP`**), select your target **Program Adapter** (e.g., **`Google AI VRP`**), and ensure your active identity is set in the **`Brand`** tab.
2. Click **`Copy Prompt`** (right beside **`Copy MD`** in the topbar).
3. **What happens automatically:**
   - Runs `redactReport()` without mutating your in-memory draft so live secrets in the active workspace are scrubbed before leaving your browser.
   - Compiles a self-contained prompt containing the target program's severity scale, payout multipliers, instant rejection traps, 12 strict engineering rules, the 16-point triage gate, your active branding table, a complete styled Markdown reference template wrapped in a dynamic `fenceFor()` code fence, and a raw evidence paste slot.
   - **Expected toast:** `Copied paste-ready LLM prompt (Google AI VRP)` - or `Copied LLM prompt (Google AI VRP) - <N> secret(s) auto-redacted` if secrets were scrubbed (falls back to downloading `<slug>_prompt.md` if clipboard permissions are blocked).
4. Paste into **ChatGPT, Claude, Cursor, Codex, Antigravity, or Gemini**, replace the bottom marker with your sanitized raw notes/traces, and submit:

```text
<<< PASTE YOUR RAW NOTES, HTTP TRACES, CRASH DUMPS, CODE SNIPPETS, OR AGENT LOGS HERE >>>
```

5. The model returns the completed, carefully styled Markdown report matching the exact layout, headings, CVSS rationale table, PoC folding rules, and safe-harbor attestation for your selected platform.

### Option B - Generate Prompts from the Unix CLI (`--format prompt`)

CLI `--format prompt` auto-redacts live secrets **by default** (`--redact` defaults to `true` for `prompt`; pass `--redact=false` only if you intentionally disable it).

```bash
# Generate an auto-redacted, paste-ready Markdown-mode prompt for Google AI VRP
node cli/bounty-studio.mjs init --preset ai_agentic --program google_ai_vrp \
  | node cli/bounty-studio.mjs render --format prompt --program google_ai_vrp - -o drafts/prompt-md.md
```

**Expected `STDERR` + prompt header:**

```text
Wrote .../drafts/prompt-md.md (<bytes> bytes)
```

```markdown
# BOUNTY REPORT STUDIO - LLM / AGENT VULNERABILITY DISCLOSURE PROMPT

> **Output Mode:** `MARKDOWN` | **Draft Secret Redaction:** `ENABLED (<REDACTED_*>)` | **Paste Target:** ChatGPT · Claude · Cursor · Codex · Antigravity · Gemini
```

### Round-Trip Workflow - `--prompt-mode json` Back Into Studio or CLI PDF

When you want the LLM to emit a strict `schema/report.schema.json` JSON object so you can import it into the Web Studio (to add burn-in redacted screenshots) or compile Markdown/HTML/PDF via CLI:

1. **Generate a JSON-mode prompt:**

```bash
# Keep the <<< PASTE YOUR RAW ... >>> slot for interactive chat UIs:
node cli/bounty-studio.mjs init --preset web_api --program hackerone \
  | node cli/bounty-studio.mjs render --format prompt --prompt-mode json --program hackerone - -o drafts/prompt-json.md

# Or omit the slot (--raw-slot=false) when appending raw evidence programmatically:
node cli/bounty-studio.mjs init --preset web_api --program hackerone \
  | node cli/bounty-studio.mjs render --format prompt --prompt-mode json --raw-slot=false - -o drafts/prompt-json-noslot.md
```

2. **Run in your AI assistant:** Paste `drafts/prompt-json.md`, drop your sanitized raw notes into the `<<< PASTE YOUR RAW ... >>>` slot, and save the returned JSON object to `drafts/ai-finding.json`.
3. **Round-trip into Web Studio:** Click **`Load JSON`** in the topbar and select `drafts/ai-finding.json`. The Studio validates the JSON (`validateReport()`), populates every editor field and CVSS toggle, and lets you attach/redact screenshots before clicking **`Export PDF`**.
4. **Or round-trip directly through the CLI (redact -> strict lint -> render MD / HTML / PDF):**

```bash
# Save your LLM's JSON reply as drafts/ai-finding.json
# (To test this round-trip immediately, seed it from the bundled reference finding:)
mkdir -p drafts
cp agent-skills/prompt-templates/example-finding.json drafts/ai-finding.json

# 1. Deterministically scrub any live tokens, cookies, or keys in the returned JSON
node cli/bounty-studio.mjs redact drafts/ai-finding.json --json-report -o drafts/ai-finding.clean.json

# 2. Enforce strict schema + secret-leak + program triage gate (exits 0 on pass)
node cli/bounty-studio.mjs lint drafts/ai-finding.clean.json --program hackerone --strict

# 3. Compile platform Markdown, zero-JS HTML dossier, and full-bleed A4 PDF
node cli/bounty-studio.mjs render drafts/ai-finding.clean.json --program hackerone --format md -o drafts/submission.md
node cli/bounty-studio.mjs render drafts/ai-finding.clean.json --program hackerone --format html --theme dark -o drafts/dossier.html
node cli/bounty-studio.mjs render drafts/ai-finding.clean.json --program hackerone --format pdf --theme light -o drafts/dossier.pdf
```

> **Pro Tips:**
> - `--format pdf` invokes a local Chrome/Chromium binary (override via `CHROME_PATH`); if Chrome is unavailable on a headless box, render `--format html` and print to PDF in any browser.
> - Scrub raw HTTP captures with `node cli/bounty-studio.mjs redact raw-trace.txt` **before** pasting them into any cloud LLM so unprefixed credentials or session headers never enter third-party chat history.
> - Combine `--profile profiles/me.local.json` with `--format prompt` so the LLM automatically bakes your researcher handle, report ID prefix, website, and classification watermark into the generated report.

---

## Guide 3: Customizing Your Researcher or Security Team Brand

**Goal:** Build one portable, gitignored `profiles/me.local.json` identity (name, handle, logo/SVG mark, palette or custom `#RRGGBB` accent, typography, watermarks) and apply it identically across the **Offline Web Studio**, **Unix CLI (`--profile`)**, and **Native MCP Server (`profile`)**.

### Step 1 - Configure Identity, Logo, Palette, and Typography in Web Studio

1. Open the Web Studio and switch to the **`Brand`** tab.
2. Under **Researcher / Team Identity**, customize:
   - **`Display Name`**, **`Handle`**, **`Role / Title`**, **`Organization`** *(shown in the masthead whenever non-empty and not `"Independent"`)*, **`Website / Portfolio`**, **`PGP / Encrypted Contact Note`**, **`Header Dossier Tag`**, and **`Classification Watermark`**.
   - **`Report ID Prefix`** *(e.g., `RLA`)*: editing this live-updates the active `Report ID` in `Dossier` whenever it starts with the previous prefix + `-` (e.g., `BRS-2026-001` -> `RLA-2026-001`).
3. Under **Avatar / Team Logo**, choose either:
   - **Built-in Geometric Avatar:** `Prism Glider (Hacker Emblem)` (`prism_glider`), `Hexagonal Lattice` (`hex_badge`), or `Minimal Verified Shield` (`minimal_shield`).
   - **Custom Image / Team Logo:** Click **`Upload Custom Image`** (PNG, JPG, WebP, or SVG). The Studio center-crops locally to `128×128` via `<canvas>` (stripping EXIF and neutralizing SVG scripts) and embeds it as a `data:image/webp;base64,...` (or PNG) URI. Click **`Use SVG Mark`** anytime to revert.
4. Under **Palette & Typography**:
   - Select one of the **5 curated palettes** (each ships tuned **Obsidian Dark** and **Boardroom Light** color stops across all 4 domain vectors):
     - `v4_prism` - **V4 Shell Zero (Prism)** *(default)*
     - `mono_noir` - **Monochrome Editorial**
     - `cobalt_corp` - **Cobalt Enterprise**
     - `phosphor_crt` - **Phosphor Matrix**
     - `crimson_ops` - **Crimson Red-Team**
   - *(Optional)* Set **`Custom Accent Override (Optional #RRGGBB)`** via the color picker or hex box (e.g., `#00d4ff`) to synthesize a custom accent and top-rail prism gradient; click **`Reset`** to return to vector-adaptive palette colors.
   - Select **`Heading Typography`**: `pixel` (**DotGothic16 (Pixel Cyber)**, embedded offline WOFF2), `mono` (**Technical Monospace**), or `sans` (**Clean Editorial Sans**).
   - Toggle masthead/footer options: **`Show Researcher Avatar / Logo in Masthead`**, **`Show Geometric Emblem in Footer`**, **`Display CVSS v4.0 Reference Pill`**, and **`Include Safe-Harbor & Ethical Attestation`**.

### Step 2 - Export to Gitignored `profiles/me.local.json` (or Scaffold via CLI)

- **From Web Studio:** Click **`Export`** in **Researcher / Team Identity** (downloads `bounty-studio-profile.json`, toast: `Exported customizable profile.json (works with CLI & MCP!)`) and save it as `profiles/me.local.json`.
- **From CLI:** Generate a starter profile directly:

```bash
node cli/bounty-studio.mjs profile-init -o profiles/me.local.json
```

Example customized `profiles/me.local.json` conforming strictly to [`schema/profile.schema.json`](../schema/profile.schema.json):

```json
{
  "name": "Kira Vance",
  "handle": "@kvance-sec",
  "role": "Principal Security Researcher",
  "organization": "Redline AppSec",
  "website": "redline-sec.example.test",
  "pgp": "PGP: 0xABCD...1234 (Encrypted Comms Available)",
  "reportPrefix": "RLA",
  "classification": "CONFIDENTIAL // COORDINATED DISCLOSURE",
  "dossierTag": "REDLINE // VULNERABILITY DISCLOSURE DOSSIER",
  "avatarStyle": "hex_badge",
  "avatarDataUrl": "",
  "palette": "cobalt_corp",
  "customAccent": "#38bdf8",
  "headingFont": "mono",
  "showAvatar": true,
  "showGlider": true,
  "showCvss4": true,
  "showAttestation": true
}
```

> **Privacy guardrail:** [`.gitignore`](../.gitignore) automatically excludes `profiles/*.local.json`, `*.local.json`, `drafts/`, `private/`, and `*.pdf`, and [`package.json`](../package.json) omits `profiles/` from `npm pack` - so personal logos, PGP fingerprints, and handles stay strictly local.

### Step 3 - Reuse the Exact Same Brand Across Web Studio, CLI, and MCP

1. **Web Studio:** Click **`Brand` -> `Import`** and load `profiles/me.local.json` (validated via `validateProfile()`, toast: `Imported profile: Kira Vance`). Click **`Reset Profile Defaults`** anytime to restore `DEFAULT_PROFILE`.
2. **Unix CLI (`--profile`):**

```bash
# Seed a finding using your custom reportPrefix (RLA-2026-...)
node cli/bounty-studio.mjs init --preset web_api --program hackerone \
  --profile profiles/me.local.json -o drafts/branded-finding.json

# Render branded Markdown, Boardroom Light HTML dossier, and LLM prompt
node cli/bounty-studio.mjs render drafts/branded-finding.json --format md \
  --profile profiles/me.local.json -o drafts/branded.md

node cli/bounty-studio.mjs render drafts/branded-finding.json --format html --theme light \
  --profile profiles/me.local.json -o drafts/branded.html

node cli/bounty-studio.mjs render drafts/branded-finding.json --format prompt --program hackerone \
  --profile profiles/me.local.json -o drafts/branded-prompt.md
```

3. **Native MCP Server (`profile`):** Pass the parsed `profiles/me.local.json` JSON object as the `profile` parameter to `render_markdown`, `render_html_dossier`, or `render_llm_prompt`:

```json
{
  "report": { "...": "validated finding object" },
  "programId": "hackerone",
  "theme": "light",
  "profile": {
    "name": "Kira Vance",
    "handle": "@kvance-sec",
    "organization": "Redline AppSec",
    "palette": "cobalt_corp",
    "customAccent": "#38bdf8",
    "headingFont": "mono",
    "avatarStyle": "hex_badge"
  }
}
```

> **Pro Tips:**
> - Inspect the exact profile contract anytime via `node cli/bounty-studio.mjs schema profile` or MCP resource `bounty://schema/profile`.
> - For `avatarDataUrl` inside hand-edited JSON, use `""` or a strict base64 raster URI (`data:image/(png|jpeg|jpg|webp|gif);base64,...`, `<= 15 MiB`); arbitrary SVG data URIs are rejected by `validateProfile()`.

---

## Guide 4: Autonomous Bug Bounty Pipeline via Native MCP Server

**Goal:** Connect any MCP-capable coding/security agent directly to Bounty Report Studio's zero-dependency STDIO server (`mcp/server.mjs`) and execute a complete 6-call disclosure pipeline from program discovery to final artifacts.

### Step 1 - Register the Native MCP Server in Your Agent Host

Replace `/abs/path/to/bounty-report-studio` with the absolute path to your local clone (requires only Node.js `>= 18`, zero `npm install`):

| Host | Registration Command or Config File |
| :--- | :--- |
| **Claude Code** | `claude mcp add bounty-report-studio -- node /abs/path/to/bounty-report-studio/mcp/server.mjs` *(or `.mcp.json` / `~/.claude.json`)* |
| **Cursor** | `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global) |
| **Codex** | `codex mcp add bounty-report-studio -- node /abs/path/to/bounty-report-studio/mcp/server.mjs` *(or `~/.codex/config.toml`)* |
| **Antigravity** | `~/.gemini/antigravity/mcp_config.json` |
| **Windsurf** | `~/.codeium/windsurf/mcp_config.json` |

Standard JSON MCP configuration (Claude Code, Cursor, Antigravity, Windsurf):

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

Codex TOML configuration (`~/.codex/config.toml`):

```toml
[mcp_servers.bounty-report-studio]
command = "node"
args = ["/abs/path/to/bounty-report-studio/mcp/server.mjs"]
```

Verify handshake and all 12 tools locally over STDIO:

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | node mcp/server.mjs
```

### Step 2 - Run the 6-Call Autonomous Disclosure Chain

A disciplined autonomous agent follows this exact 6-step tool chain (and can also read MCP resources `bounty://schema/report`, `bounty://schema/profile`, and `bounty://playbook` for rules and schemas):

#### Call 1 - `list_programs` (Load Platform Severity & Traps)

```json
{ "name": "list_programs", "arguments": {} }
```

**Expected result:** JSON array of all 12 adapters including `severityScale`, `payoutMultipliers`, and `rejectionTraps` (for example, `google_ai_vrp` highlights multi-run reproducibility and approval-gate bypasses while rejecting policy-only jailbreaks).

#### Call 2 - `redact_secrets` (Sanitize Raw Evidence First)

Scrub raw HTTP/agent logs **before** populating the report object (also accepts `{ "report": { ... } }` to scrub a full finding object):

```json
{
  "name": "redact_secrets",
  "arguments": {
    "text": "POST /v1/agent/run HTTP/2\nAuthorization: Bearer syntheticBearerToken1234567890\nCookie: theme=dark; session=syntheticSessionCookie9876543210\n"
  }
}
```

**Expected result (`content[0].text`):**

```json
{
  "text": "POST /v1/agent/run HTTP/2\nAuthorization: Bearer <REDACTED_TOKEN>\nCookie: theme=dark; session=<REDACTED_COOKIE>\n",
  "replacements": 2
}
```

#### Call 3 - `get_report_template` (Seed Schema-Valid Structure)

```json
{
  "name": "get_report_template",
  "arguments": { "preset": "ai_agentic", "programId": "google_ai_vrp" }
}
```

**Expected result:** A deep-cloned starter finding conforming to [`schema/report.schema.json`](../schema/report.schema.json) with today's UTC `dateUtc`, `programId: "google_ai_vrp"`, `vector: "ai"`, and 16 initialized `gateChecks`.

#### Call 4 - `calculate_cvss31` (Verify Exact FIRST.org Math)

```json
{
  "name": "calculate_cvss31",
  "arguments": { "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N" }
}
```

**Expected result (`content[0].text`):**

```json
{
  "metrics": { "AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "H", "I": "L", "A": "N" },
  "score": "8.2",
  "scoreNum": 8.2,
  "tier": "HIGH",
  "cssClass": "d-sev-high",
  "vrt": "P2 (High)",
  "msrc": "Important",
  "intigriti": "High",
  "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
  "impact": "4.72",
  "exploitability": "2.84"
}
```

#### Call 5 - `lint_report` (Self-Repair Triage Gate Loop)

Populate the finding JSON with your verified evidence and call `lint_report`:

```json
{
  "name": "lint_report",
  "arguments": {
    "report": { "...": "populated finding object" },
    "programId": "google_ai_vrp"
  }
}
```

**Repair loop exit condition:** Repeat edits until `schema.valid === true`, `errCount === 0`, and `warnCount === 0` (`strictPassed === true`). Notice that schema errors and lint findings are returned inside a normal `CallToolResult` JSON payload (not `isError: true`) so agents can inspect `findings[]` and self-correct cleanly.

#### Call 6 - Compile Final Deliverables (`render_markdown` / `render_html_dossier` / `render_llm_prompt`)

All three MCP render tools run `redactReport()` automatically by default (`autoRedact: true`):

- **Portal Markdown (`render_markdown`):**

```json
{
  "name": "render_markdown",
  "arguments": {
    "report": { "...": "validated finding object" },
    "programId": "google_ai_vrp",
    "autoRedact": true
  }
}
```

- **Executive Zero-JS HTML Dossier (`render_html_dossier`):**

```json
{
  "name": "render_html_dossier",
  "arguments": {
    "report": { "...": "validated finding object" },
    "programId": "google_ai_vrp",
    "theme": "light",
    "autoRedact": true
  }
}
```

- **Downstream Agent / Human Review Prompt (`render_llm_prompt`):**

```json
{
  "name": "render_llm_prompt",
  "arguments": {
    "report": { "...": "validated finding object" },
    "programId": "google_ai_vrp",
    "mode": "markdown",
    "autoRedact": true,
    "includeRawSlot": false
  }
}
```

### Runnable End-to-End 6-Call MCP Smoke Test

Execute the entire 6-call MCP chain live against `mcp/server.mjs` from the repository root:

```bash
node --input-type=module <<'EOF'
import { spawnSync } from 'node:child_process';

function rpc(id, method, params) {
  return JSON.stringify({ jsonrpc: '2.0', id, method, params });
}

// Phase 1: list_programs -> redact_secrets -> get_report_template -> calculate_cvss31
const phase1 = [
  rpc(1, 'initialize', { protocolVersion: '2025-03-26' }),
  JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
  rpc(2, 'tools/call', { name: 'list_programs', arguments: {} }),
  rpc(3, 'tools/call', {
    name: 'redact_secrets',
    arguments: { text: 'Authorization: Bearer syntheticBearerToken1234567890\nCookie: session=syntheticSessionCookie9876543210' }
  }),
  rpc(4, 'tools/call', { name: 'get_report_template', arguments: { preset: 'ai_agentic', programId: 'google_ai_vrp' } }),
  rpc(5, 'tools/call', { name: 'calculate_cvss31', arguments: { vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N' } })
].join('\n') + '\n';

const r1 = spawnSync(process.execPath, ['mcp/server.mjs'], { input: phase1, encoding: 'utf8' });
if (r1.status !== 0) throw new Error(r1.stderr || 'Phase 1 failed');
const out1 = r1.stdout.trim().split('\n').map(l => JSON.parse(l));
const programs = JSON.parse(out1[1].result.content[0].text);
const redacted = JSON.parse(out1[2].result.content[0].text);
const template = JSON.parse(out1[3].result.content[0].text);
const cvss = JSON.parse(out1[4].result.content[0].text);

// Phase 2: lint_report -> render_markdown -> render_html_dossier -> render_llm_prompt
const phase2 = [
  rpc(6, 'tools/call', { name: 'lint_report', arguments: { report: template, programId: 'google_ai_vrp' } }),
  rpc(7, 'tools/call', { name: 'render_markdown', arguments: { report: template, programId: 'google_ai_vrp' } }),
  rpc(8, 'tools/call', { name: 'render_html_dossier', arguments: { report: template, programId: 'google_ai_vrp', theme: 'light' } }),
  rpc(9, 'tools/call', { name: 'render_llm_prompt', arguments: { report: template, programId: 'google_ai_vrp', mode: 'markdown', includeRawSlot: false } })
].join('\n') + '\n';

const r2 = spawnSync(process.execPath, ['mcp/server.mjs'], { input: phase2, encoding: 'utf8' });
if (r2.status !== 0) throw new Error(r2.stderr || 'Phase 2 failed');
const out2 = r2.stdout.trim().split('\n').map(l => JSON.parse(l));
const lint = JSON.parse(out2[0].result.content[0].text);
const md = out2[1].result.content[0].text;
const html = out2[2].result.content[0].text;
const prompt = out2[3].result.content[0].text;

console.log({
  programs: programs.length,
  redactedSecrets: redacted.replacements,
  cvss: `${cvss.score} ${cvss.tier}`,
  strictPassed: lint.strictPassed,
  readiness: lint.readiness,
  markdownBytes: Buffer.byteLength(md),
  htmlHasZeroJsCsp: html.includes("default-src 'none'") && !html.includes('<script'),
  promptReady: prompt.startsWith('# BOUNTY REPORT STUDIO')
});
EOF
```

**Expected output:**

```js
{
  programs: 12,
  redactedSecrets: 2,
  cvss: '8.2 HIGH',
  strictPassed: true,
  readiness: 89,
  markdownBytes: ...,
  htmlHasZeroJsCsp: true,
  promptReady: true
}
```

> **Pro Tips:**
> - `mcp/server.mjs` auto-detects both newline-delimited JSON-RPC and LSP `Content-Length` framing, supports JSON-RPC 2.0 batching, and enforces bounded memory limits (`8 KB` headers, `32 MiB` message body).
> - Drop [`agent-skills/SKILL.md`](../agent-skills/SKILL.md) into your agent's skill directory so it enforces impact-first titles, `<REDACTED_*>` hygiene, and the 16-point triage checklist automatically. See [`AGENTIC_WORKFLOWS.md`](./AGENTIC_WORKFLOWS.md) for the full MCP contract and provider structured-output caveats.

---

## Guide 5: CI/CD Security-Team Disclosure Gate

**Goal:** Automatically block unredacted secrets, hype language, schema drift, and missing program-specific triage evidence in a private security-team disclosure repository - and compile sanitized Markdown, HTML, and A4 PDF review artifacts on every pull request.

### Step 1 - Understand CLI Exit Codes (`0`, `1`, `2`)

| Exit Code | Meaning | Triggered By |
| :---: | :--- | :--- |
| **`0`** | **Pass** | Schema valid, `0` secret blockers (`passed === true`), and `0` warnings under `--strict` (`strictPassed === true`). |
| **`1`** | **Gate / Validation Failure** | Schema error, secret leak (`errCount > 0`), advisory warning under `--strict` (`warnCount > 0`), invalid CVSS vector, invalid `--profile`, or headless Chrome failure. |
| **`2`** | **Usage / Prerequisite Error** | Unknown flag/command/program/format/theme, invalid `--bool=<val>` (not `true`/`false`), missing `-o` or missing Chrome binary on `--format pdf`, or interactive TTY with no file argument. |

### Step 2 - Run a Local Gate & Multi-Artifact Build Script

Save or run this script against any directory of finding JSON files (example below seeds a gitignored `drafts/reports/` staging folder first):

```bash
set -euo pipefail

mkdir -p drafts/reports drafts/out
cp agent-skills/prompt-templates/example-finding.json drafts/reports/brs-2026-001.json

shopt -s nullglob
files=(drafts/reports/*.json)
if [ "${#files[@]}" -eq 0 ]; then
  echo "No finding JSON files found in drafts/reports/" >&2
  exit 1
fi

for f in "${files[@]}"; do
  base="$(basename "$f" .json)"
  echo "==> Strict triage gate: $f"
  # Use `--` before "$f" so filenames starting with `-` are never parsed as flags
  node cli/bounty-studio.mjs lint --strict -- "$f"

  # Machine-readable audit trail (JSON to STDOUT)
  node cli/bounty-studio.mjs lint --strict --json -- "$f" > "drafts/out/${base}.lint.json"

  # Compile sanitized Markdown and Boardroom Light zero-JS HTML
  node cli/bounty-studio.mjs render --redact --format md -o "drafts/out/${base}.md" -- "$f"
  node cli/bounty-studio.mjs render --redact --format html --theme light -o "drafts/out/${base}.html" -- "$f"

  # Optional A4 PDF export when local Chrome/Chromium is available
  if command -v google-chrome >/dev/null 2>&1 || command -v chromium >/dev/null 2>&1 || [ -n "${CHROME_PATH:-}" ]; then
    node cli/bounty-studio.mjs render --redact --format pdf --theme light -o "drafts/out/${base}.pdf" -- "$f"
  fi
done
```

**Expected `lint` output per clean finding:**

```text
Program:   HackerOne (hackerone)
Schema:    VALID
Readiness: 100% (0 blockers, 0 advisories)
  [PASS] Ready for submission.
```

### Step 3 - Verify Your Gate Actively Blocks Secret Leaks

Always test the negative path so you know CI catches leaks with exit code `1` and recovers to `0` after deterministic redaction:

```bash
# Create a finding containing a synthetic leaked Bearer token
node -e '
  const fs = require("node:fs");
  const r = JSON.parse(fs.readFileSync("agent-skills/prompt-templates/example-finding.json", "utf8"));
  r.pocs[0].code += "\nAuthorization: Bearer syntheticLeakyToken1234567890";
  fs.mkdirSync("drafts", { recursive: true });
  fs.writeFileSync("drafts/leaky.json", JSON.stringify(r, null, 2));
'

# 1. Confirm lint fails with exit code 1 on the leaked token
if node cli/bounty-studio.mjs lint --strict drafts/leaky.json; then
  echo "UNEXPECTED PASS" >&2; exit 1
else
  echo "Gate correctly blocked leak (exit code: $?)"
fi

# 2. Deterministically scrub and verify strict gate now exits 0
node cli/bounty-studio.mjs redact drafts/leaky.json --json-report -o drafts/leaky.clean.json
node cli/bounty-studio.mjs lint --strict drafts/leaky.clean.json
```

**Expected output:**
- First `lint` prints `[ERR] [SECRET LEAK RISK] Possible live credential detected in Authorization header. Replace with <REDACTED_TOKEN>.` and exits **`1`**.
- `redact --json-report` prints `Redacted 1 sensitive pattern(s) across report JSON.` to `STDERR`.
- Second `lint --strict` prints `[PASS] Ready for submission.` and exits **`0`**.

### Step 4 - Automate in GitHub Actions (`.github/workflows/disclosure-gate.yml`)

Drop this workflow into a **private** security-team disclosure repository containing your finding JSONs under `reports/` (zero `npm install` step required):

```yaml
name: Security Disclosure Triage Gate

on:
  push:
    paths: ['reports/**/*.json']
  pull_request:
    paths: ['reports/**/*.json']
  workflow_dispatch:

permissions:
  contents: read

jobs:
  disclosure-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: 22

      - name: Strict schema, secret-leak & program triage gate
        shell: bash
        run: |
          set -euo pipefail
          shopt -s globstar nullglob
          files=(reports/**/*.json)
          if [ "${#files[@]}" -eq 0 ]; then
            echo "No finding JSON files under reports/."
            exit 0
          fi
          for f in "${files[@]}"; do
            echo "::group::Linting $f"
            node cli/bounty-studio.mjs lint --strict -- "$f"
            echo "::endgroup::"
          done

      - name: Compile sanitized Markdown, HTML & A4 PDF artifacts
        shell: bash
        run: |
          set -euo pipefail
          mkdir -p out
          shopt -s globstar nullglob
          for f in reports/**/*.json; do
            rel="${f#reports/}"
            slug="${rel%.json}"
            slug="${slug//\//__}"
            # Optional: append `--profile team-profile.json` for shared org branding
            node cli/bounty-studio.mjs render --redact --format md -o "out/${slug}.md" -- "$f"
            node cli/bounty-studio.mjs render --redact --format html --theme light -o "out/${slug}.html" -- "$f"
            # ubuntu-latest ships Google Chrome; CLI auto-adds --no-sandbox when CI=true
            node cli/bounty-studio.mjs render --redact --format pdf --theme light -o "out/${slug}.pdf" -- "$f"
          done

      - name: Upload sanitized review dossiers
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: sanitized-disclosure-dossiers
          path: out/
          retention-days: 7
```

> **Pro Tips:**
> - **Private repositories only:** Never push undisclosed vulnerability JSONs or upload CI artifacts in a public repository.
> - **Explicit `--redact` on CLI renders:** Unlike `--format prompt` and MCP renderers (which auto-redact by default), CLI `render --format md|html|pdf|json` only redacts when you pass `--redact` or run `redact --json-report` beforehand - always include `--redact` in CI scripts.
> - **Program-specific CI rules:** Six adapters (`google_vrp`, `google_ai_vrp`, `openai_bounty`, `msrc`, `apple_bounty`, `immunefi`) enforce extra program checks under `--strict` (e.g., `openai_bounty` requires `>= 50%` reproducibility; `immunefi` requires offline local-fork proof and funds-at-risk language). See [`PROGRAMS_MATRIX.md`](./PROGRAMS_MATRIX.md#2-exact-program-specific-validation-rules-extralint) for all 10 exact trigger rules.
> - **Override program per target:** Add `--program <id>` to both `lint` and `render` when preparing multi-vendor coordinated disclosures from a single canonical finding JSON.

---

## Related Documentation

- [`WEB_STUDIO_GUIDE.md`](./WEB_STUDIO_GUIDE.md) - Complete Web Studio UI, burn-in screenshot redaction, keyboard shortcuts, and branding reference
- [`CLI_REFERENCE.md`](./CLI_REFERENCE.md) - All 12 `bounty-studio` subcommands, flags, exit codes, piping, and loopback server hardening
- [`AGENTIC_WORKFLOWS.md`](./AGENTIC_WORKFLOWS.md) - Native MCP server tools (8), resources (3), framing contract, and LLM structured-output caveats
- [`PROGRAMS_MATRIX.md`](./PROGRAMS_MATRIX.md) - All 12 program adapters, severity scales, collapsible code behavior, and `extraLint` triggers
- [`SECURITY_REDACTION.md`](./SECURITY_REDACTION.md) - Offline CSP architecture, ReDoS guarantees, credential rulebook, and human-review boundaries
- [`API_REFERENCE.md`](./API_REFERENCE.md) - Programmatic zero-dependency Node.js ESM API (`core/*`)
- [`PLAYBOOK.md`](./PLAYBOOK.md) - 15-second triage framework and payout-maximization field guide
- [`README.md`](../README.md) - Project overview and quickstart
