# Offline Web Studio & Branding Guide

Power-user manual for [`dist/bounty-report-studio.html`](../dist/bounty-report-studio.html) (v1.4.0, ~344 KB single-file bundle). Zero external runtime dependencies, zero network calls (`connect-src 'none'`), and full schema/profile/SARIF/Boresight-draft/manifest parity with the [CLI](./CLI_REFERENCE.md) and [MCP Server](./AGENTIC_WORKFLOWS.md).

---

## 1. Launching the Studio

Choose either launch method:

| Method | Command / Action | Notes |
| :--- | :--- | :--- |
| **Direct `file://`** | Double-click [`dist/bounty-report-studio.html`](../dist/bounty-report-studio.html) in any modern browser | Zero Node.js required; runs strictly offline. `Copy MD` and `Copy Prompt` try `navigator.clipboard.writeText()`, fall back to `document.execCommand('copy')` on `file://`, and finally fall back to downloading `<slug>.md` / `<slug>_prompt.md` if clipboard access is blocked. |
| **Local Loopback Server** | `npm run serve` (or `node cli/bounty-studio.mjs serve --port 4180`) | Serves on `http://127.0.0.1:4180/` with `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `Host` validation, and `Cache-Control: no-store`. |

> **Origin note:** Browser `localStorage` is isolated per origin (`file://` vs. `http://127.0.0.1:4180`). Use **Save JSON** / **Load JSON** and **Brand -> Export / Import** to move drafts and profiles across origins or machines.

---

## 2. Workspace Layout, View Modes & Paper Themes

### Topbar Controls

- **Live Telemetry-Free Status Strip:** Displays version (`v1.4.0`), `100% OFFLINE · ZERO TELEMETRY`, live `TRIAGE GATE XX%` readiness badge (red border when secret blockers `> 0`, green at `>= 85%` with `0` blockers, amber otherwise), and autosave state (`AUTOSAVED LOCAL` or `STORAGE FULL (USE SAVE JSON)`). Topbar height is tracked dynamically via `ResizeObserver` so sticky editor tabs never clip when wrapping; on narrow (`<= 1080px`) or short (`<= 560px`) viewports, the topbar unsticks automatically.
- **6 Domain Presets:** `Web / API` (`web_api`), `AI / VRP` (`ai_agentic`), `Binary / RE` (`re_binary`), `Crypto / ZKP` (`crypto_zkp`), `Mobile` (`mobile_app`), and `Blank` (`blank`). Selecting a preset initializes a fresh draft using your active `profile.reportPrefix` and resets the CVSS paste field.
- **Program Adapter Selector (12 Adapters):** Grouped into `<optgroup>` categories (`Managed Platform`, `Flagship Vendor VRP`, `AI / Agentic VRP`, `Web3 & Cryptography`, `Coordinated Disclosure`) and mirrored with the **Program Adapter** select in the `Dossier` tab. See [Programs Matrix](./PROGRAMS_MATRIX.md).

### View Modes (`Split` / `Edit` / `Preview`)

| Mode | Behavior | Best For |
| :--- | :--- | :--- |
| **`Split`** *(default)* | Sticky editor sidebar (`360px`–`475px`) alongside live A4 dossier preview (stacks cleanly to 1 column at `<= 1080px`) | Normal drafting and real-time layout/linter feedback |
| **`Edit`** | Centers the editor (`max-width: 840px`) and hides the preview pane on screen | Focused long-form writing on smaller screens |
| **`Preview`** | Full-width live dossier canvas; hides editor pane | Final visual review before PDF/HTML export |

### Paper Themes (`Obsidian Dark` & `Boardroom Light`)

| Button | Theme Name | Dossier Canvas & Print Background |
| :--- | :--- | :--- |
| **`Dark`** *(default)* | **Obsidian Dark** | `#000000` canvas, `#08080d` cards, `#0c0c13` code blocks, `#f4f4f4` text, dark footer glider, `@page { background: #000000 }` |
| **`Light`** | **Boardroom Light** | `#ffffff` canvas, `#f7f7fa` cards, `#f3f4f8` code blocks, `#0b0b10` text, high-contrast light palette stops, light footer glider, `@page { background: #ffffff }` |

> The Studio editor chrome stays dark; the `Dark` / `Light` toggle governs the dossier preview, Print-to-PDF output, and exported `.HTML` dossier.

---

## 3. Exports & Native Print-to-PDF

All export filenames use a sanitized slug: `<dateUtc>_<reportId>_<programId>_<TIER>` (for example, `2026-12-14_BRS-2026-001_hackerone_HIGH`).

| Action | Output | Behavior & Guardrails |
| :--- | :--- | :--- |
| **`Copy MD`** | Platform-native Markdown (clipboard) | Copies tailored Markdown for the selected program adapter (via Clipboard API -> `execCommand('copy')` fallback); falls back to downloading `<slug>.md` if both fail. |
| **`Copy Prompt`** | Paste-ready LLM disclosure prompt + styled template (clipboard) | Right next to `Copy MD` (`#btnCopyPrompt`). Runs `redactReport()` automatically, compiles `renderLlmPrompt(state, profile, state.programId, { mode: 'markdown', redact: true, includeRawSlot: true })`, copies to clipboard (or downloads `<slug>_prompt.md` if blocked), and shows live toast feedback including any auto-redacted secret count. |
| **`.MD`** | `<slug>.md` | Downloads platform-native Markdown with safe table/fence escaping and program-specific `<details>` collapsing where supported. |
| **`Export PDF`** | Native Browser Print-to-PDF (A4) | Triggers `window.print()` with full-bleed A4 CSS (`@page { size: A4; margin: 10mm; }` and `print-color-adjust: exact`). Temporarily sets `document.title` to `<slug>` for a clean default PDF filename, restoring it on `afterprint` (or after 3 s). |
| **`.HTML`** | `<slug>.html` | Downloads a standalone, **zero-JS** offline HTML dossier (`default-src 'none'`, no `script-src`) with embedded `DotGothic16` WOFF2 font, active Dark/Light theme, and current branding profile. |
| **`.SARIF` / `Import SARIF`** | `<slug>.sarif` | Bi-directional OASIS SARIF 2.1.0 export (auto-redacted) and import directly inside the offline browser (`BORESIGHT`, `METAMORPH`, `IRONFORGE`, `SHEARWALL`, Semgrep, CodeQL). Multi-finding SARIF imports open the **SARIF Findings Switcher** pill bar (`#sarifQueueBar`) so you can inspect, edit, and export every finding (`1..N`) without discarding lower-ranked results. |
| **`SHA-256` / `Verify SHA-256`** | `<slug>.manifest.json` | Exports a deterministic FIPS 180-4 SHA-256 cryptographic evidence manifest (`bounty-report-studio.manifest/v1`) covering canonical report JSON, PoCs, and visual exhibits - and verifies any manifest offline via the 1-click **SHA-256 Evidence Manifest Verifier** modal (`#manifestModal`). |
| **`Save JSON` / `Load JSON`** | `<slug>.json` | Saves/imports schema-validated finding JSON (`validateReport()` + `normalizeReport()`) interoperable 1:1 with `bounty-studio` CLI and MCP tools, and auto-detects native BORESIGHT export drafts (`xonoxitron.bounty-report-studio.draft.v1`). |

### Printing Directly from `Edit` Mode

`@media print` hides `.topbar`, `.editor-pane`, `.preview-toolbar`, `.toast`, and `.modal-bg`, and explicitly overrides `body[data-mode="edit"] .preview-pane { display: block !important; }`. You can click **`Export PDF`** (or press `Ctrl+P` / `Cmd+P`) directly from `Edit` mode without switching back to `Split` or `Preview`.

- **Print Dialog Tip:** Enable **Background graphics** (and disable browser headers/footers) to preserve Obsidian Dark pages and shaded impact cards.
- **Pagination:** Section containers switch to block flow (`display: block !important`) in print so long PoC code blocks paginate cleanly without blank-page jumps, while `break-inside: avoid` protects figures, impact cards, masthead, title block, prerequisites, and attestation lists.
- **Non-Blocking Secret Warning:** `Copy MD`, `.MD`, `.HTML`, and `Export PDF` run `lintReport()` first. If any secret blockers exist (`errCount > 0`), a warning toast alerts you to review the `Gate` tab and click **`Auto-Redact Secrets`**.

### 1-Click `Copy Prompt` (Paste-Anywhere AI Agent Workflow)

Click **`Copy Prompt`** (`#btnCopyPrompt`, right beside `Copy MD` in `.action-bar`) whenever you want an external LLM or AI coding agent (**ChatGPT, Claude, Cursor, Codex, Antigravity, Gemini**) to transform messy raw research notes into a finished, platform-aligned report matching Bounty Report Studio's exact formatting:

1. **Select Preset, Program & Brand:** Pick your target platform (e.g., `Google AI VRP`, `HackerOne`, `Immunefi`), optional domain preset, and active researcher profile (`Brand` tab).
2. **Click `Copy Prompt`:** The Studio runs `redactReport(state)` automatically (without mutating your in-memory draft) and builds the full prompt via `renderLlmPrompt(state, profile, state.programId, { mode: 'markdown', redact: true, includeRawSlot: true })` containing:
   - Target program severity scale, CVSS v3.1 reference, payout multipliers, and instant rejection traps.
   - 12 strict engineering/triage rules + the 16-point `GATE_ITEMS` checklist.
   - Active researcher branding table (`name`, `handle`, `role`, `organization`, `website`, `pgp`, `reportPrefix`, `classification`, `dossierTag`).
   - Complete styled Markdown reference template wrapped in a dynamic `fenceFor()` code fence (nested triple backticks never break the prompt).
   - A raw evidence intake slot (`<<< PASTE YOUR RAW NOTES, HTTP TRACES, CRASH DUMPS, CODE SNIPPETS, OR AGENT LOGS HERE >>>`).
3. **Verify Toast Feedback:**
   - Clean draft: `Copied paste-ready LLM prompt (<shortName>)`
   - Draft contained live secrets: `Copied LLM prompt (<shortName>) - <N> secret(s) auto-redacted`
   - Restricted clipboard fallback (downloads `<slug>_prompt.md`): `Downloaded paste-ready LLM prompt (<shortName>)` or `Downloaded LLM prompt (<shortName>) - <N> secret(s) auto-redacted`
4. **Paste Anywhere:** Paste directly into your AI assistant, replace the `<<< PASTE YOUR RAW NOTES... >>>` marker with your sanitized raw notes/traces, and receive a publication-ready disclosure report matching the exact layout. *(Need structured JSON output to re-import via `Load JSON`? Use CLI `render --format prompt --prompt-mode json` or MCP `render_llm_prompt` with `mode: "json"`.)*

---

## 4. Editor Tabs, CVSS v3.1 & Triage Gate

### Tab 1 - `Dossier`

Covers the Target & Scope Ledger (`Report ID`, `Date (UTC)`, `Program / Vendor`, `Program Adapter`, `Domain Vector`, `Reproducibility`, `Affected Asset / Scope`, `Version / Build / Commit`, `Blast Radius`, `Vulnerability Class / CWE`, `Executive Title`) plus sections `0x00` through `0x07`:

- **`0x00` Summary & `0x01` Boundary:** 2–3 sentence TL;DR and explicit trust boundary / ASCII attack flow.
- **`0x02` Impact Analysis:** Strictly separates **Proven Impact (Controlled Canary)** from **Business & Security Risk**.
- **`0x03` Root Cause Analysis:** Technical explanation plus optional vulnerable code/decompiled snippet.
- **`0x04` Steps to Reproduce:** Prerequisites plus dynamic numbered steps (`+ Step`, `Up`, `Dn`, `Del`). Moving a step preserves keyboard focus on the moved control.
- **`0x05` Proof of Concept & Exhibits:** Dynamic PoC blocks (`+ PoC Block`) with 14 base language selectors (`http`, `bash`, `python`, `json`, `solidity`, `c`, `diff`, `text`, `javascript`, `typescript`, `rust`, `go`, `sql`, `yaml`) - with colorized `diff` and `http` header rendering (stopping at the blank body separator) - plus visual exhibit uploads.
- **`0x06` Recommended Remediation:** Immediate fix, optional unified patch diff, and defense-in-depth/regression guidance.
- **`0x07` Timeline & Safe Harbor:** `+ UTC Event` inserts the current `YYYY-MM-DD HH:MM UTC` timestamp; 4 Safe-Harbor attestation checkboxes (`scope`, `minimal`, `noPii`, `cleanup`).

### Tab 2 - `CVSS 3.1/4.0`

- **Official FIRST.org CVSS v3.1 Calculator:** Uses integer-based Appendix A `Roundup` (`core/cvss31.mjs`) to compute base score (`0.0`–`10.0`), Exploitability & Impact subscores, severity tier (`NONE` / `LOW` / `MEDIUM` / `HIGH` / `CRITICAL`), and cross-platform alignments (Bugcrowd VRT `P1`–`P5`, MSRC severity, and Intigriti tier when `intigriti` is active).
- **Quick-Paste Vector Auto-Parser:** Paste any `CVSS:3.1/...` OR `CVSS:4.0/...` vector string into **Quick-Paste Vector Parser** and click **`Apply`**.
  - Accepts case-insensitive `CVSS:3.1/` vectors (with valid Temporal/Environmental suffixes) OR full `CVSS:4.0/` Base/Threat/Environmental/Supplemental vectors.
  - Rejects `CVSS:2.0`, `CVSS:3.0`, empty `//` segments, duplicate keys, unknown keys, or strings longer than 512 chars.
- **Base Metrics & Rationale:** Clicking any segmented metric button updates the score live and preserves button focus. Each metric has a 1-line factual justification input rendered in Section `0x02`'s rationale table (especially checked for `S:C`).
- **Live FIRST.org CVSS v4.0 MacroVector Scorer:** Enter any `CVSS:4.0/...` string under **CVSS v4.0 MacroVector Scorer** (`core/cvss40.mjs`) to compute the live official 0.0–10.0 MacroVector score, severity tier, nomenclature (`CVSS-B`/`BT`/`BE`/`BTE`), and `EQ1`–`EQ6` code (`#cvss4Status`). Invalid vectors display an inline error banner with `aria-invalid="true"` instead of silently dropping your input, and valid vectors render a live scored pill in the dossier header and Markdown table (controlled by **Brand -> Display CVSS v4.0 Reference Pill**).

### Tab 3 - `Gate (X/16)`

- **Live Secret & Triage Linter:** Runs the unified `core/linter.mjs` engine across every report field, showing blocker (`!`) and advisory (`*`) cards. Click **`Auto-Redact Secrets`** to deterministically scrub all detected tokens, cookies, API keys, and private keys in one pass. See [Security & Redaction Reference](./SECURITY_REDACTION.md).
- **Program Playbook:** Displays the selected program's severity scale, payout multipliers, and instant rejection traps.
- **16-Point Submission Flight Check:** Interactive checklist (`gateChecks`, initialized to 12/16 on presets) combined with linter findings into the `0`–`100%` readiness score: `round(gatePct * 0.45 + max(0, 55 - (errCount * 28 + warnCount * 8)))`.

---

## 5. Visual Exhibits & Burn-In Obsidian Mask Redaction

### Uploading Exhibits (3 Input Methods)

Attach screenshots in **`Dossier` -> `0x05 Proof of Concept & Exhibits`**:

1. **Drag & Drop:** Drop one or more image files onto the dropzone.
2. **Click / Keyboard Browse:** Click the dropzone (or focus it and press `Enter` / `Space`) to select multiple `image/*` files.
3. **Global Clipboard Paste (`Ctrl+V` / `Cmd+V`):** Paste screenshot images from anywhere in the Studio. Paste is automatically ignored when the Redaction Modal is open, or when pasting plain text into a focused `<input type="text">` or `<textarea>`.

### Unconditional Local PNG Rasterization

Every uploaded or pasted exhibit is unconditionally drawn to an offscreen HTML `<canvas>` and re-encoded via `canvas.toDataURL('image/png')` before entering report state (`studio/build.mjs`):

- **Metadata Stripping:** Eliminates EXIF, GPS coordinates, camera/OS tags, and ancillary chunks.
- **Active-Content Neutralization:** Converts SVG, AVIF, BMP, JPEG, WebP, or GIF into static raster PNG pixels and validates the output with `isSafeImageDataUrl()` (rejecting non-image MIME types or unsafe data URIs).
- **Automatic Downscaling:** Caps exhibit width at `1600px` (preserving aspect ratio) to keep localStorage, JSON, HTML, and PDF exports fast and crisp.

### Burn-In Obsidian Mask Modal

Click **`Redact`** on any attached exhibit (`FIG-01..N`) to launch the **Exhibit Redaction Tool**:

| Feature | Behavior |
| :--- | :--- |
| **Mouse & Touch Drag** | Uses Pointer Events (`pointerdown` left-button for mouse, `setPointerCapture`, `pointermove`, `pointerup`, `pointercancel`) with `touch-action: none` to prevent mobile page scrolling. Coordinates clamp strictly inside the canvas bounds. |
| **Mask Rendering** | Drags larger than `6px × 6px` draw a solid `#000000` obsidian box with a `#ff5c5c` border and centered `[REDACTED]` monospace stamp (when box exceeds `64×scale` × `18×scale` px). |
| **Zero-Box Guard** | Both **`Undo Box`** and **`Burn Redaction & Save`** remain `disabled` until at least one box is drawn (plus a runtime guard toast if empty). |
| **Undo (`Undo Box (N)`)** | Shows live box count and pops the most recent mask box (LIFO) before burning. |
| **Permanent Pixel Burn-In** | **`Burn Redaction & Save`** flattens masks directly into the exhibit PNG pixels (`rCanvas.toDataURL('image/png')`), overwriting the original `dataUrl` permanently (not a reversible CSS overlay), marks the figure `redacted: true` (`[REDACTED]` badge), and returns focus to that exhibit's `Redact` button. |
| **Focus Trap & Close Controls** | Opens with focus on **`Close`**. `Tab` / `Shift+Tab` wraps strictly across enabled modal buttons. Press **`Escape`**, click **`Close`**, or click the dark **backdrop** outside the dialog to dismiss without saving and restore focus to the triggering `Redact` button. |

---

## 6. Autosave, Quota Fallback & Keyboard Navigation

### `localStorage` Autosave & Quota Fallback

- **Storage Keys:** Active finding saves to `bounty_report_studio_v1_draft`; researcher profile saves to `bounty_report_studio_v1_profile`.
- **Safe Boot Recovery:** Saved drafts are validated with `validateReport()` and normalized via `normalizeReport()` on load; corrupted or incompatible drafts fall back cleanly to the default `web_api` (`hackerone`) preset.
- **Quota Fallback:** Because embedded base64 PNG exhibits can exceed browser `localStorage` limits (~5 MB per origin), any `QuotaExceededError` is caught cleanly without losing your in-memory draft: the topbar status changes to `STORAGE FULL (USE SAVE JSON)` and a toast advises backing up via **`Save JSON`**.

### Keyboard Shortcuts & Accessibility

| Context | Key(s) | Action |
| :--- | :--- | :--- |
| **Editor Tabs** (`role="tablist"`, roving `tabindex`) | `ArrowRight` / `ArrowLeft` | Switch and focus next/previous tab (wraps across `Dossier`, `CVSS 3.1`, `Gate`, `Brand`) |
| **Editor Tabs** | `Home` / `End` | Jump to first (`Dossier`) or last (`Brand`) tab |
| **Exhibit Dropzone** (focused) | `Enter` or `Space` | Open native image file picker |
| **Workspace** (outside plain-text paste) | `Ctrl+V` / `Cmd+V` | Paste clipboard screenshot directly as a rasterized exhibit |
| **Redaction Modal** | `Tab` / `Shift+Tab` | Cycle focus strictly within enabled modal buttons |
| **Redaction Modal** | `Escape` | Cancel redaction, close modal, restore focus to `Redact` button |
| **Browser Print** | `Ctrl+P` / `Cmd+P` | Print formatted A4 dossier from any view mode (including `Edit`) |

UI transitions automatically disable under `@media (prefers-reduced-motion: reduce)`.

---

## 7. Customization & Branding (`Brand` Tab & `profile.json`)

Every visual identity parameter lives in a single portable JSON contract defined in [`schema/profile.schema.json`](../schema/profile.schema.json) and enforced by `validateProfile()` / `normalizeProfile()` in [`core/validate.mjs`](../core/validate.mjs).

### Identity, Watermark & Toggle Fields

| Field | Default (`DEFAULT_PROFILE`) | Purpose |
| :--- | :--- | :--- |
| `name` | `"Jane Doe"` | Masthead & footer researcher/team display name |
| `handle` | `"@researcher"` | Handle shown in masthead, footer, and Markdown header |
| `role` | `"Security Researcher"` | Professional title in masthead metadata line |
| `organization` | `"Independent"` | Displayed in masthead when set to any non-empty value other than `"Independent"` |
| `website` | `"researcher.example.com"` | Portfolio/advisory domain in masthead, footer, and Markdown |
| `pgp` | `"PGP: 0x0000...0000 (Encrypted Comms Available)"` | Encrypted contact note in masthead |
| `reportPrefix` | `"BRS"` | Prefix for generated report IDs (`[A-Za-z0-9_-]`). Editing this in the `Brand` tab live-updates the active `Report ID` when it starts with the previous prefix + `-` (e.g., `BRS-2026-001` -> `ACME-2026-001`). |
| `dossierTag` | `"VULNERABILITY DISCLOSURE DOSSIER"` | Top-left dossier rail label |
| `classification` | `"CONFIDENTIAL // PRIVATE SUBMISSION"` | Top-right & footer classification watermark |
| `showAvatar` | `true` | Toggle researcher avatar/logo in dossier masthead |
| `showGlider` | `true` | Toggle geometric glider emblem in dossier footer |
| `showCvss4` | `true` | Toggle CVSS v4.0 reference pill in HTML & row in Markdown (when `report.cvss4` is set) |
| `showAttestation` | `true` | Toggle Safe-Harbor & Ethical Handling Attestation in HTML & Markdown |

### All 5 Curated Color Palettes (`palette`)

When `customAccent` is blank, the active **Domain Vector** selects the matching palette slot automatically: `ai` -> Violet/Primary (`v`), `offsec` -> Amber/Secondary (`a`), `re_hw` -> Green (`g`), `crypto` -> Cyan (`c`). Critical severity always uses slot `r`.

| Palette ID | Display Name | Dark Stops (`ai` / `offsec` / `re_hw` / `crypto` / `crit`) | Light Stops (`ai` / `offsec` / `re_hw` / `crypto` / `crit`) |
| :--- | :--- | :--- | :--- |
| `v4_prism` *(default)* | **V4 Shell Zero (Prism)** | `#c260ff` / `#fcbc4e` / `#44f292` / `#48d8fc` / `#ff5c5c` | `#7e22ce` / `#b45309` / `#047857` / `#0369a1` / `#dc2626` |
| `mono_noir` | **Monochrome Editorial** | `#e4e4ec` / `#e4e4ec` / `#d0d0dc` / `#e4e4ec` / `#ff6b6b` | `#111118` / `#111118` / `#242430` / `#111118` / `#b91c1c` |
| `cobalt_corp` | **Cobalt Enterprise** | `#60a5fa` / `#38bdf8` / `#34d399` / `#818cf8` / `#f87171` | `#1d4ed8` / `#0369a1` / `#047857` / `#4338ca` / `#dc2626` |
| `phosphor_crt` | **Phosphor Matrix** | `#44f292` / `#a3e635` / `#44f292` / `#2dd4bf` / `#fb7185` | `#047857` / `#4d7c0f` / `#047857` / `#0f766e` / `#be123c` |
| `crimson_ops` | **Crimson Red-Team** | `#fb7185` / `#f59e0b` / `#34d399` / `#f43f5e` / `#ff5c5c` | `#be123c` / `#b45309` / `#047857` / `#9f1239` / `#dc2626` |

### All 3 Built-In Geometric SVG Avatars (`avatarStyle`) & Custom Upload (`avatarDataUrl`)

| Avatar Style ID | Display Name | Visual Mark |
| :--- | :--- | :--- |
| `prism_glider` *(default)* | **Prism Glider (Hacker Emblem)** | 5-cell Conway glider on `#07070c` in prism stops (`#f6f6fc`, `#c260ff`, `#44f292`, `#48d8fc`, `#fcbc4e`) |
| `hex_badge` | **Hexagonal Lattice** | Concentric cyan (`#48d8fc`) & violet (`#c260ff`) hexagons with green (`#44f292`) center node on `#090910` |
| `minimal_shield` | **Minimal Verified Shield** | White (`#f4f4f4`) shield perimeter with green (`#44f292`) check mark on `#090910` |

- **Custom Avatar / Team Logo (`avatarDataUrl`):** Click **`Upload Custom Image`** (PNG, JPG, WebP, or SVG). The Studio center-crops the image to `128×128` via `<canvas>` (stripping EXIF and neutralizing SVG scripts) and encodes it as `image/webp` at quality `0.88` (falling back to `image/png`). In `profile.json`, `avatarDataUrl` must be `""` or a valid base64 raster `data:image/(png|jpeg|jpg|webp|gif);base64,...` URI (`<= 15 MiB`). Click **`Use SVG Mark`** (or pick a built-in `avatarStyle`) to clear `avatarDataUrl`.

### All 3 Heading Typography Modes (`headingFont`)

| Font ID | Display Name | CSS Font Stack |
| :--- | :--- | :--- |
| `pixel` *(default)* | **DotGothic16 (Pixel Cyber)** | `DotGothic16,monospace` (embedded offline WOFF2, [SIL OFL 1.1](../OFL-DotGothic16.txt)) |
| `mono` | **Technical Monospace** | `ui-monospace,SFMono-Regular,Menlo,Consolas,monospace` |
| `sans` | **Clean Editorial Sans** | `system-ui,-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif` |

### Custom Accent Override (`customAccent`)

Set any strict 6-digit `#RRGGBB` hex color (`^#[0-9a-fA-F]{6}$`) via the synced color picker or hex text box (leave empty or click **`Reset`** to restore vector-adaptive palette colors). When set, `customAccent` overrides `--d-acc`, `--d-acc-dim`, `--d-acc-bg`, and synthesizes a custom top-rail gradient blending your hex (`85%`) with the active palette's cyan (`55%`) and green (`45%`) stops.

### Sharing Gitignored `profiles/*.local.json` Across Web, CLI & MCP

The repository [`.gitignore`](../.gitignore) automatically excludes `profiles/*.local.json`, `*.local.json`, `drafts/`, `private/`, and `*.pdf`, and `package.json` excludes `profiles/` from npm packaging - keeping custom logos, PGP keys, and private identities strictly out of Git.

1. **Create once:** Configure your identity, palette, font, and avatar in the Web Studio's **`Brand`** tab and click **`Export`** (`bounty-studio-profile.json`), saving it to `profiles/me.local.json` - or scaffold via CLI:
   ```bash
   node cli/bounty-studio.mjs profile-init -o profiles/me.local.json
   ```
2. **Reuse in Web Studio:** Click **`Brand` -> `Import`** and load `profiles/me.local.json` (validated via `validateProfile()`). Click **`Reset Profile Defaults`** at any time to restore `DEFAULT_PROFILE`.
3. **Reuse in CLI:**
   ```bash
   node cli/bounty-studio.mjs init --preset web_api --profile profiles/me.local.json -o drafts/finding.json
   node cli/bounty-studio.mjs render drafts/finding.json --format html --theme light --profile profiles/me.local.json -o drafts/dossier.html
   ```
4. **Reuse in MCP:** Pass the parsed `profiles/me.local.json` object as the `profile` argument to `render_markdown`, `render_html_dossier`, or `render_llm_prompt` (see [Agentic Workflows](./AGENTIC_WORKFLOWS.md)).

---

## Related Documentation

- [Security Architecture & Secret-Redaction Rulebook](./SECURITY_REDACTION.md)
- [CLI Reference](./CLI_REFERENCE.md)
- [Programmatic Node.js API Reference](./API_REFERENCE.md)
- [Supported Bug Bounty Programs Matrix](./PROGRAMS_MATRIX.md)
- [Elite Bug Bounty Reporting Playbook](./PLAYBOOK.md)
