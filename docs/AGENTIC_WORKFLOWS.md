# Agentic Workflows (MCP Server, CLI Piping & Structured Outputs)

Bounty Report Studio is engineered from the ground up to operate **both manually (offline Web Studio) and autonomously inside AI security agent pipelines**.

---

## 1. Native MCP Server (Claude Code, Cursor, Antigravity, Codex)

Zero external packages required. Point any MCP-compatible host directly at `mcp/server.mjs` (or `npm run mcp` locally / `npx -p bounty-report-studio bounty-studio-mcp` once published to npm):

```json
{
  "mcpServers": {
    "bounty-report-studio": {
      "command": "node",
      "args": ["/path/to/bounty-report-studio/mcp/server.mjs"]
    }
  }
}
```

### Exposed MCP Tools (7)
1. `list_programs` - Query all 12 supported bounty programs, severity scales, payout multipliers, and rejection traps.
2. `get_report_template` - Fetch a valid starter JSON template for any domain (`web_api`, `ai_agentic`, `re_binary`, `crypto_zkp`, `mobile_app`, `blank`) and target program.
3. `calculate_cvss31` - Compute exact FIRST.org CVSS v3.1 scores, subscores, and Bugcrowd VRT / MSRC / Intigriti mappings.
4. `redact_secrets` - Deterministically scrub live JWTs, Bearer tokens, API keys, cloud credentials, private keys, and session cookies from raw logs or full report JSONs.
5. `lint_report` - Validate schema + run secret-leak, hype-language, and program-specific triage rules (`0-100` readiness score).
6. `render_markdown` - Compile validated finding JSON into platform-native Markdown for any of the 12 platforms (auto-redacts by default).
7. `render_html_dossier` - Compile into a standalone zero-JS Obsidian Dark or Boardroom Light HTML dossier (with optional researcher branding profile).

### Exposed MCP Resources (3)
- `bounty://schema/report` - Strict JSON Schema Draft 2020-12
- `bounty://schema/profile` - Researcher branding & theme profile schema
- `bounty://playbook` - Elite reporting playbook

---

## 2. Unix CLI Pipeline (Autonomous Agents & CI Gates)

```bash
# 1. Generate a structured finding skeleton for an AI VRP target
node cli/bounty-studio.mjs init --preset ai_agentic --program google_ai_vrp -o finding.json

# 2. Deterministically scrub any live tokens before LLM processing or export
node cli/bounty-studio.mjs redact finding.json --json-report -o finding.clean.json

# 3. Run strict triage & secret-leak gate (exits non-zero on blockers or warnings)
node cli/bounty-studio.mjs lint finding.clean.json --program google_ai_vrp --strict

# 4. Pipe JSON directly from an agent into HackerOne Markdown or Boardroom Light PDF
cat finding.clean.json | node cli/bounty-studio.mjs render --program hackerone --format md -o submission.md
node cli/bounty-studio.mjs render finding.clean.json --format html --theme dark --profile my-brand.json -o dossier.html
node cli/bounty-studio.mjs render finding.clean.json --format pdf --theme light --profile my-brand.json -o dossier.pdf
```

---

## 3. LLM Structured Output Integration

Use `schema/report.schema.json` with LLM tool-use / JSON schema validators, paired with `agent-skills/prompt-templates/system-prompt.md`. *(Note: OpenAI strict structured outputs require adding `"additionalProperties": false` and listing every property in `required`; Gemini REST `responseSchema` requires stripping `$schema` and `$id`.)* Always feed the returned JSON into `lint_report` (MCP) or `bounty-studio lint --strict` (CLI) before rendering final Markdown / HTML / PDF artifacts.
