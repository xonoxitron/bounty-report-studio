# Contributing to Bounty Report Studio

Contributions that expand bug bounty platform coverage, improve triage lint accuracy, add domain presets, or enhance agentic interoperability are welcome.

## Development Workflow

```bash
# 1. Edit modular source files under core/, cli/, mcp/, studio/, or schema/
# 2. Rebuild the single-file offline Web Studio and standalone templates
npm run build

# 3. Run the full zero-dependency automated test suite
npm test
```

## Adding a New Bug Bounty Program Adapter
1. Add the program definition in `core/programs.mjs` (severity scale, payout multipliers, rejection traps, Markdown metadata rows, and optional `extraLint` checks).
2. Add the program ID to `schema/report.schema.json` (`programId.enum`).
3. Update [`docs/PROGRAMS_MATRIX.md`](./docs/PROGRAMS_MATRIX.md), [`README.md`](./README.md) (supported program count/list), and the expected program count in `tests/test.mjs`, then run `npm run build && npm test` and open a Pull Request.

## Adding a New Domain Preset
1. Add the preset under `PRESETS` in `core/presets.mjs` (`id`, `label`, `defaultProgram`, a valid `vector` key from `VECTORS`, complete CVSS v3.1 metrics/notes, and strictly benign placeholder finding fields).
2. Add a concise toolbar button label in `PRESET_BTN_LABELS` inside `studio/build.mjs` (and add a `buildTemplates()` entry if emitting a new `templates/*.md` starter).
3. Update the `--preset` list in `cli/bounty-studio.mjs` (`printHelp()`). The MCP server (`mcp/server.mjs`) and the preset validation/lint loop in `tests/test.mjs` discover new `PRESETS` entries automatically.
4. Update preset documentation in [`README.md`](./README.md), [`docs/CLI_REFERENCE.md`](./docs/CLI_REFERENCE.md), [`docs/WEB_STUDIO_GUIDE.md`](./docs/WEB_STUDIO_GUIDE.md), and [`docs/API_REFERENCE.md`](./docs/API_REFERENCE.md), then run `npm run build && npm test`.

## Adding a New Secret-Redaction Rule
1. Add inline patterns to `INLINE_SECRET_RULES` in `core/linter.mjs` (`id`, global `/g` `re`, `placeholder`, `msg`) so `redactSecrets()` and `lintReport()` share the exact same detection engine (100% lint/redact parity). Any custom multi-line or block scanner (like `scrubPemKeys()` or `scrubCookieLines()`) must be wired into both functions.
2. **Keep regexes strictly linear-time O(n) and ReDoS-free:** Avoid nested quantifiers, overlapping alternations, and unbounded cross-line `\s*` matches. Bound horizontal whitespace (`[ \t]*`), use disjoint character classes, and add a pathological-input timing test in `tests/test.mjs`.
3. **Verify idempotency & bypass resistance:** Reuse `REDACTED_GUARD` (or equivalent placeholder guards) so `<REDACTED_*>` tokens never re-trigger, test `<REDACTED>secret` prefix-bypass and unclosed `<REDACTED` blindspot cases, and assert `redactSecrets(redactSecrets(sample).text).replacements === 0` in `tests/test.mjs` using purely synthetic placeholders.
4. Document the pattern and placeholder in [`docs/SECURITY_REDACTION.md`](./docs/SECURITY_REDACTION.md).

## Keeping Docs & Links in Sync
- Update the affected guides under `docs/`, [`README.md`](./README.md), and [`agent-skills/SKILL.md`](./agent-skills/SKILL.md) in the same PR whenever CLI flags, ESM exports, MCP tools/resources, presets, programs, or redaction rules change.
- Never hand-edit `dist/bounty-report-studio.html` or `templates/*.md`; regenerate them with `npm run build` (CI enforces `git diff --exit-code dist/ templates/` and zero untracked drift).
- Run `npm test` before opening a PR: `tests/test.mjs` verifies version/schema parity, SHA-256 CSP integrity, zero dead relative Markdown links across all repository docs, and checks that [`README.md`](./README.md) links every `docs/*.md` file.

## Safety & Privacy Rules
- Keep zero external runtime dependencies and preserve strict offline CSP (`connect-src 'none'`).
- All sample presets and tests must use purely illustrative benign placeholders (never live exploits or real credentials).
- Never commit personal profiles (`profiles/*.local.json` is gitignored automatically).
