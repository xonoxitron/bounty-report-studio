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
3. Update `docs/PROGRAMS_MATRIX.md`, `README.md` (supported program count/list), and the expected program count in `tests/test.mjs`, then run `npm run build && npm test` and open a Pull Request.

## Safety & Privacy Rules
- Keep zero external runtime dependencies and preserve strict offline CSP (`connect-src 'none'`).
- All sample presets and tests must use purely illustrative benign placeholders (never live exploits or real credentials).
