## Summary

<!-- Concisely explain what this PR changes and why. -->

- **Changes:**
- **Motivation:**
- **Related Issue:** <!-- e.g. Closes #123 -->

## Change Type

- [ ] Bug fix
- [ ] New bug bounty program adapter (`core/programs.mjs` + `schema/report.schema.json`)
- [ ] New domain preset or secret-redaction rule
- [ ] Web Studio / CLI / MCP Server / Core Engine enhancement
- [ ] Documentation, templates, or community scaffolding

## Verification Checklist

- [ ] **`npm run build` with 0 drift:** Ran `npm run build` after source edits, did not hand-edit generated files, and verified `git diff --exit-code dist/ templates/` and `git status --porcelain dist/ templates/` are clean.
- [ ] **`npm test` passing:** Full zero-dependency automated test suite (`npm test`) passes with zero failures (CVSS v3.1, program adapters, redaction/ReDoS, CLI, MCP, SHA-256 CSP, and doc-link checks).
- [ ] **Zero runtime dependencies added:** `package.json` keeps zero external runtime dependencies and remains compatible with Node.js >= 18.
- [ ] **Strict offline CSP preserved:** `dist/bounty-report-studio.html` preserves `default-src 'none'; connect-src 'none'` and build-time SHA-256 `script-src` (no `unsafe-inline` scripts, no external network calls/CDNs), and exported HTML dossiers remain strictly zero-JS.
- [ ] **Docs & links updated:** Updated relevant guides under `docs/`, `README.md`, `CHANGELOG.md`, and `agent-skills/SKILL.md` in sync, with zero broken relative links.
- [ ] **Purely benign placeholder data only:** All presets, examples, screenshots, and tests use purely synthetic placeholders — zero undisclosed target vulnerabilities, zero live credentials/tokens, and zero personal `profiles/*.local.json` files.

## Testing Notes

<!-- List exact commands run, Node.js/browser versions verified, or sanitized before/after output. -->

---

By opening this Pull Request, you agree to follow the [Contributing Guidelines](../CONTRIBUTING.md), [Security Policy](../SECURITY.md), and [Code of Conduct](../CODE_OF_CONDUCT.md).
