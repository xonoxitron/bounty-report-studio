# Security Policy

Bounty Report Studio is designed to run **100% locally and offline** with zero external network calls (`connect-src 'none'`) and zero telemetry.

## Threat-Model Summary

- **Offline CSP & Build-Time SHA-256 `script-src`:** `dist/bounty-report-studio.html` enforces `default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; img-src 'self' data: blob:; font-src data:; style-src 'unsafe-inline'; script-src 'sha256-<hash>'; connect-src 'none';` with zero `script-src 'unsafe-inline'` and a build-time `</script` breakout guard (`studio/build.mjs`). Exported HTML dossiers are strictly zero-JS (`core/renderers.mjs`), and uploaded image exhibits are rasterized locally via `<canvas>` to PNG to strip EXIF/GPS metadata and reject SVG scripts.
- **Local `serve` Hardening:** `bounty-studio serve` binds strictly to loopback `127.0.0.1`, validates the `Host` header against loopback origins (`127.0.0.1`, `localhost`, `[::1]`, returning `403` otherwise to mitigate DNS rebinding), restricts HTTP methods to `GET` and `HEAD` (`405` otherwise), serves only allowlisted paths, and sends `X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, and `Cache-Control: no-store, no-cache, must-revalidate` (`cli/bounty-studio.mjs`).
- **Private `0700` Temp Dir for PDF Export:** `bounty-studio render --format pdf` writes intermediate HTML inside a fresh private `0700` temporary directory (`fs.mkdtempSync`, `0600` file mode), passes a `file://` URL to local Chrome/Chromium with a 60-second timeout, and deletes the directory unconditionally in a `finally` block (`cli/bounty-studio.mjs`).
- **Parser, Redaction & MCP Bounds:** Secret scrubbing and CVSS parsing execute in linear O(n) time (ReDoS-free), allowlist lookups use `Object.hasOwn()` to prevent `Object.prototype` collisions, and the STDIO MCP server enforces `8 KB` header / `32 MiB` message caps (`core/linter.mjs`, `core/cvss31.mjs`, `core/validate.mjs`, `mcp/server.mjs`).

See [`docs/SECURITY_REDACTION.md`](./docs/SECURITY_REDACTION.md) for the complete CSP breakdown, XSS/Markdown hardening guarantees, auto-redaction rulebook, and human-review boundaries.

## Reporting a Vulnerability
If you discover a security vulnerability in Bounty Report Studio (such as an XSS vector in HTML dossier rendering, a secret-redaction bypass in the linter, or an unsafe file handling bug in the CLI/MCP server), please report it privately via GitHub Security Advisories (`Security -> Advisories -> Report a vulnerability`) or reach out via [matteopisani.com](https://matteopisani.com).

Do not open public GitHub issues for undisclosed security vulnerabilities.
