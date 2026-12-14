import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { calculateCVSS31, parseVector31 } from '../core/cvss31.mjs';
import { PROGRAM_LIST, PROGRAMS, getProgram } from '../core/programs.mjs';
import { BUILTIN_AVATARS, DEFAULT_PROFILE, PALETTES, PRESETS, VECTORS, VERSION, createReportFromPreset } from '../core/presets.mjs';
import { GATE_ITEMS, lintReport, redactReport, redactSecrets } from '../core/linter.mjs';
import { escMdCell, escMdCode, fenceFor, formatCodeHtml, renderLlmPrompt, renderMarkdown, renderStandaloneHtml } from '../core/renderers.mjs';
import { isSafeImageDataUrl, normalizeProfile, normalizeReport, sanitizeCodeLang, validateProfile, validateReport } from '../core/validate.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI = path.join(ROOT, 'cli', 'bounty-studio.mjs');
const MCP = path.join(ROOT, 'mcp', 'server.mjs');

test('Version & Schema parity across VERSION, package.json, README, CHANGELOG, and JSON Schemas', () => {
  const versionFile = fs.readFileSync(path.join(ROOT, 'VERSION'), 'utf8').trim();
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.equal(versionFile, VERSION);
  assert.equal(pkg.version, VERSION);
  assert.ok(readme.includes(`version-${VERSION}`), 'README badge version mismatch');
  assert.ok(changelog.includes(`## [${VERSION}]`), 'CHANGELOG header version mismatch');

  const repSchema = JSON.parse(fs.readFileSync(path.join(ROOT, 'schema', 'report.schema.json'), 'utf8'));
  const profSchema = JSON.parse(fs.readFileSync(path.join(ROOT, 'schema', 'profile.schema.json'), 'utf8'));
  assert.deepEqual([...repSchema.properties.programId.enum].sort(), Object.keys(PROGRAMS).sort());
  assert.deepEqual([...repSchema.properties.vector.enum].sort(), Object.keys(VECTORS).sort());
  assert.deepEqual([...profSchema.properties.palette.enum].sort(), Object.keys(PALETTES).sort());
  assert.deepEqual([...profSchema.properties.avatarStyle.enum].sort(), Object.keys(BUILTIN_AVATARS).sort());

  // Example finding JSON must pass validation & strict lint with 100% readiness
  const example = JSON.parse(fs.readFileSync(path.join(ROOT, 'agent-skills', 'prompt-templates', 'example-finding.json'), 'utf8'));
  assert.equal(validateReport(example).valid, true);
  const exLint = lintReport(example, example.programId);
  assert.equal(exLint.strictPassed, true);
  assert.equal(exLint.readiness, 100);
});

test('CVSS v3.1 12 FIRST.org vectors, strict Scope S validation, non-3.1 rejection & ReDoS immunity', () => {
  const cases = [
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', '10.0', 'CRITICAL', 'P1 (Critical)'],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', '9.8',  'CRITICAL', 'P1 (Critical)'],
    ['CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H', '9.1',  'CRITICAL', 'P1 (Critical)'],
    ['CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N', '8.1',  'HIGH',     'P2 (High)'],
    ['CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N', '7.7',  'HIGH',     'P2 (High)'],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', '7.5',  'HIGH',     'P2 (High)'],
    ['CVSS:3.1/AV:L/AC:L/PR:H/UI:R/S:U/C:H/I:H/A:H', '6.5',  'MEDIUM',   'P3 (Medium)'],
    ['CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L', '6.3',  'MEDIUM',   'P3 (Medium)'],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', '6.1',  'MEDIUM',   'P3 (Medium)'],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N', '5.3',  'MEDIUM',   'P3 (Medium)'],
    ['CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N', '3.3',  'LOW',      'P4 (Low)'],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', '0.0',  'NONE',     'P5 (Informational)']
  ];
  for (const [vec, expScore, expTier, expVrt] of cases) {
    assert.ok(parseVector31(vec), `Failed to parse ${vec}`);
    const res = calculateCVSS31(vec);
    assert.equal(res.score, expScore, vec);
    assert.equal(res.tier, expTier, vec);
    assert.equal(res.vrt, expVrt, vec);
  }
  // Case-insensitive metrics object support & canonicalized uppercase return
  const low = calculateCVSS31({ av: 'n', ac: 'l', pr: 'n', ui: 'n', s: 'u', c: 'h', i: 'h', a: 'h' });
  assert.equal(low.score, '9.8');
  assert.equal(low.metrics.AV, 'N');
  assert.equal(low.metrics.S, 'U');

  // Strict Scope S validation (missing or invalid S must throw, never default to U)
  assert.throws(() => calculateCVSS31({ AV: 'N', AC: 'L', PR: 'N', UI: 'N', C: 'H', I: 'H', A: 'H' }), /Scope|S/i);
  assert.throws(() => calculateCVSS31({ AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'BOGUS', C: 'H', I: 'H', A: 'H' }), /Scope|S/i);
  assert.throws(() => calculateCVSS31({ AV: 'constructor', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H' }));
  assert.throws(() => calculateCVSS31(null));

  // Reject CVSS 3.0, 4.0, 2.0, empty segments (//), duplicate keys & garbage suffixes
  assert.equal(parseVector31('CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'), null);
  assert.equal(parseVector31('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'), null);
  assert.equal(parseVector31('CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P'), null);
  assert.equal(parseVector31('CVSS:3.1/AV:N//AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'), null);
  assert.equal(parseVector31('CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'), null);
  assert.equal(parseVector31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/GARBAGE:1'), null);
  // Accept valid Temporal suffix
  assert.ok(parseVector31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/E:P/RL:O/RC:C/'));

  // ReDoS timing guard on pathological trailing slashes
  const t0 = performance.now();
  assert.equal(parseVector31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' + '/'.repeat(50000) + 'a'), null);
  assert.ok(performance.now() - t0 < 100, 'parseVector31 must be linear-time (no ReDoS)');
});

test('All 12 bug bounty programs render clean Markdown without duplicate rows or H2->H4 skips', () => {
  assert.equal(PROGRAM_LIST.length, 12);
  const sample = createReportFromPreset('web_api', 'hackerone', DEFAULT_PROFILE);
  for (const prog of PROGRAM_LIST) {
    const md = renderMarkdown(sample, DEFAULT_PROFILE, prog.id);
    assert.ok(md.includes(prog.name), `Missing program name for ${prog.id}`);
    assert.ok(md.includes('CVSS:3.1/'), `Missing CVSS vector for ${prog.id}`);
    assert.ok(md.includes('**Date (UTC):**'), `Missing Date (UTC) in ${prog.id}`);
    assert.ok(!md.includes('\n\n\n'), `Contains triple newline in ${prog.id}`);
    // Ensure metadata table has zero duplicate keys
    const metaSection = md.split('### Program-Specific Metadata')[1]?.split('\n## ')[0] || '';
    const keys = [...metaSection.matchAll(/^\| \*\*([^*]+)\*\* \|/gm)].map(m => m[1]);
    assert.equal(keys.length, new Set(keys).size, `Duplicate metadata keys in ${prog.id}: ${keys.join(', ')}`);
    // Ensure PoC blocks use H3 (no H2 -> H4 heading skip)
    assert.ok(!/^#### /m.test(md), `Heading skip #### found in ${prog.id}`);
  }
});

test('All 6 domain presets pass schema validation, clean presets pass strict lint, and mobile preset is Android-consistent', () => {
  for (const id of Object.keys(PRESETS)) {
    const rep = createReportFromPreset(id, null, DEFAULT_PROFILE);
    assert.equal(Object.hasOwn(rep, 'id'), false, `Preset ${id} leaked internal "id" key`);
    assert.equal(Object.hasOwn(rep, 'label'), false, `Preset ${id} leaked internal "label" key`);
    assert.equal(Object.hasOwn(rep, 'defaultProgram'), false, `Preset ${id} leaked internal "defaultProgram" key`);
    const v = validateReport(rep);
    assert.equal(v.valid, true, `Preset ${id} failed validation: ${v.errors.join(', ')}`);
    if (id !== 'blank') {
      const l = lintReport(rep, rep.programId);
      assert.equal(l.errCount, 0, `Preset ${id} has lint errors: ${JSON.stringify(l.findings)}`);
      assert.equal(l.warnCount, 0, `Preset ${id} has lint warnings: ${JSON.stringify(l.findings)}`);
    }
  }
  const mob = createReportFromPreset('mobile_app', null, DEFAULT_PROFILE);
  assert.equal(mob.programId, 'google_vrp', 'Android mobile preset should default to Google VRP');
  const mobMd = renderMarkdown(mob, DEFAULT_PROFILE);
  assert.ok(!mobMd.includes('Apple Security Bounty'), 'Android preset should not default to Apple Security Bounty');
  const web = createReportFromPreset('web_api', null, DEFAULT_PROFILE);
  assert.equal(web.pocs[1].lang, 'http', 'HTTP response PoC should use lang: http');
});

test('Security & Redaction red-team battery: blindspots, inline curl/JSON/fragment/JWT/PEM, hype, ReDoS & null safety', () => {
  // 1. Unclosed <REDACTED must NOT blind later tokens; <REDACTED>secret must NOT bypass redaction
  const blindspot = '<REDACTED_FAKE Authorization: Bearer syntheticBlindspotSecret1234567890';
  const bsRes = redactSecrets(blindspot);
  assert.equal(bsRes.replacements, 1);
  assert.ok(!bsRes.text.includes('syntheticBlindspotSecret'));

  const prefixBypass = 'Authorization: Bearer <REDACTED>syntheticPrefixBypass1234567890';
  const pbRes = redactSecrets(prefixBypass);
  assert.equal(pbRes.replacements, 1);
  assert.ok(!pbRes.text.includes('syntheticPrefixBypass'));

  // 2. Multi-cookie, inline curl -H / -b, JSON headers, short/unsigned JWTs, OAuth fragments & truncated PEM
  const dirty = [
    'Cookie: session=syntheticCookieOne1234567890; theme=dark; auth=syntheticCookieTwo9876543210; token=syntheticCookieThree123456',
    'curl -H "Cookie: session=syntheticCurlCookie1234567890; ui=1" -b "auth=syntheticDashBCookie9876543210" https://api.example.com',
    '{"Authorization": "Bearer syntheticJsonBearer1234567890abcd", "x-api-key": "syntheticJsonApiKey1234567890"}',
    'GET https://api.example.com/cb?access_token=syntheticQueryToken9876543210abcd#id_token=syntheticFragToken1234567890abcd HTTP/2',
    'Authorization: Basic c3ludGhldGljVXNlcjpzeW50aGV0aWNQYXNzMTIzNA==',
    'Set-Cookie: connect.sid=syntheticSessionCookieValue9876543210; HttpOnly',
    'eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.',
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123456',
    'ghp_syntheticFakeGitHubToken1234567890abcd',
    'gho_syntheticOAuthGitHubToken1234567890abcd',
    'ASIAIOSFODNN7SYNTH01',
    'glpat-syntheticGitLabToken1234567890',
    'sk-ant-syntheticAnthropicKey1234567890abcd',
    'sk_live_syntheticStripeKey1234567890abcd',
    'whsec_syntheticWebhookSecret1234567890abcd',
    '-----BEGIN PGP PRIVATE KEY BLOCK-----\nsyntheticKeyBody\n-----END PGP PRIVATE KEY BLOCK-----',
    '-----BEGIN OPENSSH PRIVATE KEY-----\nsyntheticTruncatedKeyBodyNoFooter'
  ].join('\n');

  const pass1 = redactSecrets(dirty);
  assert.ok(pass1.replacements >= 19, `Expected >=19 redactions, got ${pass1.replacements}`);
  assert.ok(!pass1.text.includes('synthetic'), 'Leaked synthetic secret after redaction:\n' + pass1.text);
  assert.ok(pass1.text.includes('theme=dark'), 'Non-sensitive cookie must remain untouched');
  assert.equal(redactSecrets(pass1.text).replacements, 0, 'Redaction must be strictly idempotent');

  // 3. No cross-line false positive on "Authorization:\nBearer <REDACTED_TOKEN>"
  const multilineSafe = 'Authorization:\nNext line prose without a token';
  assert.equal(redactSecrets(multilineSafe).replacements, 0);

  // 4. Unified lint <-> redact parity across ALL report fields (title, tldr, provenImpact, cvssNotes, evidence, timeline, etc.)
  const rep = createReportFromPreset('ai_agentic', 'google_ai_vrp', DEFAULT_PROFILE);
  rep.provenImpact = 'Leaked ghp_syntheticImpactToken1234567890abcd in logs; requesting $500 bounty.';
  rep.cvssNotes.AV = 'Hit via https://api.example.com#access_token=syntheticCvssFrag1234567890';
  rep.evidence = [{
    dataUrl: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
    caption: 'Captured Authorization: Bearer syntheticCaptionBearer1234567890abcd',
    redacted: false
  }];
  const dirtyLint = lintReport(rep, 'google_ai_vrp');
  assert.ok(dirtyLint.errCount >= 3, 'All 3 secrets across fields must be flagged');
  assert.ok(dirtyLint.findings.some(f => f.code === 'TONE_HYPE'), '$500 bounty hype language must be flagged');

  const cleaned = redactReport(rep);
  assert.equal(cleaned.replacements, 3);
  const cleanLint = lintReport(cleaned.report, 'google_ai_vrp');
  assert.equal(cleanLint.errCount, 0, 'Cleaned report must have 0 secret blockers');

  // 5. ReDoS immunity on PEM and Cookie line scanners (< 100ms)
  const t0 = performance.now();
  redactSecrets('-----BEGIN RSA PRIVATE KEY-----\n'.repeat(10000));
  redactSecrets('Cookie: ' + ' '.repeat(30000) + 'session=syntheticReDoSCookie1234567890');
  assert.ok(performance.now() - t0 < 150, 'PEM/Cookie redaction must execute in linear time');

  // 6. Null / malformed inputs must never throw in lintReport or redactReport
  assert.equal(typeof lintReport(null).readiness, 'number');
  assert.equal(typeof lintReport({ steps: 'not-an-array', pocs: 42, cvss: null }).readiness, 'number');
  assert.equal(redactReport(null).replacements, 0);
});

test('Object.prototype collision immunity, Profile validation & XSS/SVG/Font URI sanitization', () => {
  // Prototype keys must never resolve as valid allowlist entries
  assert.equal(getProgram('constructor').id, 'hackerone');
  assert.equal(getProgram('__proto__').id, 'hackerone');
  assert.equal(validateReport({
    title: 'Prototype Pollution Key Validation Test',
    programId: 'constructor',
    vector: 'toString',
    tldr: 'Testing prototype key rejection',
    cvss: { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'N', A: 'N' },
    steps: []
  }).valid, false);

  assert.equal(validateProfile({ palette: 'constructor', avatarStyle: 'toString' }).valid, false);
  assert.equal(validateProfile({ customAccent: 'red' }).valid, false);
  assert.equal(validateProfile({ name: 'Test', palette: 'mono_noir', customAccent: '#112233', headingFont: 'pixel' }).valid, true);
  assert.equal(normalizeProfile({ palette: 'constructor', avatarStyle: '__proto__' }).palette, DEFAULT_PROFILE.palette);

  // Malicious image & font URIs
  const maliciousUris = [
    'javascript:alert(1)',
    'https://attacker.example/pixel.png',
    'data:image/svg+xml,<svg onload=alert(1)>',
    'data:image/png;base64,AAAA" onerror="alert(1)',
    'data:image/png;base64,   ',
    'data:text/html;base64,PHNjcmlwdD4='
  ];
  for (const bad of maliciousUris) {
    assert.equal(isSafeImageDataUrl(bad), false, `Should reject ${bad}`);
  }
  const rep = createReportFromPreset('web_api', 'hackerone', DEFAULT_PROFILE);
  rep.evidence = [{ dataUrl: maliciousUris[3], caption: 'Malicious', redacted: false }];
  assert.equal(validateReport(rep).valid, false);
  assert.equal(normalizeReport(rep).evidence.length, 0);
  assert.equal(normalizeProfile({ avatarDataUrl: maliciousUris[2] }).avatarDataUrl, '');

  // Malicious woff2Base64 injection must be ignored cleanly
  const html = renderStandaloneHtml(rep, { avatarDataUrl: maliciousUris[3] }, {
    theme: 'dark',
    woff2Base64: 'AAA);}</style><script>alert(1)</script>'
  });
  assert.ok(!html.includes('onerror='));
  assert.ok(!html.includes('<script'));
  assert.ok(!html.includes('alert(1)'));
  assert.ok(html.includes("base-uri 'none'"));
  assert.ok(html.includes("form-action 'none'"));
  assert.ok(html.includes("object-src 'none'"));

  // HTTP highlighter must stop highlighting headers after blank line (body)
  const httpHtml = formatCodeHtml('GET /api HTTP/2\nHost: example.com\n\nBody-Header: not-a-header', 'http');
  assert.ok(httpHtml.includes('<span class="d-diff-add">Host:</span>'));
  assert.ok(!httpHtml.includes('<span class="d-diff-add">Body-Header:</span>'));
});

test('Markdown breakout hardening: lang injection, label newline, CR, backslash-pipe, inline backticks & 150k fence', () => {
  assert.equal(escMdCell('a \\| b\r\nc'), 'a \\\\\\| b c');
  assert.equal(escMdCode('foo`bar'), '``foo`bar``');
  assert.equal(escMdCode('`edge`'), '`` `edge` ``');
  assert.equal(sanitizeCodeLang('http\n```\n</details>'), 'text');
  assert.equal(fenceFor('plain code'), '```');
  assert.equal(fenceFor('contains ``` triple'), '````');
  // 150,000 backtick runs must NOT throw RangeError (stack overflow)
  assert.equal(fenceFor('`'.repeat(150000)).length, 150001);

  const rep = createReportFromPreset('web_api', 'hackerone', DEFAULT_PROFILE);
  rep.asset = 'https://example.com/a|b\r\nc';
  rep.pocs = [{ label: 'Injected\n## Evil', lang: 'http\n```\n<script>', code: '```js\nconsole.log(1)\n```' }];
  const md = renderMarkdown(rep, DEFAULT_PROFILE, 'hackerone');
  assert.ok(md.includes('https://example.com/a\\|b c'));
  assert.ok(!/^## Evil/m.test(md), 'Label newline must not create a new Markdown heading');
  assert.ok(md.includes('````text\n```js'));

  // Empty steps/pocs/timeline & array cvssNotes resilience
  const emptyRep = normalizeReport({
    title: 'Minimal Empty Collections Edge Case Test',
    cvss: { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'L', I: 'N', A: 'N' },
    cvssNotes: ['bad-array'],
    steps: [], pocs: [], timeline: []
  });
  assert.deepEqual(emptyRep.cvssNotes, {});
  const emptyMd = renderMarkdown(emptyRep, DEFAULT_PROFILE, 'hackerone');
  assert.ok(emptyMd.includes('_No reproduction steps provided._'));
  assert.ok(emptyMd.includes('_No proof-of-concept blocks attached._'));
  assert.ok(emptyMd.includes('_No timeline entries recorded._'));
  const emptyHtml = renderStandaloneHtml(emptyRep, DEFAULT_PROFILE, { theme: 'light' });
  assert.ok(emptyHtml.includes('No timeline entries recorded.'));
});

test('renderLlmPrompt: markdown/json modes, program override, default auto-redaction, includeRawSlot, dynamic fence & null safety', () => {
  const dirty = createReportFromPreset('web_api', 'hackerone', DEFAULT_PROFILE);
  const origProven = 'Leaked Authorization: Bearer syntheticPromptBearer1234567890abcd and eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sigPrompt12345 and ghp_syntheticPromptGitHub1234567890abcd';
  dirty.provenImpact = origProven;
  dirty.pocs = [{
    label: 'Nested Backtick PoC',
    lang: 'bash',
    code: 'echo "````nested fence````"\n```js\nconsole.log("x-api-key: syntheticPromptApiKey1234567890")\n```'
  }];

  const customProfile = {
    ...DEFAULT_PROFILE,
    name: 'Elena Vance',
    handle: '@evance',
    organization: 'Prism Research',
    reportPrefix: 'PRISM'
  };

  // 1. Default Markdown mode + programIdOverride + auto-redaction ON by default + raw slot ON
  const mdPrompt = renderLlmPrompt(dirty, customProfile, 'google_ai_vrp');
  assert.ok(mdPrompt.startsWith('# BOUNTY REPORT STUDIO — LLM / AGENT VULNERABILITY DISCLOSURE PROMPT'));
  assert.ok(mdPrompt.includes('**Output Mode:** `MARKDOWN`'));
  assert.ok(mdPrompt.includes('ENABLED (4 secret(s) scrubbed)'), 'Expected 4 scrubbed secrets in status header');
  assert.ok(mdPrompt.includes('Google AI VRP') && mdPrompt.includes('`google_ai_vrp`'));
  assert.ok(mdPrompt.includes(PROGRAMS.google_ai_vrp.payoutMultipliers[0]));
  assert.ok(mdPrompt.includes(PROGRAMS.google_ai_vrp.rejectionTraps[0]));
  assert.ok(mdPrompt.includes('Elena Vance') && mdPrompt.includes('`@evance`') && mdPrompt.includes('`PRISM`'));
  assert.ok(mdPrompt.includes(`16. ${GATE_ITEMS[15]}`), 'All 16 GATE_ITEMS must be embedded');
  assert.ok(!mdPrompt.includes('syntheticPrompt'), 'Default redact: true must scrub all live secrets');
  assert.ok(mdPrompt.includes('<REDACTED_TOKEN>'));
  assert.ok(mdPrompt.includes('<REDACTED_JWT>'));
  assert.ok(mdPrompt.includes('<REDACTED_API_KEY>'));
  assert.ok(mdPrompt.includes('## RAW FINDING NOTES & EVIDENCE TO TRANSFORM'));
  assert.ok(mdPrompt.includes('<<< PASTE YOUR RAW NOTES, HTTP TRACES, CRASH DUMPS, CODE SNIPPETS, OR AGENT LOGS HERE >>>'));
  // Must NOT mutate caller's report
  assert.equal(dirty.provenImpact, origProven, 'renderLlmPrompt must not mutate input report');
  assert.equal(dirty.programId, 'hackerone', 'renderLlmPrompt must not mutate input report.programId');

  // Dynamic outer fence must strictly exceed inner backticks (inner PoC has 4 backticks -> renderMarkdown uses 5 -> outer uses 6)
  const mdFenceMatch = mdPrompt.match(/\n(`{4,})markdown\n([\s\S]*?)\n\1(?:\n|$)/);
  assert.ok(mdFenceMatch, 'Markdown reference template must be wrapped in a matching dynamic fence');
  assert.ok(mdFenceMatch[1].length >= 6, `Expected outer fence >= 6 backticks for nested 4-tick PoC, got ${mdFenceMatch[1].length}`);
  assert.ok(mdFenceMatch[2].includes('# ' + dirty.title), 'Reference template must contain rendered report markdown');

  // 2. JSON mode + includeRawSlot: false + programIdOverride ('immunefi')
  const jsonPrompt = renderLlmPrompt(dirty, customProfile, 'immunefi', {
    mode: 'json',
    includeRawSlot: false
  });
  assert.ok(jsonPrompt.includes('**Output Mode:** `JSON`'));
  assert.ok(jsonPrompt.includes('Immunefi'));
  assert.ok(!jsonPrompt.includes('## RAW FINDING NOTES & EVIDENCE TO TRANSFORM'));
  assert.ok(!jsonPrompt.includes('<<< PASTE YOUR RAW'));
  assert.ok(!jsonPrompt.includes('syntheticPrompt'), 'JSON mode must also auto-redact by default');
  const jsonFenceMatch = jsonPrompt.match(/\n(`{4,})json\n([\s\S]*?)\n\1(?:\n|$)/);
  assert.ok(jsonFenceMatch, 'JSON reference template must be wrapped in a matching dynamic fence');
  assert.ok(jsonFenceMatch[1].length >= 5, `Expected JSON outer fence >= 5 backticks, got ${jsonFenceMatch[1].length}`);
  const parsedTpl = JSON.parse(jsonFenceMatch[2]);
  assert.equal(parsedTpl.programId, 'immunefi');
  assert.equal(validateReport(parsedTpl).valid, true);

  // 3. Explicit redact: false preserves raw secrets and warns DISABLED
  const unredacted = renderLlmPrompt(dirty, DEFAULT_PROFILE, 'hackerone', { redact: false });
  assert.ok(unredacted.includes('DISABLED (verify zero live secrets before sharing externally)'));
  assert.ok(unredacted.includes('syntheticPromptBearer1234567890abcd'));

  // 4. Null, undefined, array, prototype-key & invalid-option resilience (must never throw)
  const fromNull = renderLlmPrompt(null);
  assert.ok(fromNull.includes('# BOUNTY REPORT STUDIO'));
  assert.ok(fromNull.includes('**Output Mode:** `MARKDOWN`'));
  assert.ok(fromNull.includes('HackerOne'));

  const fromMalformed = renderLlmPrompt(
    { steps: 'not-an-array', pocs: 42, cvss: null, programId: 'constructor' },
    null,
    '__proto__',
    null
  );
  assert.ok(fromMalformed.includes('HackerOne'));
  assert.ok(fromMalformed.includes('**Output Mode:** `MARKDOWN`'));

  const fromBadMode = renderLlmPrompt(dirty, [], 'hackerone', { mode: 'xml', redact: 'not-false', includeRawSlot: 'not-false' });
  assert.ok(fromBadMode.includes('**Output Mode:** `MARKDOWN`'), 'Invalid mode must fall back to markdown');
  assert.ok(!fromBadMode.includes('syntheticPrompt'), 'Non-false redact must default to true');
  assert.ok(fromBadMode.includes('<<< PASTE YOUR RAW'), 'Non-false includeRawSlot must default to true');
});

test('OpenAI Bug Bounty numeric >=50% reproducibility check & version validation', () => {
  const rep = createReportFromPreset('ai_agentic', 'openai_bounty', DEFAULT_PROFILE);
  rep.reproRate = '25% (1/4 trials)';
  rep.version = '';
  const l = lintReport(rep, 'openai_bounty');
  assert.ok(l.findings.some(f => f.code === 'PROGRAM_RULE' && f.msg.includes('>= 50%')), '25% repro rate must warn on OpenAI Bug Bounty');
  assert.ok(l.findings.some(f => f.code === 'PROGRAM_RULE' && f.msg.includes('model ID')), 'Missing model version must warn on OpenAI Bug Bounty');
  rep.reproRate = '8/10 trials';
  rep.version = 'gpt-5-2026-01';
  const l2 = lintReport(rep, 'openai_bounty');
  assert.ok(!l2.findings.some(f => f.code === 'PROGRAM_RULE' && f.msg.includes('>= 50%')), '8/10 (80%) repro rate should pass');
  assert.ok(!l2.findings.some(f => f.code === 'PROGRAM_RULE' && f.msg.includes('model ID')), 'Explicit model version should pass');
});

test('CLI end-to-end: --version precedence, --, --bool=false, unknown flags, --program on HTML & STDIN piping', () => {
  assert.equal(execFileSync(process.execPath, [CLI, 'version'], { encoding: 'utf8' }).trim(), VERSION);
  assert.equal(execFileSync(process.execPath, [CLI, '--version'], { encoding: 'utf8' }).trim(), VERSION);
  assert.equal(execFileSync(process.execPath, [CLI, '-v'], { encoding: 'utf8' }).trim(), VERSION);
  assert.equal(execFileSync(process.execPath, [CLI, 'init', '--version'], { encoding: 'utf8' }).trim(), VERSION);

  assert.equal(spawnSync(process.execPath, [CLI, 'init', '--preset', 'invalid_id'], { encoding: 'utf8' }).status, 2);
  assert.equal(spawnSync(process.execPath, [CLI, 'init', '--preset', 'constructor'], { encoding: 'utf8' }).status, 2);
  assert.equal(spawnSync(process.execPath, [CLI, 'init', '--program', 'invalid_id'], { encoding: 'utf8' }).status, 2);
  assert.equal(spawnSync(process.execPath, [CLI, 'init', '--unknown-flag'], { encoding: 'utf8' }).status, 2);
  assert.notEqual(spawnSync(process.execPath, [CLI, 'render', '--format'], { encoding: 'utf8' }).status, 0);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'brs-unit-'));
  const tmpFile = path.join(tmpDir, 'finding.json');
  try {
    execFileSync(process.execPath, [CLI, 'init', '--preset', 'ai_agentic', '--program', 'google_ai_vrp', '-o', tmpFile]);
    const lintRes = spawnSync(process.execPath, [CLI, 'lint', '--strict=true', '--json', '--', tmpFile], { encoding: 'utf8' });
    assert.equal(lintRes.status, 0, lintRes.stdout + lintRes.stderr);
    assert.equal(JSON.parse(lintRes.stdout).strictPassed, true);

    // --program override must propagate to HTML render as well as Markdown
    const htmlRes = spawnSync(process.execPath, [CLI, 'render', '--redact=true', '--format', 'html', '--program', 'msrc', tmpFile], { encoding: 'utf8' });
    assert.equal(htmlRes.status, 0, htmlRes.stderr);
    assert.ok(htmlRes.stdout.includes('MSRC'), 'CLI HTML render must honor --program override');

    // STDIN piping with '-'
    const stdinData = fs.readFileSync(tmpFile, 'utf8');
    const pipeRes = spawnSync(process.execPath, [CLI, 'render', '--format', 'md', '--program', 'bugcrowd', '-'], {
      input: stdinData,
      encoding: 'utf8'
    });
    assert.equal(pipeRes.status, 0, pipeRes.stderr);
    assert.ok(pipeRes.stdout.includes('Bugcrowd'));

    // CLI render --format prompt: STDIN piping, default auto-redaction, --prompt-mode json, --raw-slot=false, --redact=false & exit 2 errors
    const dirtyObj = JSON.parse(stdinData);
    dirtyObj.provenImpact = 'Captured Authorization: Bearer syntheticCliPromptToken1234567890abcd and ghp_syntheticCliGitHubKey1234567890abcd';
    const dirtyJson = JSON.stringify(dirtyObj);

    const promptPipe = spawnSync(process.execPath, [CLI, 'render', '--format', 'prompt', '--program', 'openai_bounty', '-'], {
      input: dirtyJson,
      encoding: 'utf8'
    });
    assert.equal(promptPipe.status, 0, promptPipe.stderr);
    assert.ok(promptPipe.stdout.includes('# BOUNTY REPORT STUDIO'));
    assert.ok(promptPipe.stdout.includes('OpenAI Safety & Security Bug Bounty'));
    assert.ok(promptPipe.stdout.includes('**Output Mode:** `MARKDOWN`'));
    assert.ok(promptPipe.stdout.includes('<<< PASTE YOUR RAW'));
    assert.ok(!promptPipe.stdout.includes('syntheticCliPromptToken'), 'CLI --format prompt must auto-redact by default');
    assert.ok(!promptPipe.stdout.includes('syntheticCliGitHubKey'), 'CLI --format prompt must scrub API keys by default');
    assert.ok(promptPipe.stderr.includes('Auto-redacted 2 secret(s) prior to prompt render.'), 'Expected redaction stderr summary');

    const promptJsonNoSlot = spawnSync(process.execPath, [CLI, 'render', '--format', 'prompt', '--prompt-mode', 'json', '--raw-slot=false', '-'], {
      input: dirtyJson,
      encoding: 'utf8'
    });
    assert.equal(promptJsonNoSlot.status, 0, promptJsonNoSlot.stderr);
    assert.ok(promptJsonNoSlot.stdout.includes('**Output Mode:** `JSON`'));
    assert.ok(!promptJsonNoSlot.stdout.includes('<<< PASTE YOUR RAW'));
    assert.ok(!promptJsonNoSlot.stdout.includes('syntheticCliPromptToken'));

    const promptUnredacted = spawnSync(process.execPath, [CLI, 'render', '--format', 'prompt', '--redact=false', '-'], {
      input: dirtyJson,
      encoding: 'utf8'
    });
    assert.equal(promptUnredacted.status, 0, promptUnredacted.stderr);
    assert.ok(promptUnredacted.stdout.includes('syntheticCliPromptToken1234567890abcd'), '--redact=false must disable prompt redaction');
    assert.ok(promptUnredacted.stdout.includes('DISABLED (verify zero live secrets'));

    // Invalid --prompt-mode and --raw-slot values must exit 2
    assert.equal(spawnSync(process.execPath, [CLI, 'render', '--format', 'prompt', '--prompt-mode', 'yaml', tmpFile], { encoding: 'utf8' }).status, 2);
    assert.equal(spawnSync(process.execPath, [CLI, 'render', '--format', 'prompt', '--raw-slot=maybe', tmpFile], { encoding: 'utf8' }).status, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI serve hardening: ephemeral --port 0, security headers, 405 POST, 403 bad Host, HEAD, /health & 404', async () => {
  const child = spawn(process.execPath, [CLI, 'serve', '--port', '0'], { stdio: ['ignore', 'pipe', 'pipe'] });
  try {
    const port = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('serve startup timeout')), 4000);
      let buf = '';
      child.stdout.on('data', d => {
        buf += String(d);
        const m = buf.match(/http:\/\/127\.0\.0\.1:(\d+)/);
        if (m) { clearTimeout(timer); resolve(Number(m[1])); }
      });
      child.on('exit', c => { clearTimeout(timer); reject(new Error('serve exited early: ' + c)); });
    });

    const rRoot = await fetch(`http://127.0.0.1:${port}/`);
    assert.equal(rRoot.status, 200);
    assert.equal(rRoot.headers.get('x-frame-options'), 'DENY');
    assert.ok((rRoot.headers.get('content-security-policy') || '').includes("frame-ancestors 'none'"));
    assert.ok((await rRoot.text()).includes('BOUNTY REPORT STUDIO'));

    const rHead = await fetch(`http://127.0.0.1:${port}/`, { method: 'HEAD' });
    assert.equal(rHead.status, 200);
    assert.equal(await rHead.text(), '');

    const rPost = await fetch(`http://127.0.0.1:${port}/`, { method: 'POST' });
    assert.equal(rPost.status, 405);

    const rHealth = await fetch(`http://127.0.0.1:${port}/health`);
    assert.equal(rHealth.status, 200);
    assert.equal((await rHealth.json()).version, VERSION);

    const rFav = await fetch(`http://127.0.0.1:${port}/favicon.ico`);
    assert.equal(rFav.status, 204);

    const r404 = await fetch(`http://127.0.0.1:${port}/does-not-exist`);
    assert.equal(r404.status, 404);
  } finally {
    child.kill('SIGTERM');
    await new Promise(r => child.once('exit', r));
  }
});

test('MCP STDIO server: JSON-RPC batch, error codes, multi-header Content-Length, protocol negotiation & HTML programId', async () => {
  const sample = createReportFromPreset('web_api', 'hackerone', DEFAULT_PROFILE);
  const dirtySample = structuredClone(sample);
  dirtySample.provenImpact = 'Observed Authorization: Bearer syntheticMcpPromptToken1234567890abcd during canary check.';

  // 1. Newline-delimited JSON-RPC + batch + protocol error codes (-32600, -32601, -32602, -32002) + render_llm_prompt
  const requests = [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26' } },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'calculate_cvss31', arguments: { vector: 'INVALID' } } },
    { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'get_report_template', arguments: { preset: 'constructor' } } },
    { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'render_html_dossier', arguments: { report: sample, programId: 'msrc', theme: 'light' } } },
    { jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'nonexistent_tool', arguments: {} } },
    { jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'lint_report', arguments: 'not-an-object' } },
    { jsonrpc: '2.0', id: 8, method: 'resources/read', params: { uri: 'bounty://does-not-exist' } },
    { jsonrpc: '2.0', id: 9, method: 12345 },
    [],
    [{ jsonrpc: '2.0', id: 10, method: 'ping' }, { jsonrpc: '2.0', id: 11, method: 'resources/list' }],
    { jsonrpc: '2.0', id: 12, method: 'tools/call', params: { name: 'render_llm_prompt', arguments: { report: dirtySample, programId: 'google_ai_vrp', mode: 'markdown' } } },
    { jsonrpc: '2.0', id: 13, method: 'tools/call', params: { name: 'render_llm_prompt', arguments: { report: sample, programId: 'immunefi', mode: 'json', includeRawSlot: false } } },
    { jsonrpc: '2.0', id: 14, method: 'tools/call', params: { name: 'render_llm_prompt', arguments: { report: sample, mode: 'xml' } } },
    { jsonrpc: '2.0', id: 15, method: 'tools/call', params: { name: 'render_llm_prompt', arguments: { report: sample, programId: 'constructor' } } },
    { jsonrpc: '2.0', id: 16, method: 'tools/call', params: { name: 'render_llm_prompt', arguments: { report: sample, autoRedact: 'false' } } },
    { jsonrpc: '2.0', id: 17, method: 'tools/call', params: { name: 'render_llm_prompt', arguments: { report: sample, includeRawSlot: 0 } } }
  ];
  const res1 = spawnSync(process.execPath, [MCP], {
    input: requests.map(r => JSON.stringify(r)).join('\n') + '\n',
    encoding: 'utf8'
  });
  assert.equal(res1.status, 0, res1.stderr);
  const lines = res1.stdout.trim().split('\n').map(l => JSON.parse(l));
  assert.equal(lines.length, 17);
  assert.equal(lines[0].result.protocolVersion, '2025-03-26');
  assert.equal(lines[0].result.serverInfo.version, VERSION);
  assert.equal(lines[1].result.tools.length, 8);
  assert.ok(lines[1].result.tools.some(t => t.name === 'render_llm_prompt'), 'tools/list must expose render_llm_prompt');
  assert.equal(lines[2].result.isError, true);
  assert.equal(lines[3].result.isError, true);
  assert.ok(lines[4].result.content[0].text.includes('MSRC'), 'MCP render_html_dossier must honor programId');
  assert.equal(lines[5].error.code, -32602, 'Unknown tool must return -32602');
  assert.equal(lines[6].error.code, -32602, 'Non-object arguments must return -32602');
  assert.equal(lines[7].error.code, -32002, 'Unknown resource must return -32002');
  assert.equal(lines[8].error.code, -32600, 'Non-string method must return -32600');
  assert.equal(lines[9].error.code, -32600, 'Empty batch array must return -32600');
  assert.ok(Array.isArray(lines[10]) && lines[10].length === 2, 'Valid batch must return JSON array');

  const mcpMdPrompt = lines[11].result.content[0].text;
  assert.equal(lines[11].result.isError, undefined);
  assert.ok(mcpMdPrompt.includes('Google AI VRP'));
  assert.ok(mcpMdPrompt.includes('**Output Mode:** `MARKDOWN`'));
  assert.ok(!mcpMdPrompt.includes('syntheticMcpPromptToken'), 'MCP render_llm_prompt must auto-redact by default');
  assert.ok(mcpMdPrompt.includes('<REDACTED_TOKEN>'));

  const mcpJsonPrompt = lines[12].result.content[0].text;
  assert.equal(lines[12].result.isError, undefined);
  assert.ok(mcpJsonPrompt.includes('Immunefi'));
  assert.ok(mcpJsonPrompt.includes('**Output Mode:** `JSON`'));
  assert.ok(!mcpJsonPrompt.includes('<<< PASTE YOUR RAW'));

  assert.equal(lines[13].result.isError, true, 'Invalid mode must return { isError: true }');
  assert.equal(lines[14].result.isError, true, 'Invalid programId must return { isError: true }');
  assert.equal(lines[15].result.isError, true, 'Non-boolean autoRedact must return { isError: true }');
  assert.equal(lines[16].result.isError, true, 'Non-boolean includeRawSlot must return { isError: true }');

  // 2. Multi-header (Content-Type BEFORE Content-Length) + split mid-UTF8 4-byte emoji
  const child = spawn(process.execPath, [MCP], { stdio: ['pipe', 'pipe', 'pipe'] });
  const msgObj = {
    jsonrpc: '2.0',
    id: 42,
    method: 'tools/call',
    params: { name: 'redact_secrets', arguments: { text: 'Emoji 🔐 Authorization: Bearer syntheticChunkedToken1234567890' } }
  };
  const bodyBuf = Buffer.from(JSON.stringify(msgObj), 'utf8');
  const headers = `Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: ${bodyBuf.length}\r\n\r\n`;
  const fullBuf = Buffer.concat([Buffer.from(headers, 'ascii'), bodyBuf]);
  const emojiIdx = fullBuf.indexOf(Buffer.from('🔐', 'utf8'));
  assert.ok(emojiIdx > 0);
  const outChunks = [];
  child.stdout.on('data', d => outChunks.push(d));
  child.stdin.write(fullBuf.subarray(0, emojiIdx + 2));
  await new Promise(r => setTimeout(r, 25));
  child.stdin.end(fullBuf.subarray(emojiIdx + 2));
  await new Promise(r => child.on('close', r));

  const respRaw = Buffer.concat(outChunks).toString('utf8');
  assert.ok(respRaw.startsWith('Content-Length:'));
  const jsonPart = JSON.parse(respRaw.split('\r\n\r\n')[1]);
  assert.equal(jsonPart.id, 42);
  const redOut = JSON.parse(jsonPart.result.content[0].text);
  assert.equal(redOut.replacements, 1);
  assert.ok(redOut.text.includes('Emoji 🔐 Authorization: Bearer <REDACTED_TOKEN>'));

  // 3. Conflicting duplicate Content-Length headers must return -32700 parse error
  const badDup = 'Content-Length: 10\r\nContent-Length: 20\r\n\r\n{"jsonrpc":"2.0"}';
  const resDup = spawnSync(process.execPath, [MCP], { input: badDup, encoding: 'utf8' });
  assert.ok(resDup.stdout.includes('-32700'), 'Conflicting duplicate Content-Length must emit -32700');
});

test('Built dist/bounty-report-studio.html enforces strict SHA-256 script-src CSP, a11y, print fix & DotGothic16', () => {
  const html = fs.readFileSync(path.join(ROOT, 'dist', 'bounty-report-studio.html'), 'utf8');
  assert.ok(html.includes("connect-src 'none'"));
  assert.ok(html.includes("base-uri 'none'"));
  assert.ok(html.includes("form-action 'none'"));
  assert.ok(html.includes("object-src 'none'"));
  assert.ok(!/script-src[^;]*'unsafe-inline'/.test(html), 'Studio CSP script-src must NOT use unsafe-inline');

  // Independently verify inline <script> SHA-256 matches the CSP header hash
  const mScript = html.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(mScript, 'Missing inline script block');
  const expectedHash = 'sha256-' + crypto.createHash('sha256').update(mScript[1], 'utf8').digest('base64');
  assert.ok(html.includes(`script-src '${expectedHash}'`), `CSP script-src missing exact hash ${expectedHash}`);

  assert.ok(html.includes('data:font/woff2;base64,'));
  assert.ok(html.includes('body[data-mode="edit"] .preview-pane,.preview-pane{display:block !important'));
  assert.ok(html.includes('<optgroup label="AI / Agentic VRP">'));
  assert.ok(html.includes('id="btnCopyPrompt"'), 'Built Web Studio must include Copy Prompt button');
  assert.ok(html.includes('aria-selected="true"'));
  assert.ok(html.includes(`v${VERSION}`));
});

test('Documentation link & README media integrity across all Markdown docs and 8-guide docs/* hub coverage', () => {
  const stripInlineCode = line => {
    let out = '';
    let i = 0;
    while (i < line.length) {
      if (line[i] === '`') {
        let n = 0;
        while (i + n < line.length && line[i + n] === '`') n++;
        const delim = '`'.repeat(n);
        let close = line.indexOf(delim, i + n);
        while (close !== -1 && (line[close - 1] === '`' || line[close + n] === '`')) {
          close = line.indexOf(delim, close + 1);
        }
        if (close !== -1) {
          i = close + n;
          continue;
        }
        out += delim;
        i += n;
      } else {
        out += line[i++];
      }
    }
    return out;
  };

  const stripMarkdownCode = md => {
    const lines = md.split(/\r?\n/);
    const out = [];
    let fenceChar = '';
    let fenceLen = 0;
    for (const line of lines) {
      const m = line.match(/^[ ]{0,3}(`{3,}|~{3,})/);
      if (!fenceChar) {
        if (m && (m[1][0] === '~' || !line.slice(m[0].length).includes('`'))) {
          fenceChar = m[1][0];
          fenceLen = m[1].length;
          continue;
        }
        out.push(stripInlineCode(line));
      } else if (m && m[1][0] === fenceChar && m[1].length >= fenceLen && line.trim().slice(m[1].length).trim() === '') {
        fenceChar = '';
        fenceLen = 0;
      }
    }
    return out.join('\n');
  };

  const extractLinks = md => {
    const cleaned = stripMarkdownCode(md);
    const targets = [];
    const inlineRe = /!?\[(?:\\.|[^\[\]\\\r\n])*\]\(\s*(?:<([^>\r\n]+)>|([^)\s]+))(?:\s+(?:"[^"]*"|'[^']*'))?\s*\)/g;
    const badgeRe = /\[\s*!\[(?:\\.|[^\[\]\\\r\n])*\]\([^)]*\)\s*\]\(\s*(?:<([^>\r\n]+)>|([^)\s]+))(?:\s+(?:"[^"]*"|'[^']*'))?\s*\)/g;
    const refRe = /^[ \t]*\[[^\]\r\n]+\]:[ \t]*(?:<([^>\r\n]+)>|([^ \t\r\n]+))/gm;
    for (const re of [inlineRe, badgeRe, refRe]) {
      for (const m of cleaned.matchAll(re)) targets.push(m[1] || m[2]);
    }
    return targets;
  };

  const extractHtmlMediaTargets = md => {
    const cleaned = stripMarkdownCode(md);
    const targets = [];
    const imgSrcRe = /<img\b[^>]*?\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
    const sourceSrcsetRe = /<source\b[^>]*?\bsrcset\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
    for (const m of cleaned.matchAll(imgSrcRe)) {
      const val = (m[1] ?? m[2] ?? m[3] ?? '').trim();
      if (val) targets.push(val);
    }
    for (const m of cleaned.matchAll(sourceSrcsetRe)) {
      const rawSet = (m[1] ?? m[2] ?? m[3] ?? '').trim();
      for (const candidate of rawSet.split(',')) {
        const url = candidate.trim().split(/\s+/)[0];
        if (url) targets.push(url);
      }
    }
    return targets;
  };

  const docsDir = path.join(ROOT, 'docs');
  const skillsDir = path.join(ROOT, 'agent-skills');
  const docFiles = fs.readdirSync(docsDir).filter(f => f.endsWith('.md')).sort();
  const skillFiles = fs.readdirSync(skillsDir).filter(f => f.endsWith('.md')).sort();
  assert.equal(docFiles.length, 8, `Expected 8 docs/*.md guides, found ${docFiles.length}: ${docFiles.join(', ')}`);
  assert.ok(docFiles.includes('HOW_TO_GUIDES.md'), 'Expected docs/HOW_TO_GUIDES.md in docs/');

  const mdFiles = [
    path.join(ROOT, 'README.md'),
    path.join(ROOT, 'CONTRIBUTING.md'),
    path.join(ROOT, 'CODE_OF_CONDUCT.md'),
    path.join(ROOT, 'SECURITY.md'),
    path.join(ROOT, 'CHANGELOG.md'),
    path.join(ROOT, '.github', 'PULL_REQUEST_TEMPLATE.md'),
    ...docFiles.map(f => path.join(docsDir, f)),
    ...skillFiles.map(f => path.join(skillsDir, f))
  ];

  const readmePath = path.join(ROOT, 'README.md');
  const readmeResolvedTargets = new Set();
  const broken = [];

  for (const mdFile of mdFiles) {
    const raw = fs.readFileSync(mdFile, 'utf8');
    const relSource = path.relative(ROOT, mdFile);
    for (const rawTarget of extractLinks(raw)) {
      if (rawTarget.startsWith('#') || /^[a-z][a-z0-9+.-]*:/i.test(rawTarget)) continue;
      const withoutHash = rawTarget.split('#')[0].split('?')[0];
      if (!withoutHash) continue;
      let decoded;
      try {
        decoded = decodeURIComponent(withoutHash);
      } catch (_) {
        broken.push(`${relSource} -> ${rawTarget} (invalid URI encoding)`);
        continue;
      }
      const resolved = path.resolve(path.dirname(mdFile), decoded);
      if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        broken.push(`${relSource} -> ${rawTarget} (escapes repository root)`);
        continue;
      }
      if (!fs.existsSync(resolved)) {
        broken.push(`${relSource} -> ${rawTarget}`);
        continue;
      }
      if (mdFile === readmePath) readmeResolvedTargets.add(resolved);
    }
  }

  // Verify every local <img src="..."> and <source srcset="..."> path in README.md resolves to a real file
  const readmeRaw = fs.readFileSync(readmePath, 'utf8');
  const brokenMedia = [];
  let localReadmeMediaCount = 0;
  for (const rawMedia of extractHtmlMediaTargets(readmeRaw)) {
    if (rawMedia.startsWith('#') || rawMedia.startsWith('//') || /^[a-z][a-z0-9+.-]*:/i.test(rawMedia)) continue;
    const withoutHash = rawMedia.split('#')[0].split('?')[0];
    if (!withoutHash) continue;
    localReadmeMediaCount++;
    let decoded;
    try {
      decoded = decodeURIComponent(withoutHash);
    } catch (_) {
      brokenMedia.push(`README.md media -> ${rawMedia} (invalid URI encoding)`);
      continue;
    }
    const resolved = path.resolve(ROOT, decoded);
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
      brokenMedia.push(`README.md media -> ${rawMedia} (escapes repository root)`);
      continue;
    }
    if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
      brokenMedia.push(`README.md media -> ${rawMedia}`);
    }
  }

  assert.ok(localReadmeMediaCount >= 6, `Expected >=6 local <img src>/<source srcset> refs in README.md, found ${localReadmeMediaCount}`);
  assert.deepEqual(brokenMedia, [], `Broken README.md HTML media paths:\n  ${brokenMedia.join('\n  ')}`);
  assert.deepEqual(broken, [], `Broken relative Markdown links:\n  ${broken.join('\n  ')}`);

  const missingInReadme = docFiles.filter(f => !readmeResolvedTargets.has(path.join(docsDir, f)));
  assert.deepEqual(
    missingInReadme,
    [],
    `README.md must link all ${docFiles.length} docs/*.md files; missing: ${missingInReadme.join(', ')}`
  );
});
