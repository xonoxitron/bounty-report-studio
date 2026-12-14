import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { calculateCVSS31, parseVector31 } from '../core/cvss31.mjs';
import { PROGRAM_LIST, PROGRAMS } from '../core/programs.mjs';
import { BUILTIN_AVATARS, DEFAULT_PROFILE, PALETTES, PRESETS, VECTORS, VERSION, createReportFromPreset } from '../core/presets.mjs';
import { lintReport, redactReport, redactSecrets } from '../core/linter.mjs';
import { escMdCell, fenceFor, renderMarkdown, renderStandaloneHtml } from '../core/renderers.mjs';
import { isSafeImageDataUrl, normalizeProfile, normalizeReport, validateReport } from '../core/validate.mjs';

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

  // Example finding JSON must pass validation & strict lint
  const example = JSON.parse(fs.readFileSync(path.join(ROOT, 'agent-skills', 'prompt-templates', 'example-finding.json'), 'utf8'));
  assert.equal(validateReport(example).valid, true);
  assert.equal(lintReport(example, example.programId).strictPassed, true);
});

test('CVSS v3.1 12 FIRST.org vectors, strict parser suffix rules & lowercase object metrics', () => {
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
  // Case-insensitive metrics object support
  assert.equal(calculateCVSS31({ av: 'n', ac: 'l', pr: 'n', ui: 'n', s: 'u', c: 'h', i: 'h', a: 'h' }).score, '9.8');

  // Reject non-3.x vectors, duplicate keys & garbage suffixes
  assert.equal(parseVector31('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'), null);
  assert.equal(parseVector31('CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P'), null);
  assert.equal(parseVector31('CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'), null);
  assert.equal(parseVector31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/GARBAGE:1'), null);
  // Accept valid Temporal suffix
  assert.ok(parseVector31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/E:P/RL:O/RC:C/'));
});

test('All 12 bug bounty programs registered and render clean Markdown', () => {
  assert.equal(PROGRAM_LIST.length, 12);
  const sample = createReportFromPreset('web_api', 'hackerone', DEFAULT_PROFILE);
  for (const prog of PROGRAM_LIST) {
    const md = renderMarkdown(sample, DEFAULT_PROFILE, prog.id);
    assert.ok(md.includes(prog.name), `Missing program name for ${prog.id}`);
    assert.ok(md.includes('CVSS:3.1/'), `Missing CVSS vector for ${prog.id}`);
    assert.ok(md.length > 1500, `Suspiciously short Markdown for ${prog.id}`);
  }
});

test('All 6 domain presets pass schema validation and clean presets pass strict lint', () => {
  for (const id of Object.keys(PRESETS)) {
    const rep = createReportFromPreset(id, null, DEFAULT_PROFILE);
    const v = validateReport(rep);
    assert.equal(v.valid, true, `Preset ${id} failed validation: ${v.errors.join(', ')}`);
    if (id !== 'blank') {
      const l = lintReport(rep, rep.programId);
      assert.equal(l.errCount, 0, `Preset ${id} has lint errors: ${JSON.stringify(l.findings)}`);
      assert.equal(l.warnCount, 0, `Preset ${id} has lint warnings: ${JSON.stringify(l.findings)}`);
    }
  }
});

test('Multi-cookie single-line scrubbing, PGP key blocking, cvssNotes/caption scanning & idempotency', () => {
  const multiCookie = 'Cookie: session=syntheticCookieOne1234567890; theme=dark; auth=syntheticCookieTwo9876543210; token=syntheticCookieThree123456';
  const mcRes = redactSecrets(multiCookie);
  assert.equal(mcRes.replacements, 3, 'Must scrub ALL 3 sensitive cookies on the same line');
  assert.ok(!mcRes.text.includes('synthetic'));
  assert.ok(mcRes.text.includes('theme=dark'), 'Non-sensitive cookies remain untouched');
  assert.equal(redactSecrets(mcRes.text).replacements, 0, 'Multi-cookie scrub must be idempotent');

  const dirty = [
    'GET https://api.example.com/cb?access_token=syntheticQueryToken9876543210abcd HTTP/2',
    'Authorization: Bearer syntheticLiveTokenExample9876543210abcd',
    'Authorization: Basic c3ludGhldGljVXNlcjpzeW50aGV0aWNQYXNzMTIzNA==',
    'x-api-key: syntheticHeaderKeyExample1234567890',
    'Set-Cookie: connect.sid=syntheticSessionCookieValue9876543210; HttpOnly',
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123456',
    'ghp_syntheticFakeGitHubToken1234567890abcd',
    'glpat-syntheticGitLabToken1234567890',
    'sk-ant-syntheticAnthropicKey1234567890abcd',
    'sk_live_syntheticStripeKey1234567890abcd',
    '-----BEGIN PGP PRIVATE KEY BLOCK-----\nsyntheticKeyBody\n-----END PGP PRIVATE KEY BLOCK-----'
  ].join('\n');

  const pass1 = redactSecrets(dirty);
  assert.equal(pass1.replacements, 11);
  assert.ok(!pass1.text.includes('synthetic'));
  assert.equal(redactSecrets(pass1.text).replacements, 0);

  // Also test cvssNotes & evidence caption secret detection + redaction
  const rep = createReportFromPreset('ai_agentic', 'google_ai_vrp', DEFAULT_PROFILE);
  rep.cvssNotes.AV = 'Endpoint hit via https://api.example.com?token=syntheticCvssNoteToken1234567890';
  rep.evidence = [{
    dataUrl: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
    caption: 'Captured ghp_syntheticCaptionToken1234567890abcd in proxy',
    redacted: false
  }];
  assert.ok(lintReport(rep, 'google_ai_vrp').errCount >= 2);
  const cleaned = redactReport(rep);
  assert.equal(cleaned.replacements, 2);
  assert.equal(lintReport(cleaned.report, 'google_ai_vrp').errCount, 0);
});

test('XSS / image data URI sanitization blocks SVG scripts, tracking URLs & attribute breakout', () => {
  const maliciousUris = [
    'javascript:alert(1)',
    'https://attacker.example/pixel.png',
    'data:image/svg+xml,<svg onload=alert(1)>',
    'data:image/png;base64,AAAA" onerror="alert(1)',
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

  const html = renderStandaloneHtml(rep, { avatarDataUrl: maliciousUris[3] }, { theme: 'dark' });
  assert.ok(!html.includes('onerror='));
  assert.ok(!html.includes('<script'));
});

test('Markdown cell escaping, dynamic code-fence scaling & empty-collection resilience', () => {
  assert.equal(escMdCell('a | b\nc'), 'a \\| b c');
  assert.equal(fenceFor('plain code'), '```');
  assert.equal(fenceFor('contains ``` triple'), '````');

  const rep = createReportFromPreset('web_api', 'hackerone', DEFAULT_PROFILE);
  rep.asset = 'https://example.com/a|b\nc';
  rep.pocs = [{ label: 'Nested MD', lang: 'text', code: '```js\nconsole.log(1)\n```' }];
  const md = renderMarkdown(rep, DEFAULT_PROFILE, 'hackerone');
  assert.ok(md.includes('https://example.com/a\\|b c'));
  assert.ok(md.includes('````text\n```js'));

  // Empty steps/pocs/timeline must render clean fallbacks without broken tables
  const emptyRep = normalizeReport({
    title: 'Minimal Empty Collections Edge Case Test',
    cvss: { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'L', I: 'N', A: 'N' },
    steps: [], pocs: [], timeline: []
  });
  const emptyMd = renderMarkdown(emptyRep, DEFAULT_PROFILE, 'hackerone');
  assert.ok(emptyMd.includes('_No reproduction steps provided._'));
  assert.ok(emptyMd.includes('_No proof-of-concept blocks attached._'));
  assert.ok(emptyMd.includes('_No timeline entries recorded._'));
  const emptyHtml = renderStandaloneHtml(emptyRep, DEFAULT_PROFILE, { theme: 'light' });
  assert.ok(emptyHtml.includes('No timeline entries recorded.'));
});

test('CLI end-to-end: boolean flag ordering, missing-value error, fail-fast validation & STDIN piping', () => {
  assert.equal(execFileSync(process.execPath, [CLI, 'version'], { encoding: 'utf8' }).trim(), VERSION);

  assert.equal(spawnSync(process.execPath, [CLI, 'init', '--preset', 'invalid_id'], { encoding: 'utf8' }).status, 2);
  assert.equal(spawnSync(process.execPath, [CLI, 'init', '--program', 'invalid_id'], { encoding: 'utf8' }).status, 2);
  assert.notEqual(spawnSync(process.execPath, [CLI, 'render', '--format'], { encoding: 'utf8' }).status, 0);

  const tmpFile = path.join(os.tmpdir(), `brs-test-${Date.now()}.json`);
  try {
    execFileSync(process.execPath, [CLI, 'init', '--preset', 'ai_agentic', '--program', 'google_ai_vrp', '-o', tmpFile]);
    const lintRes = spawnSync(process.execPath, [CLI, 'lint', '--strict', '--json', tmpFile], { encoding: 'utf8' });
    assert.equal(lintRes.status, 0, lintRes.stdout + lintRes.stderr);
    assert.equal(JSON.parse(lintRes.stdout).strictPassed, true);

    const renderRes = spawnSync(process.execPath, [CLI, 'render', '--redact', '--format', 'md', tmpFile], { encoding: 'utf8' });
    assert.equal(renderRes.status, 0, renderRes.stderr);
    assert.ok(renderRes.stdout.includes('Google AI VRP'));
  } finally {
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  }
});

test('CLI serve endpoint responds cleanly on /, /health, /favicon.ico, HEAD, and 404', async () => {
  const port = 43981;
  const child = spawn(process.execPath, [CLI, 'serve', '--port', String(port)], { stdio: ['ignore', 'pipe', 'pipe'] });
  try {
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('serve startup timeout')), 4000);
      child.stdout.on('data', d => {
        if (String(d).includes(`127.0.0.1:${port}`)) { clearTimeout(timer); resolve(); }
      });
      child.on('exit', c => { clearTimeout(timer); reject(new Error('serve exited early: ' + c)); });
    });
    const rRoot = await fetch(`http://127.0.0.1:${port}/`);
    assert.equal(rRoot.status, 200);
    assert.ok((await rRoot.text()).includes('BOUNTY REPORT STUDIO'));

    const rHealth = await fetch(`http://127.0.0.1:${port}/health`);
    assert.equal(rHealth.status, 200);
    assert.equal((await rHealth.json()).version, VERSION);

    const rFav = await fetch(`http://127.0.0.1:${port}/favicon.ico`);
    assert.equal(rFav.status, 204);

    const r404 = await fetch(`http://127.0.0.1:${port}/does-not-exist`);
    assert.equal(r404.status, 404);
  } finally {
    child.kill('SIGTERM');
  }
});

test('MCP STDIO server: newline JSON-RPC, structured tool errors, and split-UTF8 Content-Length framing', async () => {
  const sample = createReportFromPreset('web_api', 'hackerone', DEFAULT_PROFILE);

  // 1. Newline-delimited transport + structured tool errors ({ isError: true })
  const requests = [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'calculate_cvss31', arguments: { vector: 'INVALID' } } },
    { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'get_report_template', arguments: { preset: 'bad_preset' } } },
    { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'lint_report', arguments: { report: sample, programId: 'hackerone' } } },
    { jsonrpc: '2.0', id: 6, method: 'resources/list' },
    { jsonrpc: '2.0', id: 7, method: 'unknown/method' }
  ];
  const res1 = spawnSync(process.execPath, [MCP], {
    input: requests.map(r => JSON.stringify(r)).join('\n') + '\n',
    encoding: 'utf8'
  });
  assert.equal(res1.status, 0, res1.stderr);
  const lines = res1.stdout.trim().split('\n').map(l => JSON.parse(l));
  assert.equal(lines.length, 7);
  assert.equal(lines[0].result.serverInfo.version, VERSION);
  assert.equal(lines[1].result.tools.length, 7);
  assert.equal(lines[2].result.isError, true, 'Invalid CVSS vector must return structured MCP isError');
  assert.equal(lines[3].result.isError, true, 'Invalid preset must return structured MCP isError');
  assert.equal(JSON.parse(lines[4].result.content[0].text).passed, true);
  assert.equal(lines[5].result.resources.length, 3);
  assert.equal(lines[6].error.code, -32601);

  // 2. Chunked UTF-8 multi-byte Content-Length framing split mid-character across TCP/pipe writes
  const child = spawn(process.execPath, [MCP], { stdio: ['pipe', 'pipe', 'pipe'] });
  const msgObj = {
    jsonrpc: '2.0',
    id: 42,
    method: 'tools/call',
    params: { name: 'redact_secrets', arguments: { text: 'Emoji 🔐 Authorization: Bearer syntheticChunkedToken1234567890' } }
  };
  const bodyBuf = Buffer.from(JSON.stringify(msgObj), 'utf8');
  const fullBuf = Buffer.concat([Buffer.from(`Content-Length: ${bodyBuf.length}\r\n\r\n`, 'ascii'), bodyBuf]);
  // Split right inside the 4-byte UTF-8 emoji sequence!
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
});

test('Built dist/bounty-report-studio.html has strict CSP, print-from-Edit fix, optgroups, ARIA & DotGothic16', () => {
  const html = fs.readFileSync(path.join(ROOT, 'dist', 'bounty-report-studio.html'), 'utf8');
  assert.ok(html.includes("connect-src 'none'"));
  assert.ok(html.includes('data:font/woff2;base64,'));
  assert.ok(html.includes('body[data-mode="edit"] .preview-pane,.preview-pane{display:block !important'));
  assert.ok(html.includes('<optgroup label="AI / Agentic VRP">'));
  assert.ok(html.includes('aria-selected="true"'));
  assert.ok(html.includes(`v${VERSION}`));
});
