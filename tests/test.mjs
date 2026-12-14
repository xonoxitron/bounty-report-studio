import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { calculateCVSS31, parseVector31 } from '../core/cvss31.mjs';
import { PROGRAM_LIST } from '../core/programs.mjs';
import { DEFAULT_PROFILE, PRESETS, VERSION, createReportFromPreset } from '../core/presets.mjs';
import { lintReport, redactReport, redactSecrets } from '../core/linter.mjs';
import { escMdCell, fenceFor, renderMarkdown, renderStandaloneHtml } from '../core/renderers.mjs';
import { isSafeImageDataUrl, normalizeProfile, normalizeReport, validateReport } from '../core/validate.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI = path.join(ROOT, 'cli', 'bounty-studio.mjs');
const MCP = path.join(ROOT, 'mcp', 'server.mjs');

test('CVSS v3.1 official FIRST.org vectors, parser edge cases & version rejection', () => {
  const cases = [
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', '10.0', 'CRITICAL', 'P1 (Critical)'],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', '9.8',  'CRITICAL', 'P1 (Critical)'],
    ['CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N', '8.1',  'HIGH',     'P2 (High)'],
    ['CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N', '7.7',  'HIGH',     'P2 (High)'],
    ['CVSS:3.1/AV:L/AC:L/PR:H/UI:R/S:U/C:H/I:H/A:H', '6.5',  'MEDIUM',   'P3 (Medium)'],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', '6.1',  'MEDIUM',   'P3 (Medium)'],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N', '5.3',  'MEDIUM',   'P3 (Medium)'],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', '0.0',  'NONE',     'P5 (Informational)']
  ];
  for (const [vec, expScore, expTier, expVrt] of cases) {
    assert.ok(parseVector31(vec), `Failed to parse ${vec}`);
    const res = calculateCVSS31(vec);
    assert.equal(res.score, expScore, vec);
    assert.equal(res.tier, expTier, vec);
    assert.equal(res.vrt, expVrt, vec);
  }
  // Reject non-3.x vectors and duplicate keys
  assert.equal(parseVector31('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'), null);
  assert.equal(parseVector31('CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P'), null);
  assert.equal(parseVector31('CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'), null);
  assert.equal(parseVector31('not-a-vector'), null);
  // Accept trailing slash & temporal suffix cleanly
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

test('Expanded secret-leak scanner, idempotent scrubber & query/header detection', () => {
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
    'sk_live_syntheticStripeKey1234567890abcd'
  ].join('\n');

  const pass1 = redactSecrets(dirty);
  assert.equal(pass1.replacements, 10, `Expected 10 secret redactions, got ${pass1.replacements}`);
  assert.ok(!pass1.text.includes('synthetic'));

  // Strict idempotency: running a second pass must perform 0 replacements
  const pass2 = redactSecrets(pass1.text);
  assert.equal(pass2.replacements, 0);
  assert.equal(pass2.text, pass1.text);

  // Also scrub asset URL & timeline fields in redactReport
  const rep = createReportFromPreset('ai_agentic', 'google_ai_vrp', DEFAULT_PROFILE);
  rep.asset = 'https://api.example.com/v1?api_key=syntheticAssetKey1234567890abcd';
  rep.tldr = 'This bug could potentially leak Authorization: Bearer syntheticLiveTokenExample9876543210abcd.';
  rep.reproRate = 'unknown';
  const badLint = lintReport(rep, 'google_ai_vrp');
  assert.ok(badLint.errCount >= 2);
  assert.ok(badLint.warnCount >= 2);

  const cleaned = redactReport(rep);
  assert.equal(cleaned.replacements, 2);
  assert.equal(lintReport(cleaned.report, 'google_ai_vrp').errCount, 0);

  const imm = createReportFromPreset('web_api', 'immunefi', DEFAULT_PROFILE);
  assert.ok(lintReport(imm, 'immunefi').findings.some(f => f.msg.includes('[IMMUNEFI]')));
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
  const validPng = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==';
  assert.equal(isSafeImageDataUrl(validPng), true);

  const rep = createReportFromPreset('web_api', 'hackerone', DEFAULT_PROFILE);
  rep.evidence = [{ dataUrl: maliciousUris[3], caption: 'Malicious', redacted: false }];
  assert.equal(validateReport(rep).valid, false);
  const normRep = normalizeReport(rep);
  assert.equal(normRep.evidence.length, 0);

  const badProfile = normalizeProfile({ avatarDataUrl: maliciousUris[2] });
  assert.equal(badProfile.avatarDataUrl, '');

  const html = renderStandaloneHtml(rep, { avatarDataUrl: maliciousUris[3] }, { theme: 'dark' });
  assert.ok(!html.includes('onerror='), 'Injected onerror must never appear in HTML');
  assert.ok(!html.includes('<script'), 'Standalone HTML must contain zero scripts');
});

test('Markdown cell escaping & dynamic code-fence scaling prevent table/fence breakout', () => {
  assert.equal(escMdCell('a | b\nc'), 'a \\| b c');
  assert.equal(fenceFor('plain code'), '```');
  assert.equal(fenceFor('contains ``` triple'), '````');
  assert.equal(fenceFor('contains ```` quad'), '`````');

  const rep = createReportFromPreset('web_api', 'hackerone', DEFAULT_PROFILE);
  rep.asset = 'https://example.com/a|b\nc';
  rep.pocs = [{ label: 'Nested MD', lang: 'text', code: '```js\nconsole.log(1)\n```' }];
  const md = renderMarkdown(rep, DEFAULT_PROFILE, 'hackerone');
  assert.ok(md.includes('https://example.com/a\\|b c'), 'Pipe/newline must be escaped in Markdown table');
  assert.ok(md.includes('````text\n```js'), 'Nested triple backticks must scale outer fence to 4 backticks');
});

test('Standalone HTML dossier respects Dark/Light theme, custom palette & typography', () => {
  const rep = createReportFromPreset('crypto_zkp', 'immunefi', DEFAULT_PROFILE);
  const customProfile = normalizeProfile({
    name: 'Custom Security Lab',
    handle: '@seclab',
    palette: 'cobalt_corp',
    customAccent: '#00e5ff',
    headingFont: 'sans'
  });
  const htmlDark = renderStandaloneHtml(rep, customProfile, { theme: 'dark' });
  const htmlLight = renderStandaloneHtml(rep, customProfile, { theme: 'light' });
  assert.ok(!htmlDark.includes('<script'));
  assert.ok(htmlDark.includes('Custom Security Lab'));
  assert.ok(htmlDark.includes('#00e5ff'));
  assert.ok(htmlLight.includes('data-report-theme="light"'));
  assert.ok(htmlLight.includes('@page{size:A4;margin:10mm;background:#ffffff}'));
});

test('CLI end-to-end: boolean flag ordering, fail-fast validation, STDIN piping & version', () => {
  assert.equal(execFileSync(process.execPath, [CLI, 'version'], { encoding: 'utf8' }).trim(), VERSION);

  // Invalid preset/program must fail fast with exit code 2
  const badPreset = spawnSync(process.execPath, [CLI, 'init', '--preset', 'does_not_exist'], { encoding: 'utf8' });
  assert.equal(badPreset.status, 2);
  const badProg = spawnSync(process.execPath, [CLI, 'init', '--program', 'does_not_exist'], { encoding: 'utf8' });
  assert.equal(badProg.status, 2);

  // Boolean flags BEFORE positional filename MUST NOT swallow the filename!
  const tmpFile = path.join(os.tmpdir(), `brs-test-${Date.now()}.json`);
  try {
    execFileSync(process.execPath, [CLI, 'init', '--preset', 'ai_agentic', '--program', 'google_ai_vrp', '-o', tmpFile]);
    const lintBeforePos = spawnSync(process.execPath, [CLI, 'lint', '--strict', '--json', tmpFile], { encoding: 'utf8' });
    assert.equal(lintBeforePos.status, 0, lintBeforePos.stdout + lintBeforePos.stderr);
    assert.equal(JSON.parse(lintBeforePos.stdout).strictPassed, true);

    const renderBeforePos = spawnSync(process.execPath, [CLI, 'render', '--redact', '--format', 'md', tmpFile], { encoding: 'utf8' });
    assert.equal(renderBeforePos.status, 0, renderBeforePos.stderr);
    assert.ok(renderBeforePos.stdout.includes('Google AI VRP'));

    const cvssOut = execFileSync(process.execPath, [CLI, 'cvss', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'], { encoding: 'utf8' });
    assert.equal(JSON.parse(cvssOut).score, '9.8');
  } finally {
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  }
});

test('MCP STDIO server: newline-delimited JSON-RPC AND Content-Length framed transport', () => {
  const sample = createReportFromPreset('web_api', 'hackerone', DEFAULT_PROFILE);

  // 1. Newline-delimited transport (standard MCP 2024-11-05+)
  const requests = [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'calculate_cvss31', arguments: { vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N' } } },
    { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'lint_report', arguments: { report: sample, programId: 'hackerone' } } },
    { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'render_markdown', arguments: { report: sample, programId: 'msrc' } } },
    { jsonrpc: '2.0', id: 6, method: 'resources/list' },
    { jsonrpc: '2.0', id: 7, method: 'resources/read', params: { uri: 'bounty://schema/report' } },
    { jsonrpc: '2.0', id: 8, method: 'unknown/method' }
  ];
  const res1 = spawnSync(process.execPath, [MCP], {
    input: requests.map(r => JSON.stringify(r)).join('\n') + '\n',
    encoding: 'utf8'
  });
  assert.equal(res1.status, 0, res1.stderr);
  const lines = res1.stdout.trim().split('\n').map(l => JSON.parse(l));
  assert.equal(lines.length, 8); // notification produces no response
  assert.equal(lines[0].result.serverInfo.version, VERSION);
  assert.equal(lines[1].result.tools.length, 7);
  assert.equal(JSON.parse(lines[2].result.content[0].text).score, '7.7');
  assert.equal(JSON.parse(lines[3].result.content[0].text).passed, true);
  assert.ok(lines[4].result.content[0].text.includes('MSRC Severity Alignment'));
  assert.equal(lines[5].result.resources.length, 3);
  assert.equal(JSON.parse(lines[6].result.contents[0].text).properties.programId.enum.length, 12);
  assert.equal(lines[7].error.code, -32601);

  // 2. Content-Length LSP-style framing WITHOUT trailing newline
  const frameMsg = (obj) => {
    const s = JSON.stringify(obj);
    return `Content-Length: ${Buffer.byteLength(s, 'utf8')}\r\n\r\n${s}`;
  };
  const framedIn = frameMsg({ jsonrpc: '2.0', id: 10, method: 'ping' }) +
                   frameMsg({ jsonrpc: '2.0', id: 11, method: 'tools/call', params: { name: 'list_programs', arguments: {} } });
  const res2 = spawnSync(process.execPath, [MCP], { input: framedIn, encoding: 'utf8' });
  assert.equal(res2.status, 0, res2.stderr);
  assert.ok(res2.stdout.includes('Content-Length:'), 'Expected Content-Length framed response');
  assert.ok(res2.stdout.includes('"id":10') && res2.stdout.includes('"id":11'));
  assert.ok(res2.stdout.includes('google_ai_vrp'));
});

test('Built dist/bounty-report-studio.html has strict CSP, print-from-Edit fix, optgroups & DotGothic16', () => {
  const html = fs.readFileSync(path.join(ROOT, 'dist', 'bounty-report-studio.html'), 'utf8');
  assert.ok(html.includes("connect-src 'none'"));
  assert.ok(html.includes('data:font/woff2;base64,'));
  assert.ok(html.includes('body[data-mode="edit"] .preview-pane,.preview-pane{display:block !important'));
  assert.ok(html.includes('<optgroup label="AI / Agentic VRP">'));
  assert.ok(html.includes(`v${VERSION}`));
});
