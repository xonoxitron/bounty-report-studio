import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { calculateCVSS31, parseVector31 } from '../core/cvss31.mjs';
import { PROGRAM_LIST, getProgram } from '../core/programs.mjs';
import { DEFAULT_PROFILE, PRESETS, createReportFromPreset } from '../core/presets.mjs';
import { lintReport, redactReport, redactSecrets } from '../core/linter.mjs';
import { renderMarkdown, renderStandaloneHtml } from '../core/renderers.mjs';
import { normalizeProfile, validateReport } from '../core/validate.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI = path.join(ROOT, 'cli', 'bounty-studio.mjs');
const MCP = path.join(ROOT, 'mcp', 'server.mjs');

test('CVSS v3.1 official FIRST.org base score vectors & parser', () => {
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
    const parsed = parseVector31(vec);
    assert.ok(parsed, `Failed to parse ${vec}`);
    const res = calculateCVSS31(vec);
    assert.equal(res.score, expScore, vec);
    assert.equal(res.tier, expTier, vec);
    assert.equal(res.vrt, expVrt, vec);
    assert.equal(res.vector, vec);
  }
  assert.equal(parseVector31('not-a-vector'), null);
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

test('Secret-leak scanner, deterministic scrubber, and program-specific lint rules', () => {
  const dirty = [
    'Authorization: Bearer syntheticLiveTokenExample9876543210abcd',
    'Cookie: session=syntheticSessionCookieValue9876543210; theme=dark',
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123456',
    'ghp_syntheticFakeGitHubToken1234567890abcd'
  ].join('\n');

  const scrubbed = redactSecrets(dirty);
  assert.equal(scrubbed.replacements, 4);
  assert.ok(!scrubbed.text.includes('syntheticLiveTokenExample'));
  assert.ok(!scrubbed.text.includes('ghp_synthetic'));
  assert.ok(scrubbed.text.includes('<REDACTED_TOKEN>'));
  assert.ok(scrubbed.text.includes('<REDACTED_JWT>'));
  assert.ok(scrubbed.text.includes('<REDACTED_API_KEY>'));

  const rep = createReportFromPreset('ai_agentic', 'google_ai_vrp', DEFAULT_PROFILE);
  rep.tldr = 'This bug could potentially leak Authorization: Bearer syntheticLiveTokenExample9876543210abcd.';
  rep.reproRate = 'unknown';
  const badLint = lintReport(rep, 'google_ai_vrp');
  assert.ok(badLint.errCount >= 1);
  assert.ok(badLint.warnCount >= 2);
  assert.equal(badLint.passed, false);

  const cleaned = redactReport(rep);
  assert.equal(cleaned.replacements, 1);
  assert.equal(lintReport(cleaned.report, 'google_ai_vrp').errCount, 0);

  const imm = createReportFromPreset('web_api', 'immunefi', DEFAULT_PROFILE);
  const immLint = lintReport(imm, 'immunefi');
  assert.ok(immLint.findings.some(f => f.msg.includes('[IMMUNEFI]')));
});

test('Standalone HTML dossier renderer respects Dark/Light theme, custom palette, and zero JS', () => {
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
  assert.ok(!htmlDark.includes('<script'), 'Standalone HTML must contain zero scripts');
  assert.ok(htmlDark.includes('Custom Security Lab'));
  assert.ok(htmlDark.includes('#00e5ff'));
  assert.ok(htmlLight.includes('data-report-theme="light"'));
  assert.ok(htmlLight.includes('@page{size:A4;margin:10mm;background:#ffffff}'));
});

test('CLI end-to-end: init -> lint -> redact -> STDIN render', () => {
  const initOut = execFileSync(process.execPath, [CLI, 'init', '--preset', 'ai_agentic', '--program', 'google_ai_vrp'], { encoding: 'utf8' });
  const parsed = JSON.parse(initOut);
  assert.equal(parsed.programId, 'google_ai_vrp');

  const lintRes = spawnSync(process.execPath, [CLI, 'lint', '-', '--strict', '--json'], { input: initOut, encoding: 'utf8' });
  assert.equal(lintRes.status, 0, lintRes.stdout + lintRes.stderr);
  assert.equal(JSON.parse(lintRes.stdout).strictPassed, true);

  const mdRes = spawnSync(process.execPath, [CLI, 'render', '-', '--program', 'bugcrowd', '--format', 'md'], { input: initOut, encoding: 'utf8' });
  assert.equal(mdRes.status, 0);
  assert.ok(mdRes.stdout.includes('Bugcrowd VRT Alignment'));

  const cvssOut = execFileSync(process.execPath, [CLI, 'cvss', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'], { encoding: 'utf8' });
  assert.equal(JSON.parse(cvssOut).score, '9.8');

  const progsOut = execFileSync(process.execPath, [CLI, 'programs', '--json'], { encoding: 'utf8' });
  assert.equal(JSON.parse(progsOut).length, 12);
});

test('MCP STDIO JSON-RPC 2.0 server end-to-end: initialize, tools, resources', () => {
  const sample = createReportFromPreset('web_api', 'hackerone', DEFAULT_PROFILE);
  const requests = [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'calculate_cvss31', arguments: { vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N' } } },
    { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'lint_report', arguments: { report: sample, programId: 'hackerone' } } },
    { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'render_markdown', arguments: { report: sample, programId: 'msrc' } } },
    { jsonrpc: '2.0', id: 6, method: 'resources/list' },
    { jsonrpc: '2.0', id: 7, method: 'resources/read', params: { uri: 'bounty://schema/report' } }
  ];
  const res = spawnSync(process.execPath, [MCP], {
    input: requests.map(r => JSON.stringify(r)).join('\n') + '\n',
    encoding: 'utf8'
  });
  assert.equal(res.status, 0, res.stderr);
  const lines = res.stdout.trim().split('\n').map(l => JSON.parse(l));
  assert.equal(lines.length, 7);
  assert.equal(lines[0].result.serverInfo.name, 'bounty-report-studio');
  assert.equal(lines[1].result.tools.length, 7);
  assert.equal(JSON.parse(lines[2].result.content[0].text).score, '7.7');
  assert.equal(JSON.parse(lines[3].result.content[0].text).passed, true);
  assert.ok(lines[4].result.content[0].text.includes('MSRC Severity Alignment'));
  assert.equal(lines[5].result.resources.length, 3);
  assert.ok(JSON.parse(lines[6].result.contents[0].text).properties.programId.enum.length === 12);
});

test('Built dist/bounty-report-studio.html exists, has strict CSP, and embeds DotGothic16', () => {
  const html = fs.readFileSync(path.join(ROOT, 'dist', 'bounty-report-studio.html'), 'utf8');
  assert.ok(html.includes("connect-src 'none'"));
  assert.ok(html.includes('data:font/woff2;base64,'));
  assert.ok(html.includes('google_ai_vrp'));
  assert.ok(html.includes('immunefi'));
  assert.ok(html.includes('apple_bounty'));
});
