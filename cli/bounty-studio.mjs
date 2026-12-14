#!/usr/bin/env node
/**
 * Bounty Report Studio CLI (Manual + Agentic / CI Automation).
 * Zero external runtime dependencies (Node >= 18).
 */

import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { calculateCVSS31 } from '../core/cvss31.mjs';
import { PROGRAM_LIST, PROGRAMS, getProgram } from '../core/programs.mjs';
import { DEFAULT_PROFILE, PRESETS, VERSION, createReportFromPreset } from '../core/presets.mjs';
import { lintReport, redactReport, redactSecrets } from '../core/linter.mjs';
import { renderMarkdown, renderStandaloneHtml } from '../core/renderers.mjs';
import { normalizeProfile, validateReport } from '../core/validate.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function loadWoff2() {
  const p = path.join(ROOT, 'studio', 'dotgothic16.woff2.b64');
  return fs.existsSync(p) ? fs.readFileSync(p, 'utf8').trim() : '';
}

const BOOLEAN_FLAGS = new Set(['json', 'strict', 'redact', 'json-report', 'help', 'version']);
const VALUE_FLAGS = new Set(['preset', 'program', 'profile', 'format', 'theme', 'port', 'out']);

function parseArgs(argv) {
  const pos = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-o') {
      if (i + 1 >= argv.length) throw new Error('Flag -o requires an output path.');
      flags.out = argv[++i];
    } else if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq !== -1) {
        flags[a.slice(2, eq)] = a.slice(eq + 1);
      } else {
        const k = a.slice(2);
        if (BOOLEAN_FLAGS.has(k)) {
          flags[k] = true;
        } else if (VALUE_FLAGS.has(k)) {
          const next = argv[i + 1];
          if (next === undefined || next.startsWith('--')) {
            throw new Error(`Flag --${k} requires a value.`);
          }
          flags[k] = next;
          i++;
        } else {
          const next = argv[i + 1];
          if (next !== undefined && !next.startsWith('--')) {
            flags[k] = next;
            i++;
          } else {
            flags[k] = true;
          }
        }
      }
    } else {
      pos.push(a);
    }
  }
  return { cmd: pos[0] || 'help', args: pos.slice(1), flags };
}

function readInput(fileArg) {
  if (!fileArg || fileArg === '-') {
    if (process.stdin.isTTY) {
      throw new Error('No input file specified and nothing piped on STDIN. Pass a file path or pipe JSON (e.g., cat finding.json | bounty-studio render -).');
    }
    return fs.readFileSync(0, 'utf8');
  }
  return fs.readFileSync(path.resolve(fileArg), 'utf8');
}

function writeOutput(outPath, content) {
  if (outPath) {
    const abs = path.resolve(outPath);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf8');
    console.error(`Wrote ${abs} (${Buffer.byteLength(content, 'utf8')} bytes)`);
  } else {
    process.stdout.write(content);
  }
}

function loadProfile(profilePath) {
  if (!profilePath) return DEFAULT_PROFILE;
  const raw = JSON.parse(fs.readFileSync(path.resolve(profilePath), 'utf8'));
  return normalizeProfile(raw);
}

function findChromeBinary() {
  const candidates = [
    process.env.CHROME_PATH,
    'google-chrome',
    'google-chrome-stable',
    'chromium',
    'chromium-browser',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
  ].filter(Boolean);
  for (const bin of candidates) {
    const res = spawnSync(bin, ['--version'], { stdio: 'ignore' });
    if (res.status === 0) return bin;
  }
  return null;
}

function printHelp() {
  console.log(`bounty-studio v${VERSION} - Zero-Dependency Manual & Agentic Bug Bounty Report Engine

USAGE:
  bounty-studio <command> [options]

COMMANDS:
  init       Generate a structured finding JSON from a domain preset
             [--preset web_api|ai_agentic|re_binary|crypto_zkp|mobile_app|blank]
             [--program <program_id>] [--profile <profile.json>] [-o finding.json]

  profile-init  Generate a customizable researcher branding profile JSON
             [-o profile.json]

  cvss       Calculate official FIRST.org CVSS v3.1 score & platform mappings
             <CVSS:3.1/AV:.../A:...>

  redact     Deterministically scrub live tokens, JWTs, API keys & cookies
             [file|-] [--json-report] [-o output]

  lint       Validate schema + run secret-leak, hype & program-specific triage gate
             [file|-] [--program <id>] [--strict] [--json]

  render     Compile finding JSON to platform Markdown, standalone HTML, or A4 PDF
             [file|-] [--format md|html|pdf|json] [--program <id>]
             [--theme dark|light] [--profile <profile.json>] [--redact] [-o out]

  programs   List all 12 supported bug bounty platforms & VRP adapters [--json]
  presets    List all 6 domain presets [--json]
  schema     Print strict JSON Schema for agents [report|profile]
  serve      Launch local zero-telemetry Web Studio server [--port 4180]
  mcp        Start native STDIO MCP server (for Claude Code / Cursor / Agents)
  version    Print version

EXAMPLES:
  bounty-studio init --preset ai_agentic --program google_ai_vrp -o finding.json
  bounty-studio lint finding.json --strict
  cat finding.json | bounty-studio render --program hackerone --format md -o report.md
  bounty-studio render finding.json --format html --theme dark --profile my.json -o report.html
`);
}

async function main() {
  const { cmd, args, flags } = parseArgs(process.argv.slice(2));

  if (cmd === 'help' || cmd === '--help' || cmd === '-h' || flags.help) {
    printHelp();
    return;
  }
  if (cmd === 'version' || cmd === '--version' || cmd === '-v') {
    console.log(VERSION);
    return;
  }

  if (cmd === 'programs') {
    if (flags.json) {
      const clean = PROGRAM_LIST.map(({ id, name, category, severityScale, payoutMultipliers, rejectionTraps }) => ({
        id, name, category, severityScale, payoutMultipliers, rejectionTraps
      }));
      console.log(JSON.stringify(clean, null, 2));
    } else {
      for (const p of PROGRAM_LIST) {
        console.log(`${p.id.padEnd(15)} | ${p.category.padEnd(22)} | ${p.name}`);
      }
    }
    return;
  }

  if (cmd === 'presets') {
    const list = Object.values(PRESETS).map(p => ({ id: p.id, label: p.label, defaultProgram: p.defaultProgram, vector: p.vector }));
    if (flags.json) {
      console.log(JSON.stringify(list, null, 2));
    } else {
      for (const p of list) {
        console.log(`${p.id.padEnd(12)} | ${p.vector.padEnd(8)} | ${p.defaultProgram.padEnd(15)} | ${p.label}`);
      }
    }
    return;
  }

  if (cmd === 'schema') {
    const which = (args[0] || 'report').toLowerCase();
    const fname = which === 'profile' ? 'profile.schema.json' : 'report.schema.json';
    process.stdout.write(fs.readFileSync(path.join(ROOT, 'schema', fname), 'utf8'));
    return;
  }

  if (cmd === 'profile-init') {
    writeOutput(flags.out, JSON.stringify(DEFAULT_PROFILE, null, 2) + '\n');
    return;
  }

  if (cmd === 'init') {
    const presetId = flags.preset || 'web_api';
    if (!PRESETS[presetId]) {
      console.error(`Unknown preset "${presetId}". Valid presets: ${Object.keys(PRESETS).join(', ')}`);
      process.exit(2);
    }
    if (flags.program && !PROGRAMS[flags.program]) {
      console.error(`Unknown program "${flags.program}". Valid programs: ${Object.keys(PROGRAMS).join(', ')}`);
      process.exit(2);
    }
    const profile = loadProfile(flags.profile);
    const report = createReportFromPreset(presetId, flags.program || null, profile);
    writeOutput(flags.out, JSON.stringify(report, null, 2) + '\n');
    return;
  }

  if (cmd === 'cvss') {
    const vec = args[0];
    if (!vec) {
      console.error('Error: Provide a CVSS v3.1 vector string, e.g. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N');
      process.exit(2);
    }
    console.log(JSON.stringify(calculateCVSS31(vec), null, 2));
    return;
  }

  if (cmd === 'redact') {
    const raw = readInput(args[0]);
    if (flags['json-report']) {
      const parsed = JSON.parse(raw);
      const { report, replacements } = redactReport(parsed);
      console.error(`Redacted ${replacements} sensitive pattern(s) across report JSON.`);
      writeOutput(flags.out, JSON.stringify(report, null, 2) + '\n');
    } else {
      const { text, replacements } = redactSecrets(raw);
      console.error(`Redacted ${replacements} sensitive pattern(s).`);
      writeOutput(flags.out, text);
    }
    return;
  }

  if (cmd === 'lint') {
    if (flags.program && !PROGRAMS[flags.program]) {
      console.error(`Unknown program "${flags.program}". Valid programs: ${Object.keys(PROGRAMS).join(', ')}`);
      process.exit(2);
    }
    const report = JSON.parse(readInput(args[0]));
    const schemaCheck = validateReport(report);
    const lint = lintReport(report, flags.program || null);
    const result = { schema: schemaCheck, ...lint };
    if (flags.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(`Program:   ${lint.programName} (${lint.program})`);
      console.log(`Schema:    ${schemaCheck.valid ? 'VALID' : 'INVALID (' + schemaCheck.errors.length + ' errors)'}`);
      console.log(`Readiness: ${lint.readiness}% (${lint.errCount} blockers, ${lint.warnCount} advisories)`);
      for (const e of schemaCheck.errors) console.log(`  [SCHEMA ERROR] ${e}`);
      for (const f of lint.findings) console.log(`  [${f.lvl.toUpperCase()}] ${f.msg}`);
      if (schemaCheck.valid && !lint.findings.length) console.log('  [PASS] Ready for submission.');
    }
    const fail = !schemaCheck.valid || !lint.passed || (flags.strict && !lint.strictPassed);
    if (fail) process.exit(1);
    return;
  }

  if (cmd === 'render') {
    if (flags.program && !PROGRAMS[flags.program]) {
      console.error(`Unknown program "${flags.program}". Valid programs: ${Object.keys(PROGRAMS).join(', ')}`);
      process.exit(2);
    }
    let report = JSON.parse(readInput(args[0]));
    if (flags.redact) {
      const r = redactReport(report);
      report = r.report;
      if (r.replacements > 0) console.error(`Auto-redacted ${r.replacements} secret(s) prior to render.`);
    }
    const check = validateReport(report);
    if (!check.valid) {
      console.error('Schema validation failed:\n - ' + check.errors.join('\n - '));
      process.exit(1);
    }
    const profile = loadProfile(flags.profile);
    const fmt = String(flags.format || 'md').toLowerCase();
    const progId = flags.program || report.programId;
    const theme = flags.theme === 'light' ? 'light' : 'dark';

    if (fmt === 'md' || fmt === 'markdown') {
      const md = renderMarkdown(report, profile, progId);
      writeOutput(flags.out, md);
      return;
    }
    if (fmt === 'json') {
      const cv = calculateCVSS31(report.cvss);
      const lint = lintReport(report, progId);
      writeOutput(flags.out, JSON.stringify({ report, cvss: cv, lint, program: getProgram(progId).name }, null, 2) + '\n');
      return;
    }
    if (fmt === 'html') {
      const html = renderStandaloneHtml(report, profile, { theme, woff2Base64: loadWoff2() });
      writeOutput(flags.out, html);
      return;
    }
    if (fmt === 'pdf') {
      if (!flags.out) {
        console.error('Error: --format pdf requires -o <output.pdf>');
        process.exit(2);
      }
      const chrome = findChromeBinary();
      if (!chrome) {
        console.error('Error: No local Chrome/Chromium binary found for headless PDF export. Render --format html and print to PDF in any browser, or set CHROME_PATH.');
        process.exit(2);
      }
      const html = renderStandaloneHtml(report, profile, { theme, woff2Base64: loadWoff2() });
      const tmpHtml = path.join(os.tmpdir(), `brs-${Date.now()}.html`);
      const absPdf = path.resolve(flags.out);
      fs.mkdirSync(path.dirname(absPdf), { recursive: true });
      fs.writeFileSync(tmpHtml, html, 'utf8');
      try {
        const res = spawnSync(chrome, [
          '--headless=new',
          '--disable-gpu',
          '--disable-dev-shm-usage',
          '--no-sandbox',
          '--no-pdf-header-footer',
          `--print-to-pdf=${absPdf}`,
          `file://${tmpHtml}`
        ], { encoding: 'utf8' });
        if (res.status !== 0 || !fs.existsSync(absPdf)) {
          console.error('Chrome PDF export failed:', res.stderr || res.stdout);
          process.exit(1);
        }
        console.error(`Wrote ${absPdf} (${fs.statSync(absPdf).size} bytes)`);
      } finally {
        if (fs.existsSync(tmpHtml)) fs.unlinkSync(tmpHtml);
      }
      return;
    }
    console.error(`Unknown format "${fmt}". Expected md, html, pdf, or json.`);
    process.exit(2);
  }

  if (cmd === 'serve') {
    const port = Number(flags.port || 4180);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      console.error(`Invalid port: ${flags.port}`);
      process.exit(2);
    }
    const studioFile = path.join(ROOT, 'dist', 'bounty-report-studio.html');
    if (!fs.existsSync(studioFile)) {
      console.error('dist/bounty-report-studio.html not found. Run `npm run build` first.');
      process.exit(1);
    }
    const server = http.createServer((req, res) => {
      const pathname = (req.url || '/').split('?')[0];
      if (pathname === '/favicon.ico') {
        res.writeHead(204);
        res.end();
        return;
      }
      if (pathname === '/health') {
        const health = JSON.stringify({ status: 'ok', version: VERSION });
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(req.method === 'HEAD' ? undefined : health);
        return;
      }
      if (pathname !== '/' && pathname !== '/index.html' && pathname !== '/bounty-report-studio.html') {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Not Found');
        return;
      }
      const body = fs.readFileSync(studioFile);
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Length': body.length,
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': 'no-store, no-cache, must-revalidate'
      });
      if (req.method === 'HEAD') { res.end(); return; }
      res.end(body);
    });
    server.on('error', err => {
      console.error(`Failed to start server on 127.0.0.1:${port}: ${err.message}`);
      process.exit(1);
    });
    server.listen(port, '127.0.0.1', () => {
      console.log(`Bounty Report Studio v${VERSION} running locally at http://127.0.0.1:${port}/ (100% offline, zero telemetry)`);
    });
    return;
  }

  if (cmd === 'mcp') {
    const child = spawn(process.execPath, [path.join(ROOT, 'mcp', 'server.mjs')], { stdio: 'inherit' });
    child.on('exit', code => process.exit(code ?? 0));
    return;
  }

  console.error(`Unknown command: ${cmd}. Run "bounty-studio help".`);
  process.exit(2);
}

main().catch(err => {
  console.error('Error:', err.message);
  process.exit(1);
});
