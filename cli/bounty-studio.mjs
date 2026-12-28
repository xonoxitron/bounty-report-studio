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
import { fileURLToPath, pathToFileURL } from 'node:url';

import { calculateCVSS31 } from '../core/cvss31.mjs';
import { calculateCVSS40, parseVector40 } from '../core/cvss40.mjs';
import { PROGRAM_LIST, PROGRAMS, getProgram } from '../core/programs.mjs';
import { DEFAULT_PROFILE, PRESETS, VERSION, createReportFromPreset } from '../core/presets.mjs';
import { lintReport, redactReport, redactSecrets } from '../core/linter.mjs';
import { buildEvidenceManifest, verifyEvidenceManifest } from '../core/manifest.mjs';
import { renderLlmPrompt, renderMarkdown, renderStandaloneHtml } from '../core/renderers.mjs';
import { importBoresightDraft, importSarifToReports, isBoresightDraft, renderSarifJson } from '../core/sarif.mjs';
import { normalizeProfile, validateProfile, validateReport } from '../core/validate.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const MAX_INPUT_BYTES = 32 * 1024 * 1024;

function loadWoff2() {
  const p = path.join(ROOT, 'studio', 'dotgothic16.woff2.b64');
  return fs.existsSync(p) ? fs.readFileSync(p, 'utf8').trim() : '';
}

const BOOLEAN_FLAGS = new Set([
  'json', 'strict', 'redact', 'no-redact', 'strict-redact',
  'raw-slot', 'json-report', 'all', 'help', 'version'
]);
const VALUE_FLAGS = new Set(['preset', 'program', 'profile', 'format', 'prompt-mode', 'theme', 'port', 'out', 'index', 'verify', 'attach', 'root']);

function assertSafePath(rawPath, label = 'path', rootDir = null) {
  if (typeof rawPath !== 'string' || !rawPath || rawPath.includes('\0')) {
    throw usageError(`Invalid ${label}: must be a non-empty path without NUL bytes.`);
  }
  const abs = path.resolve(rawPath);
  if (rootDir) {
    const absRoot = path.resolve(rootDir);
    if (abs !== absRoot && !abs.startsWith(absRoot + path.sep)) {
      throw usageError(`Path traversal blocked for ${label}: "${rawPath}" escapes root "${absRoot}".`);
    }
  }
  return abs;
}

function usageError(msg) {
  const err = new Error(msg);
  err.exitCode = 2;
  return err;
}

function resolveRedactFlag(flags, defaultValue) {
  if (flags['no-redact'] === true && flags.redact === true) {
    throw usageError('Conflicting flags: cannot specify both --redact and --no-redact.');
  }
  if (flags['no-redact'] === true) return false;
  if (flags.redact !== undefined) return flags.redact === true;
  return defaultValue;
}

function parseArgs(argv) {
  const pos = [];
  const flags = Object.create(null);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') {
      pos.push(...argv.slice(i + 1));
      break;
    }
    if (a === '-h') {
      flags.help = true;
      continue;
    }
    if (a === '-v') {
      flags.version = true;
      continue;
    }
    if (a === '-o') {
      const next = argv[i + 1];
      if (next === undefined || next === '' || next.startsWith('-')) {
        throw usageError('Flag -o requires a non-empty output path.');
      }
      flags.out = next;
      i++;
      continue;
    }
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq !== -1) {
        const k = a.slice(2, eq);
        const val = a.slice(eq + 1);
        if (BOOLEAN_FLAGS.has(k)) {
          if (val === 'true') flags[k] = true;
          else if (val === 'false') flags[k] = false;
          else throw usageError(`Boolean flag --${k} expects true or false, got "${val}".`);
        } else if (VALUE_FLAGS.has(k)) {
          if (val === '') throw usageError(`Flag --${k} requires a non-empty value.`);
          flags[k] = val;
        } else {
          throw usageError(`Unknown flag: --${k}`);
        }
      } else {
        const k = a.slice(2);
        if (BOOLEAN_FLAGS.has(k)) {
          flags[k] = true;
        } else if (VALUE_FLAGS.has(k)) {
          const next = argv[i + 1];
          if (next === undefined || next === '' || next.startsWith('-')) {
            throw usageError(`Flag --${k} requires a value.`);
          }
          flags[k] = next;
          i++;
        } else {
          throw usageError(`Unknown flag: --${k}`);
        }
      }
      continue;
    }
    if (a.startsWith('-') && a !== '-') {
      throw usageError(`Unknown flag: ${a}`);
    }
    pos.push(a);
  }
  return { cmd: pos[0] || '', args: pos.slice(1), flags };
}

async function readInput(fileArg) {
  if (!fileArg || fileArg === '-') {
    if (process.stdin.isTTY) {
      throw usageError('No input file specified and nothing piped on STDIN. Pass a file path or pipe JSON (e.g., cat finding.json | bounty-studio render -).');
    }
    const chunks = [];
    let total = 0;
    for await (const chunk of process.stdin) {
      const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
      total += buf.length;
      if (total > MAX_INPUT_BYTES) {
        throw new Error(`STDIN payload exceeds maximum size limit (${MAX_INPUT_BYTES} bytes).`);
      }
      chunks.push(buf);
    }
    return Buffer.concat(chunks).toString('utf8');
  }
  const abs = assertSafePath(fileArg, 'input file');
  const st = fs.statSync(abs);
  if (!st.isFile()) throw new Error(`Input path is not a regular file: ${abs}`);
  if (st.size > MAX_INPUT_BYTES) {
    throw new Error(`Input file exceeds maximum size limit (${MAX_INPUT_BYTES} bytes): ${abs}`);
  }
  return fs.readFileSync(abs, 'utf8');
}

function writeOutput(outPath, content) {
  if (outPath) {
    const abs = assertSafePath(outPath, 'output path');
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf8');
    console.error(`Wrote ${abs} (${Buffer.byteLength(content, 'utf8')} bytes)`);
  } else {
    process.stdout.write(content);
  }
}

function loadProfile(profilePath) {
  if (!profilePath) return DEFAULT_PROFILE;
  const abs = assertSafePath(profilePath, 'profile path');
  const st = fs.statSync(abs);
  if (!st.isFile() || st.size > MAX_INPUT_BYTES) {
    throw new Error(`Invalid profile file or exceeds size cap: ${abs}`);
  }
  const raw = JSON.parse(fs.readFileSync(abs, 'utf8'));
  const check = validateProfile(raw);
  if (!check.valid) {
    throw new Error('Invalid profile JSON:\n - ' + check.errors.join('\n - '));
  }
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

function needsNoSandbox() {
  if (process.env.BRS_CHROME_NO_SANDBOX === '1' || process.env.CI === 'true') return true;
  if (typeof process.getuid === 'function' && process.getuid() === 0) return true;
  return fs.existsSync('/.dockerenv');
}

function maybeConvertBoresightDraft(parsed, opts) {
  if (!isBoresightDraft(parsed)) return parsed;
  const imported = importBoresightDraft(parsed, opts);
  console.error(
    `Detected BORESIGHT draft (${imported.schema} from ${imported.sourceEngine}) - auto-converted to BountyReportStudioFinding` +
    (imported.redactedSecrets > 0 ? ` (${imported.redactedSecrets} secret(s) auto-redacted)` : '') + '.'
  );
  return imported.report;
}

function printHelp() {
  console.log(`bounty-studio v${VERSION} - Zero-Dependency Manual & Agentic Bug Bounty Report Engine

USAGE:
  bounty-studio <command> [options]

COMMANDS:
  init              Generate a structured finding JSON from a domain preset
                    [--preset web_api|ai_agentic|re_binary|crypto_zkp|mobile_app|blank]
                    [--program <program_id>] [--profile <profile.json>] [-o finding.json]

  profile-init      Generate a customizable researcher branding profile JSON
                    [-o profile.json]

  cvss              Calculate official FIRST.org CVSS v3.1 OR CVSS v4.0 MacroVector score,
                    severity tier, EQ1-EQ6 breakdown & cross-program mappings
                    <CVSS:3.1/... | CVSS:4.0/...>

  import-sarif      Import OASIS SARIF 2.1.0 (BORESIGHT, METAMORPH, IRONFORGE, SHEARWALL,
                    Semgrep, CodeQL) into validated, redacted disclosure finding draft(s)
                    [file|-] [--program <id>] [--profile <file>] [--index <n>|--all]
                    [--redact|--no-redact] [-o out.json]

  import-boresight  Import native BORESIGHT export JSON (xonoxitron.bounty-report-studio.draft.v1)
                    into a validated, redacted Bounty Report Studio finding (alias: import-draft)
                    [file|-] [--program <id>] [--profile <file>] [--redact|--no-redact]
                    [--json] [-o out.json]

  manifest          Generate or verify a deterministic SHA-256 cryptographic evidence manifest
                    [file|-] [--verify <manifest.json>] [--attach <file>] [--root <dir>]
                    [--profile <file>] [--redact] [-o manifest.json]

  redact            Deterministically scrub live tokens, JWTs, API keys, DB URIs & cookies
                    [file|-] [--json-report] [-o output]

  lint              Validate schema + run secret-leak, hype & program-specific triage gate
                    (auto-detects BORESIGHT draft JSON)
                    [file|-] [--program <id>] [--strict] [--json]

  render            Compile finding JSON (or BORESIGHT draft JSON) to Markdown, standalone HTML,
                    A4 PDF, JSON, OASIS SARIF 2.1.0, or paste-ready LLM prompt
                    [file|-] [--format md|html|pdf|json|sarif|prompt] [--program <id>]
                    [--theme dark|light] [--prompt-mode markdown|json] [--raw-slot=false]
                    [--profile <profile.json>] [--redact|--no-redact] [--strict-redact] [-o out]

  programs          List all 12 supported bug bounty platforms & VRP adapters [--json]
  presets           List all 6 domain presets [--json]
  schema            Print strict JSON Schema for agents [report|profile]
  serve             Launch local zero-telemetry Web Studio server [--port 4180]
  mcp               Start native STDIO MCP server (2025-11-25, for Claude Code / Cursor / Agents)
  version           Print version (-v / --version)

EXAMPLES:
  bounty-studio init --preset ai_agentic --program google_ai_vrp -o finding.json
  bounty-studio cvss "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
  bounty-studio import-sarif findings.sarif --program hackerone -o draft.json
  bounty-studio import-boresight boresight-draft.json --program hackerone -o draft.json
  bounty-studio manifest finding.json --attach poc.py -o evidence.manifest.json
  bounty-studio manifest finding.json --verify evidence.manifest.json --attach poc.py
  bounty-studio lint --strict finding.json
  cat finding.json | bounty-studio render --program hackerone --format sarif -o out.sarif
  bounty-studio render finding.json --format html --theme dark --redact --strict-redact -o report.html
  bounty-studio render finding.json --format prompt --program google_ai_vrp -o prompt.txt
`);
}

async function main() {
  const { cmd, args, flags } = parseArgs(process.argv.slice(2));

  if (flags.version || cmd === 'version') {
    console.log(VERSION);
    return;
  }
  if (!cmd || cmd === 'help' || flags.help) {
    printHelp();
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
    if (which !== 'report' && which !== 'profile') {
      throw usageError(`Unknown schema "${args[0]}". Expected "report" or "profile".`);
    }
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
    if (!Object.hasOwn(PRESETS, presetId)) {
      throw usageError(`Unknown preset "${presetId}". Valid presets: ${Object.keys(PRESETS).join(', ')}`);
    }
    if (flags.program && !Object.hasOwn(PROGRAMS, flags.program)) {
      throw usageError(`Unknown program "${flags.program}". Valid programs: ${Object.keys(PROGRAMS).join(', ')}`);
    }
    const profile = loadProfile(flags.profile);
    const report = createReportFromPreset(presetId, flags.program || null, profile);
    writeOutput(flags.out, JSON.stringify(report, null, 2) + '\n');
    return;
  }

  if (cmd === 'cvss') {
    const vec = args[0];
    if (!vec) {
      throw usageError('Provide a CVSS v3.1 or v4.0 vector string, e.g. CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:H/SI:N/SA:N');
    }
    if (/^CVSS:4\.0\//i.test(vec.trim())) {
      console.log(JSON.stringify(calculateCVSS40(vec), null, 2));
      return;
    }
    console.log(JSON.stringify(calculateCVSS31(vec), null, 2));
    return;
  }

  if (cmd === 'import-sarif') {
    if (flags.program && !Object.hasOwn(PROGRAMS, flags.program)) {
      throw usageError(`Unknown program "${flags.program}". Valid programs: ${Object.keys(PROGRAMS).join(', ')}`);
    }
    let idx = 0;
    if (flags.index !== undefined) {
      if (!/^\d+$/.test(String(flags.index))) {
        throw usageError(`Invalid --index "${flags.index}". Expected a non-negative integer.`);
      }
      idx = Number(flags.index);
    }
    const shouldRedact = resolveRedactFlag(flags, true);
    const profile = loadProfile(flags.profile);
    const raw = await readInput(args[0]);
    const imported = importSarifToReports(raw, {
      programId: flags.program || 'hackerone',
      profile,
      redact: shouldRedact
    });
    if (imported.reports.length === 0) {
      throw new Error('SARIF 2.1.0 document contained 0 importable findings.');
    }
    console.error(
      `Imported ${imported.summary.importedCount}/${imported.summary.totalResults} SARIF 2.1.0 finding(s) from [${imported.summary.toolNames.join(', ')}]` +
      (imported.summary.redactedSecrets > 0 ? ` (${imported.summary.redactedSecrets} secret(s) auto-redacted)` : '')
    );
    if (flags.all) {
      writeOutput(flags.out, JSON.stringify(imported, null, 2) + '\n');
    } else {
      if (idx >= imported.reports.length) {
        throw usageError(`--index ${idx} out of range (${imported.reports.length} imported finding(s)).`);
      }
      writeOutput(flags.out, JSON.stringify(imported.reports[idx], null, 2) + '\n');
    }
    return;
  }

  if (cmd === 'import-boresight' || cmd === 'import-draft') {
    if (flags.program && !Object.hasOwn(PROGRAMS, flags.program)) {
      throw usageError(`Unknown program "${flags.program}". Valid programs: ${Object.keys(PROGRAMS).join(', ')}`);
    }
    const shouldRedact = resolveRedactFlag(flags, true);
    const profile = loadProfile(flags.profile);
    const raw = await readInput(args[0]);
    const imported = importBoresightDraft(raw, {
      programId: flags.program || undefined,
      profile,
      redact: shouldRedact
    });
    console.error(
      `Imported BORESIGHT draft (${imported.sourceEngine}) -> program "${imported.report.programId}" (${imported.priorArtCount} prior-art match(es)` +
      (imported.redactedSecrets > 0 ? `, ${imported.redactedSecrets} secret(s) auto-redacted` : '') + ')'
    );
    writeOutput(flags.out, JSON.stringify(flags.json ? imported : imported.report, null, 2) + '\n');
    return;
  }

  if (cmd === 'manifest') {
    const profile = loadProfile(flags.profile);
    const shouldRedact = resolveRedactFlag(flags, false);
    const parsed = JSON.parse(await readInput(args[0]));
    const report = maybeConvertBoresightDraft(parsed, { profile, redact: shouldRedact });
    const check = validateReport(report);
    if (!check.valid) {
      console.error('Schema validation failed:\n - ' + check.errors.join('\n - '));
      process.exit(1);
    }
    const attachments = [];
    if (flags.attach) {
      const rootDir = flags.root ? assertSafePath(flags.root, 'root directory') : null;
      const attAbs = assertSafePath(flags.attach, 'attachment path', rootDir);
      const st = fs.statSync(attAbs);
      if (!st.isFile()) throw new Error(`Attachment path is not a regular file: ${attAbs}`);
      if (st.size > MAX_INPUT_BYTES) throw new Error(`Attachment exceeds maximum size limit (${MAX_INPUT_BYTES} bytes): ${attAbs}`);
      const data = fs.readFileSync(attAbs);
      attachments.push({ name: path.basename(attAbs), data: new Uint8Array(data.buffer, data.byteOffset, data.byteLength) });
    }
    if (flags.verify) {
      const manAbs = assertSafePath(flags.verify, 'manifest file');
      const st = fs.statSync(manAbs);
      if (!st.isFile() || st.size > MAX_INPUT_BYTES) throw new Error(`Invalid manifest file: ${manAbs}`);
      const manifestObj = JSON.parse(fs.readFileSync(manAbs, 'utf8'));
      const res = verifyEvidenceManifest(manifestObj, report, {
        attachments: flags.attach ? attachments : undefined
      });
      console.log(JSON.stringify(res, null, 2));
      if (!res.valid) process.exit(1);
      return;
    }
    const manifestObj = buildEvidenceManifest(report, profile, {
      redact: shouldRedact,
      attachments
    });
    writeOutput(flags.out, JSON.stringify(manifestObj, null, 2) + '\n');
    return;
  }

  if (cmd === 'redact') {
    const raw = await readInput(args[0]);
    if (flags['json-report']) {
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('--json-report expects a JSON object finding.');
      }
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
    if (flags.program && !Object.hasOwn(PROGRAMS, flags.program)) {
      throw usageError(`Unknown program "${flags.program}". Valid programs: ${Object.keys(PROGRAMS).join(', ')}`);
    }
    const parsed = JSON.parse(await readInput(args[0]));
    const report = maybeConvertBoresightDraft(parsed, { programId: flags.program || undefined, redact: false });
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
    if (flags.program && !Object.hasOwn(PROGRAMS, flags.program)) {
      throw usageError(`Unknown program "${flags.program}". Valid programs: ${Object.keys(PROGRAMS).join(', ')}`);
    }
    const fmt = String(flags.format || 'md').toLowerCase();
    if (!['md', 'markdown', 'html', 'pdf', 'json', 'sarif', 'prompt'].includes(fmt)) {
      throw usageError(`Unknown format "${fmt}". Expected md, html, pdf, json, sarif, or prompt.`);
    }
    const promptMode = flags['prompt-mode'] === undefined ? 'markdown' : String(flags['prompt-mode']).toLowerCase();
    if (promptMode !== 'markdown' && promptMode !== 'json') {
      throw usageError(`Unknown prompt mode "${flags['prompt-mode']}". Expected "markdown" or "json".`);
    }
    const theme = flags.theme === undefined ? 'dark' : String(flags.theme).toLowerCase();
    if (theme !== 'dark' && theme !== 'light') {
      throw usageError(`Unknown theme "${flags.theme}". Expected "dark" or "light".`);
    }
    const defaultRedact = fmt === 'prompt' || fmt === 'sarif';
    const shouldRedact = resolveRedactFlag(flags, defaultRedact);
    const profile = loadProfile(flags.profile);

    const parsed = JSON.parse(await readInput(args[0]));
    let report = maybeConvertBoresightDraft(parsed, {
      programId: flags.program || undefined,
      profile,
      redact: shouldRedact
    });

    if (fmt !== 'prompt' && shouldRedact) {
      const r = redactReport(report);
      report = r.report;
      if (r.replacements > 0) console.error(`Auto-redacted ${r.replacements} secret(s) prior to render.`);
    }
    const check = validateReport(report);
    if (!check.valid) {
      console.error('Schema validation failed:\n - ' + check.errors.join('\n - '));
      process.exit(1);
    }
    const progId = flags.program || report.programId;
    const effectiveReport = { ...report, programId: progId };

    // Redaction safety guardrail: loudly warn (or block under --strict-redact) if unredacted secrets remain
    if (!shouldRedact) {
      const leakCheck = lintReport(effectiveReport, progId);
      if (leakCheck.errCount > 0) {
        console.error(
          `WARNING: ${leakCheck.errCount} unredacted secret-leak risk(s) detected in ${fmt.toUpperCase()} render! ` +
          'Re-run with --redact to scrub live credentials before disclosure.'
        );
        if (flags['strict-redact'] === true) {
          console.error('Blocked by --strict-redact: refusing to emit unredacted credentials.');
          process.exit(1);
        }
      }
    }

    if (fmt === 'prompt') {
      const includeRawSlot = flags['raw-slot'] !== false;
      if (shouldRedact) {
        const redCount = redactReport(effectiveReport).replacements;
        if (redCount > 0) console.error(`Auto-redacted ${redCount} secret(s) prior to prompt render.`);
      }
      writeOutput(flags.out, renderLlmPrompt(effectiveReport, profile, progId, {
        mode: promptMode,
        redact: shouldRedact,
        includeRawSlot
      }));
      return;
    }
    if (fmt === 'md' || fmt === 'markdown') {
      writeOutput(flags.out, renderMarkdown(effectiveReport, profile, progId));
      return;
    }
    if (fmt === 'sarif') {
      writeOutput(flags.out, renderSarifJson(effectiveReport, profile, { programId: progId, redact: shouldRedact }));
      return;
    }
    if (fmt === 'json') {
      const cv = calculateCVSS31(effectiveReport.cvss);
      const cv4 = effectiveReport.cvss4 && parseVector40(effectiveReport.cvss4)
        ? calculateCVSS40(effectiveReport.cvss4)
        : null;
      const lint = lintReport(effectiveReport, progId);
      writeOutput(flags.out, JSON.stringify({ report: effectiveReport, cvss: cv, cvss4: cv4, lint, program: getProgram(progId).name }, null, 2) + '\n');
      return;
    }
    if (fmt === 'html') {
      writeOutput(flags.out, renderStandaloneHtml(effectiveReport, profile, { theme, woff2Base64: loadWoff2() }));
      return;
    }
    if (fmt === 'pdf') {
      if (!flags.out) {
        throw usageError('--format pdf requires -o <output.pdf>');
      }
      const chrome = findChromeBinary();
      if (!chrome) {
        throw usageError('No local Chrome/Chromium binary found for headless PDF export. Render --format html and print to PDF in any browser, or set CHROME_PATH.');
      }
      const html = renderStandaloneHtml(effectiveReport, profile, { theme, woff2Base64: loadWoff2() });
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'brs-'));
      const tmpHtml = path.join(tmpDir, 'report.html');
      const absPdf = assertSafePath(flags.out, 'PDF output path');
      fs.mkdirSync(path.dirname(absPdf), { recursive: true });
      fs.writeFileSync(tmpHtml, html, { encoding: 'utf8', mode: 0o600 });
      try {
        const chromeArgs = [
          '--headless=new',
          '--disable-gpu',
          '--disable-dev-shm-usage',
          ...(needsNoSandbox() ? ['--no-sandbox'] : []),
          '--no-pdf-header-footer',
          `--print-to-pdf=${absPdf}`,
          pathToFileURL(tmpHtml).href
        ];
        const res = spawnSync(chrome, chromeArgs, { encoding: 'utf8', timeout: 60000 });
        if (res.error || res.status !== 0 || !fs.existsSync(absPdf)) {
          console.error('Chrome PDF export failed:', res.error?.message || res.stderr || res.stdout || `exit ${res.status}`);
          process.exit(1);
        }
        console.error(`Wrote ${absPdf} (${fs.statSync(absPdf).size} bytes)`);
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
      return;
    }
  }

  if (cmd === 'serve') {
    const port = flags.port === undefined ? 4180 : Number(flags.port);
    if (!Number.isInteger(port) || port < 0 || port > 65535) {
      throw usageError(`Invalid port: ${flags.port}`);
    }
    const studioFile = path.join(ROOT, 'dist', 'bounty-report-studio.html');
    if (!fs.existsSync(studioFile)) {
      throw new Error('dist/bounty-report-studio.html not found. Run `npm run build` first.');
    }
    const server = http.createServer((req, res) => {
      const host = String(req.headers.host || '');
      if (host && !/^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/i.test(host)) {
        res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Forbidden Host');
        return;
      }
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        res.writeHead(405, { Allow: 'GET, HEAD', 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Method Not Allowed');
        return;
      }
      const secHeaders = {
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Content-Security-Policy': "frame-ancestors 'none'",
        'Referrer-Policy': 'no-referrer',
        'Cross-Origin-Opener-Policy': 'same-origin',
        'Cache-Control': 'no-store, no-cache, must-revalidate'
      };
      const pathname = (req.url || '/').split('?')[0];
      if (pathname === '/favicon.ico') {
        res.writeHead(204, secHeaders);
        res.end();
        return;
      }
      if (pathname === '/health') {
        const health = Buffer.from(JSON.stringify({ status: 'ok', version: VERSION }), 'utf8');
        res.writeHead(200, { ...secHeaders, 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': health.length });
        res.end(req.method === 'HEAD' ? undefined : health);
        return;
      }
      if (pathname !== '/' && pathname !== '/index.html' && pathname !== '/bounty-report-studio.html') {
        res.writeHead(404, { ...secHeaders, 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Not Found');
        return;
      }
      try {
        const body = fs.readFileSync(studioFile);
        res.writeHead(200, { ...secHeaders, 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': body.length });
        res.end(req.method === 'HEAD' ? undefined : body);
      } catch (_) {
        res.writeHead(500, { ...secHeaders, 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Studio bundle unavailable');
      }
    });
    server.on('error', err => {
      console.error(`Failed to start server on 127.0.0.1:${port}: ${err.message}`);
      process.exit(1);
    });
    const shutdown = () => {
      server.close(() => process.exit(0));
      setTimeout(() => process.exit(0), 1500).unref();
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
    server.listen(port, '127.0.0.1', () => {
      const actualPort = server.address().port;
      console.log(`Bounty Report Studio v${VERSION} running locally at http://127.0.0.1:${actualPort}/ (100% offline, zero telemetry)`);
    });
    return;
  }

  if (cmd === 'mcp') {
    const child = spawn(process.execPath, [path.join(ROOT, 'mcp', 'server.mjs')], { stdio: 'inherit' });
    const forward = sig => { if (!child.killed) child.kill(sig); };
    process.on('SIGINT', forward);
    process.on('SIGTERM', forward);
    child.on('error', err => {
      console.error('Failed to start MCP server:', err.message);
      process.exit(1);
    });
    child.on('exit', (code, signal) => process.exit(signal ? 1 : (code ?? 0)));
    return;
  }

  throw usageError(`Unknown command: ${cmd}. Run "bounty-studio help".`);
}

main().catch(err => {
  console.error('Error:', err.message);
  process.exit(err.exitCode || 1);
});
