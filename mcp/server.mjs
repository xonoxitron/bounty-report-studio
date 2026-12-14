#!/usr/bin/env node
/**
 * Native Zero-Dependency Model Context Protocol (MCP) STDIO Server
 * for Bounty Report Studio.
 *
 * Compatible with Claude Code, Cursor, Codex, Antigravity, LangGraph, and any MCP client.
 * Supports newline-delimited JSON-RPC 2.0 stdio transport (MCP 2024-11-05 / 2025-03-26).
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { calculateCVSS31 } from '../core/cvss31.mjs';
import { PROGRAM_LIST, PROGRAMS } from '../core/programs.mjs';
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

const TOOLS = [
  {
    name: 'list_programs',
    description: 'List all 12 supported bug bounty platforms and flagship VRPs along with severity scales, payout multipliers, and rejection traps.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false }
  },
  {
    name: 'get_report_template',
    description: 'Return a structured starter report JSON payload for a target domain preset and bug bounty program.',
    inputSchema: {
      type: 'object',
      properties: {
        preset: { type: 'string', enum: Object.keys(PRESETS), default: 'web_api' },
        programId: { type: 'string', enum: PROGRAM_LIST.map(p => p.id) }
      }
    }
  },
  {
    name: 'calculate_cvss31',
    description: 'Calculate official FIRST.org CVSS v3.1 base score, severity tier, subscores, Bugcrowd VRT, MSRC, and Intigriti mappings from metrics or a CVSS:3.1 vector string.',
    inputSchema: {
      type: 'object',
      properties: {
        vector: { type: 'string', description: 'CVSS:3.1 vector string (e.g., CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N)' },
        metrics: { type: 'object', description: 'Base metrics object {AV,AC,PR,UI,S,C,I,A}' }
      }
    }
  },
  {
    name: 'redact_secrets',
    description: 'Deterministically scrub live JWTs, Bearer tokens, API keys, cloud secrets, private keys, and session cookies from raw text or a report JSON object.',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'Raw HTTP request, trace, or log text to sanitize' },
        report: { type: 'object', description: 'Structured report JSON object to sanitize in full' }
      }
    }
  },
  {
    name: 'lint_report',
    description: 'Validate a structured report JSON against schema, secret-leak rules, hype-language rules, and program-specific triage criteria. Returns blockers, advisories, and readiness score (0-100).',
    inputSchema: {
      type: 'object',
      required: ['report'],
      properties: {
        report: { type: 'object' },
        programId: { type: 'string', enum: PROGRAM_LIST.map(p => p.id) }
      }
    }
  },
  {
    name: 'render_markdown',
    description: 'Compile a validated report JSON into submission-ready platform-native Markdown for any of the 12 top bug bounty programs.',
    inputSchema: {
      type: 'object',
      required: ['report'],
      properties: {
        report: { type: 'object' },
        programId: { type: 'string', enum: PROGRAM_LIST.map(p => p.id) },
        profile: { type: 'object', description: 'Optional researcher customization profile' },
        autoRedact: { type: 'boolean', default: true }
      }
    }
  },
  {
    name: 'render_html_dossier',
    description: 'Compile a validated report JSON into a standalone, zero-JS, offline V4-styled HTML dossier (Obsidian Dark or Boardroom Light, ready for full-bleed A4 PDF export).',
    inputSchema: {
      type: 'object',
      required: ['report'],
      properties: {
        report: { type: 'object' },
        theme: { type: 'string', enum: ['dark', 'light'], default: 'dark' },
        profile: { type: 'object', description: 'Optional researcher branding, palette, and font profile' },
        autoRedact: { type: 'boolean', default: true }
      }
    }
  }
];

const RESOURCES = [
  {
    uri: 'bounty://schema/report',
    name: 'Report JSON Schema',
    description: 'Strict JSON Schema Draft 2020-12 for structured vulnerability disclosure reports.',
    mimeType: 'application/schema+json'
  },
  {
    uri: 'bounty://schema/profile',
    name: 'Researcher Profile Schema',
    description: 'JSON Schema for customizable researcher identity, avatar, palette, and typography.',
    mimeType: 'application/schema+json'
  },
  {
    uri: 'bounty://playbook',
    name: 'Elite Bug Bounty Reporting Playbook',
    description: 'Field guide synthesizing top hunter & triager practices across all 12 platforms.',
    mimeType: 'text/markdown'
  }
];

function toolErr(msg) {
  return { isError: true, content: [{ type: 'text', text: String(msg) }] };
}

function callTool(name, args = {}) {
  switch (name) {
    case 'list_programs': {
      const data = PROGRAM_LIST.map(({ id, name: n, category, severityScale, payoutMultipliers, rejectionTraps }) => ({
        id, name: n, category, severityScale, payoutMultipliers, rejectionTraps
      }));
      return { content: [{ type: 'text', text: JSON.stringify(data, null, 2) }] };
    }
    case 'get_report_template': {
      const presetId = args.preset || 'web_api';
      if (!PRESETS[presetId]) {
        return toolErr(`Unknown preset "${presetId}". Valid presets: ${Object.keys(PRESETS).join(', ')}`);
      }
      if (args.programId && !PROGRAMS[args.programId]) {
        return toolErr(`Unknown programId "${args.programId}". Valid programs: ${Object.keys(PROGRAMS).join(', ')}`);
      }
      const tpl = createReportFromPreset(presetId, args.programId || null, DEFAULT_PROFILE);
      return { content: [{ type: 'text', text: JSON.stringify(tpl, null, 2) }] };
    }
    case 'calculate_cvss31': {
      if (!args.vector && !args.metrics) {
        return toolErr('Provide either "vector" (CVSS:3.1/...) or "metrics" ({AV,AC,PR,UI,S,C,I,A}).');
      }
      try {
        const res = calculateCVSS31(args.vector || args.metrics);
        return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
      } catch (e) {
        return toolErr(e.message);
      }
    }
    case 'redact_secrets': {
      if (args.report) {
        const res = redactReport(args.report);
        return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
      }
      const res = redactSecrets(args.text || '');
      return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
    }
    case 'lint_report': {
      if (!args.report || typeof args.report !== 'object') {
        return toolErr('Argument "report" (object) is required.');
      }
      if (args.programId && !PROGRAMS[args.programId]) {
        return toolErr(`Unknown programId "${args.programId}". Valid programs: ${Object.keys(PROGRAMS).join(', ')}`);
      }
      const schema = validateReport(args.report);
      const lint = lintReport(args.report, args.programId || null);
      return { content: [{ type: 'text', text: JSON.stringify({ schema, ...lint }, null, 2) }] };
    }
    case 'render_markdown': {
      if (!args.report || typeof args.report !== 'object') {
        return toolErr('Argument "report" (object) is required.');
      }
      if (args.programId && !PROGRAMS[args.programId]) {
        return toolErr(`Unknown programId "${args.programId}". Valid programs: ${Object.keys(PROGRAMS).join(', ')}`);
      }
      let rep = args.report;
      if (args.autoRedact !== false) rep = redactReport(rep).report;
      const check = validateReport(rep);
      if (!check.valid) return toolErr('Validation errors: ' + check.errors.join('; '));
      const md = renderMarkdown(rep, normalizeProfile(args.profile), args.programId || null);
      return { content: [{ type: 'text', text: md }] };
    }
    case 'render_html_dossier': {
      if (!args.report || typeof args.report !== 'object') {
        return toolErr('Argument "report" (object) is required.');
      }
      let rep = args.report;
      if (args.autoRedact !== false) rep = redactReport(rep).report;
      const check = validateReport(rep);
      if (!check.valid) return toolErr('Validation errors: ' + check.errors.join('; '));
      const html = renderStandaloneHtml(rep, normalizeProfile(args.profile), {
        theme: args.theme === 'light' ? 'light' : 'dark',
        woff2Base64: loadWoff2()
      });
      return { content: [{ type: 'text', text: html }] };
    }
    default:
      return toolErr(`Unknown tool: ${name}`);
  }
}

function readResource(uri) {
  if (uri === 'bounty://schema/report') {
    return { contents: [{ uri, mimeType: 'application/schema+json', text: fs.readFileSync(path.join(ROOT, 'schema', 'report.schema.json'), 'utf8') }] };
  }
  if (uri === 'bounty://schema/profile') {
    return { contents: [{ uri, mimeType: 'application/schema+json', text: fs.readFileSync(path.join(ROOT, 'schema', 'profile.schema.json'), 'utf8') }] };
  }
  if (uri === 'bounty://playbook') {
    return { contents: [{ uri, mimeType: 'text/markdown', text: fs.readFileSync(path.join(ROOT, 'docs', 'PLAYBOOK.md'), 'utf8') }] };
  }
  throw new Error(`Resource not found: ${uri}`);
}

let useContentLengthFraming = false;

function send(obj) {
  const payload = JSON.stringify(obj);
  if (useContentLengthFraming) {
    const bytes = Buffer.byteLength(payload, 'utf8');
    process.stdout.write(`Content-Length: ${bytes}\r\n\r\n${payload}`);
  } else {
    process.stdout.write(payload + '\n');
  }
}

function handleMessage(msg) {
  const { id, method, params } = msg || {};
  if (method && method.startsWith('notifications/')) return;
  if (id === undefined) return;
  try {
    if (method === 'initialize') {
      send({
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: params?.protocolVersion || '2024-11-05',
          capabilities: { tools: {}, resources: {} },
          serverInfo: { name: 'bounty-report-studio', version: VERSION }
        }
      });
      return;
    }
    if (method === 'ping') {
      send({ jsonrpc: '2.0', id, result: {} });
      return;
    }
    if (method === 'tools/list') {
      send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
      return;
    }
    if (method === 'tools/call') {
      const result = callTool(params?.name, params?.arguments || {});
      send({ jsonrpc: '2.0', id, result });
      return;
    }
    if (method === 'resources/list') {
      send({ jsonrpc: '2.0', id, result: { resources: RESOURCES } });
      return;
    }
    if (method === 'resources/read') {
      const result = readResource(params?.uri);
      send({ jsonrpc: '2.0', id, result });
      return;
    }
    send({ jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } });
  } catch (err) {
    send({ jsonrpc: '2.0', id, error: { code: -32000, message: err.message } });
  }
}

// Dual-transport byte-buffered STDIO parser:
// Supports BOTH newline-delimited JSON-RPC (MCP 2024-11-05 / 2025-03-26)
// AND Content-Length: N\r\n\r\n<N bytes> LSP-style framed messages.
let buf = Buffer.alloc(0);

function drainBuffer(isEof = false) {
  while (buf.length > 0) {
    // Trim leading whitespace/blank lines
    let start = 0;
    while (start < buf.length && (buf[start] === 0x20 || buf[start] === 0x09 || buf[start] === 0x0d || buf[start] === 0x0a)) {
      start++;
    }
    if (start > 0) buf = buf.subarray(start);
    if (buf.length === 0) break;

    const headSample = buf.subarray(0, Math.min(buf.length, 32)).toString('ascii');
    if (/^Content-Length:/i.test(headSample)) {
      useContentLengthFraming = true;
      const sepCRLF = buf.indexOf('\r\n\r\n');
      const sepLF = buf.indexOf('\n\n');
      const sepIdx = sepCRLF !== -1 && (sepLF === -1 || sepCRLF < sepLF) ? sepCRLF : sepLF;
      const sepLen = sepIdx === sepCRLF ? 4 : 2;
      if (sepIdx === -1) break;
      const headerStr = buf.subarray(0, sepIdx).toString('ascii');
      const match = /Content-Length:\s*(\d+)/i.exec(headerStr);
      if (!match) {
        buf = buf.subarray(sepIdx + sepLen);
        send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Malformed Content-Length header' } });
        continue;
      }
      const len = Number(match[1]);
      const bodyStart = sepIdx + sepLen;
      if (buf.length < bodyStart + len) break;
      const bodyStr = buf.subarray(bodyStart, bodyStart + len).toString('utf8');
      buf = buf.subarray(bodyStart + len);
      try {
        handleMessage(JSON.parse(bodyStr));
      } catch (err) {
        send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error: ' + err.message } });
      }
      continue;
    }

    // Newline-delimited JSON-RPC
    const nl = buf.indexOf(0x0a);
    if (nl === -1) {
      if (!isEof) break;
      const rest = buf.toString('utf8').trim();
      buf = Buffer.alloc(0);
      if (rest) {
        try {
          handleMessage(JSON.parse(rest));
        } catch (err) {
          send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error: ' + err.message } });
        }
      }
      break;
    }
    const lineStr = buf.subarray(0, nl).toString('utf8').trim();
    buf = buf.subarray(nl + 1);
    if (!lineStr) continue;
    try {
      handleMessage(JSON.parse(lineStr));
    } catch (err) {
      send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error: ' + err.message } });
    }
  }
}

process.stdin.on('data', chunk => {
  buf = Buffer.concat([buf, chunk]);
  drainBuffer(false);
});
process.stdin.on('end', () => {
  drainBuffer(true);
});
