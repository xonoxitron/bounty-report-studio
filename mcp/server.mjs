#!/usr/bin/env node
/**
 * Native Zero-Dependency Model Context Protocol (MCP) STDIO Server
 * for Bounty Report Studio.
 *
 * Compatible with Claude Code, Cursor, Codex, Antigravity, LangGraph, and any MCP client.
 * Supports both newline-delimited JSON-RPC 2.0 AND multi-header Content-Length framing,
 * batch requests, protocol version negotiation, and bounded memory limits.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { calculateCVSS31 } from '../core/cvss31.mjs';
import { PROGRAM_LIST, PROGRAMS } from '../core/programs.mjs';
import { DEFAULT_PROFILE, PRESETS, VERSION, createReportFromPreset } from '../core/presets.mjs';
import { lintReport, redactReport, redactSecrets } from '../core/linter.mjs';
import { buildEvidenceManifest, verifyEvidenceManifest } from '../core/manifest.mjs';
import { renderLlmPrompt, renderMarkdown, renderStandaloneHtml } from '../core/renderers.mjs';
import { importSarifToReports, renderSarifJson } from '../core/sarif.mjs';
import { normalizeProfile, validateProfile, validateReport } from '../core/validate.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

const SUPPORTED_PROTOCOL_VERSIONS = new Set(['2024-11-05', '2025-03-26', '2025-06-18']);
const MAX_HEADER_BYTES = 8 * 1024;
const MAX_MESSAGE_BYTES = 32 * 1024 * 1024;
const MAX_JSON_DEPTH = 32;

process.stdout.on('error', err => {
  if (err && err.code === 'EPIPE') process.exit(0);
});

function isPlainObject(v) {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}

function checkPayloadSafety(val, depth = 0) {
  if (depth > MAX_JSON_DEPTH) return 'Payload exceeds maximum nesting depth (32).';
  if (typeof val === 'string') {
    if (val.includes('\0')) return 'Payload contains prohibited NUL byte (\\u0000).';
    return null;
  }
  if (Array.isArray(val)) {
    for (let i = 0; i < val.length; i++) {
      const err = checkPayloadSafety(val[i], depth + 1);
      if (err) return err;
    }
    return null;
  }
  if (isPlainObject(val)) {
    for (const k of Object.keys(val)) {
      if (k.includes('\0')) return 'Object key contains prohibited NUL byte (\\u0000).';
      const err = checkPayloadSafety(val[k], depth + 1);
      if (err) return err;
    }
  }
  return null;
}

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
        programId: { type: 'string', enum: PROGRAM_LIST.map(p => p.id) },
        theme: { type: 'string', enum: ['dark', 'light'], default: 'dark' },
        profile: { type: 'object', description: 'Optional researcher branding, palette, and font profile' },
        autoRedact: { type: 'boolean', default: true }
      }
    }
  },
  {
    name: 'render_llm_prompt',
    description: 'Generate a self-contained, paste-ready, auto-redacted LLM / agent prompt bundling target-program payout multipliers, rejection traps, the 16-point triage gate, researcher branding, and a carefully styled Markdown or JSON report template.',
    inputSchema: {
      type: 'object',
      required: ['report'],
      properties: {
        report: { type: 'object', description: 'Structured report JSON object (baseline or in-progress finding)' },
        programId: { type: 'string', enum: Object.keys(PROGRAMS), description: 'Optional bug bounty program adapter override' },
        profile: { type: 'object', description: 'Optional researcher branding and customization profile' },
        mode: { type: 'string', enum: ['markdown', 'json'], default: 'markdown', description: 'Output template mode: styled Markdown report or strict JSON object' },
        autoRedact: { type: 'boolean', default: true, description: 'Auto-redact live secrets before prompt export (default: true)' },
        includeRawSlot: { type: 'boolean', default: true, description: 'Append raw finding notes paste-slot marker (default: true)' }
      }
    }
  },
  {
    name: 'import_sarif',
    description: 'Import an OASIS SARIF 2.1.0 payload (JSON string or object from BORESIGHT, METAMORPH, IRONFORGE, SHEARWALL, Semgrep, or CodeQL) into schema-validated, auto-redacted, CVSS-scored Bounty Report Studio finding drafts.',
    inputSchema: {
      type: 'object',
      required: ['sarif'],
      properties: {
        sarif: { description: 'OASIS SARIF 2.1.0 JSON string or parsed object' },
        programId: { type: 'string', enum: Object.keys(PROGRAMS), default: 'hackerone' },
        profile: { type: 'object', description: 'Optional researcher branding profile for reportId prefixing' },
        autoRedact: { type: 'boolean', default: true },
        maxResults: { type: 'integer', minimum: 1, maximum: 500, default: 500 }
      }
    }
  },
  {
    name: 'render_sarif',
    description: 'Export one validated report JSON (or an array of reports) into deterministic OASIS SARIF 2.1.0 JSON for downstream security suites or GitHub Code Scanning.',
    inputSchema: {
      type: 'object',
      required: ['report'],
      properties: {
        report: { description: 'Validated report JSON object (or non-empty array of report objects)' },
        programId: { type: 'string', enum: Object.keys(PROGRAMS) },
        profile: { type: 'object', description: 'Optional researcher branding profile' },
        autoRedact: { type: 'boolean', default: true }
      }
    }
  },
  {
    name: 'create_evidence_manifest',
    description: 'Generate a deterministic SHA-256 cryptographic evidence manifest covering the canonical finding JSON, all PoC blocks, and all visual exhibits.',
    inputSchema: {
      type: 'object',
      required: ['report'],
      properties: {
        report: { type: 'object', description: 'Validated finding JSON object' },
        profile: { type: 'object', description: 'Optional researcher branding profile' },
        autoRedact: { type: 'boolean', default: false }
      }
    }
  },
  {
    name: 'verify_evidence_manifest',
    description: 'Deterministically verify a finding JSON against a SHA-256 cryptographic evidence manifest (bounty-report-studio.manifest/v1).',
    inputSchema: {
      type: 'object',
      required: ['report', 'manifest'],
      properties: {
        report: { type: 'object', description: 'Finding JSON object to verify' },
        manifest: { type: 'object', description: 'SHA-256 evidence manifest JSON object' }
      }
    }
  }
];

const TOOL_NAMES = new Set(TOOLS.map(t => t.name));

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

function rpcErr(code, message, data) {
  const err = new Error(message);
  err.rpcCode = code;
  if (data !== undefined) err.rpcData = data;
  return err;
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
      const presetId = args.preset === undefined ? 'web_api' : args.preset;
      if (typeof presetId !== 'string' || !Object.hasOwn(PRESETS, presetId)) {
        return toolErr(`Unknown preset "${presetId}". Valid presets: ${Object.keys(PRESETS).join(', ')}`);
      }
      if (args.programId !== undefined && (typeof args.programId !== 'string' || !Object.hasOwn(PROGRAMS, args.programId))) {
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
      if (args.report !== undefined) {
        if (!isPlainObject(args.report)) return toolErr('Argument "report" must be a plain JSON object.');
        return { content: [{ type: 'text', text: JSON.stringify(redactReport(args.report), null, 2) }] };
      }
      if (typeof args.text !== 'string') {
        return toolErr('Provide either "text" (string) or "report" (object).');
      }
      return { content: [{ type: 'text', text: JSON.stringify(redactSecrets(args.text), null, 2) }] };
    }
    case 'lint_report': {
      if (!isPlainObject(args.report)) return toolErr('Argument "report" (plain object) is required.');
      if (args.programId !== undefined && (typeof args.programId !== 'string' || !Object.hasOwn(PROGRAMS, args.programId))) {
        return toolErr(`Unknown programId "${args.programId}". Valid programs: ${Object.keys(PROGRAMS).join(', ')}`);
      }
      const schema = validateReport(args.report);
      const lint = lintReport(args.report, args.programId || null);
      return { content: [{ type: 'text', text: JSON.stringify({ schema, ...lint }, null, 2) }] };
    }
    case 'render_markdown': {
      if (!isPlainObject(args.report)) return toolErr('Argument "report" (plain object) is required.');
      if (args.programId !== undefined && (typeof args.programId !== 'string' || !Object.hasOwn(PROGRAMS, args.programId))) {
        return toolErr(`Unknown programId "${args.programId}". Valid programs: ${Object.keys(PROGRAMS).join(', ')}`);
      }
      if (args.profile !== undefined) {
        const pCheck = validateProfile(args.profile);
        if (!pCheck.valid) return toolErr('Profile errors: ' + pCheck.errors.join('; '));
      }
      let rep = args.report;
      if (args.autoRedact !== false) rep = redactReport(rep).report;
      const check = validateReport(rep);
      if (!check.valid) return toolErr('Validation errors: ' + check.errors.join('; '));
      const md = renderMarkdown(rep, normalizeProfile(args.profile), args.programId || null);
      return { content: [{ type: 'text', text: md }] };
    }
    case 'render_html_dossier': {
      if (!isPlainObject(args.report)) return toolErr('Argument "report" (plain object) is required.');
      if (args.programId !== undefined && (typeof args.programId !== 'string' || !Object.hasOwn(PROGRAMS, args.programId))) {
        return toolErr(`Unknown programId "${args.programId}". Valid programs: ${Object.keys(PROGRAMS).join(', ')}`);
      }
      if (args.theme !== undefined && args.theme !== 'dark' && args.theme !== 'light') {
        return toolErr(`Invalid theme "${args.theme}". Expected "dark" or "light".`);
      }
      if (args.profile !== undefined) {
        const pCheck = validateProfile(args.profile);
        if (!pCheck.valid) return toolErr('Profile errors: ' + pCheck.errors.join('; '));
      }
      let rep = args.report;
      if (args.autoRedact !== false) rep = redactReport(rep).report;
      const check = validateReport(rep);
      if (!check.valid) return toolErr('Validation errors: ' + check.errors.join('; '));
      const effective = args.programId ? { ...rep, programId: args.programId } : rep;
      const html = renderStandaloneHtml(effective, normalizeProfile(args.profile), {
        theme: args.theme === 'light' ? 'light' : 'dark',
        woff2Base64: loadWoff2()
      });
      return { content: [{ type: 'text', text: html }] };
    }
    case 'render_llm_prompt': {
      if (!isPlainObject(args.report)) return toolErr('Argument "report" (plain object) is required.');
      if (args.programId !== undefined && (typeof args.programId !== 'string' || !Object.hasOwn(PROGRAMS, args.programId))) {
        return toolErr(`Unknown programId "${args.programId}". Valid programs: ${Object.keys(PROGRAMS).join(', ')}`);
      }
      if (args.profile !== undefined) {
        const pCheck = validateProfile(args.profile);
        if (!pCheck.valid) return toolErr('Profile errors: ' + pCheck.errors.join('; '));
      }
      const mode = args.mode === undefined ? 'markdown' : args.mode;
      if (mode !== 'markdown' && mode !== 'json') {
        return toolErr(`Invalid mode "${args.mode}". Expected "markdown" or "json".`);
      }
      if (args.autoRedact !== undefined && typeof args.autoRedact !== 'boolean') {
        return toolErr('Argument "autoRedact" must be a boolean.');
      }
      if (args.includeRawSlot !== undefined && typeof args.includeRawSlot !== 'boolean') {
        return toolErr('Argument "includeRawSlot" must be a boolean.');
      }
      const autoRedact = args.autoRedact !== false;
      const includeRawSlot = args.includeRawSlot !== false;
      const check = validateReport(args.report);
      if (!check.valid) return toolErr('Validation errors: ' + check.errors.join('; '));
      const prof = normalizeProfile(args.profile);
      const progId = args.programId || null;
      return {
        content: [{
          type: 'text',
          text: renderLlmPrompt(args.report, prof, progId, { mode, redact: autoRedact, includeRawSlot })
        }]
      };
    }
    case 'import_sarif': {
      if (args.sarif === undefined || (typeof args.sarif !== 'string' && !isPlainObject(args.sarif))) {
        return toolErr('Argument "sarif" must be a SARIF 2.1.0 JSON string or plain object.');
      }
      if (args.programId !== undefined && (typeof args.programId !== 'string' || !Object.hasOwn(PROGRAMS, args.programId))) {
        return toolErr(`Unknown programId "${args.programId}". Valid programs: ${Object.keys(PROGRAMS).join(', ')}`);
      }
      if (args.profile !== undefined) {
        const pCheck = validateProfile(args.profile);
        if (!pCheck.valid) return toolErr('Profile errors: ' + pCheck.errors.join('; '));
      }
      if (args.autoRedact !== undefined && typeof args.autoRedact !== 'boolean') {
        return toolErr('Argument "autoRedact" must be a boolean.');
      }
      if (args.maxResults !== undefined && (!Number.isInteger(args.maxResults) || args.maxResults < 1 || args.maxResults > 500)) {
        return toolErr('Argument "maxResults" must be an integer between 1 and 500.');
      }
      try {
        const res = importSarifToReports(args.sarif, {
          programId: args.programId || 'hackerone',
          profile: normalizeProfile(args.profile),
          redact: args.autoRedact !== false,
          maxResults: args.maxResults
        });
        return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
      } catch (e) {
        return toolErr(e.message);
      }
    }
    case 'render_sarif': {
      const list = Array.isArray(args.report) ? args.report : [args.report];
      if (list.length === 0 || list.length > 500 || !list.every(isPlainObject)) {
        return toolErr('Argument "report" must be a plain report JSON object or non-empty array (<= 500) of report objects.');
      }
      if (args.programId !== undefined && (typeof args.programId !== 'string' || !Object.hasOwn(PROGRAMS, args.programId))) {
        return toolErr(`Unknown programId "${args.programId}". Valid programs: ${Object.keys(PROGRAMS).join(', ')}`);
      }
      if (args.profile !== undefined) {
        const pCheck = validateProfile(args.profile);
        if (!pCheck.valid) return toolErr('Profile errors: ' + pCheck.errors.join('; '));
      }
      if (args.autoRedact !== undefined && typeof args.autoRedact !== 'boolean') {
        return toolErr('Argument "autoRedact" must be a boolean.');
      }
      const autoRedact = args.autoRedact !== false;
      const prepared = [];
      for (let i = 0; i < list.length; i++) {
        const rep = autoRedact ? redactReport(list[i]).report : list[i];
        const check = validateReport(rep);
        if (!check.valid) return toolErr(`Validation errors (report[${i}]): ` + check.errors.join('; '));
        prepared.push(rep);
      }
      const sarifText = renderSarifJson(prepared, normalizeProfile(args.profile), {
        programId: args.programId || null,
        redact: autoRedact
      });
      return { content: [{ type: 'text', text: sarifText }] };
    }
    case 'create_evidence_manifest': {
      if (!isPlainObject(args.report)) return toolErr('Argument "report" (plain object) is required.');
      if (args.profile !== undefined) {
        const pCheck = validateProfile(args.profile);
        if (!pCheck.valid) return toolErr('Profile errors: ' + pCheck.errors.join('; '));
      }
      if (args.autoRedact !== undefined && typeof args.autoRedact !== 'boolean') {
        return toolErr('Argument "autoRedact" must be a boolean.');
      }
      const check = validateReport(args.report);
      if (!check.valid) return toolErr('Validation errors: ' + check.errors.join('; '));
      const manifest = buildEvidenceManifest(args.report, normalizeProfile(args.profile), {
        redact: args.autoRedact === true
      });
      return { content: [{ type: 'text', text: JSON.stringify(manifest, null, 2) }] };
    }
    case 'verify_evidence_manifest': {
      if (!isPlainObject(args.report)) return toolErr('Argument "report" (plain object) is required.');
      if (!isPlainObject(args.manifest)) return toolErr('Argument "manifest" (plain object) is required.');
      const res = verifyEvidenceManifest(args.manifest, args.report);
      return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
    }
    default:
      throw rpcErr(-32602, `Unknown tool: ${name}`);
  }
}

function readResource(uri) {
  if (typeof uri !== 'string' || !uri || uri.includes('\0') || uri.includes('..') || uri.includes('\\')) {
    throw rpcErr(-32602, 'Invalid params: "uri" must be a clean resource URI without NUL bytes or path traversal.');
  }
  if (uri === 'bounty://schema/report') {
    return { contents: [{ uri, mimeType: 'application/schema+json', text: fs.readFileSync(path.join(ROOT, 'schema', 'report.schema.json'), 'utf8') }] };
  }
  if (uri === 'bounty://schema/profile') {
    return { contents: [{ uri, mimeType: 'application/schema+json', text: fs.readFileSync(path.join(ROOT, 'schema', 'profile.schema.json'), 'utf8') }] };
  }
  if (uri === 'bounty://playbook') {
    return { contents: [{ uri, mimeType: 'text/markdown', text: fs.readFileSync(path.join(ROOT, 'docs', 'PLAYBOOK.md'), 'utf8') }] };
  }
  throw rpcErr(-32002, `Resource not found: ${uri}`, { uri });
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

function processSingleMessage(msg) {
  if (!isPlainObject(msg)) {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
  }
  const hasValidId = msg.id === null || typeof msg.id === 'string' || typeof msg.id === 'number';
  const respId = hasValidId ? msg.id : null;

  if (msg.jsonrpc !== '2.0' || typeof msg.method !== 'string' || !msg.method) {
    return { jsonrpc: '2.0', id: respId, error: { code: -32600, message: 'Invalid Request' } };
  }
  const { method, params } = msg;
  if (method.startsWith('notifications/') || msg.id === undefined) {
    return null; // Notifications expect no response
  }
  if (params !== undefined && !isPlainObject(params)) {
    return { jsonrpc: '2.0', id: respId, error: { code: -32602, message: 'Invalid params: expected object.' } };
  }
  const safetyErr = checkPayloadSafety(params, 0);
  if (safetyErr) {
    return { jsonrpc: '2.0', id: respId, error: { code: -32602, message: 'Invalid params: ' + safetyErr } };
  }

  try {
    if (method === 'initialize') {
      const reqVer = typeof params?.protocolVersion === 'string' ? params.protocolVersion : '';
      const negotiated = SUPPORTED_PROTOCOL_VERSIONS.has(reqVer) ? reqVer : '2025-06-18';
      return {
        jsonrpc: '2.0',
        id: respId,
        result: {
          protocolVersion: negotiated,
          capabilities: { tools: {}, resources: {} },
          serverInfo: { name: 'bounty-report-studio', version: VERSION }
        }
      };
    }
    if (method === 'ping') {
      return { jsonrpc: '2.0', id: respId, result: {} };
    }
    if (method === 'tools/list') {
      return { jsonrpc: '2.0', id: respId, result: { tools: TOOLS } };
    }
    if (method === 'tools/call') {
      if (!params || typeof params.name !== 'string' || !TOOL_NAMES.has(params.name)) {
        throw rpcErr(-32602, `Invalid params: unknown or missing tool "${params?.name}".`);
      }
      if (params.arguments !== undefined && !isPlainObject(params.arguments)) {
        throw rpcErr(-32602, 'Invalid params: "arguments" must be a plain object.');
      }
      return { jsonrpc: '2.0', id: respId, result: callTool(params.name, params.arguments || {}) };
    }
    if (method === 'resources/list') {
      return { jsonrpc: '2.0', id: respId, result: { resources: RESOURCES } };
    }
    if (method === 'resources/read') {
      return { jsonrpc: '2.0', id: respId, result: readResource(params?.uri) };
    }
    return { jsonrpc: '2.0', id: respId, error: { code: -32601, message: `Method not found: ${method}` } };
  } catch (err) {
    const errorObj = { code: err.rpcCode || -32000, message: err.message };
    if (err.rpcData !== undefined) errorObj.data = err.rpcData;
    return { jsonrpc: '2.0', id: respId, error: errorObj };
  }
}

function handlePayload(parsed) {
  if (Array.isArray(parsed)) {
    if (parsed.length === 0) {
      send({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request: empty batch' } });
      return;
    }
    const responses = [];
    for (const item of parsed) {
      const r = processSingleMessage(item);
      if (r !== null) responses.push(r);
    }
    if (responses.length > 0) send(responses);
    return;
  }
  const resp = processSingleMessage(parsed);
  if (resp !== null) send(resp);
}

function parseContentLengthHeader(headerStr) {
  const lines = headerStr.split(/\r?\n/);
  let contentLength = null;
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    const colon = line.indexOf(':');
    if (colon <= 0) return { error: 'Malformed header line' };
    const name = line.slice(0, colon).trim().toLowerCase();
    const val = line.slice(colon + 1).trim();
    if (name === 'content-length') {
      if (!/^\d+$/.test(val)) return { error: 'Invalid Content-Length value' };
      const n = Number(val);
      if (!Number.isSafeInteger(n) || n < 0 || n > MAX_MESSAGE_BYTES) {
        return { error: `Content-Length out of bounds (max ${MAX_MESSAGE_BYTES} bytes)` };
      }
      if (contentLength !== null && contentLength !== n) {
        return { error: 'Conflicting duplicate Content-Length headers' };
      }
      contentLength = n;
    }
  }
  if (contentLength === null) return { error: 'Missing Content-Length header' };
  return { length: contentLength };
}

// Dual-transport byte-buffered STDIO parser with strict header & memory bounds.
let buf = Buffer.alloc(0);

function drainBuffer(isEof = false) {
  while (buf.length > 0) {
    let start = 0;
    while (start < buf.length && (buf[start] === 0x20 || buf[start] === 0x09 || buf[start] === 0x0d || buf[start] === 0x0a)) {
      start++;
    }
    if (start > 0) buf = buf.subarray(start);
    if (buf.length === 0) break;

    const headSample = buf.subarray(0, Math.min(buf.length, 48)).toString('ascii');
    if (/^(?:Content-Length|Content-Type)[ \t]*:/i.test(headSample)) {
      useContentLengthFraming = true;
      const sepCRLF = buf.indexOf('\r\n\r\n');
      const sepLF = buf.indexOf('\n\n');
      const sepIdx = sepCRLF !== -1 && (sepLF === -1 || sepCRLF < sepLF) ? sepCRLF : sepLF;
      const sepLen = sepIdx === sepCRLF ? 4 : 2;
      if (sepIdx === -1) {
        if (buf.length > MAX_HEADER_BYTES || isEof) {
          buf = Buffer.alloc(0);
          send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Unterminated or oversized header block' } });
        }
        break;
      }
      if (sepIdx > MAX_HEADER_BYTES) {
        buf = Buffer.alloc(0);
        send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Header block exceeds maximum size' } });
        break;
      }
      const headerStr = buf.subarray(0, sepIdx).toString('ascii');
      const parsedHeader = parseContentLengthHeader(headerStr);
      if (parsedHeader.error) {
        buf = buf.subarray(sepIdx + sepLen);
        send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: parsedHeader.error } });
        continue;
      }
      const bodyStart = sepIdx + sepLen;
      if (buf.length < bodyStart + parsedHeader.length) {
        if (isEof) {
          buf = Buffer.alloc(0);
          send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Truncated Content-Length body' } });
        }
        break;
      }
      const bodyStr = buf.subarray(bodyStart, bodyStart + parsedHeader.length).toString('utf8');
      buf = buf.subarray(bodyStart + parsedHeader.length);
      try {
        handlePayload(JSON.parse(bodyStr));
      } catch (err) {
        send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error: ' + err.message } });
      }
      continue;
    }

    // Newline-delimited JSON-RPC
    const nl = buf.indexOf(0x0a);
    if (nl === -1) {
      if (buf.length > MAX_MESSAGE_BYTES) {
        buf = Buffer.alloc(0);
        send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Message exceeds maximum size limit' } });
        break;
      }
      if (!isEof) break;
      const rest = buf.toString('utf8').trim();
      buf = Buffer.alloc(0);
      if (rest) {
        try {
          handlePayload(JSON.parse(rest));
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
      handlePayload(JSON.parse(lineStr));
    } catch (err) {
      send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error: ' + err.message } });
    }
  }
}

process.stdin.on('data', chunk => {
  if (buf.length + chunk.length > MAX_MESSAGE_BYTES + MAX_HEADER_BYTES) {
    buf = Buffer.alloc(0);
    send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Input buffer exceeded maximum limit' } });
    return;
  }
  buf = Buffer.concat([buf, chunk]);
  drainBuffer(false);
});
process.stdin.on('end', () => {
  drainBuffer(true);
});
