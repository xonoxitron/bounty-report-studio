#!/usr/bin/env node
/**
 * Native Zero-Dependency Model Context Protocol (MCP) STDIO Server
 * for Bounty Report Studio.
 *
 * Compatible with Claude Code, Cursor, Codex, Antigravity, LangGraph, and any MCP client.
 * Supports MCP 2025-11-25, 2025-06-18, 2025-03-26, and 2024-11-05 protocol negotiation,
 * tool annotations, structured outputSchema + structuredContent, dual STDIO framing
 * (newline-delimited JSON-RPC 2.0 & multi-header Content-Length), batch requests, and
 * bounded memory / nesting / NUL-byte security limits.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { calculateCVSS31 } from '../core/cvss31.mjs';
import { calculateCVSS40 } from '../core/cvss40.mjs';
import { PROGRAM_LIST, PROGRAMS } from '../core/programs.mjs';
import { DEFAULT_PROFILE, PRESETS, VERSION, createReportFromPreset } from '../core/presets.mjs';
import { lintReport, redactReport, redactSecrets } from '../core/linter.mjs';
import { buildEvidenceManifest, verifyEvidenceManifest } from '../core/manifest.mjs';
import { renderLlmPrompt, renderMarkdown, renderStandaloneHtml } from '../core/renderers.mjs';
import { importBoresightDraft, importSarifToReports, renderSarifJson } from '../core/sarif.mjs';
import { normalizeProfile, validateProfile, validateReport } from '../core/validate.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

const SUPPORTED_PROTOCOL_VERSIONS = new Set(['2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25']);
const DEFAULT_PROTOCOL_VERSION = '2025-11-25';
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

const READ_ONLY_ANNOTATIONS = Object.freeze({
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false
});

const TOOLS = [
  {
    name: 'list_programs',
    description: 'List all 12 supported bug bounty platforms and flagship VRPs along with severity scales, payout multipliers, and rejection traps.',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'List Bug Bounty Programs' },
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    outputSchema: {
      type: 'object',
      required: ['count', 'programs'],
      properties: {
        count: { type: 'integer' },
        programs: {
          type: 'array',
          items: {
            type: 'object',
            required: ['id', 'name', 'category', 'severityScale'],
            properties: {
              id: { type: 'string' },
              name: { type: 'string' },
              category: { type: 'string' },
              severityScale: { type: 'string' },
              payoutMultipliers: { type: 'array', items: { type: 'string' } },
              rejectionTraps: { type: 'array', items: { type: 'string' } }
            }
          }
        }
      }
    }
  },
  {
    name: 'get_report_template',
    description: 'Return a structured starter report JSON payload for a target domain preset and bug bounty program.',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'Get Report Template' },
    inputSchema: {
      type: 'object',
      properties: {
        preset: { type: 'string', enum: Object.keys(PRESETS), default: 'web_api' },
        programId: { type: 'string', enum: PROGRAM_LIST.map(p => p.id) }
      }
    },
    outputSchema: {
      type: 'object',
      required: ['title', 'programId', 'vector', 'tldr', 'cvss', 'steps'],
      properties: {
        title: { type: 'string' },
        programId: { type: 'string' },
        vector: { type: 'string' },
        tldr: { type: 'string' },
        cvss: { type: 'object' },
        steps: { type: 'array', items: { type: 'string' } }
      }
    }
  },
  {
    name: 'calculate_cvss31',
    description: 'Calculate official FIRST.org CVSS v3.1 base score, severity tier, subscores, Bugcrowd VRT, MSRC, and Intigriti mappings from metrics or a CVSS:3.1 vector string.',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'Calculate CVSS v3.1 Score' },
    inputSchema: {
      type: 'object',
      properties: {
        vector: { type: 'string', description: 'CVSS:3.1 vector string (e.g., CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N)' },
        metrics: { type: 'object', description: 'Base metrics object {AV,AC,PR,UI,S,C,I,A}' }
      }
    },
    outputSchema: {
      type: 'object',
      required: ['score', 'scoreNum', 'tier', 'vector', 'metrics'],
      properties: {
        score: { type: 'string' },
        scoreNum: { type: 'number' },
        tier: { type: 'string' },
        vrt: { type: 'string' },
        msrc: { type: 'string' },
        intigriti: { type: 'string' },
        vector: { type: 'string' },
        impact: { type: 'string' },
        exploitability: { type: 'string' },
        metrics: { type: 'object' }
      }
    }
  },
  {
    name: 'calculate_cvss40',
    description: 'Calculate official FIRST.org CVSS v4.0 MacroVector numeric score (0.0-10.0), severity tier, nomenclature (CVSS-B/BT/BE/BTE), EQ1-EQ6 breakdown, and cross-program mappings from a CVSS:4.0 vector string or metrics object.',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'Calculate CVSS v4.0 MacroVector Score' },
    inputSchema: {
      type: 'object',
      properties: {
        vector: { type: 'string', description: 'CVSS:4.0 vector string (e.g., CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:H/SI:N/SA:N)' },
        metrics: { type: 'object', description: 'CVSS v4.0 metrics object {AV,AC,AT,PR,UI,VC,VI,VA,SC,SI,SA,...}' }
      }
    },
    outputSchema: {
      type: 'object',
      required: ['valid', 'version', 'nomenclature', 'vector', 'score', 'scoreNum', 'tier', 'macroVector', 'eq', 'metrics'],
      properties: {
        valid: { type: 'boolean' },
        version: { type: 'string' },
        nomenclature: { type: 'string' },
        vector: { type: 'string' },
        score: { type: 'string' },
        scoreNum: { type: 'number' },
        tier: { type: 'string' },
        vrt: { type: 'string' },
        msrc: { type: 'string' },
        intigriti: { type: 'string' },
        macroVector: { type: 'string' },
        eq: { type: 'object' },
        metrics: { type: 'object' },
        optional: { type: 'object' }
      }
    }
  },
  {
    name: 'redact_secrets',
    description: 'Deterministically scrub live JWTs, Bearer tokens, API keys, cloud secrets, private keys, and session cookies from raw text or a report JSON object.',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'Redact Secrets & PII' },
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'Raw HTTP request, trace, or log text to sanitize' },
        report: { type: 'object', description: 'Structured report JSON object to sanitize in full' }
      }
    },
    outputSchema: {
      type: 'object',
      required: ['replacements'],
      properties: {
        text: { type: 'string' },
        report: { type: 'object' },
        replacements: { type: 'integer' }
      }
    }
  },
  {
    name: 'lint_report',
    description: 'Validate a structured report JSON against schema, secret-leak rules, hype-language rules, and program-specific triage criteria. Returns blockers, advisories, and readiness score (0-100).',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'Lint Vulnerability Report' },
    inputSchema: {
      type: 'object',
      required: ['report'],
      properties: {
        report: { type: 'object' },
        programId: { type: 'string', enum: PROGRAM_LIST.map(p => p.id) }
      }
    },
    outputSchema: {
      type: 'object',
      required: ['schema', 'program', 'passed', 'strictPassed', 'errCount', 'warnCount', 'readiness', 'findings'],
      properties: {
        schema: { type: 'object' },
        program: { type: 'string' },
        programName: { type: 'string' },
        passed: { type: 'boolean' },
        strictPassed: { type: 'boolean' },
        errCount: { type: 'integer' },
        warnCount: { type: 'integer' },
        readiness: { type: 'number' },
        findings: { type: 'array', items: { type: 'object' } }
      }
    }
  },
  {
    name: 'render_markdown',
    description: 'Compile a validated report JSON into submission-ready platform-native Markdown for any of the 12 top bug bounty programs.',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'Render Platform Markdown' },
    inputSchema: {
      type: 'object',
      required: ['report'],
      properties: {
        report: { type: 'object' },
        programId: { type: 'string', enum: PROGRAM_LIST.map(p => p.id) },
        profile: { type: 'object', description: 'Optional researcher customization profile' },
        autoRedact: { type: 'boolean', default: true }
      }
    },
    outputSchema: {
      type: 'object',
      required: ['format', 'programId', 'markdown'],
      properties: {
        format: { type: 'string' },
        programId: { type: 'string' },
        markdown: { type: 'string' }
      }
    }
  },
  {
    name: 'render_html_dossier',
    description: 'Compile a validated report JSON into a standalone, zero-JS, offline V4-styled HTML dossier (Obsidian Dark or Boardroom Light, ready for full-bleed A4 PDF export).',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'Render Standalone HTML Dossier' },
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
    },
    outputSchema: {
      type: 'object',
      required: ['format', 'theme', 'html'],
      properties: {
        format: { type: 'string' },
        theme: { type: 'string' },
        html: { type: 'string' }
      }
    }
  },
  {
    name: 'render_llm_prompt',
    description: 'Generate a self-contained, paste-ready, auto-redacted LLM / agent prompt bundling target-program payout multipliers, rejection traps, the 16-point triage gate, researcher branding, and a carefully styled Markdown or JSON report template.',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'Render LLM Disclosure Prompt' },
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
    },
    outputSchema: {
      type: 'object',
      required: ['format', 'mode', 'prompt'],
      properties: {
        format: { type: 'string' },
        mode: { type: 'string' },
        prompt: { type: 'string' }
      }
    }
  },
  {
    name: 'import_sarif',
    description: 'Import an OASIS SARIF 2.1.0 payload (JSON string or object from BORESIGHT, METAMORPH, IRONFORGE, SHEARWALL, Semgrep, or CodeQL) into schema-validated, auto-redacted, CVSS-scored Bounty Report Studio finding drafts.',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'Import OASIS SARIF 2.1.0' },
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
    },
    outputSchema: {
      type: 'object',
      required: ['reports', 'skipped', 'summary'],
      properties: {
        reports: { type: 'array', items: { type: 'object' } },
        skipped: { type: 'integer' },
        summary: { type: 'object' }
      }
    }
  },
  {
    name: 'import_boresight_draft',
    description: 'Import a native BORESIGHT export payload (xonoxitron.bounty-report-studio.draft.v1 JSON string or object) into a schema-validated, auto-redacted Bounty Report Studio finding object.',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'Import Boresight Draft JSON' },
    inputSchema: {
      type: 'object',
      required: ['draft'],
      properties: {
        draft: { description: 'BORESIGHT xonoxitron.bounty-report-studio.draft.v1 JSON string or parsed object' },
        programId: { type: 'string', enum: Object.keys(PROGRAMS), description: 'Optional bug bounty program adapter override' },
        profile: { type: 'object', description: 'Optional researcher branding profile for reportId prefixing' },
        autoRedact: { type: 'boolean', default: true }
      }
    },
    outputSchema: {
      type: 'object',
      required: ['report', 'sourceEngine', 'schema', 'redactedSecrets', 'priorArtCount'],
      properties: {
        report: { type: 'object' },
        sourceEngine: { type: 'string' },
        schema: { type: 'string' },
        redactedSecrets: { type: 'integer' },
        priorArtCount: { type: 'integer' },
        empiricalPayoutUsd: { type: 'object' },
        empiricalCvss: { type: 'object' }
      }
    }
  },
  {
    name: 'render_sarif',
    description: 'Export one validated report JSON (or an array of reports) into deterministic OASIS SARIF 2.1.0 JSON for downstream security suites or GitHub Code Scanning.',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'Export OASIS SARIF 2.1.0' },
    inputSchema: {
      type: 'object',
      required: ['report'],
      properties: {
        report: { description: 'Validated report JSON object (or non-empty array of report objects)' },
        programId: { type: 'string', enum: Object.keys(PROGRAMS) },
        profile: { type: 'object', description: 'Optional researcher branding profile' },
        autoRedact: { type: 'boolean', default: true }
      }
    },
    outputSchema: {
      type: 'object',
      required: ['version', 'runs'],
      properties: {
        $schema: { type: 'string' },
        version: { type: 'string' },
        runs: { type: 'array', items: { type: 'object' } }
      }
    }
  },
  {
    name: 'create_evidence_manifest',
    description: 'Generate a deterministic SHA-256 cryptographic evidence manifest covering the canonical finding JSON, all PoC blocks, and all visual exhibits.',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'Create SHA-256 Evidence Manifest' },
    inputSchema: {
      type: 'object',
      required: ['report'],
      properties: {
        report: { type: 'object', description: 'Validated finding JSON object' },
        profile: { type: 'object', description: 'Optional researcher branding profile' },
        autoRedact: { type: 'boolean', default: false }
      }
    },
    outputSchema: {
      type: 'object',
      required: ['schemaVersion', 'algorithm', 'reportId', 'programId', 'reportSha256', 'bundleDigest'],
      properties: {
        schemaVersion: { type: 'string' },
        algorithm: { type: 'string' },
        reportId: { type: 'string' },
        programId: { type: 'string' },
        reportSha256: { type: 'string' },
        bundleDigest: { type: 'string' },
        pocs: { type: 'array', items: { type: 'object' } },
        evidence: { type: 'array', items: { type: 'object' } },
        attachments: { type: 'array', items: { type: 'object' } }
      }
    }
  },
  {
    name: 'verify_evidence_manifest',
    description: 'Deterministically verify a finding JSON against a SHA-256 cryptographic evidence manifest (bounty-report-studio.manifest/v1).',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'Verify SHA-256 Evidence Manifest' },
    inputSchema: {
      type: 'object',
      required: ['report', 'manifest'],
      properties: {
        report: { type: 'object', description: 'Finding JSON object to verify' },
        manifest: { type: 'object', description: 'SHA-256 evidence manifest JSON object' }
      }
    },
    outputSchema: {
      type: 'object',
      required: ['valid', 'mismatches', 'computedBundleDigest'],
      properties: {
        valid: { type: 'boolean' },
        mismatches: { type: 'array', items: { type: 'string' } },
        computedBundleDigest: { type: 'string' }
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
      return {
        content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
        structuredContent: { count: data.length, programs: data }
      };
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
      return {
        content: [{ type: 'text', text: JSON.stringify(tpl, null, 2) }],
        structuredContent: tpl
      };
    }
    case 'calculate_cvss31': {
      if (!args.vector && !args.metrics) {
        return toolErr('Provide either "vector" (CVSS:3.1/...) or "metrics" ({AV,AC,PR,UI,S,C,I,A}).');
      }
      try {
        const res = calculateCVSS31(args.vector || args.metrics);
        return {
          content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
          structuredContent: res
        };
      } catch (e) {
        return toolErr(e.message);
      }
    }
    case 'calculate_cvss40': {
      if (!args.vector && !args.metrics) {
        return toolErr('Provide either "vector" (CVSS:4.0/...) or "metrics" ({AV,AC,AT,PR,UI,VC,VI,VA,SC,SI,SA,...}).');
      }
      try {
        const res = calculateCVSS40(args.vector || args.metrics);
        return {
          content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
          structuredContent: res
        };
      } catch (e) {
        return toolErr(e.message);
      }
    }
    case 'redact_secrets': {
      if (args.report !== undefined) {
        if (!isPlainObject(args.report)) return toolErr('Argument "report" must be a plain JSON object.');
        const res = redactReport(args.report);
        return {
          content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
          structuredContent: res
        };
      }
      if (typeof args.text !== 'string') {
        return toolErr('Provide either "text" (string) or "report" (object).');
      }
      const res = redactSecrets(args.text);
      return {
        content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
        structuredContent: res
      };
    }
    case 'lint_report': {
      if (!isPlainObject(args.report)) return toolErr('Argument "report" (plain object) is required.');
      if (args.programId !== undefined && (typeof args.programId !== 'string' || !Object.hasOwn(PROGRAMS, args.programId))) {
        return toolErr(`Unknown programId "${args.programId}". Valid programs: ${Object.keys(PROGRAMS).join(', ')}`);
      }
      const schema = validateReport(args.report);
      const lint = lintReport(args.report, args.programId || null);
      const out = { schema, ...lint };
      return {
        content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
        structuredContent: out
      };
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
      const effProg = args.programId || rep.programId;
      const md = renderMarkdown(rep, normalizeProfile(args.profile), args.programId || null);
      return {
        content: [{ type: 'text', text: md }],
        structuredContent: { format: 'markdown', programId: effProg, markdown: md }
      };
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
      const theme = args.theme === 'light' ? 'light' : 'dark';
      const html = renderStandaloneHtml(effective, normalizeProfile(args.profile), {
        theme,
        woff2Base64: loadWoff2()
      });
      return {
        content: [{ type: 'text', text: html }],
        structuredContent: { format: 'html', theme, html }
      };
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
      const prompt = renderLlmPrompt(args.report, prof, progId, { mode, redact: autoRedact, includeRawSlot });
      return {
        content: [{ type: 'text', text: prompt }],
        structuredContent: { format: 'prompt', mode, prompt }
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
        return {
          content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
          structuredContent: res
        };
      } catch (e) {
        return toolErr(e.message);
      }
    }
    case 'import_boresight_draft': {
      if (args.draft === undefined || (typeof args.draft !== 'string' && !isPlainObject(args.draft))) {
        return toolErr('Argument "draft" must be a Boresight draft JSON string or plain object.');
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
      try {
        const res = importBoresightDraft(args.draft, {
          programId: args.programId || undefined,
          profile: normalizeProfile(args.profile),
          redact: args.autoRedact !== false
        });
        return {
          content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
          structuredContent: res
        };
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
      return {
        content: [{ type: 'text', text: sarifText }],
        structuredContent: JSON.parse(sarifText)
      };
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
      return {
        content: [{ type: 'text', text: JSON.stringify(manifest, null, 2) }],
        structuredContent: manifest
      };
    }
    case 'verify_evidence_manifest': {
      if (!isPlainObject(args.report)) return toolErr('Argument "report" (plain object) is required.');
      if (!isPlainObject(args.manifest)) return toolErr('Argument "manifest" (plain object) is required.');
      const res = verifyEvidenceManifest(args.manifest, args.report);
      return {
        content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
        structuredContent: res
      };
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
      const negotiated = SUPPORTED_PROTOCOL_VERSIONS.has(reqVer) ? reqVer : DEFAULT_PROTOCOL_VERSION;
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

function printHelp() {
  process.stdout.write(`bounty-studio-mcp v${VERSION} - Native Zero-Dependency MCP STDIO Server for Bounty Report Studio

Usage:
  bounty-studio-mcp [options]
  node mcp/server.mjs [options]

Options:
  -h, --help       Show this help message and exit 0
  -v, --version    Print server version (${VERSION}) and exit 0
  --stdio          Run JSON-RPC 2.0 STDIO server (default)

Transport:
  JSON-RPC 2.0 over STDIO (newline-delimited JSON or Content-Length framing)
  Protocols: 2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05
  Surface:   ${TOOLS.length} read-only tools (annotations + outputSchema), ${RESOURCES.length} resources
`);
}

function handleCliArgs(argv) {
  for (const arg of argv) {
    if (arg === '--help' || arg === '-h') {
      printHelp();
      process.exit(0);
    }
    if (arg === '--version' || arg === '-v') {
      process.stdout.write(`${VERSION}\n`);
      process.exit(0);
    }
    if (arg === '--stdio') {
      continue;
    }
    process.stderr.write(`Unknown argument: ${arg}\nRun with --help for usage.\n`);
    process.exit(2);
  }
}

handleCliArgs(process.argv.slice(2));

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
