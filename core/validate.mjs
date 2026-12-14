/**
 * Strict Zero-Dependency Validator for Report & Researcher Profile JSON payloads.
 * Used by CLI, MCP Server, and Agentic Structured Output pipelines.
 */

import { calculateCVSS31 } from './cvss31.mjs';
import { PROGRAMS } from './programs.mjs';
import { DEFAULT_PROFILE, PALETTES, VECTORS } from './presets.mjs';

export function validateReport(input) {
  const errors = [];
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { valid: false, errors: ['Report payload must be a JSON object.'] };
  }
  if (typeof input.title !== 'string' || input.title.trim().length < 5) {
    errors.push('Field "title" is required and must be a non-empty string.');
  }
  if (input.vector && !VECTORS[input.vector]) {
    errors.push(`Field "vector" must be one of: ${Object.keys(VECTORS).join(', ')}.`);
  }
  if (input.programId && !PROGRAMS[input.programId]) {
    errors.push(`Field "programId" must be one of: ${Object.keys(PROGRAMS).join(', ')}.`);
  }
  if (!input.cvss || typeof input.cvss !== 'object') {
    errors.push('Field "cvss" object is required (keys: AV, AC, PR, UI, S, C, I, A).');
  } else {
    try {
      calculateCVSS31(input.cvss);
    } catch (e) {
      errors.push('Field "cvss" invalid: ' + e.message);
    }
  }
  if (!Array.isArray(input.steps)) {
    errors.push('Field "steps" must be an array of strings.');
  }
  if (input.pocs !== undefined && !Array.isArray(input.pocs)) {
    errors.push('Field "pocs" must be an array of { label, lang, code } objects.');
  }
  if (input.timeline !== undefined && !Array.isArray(input.timeline)) {
    errors.push('Field "timeline" must be an array of { date, event } objects.');
  }
  return { valid: errors.length === 0, errors };
}

export function normalizeProfile(raw = {}) {
  const merged = { ...DEFAULT_PROFILE, ...(raw && typeof raw === 'object' ? raw : {}) };
  if (!PALETTES[merged.palette]) merged.palette = 'v4_prism';
  if (!['pixel', 'mono', 'sans'].includes(merged.headingFont)) merged.headingFont = 'pixel';
  if (merged.customAccent && !/^#[0-9a-fA-F]{6}$/.test(merged.customAccent)) {
    merged.customAccent = '';
  }
  return merged;
}

export function normalizeReport(raw = {}) {
  return {
    reportId: raw.reportId || 'BRS-2026-001',
    dateUtc: raw.dateUtc || new Date().toISOString().slice(0, 10),
    programId: PROGRAMS[raw.programId] ? raw.programId : 'hackerone',
    program: raw.program || '',
    vector: VECTORS[raw.vector] ? raw.vector : 'offsec',
    asset: raw.asset || '',
    version: raw.version || '',
    cwe: raw.cwe || '',
    reproRate: raw.reproRate || '',
    blastRadius: raw.blastRadius || '',
    title: raw.title || 'Untitled Vulnerability Report',
    tldr: raw.tldr || '',
    boundary: raw.boundary || '',
    provenImpact: raw.provenImpact || '',
    businessImpact: raw.businessImpact || '',
    rootCause: raw.rootCause || '',
    rootCauseCode: raw.rootCauseCode || '',
    prereqs: raw.prereqs || '',
    steps: Array.isArray(raw.steps) ? raw.steps : [],
    pocs: Array.isArray(raw.pocs) ? raw.pocs : [],
    evidence: Array.isArray(raw.evidence) ? raw.evidence : [],
    remediationImmediate: raw.remediationImmediate || '',
    remediationDiff: raw.remediationDiff || '',
    remediationArch: raw.remediationArch || '',
    cvss: raw.cvss || { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'N', A: 'N' },
    cvssNotes: raw.cvssNotes || {},
    cvss4: raw.cvss4 || '',
    timeline: Array.isArray(raw.timeline) ? raw.timeline : [],
    attest: {
      scope: raw.attest?.scope ?? true,
      minimal: raw.attest?.minimal ?? true,
      noPii: raw.attest?.noPii ?? true,
      cleanup: raw.attest?.cleanup ?? true
    },
    gateChecks: Array.isArray(raw.gateChecks) ? raw.gateChecks : []
  };
}
