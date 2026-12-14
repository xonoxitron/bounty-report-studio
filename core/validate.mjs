/**
 * Strict Zero-Dependency Validator & Sanitizer for Report & Profile JSON payloads.
 * Used by Browser Studio, CLI, MCP Server, and Agentic Structured Output pipelines.
 */

import { calculateCVSS31 } from './cvss31.mjs';
import { PROGRAMS } from './programs.mjs';
import { BUILTIN_AVATARS, DEFAULT_PROFILE, PALETTES, VECTORS } from './presets.mjs';

const SAFE_RASTER_DATA_URI = /^data:image\/(?:png|jpe?g|webp|gif);base64,[A-Za-z0-9+/=\s]+$/i;
const BUILTIN_AVATAR_SET = new Set(Object.values(BUILTIN_AVATARS));

/**
 * Strictly validate an image data URI to prevent SVG script injection, external tracking
 * pixels, or HTML attribute breakout.
 */
export function isSafeImageDataUrl(uri) {
  if (typeof uri !== 'string' || !uri) return false;
  if (BUILTIN_AVATAR_SET.has(uri)) return true;
  if (uri.includes('"') || uri.includes("'") || uri.includes('<') || uri.includes('>')) return false;
  return SAFE_RASTER_DATA_URI.test(uri);
}

export function validateReport(input) {
  const errors = [];
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { valid: false, errors: ['Report payload must be a JSON object.'] };
  }
  if (typeof input.title !== 'string' || input.title.trim().length < 5) {
    errors.push('Field "title" is required and must be a non-empty string (min 5 chars).');
  }
  if (input.dateUtc !== undefined && input.dateUtc !== '' && !/^\d{4}-\d{2}-\d{2}$/.test(String(input.dateUtc))) {
    errors.push('Field "dateUtc" must use YYYY-MM-DD format.');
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
  if (input.pocs !== undefined) {
    if (!Array.isArray(input.pocs)) {
      errors.push('Field "pocs" must be an array of { label, lang, code } objects.');
    } else {
      for (let i = 0; i < input.pocs.length; i++) {
        const p = input.pocs[i];
        if (!p || typeof p !== 'object' || typeof p.code !== 'string') {
          errors.push(`Field "pocs[${i}]" must be an object with a string "code" property.`);
        }
      }
    }
  }
  if (input.evidence !== undefined) {
    if (!Array.isArray(input.evidence)) {
      errors.push('Field "evidence" must be an array of { dataUrl, caption, redacted } objects.');
    } else {
      for (let i = 0; i < input.evidence.length; i++) {
        const ev = input.evidence[i];
        if (!ev || typeof ev !== 'object' || !isSafeImageDataUrl(ev.dataUrl)) {
          errors.push(`Field "evidence[${i}].dataUrl" must be a valid base64 PNG/JPEG/WebP/GIF data URI.`);
        }
      }
    }
  }
  if (input.timeline !== undefined) {
    if (!Array.isArray(input.timeline)) {
      errors.push('Field "timeline" must be an array of { date, event } objects.');
    } else {
      for (let i = 0; i < input.timeline.length; i++) {
        const row = input.timeline[i];
        if (!row || typeof row !== 'object') {
          errors.push(`Field "timeline[${i}]" must be an object with "date" and "event".`);
        }
      }
    }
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
  if (merged.avatarDataUrl && !isSafeImageDataUrl(merged.avatarDataUrl)) {
    merged.avatarDataUrl = '';
  }
  return merged;
}

export function normalizeReport(raw = {}) {
  const safeEvidence = Array.isArray(raw.evidence)
    ? raw.evidence.filter(ev => ev && typeof ev === 'object' && isSafeImageDataUrl(ev.dataUrl))
    : [];
  return {
    presetId: raw.presetId || raw.id || 'web_api',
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
    steps: Array.isArray(raw.steps) ? raw.steps.map(s => String(s ?? '')) : [],
    pocs: Array.isArray(raw.pocs)
      ? raw.pocs.filter(b => b && typeof b === 'object').map(b => ({
          label: String(b.label ?? 'Proof of Concept'),
          lang: String(b.lang ?? 'text'),
          code: String(b.code ?? '')
        }))
      : [],
    evidence: safeEvidence,
    remediationImmediate: raw.remediationImmediate || '',
    remediationDiff: raw.remediationDiff || '',
    remediationArch: raw.remediationArch || '',
    cvss: raw.cvss || { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'N', A: 'N' },
    cvssNotes: raw.cvssNotes && typeof raw.cvssNotes === 'object' ? raw.cvssNotes : {},
    cvss4: raw.cvss4 || '',
    timeline: Array.isArray(raw.timeline)
      ? raw.timeline.filter(r => r && typeof r === 'object').map(r => ({
          date: String(r.date ?? ''),
          event: String(r.event ?? '')
        }))
      : [],
    attest: {
      scope: raw.attest?.scope ?? true,
      minimal: raw.attest?.minimal ?? true,
      noPii: raw.attest?.noPii ?? true,
      cleanup: raw.attest?.cleanup ?? true
    },
    gateChecks: Array.isArray(raw.gateChecks) ? raw.gateChecks : []
  };
}
