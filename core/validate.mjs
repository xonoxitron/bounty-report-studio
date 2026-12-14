/**
 * Strict Zero-Dependency Validator & Sanitizer for Report & Profile JSON payloads.
 * Exact 1:1 parity with schema/report.schema.json and schema/profile.schema.json.
 * Immune to Object.prototype key collisions and malformed/non-object inputs.
 */

import { calculateCVSS31 } from './cvss31.mjs';
import { PROGRAMS } from './programs.mjs';
import { BUILTIN_AVATARS, DEFAULT_PROFILE, PALETTES, VECTORS } from './presets.mjs';

const MAX_DATA_URI_BYTES = 15 * 1024 * 1024;
const SAFE_RASTER_DATA_URI = /^data:image\/(?:png|jpe?g|webp|gif);base64,[A-Za-z0-9+/]+={0,2}$/i;
const BUILTIN_AVATAR_SET = new Set(Object.values(BUILTIN_AVATARS));
const DEFAULT_CVSS = { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'N', A: 'N' };
const SAFE_LANG_RE = /^[a-z0-9_+-]{1,24}$/i;

function isPlainObject(v) {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}

/**
 * Strictly validate an image data URI to prevent SVG script injection, external tracking
 * pixels, whitespace-only payloads, or HTML attribute breakout.
 */
export function isSafeImageDataUrl(uri) {
  if (typeof uri !== 'string' || !uri || uri.length > MAX_DATA_URI_BYTES) return false;
  if (BUILTIN_AVATAR_SET.has(uri)) return true;
  if (uri.includes('"') || uri.includes("'") || uri.includes('<') || uri.includes('>') || /\s/.test(uri)) {
    return false;
  }
  return SAFE_RASTER_DATA_URI.test(uri);
}

export function sanitizeCodeLang(lang) {
  const s = typeof lang === 'string' ? lang.trim().toLowerCase() : '';
  return SAFE_LANG_RE.test(s) ? s : 'text';
}

const OPTIONAL_STRING_FIELDS = [
  'reportId', 'presetId', 'program', 'asset', 'version', 'cwe', 'reproRate',
  'blastRadius', 'boundary', 'provenImpact', 'businessImpact', 'rootCause',
  'rootCauseCode', 'prereqs', 'remediationImmediate', 'remediationDiff',
  'remediationArch', 'cvss4'
];

export function validateReport(input) {
  const errors = [];
  if (!isPlainObject(input)) {
    return { valid: false, errors: ['Report payload must be a plain JSON object.'] };
  }
  if (typeof input.title !== 'string' || input.title.trim().length < 10) {
    errors.push('Field "title" is required and must be a string with at least 10 characters.');
  }
  if (typeof input.programId !== 'string' || !Object.hasOwn(PROGRAMS, input.programId)) {
    errors.push(`Field "programId" is required and must be one of: ${Object.keys(PROGRAMS).join(', ')}.`);
  }
  if (typeof input.vector !== 'string' || !Object.hasOwn(VECTORS, input.vector)) {
    errors.push(`Field "vector" is required and must be one of: ${Object.keys(VECTORS).join(', ')}.`);
  }
  if (typeof input.tldr !== 'string') {
    errors.push('Field "tldr" is required and must be a string.');
  }
  if (input.dateUtc !== undefined) {
    if (typeof input.dateUtc !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(input.dateUtc)) {
      errors.push('Field "dateUtc" must be a string in YYYY-MM-DD format.');
    }
  }
  for (const k of OPTIONAL_STRING_FIELDS) {
    if (input[k] !== undefined && typeof input[k] !== 'string') {
      errors.push(`Field "${k}" must be a string when provided.`);
    }
  }
  if (!isPlainObject(input.cvss)) {
    errors.push('Field "cvss" object is required (keys: AV, AC, PR, UI, S, C, I, A).');
  } else {
    try {
      calculateCVSS31(input.cvss);
    } catch (e) {
      errors.push('Field "cvss" invalid: ' + e.message);
    }
  }
  if (input.cvssNotes !== undefined) {
    if (!isPlainObject(input.cvssNotes)) {
      errors.push('Field "cvssNotes" must be an object mapping CVSS metric keys to strings.');
    } else {
      for (const [k, v] of Object.entries(input.cvssNotes)) {
        if (typeof v !== 'string') errors.push(`Field "cvssNotes.${k}" must be a string.`);
      }
    }
  }
  if (!Array.isArray(input.steps)) {
    errors.push('Field "steps" is required and must be an array of strings.');
  } else {
    for (let i = 0; i < input.steps.length; i++) {
      if (typeof input.steps[i] !== 'string') {
        errors.push(`Field "steps[${i}]" must be a string.`);
      }
    }
  }
  if (input.pocs !== undefined) {
    if (!Array.isArray(input.pocs)) {
      errors.push('Field "pocs" must be an array of { label, lang, code } objects.');
    } else {
      for (let i = 0; i < input.pocs.length; i++) {
        const p = input.pocs[i];
        if (!isPlainObject(p) || typeof p.label !== 'string' || typeof p.code !== 'string') {
          errors.push(`Field "pocs[${i}]" must be an object with string "label" and "code" properties.`);
        } else if (p.lang !== undefined && (typeof p.lang !== 'string' || !SAFE_LANG_RE.test(p.lang.trim()))) {
          errors.push(`Field "pocs[${i}].lang" must be a valid language identifier.`);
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
        if (!isPlainObject(ev) || !isSafeImageDataUrl(ev.dataUrl)) {
          errors.push(`Field "evidence[${i}].dataUrl" must be a valid base64 PNG/JPEG/WebP/GIF data URI.`);
        } else if (typeof ev.caption !== 'string') {
          errors.push(`Field "evidence[${i}].caption" must be a string.`);
        } else if (ev.redacted !== undefined && typeof ev.redacted !== 'boolean') {
          errors.push(`Field "evidence[${i}].redacted" must be a boolean.`);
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
        if (!isPlainObject(row) || typeof row.date !== 'string' || typeof row.event !== 'string') {
          errors.push(`Field "timeline[${i}]" must be an object with string "date" and "event".`);
        }
      }
    }
  }
  if (input.attest !== undefined) {
    if (!isPlainObject(input.attest)) {
      errors.push('Field "attest" must be an object of booleans.');
    } else {
      for (const k of ['scope', 'minimal', 'noPii', 'cleanup']) {
        if (input.attest[k] !== undefined && typeof input.attest[k] !== 'boolean') {
          errors.push(`Field "attest.${k}" must be a boolean.`);
        }
      }
    }
  }
  if (input.gateChecks !== undefined) {
    if (!Array.isArray(input.gateChecks) || input.gateChecks.some(x => typeof x !== 'boolean')) {
      errors.push('Field "gateChecks" must be an array of booleans.');
    }
  }
  return { valid: errors.length === 0, errors };
}

export function validateProfile(input) {
  const errors = [];
  if (!isPlainObject(input)) {
    return { valid: false, errors: ['Profile payload must be a plain JSON object.'] };
  }
  const strFields = ['name', 'handle', 'role', 'organization', 'website', 'pgp', 'reportPrefix', 'classification', 'dossierTag'];
  for (const k of strFields) {
    if (input[k] !== undefined && typeof input[k] !== 'string') {
      errors.push(`Profile field "${k}" must be a string.`);
    }
  }
  if (input.avatarStyle !== undefined && (typeof input.avatarStyle !== 'string' || !Object.hasOwn(BUILTIN_AVATARS, input.avatarStyle))) {
    errors.push(`Profile field "avatarStyle" must be one of: ${Object.keys(BUILTIN_AVATARS).join(', ')}.`);
  }
  if (input.avatarDataUrl !== undefined && input.avatarDataUrl !== '' && !isSafeImageDataUrl(input.avatarDataUrl)) {
    errors.push('Profile field "avatarDataUrl" must be empty or a valid base64 PNG/JPEG/WebP/GIF data URI.');
  }
  if (input.palette !== undefined && (typeof input.palette !== 'string' || !Object.hasOwn(PALETTES, input.palette))) {
    errors.push(`Profile field "palette" must be one of: ${Object.keys(PALETTES).join(', ')}.`);
  }
  if (input.customAccent !== undefined && (typeof input.customAccent !== 'string' || (input.customAccent !== '' && !/^#[0-9a-fA-F]{6}$/.test(input.customAccent)))) {
    errors.push('Profile field "customAccent" must be empty or a #RRGGBB hex string.');
  }
  if (input.headingFont !== undefined && !['pixel', 'mono', 'sans'].includes(input.headingFont)) {
    errors.push('Profile field "headingFont" must be one of: pixel, mono, sans.');
  }
  for (const k of ['showAvatar', 'showGlider', 'showCvss4', 'showAttestation']) {
    if (input[k] !== undefined && typeof input[k] !== 'boolean') {
      errors.push(`Profile field "${k}" must be a boolean.`);
    }
  }
  return { valid: errors.length === 0, errors };
}

export function normalizeProfile(raw = {}) {
  const src = isPlainObject(raw) ? raw : {};
  const strOr = (k) => (typeof src[k] === 'string' ? src[k] : DEFAULT_PROFILE[k]);
  const boolOr = (k) => (typeof src[k] === 'boolean' ? src[k] : DEFAULT_PROFILE[k]);
  const palette = typeof src.palette === 'string' && Object.hasOwn(PALETTES, src.palette) ? src.palette : DEFAULT_PROFILE.palette;
  const avatarStyle = typeof src.avatarStyle === 'string' && Object.hasOwn(BUILTIN_AVATARS, src.avatarStyle) ? src.avatarStyle : DEFAULT_PROFILE.avatarStyle;
  const headingFont = ['pixel', 'mono', 'sans'].includes(src.headingFont) ? src.headingFont : DEFAULT_PROFILE.headingFont;
  const customAccent = typeof src.customAccent === 'string' && /^#[0-9a-fA-F]{6}$/.test(src.customAccent) ? src.customAccent : '';
  const avatarDataUrl = typeof src.avatarDataUrl === 'string' && isSafeImageDataUrl(src.avatarDataUrl) ? src.avatarDataUrl : '';

  return {
    name: strOr('name'),
    handle: strOr('handle'),
    role: strOr('role'),
    organization: strOr('organization'),
    website: strOr('website'),
    pgp: strOr('pgp'),
    reportPrefix: strOr('reportPrefix'),
    classification: strOr('classification'),
    dossierTag: strOr('dossierTag'),
    avatarStyle,
    avatarDataUrl,
    palette,
    customAccent,
    headingFont,
    showAvatar: boolOr('showAvatar'),
    showGlider: boolOr('showGlider'),
    showCvss4: boolOr('showCvss4'),
    showAttestation: boolOr('showAttestation')
  };
}

export function normalizeReport(raw = {}) {
  const src = isPlainObject(raw) ? raw : {};
  const str = (k, fallback = '') => (typeof src[k] === 'string' ? src[k] : fallback);

  let safeCvss = { ...DEFAULT_CVSS };
  if (isPlainObject(src.cvss)) {
    try {
      safeCvss = calculateCVSS31(src.cvss).metrics;
    } catch (_) {
      safeCvss = { ...DEFAULT_CVSS };
    }
  }

  const safeNotes = {};
  if (isPlainObject(src.cvssNotes)) {
    for (const k of ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A']) {
      if (typeof src.cvssNotes[k] === 'string') safeNotes[k] = src.cvssNotes[k];
    }
  }

  const safeEvidence = Array.isArray(src.evidence)
    ? src.evidence
        .filter(ev => isPlainObject(ev) && isSafeImageDataUrl(ev.dataUrl))
        .map(ev => ({
          dataUrl: ev.dataUrl,
          caption: typeof ev.caption === 'string' ? ev.caption : '',
          redacted: !!ev.redacted
        }))
    : [];

  const att = isPlainObject(src.attest) ? src.attest : {};

  return {
    presetId: typeof src.presetId === 'string' ? src.presetId : '',
    reportId: str('reportId', 'BRS-2026-001'),
    dateUtc: typeof src.dateUtc === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(src.dateUtc)
      ? src.dateUtc
      : new Date().toISOString().slice(0, 10),
    programId: typeof src.programId === 'string' && Object.hasOwn(PROGRAMS, src.programId) ? src.programId : 'hackerone',
    program: str('program'),
    vector: typeof src.vector === 'string' && Object.hasOwn(VECTORS, src.vector) ? src.vector : 'offsec',
    asset: str('asset'),
    version: str('version'),
    cwe: str('cwe'),
    reproRate: str('reproRate'),
    blastRadius: str('blastRadius'),
    title: str('title', 'Untitled Vulnerability Report'),
    tldr: str('tldr'),
    boundary: str('boundary'),
    provenImpact: str('provenImpact'),
    businessImpact: str('businessImpact'),
    rootCause: str('rootCause'),
    rootCauseCode: str('rootCauseCode'),
    prereqs: str('prereqs'),
    steps: Array.isArray(src.steps) ? src.steps.filter(s => typeof s === 'string') : [],
    pocs: Array.isArray(src.pocs)
      ? src.pocs.filter(isPlainObject).map(b => ({
          label: typeof b.label === 'string' ? b.label : 'Proof of Concept',
          lang: sanitizeCodeLang(b.lang),
          code: typeof b.code === 'string' ? b.code : ''
        }))
      : [],
    evidence: safeEvidence,
    remediationImmediate: str('remediationImmediate'),
    remediationDiff: str('remediationDiff'),
    remediationArch: str('remediationArch'),
    cvss: safeCvss,
    cvssNotes: safeNotes,
    cvss4: str('cvss4'),
    timeline: Array.isArray(src.timeline)
      ? src.timeline.filter(isPlainObject).map(r => ({
          date: typeof r.date === 'string' ? r.date : '',
          event: typeof r.event === 'string' ? r.event : ''
        }))
      : [],
    attest: {
      scope: typeof att.scope === 'boolean' ? att.scope : true,
      minimal: typeof att.minimal === 'boolean' ? att.minimal : true,
      noPii: typeof att.noPii === 'boolean' ? att.noPii : true,
      cleanup: typeof att.cleanup === 'boolean' ? att.cleanup : true
    },
    gateChecks: Array.isArray(src.gateChecks) ? src.gateChecks.map(Boolean) : []
  };
}
