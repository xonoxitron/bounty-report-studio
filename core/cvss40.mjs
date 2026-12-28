/**
 * Official FIRST.org CVSS v4.0 MacroVector Numeric Scorer, EQ1-EQ6 Interpolation Engine,
 * Linear-Time Vector Parser, and Cross-Platform Severity Mapper.
 * Zero external dependencies. Safe for Browser, Node CLI, and MCP Server.
 *
 * Implements the official FIRST.org CVSS v4.0 specification (MacroVector lookup table,
 * maxComposed, maxSeverity, and EQ1-EQ6 distance interpolation).
 * Official CVSS v4.0 reference lookup data: Copyright (c) 2023 FIRST.ORG, Inc., Red Hat,
 * and contributors (SPDX-License-Identifier: BSD-2-Clause).
 */

export const CVSS40_BASE_DEF = [
  { key: 'AV', name: 'Attack Vector',               opts: [['N', 'Network'], ['A', 'Adjacent'], ['L', 'Local'], ['P', 'Physical']] },
  { key: 'AC', name: 'Attack Complexity',           opts: [['L', 'Low'], ['H', 'High']] },
  { key: 'AT', name: 'Attack Requirements',         opts: [['N', 'None'], ['P', 'Present']] },
  { key: 'PR', name: 'Privileges Required',         opts: [['N', 'None'], ['L', 'Low'], ['H', 'High']] },
  { key: 'UI', name: 'User Interaction',            opts: [['N', 'None'], ['P', 'Passive'], ['A', 'Active']] },
  { key: 'VC', name: 'Vulnerable System Conf.',     opts: [['H', 'High'], ['L', 'Low'], ['N', 'None']] },
  { key: 'VI', name: 'Vulnerable System Integrity', opts: [['H', 'High'], ['L', 'Low'], ['N', 'None']] },
  { key: 'VA', name: 'Vulnerable System Avail.',    opts: [['H', 'High'], ['L', 'Low'], ['N', 'None']] },
  { key: 'SC', name: 'Subsequent System Conf.',     opts: [['H', 'High'], ['L', 'Low'], ['N', 'None']] },
  { key: 'SI', name: 'Subsequent System Integrity', opts: [['H', 'High'], ['L', 'Low'], ['N', 'None']] },
  { key: 'SA', name: 'Subsequent System Avail.',    opts: [['H', 'High'], ['L', 'Low'], ['N', 'None']] }
];

const _CVSS40_OPT_ORDER = [
  'E',
  'CR', 'IR', 'AR',
  'MAV', 'MAC', 'MAT', 'MPR', 'MUI', 'MVC', 'MVI', 'MVA', 'MSC', 'MSI', 'MSA',
  'S', 'AU', 'R', 'V', 'RE', 'U'
];

const _CVSS40_VALID_MAP = Object.assign(
  Object.create(null),
  Object.fromEntries(CVSS40_BASE_DEF.map(m => [m.key, new Set(m.opts.map(o => o[0]))]))
);

const _CVSS40_OPTIONAL_METRICS = Object.assign(Object.create(null), {
  E:   new Set(['X', 'A', 'P', 'U']),
  CR:  new Set(['X', 'H', 'M', 'L']),
  IR:  new Set(['X', 'H', 'M', 'L']),
  AR:  new Set(['X', 'H', 'M', 'L']),
  MAV: new Set(['X', 'N', 'A', 'L', 'P']),
  MAC: new Set(['X', 'L', 'H']),
  MAT: new Set(['X', 'N', 'P']),
  MPR: new Set(['X', 'N', 'L', 'H']),
  MUI: new Set(['X', 'N', 'P', 'A']),
  MVC: new Set(['X', 'H', 'L', 'N']),
  MVI: new Set(['X', 'H', 'L', 'N']),
  MVA: new Set(['X', 'H', 'L', 'N']),
  MSC: new Set(['X', 'H', 'L', 'N']),
  MSI: new Set(['X', 'S', 'H', 'L', 'N']),
  MSA: new Set(['X', 'S', 'H', 'L', 'N']),
  S:   new Set(['X', 'N', 'P']),
  AU:  new Set(['X', 'N', 'Y']),
  R:   new Set(['X', 'A', 'U', 'I']),
  V:   new Set(['X', 'D', 'C']),
  RE:  new Set(['X', 'L', 'M', 'H']),
  U:   new Set(['X', 'CLEAR', 'GREEN', 'AMBER', 'RED'])
});

const _CVSS40_URGENCY_CANON = Object.assign(Object.create(null), {
  X: 'X', CLEAR: 'Clear', GREEN: 'Green', AMBER: 'Amber', RED: 'Red'
});

const _CVSS40_ENV_KEYS = new Set([
  'CR', 'IR', 'AR', 'MAV', 'MAC', 'MAT', 'MPR', 'MUI',
  'MVC', 'MVI', 'MVA', 'MSC', 'MSI', 'MSA'
]);

/**
 * Official FIRST.org CVSS v4.0 270-entry MacroVector score lookup table.
 */
export const CVSS40_MACROVECTOR_LOOKUP = Object.freeze(Object.assign(Object.create(null), {
  '000000': 10,   '000001': 9.9,  '000010': 9.8,  '000011': 9.5,  '000020': 9.5,  '000021': 9.2,
  '000100': 10,   '000101': 9.6,  '000110': 9.3,  '000111': 8.7,  '000120': 9.1,  '000121': 8.1,
  '000200': 9.3,  '000201': 9,    '000210': 8.9,  '000211': 8,    '000220': 8.1,  '000221': 6.8,
  '001000': 9.8,  '001001': 9.5,  '001010': 9.5,  '001011': 9.2,  '001020': 9,    '001021': 8.4,
  '001100': 9.3,  '001101': 9.2,  '001110': 8.9,  '001111': 8.1,  '001120': 8.1,  '001121': 6.5,
  '001200': 8.8,  '001201': 8,    '001210': 7.8,  '001211': 7,    '001220': 6.9,  '001221': 4.8,
  '002001': 9.2,  '002011': 8.2,  '002021': 7.2,  '002101': 7.9,  '002111': 6.9,  '002121': 5,
  '002201': 6.9,  '002211': 5.5,  '002221': 2.7,

  '010000': 9.9,  '010001': 9.7,  '010010': 9.5,  '010011': 9.2,  '010020': 9.2,  '010021': 8.5,
  '010100': 9.5,  '010101': 9.1,  '010110': 9,    '010111': 8.3,  '010120': 8.4,  '010121': 7.1,
  '010200': 9.2,  '010201': 8.1,  '010210': 8.2,  '010211': 7.1,  '010220': 7.2,  '010221': 5.3,
  '011000': 9.5,  '011001': 9.3,  '011010': 9.2,  '011011': 8.5,  '011020': 8.5,  '011021': 7.3,
  '011100': 9.2,  '011101': 8.2,  '011110': 8,    '011111': 7.2,  '011120': 7,    '011121': 5.9,
  '011200': 8.4,  '011201': 7,    '011210': 7.1,  '011211': 5.2,  '011220': 5,    '011221': 3,
  '012001': 8.6,  '012011': 7.5,  '012021': 5.2,  '012101': 7.1,  '012111': 5.2,  '012121': 2.9,
  '012201': 6.3,  '012211': 2.9,  '012221': 1.7,

  '100000': 9.8,  '100001': 9.5,  '100010': 9.4,  '100011': 8.7,  '100020': 9.1,  '100021': 8.1,
  '100100': 9.4,  '100101': 8.9,  '100110': 8.6,  '100111': 7.4,  '100120': 7.7,  '100121': 6.4,
  '100200': 8.7,  '100201': 7.5,  '100210': 7.4,  '100211': 6.3,  '100220': 6.3,  '100221': 4.9,
  '101000': 9.4,  '101001': 8.9,  '101010': 8.8,  '101011': 7.7,  '101020': 7.6,  '101021': 6.7,
  '101100': 8.6,  '101101': 7.6,  '101110': 7.4,  '101111': 5.8,  '101120': 5.9,  '101121': 5,
  '101200': 7.2,  '101201': 5.7,  '101210': 5.7,  '101211': 5.2,  '101220': 5.2,  '101221': 2.5,
  '102001': 8.3,  '102011': 7,    '102021': 5.4,  '102101': 6.5,  '102111': 5.8,  '102121': 2.6,
  '102201': 5.3,  '102211': 2.1,  '102221': 1.3,

  '110000': 9.5,  '110001': 9,    '110010': 8.8,  '110011': 7.6,  '110020': 7.6,  '110021': 7,
  '110100': 9,    '110101': 7.7,  '110110': 7.5,  '110111': 6.2,  '110120': 6.1,  '110121': 5.3,
  '110200': 7.7,  '110201': 6.6,  '110210': 6.8,  '110211': 5.9,  '110220': 5.2,  '110221': 3,
  '111000': 8.9,  '111001': 7.8,  '111010': 7.6,  '111011': 6.7,  '111020': 6.2,  '111021': 5.8,
  '111100': 7.4,  '111101': 5.9,  '111110': 5.7,  '111111': 5.7,  '111120': 4.7,  '111121': 2.3,
  '111200': 6.1,  '111201': 5.2,  '111210': 5.7,  '111211': 2.9,  '111220': 2.4,  '111221': 1.6,
  '112001': 7.1,  '112011': 5.9,  '112021': 3,    '112101': 5.8,  '112111': 2.6,  '112121': 1.5,
  '112201': 2.3,  '112211': 1.3,  '112221': 0.6,

  '200000': 9.3,  '200001': 8.7,  '200010': 8.6,  '200011': 7.2,  '200020': 7.5,  '200021': 5.8,
  '200100': 8.6,  '200101': 7.4,  '200110': 7.4,  '200111': 6.1,  '200120': 5.6,  '200121': 3.4,
  '200200': 7,    '200201': 5.4,  '200210': 5.2,  '200211': 4,    '200220': 4,    '200221': 2.2,
  '201000': 8.5,  '201001': 7.5,  '201010': 7.4,  '201011': 5.5,  '201020': 6.2,  '201021': 5.1,
  '201100': 7.2,  '201101': 5.7,  '201110': 5.5,  '201111': 4.1,  '201120': 4.6,  '201121': 1.9,
  '201200': 5.3,  '201201': 3.6,  '201210': 3.4,  '201211': 1.9,  '201220': 1.9,  '201221': 0.8,
  '202001': 6.4,  '202011': 5.1,  '202021': 2,    '202101': 4.7,  '202111': 2.1,  '202121': 1.1,
  '202201': 2.4,  '202211': 0.9,  '202221': 0.4,

  '210000': 8.8,  '210001': 7.5,  '210010': 7.3,  '210011': 5.3,  '210020': 6,    '210021': 5,
  '210100': 7.3,  '210101': 5.5,  '210110': 5.9,  '210111': 4,    '210120': 4.1,  '210121': 2,
  '210200': 5.4,  '210201': 4.3,  '210210': 4.5,  '210211': 2.2,  '210220': 2,    '210221': 1.1,
  '211000': 7.5,  '211001': 5.5,  '211010': 5.8,  '211011': 4.5,  '211020': 4,    '211021': 2.1,
  '211100': 6.1,  '211101': 5.1,  '211110': 4.8,  '211111': 1.8,  '211120': 2,    '211121': 0.9,
  '211200': 4.6,  '211201': 1.8,  '211210': 1.7,  '211211': 0.7,  '211220': 0.8,  '211221': 0.2,
  '212001': 5.3,  '212011': 2.4,  '212021': 1.4,  '212101': 2.4,  '212111': 1.2,  '212121': 0.5,
  '212201': 1,    '212211': 0.3,  '212221': 0.1
}));

const _CVSS40_MAX_COMPOSED = Object.freeze({
  eq1: {
    0: [{ AV: 'N', PR: 'N', UI: 'N' }],
    1: [{ AV: 'A', PR: 'N', UI: 'N' }, { AV: 'N', PR: 'L', UI: 'N' }, { AV: 'N', PR: 'N', UI: 'P' }],
    2: [{ AV: 'P', PR: 'N', UI: 'N' }, { AV: 'A', PR: 'L', UI: 'P' }]
  },
  eq2: {
    0: [{ AC: 'L', AT: 'N' }],
    1: [{ AC: 'H', AT: 'N' }, { AC: 'L', AT: 'P' }]
  },
  eq3: {
    0: {
      0: [{ VC: 'H', VI: 'H', VA: 'H', CR: 'H', IR: 'H', AR: 'H' }],
      1: [
        { VC: 'H', VI: 'H', VA: 'L', CR: 'M', IR: 'M', AR: 'H' },
        { VC: 'H', VI: 'H', VA: 'H', CR: 'M', IR: 'M', AR: 'M' }
      ]
    },
    1: {
      0: [
        { VC: 'L', VI: 'H', VA: 'H', CR: 'H', IR: 'H', AR: 'H' },
        { VC: 'H', VI: 'L', VA: 'H', CR: 'H', IR: 'H', AR: 'H' }
      ],
      1: [
        { VC: 'L', VI: 'H', VA: 'L', CR: 'H', IR: 'M', AR: 'H' },
        { VC: 'L', VI: 'H', VA: 'H', CR: 'H', IR: 'M', AR: 'M' },
        { VC: 'H', VI: 'L', VA: 'H', CR: 'M', IR: 'H', AR: 'M' },
        { VC: 'H', VI: 'L', VA: 'L', CR: 'M', IR: 'H', AR: 'H' },
        { VC: 'L', VI: 'L', VA: 'H', CR: 'H', IR: 'H', AR: 'M' }
      ]
    },
    2: {
      1: [{ VC: 'L', VI: 'L', VA: 'L', CR: 'H', IR: 'H', AR: 'H' }]
    }
  },
  eq4: {
    0: [{ SC: 'H', SI: 'S', SA: 'S' }],
    1: [{ SC: 'H', SI: 'H', SA: 'H' }],
    2: [{ SC: 'L', SI: 'L', SA: 'L' }]
  },
  eq5: {
    0: [{ E: 'A' }],
    1: [{ E: 'P' }],
    2: [{ E: 'U' }]
  }
});

const _CVSS40_MAX_SEVERITY = Object.freeze({
  eq1: { 0: 1, 1: 4, 2: 5 },
  eq2: { 0: 1, 1: 2 },
  eq3eq6: {
    0: { 0: 7, 1: 6 },
    1: { 0: 8, 1: 8 },
    2: { 1: 10 }
  },
  eq4: { 0: 6, 1: 5, 2: 4 },
  eq5: { 0: 1, 1: 1, 2: 1 }
});

const _CVSS40_LEVELS = Object.freeze({
  AV: { N: 0.0, A: 0.1, L: 0.2, P: 0.3 },
  PR: { N: 0.0, L: 0.1, H: 0.2 },
  UI: { N: 0.0, P: 0.1, A: 0.2 },
  AC: { L: 0.0, H: 0.1 },
  AT: { N: 0.0, P: 0.1 },
  VC: { H: 0.0, L: 0.1, N: 0.2 },
  VI: { H: 0.0, L: 0.1, N: 0.2 },
  VA: { H: 0.0, L: 0.1, N: 0.2 },
  SC: { H: 0.1, L: 0.2, N: 0.3 },
  SI: { S: 0.0, H: 0.1, L: 0.2, N: 0.3 },
  SA: { S: 0.0, H: 0.1, L: 0.2, N: 0.3 },
  CR: { H: 0.0, M: 0.1, L: 0.2 },
  IR: { H: 0.0, M: 0.1, L: 0.2 },
  AR: { H: 0.0, M: 0.1, L: 0.2 },
  E:  { U: 0.2, P: 0.1, A: 0.0 }
});

/**
 * Linear-time FIRST.org CVSS v4.0 vector inspector returning structured parse diagnostics.
 * Never throws; returns `{ valid: true, version, vector, metrics, optional }` or `{ valid: false, error }`.
 */
export function inspectVector40(vectorStr) {
  if (typeof vectorStr !== 'string') {
    return { valid: false, error: 'CVSS v4.0 vector must be a string.' };
  }
  if (vectorStr.length > 512) {
    return { valid: false, error: 'CVSS v4.0 vector exceeds maximum length (512 chars).' };
  }
  if (vectorStr.includes('\0')) {
    return { valid: false, error: 'CVSS v4.0 vector must not contain NUL bytes.' };
  }
  const trimmed = vectorStr.trim();
  if (!trimmed) {
    return { valid: false, error: 'CVSS v4.0 vector is empty.' };
  }
  if (!/^CVSS:4\.0\//i.test(trimmed)) {
    return { valid: false, error: 'CVSS v4.0 vector must begin with "CVSS:4.0/".' };
  }

  let clean = trimmed.slice(9);
  if (clean.endsWith('/')) clean = clean.slice(0, -1);
  if (!clean) {
    return { valid: false, error: 'CVSS v4.0 vector has no metrics after "CVSS:4.0/".' };
  }

  const parts = clean.split('/');
  const base = Object.create(null);
  const optional = Object.create(null);

  for (const part of parts) {
    if (!part) {
      return { valid: false, error: 'CVSS v4.0 vector contains an empty "/" segment.' };
    }
    const colon = part.indexOf(':');
    if (colon <= 0 || colon !== part.lastIndexOf(':')) {
      return { valid: false, error: `Malformed CVSS v4.0 metric segment "${part}". Expected KEY:VALUE.` };
    }
    const K = part.slice(0, colon).toUpperCase();
    const V = part.slice(colon + 1).toUpperCase();
    if (Object.hasOwn(_CVSS40_VALID_MAP, K)) {
      if (Object.hasOwn(base, K)) {
        return { valid: false, error: `Duplicate CVSS v4.0 base metric "${K}".` };
      }
      if (!_CVSS40_VALID_MAP[K].has(V)) {
        return { valid: false, error: `Invalid value "${V}" for CVSS v4.0 metric "${K}" (allowed: ${Array.from(_CVSS40_VALID_MAP[K]).join(', ')}).` };
      }
      base[K] = V;
    } else if (Object.hasOwn(_CVSS40_OPTIONAL_METRICS, K)) {
      if (Object.hasOwn(optional, K)) {
        return { valid: false, error: `Duplicate CVSS v4.0 optional metric "${K}".` };
      }
      if (!_CVSS40_OPTIONAL_METRICS[K].has(V)) {
        return { valid: false, error: `Invalid value "${V}" for CVSS v4.0 metric "${K}" (allowed: ${Array.from(_CVSS40_OPTIONAL_METRICS[K]).join(', ')}).` };
      }
      optional[K] = K === 'U' ? _CVSS40_URGENCY_CANON[V] : V;
    } else {
      return { valid: false, error: `Unknown CVSS v4.0 metric key "${K}".` };
    }
  }

  const missing = [];
  for (const m of CVSS40_BASE_DEF) {
    if (!Object.hasOwn(base, m.key)) missing.push(m.key);
  }
  if (missing.length > 0) {
    return { valid: false, error: `Missing mandatory CVSS v4.0 base metric(s): ${missing.join(', ')}.` };
  }

  const metrics = {
    AV: base.AV, AC: base.AC, AT: base.AT, PR: base.PR, UI: base.UI,
    VC: base.VC, VI: base.VI, VA: base.VA, SC: base.SC, SI: base.SI, SA: base.SA
  };
  const optOrdered = {};
  for (const k of _CVSS40_OPT_ORDER) {
    if (Object.hasOwn(optional, k)) optOrdered[k] = optional[k];
  }
  const baseParts = CVSS40_BASE_DEF.map(m => `${m.key}:${metrics[m.key]}`);
  const optParts = Object.keys(optOrdered).map(k => `${k}:${optOrdered[k]}`);
  return {
    valid: true,
    version: '4.0',
    vector: 'CVSS:4.0/' + [...baseParts, ...optParts].join('/'),
    metrics,
    optional: optOrdered
  };
}

/**
 * Linear-time FIRST.org CVSS v4.0 vector parser (ReDoS-free).
 * Requires mandatory CVSS:4.0/ prefix and all 11 base metrics; supports valid
 * Threat, Environmental, and Supplemental metrics. Returns null if invalid.
 */
export function parseVector40(vectorStr) {
  const res = inspectVector40(vectorStr);
  if (!res.valid) return null;
  return {
    version: res.version,
    vector: res.vector,
    metrics: res.metrics,
    optional: res.optional
  };
}

export function validateCvss40(vectorStr) {
  return inspectVector40(vectorStr).valid;
}

function _cvss40NormalizeInput(metricsOrVector) {
  if (typeof metricsOrVector === 'string') {
    const res = inspectVector40(metricsOrVector);
    if (!res.valid) throw new Error(res.error);
    return res;
  }
  if (!metricsOrVector || typeof metricsOrVector !== 'object' || Array.isArray(metricsOrVector)) {
    throw new Error('Invalid CVSS v4.0 metrics or vector string.');
  }
  const parts = [];
  for (const m of CVSS40_BASE_DEF) {
    const val = Object.hasOwn(metricsOrVector, m.key)
      ? metricsOrVector[m.key]
      : (Object.hasOwn(metricsOrVector, m.key.toLowerCase()) ? metricsOrVector[m.key.toLowerCase()] : undefined);
    if (typeof val !== 'string' || !val.trim()) {
      throw new Error(`Missing mandatory CVSS v4.0 base metric "${m.key}".`);
    }
    parts.push(`${m.key}:${val.trim()}`);
  }
  for (const k of _CVSS40_OPT_ORDER) {
    const val = Object.hasOwn(metricsOrVector, k)
      ? metricsOrVector[k]
      : (Object.hasOwn(metricsOrVector, k.toLowerCase()) ? metricsOrVector[k.toLowerCase()] : undefined);
    if (val !== undefined && val !== null && String(val).trim() !== '') {
      parts.push(`${k}:${String(val).trim()}`);
    }
  }
  const res = inspectVector40('CVSS:4.0/' + parts.join('/'));
  if (!res.valid) throw new Error(res.error);
  return res;
}

function _cvss40BuildSelected(metrics, optional) {
  const sel = Object.assign(Object.create(null), metrics);
  for (const k of _CVSS40_OPT_ORDER) {
    sel[k] = Object.hasOwn(optional, k) ? optional[k] : 'X';
  }
  return sel;
}

function _cvss40Eff(sel, metric) {
  const selected = sel[metric];
  if (metric === 'E' && selected === 'X') return 'A';
  if ((metric === 'CR' || metric === 'IR' || metric === 'AR') && selected === 'X') return 'H';
  const modKey = 'M' + metric;
  if (Object.hasOwn(sel, modKey) && sel[modKey] !== 'X') {
    return sel[modKey];
  }
  return selected;
}

/**
 * Compute official FIRST.org CVSS v4.0 6-digit MacroVector (`EQ1..EQ6`) from base + optional metrics.
 */
export function computeMacroVector40(metrics, optional = {}) {
  const sel = _cvss40BuildSelected(metrics, optional);
  const av = _cvss40Eff(sel, 'AV');
  const ac = _cvss40Eff(sel, 'AC');
  const at = _cvss40Eff(sel, 'AT');
  const pr = _cvss40Eff(sel, 'PR');
  const ui = _cvss40Eff(sel, 'UI');
  const vc = _cvss40Eff(sel, 'VC');
  const vi = _cvss40Eff(sel, 'VI');
  const va = _cvss40Eff(sel, 'VA');
  const sc = _cvss40Eff(sel, 'SC');
  const si = _cvss40Eff(sel, 'SI');
  const sa = _cvss40Eff(sel, 'SA');
  const cr = _cvss40Eff(sel, 'CR');
  const ir = _cvss40Eff(sel, 'IR');
  const ar = _cvss40Eff(sel, 'AR');
  const e = _cvss40Eff(sel, 'E');
  const msi = _cvss40Eff(sel, 'MSI');
  const msa = _cvss40Eff(sel, 'MSA');

  let eq1;
  if (av === 'N' && pr === 'N' && ui === 'N') eq1 = 0;
  else if ((av === 'N' || pr === 'N' || ui === 'N') && av !== 'P') eq1 = 1;
  else eq1 = 2;

  const eq2 = (ac === 'L' && at === 'N') ? 0 : 1;

  let eq3;
  if (vc === 'H' && vi === 'H') eq3 = 0;
  else if (vc === 'H' || vi === 'H' || va === 'H') eq3 = 1;
  else eq3 = 2;

  let eq4;
  if (msi === 'S' || msa === 'S') eq4 = 0;
  else if (sc === 'H' || si === 'H' || sa === 'H') eq4 = 1;
  else eq4 = 2;

  const eq5 = e === 'A' ? 0 : (e === 'P' ? 1 : 2);

  const eq6 = ((cr === 'H' && vc === 'H') || (ir === 'H' && vi === 'H') || (ar === 'H' && va === 'H')) ? 0 : 1;

  return {
    macroVector: `${eq1}${eq2}${eq3}${eq4}${eq5}${eq6}`,
    eq: { eq1, eq2, eq3, eq4, eq5, eq6 },
    effective: { AV: av, AC: ac, AT: at, PR: pr, UI: ui, VC: vc, VI: vi, VA: va, SC: sc, SI: si, SA: sa, CR: cr, IR: ir, AR: ar, E: e }
  };
}

function _cvss40RoundHalfUp(val) {
  const clamped = Math.min(10.0, Math.max(0.0, val));
  return Math.floor((clamped + 1e-6) * 10 + 0.5) / 10;
}

export function cvss40SeverityTier(scoreNum) {
  if (scoreNum >= 9.0) return { tier: 'CRITICAL', cssClass: 'd-sev-critical', vrt: 'P1 (Critical)', msrc: 'Critical', intigriti: scoreNum >= 9.8 ? 'Exceptional / Critical' : 'Critical' };
  if (scoreNum >= 7.0) return { tier: 'HIGH',     cssClass: 'd-sev-high',     vrt: 'P2 (High)',     msrc: 'Important', intigriti: 'High' };
  if (scoreNum >= 4.0) return { tier: 'MEDIUM',   cssClass: 'd-sev-medium',   vrt: 'P3 (Medium)',   msrc: 'Moderate',  intigriti: 'Medium' };
  if (scoreNum > 0.0)  return { tier: 'LOW',      cssClass: 'd-sev-low',      vrt: 'P4 (Low)',      msrc: 'Low',       intigriti: 'Low' };
  return { tier: 'NONE', cssClass: 'd-sev-none', vrt: 'P5 (Informational)', msrc: 'Low / Defense-in-Depth', intigriti: 'Informative' };
}

function _cvss40Nomenclature(optional) {
  const hasThreat = Object.hasOwn(optional, 'E') && optional.E !== 'X';
  let hasEnv = false;
  for (const k of Object.keys(optional)) {
    if (_CVSS40_ENV_KEYS.has(k) && optional[k] !== 'X') {
      hasEnv = true;
      break;
    }
  }
  if (hasThreat && hasEnv) return 'CVSS-BTE';
  if (hasThreat) return 'CVSS-BT';
  if (hasEnv) return 'CVSS-BE';
  return 'CVSS-B';
}

/**
 * Calculate official FIRST.org CVSS v4.0 numeric score (0.0-10.0), severity tier,
 * MacroVector (`EQ1..EQ6`), nomenclature (`CVSS-B/BT/BE/BTE`), and cross-platform ratings.
 */
export function calculateCVSS40(metricsOrVector) {
  const parsed = _cvss40NormalizeInput(metricsOrVector);
  const { macroVector, eq, effective } = computeMacroVector40(parsed.metrics, parsed.optional);
  const { eq1, eq2, eq3, eq4, eq5, eq6 } = eq;
  const nomenclature = _cvss40Nomenclature(parsed.optional);

  let scoreNum = 0.0;
  const noImpact = ['VC', 'VI', 'VA', 'SC', 'SI', 'SA'].every(k => effective[k] === 'N');

  if (!noImpact) {
    const value = CVSS40_MACROVECTOR_LOOKUP[macroVector];
    if (value === undefined) {
      throw new Error(`Unsupported CVSS v4.0 MacroVector "${macroVector}".`);
    }

    const scoreEq1Next = CVSS40_MACROVECTOR_LOOKUP[`${eq1 + 1}${eq2}${eq3}${eq4}${eq5}${eq6}`];
    const scoreEq2Next = CVSS40_MACROVECTOR_LOOKUP[`${eq1}${eq2 + 1}${eq3}${eq4}${eq5}${eq6}`];

    let scoreEq3Eq6Next;
    if (eq3 === 1 && eq6 === 1) {
      scoreEq3Eq6Next = CVSS40_MACROVECTOR_LOOKUP[`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6}`];
    } else if (eq3 === 0 && eq6 === 1) {
      scoreEq3Eq6Next = CVSS40_MACROVECTOR_LOOKUP[`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6}`];
    } else if (eq3 === 1 && eq6 === 0) {
      scoreEq3Eq6Next = CVSS40_MACROVECTOR_LOOKUP[`${eq1}${eq2}${eq3}${eq4}${eq5}${eq6 + 1}`];
    } else if (eq3 === 0 && eq6 === 0) {
      const left = CVSS40_MACROVECTOR_LOOKUP[`${eq1}${eq2}${eq3}${eq4}${eq5}${eq6 + 1}`];
      const right = CVSS40_MACROVECTOR_LOOKUP[`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6}`];
      scoreEq3Eq6Next = left > right ? left : right;
    } else {
      scoreEq3Eq6Next = CVSS40_MACROVECTOR_LOOKUP[`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6 + 1}`];
    }

    const scoreEq4Next = CVSS40_MACROVECTOR_LOOKUP[`${eq1}${eq2}${eq3}${eq4 + 1}${eq5}${eq6}`];
    const scoreEq5Next = CVSS40_MACROVECTOR_LOOKUP[`${eq1}${eq2}${eq3}${eq4}${eq5 + 1}${eq6}`];

    const eq1Maxes = _CVSS40_MAX_COMPOSED.eq1[eq1];
    const eq2Maxes = _CVSS40_MAX_COMPOSED.eq2[eq2];
    const eq3Eq6Maxes = _CVSS40_MAX_COMPOSED.eq3[eq3][eq6];
    const eq4Maxes = _CVSS40_MAX_COMPOSED.eq4[eq4];

    let dAV = 0, dPR = 0, dUI = 0, dAC = 0, dAT = 0;
    let dVC = 0, dVI = 0, dVA = 0, dSC = 0, dSI = 0, dSA = 0;
    let dCR = 0, dIR = 0, dAR = 0;

    let foundMax = false;
    for (const m1 of eq1Maxes) {
      dAV = _CVSS40_LEVELS.AV[effective.AV] - _CVSS40_LEVELS.AV[m1.AV];
      dPR = _CVSS40_LEVELS.PR[effective.PR] - _CVSS40_LEVELS.PR[m1.PR];
      dUI = _CVSS40_LEVELS.UI[effective.UI] - _CVSS40_LEVELS.UI[m1.UI];
      if (dAV < 0 || dPR < 0 || dUI < 0) continue;

      for (const m2 of eq2Maxes) {
        dAC = _CVSS40_LEVELS.AC[effective.AC] - _CVSS40_LEVELS.AC[m2.AC];
        dAT = _CVSS40_LEVELS.AT[effective.AT] - _CVSS40_LEVELS.AT[m2.AT];
        if (dAC < 0 || dAT < 0) continue;

        for (const m36 of eq3Eq6Maxes) {
          dVC = _CVSS40_LEVELS.VC[effective.VC] - _CVSS40_LEVELS.VC[m36.VC];
          dVI = _CVSS40_LEVELS.VI[effective.VI] - _CVSS40_LEVELS.VI[m36.VI];
          dVA = _CVSS40_LEVELS.VA[effective.VA] - _CVSS40_LEVELS.VA[m36.VA];
          dCR = _CVSS40_LEVELS.CR[effective.CR] - _CVSS40_LEVELS.CR[m36.CR];
          dIR = _CVSS40_LEVELS.IR[effective.IR] - _CVSS40_LEVELS.IR[m36.IR];
          dAR = _CVSS40_LEVELS.AR[effective.AR] - _CVSS40_LEVELS.AR[m36.AR];
          if (dVC < 0 || dVI < 0 || dVA < 0 || dCR < 0 || dIR < 0 || dAR < 0) continue;

          for (const m4 of eq4Maxes) {
            dSC = _CVSS40_LEVELS.SC[effective.SC] - _CVSS40_LEVELS.SC[m4.SC];
            dSI = _CVSS40_LEVELS.SI[effective.SI] - _CVSS40_LEVELS.SI[m4.SI];
            dSA = _CVSS40_LEVELS.SA[effective.SA] - _CVSS40_LEVELS.SA[m4.SA];
            if (dSC < 0 || dSI < 0 || dSA < 0) continue;
            foundMax = true;
            break;
          }
          if (foundMax) break;
        }
        if (foundMax) break;
      }
      if (foundMax) break;
    }

    const curEq1 = dAV + dPR + dUI;
    const curEq2 = dAC + dAT;
    const curEq3Eq6 = dVC + dVI + dVA + dCR + dIR + dAR;
    const curEq4 = dSC + dSI + dSA;

    const step = 0.1;
    const availEq1 = scoreEq1Next !== undefined ? (value - scoreEq1Next) : NaN;
    const availEq2 = scoreEq2Next !== undefined ? (value - scoreEq2Next) : NaN;
    const availEq3Eq6 = scoreEq3Eq6Next !== undefined ? (value - scoreEq3Eq6Next) : NaN;
    const availEq4 = scoreEq4Next !== undefined ? (value - scoreEq4Next) : NaN;
    const availEq5 = scoreEq5Next !== undefined ? (value - scoreEq5Next) : NaN;

    let nExisting = 0;
    let normSum = 0;

    if (!Number.isNaN(availEq1)) {
      nExisting++;
      normSum += availEq1 * (curEq1 / (_CVSS40_MAX_SEVERITY.eq1[eq1] * step));
    }
    if (!Number.isNaN(availEq2)) {
      nExisting++;
      normSum += availEq2 * (curEq2 / (_CVSS40_MAX_SEVERITY.eq2[eq2] * step));
    }
    if (!Number.isNaN(availEq3Eq6)) {
      nExisting++;
      normSum += availEq3Eq6 * (curEq3Eq6 / (_CVSS40_MAX_SEVERITY.eq3eq6[eq3][eq6] * step));
    }
    if (!Number.isNaN(availEq4)) {
      nExisting++;
      normSum += availEq4 * (curEq4 / (_CVSS40_MAX_SEVERITY.eq4[eq4] * step));
    }
    if (!Number.isNaN(availEq5)) {
      nExisting++;
      // EQ5 percentage is always 0 per FIRST.org CVSS v4.0 spec
    }

    const meanDistance = nExisting === 0 ? 0 : normSum / nExisting;
    scoreNum = _cvss40RoundHalfUp(value - meanDistance);
  }

  const sev = cvss40SeverityTier(scoreNum);
  return {
    valid: true,
    version: '4.0',
    nomenclature,
    vector: parsed.vector,
    metrics: parsed.metrics,
    optional: parsed.optional,
    score: scoreNum.toFixed(1),
    scoreNum,
    tier: sev.tier,
    cssClass: sev.cssClass,
    vrt: sev.vrt,
    msrc: sev.msrc,
    intigriti: sev.intigriti,
    macroVector,
    eq
  };
}
