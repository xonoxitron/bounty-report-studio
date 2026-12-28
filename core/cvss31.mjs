/**
 * Official FIRST.org CVSS v3.1 Base Score Calculator, Appendix A Roundup,
 * Linear-Time Vector Parser, and Cross-Platform Severity Mapper.
 * Zero external dependencies. Safe for Browser, Node CLI, and MCP Server.
 */

export const CVSS31_DEF = [
  { key: 'AV', name: 'Attack Vector',       opts: [['N', 'Network'], ['A', 'Adjacent'], ['L', 'Local'], ['P', 'Physical']] },
  { key: 'AC', name: 'Attack Complexity',   opts: [['L', 'Low'], ['H', 'High']] },
  { key: 'PR', name: 'Privileges Required', opts: [['N', 'None'], ['L', 'Low'], ['H', 'High']] },
  { key: 'UI', name: 'User Interaction',    opts: [['N', 'None'], ['R', 'Required']] },
  { key: 'S',  name: 'Scope',               opts: [['U', 'Unchanged'], ['C', 'Changed']] },
  { key: 'C',  name: 'Confidentiality',     opts: [['N', 'None'], ['L', 'Low'], ['H', 'High']] },
  { key: 'I',  name: 'Integrity',           opts: [['N', 'None'], ['L', 'Low'], ['H', 'High']] },
  { key: 'A',  name: 'Availability',        opts: [['N', 'None'], ['L', 'Low'], ['H', 'High']] }
];

const VALID_MAP = Object.assign(
  Object.create(null),
  Object.fromEntries(CVSS31_DEF.map(m => [m.key, new Set(m.opts.map(o => o[0]))]))
);

const OPTIONAL_METRICS = Object.assign(Object.create(null), {
  E:   new Set(['X', 'U', 'P', 'F', 'H']),
  RL:  new Set(['X', 'O', 'T', 'W', 'U']),
  RC:  new Set(['X', 'U', 'R', 'C']),
  CR:  new Set(['X', 'L', 'M', 'H']),
  IR:  new Set(['X', 'L', 'M', 'H']),
  AR:  new Set(['X', 'L', 'M', 'H']),
  MAV: new Set(['X', 'N', 'A', 'L', 'P']),
  MAC: new Set(['X', 'L', 'H']),
  MPR: new Set(['X', 'N', 'L', 'H']),
  MUI: new Set(['X', 'N', 'R']),
  MS:  new Set(['X', 'U', 'C']),
  MC:  new Set(['X', 'N', 'L', 'H']),
  MI:  new Set(['X', 'N', 'L', 'H']),
  MA:  new Set(['X', 'N', 'L', 'H'])
});

export const CVSS40_BASE_DEF = [
  { key: 'AV', name: 'Attack Vector',                 opts: [['N', 'Network'], ['A', 'Adjacent'], ['L', 'Local'], ['P', 'Physical']] },
  { key: 'AC', name: 'Attack Complexity',             opts: [['L', 'Low'], ['H', 'High']] },
  { key: 'AT', name: 'Attack Requirements',           opts: [['N', 'None'], ['P', 'Present']] },
  { key: 'PR', name: 'Privileges Required',           opts: [['N', 'None'], ['L', 'Low'], ['H', 'High']] },
  { key: 'UI', name: 'User Interaction',              opts: [['N', 'None'], ['P', 'Passive'], ['A', 'Active']] },
  { key: 'VC', name: 'Vulnerable System Conf.',       opts: [['H', 'High'], ['L', 'Low'], ['N', 'None']] },
  { key: 'VI', name: 'Vulnerable System Integrity',   opts: [['H', 'High'], ['L', 'Low'], ['N', 'None']] },
  { key: 'VA', name: 'Vulnerable System Avail.',      opts: [['H', 'High'], ['L', 'Low'], ['N', 'None']] },
  { key: 'SC', name: 'Subsequent System Conf.',       opts: [['H', 'High'], ['L', 'Low'], ['N', 'None']] },
  { key: 'SI', name: 'Subsequent System Integrity',   opts: [['H', 'High'], ['L', 'Low'], ['N', 'None']] },
  { key: 'SA', name: 'Subsequent System Avail.',      opts: [['H', 'High'], ['L', 'Low'], ['N', 'None']] }
];

const CVSS40_VALID_MAP = Object.assign(
  Object.create(null),
  Object.fromEntries(CVSS40_BASE_DEF.map(m => [m.key, new Set(m.opts.map(o => o[0]))]))
);

const CVSS40_OPTIONAL_METRICS = Object.assign(Object.create(null), {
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

const CVSS40_URGENCY_CANON = Object.assign(Object.create(null), {
  X: 'X', CLEAR: 'Clear', GREEN: 'Green', AMBER: 'Amber', RED: 'Red'
});

/**
 * Linear-time FIRST.org CVSS v4.0 vector parser (ReDoS-free).
 * Requires mandatory CVSS:4.0/ prefix and all 11 base metrics; supports valid
 * Threat, Environmental, and Supplemental metrics. Returns null if invalid.
 */
export function parseVector40(vectorStr) {
  if (typeof vectorStr !== 'string' || vectorStr.length > 512 || vectorStr.includes('\0')) return null;
  const trimmed = vectorStr.trim();
  if (!/^CVSS:4\.0\//i.test(trimmed)) return null;

  let clean = trimmed.slice(9);
  if (clean.endsWith('/')) clean = clean.slice(0, -1);
  if (!clean) return null;

  const parts = clean.split('/');
  const base = Object.create(null);
  const optional = Object.create(null);

  for (const part of parts) {
    if (!part) return null;
    const colon = part.indexOf(':');
    if (colon <= 0 || colon !== part.lastIndexOf(':')) return null;
    const K = part.slice(0, colon).toUpperCase();
    const V = part.slice(colon + 1).toUpperCase();
    if (Object.hasOwn(CVSS40_VALID_MAP, K)) {
      if (!CVSS40_VALID_MAP[K].has(V) || Object.hasOwn(base, K)) return null;
      base[K] = V;
    } else if (Object.hasOwn(CVSS40_OPTIONAL_METRICS, K)) {
      if (!CVSS40_OPTIONAL_METRICS[K].has(V) || Object.hasOwn(optional, K)) return null;
      optional[K] = K === 'U' ? CVSS40_URGENCY_CANON[V] : V;
    } else {
      return null;
    }
  }

  for (const m of CVSS40_BASE_DEF) {
    if (!Object.hasOwn(base, m.key)) return null;
  }

  const metrics = {
    AV: base.AV, AC: base.AC, AT: base.AT, PR: base.PR, UI: base.UI,
    VC: base.VC, VI: base.VI, VA: base.VA, SC: base.SC, SI: base.SI, SA: base.SA
  };
  const optKeys = Object.keys(optional);
  const baseParts = CVSS40_BASE_DEF.map(m => `${m.key}:${metrics[m.key]}`);
  const optParts = optKeys.map(k => `${k}:${optional[k]}`);
  return {
    version: '4.0',
    vector: 'CVSS:4.0/' + [...baseParts, ...optParts].join('/'),
    metrics,
    optional: Object.assign({}, optional)
  };
}

export function validateCvss40(vectorStr) {
  return parseVector40(vectorStr) !== null;
}

/**
 * FIRST.org CVSS v3.1 Appendix A integer-based Roundup to avoid IEEE-754 drift.
 */
export function roundup31(input) {
  const intInput = Math.round(input * 100000);
  if ((intInput % 10000) === 0) return intInput / 100000.0;
  return (Math.floor(intInput / 10000) + 1) / 10.0;
}

/**
 * Linear-time CVSS v3.1 vector parser (ReDoS-free).
 * Rejects non-3.1 prefixes, empty // segments, unknown metric keys, and duplicates.
 * Returns null if invalid.
 */
export function parseVector31(vectorStr) {
  if (typeof vectorStr !== 'string' || vectorStr.length > 512 || vectorStr.includes('\0')) return null;
  const trimmed = vectorStr.trim();
  if (!trimmed) return null;
  if (/^CVSS:/i.test(trimmed) && !/^CVSS:3\.1\//i.test(trimmed)) return null;

  let clean = trimmed.replace(/^CVSS:3\.1\//i, '');
  if (clean.endsWith('/')) clean = clean.slice(0, -1);
  if (!clean) return null;

  const parts = clean.split('/');
  const out = Object.create(null);
  const seenOpt = new Set();

  for (const part of parts) {
    if (!part) return null; // Reject empty // segments
    const colon = part.indexOf(':');
    if (colon <= 0 || colon !== part.lastIndexOf(':')) return null;
    const K = part.slice(0, colon).toUpperCase();
    const V = part.slice(colon + 1).toUpperCase();
    if (Object.hasOwn(VALID_MAP, K)) {
      if (!VALID_MAP[K].has(V) || Object.hasOwn(out, K)) return null;
      out[K] = V;
    } else if (Object.hasOwn(OPTIONAL_METRICS, K)) {
      if (!OPTIONAL_METRICS[K].has(V) || seenOpt.has(K)) return null;
      seenOpt.add(K);
    } else {
      return null;
    }
  }

  for (const m of CVSS31_DEF) {
    if (!Object.hasOwn(out, m.key)) return null;
  }
  return {
    AV: out.AV, AC: out.AC, PR: out.PR, UI: out.UI,
    S: out.S, C: out.C, I: out.I, A: out.A
  };
}

/**
 * Calculate CVSS v3.1 base score, exploitability, impact, vector, and cross-program ratings.
 */
export function calculateCVSS31(metricsOrVector) {
  const raw = typeof metricsOrVector === 'string'
    ? parseVector31(metricsOrVector)
    : metricsOrVector;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Invalid CVSS v3.1 metrics or vector string');
  }

  const c = {};
  for (const m of CVSS31_DEF) {
    const val = Object.hasOwn(raw, m.key)
      ? raw[m.key]
      : (Object.hasOwn(raw, m.key.toLowerCase()) ? raw[m.key.toLowerCase()] : undefined);
    c[m.key] = typeof val === 'string' ? val.trim().toUpperCase() : undefined;
  }

  if (c.S !== 'U' && c.S !== 'C') {
    throw new Error('Missing or out-of-range CVSS v3.1 Scope (S) metric value');
  }

  const avW = { N: 0.85, A: 0.62, L: 0.55, P: 0.20 }[c.AV];
  const acW = { L: 0.77, H: 0.44 }[c.AC];
  const prTable = c.S === 'C'
    ? { N: 0.85, L: 0.68, H: 0.50 }
    : { N: 0.85, L: 0.62, H: 0.27 };
  const prW = prTable[c.PR];
  const uiW = { N: 0.85, R: 0.62 }[c.UI];
  const ciaW = { N: 0.0, L: 0.22, H: 0.56 };

  if (avW === undefined || acW === undefined || prW === undefined || uiW === undefined) {
    throw new Error('Missing or out-of-range CVSS v3.1 base metric value');
  }

  const cVal = ciaW[c.C];
  const iVal = ciaW[c.I];
  const aVal = ciaW[c.A];
  if (cVal === undefined || iVal === undefined || aVal === undefined) {
    throw new Error('Missing or out-of-range CVSS v3.1 CIA metric value');
  }

  const iss = 1 - ((1 - cVal) * (1 - iVal) * (1 - aVal));
  const impact = c.S === 'U'
    ? 6.42 * iss
    : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  const exploitability = 8.22 * avW * acW * prW * uiW;

  let score = 0.0;
  if (impact > 0) {
    const rawScore = c.S === 'U'
      ? Math.min(impact + exploitability, 10)
      : Math.min(1.08 * (impact + exploitability), 10);
    score = roundup31(rawScore);
  }

  let tier = 'NONE';
  let cssClass = 'd-sev-none';
  let vrt = 'P5 (Informational)';
  let msrc = 'Low / Defense-in-Depth';
  let intigriti = 'Informative';

  if (score >= 9.0) {
    tier = 'CRITICAL';
    cssClass = 'd-sev-critical';
    vrt = 'P1 (Critical)';
    msrc = 'Critical';
    intigriti = score >= 9.8 ? 'Exceptional / Critical' : 'Critical';
  } else if (score >= 7.0) {
    tier = 'HIGH';
    cssClass = 'd-sev-high';
    vrt = 'P2 (High)';
    msrc = 'Important';
    intigriti = 'High';
  } else if (score >= 4.0) {
    tier = 'MEDIUM';
    cssClass = 'd-sev-medium';
    vrt = 'P3 (Medium)';
    msrc = 'Moderate';
    intigriti = 'Medium';
  } else if (score > 0.0) {
    tier = 'LOW';
    cssClass = 'd-sev-low';
    vrt = 'P4 (Low)';
    msrc = 'Low';
    intigriti = 'Low';
  }

  const vector = `CVSS:3.1/AV:${c.AV}/AC:${c.AC}/PR:${c.PR}/UI:${c.UI}/S:${c.S}/C:${c.C}/I:${c.I}/A:${c.A}`;
  return {
    metrics: { AV: c.AV, AC: c.AC, PR: c.PR, UI: c.UI, S: c.S, C: c.C, I: c.I, A: c.A },
    score: score.toFixed(1),
    scoreNum: score,
    tier,
    cssClass,
    vrt,
    msrc,
    intigriti,
    vector,
    impact: Math.max(0, impact).toFixed(2),
    exploitability: exploitability.toFixed(2)
  };
}
