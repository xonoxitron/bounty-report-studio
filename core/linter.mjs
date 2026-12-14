/**
 * Live Secret-Redaction Scanner, Deterministic Credential Scrubber,
 * Severity-Hype Detector, and Program-Aware 16-Point Triage Gate.
 */

import { getProgram } from './programs.mjs';

export const GATE_ITEMS = [
  'Target asset, domain, or commit confirmed strictly IN-SCOPE and bounty-eligible.',
  'Title follows [Vuln Class] in [Component] Allows [Concrete Proven Impact].',
  'Executive TL;DR communicates bug, location, and proven blast radius in <= 3 sentences.',
  'Explicit security/trust boundary crossed is named clearly (no generic filler).',
  'Reproducibility verified cold from scratch (and >= 5-10 runs for AI / timing issues).',
  'Prerequisites specify exact user roles, test accounts, and build/version identifiers.',
  'Steps to Reproduce are atomic, numbered, and require zero guesswork by triager.',
  'Copy-pasteable PoC artifact included (sanitized HTTP, cURL, script, or fork harness).',
  'Root Cause Analysis explains WHY the code/protocol/circuit fails, not just the symptom.',
  'Proven Impact (canary data) is separated cleanly from Business Risk (blast radius).',
  'Removed all speculative hype words ("could potentially", "catastrophic", "devastating").',
  'Every CVSS v3.1 metric (especially Scope S:C/U and PR) has a 1-line factual rationale.',
  'All live tokens, cookies, API keys, and third-party PII are redacted in text & images.',
  'Concrete patch diff + architectural defense-in-depth / regression test provided.',
  'Visual exhibits numbered (FIG-01..N) with clear captions and redaction applied.',
  'Tone reviewed: objective, concise, peer-to-peer engineering voice (no bounty demands).'
];

const SECRET_RULES = [
  {
    id: 'jwt',
    re: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}/g,
    placeholder: '<REDACTED_JWT>',
    msg: 'Possible unredacted JWT detected. Replace with <REDACTED_JWT>.'
  },
  {
    id: 'bearer',
    re: /(Authorization:\s*(?:Bearer|Basic|Token)\s+)(?!<REDACTED)[A-Za-z0-9._~+/=-]{14,}/gi,
    placeholder: '$1<REDACTED_TOKEN>',
    msg: 'Possible live credential detected in Authorization header. Replace with <REDACTED_TOKEN>.'
  },
  {
    id: 'header_apikey',
    re: /((?:x-api-key|api-key|x-auth-token):\s*)(?!<REDACTED)[A-Za-z0-9._~+/=-]{14,}/gi,
    placeholder: '$1<REDACTED_API_KEY>',
    msg: 'Possible live API key header detected. Replace with <REDACTED_API_KEY>.'
  },
  {
    id: 'api_key',
    re: /\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{18,}|AKIA[0-9A-Z]{16}|sk-(?:ant-|proj-|live_)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{18,}|xox[baprs]-[A-Za-z0-9-]{14,}|AIza[0-9A-Za-z_-]{35})\b/g,
    placeholder: '<REDACTED_API_KEY>',
    msg: 'Possible live API key or cloud credential detected. Redact before submitting.'
  },
  {
    id: 'session_cookie',
    re: /((?:Set-)?Cookie:\s*[^\n]*?\b(?:session|sessionid|sid|auth|token|jwt|connect\.sid)=)(?!<REDACTED)[A-Za-z0-9%._-]{16,}/gi,
    placeholder: '$1<REDACTED_COOKIE>',
    msg: 'Possible live session Cookie value detected. Redact before submitting.'
  },
  {
    id: 'query_secret',
    re: /([?&](?:access_token|id_token|api_key|apikey|client_secret|auth_token|token)=)(?!<REDACTED)[A-Za-z0-9%._~+/=-]{16,}/gi,
    placeholder: '$1<REDACTED_SECRET>',
    msg: 'Possible live token/secret in URL query parameter. Replace with <REDACTED_SECRET>.'
  },
  {
    id: 'private_key',
    re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/g,
    placeholder: '<REDACTED_PRIVATE_KEY>',
    msg: 'Private key block detected. Never include real private keys in submissions.'
  }
];

const COOKIE_LINE_RE = /^([ \t]*(?:Set-)?Cookie:[^\n]*)$/gim;
const COOKIE_PAIR_RE = /(\b(?:session|sessionid|sid|auth|auth_token|token|jwt|connect\.sid|csrf_token|xsrf-token)=)(?!<REDACTED)[A-Za-z0-9%._~+/=-]{14,}/gi;

const HYPE_RULES = [
  { re: /\bcould potentially\b/i, msg: 'Avoid "could potentially" - state proven impact and objective risk cleanly.' },
  { re: /\b(catastrophic|devastating|apocalyptic|total pwnage|obviously critical)\b/i, msg: 'Hype adjective detected. Calm peer-to-peer engineering tone increases triager trust and payout.' },
  { re: /\balert\s*\(\s*1\s*\)/i, msg: 'Avoid stopping at alert(1) - demonstrate concrete security boundary impact (e.g., authenticated session or data access).' },
  { re: /\b(please pay|deserves?\s+\$|\$\d{3,}\s+bounty)\b/i, msg: 'Avoid requesting a specific bounty dollar figure inside the technical report.' }
];

/**
 * Deterministically scrub live-looking credentials from raw text/logs.
 * Handles multiple sensitive cookies on a single Cookie/Set-Cookie line and is strictly idempotent.
 */
export function redactSecrets(text) {
  let out = String(text ?? '');
  let replacements = 0;

  // Scrub ALL sensitive cookie pairs on every Cookie / Set-Cookie line
  out = out.replace(COOKIE_LINE_RE, line =>
    line.replace(COOKIE_PAIR_RE, (_m, prefix) => {
      replacements += 1;
      return prefix + '<REDACTED_COOKIE>';
    })
  );

  for (const rule of SECRET_RULES) {
    if (rule.id === 'session_cookie') continue;
    rule.re.lastIndex = 0;
    out = out.replace(rule.re, (...args) => {
      replacements += 1;
      if (rule.placeholder.includes('$1')) {
        return rule.placeholder.replace('$1', () => args[1]);
      }
      return rule.placeholder;
    });
  }
  return { text: out, replacements };
}

/**
 * Scrub secrets across all text fields, CVSS notes, captions, and PoC blocks of a report object.
 */
export function redactReport(report) {
  const clone = JSON.parse(JSON.stringify(report || {}));
  let total = 0;
  const textKeys = [
    'asset', 'title', 'tldr', 'boundary', 'provenImpact', 'businessImpact',
    'rootCause', 'rootCauseCode', 'prereqs',
    'remediationImmediate', 'remediationDiff', 'remediationArch'
  ];
  for (const k of textKeys) {
    if (typeof clone[k] === 'string') {
      const r = redactSecrets(clone[k]);
      clone[k] = r.text;
      total += r.replacements;
    }
  }
  if (clone.cvssNotes && typeof clone.cvssNotes === 'object') {
    for (const k of Object.keys(clone.cvssNotes)) {
      if (typeof clone.cvssNotes[k] === 'string') {
        const r = redactSecrets(clone.cvssNotes[k]);
        clone.cvssNotes[k] = r.text;
        total += r.replacements;
      }
    }
  }
  if (Array.isArray(clone.steps)) {
    clone.steps = clone.steps.map(s => {
      const r = redactSecrets(s ?? '');
      total += r.replacements;
      return r.text;
    });
  }
  if (Array.isArray(clone.pocs)) {
    clone.pocs = clone.pocs.map(p => {
      if (!p || typeof p !== 'object') return p;
      const r = redactSecrets(p.code || '');
      total += r.replacements;
      return { ...p, code: r.text };
    });
  }
  if (Array.isArray(clone.evidence)) {
    clone.evidence = clone.evidence.map(ev => {
      if (!ev || typeof ev !== 'object') return ev;
      const r = redactSecrets(ev.caption || '');
      total += r.replacements;
      return { ...ev, caption: r.text };
    });
  }
  if (Array.isArray(clone.timeline)) {
    clone.timeline = clone.timeline.map(row => {
      if (!row || typeof row !== 'object') return row;
      const r = redactSecrets(row.event || '');
      total += r.replacements;
      return { ...row, event: r.text };
    });
  }
  return { report: clone, replacements: total };
}

/**
 * Run complete secret, tone, structural, and program-specific triage linter.
 */
export function lintReport(report, programIdOverride = null) {
  const findings = [];
  const prog = getProgram(programIdOverride || report.programId || 'hackerone');

  const blob = [
    report.asset, report.title, report.tldr, report.boundary, report.provenImpact, report.businessImpact,
    report.rootCause, report.rootCauseCode, report.prereqs,
    ...Object.values(report.cvssNotes && typeof report.cvssNotes === 'object' ? report.cvssNotes : {}),
    ...(report.steps || []),
    ...(report.pocs || []).map(p => p?.code || ''),
    ...(report.evidence || []).map(ev => ev?.caption || ''),
    ...(report.timeline || []).map(row => row?.event || ''),
    report.remediationImmediate, report.remediationDiff, report.remediationArch
  ].join('\n');

  const cleanForSecret = blob.replace(/<REDACTED[^>]*>/gi, '');
  for (const rule of SECRET_RULES) {
    rule.re.lastIndex = 0;
    if (rule.re.test(cleanForSecret)) {
      findings.push({ lvl: 'err', code: 'SECRET_' + rule.id.toUpperCase(), msg: '[SECRET LEAK RISK] ' + rule.msg });
    }
  }

  for (const hr of HYPE_RULES) {
    if (hr.re.test(blob)) {
      findings.push({ lvl: 'warn', code: 'TONE_HYPE', msg: '[TONE / SEVERITY] ' + hr.msg });
    }
  }

  if (!report.title || report.title.trim().length < 28) {
    findings.push({ lvl: 'warn', code: 'TITLE_SHORT', msg: '[TITLE] Title is too short. Use: [Vuln Class] in [Component] Allows [Concrete Impact].' });
  }
  if (!report.tldr || report.tldr.trim().length < 40) {
    findings.push({ lvl: 'warn', code: 'TLDR_MISSING', msg: '[0x00 TL;DR] Add a concise 2-3 sentence executive summary at the top.' });
  }
  if (!report.rootCause || report.rootCause.trim().length < 30) {
    findings.push({ lvl: 'warn', code: 'RCA_MISSING', msg: '[0x03 RCA] Root Cause Analysis is the #1 differentiator for senior triage & top payouts.' });
  }
  if (!Array.isArray(report.steps) || report.steps.filter(s => String(s || '').trim()).length < 2) {
    findings.push({ lvl: 'warn', code: 'STEPS_FEW', msg: '[0x04 STEPS] Include at least 2 deterministic numbered reproduction steps.' });
  }
  if (!Array.isArray(report.pocs) || !report.pocs.some(p => String(p?.code || '').trim().length > 10)) {
    findings.push({ lvl: 'warn', code: 'POC_MISSING', msg: '[0x05 POC] Attach at least one concrete HTTP request, cURL command, or minimal script PoC.' });
  }
  if (report.cvss?.S === 'C' && !String(report.cvssNotes?.S || '').trim()) {
    findings.push({ lvl: 'warn', code: 'CVSS_SCOPE_NOTE', msg: '[CVSS S:C] Scope is Changed - add a factual justification naming both security authorities.' });
  }

  // Program-specific rules
  if (typeof prog.extraLint === 'function') {
    for (const msg of prog.extraLint(report)) {
      findings.push({ lvl: 'warn', code: 'PROGRAM_RULE', msg });
    }
  }

  const errCount = findings.filter(f => f.lvl === 'err').length;
  const warnCount = findings.filter(f => f.lvl === 'warn').length;
  const checks = Array.isArray(report.gateChecks) ? report.gateChecks : [];
  const checkedCount = checks.length ? checks.filter(Boolean).length : Math.max(0, GATE_ITEMS.length - warnCount - errCount * 2);
  const gatePct = Math.round((Math.min(checkedCount, GATE_ITEMS.length) / GATE_ITEMS.length) * 100);
  const penalty = errCount * 28 + warnCount * 8;
  const readiness = Math.max(0, Math.min(100, Math.round((gatePct * 0.45) + Math.max(0, 55 - penalty))));

  return {
    program: prog.id,
    programName: prog.name,
    passed: errCount === 0,
    strictPassed: errCount === 0 && warnCount === 0,
    errCount,
    warnCount,
    checkedCount: Math.min(checkedCount, GATE_ITEMS.length),
    totalGateItems: GATE_ITEMS.length,
    readiness,
    findings
  };
}
