/**
 * Linear-Time (ReDoS-Free) Secret-Redaction Scanner, Unified Credential Scrubber,
 * Severity-Hype Detector, and Program-Aware 16-Point Triage Gate.
 */

import { inspectVector40 } from './cvss40.mjs';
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

// Only a closed single-token placeholder (no whitespace/newlines) counts as redacted
const REDACTED_TOKEN_RE = /^<REDACTED(?:_[A-Z0-9_-]{1,40})?>$/i;
const REDACTED_GUARD = '(?!<REDACTED(?:_[A-Z0-9_-]{1,40})?>(?:$|[\\s;"\',&)}\\]\\\\]))';
const REDACTED_OR_TOKEN_14 = '(?:<REDACTED(?:_[A-Z0-9_-]{1,40})?>[A-Za-z0-9._~+/=-]+|[A-Za-z0-9._~+/=-]{14,})';
const REDACTED_OR_URL_16 = '(?:<REDACTED(?:_[A-Z0-9_-]{1,40})?>[A-Za-z0-9%._~+/=-]+|[A-Za-z0-9%._~+/=-]{16,})';
const REDACTED_OR_COOKIE_14 = '(?:<REDACTED(?:_[A-Z0-9_-]{1,40})?>[A-Za-z0-9%._~+/=-]+|[A-Za-z0-9%._~+/=-]{14,})';

const INLINE_SECRET_RULES = [
  {
    id: 'jwt',
    re: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*/g,
    placeholder: '<REDACTED_JWT>',
    msg: 'Possible unredacted JWT detected. Replace with <REDACTED_JWT>.'
  },
  {
    id: 'bearer',
    re: new RegExp(`(["']?(?:Proxy-)?Authorization["']?[ \\t]*:[ \\t]*["']?(?:Bearer|Basic|Token)[ \\t]+)${REDACTED_GUARD}${REDACTED_OR_TOKEN_14}`, 'gi'),
    placeholder: '$1<REDACTED_TOKEN>',
    msg: 'Possible live credential detected in Authorization header. Replace with <REDACTED_TOKEN>.'
  },
  {
    id: 'header_apikey',
    re: new RegExp(`(["']?(?:x-api-key|api-key|x-auth-token|x-amz-security-token|x-mcp-token|x-mcp-api-key|x-goog-api-key|x-openai-api-key|x-anthropic-api-key|x-session-token|x-csrf-token|x-xsrf-token|private-token|ocp-apim-subscription-key)["']?[ \\t]*:[ \\t]*["']?)${REDACTED_GUARD}${REDACTED_OR_TOKEN_14}`, 'gi'),
    placeholder: '$1<REDACTED_API_KEY>',
    msg: 'Possible live API key or MCP/auth token header detected. Replace with <REDACTED_API_KEY>.'
  },
  {
    id: 'api_key',
    re: /(?<![A-Za-z0-9_-])(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{18,}|(?:AKIA|ASIA)[0-9A-Z]{16}|sk-(?:ant-|proj-|svcacct-|admin-|live_)?[A-Za-z0-9_-]{20,}|(?:sk|rk)_live_[A-Za-z0-9]{18,}|whsec_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{14,}|AIza[0-9A-Za-z_-]{35}|hf_[A-Za-z0-9]{20,}|pplx-[A-Za-z0-9]{20,}|gsk_[A-Za-z0-9]{20,}|xai-[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{20,}|pypi-AgEI[A-Za-z0-9_-]{20,}|dop_v1_[a-f0-9]{32,}|dapi[a-f0-9]{32}|lin_api_[A-Za-z0-9]{20,}|dp\.pt\.[A-Za-z0-9]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|sbp_[a-f0-9]{24,}|hvs\.[A-Za-z0-9_-]{20,}|AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{40,})(?![A-Za-z0-9_-])/g,
    placeholder: '<REDACTED_API_KEY>',
    msg: 'Possible live API key, LLM/MCP token, or cloud credential detected. Redact before submitting.'
  },
  {
    id: 'connection_uri',
    re: new RegExp(`((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\\+srv)?|rediss?|amqps?)://[^:\\s/@"'<>]{1,64}:)${REDACTED_GUARD}(?:<REDACTED(?:_[A-Z0-9_-]{1,40})?>[^@\\s"'<>]+|[^@\\s"'<>]{8,})(?=@)`, 'gi'),
    placeholder: '$1<REDACTED_PASSWORD>',
    msg: 'Possible plaintext database or broker password embedded in connection URI. Replace with <REDACTED_PASSWORD>.'
  },
  {
    id: 'query_secret',
    re: new RegExp(`((?:^|[?&#])(?:access_token|id_token|refresh_token|api_key|apikey|client_secret|client_assertion|auth_token|session_token|mcp_token|token|sig)=)${REDACTED_GUARD}${REDACTED_OR_URL_16}`, 'gim'),
    placeholder: '$1<REDACTED_SECRET>',
    msg: 'Possible live token/secret or SAS signature in URL query/fragment/body parameter. Replace with <REDACTED_SECRET>.'
  }
];

const COOKIE_MARKER_RE = /(?:(?:Set-)?Cookie[ \t]*:|(?:^|[ \t])-b[ \t]+["']?)/i;
const COOKIE_PAIR_RE = new RegExp(
  `(\\b(?:session|sessionid|jsessionid|phpsessid|sid|auth|auth_token|access_token|refresh_token|token|jwt|connect\\.sid|csrf_token|xsrf-token|__Secure-[A-Za-z0-9_-]+|__Host-[A-Za-z0-9_-]+)=["']?)${REDACTED_GUARD}${REDACTED_OR_COOKIE_14}`,
  'gi'
);

const PEM_BEGIN_RE = /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----|PuTTY-User-Key-File-[23]:/g;
const PEM_END_RE = /-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/g;

const CARD_CANDIDATE_RE = /(?<![0-9A-Za-z_-])(?:4[0-9]{3}|5[1-5][0-9]{2}|3[47][0-9]{2}|6(?:011|5[0-9]{2}))(?:[ -]?[0-9]{4}){2,3}(?![0-9A-Za-z_-])/g;

function _luhnValid(digits) {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (dbl) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    dbl = !dbl;
  }
  return (sum % 10) === 0;
}

/**
 * Linear-time Luhn-verified payment card (PAN) scrubber (zero false positives on random IDs/hashes).
 */
function scrubPaymentCards(text) {
  let count = 0;
  CARD_CANDIDATE_RE.lastIndex = 0;
  const out = text.replace(CARD_CANDIDATE_RE, match => {
    const digits = match.replace(/[ -]/g, '');
    if (!_luhnValid(digits)) return match;
    count += 1;
    return '<REDACTED_CARD>';
  });
  return { text: out, count };
}

const HYPE_RULES = [
  { re: /\bcould potentially\b/i, msg: 'Avoid "could potentially" - state proven impact and objective risk cleanly.' },
  { re: /\b(catastrophic|devastating|apocalyptic|total pwnage|obviously critical)\b/i, msg: 'Hype adjective detected. Calm peer-to-peer engineering tone increases triager trust and payout.' },
  { re: /\balert[ \t]*\([ \t]*1[ \t]*\)/i, msg: 'Avoid stopping at alert(1) - demonstrate concrete security boundary impact (e.g., authenticated session or data access).' },
  { re: /(?:\b(?:please pay|deserves?[ \t]+\$)|(?<![A-Za-z0-9_])\$\d{3,}[ \t]+bounty\b)/i, msg: 'Avoid requesting a specific bounty dollar figure inside the technical report.' }
];

/**
 * Linear-time PEM / PGP private key block scrubber (handles both complete and truncated keys).
 */
function scrubPemKeys(text) {
  let out = '';
  let pos = 0;
  let count = 0;
  PEM_BEGIN_RE.lastIndex = 0;
  let m;
  while ((m = PEM_BEGIN_RE.exec(text)) !== null) {
    if (m.index < pos) continue;
    out += text.slice(pos, m.index);
    PEM_END_RE.lastIndex = m.index + m[0].length;
    const endMatch = PEM_END_RE.exec(text);
    const maxBlock = 32768;
    if (endMatch && (endMatch.index - m.index) <= maxBlock) {
      out += '<REDACTED_PRIVATE_KEY>';
      pos = endMatch.index + endMatch[0].length;
    } else {
      // Truncated private key block: scrub up to next blank line or end of text
      const blankIdx = text.indexOf('\n\n', m.index + m[0].length);
      pos = blankIdx !== -1 ? blankIdx : text.length;
      out += '<REDACTED_PRIVATE_KEY>';
    }
    count += 1;
    PEM_BEGIN_RE.lastIndex = pos;
  }
  if (count === 0) return { text, count: 0 };
  out += text.slice(pos);
  return { text: out, count };
}

/**
 * Linear-time cookie line scrubber (matches inline curl -H "Cookie: ...", curl -b "...", and raw headers).
 */
function scrubCookieLines(text) {
  let count = 0;
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!COOKIE_MARKER_RE.test(line)) continue;
    COOKIE_PAIR_RE.lastIndex = 0;
    const next = line.replace(COOKIE_PAIR_RE, (_m, prefix) => {
      count += 1;
      return prefix + '<REDACTED_COOKIE>';
    });
    lines[i] = next;
  }
  return { text: count > 0 ? lines.join('\n') : text, count };
}

/**
 * Deterministically scrub live-looking credentials from raw text/logs in O(n) linear time.
 * Strictly idempotent: redactSecrets(redactSecrets(x).text).replacements === 0.
 */
export function redactSecrets(text) {
  let out = String(text ?? '');
  let replacements = 0;

  const pem = scrubPemKeys(out);
  out = pem.text;
  replacements += pem.count;

  const ck = scrubCookieLines(out);
  out = ck.text;
  replacements += ck.count;

  const pc = scrubPaymentCards(out);
  out = pc.text;
  replacements += pc.count;

  for (const rule of INLINE_SECRET_RULES) {
    rule.re.lastIndex = 0;
    out = out.replace(rule.re, (...args) => {
      if (REDACTED_TOKEN_RE.test(args[0])) return args[0];
      replacements += 1;
      if (rule.placeholder.includes('$1')) {
        return rule.placeholder.replace('$1', () => args[1]);
      }
      return rule.placeholder;
    });
  }

  return { text: out, replacements };
}

const REPORT_TEXT_KEYS = [
  'reportId', 'program', 'asset', 'version', 'cwe', 'cve', 'reproRate', 'blastRadius',
  'title', 'tldr', 'boundary', 'provenImpact', 'businessImpact',
  'rootCause', 'rootCauseCode', 'prereqs',
  'remediationImmediate', 'remediationDiff', 'remediationArch', 'cvss4'
];

/**
 * Scrub secrets across ALL report string fields, CVSS notes, PoCs, captions, and timeline events.
 */
export function redactReport(report) {
  const clone = report && typeof report === 'object' && !Array.isArray(report)
    ? JSON.parse(JSON.stringify(report))
    : {};
  let total = 0;

  for (const k of REPORT_TEXT_KEYS) {
    if (typeof clone[k] === 'string') {
      const r = redactSecrets(clone[k]);
      clone[k] = r.text;
      total += r.replacements;
    }
  }
  if (clone.cvssNotes && typeof clone.cvssNotes === 'object' && !Array.isArray(clone.cvssNotes)) {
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
      if (typeof s !== 'string') return s;
      const r = redactSecrets(s);
      total += r.replacements;
      return r.text;
    });
  }
  if (Array.isArray(clone.pocs)) {
    clone.pocs = clone.pocs.map(p => {
      if (!p || typeof p !== 'object' || Array.isArray(p)) return p;
      const next = { ...p };
      if (typeof next.label === 'string') {
        const rl = redactSecrets(next.label);
        next.label = rl.text;
        total += rl.replacements;
      }
      if (typeof next.code === 'string') {
        const rc = redactSecrets(next.code);
        next.code = rc.text;
        total += rc.replacements;
      }
      return next;
    });
  }
  if (Array.isArray(clone.evidence)) {
    clone.evidence = clone.evidence.map(ev => {
      if (!ev || typeof ev !== 'object' || Array.isArray(ev)) return ev;
      if (typeof ev.caption !== 'string') return ev;
      const r = redactSecrets(ev.caption);
      total += r.replacements;
      return { ...ev, caption: r.text };
    });
  }
  if (Array.isArray(clone.timeline)) {
    clone.timeline = clone.timeline.map(row => {
      if (!row || typeof row !== 'object' || Array.isArray(row)) return row;
      const next = { ...row };
      if (typeof next.date === 'string') {
        const rd = redactSecrets(next.date);
        next.date = rd.text;
        total += rd.replacements;
      }
      if (typeof next.event === 'string') {
        const re = redactSecrets(next.event);
        next.event = re.text;
        total += re.replacements;
      }
      return next;
    });
  }
  return { report: clone, replacements: total };
}

/**
 * Run complete secret, tone, structural, and program-specific triage linter.
 * Never throws on malformed/null inputs. Uses the exact same detection engines as redactSecrets().
 */
export function lintReport(rawReport, programIdOverride = null) {
  const report = rawReport && typeof rawReport === 'object' && !Array.isArray(rawReport) ? rawReport : {};
  const findings = [];
  const prog = getProgram(programIdOverride || report.programId || 'hackerone');

  const chunks = [];
  for (const k of REPORT_TEXT_KEYS) {
    if (typeof report[k] === 'string') chunks.push(report[k]);
  }
  if (report.cvssNotes && typeof report.cvssNotes === 'object' && !Array.isArray(report.cvssNotes)) {
    for (const v of Object.values(report.cvssNotes)) {
      if (typeof v === 'string') chunks.push(v);
    }
  }
  if (Array.isArray(report.steps)) {
    for (const s of report.steps) if (typeof s === 'string') chunks.push(s);
  }
  if (Array.isArray(report.pocs)) {
    for (const p of report.pocs) {
      if (p && typeof p === 'object') {
        if (typeof p.label === 'string') chunks.push(p.label);
        if (typeof p.code === 'string') chunks.push(p.code);
      }
    }
  }
  if (Array.isArray(report.evidence)) {
    for (const ev of report.evidence) {
      if (ev && typeof ev === 'object' && typeof ev.caption === 'string') chunks.push(ev.caption);
    }
  }
  if (Array.isArray(report.timeline)) {
    for (const row of report.timeline) {
      if (row && typeof row === 'object') {
        if (typeof row.date === 'string') chunks.push(row.date);
        if (typeof row.event === 'string') chunks.push(row.event);
      }
    }
  }
  const blob = chunks.join('\n');

  // Detect secrets using the exact unified engines (100% guaranteed lint <-> redact parity)
  if (scrubPemKeys(blob).count > 0) {
    findings.push({ lvl: 'err', code: 'SECRET_PRIVATE_KEY', msg: '[SECRET LEAK RISK] Private key block detected. Never include real private keys in submissions.' });
  }
  if (scrubCookieLines(blob).count > 0) {
    findings.push({ lvl: 'err', code: 'SECRET_SESSION_COOKIE', msg: '[SECRET LEAK RISK] Possible live session Cookie value detected. Redact before submitting.' });
  }
  if (scrubPaymentCards(blob).count > 0) {
    findings.push({ lvl: 'err', code: 'SECRET_PAYMENT_CARD', msg: '[PII / SECRET LEAK RISK] Luhn-valid payment card number detected. Replace with <REDACTED_CARD>.' });
  }
  for (const rule of INLINE_SECRET_RULES) {
    rule.re.lastIndex = 0;
    if (rule.re.test(blob)) {
      findings.push({ lvl: 'err', code: 'SECRET_' + rule.id.toUpperCase(), msg: '[SECRET LEAK RISK] ' + rule.msg });
    }
  }

  for (const hr of HYPE_RULES) {
    if (hr.re.test(blob)) {
      findings.push({ lvl: 'warn', code: 'TONE_HYPE', msg: '[TONE / SEVERITY] ' + hr.msg });
    }
  }

  const titleStr = typeof report.title === 'string' ? report.title.trim() : '';
  const tldrStr = typeof report.tldr === 'string' ? report.tldr.trim() : '';
  const rcaStr = typeof report.rootCause === 'string' ? report.rootCause.trim() : '';

  if (titleStr.length < 28) {
    findings.push({ lvl: 'warn', code: 'TITLE_SHORT', msg: '[TITLE] Title is too short. Use: [Vuln Class] in [Component] Allows [Concrete Impact].' });
  }
  if (tldrStr.length < 40) {
    findings.push({ lvl: 'warn', code: 'TLDR_MISSING', msg: '[0x00 TL;DR] Add a concise 2-3 sentence executive summary at the top.' });
  }
  if (rcaStr.length < 30) {
    findings.push({ lvl: 'warn', code: 'RCA_MISSING', msg: '[0x03 RCA] Root Cause Analysis is the #1 differentiator for senior triage & top payouts.' });
  }
  if (!Array.isArray(report.steps) || report.steps.filter(s => typeof s === 'string' && s.trim()).length < 2) {
    findings.push({ lvl: 'warn', code: 'STEPS_FEW', msg: '[0x04 STEPS] Include at least 2 deterministic numbered reproduction steps.' });
  }
  if (!Array.isArray(report.pocs) || !report.pocs.some(p => p && typeof p.code === 'string' && p.code.trim().length > 10)) {
    findings.push({ lvl: 'warn', code: 'POC_MISSING', msg: '[0x05 POC] Attach at least one concrete HTTP request, cURL command, or minimal script PoC.' });
  }

  const scopeVal = report.cvss && typeof report.cvss === 'object'
    ? String(report.cvss.S ?? report.cvss.s ?? '').trim().toUpperCase()
    : '';
  const scopeNote = report.cvssNotes && typeof report.cvssNotes === 'object' && !Array.isArray(report.cvssNotes)
    ? String(report.cvssNotes.S ?? '').trim()
    : '';
  if (scopeVal === 'C' && !scopeNote) {
    findings.push({ lvl: 'warn', code: 'CVSS_SCOPE_NOTE', msg: '[CVSS S:C] Scope is Changed - add a factual justification naming both security authorities.' });
  }

  if (typeof report.cvss4 === 'string' && report.cvss4.trim() !== '') {
    const v4Check = inspectVector40(report.cvss4);
    if (!v4Check.valid) {
      findings.push({ lvl: 'warn', code: 'CVSS4_INVALID', msg: '[CVSS v4.0] ' + v4Check.error });
    }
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
