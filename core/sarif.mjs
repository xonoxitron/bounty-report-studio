/**
 * Native Zero-Dependency OASIS SARIF 2.1.0 Bi-Directional Interoperability Engine
 * & Native Boresight Draft (`xonoxitron.bounty-report-studio.draft.v1`) Importer.
 *
 * - SARIF Importer: Converts OASIS SARIF 2.1.0 payloads from BORESIGHT, METAMORPH,
 *   IRONFORGE, SHEARWALL, Semgrep, CodeQL, Trivy, or Nuclei into schema-validated,
 *   auto-redacted, CVSS-scored Bounty Report Studio disclosure drafts (preserving CWE,
 *   CVE, CISA KEV / kevPriority, EPSS, exact FIRST.org CVSS v3.1 & v4.0 MacroVector
 *   scores, SHEARWALL remediation markdown/regulations/logicalLocations/review kind,
 *   BORESIGHT H1 precedents & median bounty, taint codeFlows, and suggested fixes).
 * - Boresight Draft Importer: Natively ingests `xonoxitron.bounty-report-studio.draft.v1`
 *   payloads emitted by `boresight export bounty-report-studio` with zero friction.
 * - SARIF Exporter: Compiles validated Bounty Report Studio finding(s) into deterministic
 *   OASIS SARIF 2.1.0 JSON for downstream security scanners and GitHub Code Scanning.
 */

import { calculateCVSS31, parseVector31 } from './cvss31.mjs';
import { calculateCVSS40, parseVector40 } from './cvss40.mjs';
import { PROGRAMS, getProgram } from './programs.mjs';
import { DEFAULT_PROFILE, VECTORS, VERSION } from './presets.mjs';
import { lintReport, redactReport } from './linter.mjs';
import { normalizeProfile, normalizeReport, sanitizeCodeLang, validateReport } from './validate.mjs';
import { sha256Hex } from './manifest.mjs';

export const SARIF_SCHEMA_URI = 'https://json.schemastore.org/sarif-2.1.0.json';
export const SARIF_VERSION = '2.1.0';
export const BORESIGHT_DRAFT_SCHEMA = 'xonoxitron.bounty-report-studio.draft.v1';
export const MAX_SARIF_BYTES = 16 * 1024 * 1024;
export const MAX_SARIF_RESULTS = 500;

function _sIsObj(v) {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}

function _sStr(v) {
  return typeof v === 'string' ? v.replace(/\0/g, '').trim() : '';
}

function _sMsg(m) {
  if (typeof m === 'string') return _sStr(m);
  if (_sIsObj(m)) return _sStr(m.text) || _sStr(m.markdown);
  return '';
}

function _sMsgPreferMarkdown(m) {
  if (typeof m === 'string') return _sStr(m);
  if (_sIsObj(m)) return _sStr(m.markdown) || _sStr(m.text);
  return '';
}

function _sExtractCwes(sources) {
  const seen = new Set();
  const re = /\bCWE-?(\d{1,5})\b/gi;
  for (const raw of sources) {
    if (typeof raw !== 'string') continue;
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(raw)) !== null) {
      seen.add(`CWE-${Number(m[1])}`);
    }
  }
  return Array.from(seen);
}

function _sExtractCves(sources) {
  const seen = new Set();
  const re = /\bCVE-\d{4}-\d{4,7}\b/gi;
  for (const raw of sources) {
    if (typeof raw !== 'string') continue;
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(raw)) !== null) {
      seen.add(m[0].toUpperCase());
    }
  }
  return Array.from(seen);
}

function _sMaxCia(a, b) {
  const rank = { N: 0, L: 1, H: 2 };
  return (rank[a] || 0) >= (rank[b] || 0) ? (a || 'N') : (b || 'N');
}

function _sCvss31FromScoreOrLevel(scoreNum, level, severityStr = '') {
  if (Number.isFinite(scoreNum) && scoreNum > 0) {
    if (scoreNum >= 9.0) return { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H' };
    if (scoreNum >= 7.0) return { AV: 'N', AC: 'L', PR: 'L', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'N' };
    if (scoreNum >= 4.0) return { AV: 'N', AC: 'L', PR: 'L', UI: 'N', S: 'U', C: 'L', I: 'L', A: 'N' };
    return { AV: 'L', AC: 'H', PR: 'L', UI: 'R', S: 'U', C: 'L', I: 'N', A: 'N' };
  }
  const sv = String(severityStr || '').trim().toLowerCase();
  if (sv === 'critical') return { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H' };
  if (sv === 'high') return { AV: 'N', AC: 'L', PR: 'L', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'N' };
  if (sv === 'medium' || sv === 'moderate') return { AV: 'N', AC: 'L', PR: 'L', UI: 'N', S: 'U', C: 'L', I: 'L', A: 'N' };
  if (sv === 'low' || sv === 'info' || sv === 'informational' || sv === 'none') {
    return { AV: 'L', AC: 'H', PR: 'L', UI: 'R', S: 'U', C: 'L', I: 'N', A: 'N' };
  }
  const lv = String(level || '').toLowerCase();
  if (lv === 'error') return { AV: 'N', AC: 'L', PR: 'L', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'N' };
  if (lv === 'warning') return { AV: 'N', AC: 'L', PR: 'L', UI: 'N', S: 'U', C: 'L', I: 'L', A: 'N' };
  return { AV: 'L', AC: 'H', PR: 'L', UI: 'R', S: 'U', C: 'L', I: 'N', A: 'N' };
}

/**
 * Derive a conservative CVSS v3.1 baseline from a parsed CVSS v4.0 vector without
 * silently dropping AT:P (Attack Requirements: Present) or inflating the true v4.0 tier.
 */
function _sCvss31FromCvss40(parsed40, cv4Calc) {
  const m = parsed40.metrics;
  const scopeChanged = m.SC !== 'N' || m.SI !== 'N' || m.SA !== 'N';
  const candidate = {
    AV: m.AV,
    AC: (m.AC === 'H' || m.AT === 'P') ? 'H' : 'L',
    PR: m.PR,
    UI: m.UI === 'N' ? 'N' : 'R',
    S: scopeChanged ? 'C' : 'U',
    C: _sMaxCia(m.VC, m.SC),
    I: _sMaxCia(m.VI, m.SI),
    A: _sMaxCia(m.VA, m.SA)
  };
  if (cv4Calc) {
    if (cv4Calc.scoreNum === 0) {
      return { AV: m.AV, AC: candidate.AC, PR: m.PR, UI: candidate.UI, S: 'U', C: 'N', I: 'N', A: 'N' };
    }
    const rank = { NONE: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
    const candCalc = calculateCVSS31(candidate);
    if ((rank[candCalc.tier] || 0) > (rank[cv4Calc.tier] || 0)) {
      return _sCvss31FromScoreOrLevel(cv4Calc.scoreNum, 'warning');
    }
  }
  return candidate;
}

function _sInferVector(cwes, tags, uri, toolName, textBlob) {
  const lower = `${toolName} ${tags.join(' ')} ${uri} ${textBlob}`.toLowerCase();
  if (/\.(?:sol|vy|circom|nr|cairo)\b/.test(lower) || /\b(?:zkp|snark|stark|solidity|smart contract|ecdsa|ed25519|cryptograph|nullifier)\b/.test(lower)) {
    return 'crypto';
  }
  if (/\b(?:prompt injection|llm\d{2}|agentic|mcp|jailbreak|tool misuse|rag|indirect prompt|tr39|clinejection|context\.lock)\b/.test(lower)) {
    return 'ai';
  }
  const binaryCwes = new Set(['CWE-119', 'CWE-120', 'CWE-121', 'CWE-122', 'CWE-125', 'CWE-190', 'CWE-415', 'CWE-416', 'CWE-787', 'CWE-843']);
  if (cwes.some(c => binaryCwes.has(c)) || /\.(?:c|cc|cpp|h|hpp|s|asm|rs|elf|bin|so)\b/.test(lower)) {
    return 're_hw';
  }
  return 'offsec';
}

function _sLangFromUri(uri) {
  const m = /\.([a-z0-9]{1,10})$/i.exec(String(uri || ''));
  if (!m) return 'text';
  const ext = m[1].toLowerCase();
  const map = Object.assign(Object.create(null), {
    js: 'javascript', mjs: 'javascript', cjs: 'javascript', jsx: 'javascript',
    ts: 'typescript', tsx: 'typescript',
    py: 'python', sh: 'bash', bash: 'bash', zsh: 'bash',
    sol: 'solidity', c: 'c', h: 'c', cc: 'c', cpp: 'c',
    rs: 'rust', go: 'go', sql: 'sql', yml: 'yaml', yaml: 'yaml', json: 'json', diff: 'diff'
  });
  return Object.hasOwn(map, ext) ? map[ext] : 'text';
}

function _sIndexRules(run) {
  const byId = Object.create(null);
  const byIndex = [];
  const driverRules = Array.isArray(run?.tool?.driver?.rules) ? run.tool.driver.rules : [];
  for (let i = 0; i < driverRules.length; i++) {
    const r = driverRules[i];
    byIndex[i] = _sIsObj(r) ? r : null;
    if (_sIsObj(r) && typeof r.id === 'string' && r.id) byId[r.id] = r;
  }
  const extensions = Array.isArray(run?.tool?.extensions) ? run.tool.extensions : [];
  for (const ext of extensions) {
    const extRules = Array.isArray(ext?.rules) ? ext.rules : [];
    for (const r of extRules) {
      if (_sIsObj(r) && typeof r.id === 'string' && r.id && !Object.hasOwn(byId, r.id)) {
        byId[r.id] = r;
      }
    }
  }
  return { byId, byIndex };
}

function _sParseNumericScore(v) {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (typeof v === 'string' && v.trim() !== '') {
    const n = Number(v.trim());
    if (Number.isFinite(n)) return n;
  }
  return NaN;
}

function _sParseEpss(props, ruleProps) {
  const rawPct = _sParseNumericScore(props.max_epss_percent ?? props.epss_percent ?? ruleProps.max_epss_percent);
  if (Number.isFinite(rawPct) && rawPct >= 0) {
    const ratio = rawPct > 1 ? rawPct / 100 : rawPct;
    return Math.min(1, Math.max(0, Math.round(ratio * 100000) / 100000));
  }
  const rawScore = _sParseNumericScore(props.epss ?? props.epssScore ?? props.epss_score ?? props.max_epss ?? ruleProps.epss);
  if (Number.isFinite(rawScore) && rawScore >= 0) {
    const ratio = rawScore > 1 ? rawScore / 100 : rawScore;
    return Math.min(1, Math.max(0, Math.round(ratio * 100000) / 100000));
  }
  return null;
}

function _sExtractCodeFlowSteps(res) {
  const steps = [];
  const flows = Array.isArray(res.codeFlows) ? res.codeFlows : [];
  for (const cf of flows) {
    const tFlows = Array.isArray(cf?.threadFlows) ? cf.threadFlows : [];
    for (const tf of tFlows) {
      const locs = Array.isArray(tf?.locations) ? tf.locations : [];
      for (const l of locs) {
        const phys = l?.location?.physicalLocation;
        const uri = _sStr(phys?.artifactLocation?.uri);
        const line = Number.isInteger(phys?.region?.startLine) ? phys.region.startLine : null;
        const msg = _sMsg(l?.location?.message);
        const locStr = uri ? (line ? `${uri}:${line}` : uri) : '';
        const entry = [locStr, msg].filter(Boolean).join(' - ');
        if (entry) steps.push(entry);
        if (steps.length >= 12) return steps;
      }
    }
  }
  return steps;
}

function _sExtractFixes(res) {
  const fixes = Array.isArray(res.fixes) ? res.fixes : [];
  const descriptions = [];
  const diffLines = [];
  for (const fix of fixes) {
    if (!_sIsObj(fix)) continue;
    const d = _sMsg(fix.description);
    if (d) descriptions.push(d);
    const changes = Array.isArray(fix.artifactChanges) ? fix.artifactChanges : [];
    for (const ch of changes) {
      const uri = _sStr(ch?.artifactLocation?.uri);
      const reps = Array.isArray(ch?.replacements) ? ch.replacements : [];
      if (uri && reps.length) {
        diffLines.push(`--- a/${uri}`);
        diffLines.push(`+++ b/${uri}`);
        for (const rep of reps) {
          const ln = Number.isInteger(rep?.deletedRegion?.startLine) ? rep.deletedRegion.startLine : 1;
          diffLines.push(`@@ -${ln},1 +${ln},1 @@`);
          const ins = _sStr(rep?.insertedContent?.text);
          if (ins) {
            for (const il of ins.split('\n')) diffLines.push('+' + il);
          }
        }
      }
    }
  }
  return {
    immediate: descriptions.join(' '),
    diff: diffLines.join('\n')
  };
}

function _sFormatUsd(n) {
  const num = _sParseNumericScore(n);
  if (!Number.isFinite(num) || num < 0) return '';
  return '$' + Math.round(num).toLocaleString('en-US') + ' USD';
}

function _sExtractH1Precedents(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  for (const item of raw) {
    if (typeof item === 'number' && Number.isFinite(item)) {
      out.push(`#${item}`);
    } else if (typeof item === 'string' && item.trim()) {
      const clean = _sStr(item);
      out.push(clean.startsWith('#') ? clean : `#${clean}`);
    } else if (_sIsObj(item) && (item.id !== undefined || item.report_id !== undefined)) {
      const id = item.id ?? item.report_id;
      out.push(`#${id}`);
    }
  }
  return Array.from(new Set(out));
}

function _sInferProgramIdFromName(name) {
  const s = _sStr(name).toLowerCase();
  if (!s) return 'hackerone';
  if (Object.hasOwn(PROGRAMS, s)) return s;
  if (s.includes('google ai') || s.includes('gemini') || s.includes('ai vrp')) return 'google_ai_vrp';
  if (s.includes('google') || s.includes('chrome') || s.includes('android')) return 'google_vrp';
  if (s.includes('openai')) return 'openai_bounty';
  if (s.includes('anthropic') || s.includes('claude')) return 'anthropic_vrp';
  if (s.includes('microsoft') || s.includes('msrc') || s.includes('azure')) return 'msrc';
  if (s.includes('apple')) return 'apple_bounty';
  if (s.includes('immunefi')) return 'immunefi';
  if (s.includes('bugcrowd')) return 'bugcrowd';
  if (s.includes('intigriti')) return 'intigriti';
  if (s.includes('yeswehack')) return 'yeswehack';
  if (s.includes('zdi') || s.includes('ghsa') || s.includes('github')) return 'zdi_ghsa';
  return 'hackerone';
}

/**
 * Check whether an object is a native Boresight export draft (`xonoxitron.bounty-report-studio.draft.v1`).
 */
export function isBoresightDraft(obj) {
  return _sIsObj(obj) && obj.schema === BORESIGHT_DRAFT_SCHEMA;
}

/**
 * Import a native Boresight export JSON (`xonoxitron.bounty-report-studio.draft.v1`, produced by
 * `boresight export bounty-report-studio`) into a schema-validated, auto-redacted
 * Bounty Report Studio finding object.
 */
export function importBoresightDraft(draftInput, options = {}) {
  const opts = _sIsObj(options) ? options : {};
  const maxBytes = Number.isInteger(opts.maxBytes) && opts.maxBytes > 0 ? opts.maxBytes : MAX_SARIF_BYTES;
  const shouldRedact = opts.redact !== false;

  let doc;
  if (typeof draftInput === 'string') {
    if (draftInput.includes('\0')) {
      throw new Error('Boresight draft payload must not contain NUL bytes.');
    }
    const byteLen = typeof Buffer !== 'undefined' ? Buffer.byteLength(draftInput, 'utf8') : draftInput.length;
    if (byteLen > maxBytes) {
      throw new Error(`Boresight draft payload exceeds maximum size limit (${maxBytes} bytes).`);
    }
    try {
      doc = JSON.parse(draftInput);
    } catch (err) {
      throw new Error('Invalid Boresight draft JSON: ' + err.message);
    }
  } else if (_sIsObj(draftInput)) {
    doc = draftInput;
  } else {
    throw new Error('Boresight draft input must be a JSON string or plain object.');
  }

  if (!isBoresightDraft(doc)) {
    throw new Error(`Unsupported Boresight draft schema "${doc?.schema}". Expected "${BORESIGHT_DRAFT_SCHEMA}".`);
  }

  const profile = normalizeProfile(opts.profile || DEFAULT_PROFILE);
  const prefix = String(profile.reportPrefix || 'BRS').replace(/[^A-Za-z0-9_-]/g, '') || 'BRS';
  const genIso = _sStr(doc.generated_at);
  const dateUtc = /^\d{4}-\d{2}-\d{2}/.test(genIso) ? genIso.slice(0, 10) : new Date().toISOString().slice(0, 10);
  const tsUtc = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(genIso)
    ? genIso.replace('T', ' ').slice(0, 16) + ' UTC'
    : new Date().toISOString().replace('T', ' ').slice(0, 16) + ' UTC';

  const sourceEngine = _sStr(doc.source_engine) || 'boresight';
  const progObj = _sIsObj(doc.program) ? doc.program : {};
  const progName = typeof doc.program === 'string'
    ? _sStr(doc.program)
    : (_sStr(progObj.name) || 'Target Program');
  const progTotalReports = Number.isFinite(Number(progObj.total_reports)) ? Number(progObj.total_reports) : null;
  const progBountiesUsd = Number.isFinite(Number(progObj.bounties_usd)) ? Number(progObj.bounties_usd) : null;

  const programId = typeof opts.programId === 'string' && Object.hasOwn(PROGRAMS, opts.programId)
    ? opts.programId
    : _sInferProgramIdFromName(progName);

  // If a newer Boresight release embeds a pre-built report_draft / bounty_report_studio_report, honor it as base
  const embedded = _sIsObj(doc.bounty_report_studio_report)
    ? doc.bounty_report_studio_report
    : (_sIsObj(doc.report_draft) ? doc.report_draft : null);

  const vulnClass = _sStr(doc.vuln_class) || 'Vulnerability';
  const cweId = _sStr(doc.cwe_id);
  const cweLabel = _sStr(doc.cwe_label);
  const cweCombined = cweId && cweLabel && !cweLabel.toUpperCase().includes(cweId.toUpperCase())
    ? `${cweId}: ${cweLabel}`
    : (cweId || cweLabel || vulnClass);
  const cwes = _sExtractCwes([cweId, cweLabel, _sStr(doc.title), vulnClass]);
  const cves = _sExtractCves([
    _sStr(doc.cve),
    ...(Array.isArray(doc.cves) ? doc.cves.map(_sStr) : []),
    _sStr(doc.title),
    _sStr(doc.markdown)
  ]);

  const rawTitle = _sStr(embedded?.title) || _sStr(doc.title) || `${vulnClass} Finding in ${progName}`;
  let title = rawTitle.replace(/[\r\n]+/g, ' ').trim();
  if (title.length < 28) {
    title = `${vulnClass}: ${title} (${progName})`;
  }
  if (title.length < 28) {
    title = `${title} - Security Boundary Analysis`;
  }

  const empCvss = _sIsObj(doc.empirical_cvss) ? doc.empirical_cvss : {};
  const empPayout = _sIsObj(doc.empirical_payout_usd) ? doc.empirical_payout_usd : {};
  const rawCvss4 = _sStr(embedded?.cvss4 || doc.cvss4 || doc.cvssV4_0?.vectorString || doc.cvssV4_0);
  const parsed40 = rawCvss4 ? parseVector40(rawCvss4) : null;
  const cv4Calc = parsed40 ? calculateCVSS40(parsed40.vector) : null;

  const rawCvss31 = _sStr(doc.cvssV3_1?.vectorString || doc.cvssV3_1);
  const parsed31 = rawCvss31 ? parseVector31(rawCvss31) : null;

  let cvssMetrics;
  if (_sIsObj(embedded?.cvss)) {
    try {
      cvssMetrics = calculateCVSS31(embedded.cvss).metrics;
    } catch (_) {
      cvssMetrics = null;
    }
  }
  if (!cvssMetrics) {
    const scoreHint = [
      _sParseNumericScore(empCvss.median_score),
      _sParseNumericScore(empCvss.max_score),
      cv4Calc ? cv4Calc.scoreNum : NaN
    ].find(n => Number.isFinite(n) && n >= 0 && n <= 10);
    cvssMetrics = parsed31
      || (parsed40 ? _sCvss31FromCvss40(parsed40, cv4Calc) : _sCvss31FromScoreOrLevel(scoreHint, 'warning', _sStr(empCvss.severity_band)));
  }
  const cvCalc = calculateCVSS31(cvssMetrics);

  const priorArt = Array.isArray(doc.prior_art_radar) ? doc.prior_art_radar.filter(_sIsObj) : [];
  const owaspRem = Array.isArray(doc.owasp_remediation) ? doc.owasp_remediation.filter(_sIsObj) : [];
  const wstgVer = Array.isArray(doc.wstg_verification) ? doc.wstg_verification.filter(_sIsObj) : [];

  const kev = Boolean(doc.kev === true || doc.kev_active === true || embedded?.kev === true);
  const epss = _sParseEpss(doc, embedded || {});
  const vector = embedded?.vector && Object.hasOwn(VECTORS, embedded.vector)
    ? embedded.vector
    : _sInferVector(cwes, [vulnClass, cweId], _sStr(embedded?.asset), sourceEngine, `${title} ${cweLabel}`);

  const payoutParts = [];
  if (_sFormatUsd(empPayout.p25)) payoutParts.push(`P25 ${_sFormatUsd(empPayout.p25)}`);
  if (_sFormatUsd(empPayout.median)) payoutParts.push(`Median ${_sFormatUsd(empPayout.median)}`);
  if (_sFormatUsd(empPayout.p75)) payoutParts.push(`P75 ${_sFormatUsd(empPayout.p75)}`);
  if (_sFormatUsd(empPayout.max)) payoutParts.push(`Max ${_sFormatUsd(empPayout.max)}`);

  const empCvssSummary = Number.isFinite(_sParseNumericScore(empCvss.median_score))
    ? `Empirical Corpus CVSS: Median ${_sParseNumericScore(empCvss.median_score).toFixed(1)} (${(_sStr(empCvss.severity_band) || cvCalc.tier).toUpperCase()}${Number.isFinite(_sParseNumericScore(empCvss.max_score)) ? `, Max ${_sParseNumericScore(empCvss.max_score).toFixed(1)}` : ''}${empCvss.sample_size ? `, n=${empCvss.sample_size}` : ''}${empCvss.source ? ` via ${empCvss.source}` : ''}).`
    : '';

  const progStats = (progTotalReports !== null || progBountiesUsd !== null)
    ? `Program History (${progName}): ${progTotalReports ?? 0} disclosed reports${progBountiesUsd !== null ? `, ${_sFormatUsd(progBountiesUsd)} total bounties` : ''}.`
    : '';

  const priorArtLines = priorArt.slice(0, 6).map(pa => {
    const rid = pa.report_id ?? pa.id ?? '?';
    const paProg = _sStr(pa.program) || 'unknown';
    const paSev = _sStr(pa.severity) || 'n/a';
    const paBounty = _sFormatUsd(pa.bounty_usd) || 'n/a';
    const paTitle = _sStr(pa.title) || `Report #${rid}`;
    return `  - #${rid} [${paProg} | ${paSev} | ${paBounty}] ${paTitle.slice(0, 120)}`;
  });

  const owaspImmediate = owaspRem.map(item => {
    const t = _sStr(item.title) || 'OWASP Remediation';
    const s = _sStr(item.snippet);
    const u = _sStr(item.url);
    return `${t}${s ? ': ' + s : ''}${u ? ` (${u})` : ''}`;
  }).join('\n');

  const wstgSteps = wstgVer.map(item => {
    const t = _sStr(item.title) || 'Verification Check';
    const s = _sStr(item.snippet);
    return s ? `Verify (${t}): ${s}` : `Verify: ${t}`;
  });

  const steps = Array.isArray(embedded?.steps) && embedded.steps.length >= 2
    ? embedded.steps
    : [
        `Confirm target asset in ${progName} is explicitly in-scope under the active security policy.`,
        `Reproduce ${vulnClass} (${cweCombined}) in an isolated researcher-owned test account or local sandbox and capture minimal HTTP/PoC evidence.`,
        ...wstgSteps.slice(0, 6),
        priorArt.length
          ? `Differentiate this finding clearly from ${priorArt.length} BORESIGHT prior-art precedent(s) (${priorArt.slice(0, 3).map(p => '#' + (p.report_id ?? p.id)).join(', ')}).`
          : 'Confirm exact security boundary crossed and verify zero duplicate collision prior to submission.'
      ];

  const tldr = _sStr(embedded?.tldr)
    || `${title}. Pre-seeded offline from ${sourceEngine} (${vulnClass}, ${cweCombined}) for ${progName}; replace draft placeholders with verified affected endpoint and canary impact prior to disclosure.`;

  const boundaryLines = [
    `Trust Boundary: ${vulnClass} (${cweCombined}) on target program ${progName}.`,
    `Source Intelligence: ${sourceEngine} (offline empirical radar, ${priorArt.length} prior-art match(es))`,
    `  [Untrusted Input] -> [${progName.slice(0, 34)}] -> [${vulnClass.slice(0, 24)}]`
  ];

  const provenImpact = _sStr(embedded?.provenImpact) || [
    `Pre-filled draft imported from ${sourceEngine} (${BORESIGHT_DRAFT_SCHEMA}). Replace with strictly verified impact on researcher-owned canary/test accounts before submission.`,
    priorArtLines.length ? 'BORESIGHT Prior-Art Collision Radar (verify non-duplicate):\n' + priorArtLines.join('\n') : ''
  ].filter(Boolean).join('\n\n');

  const businessImpact = _sStr(embedded?.businessImpact) || [
    `Baseline severity ${cv4Calc ? `CVSS v4.0 ${cv4Calc.score} (${cv4Calc.tier}) / ` : ''}CVSS v3.1 ${cvCalc.score} (${cvCalc.tier}, ${cvCalc.vrt}).`,
    empCvssSummary,
    payoutParts.length ? `Empirical Precedent Payouts: ${payoutParts.join(' | ')}.` : '',
    progStats
  ].filter(Boolean).join('\n');

  const rootCause = _sStr(embedded?.rootCause)
    || `Vulnerability class ${vulnClass} (${cweCombined}) identified for triage drafting by ${sourceEngine}. Document the exact vulnerable code path, authorization guard omission, or parser invariant broken during manual verification.`;

  const pocs = Array.isArray(embedded?.pocs) && embedded.pocs.length > 0
    ? embedded.pocs
    : [
        {
          label: `BORESIGHT Offline Draft Reference (${vulnClass})`,
          lang: _sStr(doc.markdown) ? 'text' : 'json',
          code: _sStr(doc.markdown) || JSON.stringify({
            schema: BORESIGHT_DRAFT_SCHEMA,
            source_engine: sourceEngine,
            program: progName,
            vuln_class: vulnClass,
            cwe: cweCombined,
            empirical_cvss: empCvss,
            empirical_payout_usd: empPayout
          }, null, 2)
        }
      ];

  const draft = normalizeReport({
    ...(embedded || {}),
    presetId: 'boresight_draft',
    reportId: _sStr(embedded?.reportId) || `${prefix}-${dateUtc.slice(0, 4)}-BS01`,
    dateUtc,
    programId,
    program: progName,
    vector,
    asset: _sStr(embedded?.asset) || `[In-Scope Asset for ${progName}]`,
    version: _sStr(embedded?.version) || `${sourceEngine} offline draft import`,
    cwe: cweCombined,
    cve: _sStr(embedded?.cve) || cves.join(', '),
    kev,
    epss,
    reproRate: _sStr(embedded?.reproRate) || `Pending manual verification (imported from ${sourceEngine})`,
    blastRadius: _sStr(embedded?.blastRadius) || (kev ? 'Actively Exploited (CISA KEV) / Verify Scope Impact' : `${vulnClass} Impact Scope (${progName})`),
    title,
    tldr,
    boundary: _sStr(embedded?.boundary) || boundaryLines.join('\n'),
    provenImpact,
    businessImpact,
    rootCause,
    rootCauseCode: _sStr(embedded?.rootCauseCode),
    prereqs: _sStr(embedded?.prereqs) || `1. Authorized in-scope access to ${progName}.\n2. Isolated researcher-owned test account or local sandbox.`,
    steps,
    pocs,
    evidence: Array.isArray(embedded?.evidence) ? embedded.evidence : [],
    remediationImmediate: _sStr(embedded?.remediationImmediate) || owaspImmediate || `Apply targeted remediation controls for ${cweCombined} (${vulnClass}).`,
    remediationDiff: _sStr(embedded?.remediationDiff),
    remediationArch: _sStr(embedded?.remediationArch) || (wstgSteps.length
      ? `Add automated regression checks aligned with OWASP WSTG:\n${wstgSteps.map((s, i) => `${i + 1}. ${s}`).join('\n')}`
      : `Add automated regression tests covering ${cweCombined} and verify defense-in-depth controls.`),
    cvss: cvCalc.metrics,
    cvssNotes: _sIsObj(embedded?.cvssNotes) && Object.keys(embedded.cvssNotes).length > 0
      ? embedded.cvssNotes
      : {
          AV: `Baseline derived from ${sourceEngine} empirical corpus (verify manually).`,
          AC: 'Baseline complexity estimate (verify preconditions).',
          PR: 'Baseline privilege estimate (confirm exact role required).',
          UI: 'Baseline user interaction estimate (confirm interaction requirements).',
          S: cvCalc.metrics.S === 'C'
            ? 'Scope marked Changed from baseline metadata; confirm both affected security authorities.'
            : 'Impact scoped to affected component unless cross-boundary pivot is proven.',
          C: 'Baseline confidentiality estimate from empirical CVSS.',
          I: 'Baseline integrity estimate from empirical CVSS.',
          A: 'Baseline availability estimate from empirical CVSS.'
        },
    cvss4: cv4Calc ? cv4Calc.vector : '',
    timeline: Array.isArray(embedded?.timeline) && embedded.timeline.length > 0
      ? embedded.timeline
      : [{ date: tsUtc, event: `Imported BORESIGHT empirical draft (${BORESIGHT_DRAFT_SCHEMA}) from ${sourceEngine}.` }],
    attest: _sIsObj(embedded?.attest) ? embedded.attest : { scope: true, minimal: true, noPii: true, cleanup: true },
    gateChecks: Array.isArray(embedded?.gateChecks) ? embedded.gateChecks : Array.from({ length: 16 }, (_, i) => i < 6)
  });

  let finalDraft = draft;
  let redactedSecrets = 0;
  if (shouldRedact) {
    const red = redactReport(draft);
    finalDraft = normalizeReport(red.report);
    redactedSecrets = red.replacements;
  }

  const check = validateReport(finalDraft);
  if (!check.valid) {
    throw new Error('Imported Boresight draft failed schema validation: ' + check.errors.join('; '));
  }

  return {
    report: finalDraft,
    sourceEngine,
    schema: BORESIGHT_DRAFT_SCHEMA,
    redactedSecrets,
    priorArtCount: priorArt.length,
    empiricalPayoutUsd: empPayout,
    empiricalCvss: empCvss
  };
}

/**
 * Parse and validate an OASIS SARIF 2.1.0 payload (JSON string or object) with strict DoS bounds.
 */
export function parseSarif(sarifInput, options = {}) {
  const opts = _sIsObj(options) ? options : {};
  const maxBytes = Number.isInteger(opts.maxBytes) && opts.maxBytes > 0 ? opts.maxBytes : MAX_SARIF_BYTES;

  let doc;
  if (typeof sarifInput === 'string') {
    if (sarifInput.includes('\0')) {
      throw new Error('SARIF payload must not contain NUL bytes.');
    }
    const byteLen = typeof Buffer !== 'undefined' ? Buffer.byteLength(sarifInput, 'utf8') : sarifInput.length;
    if (byteLen > maxBytes) {
      throw new Error(`SARIF payload exceeds maximum size limit (${maxBytes} bytes).`);
    }
    try {
      doc = JSON.parse(sarifInput);
    } catch (err) {
      throw new Error('Invalid SARIF JSON: ' + err.message);
    }
  } else if (_sIsObj(sarifInput)) {
    doc = sarifInput;
  } else {
    throw new Error('SARIF input must be a JSON string or plain object.');
  }

  if (!_sIsObj(doc)) {
    throw new Error('SARIF root document must be a plain JSON object.');
  }
  if (doc.version !== SARIF_VERSION) {
    throw new Error(`Unsupported SARIF version "${doc.version}". Expected OASIS SARIF "${SARIF_VERSION}".`);
  }
  if (!Array.isArray(doc.runs)) {
    throw new Error('Invalid SARIF 2.1.0 document: missing "runs" array.');
  }
  return doc;
}

/**
 * Import an OASIS SARIF 2.1.0 document into validated, auto-redacted, CVSS-scored
 * Bounty Report Studio finding drafts.
 */
export function importSarifToReports(sarifInput, options = {}) {
  const opts = _sIsObj(options) ? options : {};
  const doc = parseSarif(sarifInput, opts);
  const maxResults = Number.isInteger(opts.maxResults) && opts.maxResults > 0
    ? Math.min(opts.maxResults, MAX_SARIF_RESULTS)
    : MAX_SARIF_RESULTS;
  const shouldRedact = opts.redact !== false;
  const programId = typeof opts.programId === 'string' && Object.hasOwn(PROGRAMS, opts.programId)
    ? opts.programId
    : 'hackerone';
  const profile = normalizeProfile(opts.profile || DEFAULT_PROFILE);
  const prefix = String(profile.reportPrefix || 'BRS').replace(/[^A-Za-z0-9_-]/g, '') || 'BRS';
  const today = new Date().toISOString().slice(0, 10);
  const nowUtc = new Date().toISOString().replace('T', ' ').slice(0, 16) + ' UTC';

  const reports = [];
  const toolNames = new Set();
  let totalResults = 0;
  let skipped = 0;
  let redactedSecrets = 0;
  let kevCount = 0;
  let reviewCount = 0;
  let maxCvss = 0;

  for (const run of doc.runs) {
    if (!_sIsObj(run)) continue;
    const driver = _sIsObj(run?.tool?.driver) ? run.tool.driver : {};
    const toolName = _sStr(driver.name) || 'SARIF Scanner';
    const toolVersion = _sStr(driver.version) || _sStr(driver.semanticVersion);
    toolNames.add(toolName);

    const { byId, byIndex } = _sIndexRules(run);
    const results = Array.isArray(run.results) ? run.results : [];

    for (const res of results) {
      totalResults++;
      if (reports.length >= maxResults) {
        skipped++;
        continue;
      }
      if (!_sIsObj(res)) {
        skipped++;
        continue;
      }
      const resKind = _sStr(res.kind).toLowerCase();
      // Skip suppressed or explicit non-issue kinds
      if (resKind && resKind !== 'fail' && resKind !== 'open' && resKind !== 'review') {
        skipped++;
        continue;
      }
      if (Array.isArray(res.suppressions) && res.suppressions.length > 0) {
        skipped++;
        continue;
      }
      const isReview = resKind === 'review';
      if (isReview) reviewCount++;

      const ruleId = _sStr(res.ruleId) || (Number.isInteger(res.ruleIndex) && byIndex[res.ruleIndex]?.id) || `SARIF-${totalResults}`;
      const rule = (Object.hasOwn(byId, ruleId) ? byId[ruleId] : null)
        || (Number.isInteger(res.ruleIndex) ? byIndex[res.ruleIndex] : null)
        || {};
      const rProps = _sIsObj(res.properties) ? res.properties : {};
      const ruleProps = _sIsObj(rule.properties) ? rule.properties : {};
      const level = _sStr(res.level || rule?.defaultConfiguration?.level || 'warning').toLowerCase();

      const tags = [
        ...(Array.isArray(ruleProps.tags) ? ruleProps.tags.map(_sStr) : []),
        ...(Array.isArray(rProps.tags) ? rProps.tags.map(_sStr) : [])
      ].filter(Boolean);

      const msgText = _sMsg(res.message);
      const ruleShort = _sMsg(rule.shortDescription) || _sStr(rule.name);
      const ruleFull = _sMsg(rule.fullDescription);
      const ruleHelpText = _sStr(rule?.help?.text);
      const ruleHelpMd = _sStr(rule?.help?.markdown);

      const cweSources = [
        ruleId,
        _sStr(rProps.cwe),
        _sStr(ruleProps.cwe),
        ...(Array.isArray(rProps.cweIds) ? rProps.cweIds.map(_sStr) : []),
        ...(Array.isArray(ruleProps.cweIds) ? ruleProps.cweIds.map(_sStr) : []),
        ruleShort,
        ruleFull,
        ruleHelpText,
        ruleHelpMd,
        ...tags
      ];
      const cwes = _sExtractCwes(cweSources);

      const cveSources = [
        ruleId,
        _sStr(rProps.cveId),
        _sStr(rProps.cve),
        ...(Array.isArray(rProps.cveIds) ? rProps.cveIds.map(_sStr) : []),
        ...(Array.isArray(rProps.cves) ? rProps.cves.map(_sStr) : []),
        ...(Array.isArray(ruleProps.cveIds) ? ruleProps.cveIds.map(_sStr) : []),
        ...(Array.isArray(ruleProps.cves) ? ruleProps.cves.map(_sStr) : []),
        msgText,
        ruleShort,
        ruleFull,
        ruleHelpText,
        ruleHelpMd,
        ...tags
      ];
      const cves = _sExtractCves(cveSources);

      const kev = Boolean(
        rProps.kev_active === true
        || rProps.kev === true
        || rProps.cisaKev === true
        || rProps.kevPriority === true
        || ruleProps.kev === true
        || ruleProps.kevPriority === true
        || tags.some(t => t.toLowerCase() === 'cisa-kev')
      );
      if (kev) kevCount++;
      const epss = _sParseEpss(rProps, ruleProps);

      // Extract CVSS v4.0 (with real official FIRST.org MacroVector numeric scoring) and v3.1
      const rawCvss4 = _sStr(
        (typeof rProps.cvssV4_0 === 'string' ? rProps.cvssV4_0 : rProps.cvssV4_0?.vectorString)
        || (typeof ruleProps.cvssV4_0 === 'string' ? ruleProps.cvssV4_0 : ruleProps.cvssV4_0?.vectorString)
        || rProps.cvss4
        || ruleProps.cvss4
      );
      const parsed40 = rawCvss4 ? parseVector40(rawCvss4) : null;
      const cv4Calc = parsed40 ? calculateCVSS40(parsed40.vector) : null;

      const rawCvss31 = _sStr(
        (typeof rProps.cvssV3_1 === 'string' ? rProps.cvssV3_1 : rProps.cvssV3_1?.vectorString)
        || (typeof ruleProps.cvssV3_1 === 'string' ? ruleProps.cvssV3_1 : ruleProps.cvssV3_1?.vectorString)
        || rProps.cvss
        || ruleProps.cvss
      );
      const parsed31 = rawCvss31 ? parseVector31(rawCvss31) : null;

      // For kind: "review" (e.g. SHEARWALL ManualVerify), do NOT auto-escalate to Critical
      // from rule.properties["security-severity"] when no verified CVSS vector is present.
      const scoreHint = isReview
        ? NaN
        : [
            _sParseNumericScore(rProps.max_cvss),
            cv4Calc ? cv4Calc.scoreNum : NaN,
            _sParseNumericScore(rProps.cvssV4_0?.baseScore),
            _sParseNumericScore(rProps['security-severity']),
            _sParseNumericScore(ruleProps['security-severity']),
            Number.isFinite(res.rank) ? res.rank / 10 : NaN
          ].find(n => Number.isFinite(n) && n >= 0 && n <= 10);

      const severityStr = isReview
        ? ''
        : _sStr(rProps.severity || rProps.baseSeverity || ruleProps['problem.severity'] || ruleProps.baseSeverity);

      const cvssMetrics = parsed31
        || (parsed40 ? _sCvss31FromCvss40(parsed40, cv4Calc) : _sCvss31FromScoreOrLevel(scoreHint, level, severityStr));
      const cvCalc = calculateCVSS31(cvssMetrics);
      const effectiveMaxScore = cv4Calc ? cv4Calc.scoreNum : cvCalc.scoreNum;
      if (effectiveMaxScore > maxCvss) maxCvss = effectiveMaxScore;

      // Primary location + logicalLocation fallback + snippet
      const loc0 = Array.isArray(res.locations) && _sIsObj(res.locations[0]) ? res.locations[0] : null;
      const phys = _sIsObj(loc0?.physicalLocation) ? loc0.physicalLocation : null;
      const log0 = Array.isArray(loc0?.logicalLocations) && _sIsObj(loc0.logicalLocations[0]) ? loc0.logicalLocations[0] : null;
      const logicalLoc = _sStr(log0?.fullyQualifiedName) || _sStr(log0?.name);
      const physUri = _sStr(phys?.artifactLocation?.uri);
      const uri = physUri || logicalLoc || _sStr(rProps.target) || 'target-asset';
      const startLine = Number.isInteger(phys?.region?.startLine) && phys.region.startLine >= 1 ? phys.region.startLine : null;
      const endLine = Number.isInteger(phys?.region?.endLine) && phys.region.endLine >= 1 ? phys.region.endLine : null;
      const snippet = _sStr(phys?.region?.snippet?.text || phys?.contextRegion?.snippet?.text);
      const assetLocation = startLine ? `${uri}:${startLine}` : uri;

      const rawTitleBase = ruleShort || msgText || ruleId;
      let title = rawTitleBase.replace(/[\r\n]+/g, ' ').trim();
      if (isReview && !/^\[MANUAL VERIFY\]/i.test(title)) {
        title = `[MANUAL VERIFY] ${title}`;
      }
      if (uri && uri !== 'target-asset' && !title.toLowerCase().includes(uri.toLowerCase()) && title.length < 96) {
        title = `${title} in ${assetLocation}`;
      }
      if (title.length < 28) {
        title = `${title} (${ruleId}) Detected by ${toolName}`;
      }

      const vector = _sInferVector(cwes, tags, uri, toolName, `${title} ${msgText} ${ruleFull}`);
      const flowSteps = _sExtractCodeFlowSteps(res);
      const fixes = _sExtractFixes(res);
      const lang = sanitizeCodeLang(_sLangFromUri(uri));

      const fingerprint = _sStr(
        res.partialFingerprints?.['boresight/v1']
        || res.partialFingerprints?.['shearwallControlFingerprint/v1']
        || res.partialFingerprints?.['metamorph/v1']
        || res.partialFingerprints?.['primaryLocationLineHash']
        || res.partialFingerprints?.['bounty-report-studio/v1']
        || res.fingerprints?.['primaryLocationLineHash']
        || rProps.boresight_fingerprint
      ) || sha256Hex(`${toolName}|${ruleId}|${assetLocation}|${msgText}`).slice(0, 24);

      const regulations = Array.from(new Set([
        ...(Array.isArray(rProps.regulations) ? rProps.regulations.map(_sStr) : []),
        ...(Array.isArray(ruleProps.regulations) ? ruleProps.regulations.map(_sStr) : [])
      ].filter(Boolean)));

      const h1Precedents = _sExtractH1Precedents(rProps.h1_precedents);
      const medianBountyStr = _sFormatUsd(rProps.empirical_median_bounty_usd);

      const severitySummary = cv4Calc
        ? `CVSS v4.0 ${cv4Calc.score} (${cv4Calc.tier}, ${cv4Calc.nomenclature}) | CVSS v3.1 ${cvCalc.score} (${cvCalc.tier}, ${cvCalc.vrt})`
        : `${cvCalc.score} (${cvCalc.tier}, ${cvCalc.vrt})`;

      const tldrParts = [
        msgText || ruleShort || `Finding ${ruleId} reported by ${toolName} at ${assetLocation}.`
      ];
      if (tldrParts[0].length < 45) {
        tldrParts.push(`Detected by ${toolName}${toolVersion ? ` v${toolVersion}` : ''} at ${assetLocation} under rule ${ruleId} (severity baseline ${severitySummary}).`);
      }

      const boundaryLines = [
        `Trust Boundary Crossed: Untrusted input or unhardened configuration reaches ${assetLocation} (${ruleId}).`,
        `Source Analyzer: ${toolName}${toolVersion ? ` v${toolVersion}` : ''} (SARIF 2.1.0 level: ${level || 'warning'}${resKind ? `, kind: ${resKind}` : ''})`
      ];
      if (logicalLoc && logicalLoc !== uri) {
        boundaryLines.push(`Logical Location: ${logicalLoc}`);
      }
      if (flowSteps.length) {
        boundaryLines.push('Observed Taint / Execution Flow:');
        for (const fsLine of flowSteps.slice(0, 6)) {
          boundaryLines.push(`  -> ${fsLine.slice(0, 60)}`);
        }
      } else {
        boundaryLines.push(`  [Input] -> ${assetLocation.slice(0, 50)}`);
      }

      const ruleHelpAny = _sMsgPreferMarkdown(rule.help);
      const rootCause = [
        ruleFull && ruleFull !== msgText ? ruleFull : '',
        msgText || `Analyzer ${toolName} flagged ${ruleId} at ${assetLocation}. Verify root cause manually before vendor submission.`
      ].filter(Boolean).join('\n\n');

      const steps = flowSteps.length >= 2
        ? [
            `Inspect target component at ${assetLocation} (identified by ${toolName} rule ${ruleId}).`,
            ...flowSteps.map((s, idx) => `Trace flow node ${idx + 1}: ${s}`),
            'Verify the concrete security boundary crossing using an isolated researcher-owned test account or local sandbox.'
          ]
        : [
            `Locate affected artifact ${assetLocation} identified by ${toolName} (rule ${ruleId}).`,
            isReview
              ? `Perform manual verification check for ${ruleId} (${msgText || ruleShort}) in an authorized staging environment.`
              : `Reproduce the vulnerable path (${msgText || ruleId}) in an isolated local or authorized staging environment.`,
            'Capture sanitized verification evidence confirming exact impact without touching third-party data.'
          ];

      const pocCode = snippet
        ? `// Imported SARIF 2.1.0 snippet (${assetLocation}${endLine && endLine !== startLine ? `-${endLine}` : ''})\n${snippet}`
        : [
            `# SARIF 2.1.0 Finding Reference (${toolName}${toolVersion ? ` v${toolVersion}` : ''})`,
            `rule_id: ${ruleId}`,
            `location: ${assetLocation}`,
            ...(logicalLoc && logicalLoc !== uri ? [`logical_location: ${logicalLoc}`] : []),
            `level: ${level}`,
            ...(resKind ? [`kind: ${resKind}`] : []),
            `fingerprint: ${fingerprint}`,
            `message: ${msgText || ruleShort || ruleId}`
          ].join('\n');

      const reproRate = isReview
        ? `Manual verification required (SARIF kind: review from ${toolName})`
        : (typeof rProps.chainReliability === 'number' && Number.isFinite(rProps.chainReliability)
            ? `${Math.round(rProps.chainReliability * 100)}% observed reliability (imported from ${toolName})`
            : `Pending manual verification (imported from ${toolName} SARIF 2.1.0)`);

      const intelMeta = [];
      if (cves.length) intelMeta.push(`CVE: ${cves.join(', ')}`);
      if (kev) intelMeta.push('CISA KEV: LISTED (Actively Exploited)');
      if (epss !== null) intelMeta.push(`EPSS: ${(epss * 100).toFixed(2)}%`);
      if (cv4Calc) intelMeta.push(`CVSS v4.0: ${cv4Calc.score} (${cv4Calc.tier})`);
      if (rProps.boresight_priority) intelMeta.push(`BORESIGHT Priority: ${rProps.boresight_priority}`);
      if (rProps.exploitRung !== undefined) intelMeta.push(`METAMORPH Exploit Rung: ${rProps.exploitRung}`);
      if (h1Precedents.length) intelMeta.push(`HackerOne Precedents: ${h1Precedents.join(', ')}`);
      if (medianBountyStr) intelMeta.push(`Empirical Median Bounty: ${medianBountyStr}`);

      const bizParts = [
        `Baseline severity ${severitySummary}. Document concrete confidentiality, integrity, availability, or compliance impact after verification.`
      ];
      if (regulations.length) {
        bizParts.push(`Compliance / Regulatory Mapping: ${regulations.join(', ')}.`);
      }
      if (h1Precedents.length || medianBountyStr) {
        const bMeta = [];
        if (h1Precedents.length) bMeta.push(`HackerOne Precedents: ${h1Precedents.join(', ')}`);
        if (medianBountyStr) bMeta.push(`Empirical Median Bounty: ${medianBountyStr}`);
        bizParts.push(`BORESIGHT Empirical Intelligence: ${bMeta.join(' | ')}.`);
      }

      const remediationImmediate = fixes.immediate
        || ruleHelpAny
        || _sStr(rule.helpUri ? `Apply vendor/analyzer remediation guidance (${rule.helpUri}).` : 'Apply targeted input validation, authorization, or hardening control at the affected boundary.');

      const draft = normalizeReport({
        presetId: 'sarif_import',
        reportId: `${prefix}-${today.slice(0, 4)}-S${String(reports.length + 1).padStart(3, '0')}`,
        dateUtc: today,
        programId,
        program: _sStr(rProps.target) || `[Target Program - Imported from ${toolName}]`,
        vector,
        asset: assetLocation,
        version: toolVersion ? `${toolName} v${toolVersion} SARIF import` : `${toolName} SARIF 2.1.0 import`,
        cwe: cwes.length ? cwes.join(', ') : ruleId,
        cve: cves.join(', '),
        kev,
        epss,
        reproRate,
        blastRadius: kev
          ? 'Actively Exploited (CISA KEV) / Verify Scope Impact'
          : (isReview ? 'Pending Manual Verification (SARIF Review)' : 'Verify Tenant / Component Blast Radius'),
        title,
        tldr: tldrParts.join(' '),
        boundary: boundaryLines.join('\n'),
        provenImpact: `Imported from ${toolName} SARIF 2.1.0 (${ruleId} at ${assetLocation}). Replace this draft text with strictly verified canary impact from researcher-owned test assets.${intelMeta.length ? '\nThreat Intelligence: ' + intelMeta.join(' | ') : ''}`,
        businessImpact: bizParts.join('\n'),
        rootCause: rootCause.length >= 30 ? rootCause : `${rootCause} Manual root-cause verification required before submission.`,
        rootCauseCode: snippet,
        prereqs: `1. Access to target build/environment containing ${assetLocation}.\n2. Authorized researcher-owned test account or isolated local sandbox.`,
        steps,
        pocs: [
          {
            label: snippet ? `SARIF Location Excerpt (${assetLocation})` : `SARIF Finding Reference (${ruleId})`,
            lang: snippet ? lang : 'yaml',
            code: pocCode
          }
        ],
        evidence: [],
        remediationImmediate,
        remediationDiff: fixes.diff,
        remediationArch: `Add regression test coverage for ${ruleId} and keep automated ${toolName} SARIF 2.1.0 scanning enabled in CI.`,
        cvss: cvCalc.metrics,
        cvssNotes: {
          AV: `Baseline derived from ${toolName} SARIF import (verify attack vector manually).`,
          AC: cv4Calc && cv4Calc.metrics.AT === 'P'
            ? 'Baseline complexity raised to High to reflect CVSS v4.0 AT:P attack requirements.'
            : 'Baseline complexity estimate from SARIF severity (verify preconditions).',
          PR: 'Baseline privilege estimate (confirm exact role required).',
          UI: 'Baseline user interaction estimate (confirm zero-click vs interaction).',
          S: cvCalc.metrics.S === 'C'
            ? 'Scope marked Changed from imported CVSS metadata; confirm both affected security authorities.'
            : 'Impact scoped to target component unless cross-boundary pivot is proven.',
          C: 'Baseline confidentiality impact from imported severity.',
          I: 'Baseline integrity impact from imported severity.',
          A: 'Baseline availability impact from imported severity.'
        },
        cvss4: cv4Calc ? cv4Calc.vector : '',
        timeline: [
          { date: nowUtc, event: `Imported finding ${ruleId} from ${toolName}${toolVersion ? ` v${toolVersion}` : ''} OASIS SARIF 2.1.0 report.` }
        ],
        sarifSource: {
          toolName,
          toolVersion,
          ruleId,
          level,
          ...(resKind ? { kind: resKind } : {}),
          uri,
          startLine,
          fingerprint
        },
        attest: { scope: true, minimal: true, noPii: true, cleanup: true },
        gateChecks: Array.from({ length: 16 }, (_, i) => i < 6)
      });

      let finalDraft = draft;
      if (shouldRedact) {
        const red = redactReport(draft);
        finalDraft = normalizeReport(red.report);
        redactedSecrets += red.replacements;
      }

      const check = validateReport(finalDraft);
      if (check.valid) {
        reports.push(finalDraft);
      } else {
        skipped++;
      }
    }
  }

  return {
    reports,
    skipped,
    summary: {
      toolNames: Array.from(toolNames),
      totalResults,
      importedCount: reports.length,
      redactedSecrets,
      kevCount,
      reviewCount,
      maxCvss: Number(maxCvss.toFixed(1))
    }
  };
}

function _sLevelFromTier(tier) {
  if (tier === 'CRITICAL' || tier === 'HIGH') return 'error';
  if (tier === 'MEDIUM') return 'warning';
  return 'note';
}

function _sParseAssetLocation(asset) {
  const clean = _sStr(asset) || 'unknown-asset';
  const m = /^(.*):(\d+)$/.exec(clean);
  if (m && !/^https?:$/i.test(m[1])) {
    const line = Number(m[2]);
    if (Number.isInteger(line) && line >= 1) {
      return { uri: m[1], startLine: line };
    }
  }
  return { uri: clean, startLine: null };
}

/**
 * Export one validated report or an array of reports to a deterministic OASIS SARIF 2.1.0 object.
 * Auto-redacts secrets by default (options.redact !== false).
 */
export function renderSarif(rawReportOrReports, rawProfile = DEFAULT_PROFILE, options = {}) {
  const opts = _sIsObj(options) ? options : {};
  const shouldRedact = opts.redact !== false;
  const programIdOverride = typeof opts.programId === 'string' && Object.hasOwn(PROGRAMS, opts.programId)
    ? opts.programId
    : null;
  const prof = normalizeProfile(rawProfile);

  const list = Array.isArray(rawReportOrReports) ? rawReportOrReports : [rawReportOrReports];
  const rulesMap = new Map();
  const ruleIndexMap = new Map();
  const results = [];

  for (let idx = 0; idx < list.length; idx++) {
    let rep = normalizeReport(list[idx]);
    if (programIdOverride) rep.programId = programIdOverride;
    if (shouldRedact) rep = normalizeReport(redactReport(rep).report);

    const prog = getProgram(rep.programId);
    const cv = calculateCVSS31(rep.cvss);
    const cv4 = rep.cvss4 && parseVector40(rep.cvss4) ? calculateCVSS40(rep.cvss4) : null;
    const lint = lintReport(rep, prog.id);
    const vec = Object.hasOwn(VECTORS, rep.vector) ? VECTORS[rep.vector] : VECTORS.offsec;

    const cwes = _sExtractCwes([rep.cwe]);
    const cves = _sExtractCves([rep.cve]);
    const ruleId = rep.sarifSource?.ruleId || cwes[0] || rep.reportId || `BRS-${idx + 1}`;

    if (!rulesMap.has(ruleId)) {
      ruleIndexMap.set(ruleId, rulesMap.size);
      const ruleTags = Array.from(new Set([
        'security',
        'bounty-report-studio',
        prog.id,
        vec.id,
        ...cwes,
        ...cves,
        ...(rep.kev ? ['CISA-KEV'] : [])
      ]));
      const ruleProps = {
        tags: ruleTags,
        'security-severity': cv4 ? cv4.score : cv.score,
        precision: 'high',
        cvssV3_1: cv.vector,
        cweIds: cwes
      };
      if (cv4) {
        ruleProps.cvssV4_0 = cv4.vector;
        ruleProps.cvssV4_0Score = cv4.scoreNum;
        ruleProps.cvssV4_0Severity = cv4.tier;
        ruleProps.cvssV4_0MacroVector = cv4.macroVector;
      }
      if (rep.kev) ruleProps.kev = true;
      if (rep.epss !== null) ruleProps.epss = rep.epss;

      rulesMap.set(ruleId, {
        id: ruleId,
        name: rep.title.slice(0, 120),
        shortDescription: { text: rep.title },
        fullDescription: { text: rep.tldr || rep.rootCause || rep.title },
        help: {
          text: rep.remediationImmediate || 'Follow recommended remediation in the Bounty Report Studio dossier.'
        },
        defaultConfiguration: { level: _sLevelFromTier(cv4 ? cv4.tier : cv.tier) },
        properties: ruleProps
      });
    }

    const loc = rep.sarifSource?.uri
      ? { uri: rep.sarifSource.uri, startLine: rep.sarifSource.startLine || null }
      : _sParseAssetLocation(rep.asset);

    const physLoc = {
      artifactLocation: { uri: loc.uri }
    };
    if (Number.isInteger(loc.startLine) && loc.startLine >= 1) {
      physLoc.region = { startLine: loc.startLine };
    }

    const fingerprint = sha256Hex(`${rep.reportId}|${prog.id}|${ruleId}|${loc.uri}|${rep.title}`);
    const resultProps = {
      reportId: rep.reportId,
      programId: prog.id,
      programName: prog.name,
      vector: rep.vector,
      cwe: rep.cwe,
      cweIds: cwes,
      cvssV3_1: cv.vector,
      cvssScore: cv.scoreNum,
      severityTier: cv.tier,
      bugcrowdVrt: cv.vrt,
      msrcSeverity: cv.msrc,
      intigritiTier: cv.intigriti,
      readiness: lint.readiness,
      strictPassed: lint.strictPassed,
      researcher: prof.handle || prof.name
    };
    if (cv4) {
      resultProps.cvssV4_0 = cv4.vector;
      resultProps.cvssV4_0Score = cv4.scoreNum;
      resultProps.cvssV4_0Severity = cv4.tier;
      resultProps.cvssV4_0MacroVector = cv4.macroVector;
    }
    if (cves.length) resultProps.cveIds = cves;
    if (rep.kev) resultProps.kev_active = true;
    if (rep.epss !== null) {
      resultProps.epss = rep.epss;
      resultProps.max_epss_percent = Math.round(rep.epss * 10000) / 100;
    }
    if (rep.reproRate) resultProps.reproRate = rep.reproRate;
    if (rep.blastRadius) resultProps.blastRadius = rep.blastRadius;

    const effScore = cv4 ? cv4.scoreNum : cv.scoreNum;
    const effTier = cv4 ? cv4.tier : cv.tier;

    results.push({
      ruleId,
      ruleIndex: ruleIndexMap.get(ruleId),
      level: _sLevelFromTier(effTier),
      rank: Math.round(effScore * 100) / 10,
      message: {
        text: `${rep.title} (${cv.score} ${cv.tier} | ${prog.shortName})${rep.tldr ? ' - ' + rep.tldr : ''}`
      },
      locations: [{ physicalLocation: physLoc }],
      partialFingerprints: {
        'bounty-report-studio/v1': fingerprint
      },
      properties: resultProps
    });
  }

  return {
    $schema: SARIF_SCHEMA_URI,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: 'Bounty Report Studio',
            version: VERSION,
            semanticVersion: VERSION,
            informationUri: 'https://github.com/xonoxitron/bounty-report-studio',
            rules: Array.from(rulesMap.values())
          }
        },
        invocations: [
          {
            executionSuccessful: true
          }
        ],
        results
      }
    ]
  };
}

export function renderSarifJson(rawReportOrReports, rawProfile = DEFAULT_PROFILE, options = {}) {
  return JSON.stringify(renderSarif(rawReportOrReports, rawProfile, options), null, 2) + '\n';
}
