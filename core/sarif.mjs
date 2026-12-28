/**
 * Native Zero-Dependency OASIS SARIF 2.1.0 Bi-Directional Interoperability Engine.
 *
 * - Importer: Converts SARIF 2.1.0 payloads from BORESIGHT, METAMORPH, IRONFORGE,
 *   SHEARWALL, Semgrep, CodeQL, Trivy, or Nuclei into schema-validated, auto-redacted,
 *   CVSS-scored Bounty Report Studio disclosure drafts (preserving CWE, CVE, KEV, EPSS,
 *   CVSS v3.1 / v4.0, taint codeFlows, and suggested fixes).
 * - Exporter: Compiles validated Bounty Report Studio finding(s) into deterministic
 *   OASIS SARIF 2.1.0 JSON for downstream security control planes and GitHub Code Scanning.
 */

import { calculateCVSS31, parseVector31, parseVector40 } from './cvss31.mjs';
import { PROGRAMS, getProgram } from './programs.mjs';
import { DEFAULT_PROFILE, VECTORS, VERSION } from './presets.mjs';
import { lintReport, redactReport } from './linter.mjs';
import { normalizeProfile, normalizeReport, sanitizeCodeLang, validateReport } from './validate.mjs';
import { sha256Hex } from './manifest.mjs';

export const SARIF_SCHEMA_URI = 'https://json.schemastore.org/sarif-2.1.0.json';
export const SARIF_VERSION = '2.1.0';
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

function _sCvss31FromCvss40(parsed40) {
  const m = parsed40.metrics;
  const scopeChanged = m.SC !== 'N' || m.SI !== 'N' || m.SA !== 'N';
  return {
    AV: m.AV,
    AC: m.AC,
    PR: m.PR,
    UI: m.UI === 'N' ? 'N' : 'R',
    S: scopeChanged ? 'C' : 'U',
    C: _sMaxCia(m.VC, m.SC),
    I: _sMaxCia(m.VI, m.SI),
    A: _sMaxCia(m.VA, m.SA)
  };
}

function _sCvss31FromScoreOrLevel(scoreNum, level) {
  if (Number.isFinite(scoreNum) && scoreNum > 0) {
    if (scoreNum >= 9.0) return { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H' };
    if (scoreNum >= 7.0) return { AV: 'N', AC: 'L', PR: 'L', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'N' };
    if (scoreNum >= 4.0) return { AV: 'N', AC: 'L', PR: 'L', UI: 'N', S: 'U', C: 'L', I: 'L', A: 'N' };
    return { AV: 'L', AC: 'H', PR: 'L', UI: 'R', S: 'U', C: 'L', I: 'N', A: 'N' };
  }
  const lv = String(level || '').toLowerCase();
  if (lv === 'error') return { AV: 'N', AC: 'L', PR: 'L', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'N' };
  if (lv === 'warning') return { AV: 'N', AC: 'L', PR: 'L', UI: 'N', S: 'U', C: 'L', I: 'L', A: 'N' };
  return { AV: 'L', AC: 'H', PR: 'L', UI: 'R', S: 'U', C: 'L', I: 'N', A: 'N' };
}

function _sInferVector(cwes, tags, uri, toolName, textBlob) {
  const lower = `${toolName} ${tags.join(' ')} ${uri} ${textBlob}`.toLowerCase();
  if (/\.(?:sol|vy|circom|nr|cairo)\b/.test(lower) || /\b(?:zkp|snark|stark|solidity|smart contract|ecdsa|ed25519|cryptograph|nullifier)\b/.test(lower)) {
    return 'crypto';
  }
  if (/\b(?:prompt injection|llm\d{2}|agentic|mcp|jailbreak|tool misuse|rag|indirect prompt)\b/.test(lower)) {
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

function _sParseEpss(props, ruleProps) {
  const rawPct = props.max_epss_percent ?? props.epss_percent ?? ruleProps.max_epss_percent;
  if (typeof rawPct === 'number' && Number.isFinite(rawPct) && rawPct >= 0) {
    const ratio = rawPct > 1 ? rawPct / 100 : rawPct;
    return Math.min(1, Math.max(0, Math.round(ratio * 100000) / 100000));
  }
  const rawScore = props.epss ?? props.epssScore ?? props.epss_score ?? ruleProps.epss;
  if (typeof rawScore === 'number' && Number.isFinite(rawScore) && rawScore >= 0) {
    const ratio = rawScore > 1 ? rawScore / 100 : rawScore;
    return Math.min(1, Math.max(0, Math.round(ratio * 100000) / 100000));
  }
  return null;
}

function _sParseNumericScore(v) {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (typeof v === 'string' && v.trim() !== '') {
    const n = Number(v.trim());
    if (Number.isFinite(n)) return n;
  }
  return NaN;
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
  let maxCvss = 0;

  for (const run of doc.runs) {
    if (!_sIsObj(run)) continue;
    const driver = _sIsObj(run?.tool?.driver) ? run.tool.driver : {};
    const toolName = _sStr(driver.name) || 'SARIF Scanner';
    const toolVersion = _sStr(driver.version);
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
      // Skip suppressed or explicit non-issue kinds
      if (res.kind && res.kind !== 'fail' && res.kind !== 'open' && res.kind !== 'review') {
        skipped++;
        continue;
      }
      if (Array.isArray(res.suppressions) && res.suppressions.length > 0) {
        skipped++;
        continue;
      }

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

      const cweSources = [
        ruleId,
        _sStr(rProps.cwe),
        _sStr(ruleProps.cwe),
        ...(Array.isArray(rProps.cweIds) ? rProps.cweIds.map(_sStr) : []),
        ...(Array.isArray(ruleProps.cweIds) ? ruleProps.cweIds.map(_sStr) : []),
        ...tags
      ];
      const cwes = _sExtractCwes(cweSources);
      const cveSources = [
        ruleId,
        _sStr(rProps.cveId),
        _sStr(rProps.cve),
        _sMsg(res.message),
        ...tags
      ];
      const cves = _sExtractCves(cveSources);

      const kev = Boolean(rProps.kev_active === true || rProps.kev === true || rProps.cisaKev === true || ruleProps.kev === true);
      if (kev) kevCount++;
      const epss = _sParseEpss(rProps, ruleProps);

      // Extract CVSS v4.0 and v3.1
      const rawCvss4 = _sStr(
        (typeof rProps.cvssV4_0 === 'string' ? rProps.cvssV4_0 : rProps.cvssV4_0?.vectorString)
        || (typeof ruleProps.cvssV4_0 === 'string' ? ruleProps.cvssV4_0 : ruleProps.cvssV4_0?.vectorString)
        || rProps.cvss4
        || ruleProps.cvss4
      );
      const parsed40 = rawCvss4 ? parseVector40(rawCvss4) : null;

      const rawCvss31 = _sStr(
        (typeof rProps.cvssV3_1 === 'string' ? rProps.cvssV3_1 : rProps.cvssV3_1?.vectorString)
        || (typeof ruleProps.cvssV3_1 === 'string' ? ruleProps.cvssV3_1 : ruleProps.cvssV3_1?.vectorString)
        || rProps.cvss
        || ruleProps.cvss
      );
      const parsed31 = rawCvss31 ? parseVector31(rawCvss31) : null;

      const scoreHint = [
        _sParseNumericScore(rProps.max_cvss),
        _sParseNumericScore(rProps.cvssV4_0?.baseScore),
        _sParseNumericScore(rProps['security-severity']),
        _sParseNumericScore(ruleProps['security-severity']),
        Number.isFinite(res.rank) ? res.rank / 10 : NaN
      ].find(n => Number.isFinite(n) && n >= 0 && n <= 10);

      const cvssMetrics = parsed31
        || (parsed40 ? _sCvss31FromCvss40(parsed40) : _sCvss31FromScoreOrLevel(scoreHint, level));
      const cvCalc = calculateCVSS31(cvssMetrics);
      if (cvCalc.scoreNum > maxCvss) maxCvss = cvCalc.scoreNum;

      // Primary location + snippet
      const loc0 = Array.isArray(res.locations) && _sIsObj(res.locations[0]) ? res.locations[0] : null;
      const phys = _sIsObj(loc0?.physicalLocation) ? loc0.physicalLocation : null;
      const uri = _sStr(phys?.artifactLocation?.uri) || _sStr(rProps.target) || 'target-asset';
      const startLine = Number.isInteger(phys?.region?.startLine) && phys.region.startLine >= 1 ? phys.region.startLine : null;
      const endLine = Number.isInteger(phys?.region?.endLine) && phys.region.endLine >= 1 ? phys.region.endLine : null;
      const snippet = _sStr(phys?.region?.snippet?.text || phys?.contextRegion?.snippet?.text);
      const assetLocation = startLine ? `${uri}:${startLine}` : uri;

      const msgText = _sMsg(res.message);
      const ruleShort = _sMsg(rule.shortDescription) || _sStr(rule.name);
      const ruleFull = _sMsg(rule.fullDescription) || _sMsg(rule.help);
      const rawTitleBase = ruleShort || msgText || ruleId;
      let title = rawTitleBase.replace(/[\r\n]+/g, ' ').trim();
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
        || res.partialFingerprints?.['primaryLocationLineHash']
        || res.partialFingerprints?.['bounty-report-studio/v1']
        || res.fingerprints?.['primaryLocationLineHash']
        || rProps.boresight_fingerprint
      ) || sha256Hex(`${toolName}|${ruleId}|${assetLocation}|${msgText}`).slice(0, 24);

      const tldrParts = [
        msgText || ruleShort || `Finding ${ruleId} reported by ${toolName} at ${assetLocation}.`
      ];
      if (tldrParts[0].length < 45) {
        tldrParts.push(`Detected by ${toolName}${toolVersion ? ` v${toolVersion}` : ''} at ${assetLocation} under rule ${ruleId} (severity baseline ${cvCalc.score} ${cvCalc.tier}).`);
      }

      const boundaryLines = [
        `Trust Boundary Crossed: Untrusted input or unhardened configuration reaches ${assetLocation} (${ruleId}).`,
        `Source Analyzer: ${toolName}${toolVersion ? ` v${toolVersion}` : ''} (SARIF 2.1.0 level: ${level || 'warning'})`
      ];
      if (flowSteps.length) {
        boundaryLines.push('Observed Taint / Execution Flow:');
        for (const fsLine of flowSteps.slice(0, 6)) {
          boundaryLines.push(`  -> ${fsLine.slice(0, 60)}`);
        }
      } else {
        boundaryLines.push(`  [Input] -> ${assetLocation.slice(0, 50)}`);
      }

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
            `Reproduce the vulnerable path (${msgText || ruleId}) in an isolated local or authorized staging environment.`,
            'Capture sanitized verification evidence confirming exact impact without touching third-party data.'
          ];

      const pocCode = snippet
        ? `// Imported SARIF 2.1.0 snippet (${assetLocation}${endLine && endLine !== startLine ? `-${endLine}` : ''})\n${snippet}`
        : [
            `# SARIF 2.1.0 Finding Reference (${toolName}${toolVersion ? ` v${toolVersion}` : ''})`,
            `rule_id: ${ruleId}`,
            `location: ${assetLocation}`,
            `level: ${level}`,
            `fingerprint: ${fingerprint}`,
            `message: ${msgText || ruleShort || ruleId}`
          ].join('\n');

      const reproRate = typeof rProps.chainReliability === 'number' && Number.isFinite(rProps.chainReliability)
        ? `${Math.round(rProps.chainReliability * 100)}% observed reliability (imported from ${toolName})`
        : `Pending manual verification (imported from ${toolName} SARIF 2.1.0)`;

      const intelMeta = [];
      if (cves.length) intelMeta.push(`CVE: ${cves.join(', ')}`);
      if (kev) intelMeta.push('CISA KEV: LISTED (Actively Exploited)');
      if (epss !== null) intelMeta.push(`EPSS: ${(epss * 100).toFixed(2)}%`);
      if (rProps.boresight_priority) intelMeta.push(`BORESIGHT Priority: ${rProps.boresight_priority}`);
      if (rProps.exploitRung !== undefined) intelMeta.push(`METAMORPH Exploit Rung: ${rProps.exploitRung}`);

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
        blastRadius: kev ? 'Actively Exploited (CISA KEV) / Verify Scope Impact' : 'Verify Tenant / Component Blast Radius',
        title,
        tldr: tldrParts.join(' '),
        boundary: boundaryLines.join('\n'),
        provenImpact: `Imported from ${toolName} SARIF 2.1.0 (${ruleId} at ${assetLocation}). Replace this draft text with strictly verified canary impact from researcher-owned test assets.${intelMeta.length ? '\nThreat Intelligence: ' + intelMeta.join(' | ') : ''}`,
        businessImpact: `Baseline severity ${cvCalc.score} (${cvCalc.tier}, ${cvCalc.vrt}). Document concrete confidentiality, integrity, availability, or compliance impact after verification.`,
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
        remediationImmediate: fixes.immediate || _sStr(rule.helpUri ? `Apply vendor/analyzer remediation guidance (${rule.helpUri}).` : 'Apply targeted input validation, authorization, or hardening control at the affected boundary.'),
        remediationDiff: fixes.diff,
        remediationArch: `Add regression test coverage for ${ruleId} and keep automated ${toolName} SARIF 2.1.0 scanning enabled in CI.`,
        cvss: cvCalc.metrics,
        cvssNotes: {
          AV: `Baseline derived from ${toolName} SARIF import (verify attack vector manually).`,
          AC: 'Baseline complexity estimate from SARIF severity (verify preconditions).',
          PR: 'Baseline privilege estimate (confirm exact role required).',
          UI: 'Baseline user interaction estimate (confirm zero-click vs interaction).',
          S: cvCalc.metrics.S === 'C'
            ? 'Scope marked Changed from imported CVSS metadata; confirm both affected security authorities.'
            : 'Impact scoped to target component unless cross-boundary pivot is proven.',
          C: 'Baseline confidentiality impact from imported severity.',
          I: 'Baseline integrity impact from imported severity.',
          A: 'Baseline availability impact from imported severity.'
        },
        cvss4: parsed40 ? parsed40.vector : '',
        timeline: [
          { date: nowUtc, event: `Imported finding ${ruleId} from ${toolName} OASIS SARIF 2.1.0 report.` }
        ],
        sarifSource: {
          toolName,
          toolVersion,
          ruleId,
          level,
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
  const results = [];

  for (let idx = 0; idx < list.length; idx++) {
    let rep = normalizeReport(list[idx]);
    if (programIdOverride) rep.programId = programIdOverride;
    if (shouldRedact) rep = normalizeReport(redactReport(rep).report);

    const prog = getProgram(rep.programId);
    const cv = calculateCVSS31(rep.cvss);
    const lint = lintReport(rep, prog.id);
    const vec = Object.hasOwn(VECTORS, rep.vector) ? VECTORS[rep.vector] : VECTORS.offsec;

    const cwes = _sExtractCwes([rep.cwe]);
    const cves = _sExtractCves([rep.cve]);
    const ruleId = rep.sarifSource?.ruleId || cwes[0] || rep.reportId || `BRS-${idx + 1}`;

    if (!rulesMap.has(ruleId)) {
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
        'security-severity': cv.score,
        precision: 'high',
        cvssV3_1: cv.vector,
        cweIds: cwes
      };
      if (rep.cvss4) ruleProps.cvssV4_0 = rep.cvss4;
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
        defaultConfiguration: { level: _sLevelFromTier(cv.tier) },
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
    if (rep.cvss4) resultProps.cvssV4_0 = rep.cvss4;
    if (cves.length) resultProps.cveIds = cves;
    if (rep.kev) resultProps.kev_active = true;
    if (rep.epss !== null) {
      resultProps.epss = rep.epss;
      resultProps.max_epss_percent = Math.round(rep.epss * 10000) / 100;
    }
    if (rep.reproRate) resultProps.reproRate = rep.reproRate;
    if (rep.blastRadius) resultProps.blastRadius = rep.blastRadius;

    results.push({
      ruleId,
      level: _sLevelFromTier(cv.tier),
      rank: Math.round(cv.scoreNum * 100) / 10,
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
            informationUri: 'https://github.com/xonoxitron/bounty-report-studio',
            rules: Array.from(rulesMap.values())
          }
        },
        results
      }
    ]
  };
}

export function renderSarifJson(rawReportOrReports, rawProfile = DEFAULT_PROFILE, options = {}) {
  return JSON.stringify(renderSarif(rawReportOrReports, rawProfile, options), null, 2) + '\n';
}
