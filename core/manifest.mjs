/**
 * Deterministic Zero-Dependency Cryptographic Evidence Manifest Engine (SHA-256).
 * Pure-JS FIPS 180-4 SHA-256 works identically in Node.js CLI, MCP Server, and Offline Web Studio.
 */

import { DEFAULT_PROFILE, VERSION } from './presets.mjs';
import { isSafeImageDataUrl, normalizeProfile, normalizeReport } from './validate.mjs';
import { redactReport } from './linter.mjs';

export const MANIFEST_SCHEMA_VERSION = 'bounty-report-studio.manifest/v1';

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

const SHA256_INIT = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
]);

function _mUtf8Bytes(input) {
  if (input instanceof Uint8Array) return input;
  if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(String(input ?? ''));
  const s = String(input ?? '');
  const out = [];
  for (let i = 0; i < s.length; i++) {
    let cp = s.charCodeAt(i);
    if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < s.length) {
      const lo = s.charCodeAt(i + 1);
      if (lo >= 0xdc00 && lo <= 0xdfff) {
        cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
        i++;
      }
    }
    if (cp < 0x80) out.push(cp);
    else if (cp < 0x800) out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    else if (cp < 0x10000) out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    else out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
  }
  return new Uint8Array(out);
}

/**
 * Pure-JS FIPS 180-4 SHA-256 returning lowercase 64-char hex digest.
 * Accepts UTF-8 string or Uint8Array; verified 1:1 against Node crypto SHA-256.
 */
export function sha256Hex(input) {
  const bytes = _mUtf8Bytes(input);
  const len = bytes.length;
  const totalLen = (((len + 9) + 63) >> 6) << 6;
  const padded = new Uint8Array(totalLen);
  padded.set(bytes);
  padded[len] = 0x80;

  const view = new DataView(padded.buffer);
  const bitLenHi = Math.floor(len / 0x20000000);
  const bitLenLo = (len << 3) >>> 0;
  view.setUint32(totalLen - 8, bitLenHi, false);
  view.setUint32(totalLen - 4, bitLenLo, false);

  const H = new Uint32Array(SHA256_INIT);
  const W = new Uint32Array(64);

  for (let off = 0; off < totalLen; off += 64) {
    for (let t = 0; t < 16; t++) {
      W[t] = view.getUint32(off + (t << 2), false);
    }
    for (let t = 16; t < 64; t++) {
      const w15 = W[t - 15];
      const w2 = W[t - 2];
      const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
      const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
      W[t] = (W[t - 16] + s0 + W[t - 7] + s1) >>> 0;
    }

    let a = H[0], b = H[1], c = H[2], d = H[3];
    let e = H[4], f = H[5], g = H[6], h = H[7];

    for (let t = 0; t < 64; t++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[t] + W[t]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }

    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
    H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
    H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }

  let hex = '';
  for (let i = 0; i < 8; i++) {
    hex += H[i].toString(16).padStart(8, '0');
  }
  return hex;
}

/**
 * Deterministic canonical JSON serialization with recursively sorted object keys.
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(v => (v === undefined ? 'null' : canonicalJson(v))).join(',') + ']';
  const keys = Object.keys(value).sort();
  const pairs = [];
  for (const k of keys) {
    const v = value[k];
    if (v === undefined) continue;
    pairs.push(JSON.stringify(k) + ':' + canonicalJson(v));
  }
  return '{' + pairs.join(',') + '}';
}

function _mDecodeBase64(b64) {
  if (typeof Buffer !== 'undefined') {
    const buf = Buffer.from(b64, 'base64');
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }
  if (typeof atob === 'function') {
    const bin = atob(b64);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }
  return _mUtf8Bytes(b64);
}

function _mParseExhibitDigest(dataUrl) {
  const m = /^data:(image\/(?:png|jpe?g|webp|gif));base64,([A-Za-z0-9+/]+={0,2})$/i.exec(String(dataUrl || ''));
  if (m) {
    const raw = _mDecodeBase64(m[2]);
    return { mimeType: m[1].toLowerCase(), bytes: raw.length, sha256: sha256Hex(raw) };
  }
  const raw = _mUtf8Bytes(String(dataUrl || ''));
  return { mimeType: 'application/octet-stream', bytes: raw.length, sha256: sha256Hex(raw) };
}

function _mComputeBundleDigest(body) {
  return sha256Hex(canonicalJson({
    schemaVersion: body.schemaVersion,
    algorithm: body.algorithm,
    reportId: body.reportId,
    programId: body.programId,
    reportSha256: body.reportSha256,
    pocs: body.pocs,
    evidence: body.evidence,
    attachments: body.attachments
  }));
}

/**
 * Build a deterministic SHA-256 cryptographic evidence manifest covering the canonical report,
 * all PoC blocks, all visual exhibits, and optional external attachment descriptors.
 */
export function buildEvidenceManifest(rawReport, rawProfile = DEFAULT_PROFILE, options = {}) {
  const opts = options && typeof options === 'object' && !Array.isArray(options) ? options : {};
  const shouldRedact = opts.redact === true;
  const normalized = normalizeReport(rawReport);
  const effective = shouldRedact ? normalizeReport(redactReport(normalized).report) : normalized;
  const prof = normalizeProfile(rawProfile);

  const canonicalRep = canonicalJson(effective);
  const reportBytes = _mUtf8Bytes(canonicalRep);
  const reportSha256 = sha256Hex(reportBytes);

  const pocs = (effective.pocs || []).map((p, idx) => {
    const codeBytes = _mUtf8Bytes(String(p.code || ''));
    return {
      index: idx,
      label: String(p.label || 'Proof of Concept'),
      lang: String(p.lang || 'text'),
      bytes: codeBytes.length,
      sha256: sha256Hex(codeBytes)
    };
  });

  const evidence = (effective.evidence || [])
    .filter(ev => ev && isSafeImageDataUrl(ev.dataUrl))
    .map((ev, idx) => {
      const info = _mParseExhibitDigest(ev.dataUrl);
      return {
        index: idx,
        figId: `FIG-${String(idx + 1).padStart(2, '0')}`,
        caption: String(ev.caption || ''),
        redacted: !!ev.redacted,
        mimeType: info.mimeType,
        bytes: info.bytes,
        sha256: info.sha256
      };
    });

  const rawAttachments = Array.isArray(opts.attachments) ? opts.attachments : [];
  const attachments = [];
  for (const att of rawAttachments) {
    if (!att || typeof att !== 'object' || Array.isArray(att)) continue;
    const name = String(att.name || '').replace(/[\r\n\0]+/g, '').trim();
    if (!name) continue;
    if (att.data instanceof Uint8Array || typeof att.data === 'string') {
      const bytes = _mUtf8Bytes(att.data);
      attachments.push({ name, bytes: bytes.length, sha256: sha256Hex(bytes) });
    } else if (typeof att.sha256 === 'string' && /^[a-f0-9]{64}$/i.test(att.sha256) && Number.isInteger(att.bytes) && att.bytes >= 0) {
      attachments.push({ name, bytes: att.bytes, sha256: att.sha256.toLowerCase() });
    }
  }
  attachments.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

  const body = {
    schemaVersion: MANIFEST_SCHEMA_VERSION,
    tool: `Bounty Report Studio v${VERSION}`,
    algorithm: 'SHA-256',
    reportId: effective.reportId,
    programId: effective.programId,
    dateUtc: effective.dateUtc,
    researcher: prof.handle || prof.name || 'anonymous',
    reportBytes: reportBytes.length,
    reportSha256,
    pocs,
    evidence,
    attachments
  };

  return {
    ...body,
    bundleDigest: _mComputeBundleDigest(body)
  };
}

/**
 * Deterministically verify a finding report (and optional attachments) against a SHA-256 evidence manifest.
 */
export function verifyEvidenceManifest(manifest, rawReport, options = {}) {
  const mismatches = [];
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    return { valid: false, mismatches: ['Manifest must be a plain JSON object.'], computedBundleDigest: '' };
  }
  if (manifest.schemaVersion !== MANIFEST_SCHEMA_VERSION) {
    mismatches.push(`Unsupported schemaVersion "${manifest.schemaVersion}" (expected "${MANIFEST_SCHEMA_VERSION}").`);
  }
  if (manifest.algorithm !== 'SHA-256') {
    mismatches.push(`Unsupported algorithm "${manifest.algorithm}" (expected "SHA-256").`);
  }

  const opts = options && typeof options === 'object' && !Array.isArray(options) ? options : {};
  const computed = buildEvidenceManifest(rawReport, DEFAULT_PROFILE, {
    redact: false,
    attachments: Array.isArray(opts.attachments) ? opts.attachments : manifest.attachments
  });

  if (manifest.reportSha256 !== computed.reportSha256) {
    mismatches.push(`reportSha256 mismatch: expected ${manifest.reportSha256}, computed ${computed.reportSha256}`);
  }
  if (manifest.reportId !== computed.reportId) {
    mismatches.push(`reportId mismatch: expected "${manifest.reportId}", computed "${computed.reportId}"`);
  }
  if (manifest.programId !== computed.programId) {
    mismatches.push(`programId mismatch: expected "${manifest.programId}", computed "${computed.programId}"`);
  }

  const mPocs = Array.isArray(manifest.pocs) ? manifest.pocs : [];
  if (mPocs.length !== computed.pocs.length) {
    mismatches.push(`PoC count mismatch: manifest has ${mPocs.length}, report has ${computed.pocs.length}`);
  } else {
    for (let i = 0; i < computed.pocs.length; i++) {
      if (mPocs[i]?.sha256 !== computed.pocs[i].sha256) {
        mismatches.push(`PoC[${i}] SHA-256 mismatch: expected ${mPocs[i]?.sha256}, computed ${computed.pocs[i].sha256}`);
      }
    }
  }

  const mEv = Array.isArray(manifest.evidence) ? manifest.evidence : [];
  if (mEv.length !== computed.evidence.length) {
    mismatches.push(`Evidence exhibit count mismatch: manifest has ${mEv.length}, report has ${computed.evidence.length}`);
  } else {
    for (let i = 0; i < computed.evidence.length; i++) {
      if (mEv[i]?.sha256 !== computed.evidence[i].sha256) {
        mismatches.push(`Evidence[${i}] (${computed.evidence[i].figId}) SHA-256 mismatch`);
      }
    }
  }

  if (Array.isArray(opts.attachments)) {
    const mAtt = Array.isArray(manifest.attachments) ? manifest.attachments : [];
    if (mAtt.length !== computed.attachments.length) {
      mismatches.push(`Attachment count mismatch: manifest has ${mAtt.length}, provided ${computed.attachments.length}`);
    } else {
      for (let i = 0; i < computed.attachments.length; i++) {
        if (mAtt[i]?.name !== computed.attachments[i].name || mAtt[i]?.sha256 !== computed.attachments[i].sha256) {
          mismatches.push(`Attachment[${i}] ("${computed.attachments[i].name}") SHA-256 mismatch`);
        }
      }
    }
  }

  if (manifest.bundleDigest !== computed.bundleDigest) {
    mismatches.push(`bundleDigest mismatch: expected ${manifest.bundleDigest}, computed ${computed.bundleDigest}`);
  }

  return {
    valid: mismatches.length === 0,
    mismatches,
    computedBundleDigest: computed.bundleDigest
  };
}
