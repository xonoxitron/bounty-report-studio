/**
 * Shared Zero-Dependency Renderers for:
 *  1. Platform-Native Markdown (all 12 bug bounty programs, table/fence/inline-code safe)
 *  2. Customizable V4 Dossier Inner HTML & CSS (Dark/Light, 5 Palettes + Custom Accent, 3 Fonts, Mobile & Print Safe)
 *  3. Standalone Zero-JS Offline HTML Dossier (printable directly to full-bleed A4 PDF)
 *  4. Program-Aware LLM / Agent Vulnerability Disclosure Prompt (Markdown & JSON modes, redaction-first)
 */

import { CVSS31_DEF, calculateCVSS31 } from './cvss31.mjs';
import { calculateCVSS40, parseVector40 } from './cvss40.mjs';
import { getProgram } from './programs.mjs';
import {
  BUILTIN_AVATARS,
  DEFAULT_PROFILE,
  GLIDER_DARK_SVG,
  GLIDER_LIGHT_SVG,
  PALETTES,
  VECTORS
} from './presets.mjs';
import { isSafeImageDataUrl, normalizeProfile, normalizeReport, sanitizeCodeLang } from './validate.mjs';
import { GATE_ITEMS, redactReport } from './linter.mjs';

export function escHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function escMdCell(s) {
  return String(s ?? '')
    .replace(/[\r\n]+/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .trim();
}

export function escMdCode(s) {
  const clean = escMdCell(s);
  let maxRun = 0;
  let cur = 0;
  for (let i = 0; i < clean.length; i++) {
    if (clean.charCodeAt(i) === 96) {
      cur++;
      if (cur > maxRun) maxRun = cur;
    } else {
      cur = 0;
    }
  }
  const delim = '`'.repeat(maxRun + 1);
  const pad = (clean.startsWith('`') || clean.endsWith('`') || (clean.startsWith(' ') && clean.endsWith(' '))) ? ' ' : '';
  return `${delim}${pad}${clean}${pad}${delim}`;
}

export function fenceFor(code) {
  const s = String(code ?? '');
  let maxLen = 2;
  let cur = 0;
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) === 96) {
      cur++;
      if (cur > maxLen) maxLen = cur;
    } else {
      cur = 0;
    }
  }
  return '`'.repeat(maxLen + 1);
}

export function hexToRgba(hex, alpha) {
  const m = /^#?([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(hex || '');
  if (!m) return `rgba(252,188,78,${alpha})`;
  return `rgba(${parseInt(m[1], 16)},${parseInt(m[2], 16)},${parseInt(m[3], 16)},${alpha})`;
}

const VEC_COLOR_KEY = Object.assign(Object.create(null), { ai: 'v', offsec: 'a', re_hw: 'g', crypto: 'c' });

export function resolveThemeVars(profile, vector, theme) {
  const p = normalizeProfile(profile);
  const pal = Object.hasOwn(PALETTES, p.palette) ? PALETTES[p.palette] : PALETTES.v4_prism;
  const set = theme === 'light' ? pal.light : pal.dark;
  const vecKey = (typeof vector === 'string' && Object.hasOwn(VEC_COLOR_KEY, vector)) ? VEC_COLOR_KEY[vector] : 'a';
  const acc = p.customAccent || set[vecKey];
  const headingStack = p.headingFont === 'sans'
    ? 'system-ui,-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif'
    : p.headingFont === 'mono'
    ? 'ui-monospace,SFMono-Regular,Menlo,Consolas,monospace'
    : 'DotGothic16,monospace';

  return {
    v: set.v,
    a: set.a,
    g: set.g,
    c: set.c,
    r: set.r,
    prism: p.customAccent
      ? `linear-gradient(90deg,${hexToRgba(p.customAccent, 0.85)} 0%,${hexToRgba(set.c, 0.55)} 60%,${hexToRgba(set.g, 0.45)} 100%)`
      : set.prism,
    acc,
    accDim: hexToRgba(acc, 0.46),
    accBg: hexToRgba(acc, theme === 'light' ? 0.065 : 0.085),
    headingStack
  };
}

export function resolveAvatarSrc(profile) {
  const p = normalizeProfile(profile);
  if (p.avatarDataUrl && isSafeImageDataUrl(p.avatarDataUrl)) return p.avatarDataUrl;
  return Object.hasOwn(BUILTIN_AVATARS, p.avatarStyle) ? BUILTIN_AVATARS[p.avatarStyle] : BUILTIN_AVATARS.prism_glider;
}

export function formatCodeHtml(code, lang) {
  const lines = String(code || '').split('\n');
  if (lang === 'diff') {
    return lines.map(l => {
      const e = escHtml(l);
      if (l.startsWith('+++') || l.startsWith('---') || l.startsWith('@@')) return `<span class="d-diff-hdr">${e}</span>`;
      if (l.startsWith('+')) return `<span class="d-diff-add">${e}</span>`;
      if (l.startsWith('-')) return `<span class="d-diff-del">${e}</span>`;
      return e;
    }).join('\n');
  }
  if (lang === 'http') {
    let inBody = false;
    return lines.map((l, idx) => {
      if (!inBody && l.trim() === '') {
        inBody = true;
        return '';
      }
      const e = escHtml(l);
      if (inBody) return e;
      if (idx === 0 && /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|HTTP\/)/i.test(l)) {
        return `<span class="d-diff-hdr">${e}</span>`;
      }
      const m = l.match(/^([A-Za-z0-9-]+):(.*)$/);
      if (m) return `<span class="d-diff-add">${escHtml(m[1])}:</span>${escHtml(m[2])}`;
      return e;
    }).join('\n');
  }
  return escHtml(code || '');
}

export const DOSSIER_CSS = `
.dossier{
  --d-bg:#000000;
  --d-surf:#08080d;
  --d-code:#0c0c13;
  --d-fg:#f4f4f4;
  --d-body:#cccccc;
  --d-muted:#9494a0;
  --d-line:#2b2b33;
  --d-line-soft:#1c1c24;
  --d-v:#c260ff;
  --d-a:#fcbc4e;
  --d-g:#44f292;
  --d-c:#48d8fc;
  --d-r:#ff5c5c;
  --d-acc:var(--d-a);
  --d-acc-dim:rgba(252,188,78,.46);
  --d-acc-bg:rgba(252,188,78,.085);
  --d-prism:linear-gradient(90deg,rgba(194,96,255,.78) 0%,rgba(72,216,252,.66) 36%,rgba(68,242,146,.66) 70%,rgba(252,188,78,.58) 100%);
  --d-head:DotGothic16,monospace;
  background:var(--d-bg);
  color:var(--d-fg);
  font-family:var(--mono);
  width:100%;
  max-width:860px;
  margin:0 auto;
  padding:34px 36px 38px;
  border:1px solid var(--d-line);
  position:relative;
  box-shadow:0 24px 60px rgba(0,0,0,.65);
  -webkit-print-color-adjust:exact;
  print-color-adjust:exact;
}
.dossier[data-theme="light"]{
  --d-bg:#ffffff;
  --d-surf:#f7f7fa;
  --d-code:#f3f4f8;
  --d-fg:#0b0b10;
  --d-body:#23232c;
  --d-muted:#555566;
  --d-line:#d4d4de;
  --d-line-soft:#e6e6ee;
  box-shadow:0 16px 40px rgba(0,0,0,.35);
}
.d-top-rail{
  display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:6px 14px;
  padding-bottom:12px;margin-bottom:18px;
  border-bottom:1px solid transparent;border-image:var(--d-prism) 1;
  font-size:9.5px;letter-spacing:.15em;color:var(--d-muted);text-transform:uppercase;
}
.d-top-rail b{color:var(--d-fg);font-weight:600}
.d-class-tag{color:var(--d-acc);font-weight:600}
.d-masthead{
  display:grid;grid-template-columns:minmax(0,1fr) auto;gap:18px;align-items:center;
  padding-bottom:18px;border-bottom:1px solid var(--d-line);
}
.d-researcher{display:flex;align-items:center;gap:14px;min-width:0}
.d-researcher > div{min-width:0}
.d-avatar{
  width:46px;height:46px;border-radius:50%;object-fit:cover;flex:0 0 auto;
  border:1px solid var(--d-acc-dim);padding:2px;background:var(--d-bg);
}
.d-r-name{font-family:var(--d-head);font-size:17px;letter-spacing:.05em;color:var(--d-fg);line-height:1.18;overflow-wrap:anywhere}
.d-r-handle{font-family:var(--mono);font-size:10px;color:var(--d-muted);letter-spacing:.1em;margin-left:6px}
.d-r-meta{font-size:10.5px;color:var(--d-muted);margin-top:4px;letter-spacing:.05em;overflow-wrap:anywhere}
.d-r-meta span{color:var(--d-body)}
.d-sev-box{
  display:flex;align-items:center;gap:12px;
  border:1px solid var(--d-sev-border,var(--d-acc-dim));
  background:var(--d-sev-bg,var(--d-acc-bg));
  padding:8px 13px;
}
.d-sev-score{
  font-family:var(--d-head);font-size:24px;line-height:1;color:var(--d-sev-fg,var(--d-fg));
  font-variant-numeric:tabular-nums;
}
.d-sev-meta{display:flex;flex-direction:column;gap:2px}
.d-sev-tier{font-family:var(--d-head);font-size:11px;letter-spacing:.13em;color:var(--d-sev-fg,var(--d-fg))}
.d-sev-sub{font-size:9.5px;color:var(--d-muted);letter-spacing:.07em}
.d-sev-critical{--d-sev-fg:var(--d-r);--d-sev-border:color-mix(in srgb,var(--d-r) 56%,transparent);--d-sev-bg:color-mix(in srgb,var(--d-r) 9%,transparent)}
.d-sev-high{--d-sev-fg:var(--d-a);--d-sev-border:color-mix(in srgb,var(--d-a) 56%,transparent);--d-sev-bg:color-mix(in srgb,var(--d-a) 9%,transparent)}
.d-sev-medium{--d-sev-fg:var(--d-c);--d-sev-border:color-mix(in srgb,var(--d-c) 54%,transparent);--d-sev-bg:color-mix(in srgb,var(--d-c) 8%,transparent)}
.d-sev-low{--d-sev-fg:var(--d-g);--d-sev-border:color-mix(in srgb,var(--d-g) 52%,transparent);--d-sev-bg:color-mix(in srgb,var(--d-g) 8%,transparent)}
.d-sev-none{--d-sev-fg:var(--d-muted);--d-sev-border:var(--d-line);--d-sev-bg:var(--d-surf)}
.d-title-block{padding:18px 0 16px;border-bottom:1px solid var(--d-line)}
.d-kicker{
  display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;
  font-size:10px;letter-spacing:.14em;color:var(--d-acc);text-transform:uppercase;margin-bottom:8px;
}
.d-title{
  font-family:var(--d-head);font-size:19px;font-weight:400;line-height:1.34;
  letter-spacing:.03em;color:var(--d-fg);overflow-wrap:anywhere;
}
.d-cvss-line{margin-top:10px;display:flex;flex-wrap:wrap;gap:6px 14px;align-items:center;font-size:10.5px;color:var(--d-muted)}
.d-cvss-pill{font-size:10px;padding:2px 8px;border:1px solid var(--d-line);background:var(--d-surf);color:var(--d-fg);letter-spacing:.04em;max-width:100%;overflow-wrap:anywhere}
.d-cvss4-pill{border-color:var(--d-sev-border,var(--d-line));background:var(--d-sev-bg,var(--d-surf))}
.d-cvss4-pill b{color:var(--d-sev-fg,var(--d-fg));font-weight:700}
.d-kev-pill{border-color:color-mix(in srgb,var(--d-r) 65%,transparent);background:color-mix(in srgb,var(--d-r) 12%,transparent);color:var(--d-r);font-weight:700}
.d-meta-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));border-bottom:1px solid var(--d-line)}
.d-meta-cell{padding:9px 12px 9px 0;border-bottom:1px solid var(--d-line-soft);min-width:0}
.d-meta-cell:nth-child(even){padding-left:14px;padding-right:0;border-left:1px solid var(--d-line-soft)}
.d-meta-cell:nth-last-child(-n+2){border-bottom:none}
.d-meta-k{font-size:9px;letter-spacing:.15em;color:var(--d-muted);text-transform:uppercase;margin-bottom:3px}
.d-meta-v{font-size:11.2px;color:var(--d-fg);line-height:1.42;overflow-wrap:anywhere}
.d-sec{display:grid;grid-template-columns:112px minmax(0,1fr);gap:16px;padding:18px 0;border-bottom:1px solid var(--d-line)}
.d-sec-off{padding-top:2px}
.d-off-hex{font-size:10px;letter-spacing:.12em;color:var(--d-acc);display:block;font-variant-numeric:tabular-nums}
.d-off-sym{font-family:var(--d-head);font-size:11.5px;letter-spacing:.05em;color:var(--d-fg);display:block;margin-top:3px;line-height:1.25}
.d-sec-body{min-width:0}
.d-subh{font-family:var(--d-head);font-size:11.5px;letter-spacing:.09em;text-transform:uppercase;color:var(--d-acc);margin:14px 0 6px}
.d-subh:first-child{margin-top:0}
.d-p{font-size:11.8px;line-height:1.66;color:var(--d-body);white-space:pre-line;overflow-wrap:anywhere;orphans:3;widows:3}
.d-callout{
  border-left:2px solid var(--d-acc);background:var(--d-acc-bg);
  padding:10px 13px;font-size:11.8px;line-height:1.64;color:var(--d-fg);
  white-space:pre-line;overflow-wrap:anywhere;
}
.d-impact-split{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin-bottom:12px}
.d-impact-card{border:1px solid var(--d-line);background:var(--d-surf);padding:11px 12px;min-width:0}
.d-impact-card h2{
  font-family:var(--d-head);font-size:10.5px;font-weight:400;letter-spacing:.1em;text-transform:uppercase;
  color:var(--d-fg);margin-bottom:6px;display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;
}
.d-impact-card.proven{border-color:var(--d-acc-dim)}
.d-impact-card.proven h2{color:var(--d-acc)}
.d-steps{list-style:none;counter-reset:st;display:flex;flex-direction:column;gap:8px}
.d-steps li{
  counter-increment:st;display:grid;grid-template-columns:28px minmax(0,1fr);gap:10px;align-items:start;
  font-size:11.6px;line-height:1.58;color:var(--d-body);min-width:0;overflow-wrap:anywhere;
}
.d-steps li > span{min-width:0;overflow-wrap:anywhere}
.d-steps li::before{
  content:counter(st,decimal-leading-zero);font-family:var(--d-head);font-size:10.5px;color:var(--d-acc);
  border:1px solid var(--d-acc-dim);text-align:center;padding:1px 0;line-height:1.5;
}
.d-code-wrap{margin-top:10px;border:1px solid var(--d-line);background:var(--d-code)}
.d-code-wrap:first-child{margin-top:0}
.d-code-head{
  display:flex;justify-content:space-between;align-items:center;gap:8px;
  padding:5px 10px;border-bottom:1px solid var(--d-line-soft);
  font-size:9.5px;letter-spacing:.12em;color:var(--d-muted);text-transform:uppercase;background:var(--d-surf);
  break-after:avoid;
}
.d-code-head b{color:var(--d-fg);font-weight:500;min-width:0;overflow-wrap:anywhere}
.d-pre{
  padding:11px 12px;font-family:var(--mono);font-size:10.8px;line-height:1.56;
  color:var(--d-fg);white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word;margin:0;
}
.d-diff-add{color:var(--d-g);display:inline}
.d-diff-del{color:var(--d-r);display:inline}
.d-diff-hdr{color:var(--d-c);display:inline}
.d-table{width:100%;border-collapse:collapse;font-size:10.8px;margin-top:8px}
.d-table thead{display:table-header-group}
.d-table tr{break-inside:avoid}
.d-table th,.d-table td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--d-line-soft);vertical-align:top;overflow-wrap:anywhere}
.d-table th{font-size:9.2px;letter-spacing:.13em;text-transform:uppercase;color:var(--d-muted);border-bottom:1px solid var(--d-line);background:var(--d-surf)}
.d-table th.col-metric{width:11%}
.d-table th.col-val{width:27%}
.d-table th.col-ts{width:28%}
.d-table td code{color:var(--d-acc);font-weight:600;white-space:nowrap}
.d-ev-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin-top:8px}
.d-ev-grid.single{grid-template-columns:minmax(0,1fr)}
.d-ev-grid:not(.single) .d-fig:last-child:nth-child(odd){grid-column:1/-1}
.d-fig{border:1px solid var(--d-line);background:var(--d-surf);padding:8px;break-inside:avoid;min-width:0}
.d-fig img{display:block;width:100%;height:auto;max-height:320px;object-fit:contain;background:var(--d-code);border:1px solid var(--d-line-soft)}
.d-fig-cap{display:flex;justify-content:space-between;align-items:baseline;gap:8px;flex-wrap:wrap;margin-top:7px;font-size:10px;line-height:1.45;color:var(--d-body);overflow-wrap:anywhere}
.d-fig-id{font-family:var(--d-head);color:var(--d-acc);letter-spacing:.08em;white-space:nowrap}
.d-redacted-tag{font-size:8.5px;letter-spacing:.1em;padding:1px 5px;border:1px solid var(--d-g);color:var(--d-g);white-space:nowrap}
.d-attest{list-style:none;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px 14px;margin-top:10px}
.d-attest li{font-size:10.6px;color:var(--d-body);line-height:1.45;display:flex;gap:7px;align-items:flex-start}
.d-attest .chk{color:var(--d-g);font-weight:700}
.d-foot{
  display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;
  padding-top:16px;font-size:9.5px;letter-spacing:.13em;color:var(--d-muted);text-transform:uppercase;overflow-wrap:anywhere;
}
.d-foot-brand{display:flex;align-items:center;gap:10px;min-width:0}
.d-glider-dark{display:inline-flex}
.d-glider-light{display:none}
.dossier[data-theme="light"] .d-glider-dark{display:none}
.dossier[data-theme="light"] .d-glider-light{display:inline-flex}
@media(max-width:700px){
  .dossier{padding:18px 14px 24px}
  .d-masthead,.d-meta-grid,.d-sec,.d-impact-split,.d-ev-grid,.d-attest{grid-template-columns:minmax(0,1fr)}
  .d-meta-cell{padding-right:0}
  .d-meta-cell:nth-child(even){padding-left:0;border-left:none}
  .d-meta-cell:nth-last-child(2){border-bottom:1px solid var(--d-line-soft)}
  .d-sec{gap:8px;padding:14px 0}
  .d-table th.col-metric,.d-table th.col-val,.d-table th.col-ts{width:auto}
  .d-table td code{white-space:normal;overflow-wrap:anywhere}
}
`;

export function buildThemeStyleAttr(profile, vector, theme) {
  const tv = resolveThemeVars(profile, vector, theme);
  return [
    `--d-v:${tv.v}`, `--d-a:${tv.a}`, `--d-g:${tv.g}`, `--d-c:${tv.c}`, `--d-r:${tv.r}`,
    `--d-prism:${tv.prism}`, `--d-acc:${tv.acc}`, `--d-acc-dim:${tv.accDim}`,
    `--d-acc-bg:${tv.accBg}`, `--d-head:${tv.headingStack}`
  ].join(';');
}

export function renderDossierInnerHtml(rawReport, rawProfile = DEFAULT_PROFILE) {
  const r = normalizeReport(rawReport);
  const p = normalizeProfile(rawProfile);
  const cv = calculateCVSS31(r.cvss);
  const cv4 = p.showCvss4 && r.cvss4 && parseVector40(r.cvss4) ? calculateCVSS40(r.cvss4) : null;
  const vm = Object.hasOwn(VECTORS, r.vector) ? VECTORS[r.vector] : VECTORS.offsec;
  const prog = getProgram(r.programId);

  const stepsHtml = r.steps.filter(s => String(s || '').trim())
    .map(s => `<li><span>${escHtml(s)}</span></li>`).join('');

  const pocsHtml = r.pocs.filter(b => String(b?.code || '').trim()).map(b => `
    <div class="d-code-wrap">
      <div class="d-code-head"><b>${escHtml(b.label || 'Proof of Concept')}</b><span>${escHtml(sanitizeCodeLang(b.lang).toUpperCase())}</span></div>
      <pre class="d-pre">${formatCodeHtml(b.code, sanitizeCodeLang(b.lang))}</pre>
    </div>
  `).join('');

  const cvssRows = CVSS31_DEF.map(m => {
    const val = cv.metrics[m.key];
    const lbl = (m.opts.find(o => o[0] === val) || [val, val])[1];
    const note = r.cvssNotes[m.key] || '-';
    return `<tr><td><code>${m.key}:${escHtml(val)}</code></td><td>${escHtml(m.name)} (${escHtml(lbl)})</td><td>${escHtml(note)}</td></tr>`;
  }).join('');

  const evItems = (r.evidence || []).filter(ev => ev && isSafeImageDataUrl(ev.dataUrl));
  const evHtml = evItems.length ? `
    <div class="d-subh">Visual Exhibits</div>
    <div class="d-ev-grid ${evItems.length === 1 ? 'single' : ''}">
      ${evItems.map((ev, i) => `
        <figure class="d-fig">
          <img src="${escHtml(ev.dataUrl)}" alt="${escHtml(ev.caption || 'Evidence exhibit')}">
          <figcaption class="d-fig-cap">
            <span><span class="d-fig-id">FIG-${String(i + 1).padStart(2, '0')}</span> ${escHtml(ev.caption || 'Verified exhibit')}</span>
            ${ev.redacted ? '<span class="d-redacted-tag">REDACTED</span>' : ''}
          </figcaption>
        </figure>
      `).join('')}
    </div>
  ` : '';

  const tlRows = r.timeline.filter(row => (row.date || row.event || '').trim())
    .map(row => `<tr><td><code>${escHtml(row.date)}</code></td><td>${escHtml(row.event)}</td></tr>`).join('');

  const attList = [
    [r.attest.scope, 'Testing restricted strictly to authorized in-scope assets.'],
    [r.attest.minimal, 'Minimal non-destructive PoC executed to verify boundary only.'],
    [r.attest.noPii, 'Zero third-party PII or production secrets stored or exfiltrated.'],
    [r.attest.cleanup, 'Test accounts/canary data removed and tokens redacted in report.']
  ].map(([ok, txt]) => `<li><span class="chk">${ok ? '[x]' : '[ ]'}</span><span>${escHtml(txt)}</span></li>`).join('');

  const subScoreLabel = prog.id === 'msrc' ? cv.msrc : prog.id === 'intigriti' ? cv.intigriti : cv.vrt;
  const metaParts = [p.role, p.organization && p.organization !== 'Independent' ? p.organization : '', p.website, p.pgp]
    .filter(Boolean);

  return `
    <div class="d-top-rail">
      <span>${escHtml(p.dossierTag)} &middot; <b>${escHtml(r.reportId)}</b></span>
      <span class="d-class-tag">${escHtml(p.classification)}</span>
    </div>

    <header class="d-masthead">
      <div class="d-researcher">
        ${p.showAvatar ? `<img class="d-avatar" src="${escHtml(resolveAvatarSrc(p))}" alt="${escHtml(p.name)}">` : ''}
        <div>
          <div class="d-r-name">${escHtml(p.name)}${p.handle ? `<span class="d-r-handle">(${escHtml(p.handle)})</span>` : ''}</div>
          <div class="d-r-meta"><span>${escHtml(metaParts[0] || '')}</span>${metaParts.length > 1 ? ' &middot; ' + escHtml(metaParts.slice(1).join(' · ')) : ''}</div>
        </div>
      </div>
      <div class="d-sev-box ${cv.cssClass}">
        <div class="d-sev-score">${cv.score}</div>
        <div class="d-sev-meta">
          <div class="d-sev-tier">${cv.tier}</div>
          <div class="d-sev-sub">${escHtml(subScoreLabel)}</div>
        </div>
      </div>
    </header>

    <section class="d-title-block">
      <div class="d-kicker">
        <span>${escHtml(vm.short)} &middot; ${escHtml(vm.label)}</span>
        <span>${escHtml(prog.shortName)} &middot; ${escHtml(r.dateUtc)} UTC</span>
      </div>
      <h1 class="d-title">${escHtml(r.title)}</h1>
      <div class="d-cvss-line">
        <span class="d-cvss-pill">${escHtml(cv.vector)}</span>
        ${cv4 ? `<span class="d-cvss-pill d-cvss4-pill ${cv4.cssClass}"><b>CVSS 4.0 ${cv4.score} ${cv4.tier}</b> &middot; ${escHtml(cv4.vector)}</span>` : ''}
        ${r.cve ? `<span class="d-cvss-pill">${escHtml(r.cve)}</span>` : ''}
        ${r.kev ? `<span class="d-cvss-pill d-kev-pill">CISA KEV: LISTED</span>` : ''}
        ${r.epss !== null ? `<span class="d-cvss-pill">EPSS ${(r.epss * 100).toFixed(2)}%</span>` : ''}
        <span>Exploitability ${cv.exploitability} &middot; Impact ${cv.impact}</span>
      </div>
    </section>

    <section class="d-meta-grid">
      <div class="d-meta-cell"><div class="d-meta-k">Program / Vendor</div><div class="d-meta-v">${escHtml(r.program || '-')} (${escHtml(prog.shortName)})</div></div>
      <div class="d-meta-cell"><div class="d-meta-k">Affected Asset / Scope</div><div class="d-meta-v">${escHtml(r.asset || '-')}</div></div>
      <div class="d-meta-cell"><div class="d-meta-k">Vulnerability Class / CWE</div><div class="d-meta-v">${escHtml(r.cwe || '-')}</div></div>
      <div class="d-meta-cell"><div class="d-meta-k">Version / Build / Commit</div><div class="d-meta-v">${escHtml(r.version || '-')}</div></div>
      <div class="d-meta-cell"><div class="d-meta-k">Reproducibility</div><div class="d-meta-v">${escHtml(r.reproRate || '-')}</div></div>
      <div class="d-meta-cell"><div class="d-meta-k">Blast Radius</div><div class="d-meta-v">${escHtml(r.blastRadius || '-')}</div></div>
    </section>

    <section class="d-sec">
      <div class="d-sec-off"><span class="d-off-hex">0x00</span><span class="d-off-sym">.summary</span></div>
      <div class="d-sec-body">
        <div class="d-callout">${escHtml(r.tldr || 'Provide a concise 2-3 sentence executive summary.')}</div>
      </div>
    </section>

    <section class="d-sec">
      <div class="d-sec-off"><span class="d-off-hex">0x01</span><span class="d-off-sym">.boundary</span></div>
      <div class="d-sec-body">
        <div class="d-subh">Security Boundary &amp; Attack Flow</div>
        <div class="d-code-wrap"><pre class="d-pre">${escHtml(r.boundary || '-')}</pre></div>
      </div>
    </section>

    <section class="d-sec">
      <div class="d-sec-off"><span class="d-off-hex">0x02</span><span class="d-off-sym">.impact</span></div>
      <div class="d-sec-body">
        <div class="d-impact-split">
          <div class="d-impact-card proven">
            <h2>Proven Impact <span>CONTROLLED TEST</span></h2>
            <div class="d-p">${escHtml(r.provenImpact || '-')}</div>
          </div>
          <div class="d-impact-card">
            <h2>Business &amp; Security Risk</h2>
            <div class="d-p">${escHtml(r.businessImpact || '-')}</div>
          </div>
        </div>
        <div class="d-subh">CVSS v3.1 Metric Rationale</div>
        <table class="d-table">
          <thead><tr><th class="col-metric">Metric</th><th class="col-val">Value</th><th>Factual Justification</th></tr></thead>
          <tbody>${cvssRows}</tbody>
        </table>
      </div>
    </section>

    <section class="d-sec">
      <div class="d-sec-off"><span class="d-off-hex">0x03</span><span class="d-off-sym">.rootcause</span></div>
      <div class="d-sec-body">
        <div class="d-p">${escHtml(r.rootCause || '-')}</div>
        ${r.rootCauseCode.trim() ? `
          <div class="d-code-wrap" style="margin-top:10px">
            <div class="d-code-head"><b>Vulnerable Logic / Technical Pattern</b><span>RCA</span></div>
            <pre class="d-pre">${escHtml(r.rootCauseCode)}</pre>
          </div>
        ` : ''}
      </div>
    </section>

    <section class="d-sec">
      <div class="d-sec-off"><span class="d-off-hex">0x04</span><span class="d-off-sym">.repro</span></div>
      <div class="d-sec-body">
        ${r.prereqs.trim() ? `<div class="d-prereqs-wrap"><div class="d-subh">Prerequisites</div><div class="d-p" style="margin-bottom:12px">${escHtml(r.prereqs)}</div></div>` : ''}
        <div class="d-subh">Deterministic Steps to Reproduce</div>
        <ol class="d-steps">${stepsHtml || '<li><span>Add numbered reproduction steps.</span></li>'}</ol>
      </div>
    </section>

    <section class="d-sec">
      <div class="d-sec-off"><span class="d-off-hex">0x05</span><span class="d-off-sym">.evidence</span></div>
      <div class="d-sec-body">
        ${pocsHtml || (!evHtml ? '<div class="d-p">Add minimal sanitized HTTP request, cURL, or script PoC.</div>' : '')}
        ${evHtml}
      </div>
    </section>

    <section class="d-sec">
      <div class="d-sec-off"><span class="d-off-hex">0x06</span><span class="d-off-sym">.remediate</span></div>
      <div class="d-sec-body">
        <div class="d-subh">Immediate Fix</div>
        <div class="d-p">${escHtml(r.remediationImmediate || '-')}</div>
        ${r.remediationDiff.trim() ? `
          <div class="d-code-wrap" style="margin-top:10px">
            <div class="d-code-head"><b>Proposed Patch Diff</b><span>DIFF</span></div>
            <pre class="d-pre">${formatCodeHtml(r.remediationDiff, 'diff')}</pre>
          </div>
        ` : ''}
        ${r.remediationArch.trim() ? `<div class="d-subh">Architectural Defense-in-Depth &amp; Regression Test</div><div class="d-p">${escHtml(r.remediationArch)}</div>` : ''}
      </div>
    </section>

    <section class="d-sec">
      <div class="d-sec-off"><span class="d-off-hex">0x07</span><span class="d-off-sym">.disclosure</span></div>
      <div class="d-sec-body">
        <div class="d-subh">UTC Disclosure Timeline</div>
        <table class="d-table">
          <thead><tr><th class="col-ts">Timestamp (UTC)</th><th>Milestone</th></tr></thead>
          <tbody>${tlRows || '<tr><td colspan="2">No timeline entries recorded.</td></tr>'}</tbody>
        </table>
        ${p.showAttestation ? `<div class="d-subh">Safe-Harbor &amp; Ethical Handling Attestation</div><ul class="d-attest">${attList}</ul>` : ''}
      </div>
    </section>

    <footer class="d-foot">
      <div class="d-foot-brand">
        ${p.showGlider ? `<span class="d-glider-dark">${GLIDER_DARK_SVG}</span><span class="d-glider-light">${GLIDER_LIGHT_SVG}</span>` : ''}
        <span>${escHtml(p.name)}${p.handle ? ` (${escHtml(p.handle)})` : ''}${p.website ? ` &middot; ${escHtml(p.website)}` : ''}</span>
      </div>
      <span>${escHtml(p.classification)} &middot; ${escHtml(r.reportId)}</span>
    </footer>
  `;
}

export function renderStandaloneHtml(rawReport, rawProfile = DEFAULT_PROFILE, options = {}) {
  const r = normalizeReport(rawReport);
  const p = normalizeProfile(rawProfile);
  const theme = options.theme === 'light' ? 'light' : 'dark';
  const rawWoff2 = typeof options.woff2Base64 === 'string' ? options.woff2Base64.trim() : '';
  const safeWoff2 = /^[A-Za-z0-9+/=]+$/.test(rawWoff2) ? rawWoff2 : '';
  const bgHex = theme === 'light' ? '#ffffff' : '#000000';
  const styleAttr = buildThemeStyleAttr(p, r.vector, theme);
  const fontFace = safeWoff2
    ? `@font-face{font-family:DotGothic16;src:url('data:font/woff2;base64,${safeWoff2}') format('woff2');font-style:normal;font-weight:400;font-display:block}`
    : '';

  return `<!doctype html>
<html lang="en" data-report-theme="${theme}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; img-src data:; font-src data:; style-src 'unsafe-inline';">
<title>${escHtml(r.reportId)} - ${escHtml(r.title)}</title>
<style>
${fontFace}
:root{--px:DotGothic16,monospace;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
*{box-sizing:border-box;margin:0;padding:0}
html{background:${bgHex}}
body{background:${bgHex};padding:22px 16px;font-family:var(--mono);-webkit-font-smoothing:antialiased}
@media(max-width:700px){body{padding:10px 8px}}
${DOSSIER_CSS}
@page{size:A4;margin:10mm;background:${bgHex}}
@media print{
  html,body{padding:0 !important;background:${bgHex} !important;-webkit-print-color-adjust:exact;print-color-adjust:exact}
  .dossier{max-width:none !important;border:none !important;box-shadow:none !important;padding:4px 6px !important}
  .d-sec{display:block !important}
  .d-sec-off{display:flex;align-items:baseline;gap:10px;margin-bottom:8px;break-after:avoid}
  .d-fig,.d-impact-card,.d-masthead,.d-title-block,.d-prereqs-wrap,.d-attest{break-inside:avoid}
  .d-subh,.d-code-head{break-after:avoid}
}
</style>
</head>
<body>
<article class="dossier" data-vec="${escHtml(r.vector)}" data-theme="${theme}" style="${styleAttr}">
${renderDossierInnerHtml(r, p)}
</article>
</body>
</html>`;
}

export function renderMarkdown(rawReport, rawProfile = DEFAULT_PROFILE, programIdOverride = null) {
  const r = normalizeReport(rawReport);
  const p = normalizeProfile(rawProfile);
  const prog = getProgram(programIdOverride || r.programId);
  const cv = calculateCVSS31(r.cvss);
  const cv4 = p.showCvss4 && r.cvss4 && parseVector40(r.cvss4) ? calculateCVSS40(r.cvss4) : null;
  const vm = Object.hasOwn(VECTORS, r.vector) ? VECTORS[r.vector] : VECTORS.offsec;

  const stepsMd = r.steps.filter(s => String(s || '').trim())
    .map((s, i) => `${i + 1}. ${s}`).join('\n');

  const pocsMd = r.pocs.filter(b => String(b?.code || '').trim()).map(b => {
    const safeLang = sanitizeCodeLang(b.lang);
    const safeLabel = String(b.label || 'Proof of Concept').replace(/[\r\n]+/g, ' ').trim();
    const f = fenceFor(b.code);
    const blk = `${f}${safeLang}\n${b.code}\n${f}`;
    if (prog.collapsibleLongCode && b.code.split('\n').length > 18) {
      return `<details>\n<summary><strong>${escHtml(safeLabel)}</strong> (click to expand)</summary>\n\n${blk}\n\n</details>`;
    }
    return `### ${safeLabel}\n${blk}`;
  }).join('\n\n');

  const notesMd = CVSS31_DEF.map(m => {
    const v = cv.metrics[m.key];
    return `| \`${m.key}:${v}\` | ${m.name} | ${escMdCell(r.cvssNotes[m.key] || '-')} |`;
  }).join('\n');

  const tlMd = r.timeline.filter(row => (row.date || row.event || '').trim())
    .map(row => `| ${escMdCode(row.date)} | ${escMdCell(row.event)} |`).join('\n');

  const evItems = (r.evidence || []).filter(ev => ev && isSafeImageDataUrl(ev.dataUrl));
  const evMd = evItems.length
    ? '### Visual Exhibits\n' + evItems.map((ev, i) =>
        `- **FIG-${String(i + 1).padStart(2, '0')}**${ev.redacted ? ' `[REDACTED]`' : ''}: ${escMdCell(ev.caption || 'Attached screenshot')} *(attach exported image)*`
      ).join('\n')
    : '';

  const extraRows = typeof prog.markdownExtraRows === 'function'
    ? prog.markdownExtraRows(r, cv).join('\n') + '\n'
    : '';

  const attMd = p.showAttestation
    ? '\n' + [
        [r.attest.scope, 'Tested strictly within authorized in-scope assets.'],
        [r.attest.minimal, 'Minimal non-destructive PoC executed only.'],
        [r.attest.noPii, 'Zero third-party PII or production secrets stored or exfiltrated.'],
        [r.attest.cleanup, 'Test accounts/canary data removed and tokens redacted.']
      ].map(([ok, t]) => `- [${ok ? 'x' : ' '}] ${t}`).join('\n')
    : '';

  const boundaryFence = fenceFor(r.boundary);
  const rcaFence = fenceFor(r.rootCauseCode);
  const diffFence = fenceFor(r.remediationDiff);
  const evidenceBody = [pocsMd, evMd].filter(Boolean).join('\n\n') || '_No proof-of-concept blocks attached._';

  return `# ${r.title.replace(/[\r\n]+/g, ' ').trim()}

> **Report ID:** ${escMdCode(r.reportId)} | **Date (UTC):** ${escMdCode(r.dateUtc)} | **Platform:** ${escMdCell(prog.name)} | **Researcher:** ${escMdCell(p.name)}${p.handle ? ` (${escMdCode(p.handle)})` : ''}${p.website ? ` · ${escMdCode(p.website)}` : ''}  
> **Severity:** **${cv.tier} (${cv.score})** | **Vector:** \`${cv.vector}\`

| Field | Details |
| :--- | :--- |
| **Program / Vendor** | ${escMdCell(r.program || '-')} |
| **Domain Vector** | ${escMdCell(vm.label)} |
| **Affected Asset / Scope** | ${escMdCode(r.asset || '-')} |
| **Version / Build / Commit** | ${escMdCode(r.version || '-')} |
| **Vulnerability Class / CWE** | ${escMdCell(r.cwe || '-')} |
${r.cve ? `| **CVE Identifier(s)** | ${escMdCode(r.cve)} |\n` : ''}${r.kev ? `| **CISA KEV Status** | **LISTED (Known Exploited Vulnerability)** |\n` : ''}${r.epss !== null ? `| **EPSS Score** | **${(r.epss * 100).toFixed(2)}%** (\`${r.epss.toFixed(5)}\`) |\n` : ''}| **CVSS v3.1** | **${cv.score} (${cv.tier})** - \`${cv.vector}\` |
${cv4 ? `| **CVSS v4.0 (${cv4.nomenclature})** | **${cv4.score} (${cv4.tier})** - ${escMdCode(cv4.vector)} |\n` : ''}${extraRows}| **Reproducibility** | ${escMdCell(r.reproRate || '-')} |
| **Blast Radius** | ${escMdCell(r.blastRadius || '-')} |

---

## Summary

${r.tldr}

## Security Boundary & Attack Flow

${boundaryFence}text
${r.boundary}
${boundaryFence}

## Impact Analysis

### Proven Impact (Controlled Test Verification)
${r.provenImpact}

### Business & Security Impact
${r.businessImpact}

### CVSS v3.1 Metric Rationale
| Metric | Factor | Factual Justification |
| :--- | :--- | :--- |
${notesMd}

## Root Cause Analysis

${r.rootCause}
${r.rootCauseCode.trim() ? `\n${rcaFence}\n${r.rootCauseCode}\n${rcaFence}\n` : ''}
## Steps to Reproduce

${r.prereqs.trim() ? `### Prerequisites\n${r.prereqs}\n\n` : ''}### Reproduction Procedure
${stepsMd || '_No reproduction steps provided._'}

## Proof of Concept & Evidence

${evidenceBody}

## Recommended Remediation

### Immediate Fix
${r.remediationImmediate || '_Pending remediation notes._'}
${r.remediationDiff.trim() ? `\n${diffFence}diff\n${r.remediationDiff}\n${diffFence}\n` : ''}
${r.remediationArch.trim() ? `### Defense-in-Depth & Regression Testing\n${r.remediationArch}\n` : ''}
## Disclosure Timeline & Safe-Harbor Attestation
${tlMd ? `\n| Timestamp (UTC) | Event |\n| :--- | :--- |\n${tlMd}\n` : '\n_No timeline entries recorded._\n'}${attMd}
`;
}

export function renderLlmPrompt(rawReport, rawProfile = DEFAULT_PROFILE, programIdOverride = null, options = {}) {
  const opts = options && typeof options === 'object' && !Array.isArray(options) ? options : {};
  const mode = opts.mode === 'json' ? 'json' : 'markdown';
  const shouldRedact = opts.redact !== false;
  const includeRawSlot = opts.includeRawSlot !== false;

  const normalized = normalizeReport(rawReport);
  const p = normalizeProfile(rawProfile);
  const prog = getProgram(programIdOverride || normalized.programId);
  const redResult = shouldRedact ? redactReport(normalized) : { report: normalized, replacements: 0 };
  const rep = redResult.report;
  rep.programId = prog.id;

  const cv = calculateCVSS31(rep.cvss);
  const vec = Object.hasOwn(VECTORS, rep.vector) ? VECTORS[rep.vector] : VECTORS.offsec;

  const cellOrDash = (v) => escMdCell(v) || '-';
  const codeOrDash = (v) => {
    const clean = String(v ?? '').replace(/[\r\n]+/g, ' ').trim();
    return clean ? escMdCode(clean) : '-';
  };

  const multipliers = Array.isArray(prog.payoutMultipliers) && prog.payoutMultipliers.length
    ? prog.payoutMultipliers.map(item => `- ${item}`).join('\n')
    : '- Demonstrate a concrete, verifiable security boundary impact with minimal sanitized evidence.';

  const traps = Array.isArray(prog.rejectionTraps) && prog.rejectionTraps.length
    ? prog.rejectionTraps.map(item => `- ${item}`).join('\n')
    : '- Unverified theoretical claims, automated scanner dumps, or unredacted sensitive data.';

  const gateChecklist = GATE_ITEMS.map((item, i) => `${i + 1}. ${item}`).join('\n');

  const cv4Prompt = p.showCvss4 && rep.cvss4.trim() && parseVector40(rep.cvss4) ? calculateCVSS40(rep.cvss4) : null;
  const cvss4Ref = cv4Prompt
    ? ` | CVSS v4.0: **${cv4Prompt.score} (${cv4Prompt.tier})** ${codeOrDash(cv4Prompt.vector)}`
    : '';

  const redactStatus = shouldRedact
    ? (redResult.replacements > 0 ? `ENABLED (${redResult.replacements} secret(s) scrubbed)` : 'ENABLED (<REDACTED_*>)')
    : 'DISABLED (verify zero live secrets before sharing externally)';

  const prefixClean = String(p.reportPrefix || 'BRS').replace(/[^A-Za-z0-9_-]/g, '') || 'BRS';

  let outputSection;
  if (mode === 'json') {
    const jsonTemplate = JSON.stringify(rep, null, 2);
    const jsonFence = fenceFor(jsonTemplate);
    outputSection = `## 5. Output Instructions & Styled JSON Template

Transform the raw finding notes into **ONLY a single valid JSON object** conforming strictly to \`schema/report.schema.json\` - zero conversational preamble, zero commentary, no comments, and no trailing commas - ready to import directly into Bounty Report Studio (\`Load JSON\`) or render via \`bounty-studio render\`.

- **Required Keys:** \`title\` (>= 10 chars), \`programId\` (\`"${prog.id}"\`), \`vector\` (\`"ai" | "offsec" | "re_hw" | "crypto"\`), \`tldr\`, \`cvss\` (uppercase FIRST.org codes \`AV\`, \`AC\`, \`PR\`, \`UI\`, \`S\`, \`C\`, \`I\`, \`A\`), and \`steps\` (array of strings).
- **Schema Constraints:** \`dateUtc\` in \`YYYY-MM-DD\`; \`pocs\` items \`{ label, lang, code }\` with \`lang\` in \`http|bash|python|json|solidity|c|diff|text|javascript|typescript|rust|go|sql|yaml\`; \`cvssNotes\` with a 1-line factual justification per base metric; \`evidence\` as \`[]\` unless preserving verified base64 PNG/JPEG/WebP/GIF data URIs (never fabricate \`dataUrl\`); \`timeline\` items \`{ date, event }\` in UTC; \`attest\` booleans \`{ scope, minimal, noPii, cleanup }\`; \`gateChecks\` array of 16 booleans aligned 1:1 to the triage gate above.

### Reference JSON Template (\`schema/report.schema.json\`)

${jsonFence}json
${jsonTemplate}
${jsonFence}`;
  } else {
    const mdTemplate = renderMarkdown(rep, p, prog.id).trimEnd();
    const mdFence = fenceFor(mdTemplate);
    const pocFoldRule = prog.collapsibleLongCode
      ? `wrap PoC blocks over 18 lines in \`<details><summary><strong>Label</strong> (click to expand)</summary>\` as supported by ${escMdCell(prog.shortName)}`
      : `keep all PoC code blocks inline without \`<details>\` folding for ${escMdCell(prog.shortName)}`;
    outputSection = `## 5. Output Instructions & Carefully Styled Report Template

Transform the raw finding notes into **ONLY the completed, carefully styled vulnerability disclosure report** - zero conversational preamble, zero commentary, and no outer markdown wrapper fence around your final reply. Match the **EXACT** Markdown layout, metadata blockquote, key-value metadata table, section cadence (\`0x00\` Summary -> \`0x01\` Security Boundary & Attack Flow -> \`0x02\` Impact Analysis & CVSS v3.1 Metric Rationale table -> \`0x03\` Root Cause Analysis -> \`0x04\` Steps to Reproduce -> \`0x05\` Proof of Concept & Evidence -> \`0x06\` Recommended Remediation -> \`0x07\` Disclosure Timeline -> \`0x08\` Safe-Harbor Attestation), exact headings, PoC code formatting (${pocFoldRule}), unified diff block, and safe-harbor attestation shown in the reference template below.

### Reference Report Template (Exact Target Layout)

${mdFence}markdown
${mdTemplate}
${mdFence}`;
  }

  const rawSlotSection = includeRawSlot
    ? `\n\n## RAW FINDING NOTES & EVIDENCE TO TRANSFORM

Replace the marker below with your raw notes, sanitized HTTP traces, crash dumps, code snippets, or agent execution logs before sending this prompt:

<<< PASTE YOUR RAW NOTES, HTTP TRACES, CRASH DUMPS, CODE SNIPPETS, OR AGENT LOGS HERE >>>`
    : '';

  return `# BOUNTY REPORT STUDIO - LLM / AGENT VULNERABILITY DISCLOSURE PROMPT

> **Output Mode:** \`${mode.toUpperCase()}\` | **Draft Secret Redaction:** \`${redactStatus}\` | **Paste Target:** ChatGPT · Claude · Cursor · Codex · Antigravity · Gemini

## 1. Role & Target Program

Act as a **principal security researcher** preparing a submission-ready vulnerability disclosure report for **${escMdCell(prog.name)}** (\`${prog.id}\` · ${escMdCell(prog.category)}). Align every technical claim, severity rationale, and formatting choice to:

- **Severity Scale:** ${escMdCell(prog.severityScale)}
- **Active Domain Vector:** ${escMdCell(vec.label)} (\`${vec.id}\` · ${escMdCell(vec.short)})
- **CVSS v3.1 Reference:** **${cv.score} (${cv.tier})** - \`${cv.vector}\` (Bugcrowd VRT: ${escMdCode(cv.vrt)} | MSRC: ${escMdCode(cv.msrc)} | Intigriti: ${escMdCode(cv.intigriti)}${cvss4Ref}) - recompute strictly from verified evidence whenever the actual finding differs from the baseline template.

## 2. Program Payout Multipliers & Rejection Traps

### Payout Multipliers (Optimize For)
${multipliers}

### Instant Rejection Traps (Strictly Avoid)
${traps}

## 3. Strict Engineering & Triage Rules

1. **Impact-First Title Formula:** Use \`[Vulnerability Class] in [Component / Parameter] Allows [Concrete Proven Impact]\` (>= 28 chars, specific, zero vague labels).
2. **15-Second Executive TL;DR:** Open with 2–3 crisp sentences stating what failed, exact affected component/boundary, and proven blast radius (zero generic OWASP definitions).
3. **Explicit Security Boundary & ASCII Flow:** Name the exact security/trust boundary crossed and include a compact ASCII attack flow with every line \`<= 66\` characters so it never wraps in portals or A4 PDFs.
4. **Proven Impact vs. Business Risk Separation:** Restrict *Proven Impact* strictly to what was verified on researcher-owned canary/test accounts or offline local forks; state objective CIA, tenant blast radius, compliance, or quantifiable funds-at-risk consequences separately under *Business & Security Impact*.
5. **Deep Root Cause Analysis (RCA):** Explain **why** the code, parser, auth guard, protocol, circuit, or agent orchestrator fails (include minimal vulnerable/decompiled logic when known), not just the symptom.
6. **Deterministic Cold-Start Reproduction:** List exact prerequisites (roles, isolated test accounts, build/version/commit/model IDs, local fork setup) followed by atomic numbered steps requiring zero triager guesswork. Quantify multi-run reproducibility (e.g., \`9/10 fresh sessions (90%)\`) for AI/agentic or timing issues.
7. **Minimal Sanitized PoCs:** Provide copy-pasteable HTTP requests, cURL commands, minimal reproducer scripts, or offline Foundry/Hardhat fork tests. Never stop at \`alert(1)\` or unchained banners.
8. **Exact FIRST.org CVSS v3.1 Rationale:** Include the exact \`CVSS:3.1/...\` vector plus a 1-line factual justification for every base metric (\`AV\`, \`AC\`, \`PR\`, \`UI\`, \`S\`, \`C\`, \`I\`, \`A\`). Explicitly justify Scope (\`S:C\` vs \`S:U\`) and name both security authorities whenever \`S:C\`.
9. **Calm Peer-to-Peer Engineering Tone:** Never use speculative hype words (\`"could potentially"\`, \`"catastrophic"\`, \`"devastating"\`, \`"apocalyptic"\`, \`"total pwnage"\`, \`"obviously critical"\`) and never demand a specific bounty dollar figure.
10. **Zero-Leak \`<REDACTED_*>\` Hygiene:** Never emit live JWTs, \`Authorization\` headers, API keys, session cookies, PEM/PGP/OpenSSH private keys, or third-party PII. Replace every secret with a closed placeholder (\`<REDACTED_JWT>\`, \`<REDACTED_TOKEN>\`, \`<REDACTED_API_KEY>\`, \`<REDACTED_COOKIE>\`, \`<REDACTED_SECRET>\`, \`<REDACTED_PRIVATE_KEY>\`).
11. **Concrete Remediation & Hardening:** Provide a targeted immediate fix, a unified patch diff (\`--- a/...\` / \`+++ b/...\`), and architectural defense-in-depth + regression test guidance.
12. **Evidence Integrity:** Never invent endpoints, commit hashes, crash addresses, session IDs, or unverified test results; insert \`[TODO: VERIFY_<DETAIL>]\` where raw evidence is missing.

### Mandatory 16-Point Pre-Submission Triage Gate
${gateChecklist}

## 4. Researcher Branding & Style Contract

Preserve this exact researcher identity, report ID prefix (${codeOrDash(prefixClean + '-YYYY-NNN')}), classification watermark, and dossier metadata consistently:

| Field | Active Value |
| :--- | :--- |
| **Researcher Name** | ${cellOrDash(p.name)} |
| **Handle** | ${codeOrDash(p.handle)} |
| **Role** | ${cellOrDash(p.role)} |
| **Organization** | ${cellOrDash(p.organization)} |
| **Website** | ${codeOrDash(p.website)} |
| **PGP / Encrypted Contact** | ${codeOrDash(p.pgp)} |
| **Report ID Prefix** | ${codeOrDash(p.reportPrefix)} |
| **Classification** | ${codeOrDash(p.classification)} |
| **Dossier Tag** | ${codeOrDash(p.dossierTag)} |

${outputSection}${rawSlotSection}
`;
}
