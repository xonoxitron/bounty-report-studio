#!/usr/bin/env node
/**
 * Deterministic Single-File Web Studio & Standalone Template Compiler.
 * Bundles core/*.mjs + DotGothic16 WOFF2 into zero-dependency dist/bounty-report-studio.html
 * and regenerates templates/*.md from the single source of truth.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { DEFAULT_PROFILE, PRESETS, VERSION, createReportFromPreset, GLIDER_DARK_SVG } from '../core/presets.mjs';
import { PROGRAM_LIST } from '../core/programs.mjs';
import { DOSSIER_CSS, renderMarkdown } from '../core/renderers.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

const WOFF2 = fs.readFileSync(path.join(ROOT, 'studio', 'dotgothic16.woff2.b64'), 'utf8').trim();
const FAV = fs.readFileSync(path.join(ROOT, 'studio', 'favicon.datauri.txt'), 'utf8').trim();

function stripModuleSyntax(src) {
  return src
    .replace(/^\s*import\s+[\s\S]*?from\s+['"][^'"]+['"];?\s*$/gm, '')
    .replace(/^\s*export\s+(?=(const|let|var|function)\b)/gm, '');
}

function buildCoreBundle() {
  const order = ['cvss31.mjs', 'programs.mjs', 'presets.mjs', 'validate.mjs', 'linter.mjs', 'renderers.mjs'];
  return order.map(f => {
    const raw = fs.readFileSync(path.join(ROOT, 'core', f), 'utf8');
    return `// === core/${f} ===\n` + stripModuleSyntax(raw);
  }).join('\n\n');
}

const STUDIO_UI_CSS = `
:root{
  --fg:#f4f4f4;--body:#c8c8c8;--muted:#8e8e9c;--bg:#050508;--panel:#0b0b10;--input:#07070b;--line:#252530;
  --px:DotGothic16,monospace;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  --p-v:#c260ff;--p-a:#fcbc4e;--p-g:#44f292;--p-c:#48d8fc;--p-r:#ff5c5c;
  --acc:#fcbc4e;--acc-dim:rgba(252,188,78,.46);
  --prism:linear-gradient(90deg,rgba(194,96,255,.72) 0%,rgba(72,216,252,.62) 36%,rgba(68,242,146,.62) 70%,rgba(252,188,78,.56) 100%);
}
*{box-sizing:border-box;margin:0;padding:0}
html,body{min-height:100%;background:var(--bg);color:var(--fg);font-family:var(--mono);-webkit-font-smoothing:antialiased}
button,input,select,textarea{font-family:inherit;color:inherit}

.topbar{
  position:sticky;top:0;z-index:40;background:rgba(5,5,8,.96);backdrop-filter:blur(8px);
  border-bottom:1px solid transparent;border-image:var(--prism) 1;
  padding:9px 14px;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px 12px;
}
.brand-row{display:flex;align-items:center;gap:9px;flex-wrap:wrap}
.brand-title{font-family:var(--px);font-size:13px;letter-spacing:.08em;color:#fff}
.ver-pill{font-size:9px;letter-spacing:.12em;padding:2px 6px;border:1px solid #303042;color:#b8b8c8}
.priv-pill{font-size:9px;letter-spacing:.13em;padding:2px 7px;border:1px solid rgba(68,242,146,.45);color:#44f292;background:rgba(68,242,146,.07);text-transform:uppercase}
.score-pill{font-size:9.5px;letter-spacing:.09em;padding:2px 8px;border:1px solid var(--acc-dim);color:var(--fg);background:rgba(255,255,255,.03);font-variant-numeric:tabular-nums}
.preset-bar,.action-bar{display:flex;flex-wrap:wrap;gap:5px;align-items:center}
.btn{
  background:#0d0d14;color:#d0d0dc;border:1px solid #2b2b38;padding:5px 9px;
  font-size:10.2px;letter-spacing:.05em;cursor:pointer;transition:border-color .15s,background .15s,color .15s;
  display:inline-flex;align-items:center;gap:5px;white-space:nowrap;
}
.btn:hover{border-color:var(--acc);color:#fff}
.btn.on{background:#fff;color:#000;border-color:var(--acc);font-weight:600}
.btn.px{font-family:var(--px);text-transform:uppercase;font-size:9.8px;letter-spacing:.05em}
.btn.primary{border-color:var(--acc);color:#fff;background:rgba(255,255,255,.05)}
.btn.primary:hover{background:#fff;color:#000}
.btn.danger{border-color:rgba(255,92,92,.45);color:#ff8686}
.btn.danger:hover{background:#ff5c5c;color:#000;border-color:#ff5c5c}
.btn.sm{padding:4px 7px;font-size:9.5px}
.sel-inline{background:#0d0d14;color:#f4f4f4;border:1px solid #2b2b38;padding:4px 7px;font-size:10.2px;cursor:pointer;max-width:210px}

.workspace{display:grid;grid-template-columns:minmax(360px,475px) minmax(0,1fr);min-height:calc(100vh - 54px)}
body[data-mode="edit"] .workspace{grid-template-columns:minmax(0,840px);justify-content:center}
body[data-mode="edit"] .preview-pane{display:none}
body[data-mode="preview"] .workspace{grid-template-columns:minmax(0,1fr)}
body[data-mode="preview"] .editor-pane{display:none}

.editor-pane{
  background:var(--panel);border-right:1px solid var(--line);
  display:flex;flex-direction:column;height:calc(100vh - 54px);position:sticky;top:54px;
}
.ed-tabs{display:grid;grid-template-columns:repeat(4,1fr);border-bottom:1px solid var(--line);background:#08080d}
.ed-tab{
  background:none;border:none;border-bottom:2px solid transparent;padding:10px 4px;
  font-family:var(--px);font-size:10px;letter-spacing:.05em;color:var(--muted);cursor:pointer;text-transform:uppercase;
}
.ed-tab:hover{color:#fff}
.ed-tab.on{color:#fff;border-bottom-color:var(--acc);background:rgba(255,255,255,.02)}
.ed-scroll{overflow-y:auto;padding:14px 15px 44px;flex:1}
.ed-panel{display:none}
.ed-panel.on{display:block}

.grp{border:1px solid var(--line);background:#08080d;padding:12px;margin-bottom:12px}
.grp-h{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:10px;padding-bottom:7px;border-bottom:1px solid #1d1d26}
.grp-title{font-family:var(--px);font-size:10.8px;letter-spacing:.08em;color:var(--acc);text-transform:uppercase}
.grp-hint{font-size:9.5px;color:var(--muted)}
.fld{margin-bottom:9px}
.fld:last-child{margin-bottom:0}
.fld label{display:flex;justify-content:space-between;align-items:center;font-size:9.4px;letter-spacing:.1em;text-transform:uppercase;color:#a8a8b8;margin-bottom:4px}
.fld input[type="text"],.fld select,.fld textarea{
  width:100%;background:var(--input);border:1px solid #2b2b38;color:var(--fg);
  padding:7px 9px;font-size:11.3px;line-height:1.48;outline:none;transition:border-color .15s;
}
.fld input[type="text"]:focus,.fld select:focus,.fld textarea:focus{border-color:var(--acc)}
.fld textarea{resize:vertical;min-height:62px}
.fld textarea.code{font-size:10.6px;min-height:86px;line-height:1.45}
.row2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
.color-row{display:flex;gap:8px;align-items:center}
.color-row input[type="color"]{width:40px;height:32px;background:none;border:1px solid #2b2b38;cursor:pointer;padding:2px}

.dyn-item{border:1px solid #23232e;background:#0b0b12;padding:9px;margin-bottom:8px}
.dyn-head{display:flex;justify-content:space-between;align-items:center;gap:6px;margin-bottom:6px;font-size:10px;color:var(--acc)}
.dyn-actions{display:flex;gap:4px}

.cvss-hero{display:flex;align-items:center;justify-content:space-between;gap:12px;border:1px solid var(--acc-dim);background:#07070c;padding:12px;margin-bottom:10px}
.cvss-big{font-family:var(--px);font-size:30px;line-height:1;font-variant-numeric:tabular-nums}
.cvss-vec-out{font-size:10px;color:#d6d6e2;background:#0f0f18;border:1px solid #282836;padding:6px 8px;margin-bottom:10px;word-break:break-all}
.metric-row{margin-bottom:10px;padding-bottom:9px;border-bottom:1px solid #1b1b24}
.metric-row:last-child{border-bottom:none;margin-bottom:0;padding-bottom:0}
.metric-lbl{display:flex;justify-content:space-between;font-size:10px;letter-spacing:.08em;color:#d0d0dc;margin-bottom:5px;text-transform:uppercase}
.seg-row{display:flex;gap:4px;margin-bottom:5px}
.seg{flex:1;background:#0c0c14;border:1px solid #2a2a38;color:#a8a8b8;padding:5px 4px;font-size:9.8px;cursor:pointer;text-align:center}
.seg:hover{border-color:var(--acc);color:#fff}
.seg.on{background:#fff;color:#000;border-color:var(--acc);font-weight:700}

.dropzone{border:1px dashed var(--acc-dim);background:rgba(255,255,255,.02);padding:13px;text-align:center;font-size:10.6px;color:var(--body);cursor:pointer;margin-bottom:10px}
.dropzone:hover,.dropzone.drag{border-color:var(--acc);background:rgba(255,255,255,.04);color:#fff}
.ev-item{border:1px solid #252532;background:#0a0a10;padding:9px;margin-bottom:9px;display:grid;grid-template-columns:76px minmax(0,1fr);gap:10px;align-items:start}
.ev-thumb{width:76px;height:58px;object-fit:cover;border:1px solid #2b2b38;background:#000}

.lint-card{border:1px solid #2a2a36;background:#090910;padding:8px 10px;margin-bottom:7px;font-size:10.6px;line-height:1.45;display:flex;gap:8px;align-items:flex-start}
.lint-card.err{border-color:rgba(255,92,92,.58);background:rgba(255,92,92,.08);color:#ffb3b3}
.lint-card.warn{border-color:rgba(252,188,78,.52);background:rgba(252,188,78,.08);color:#ffe1a8}
.lint-card.ok{border-color:rgba(68,242,146,.45);background:rgba(68,242,146,.07);color:#b7f9d4}
.prog-intel{font-size:10.5px;line-height:1.5;color:var(--body)}
.prog-intel ul{padding-left:16px;margin:5px 0 9px}
.prog-intel li{margin-bottom:4px}
.prog-intel b{color:var(--fg)}
.chk-list{display:flex;flex-direction:column;gap:6px}
.chk-row{display:flex;gap:8px;align-items:flex-start;font-size:10.6px;line-height:1.45;padding:6px 8px;border:1px solid #1e1e28;background:#08080e;cursor:pointer}
.chk-row input{margin-top:2px;accent-color:var(--acc)}

.preview-pane{
  padding:22px 24px 56px;
  background:
    radial-gradient(circle at 12% 8%,rgba(194,96,255,.06),transparent 36%),
    radial-gradient(circle at 88% 12%,rgba(72,216,252,.05),transparent 34%),
    radial-gradient(circle at 50% 90%,rgba(68,242,146,.04),transparent 42%),
    #06060a;
  overflow-y:auto;
}
.preview-toolbar{max-width:860px;margin:0 auto 12px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;font-size:10px;color:var(--muted);letter-spacing:.07em}
.toast{
  position:fixed;bottom:18px;right:18px;z-index:90;background:#0d0d14;color:#fff;
  border:1px solid var(--acc);padding:9px 14px;font-size:11px;letter-spacing:.06em;
  box-shadow:0 10px 28px rgba(0,0,0,.7);opacity:0;transform:translateY(8px);
  pointer-events:none;transition:opacity .18s,transform .18s;
}
.toast.show{opacity:1;transform:translateY(0)}

.modal-bg{position:fixed;inset:0;z-index:100;background:rgba(0,0,0,.86);display:none;place-items:center;padding:18px}
.modal-bg.open{display:grid}
.modal{background:#0b0b12;border:1px solid var(--acc);max-width:920px;width:100%;max-height:92vh;display:flex;flex-direction:column}
.modal-h{display:flex;justify-content:space-between;align-items:center;padding:10px 14px;border-bottom:1px solid #262634;font-family:var(--px);font-size:12px;letter-spacing:.08em}
.modal-body{padding:14px;overflow:auto;display:grid;place-items:center;background:#050508}
#redactCanvas{max-width:100%;max-height:66vh;cursor:crosshair;border:1px solid #303040;touch-action:none}
.modal-f{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;padding:10px 14px;border-top:1px solid #262634;font-size:10.5px;color:var(--muted)}

@media(max-width:1080px){
  .workspace{grid-template-columns:minmax(0,1fr)}
  .editor-pane{height:auto;position:static;border-right:none;border-bottom:1px solid var(--line)}
}
@page{size:A4;margin:10mm;background:#000}
@media print{
  html,body{background:#000 !important;margin:0 !important;padding:0 !important;-webkit-print-color-adjust:exact;print-color-adjust:exact}
  body[data-report-theme="light"],html[data-report-theme="light"]{background:#fff !important}
  .topbar,.editor-pane,.preview-toolbar,.toast,.modal-bg{display:none !important}
  .workspace{display:block !important;min-height:0 !important}
  body[data-mode="edit"] .preview-pane,.preview-pane{display:block !important;padding:0 !important;background:none !important;overflow:visible !important}
  .dossier{max-width:none !important;width:100% !important;border:none !important;box-shadow:none !important;padding:4px 6px !important;margin:0 !important}
  .d-code-wrap,.d-fig,.d-impact-card,.d-masthead,.d-title-block,.d-table,.d-prereqs-wrap,.d-attest{break-inside:avoid}
  .d-subh{break-after:avoid}
}
`;

const STUDIO_APP_JS = `
(() => {
  'use strict';

  const WOFF2_B64 = __WOFF2_JSON__;
  __CORE_BUNDLE__

  const DRAFT_KEY = 'bounty_report_studio_v1_draft';
  const PROFILE_KEY = 'bounty_report_studio_v1_profile';
  const $ = s => document.querySelector(s);
  const $$ = s => Array.from(document.querySelectorAll(s));

  let profile = (() => {
    try {
      const saved = localStorage.getItem(PROFILE_KEY);
      if (saved) return normalizeProfile(JSON.parse(saved));
    } catch (_) {}
    return normalizeProfile(DEFAULT_PROFILE);
  })();

  let state = (() => {
    try {
      const saved = localStorage.getItem(DRAFT_KEY);
      if (saved) {
        const parsed = JSON.parse(saved);
        if (parsed && parsed.cvss && Array.isArray(parsed.steps)) return normalizeReport(parsed);
      }
    } catch (_) {}
    return createReportFromPreset('web_api', 'hackerone', profile);
  })();

  let reportTheme = 'dark';
  let viewMode = 'split';
  let toastTimer = 0;

  function toast(msg) {
    const t = $('#toast');
    t.textContent = msg;
    t.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.remove('show'), 2600);
  }

  function persist() {
    try {
      localStorage.setItem(DRAFT_KEY, JSON.stringify(state));
      localStorage.setItem(PROFILE_KEY, JSON.stringify(profile));
      $('#saveStatus').textContent = 'AUTOSAVED LOCAL';
    } catch (_) {
      $('#saveStatus').textContent = 'USE JSON EXPORT';
    }
  }

  function applyChromeTheme() {
    const tv = resolveThemeVars(profile, state.vector, 'dark');
    const rootStyle = document.documentElement.style;
    rootStyle.setProperty('--acc', tv.acc);
    rootStyle.setProperty('--acc-dim', tv.accDim);
    rootStyle.setProperty('--prism', tv.prism);

    document.body.dataset.mode = viewMode;
    document.body.dataset.reportTheme = reportTheme;
    document.documentElement.dataset.reportTheme = reportTheme;

    const d = $('#dossierRoot');
    d.dataset.vec = state.vector;
    d.dataset.theme = reportTheme;
    d.setAttribute('style', buildThemeStyleAttr(profile, state.vector, reportTheme));

    const ps = $('#dynPageStyle');
    if (ps) ps.textContent = '@page{size:A4;margin:10mm;background:' + (reportTheme === 'light' ? '#ffffff' : '#000000') + '}';
  }

  function renderProgramIntel() {
    const prog = getProgram(state.programId);
    $('#progIntelTitle').textContent = prog.name + ' // Playbook';
    $('#progIntelScale').textContent = prog.severityScale;
    $('#progIntelBody').innerHTML =
      '<b>Payout Multipliers:</b><ul>' + prog.payoutMultipliers.map(x => '<li>' + escHtml(x) + '</li>').join('') + '</ul>' +
      '<b>Instant Rejection Traps:</b><ul>' + prog.rejectionTraps.map(x => '<li>' + escHtml(x) + '</li>').join('') + '</ul>';
  }

  function renderPreviewAndLinter() {
    applyChromeTheme();
    $('#dossierRoot').innerHTML = renderDossierInnerHtml(state, profile);

    const cv = calculateCVSS31(state.cvss);
    $('#cvssScoreBig').textContent = cv.score;
    $('#cvssTierBadge').textContent = cv.tier + ' · ' + cv.vrt + ' · MSRC ' + cv.msrc;
    $('#cvssSubScores').textContent = 'Exploitability: ' + cv.exploitability + ' | Impact: ' + cv.impact;
    $('#cvssVecString').textContent = cv.vector;

    const lint = lintReport(state, state.programId);
    $('#readinessPill').textContent = 'TRIAGE GATE ' + lint.readiness + '%';
    $('#readinessPill').style.borderColor = lint.errCount > 0 ? '#ff5c5c' : lint.readiness >= 85 ? '#44f292' : '#fcbc4e';
    $('#lintSummary').textContent = lint.errCount + ' blockers · ' + lint.warnCount + ' advisories · ' + lint.checkedCount + '/' + GATE_ITEMS.length + ' checks';

    const box = $('#lintResults');
    if (!lint.findings.length) {
      box.innerHTML = '<div class="lint-card ok"><strong>[PASS]</strong><span>Zero secret leaks, zero hype language, and all ' + escHtml(lint.programName) + ' triage rules satisfied.</span></div>';
    } else {
      box.innerHTML = lint.findings.map(f =>
        '<div class="lint-card ' + f.lvl + '"><strong>' + (f.lvl === 'err' ? '!' : '*') + '</strong><span>' + escHtml(f.msg) + '</span></div>'
      ).join('');
    }
    renderProgramIntel();
    persist();
  }

  function populateInputs() {
    const keys = [
      'reportId', 'dateUtc', 'program', 'programId', 'vector', 'asset', 'version', 'cwe',
      'reproRate', 'blastRadius', 'title', 'tldr', 'boundary', 'provenImpact', 'businessImpact',
      'rootCause', 'rootCauseCode', 'prereqs', 'remediationImmediate', 'remediationDiff',
      'remediationArch', 'cvss4'
    ];
    for (const k of keys) {
      const el = $('#f_' + k);
      if (el) el.value = state[k] ?? '';
    }
    $('#topProgramSel').value = state.programId || 'hackerone';
    for (const ak of ['scope', 'minimal', 'noPii', 'cleanup']) {
      const cb = $('#att_' + ak);
      if (cb) cb.checked = !!state.attest[ak];
    }

    // Profile inputs
    const pKeys = ['name', 'handle', 'role', 'organization', 'website', 'pgp', 'reportPrefix', 'classification', 'dossierTag', 'avatarStyle', 'palette', 'headingFont'];
    for (const pk of pKeys) {
      const el = $('#p_' + pk);
      if (el) el.value = profile[pk] ?? '';
    }
    $('#p_customAccentHex').value = profile.customAccent || '';
    $('#p_customAccentPick').value = profile.customAccent || '#c260ff';
    for (const tb of ['showAvatar', 'showGlider', 'showCvss4', 'showAttestation']) {
      const cb = $('#p_' + tb);
      if (cb) cb.checked = !!profile[tb];
    }
    $('#avatarPreviewThumb').src = resolveAvatarSrc(profile);
    $$('.preset-btn').forEach(b => b.classList.toggle('on', b.dataset.preset === state.presetId));
  }

  function renderStepsEditor() {
    $('#stepsList').innerHTML = (state.steps || []).map((s, i) => \`
      <div class="dyn-item">
        <div class="dyn-head">
          <span>STEP \${String(i + 1).padStart(2, '0')}</span>
          <div class="dyn-actions">
            <button type="button" class="btn sm" data-act="up" data-i="\${i}">Up</button>
            <button type="button" class="btn sm" data-act="dn" data-i="\${i}">Dn</button>
            <button type="button" class="btn sm danger" data-act="del" data-i="\${i}">Del</button>
          </div>
        </div>
        <div class="fld"><textarea rows="2" aria-label="Reproduction step \${i + 1}" data-step-i="\${i}">\${escHtml(s)}</textarea></div>
      </div>
    \`).join('');
  }

  function renderPocsEditor() {
    const langs = ['http', 'bash', 'python', 'json', 'solidity', 'c', 'diff', 'text'];
    $('#pocsList').innerHTML = (state.pocs || []).map((p, i) => \`
      <div class="dyn-item">
        <div class="dyn-head">
          <span>POC BLOCK \${String(i + 1).padStart(2, '0')}</span>
          <button type="button" class="btn sm danger" data-poc-del="\${i}">Remove</button>
        </div>
        <div class="row2" style="margin-bottom:6px">
          <div class="fld"><input type="text" aria-label="PoC block \${i + 1} label" placeholder="Label" value="\${escHtml(p.label)}" data-poc-k="label" data-poc-i="\${i}"></div>
          <div class="fld"><select aria-label="PoC block \${i + 1} language" data-poc-k="lang" data-poc-i="\${i}">\${langs.map(l => '<option value="' + l + '"' + (p.lang === l ? ' selected' : '') + '>' + l.toUpperCase() + '</option>').join('')}</select></div>
        </div>
        <div class="fld"><textarea class="code" rows="5" aria-label="PoC block \${i + 1} code" data-poc-k="code" data-poc-i="\${i}">\${escHtml(p.code)}</textarea></div>
      </div>
    \`).join('');
  }

  function renderTimelineEditor() {
    $('#timelineList').innerHTML = (state.timeline || []).map((r, i) => \`
      <div class="dyn-item">
        <div class="dyn-head">
          <span>EVENT \${String(i + 1).padStart(2, '0')}</span>
          <button type="button" class="btn sm danger" data-tl-del="\${i}">Del</button>
        </div>
        <div class="row2">
          <div class="fld"><input type="text" aria-label="Timeline event \${i + 1} timestamp" value="\${escHtml(r.date)}" placeholder="YYYY-MM-DD HH:MM UTC" data-tl-k="date" data-tl-i="\${i}"></div>
          <div class="fld"><input type="text" aria-label="Timeline event \${i + 1} description" value="\${escHtml(r.event)}" placeholder="Milestone" data-tl-k="event" data-tl-i="\${i}"></div>
        </div>
      </div>
    \`).join('');
  }

  function renderCvssEditor() {
    $('#cvssMetricsHost').innerHTML = CVSS31_DEF.map(m => \`
      <div class="metric-row">
        <div class="metric-lbl"><span>\${m.name} (\${m.key})</span><span>\${state.cvss[m.key]}</span></div>
        <div class="seg-row">
          \${m.opts.map(([code, label]) => '<button type="button" class="seg ' + (state.cvss[m.key] === code ? 'on' : '') + '" data-cvss-k="' + m.key + '" data-cvss-v="' + code + '">' + code + ': ' + label + '</button>').join('')}
        </div>
        <div class="fld"><input type="text" aria-label="Justification for \${m.name}" placeholder="1-line factual justification for \${m.key}..." value="\${escHtml(state.cvssNotes[m.key] || '')}" data-cvss-note="\${m.key}"></div>
      </div>
    \`).join('');
  }

  function renderEvidenceEditor() {
    const items = state.evidence || [];
    if (!items.length) {
      $('#evidenceList').innerHTML = '<div class="grp-hint">No visual exhibits attached yet. Drop PNG/JPG/WebP files above or press Ctrl+V to paste directly.</div>';
      return;
    }
    $('#evidenceList').innerHTML = items.map((ev, i) => \`
      <div class="ev-item">
        <img class="ev-thumb" src="\${ev.dataUrl}" alt="FIG-\${i + 1}">
        <div>
          <div class="dyn-head">
            <span>FIG-\${String(i + 1).padStart(2, '0')} \${ev.redacted ? '[REDACTED]' : ''}</span>
            <div class="dyn-actions">
              <button type="button" class="btn sm primary" data-ev-act="redact" data-i="\${i}">Redact</button>
              <button type="button" class="btn sm danger" data-ev-act="del" data-i="\${i}">Del</button>
            </div>
          </div>
          <div class="fld"><input type="text" aria-label="Figure \${i + 1} caption" value="\${escHtml(ev.caption)}" placeholder="Figure caption..." data-ev-cap="\${i}"></div>
        </div>
      </div>
    \`).join('');
  }

  function renderGateEditor() {
    if (!Array.isArray(state.gateChecks) || state.gateChecks.length !== GATE_ITEMS.length) {
      state.gateChecks = GATE_ITEMS.map((_, i) => i < 12);
    }
    $('#gateList').innerHTML = GATE_ITEMS.map((txt, i) => \`
      <label class="chk-row">
        <input type="checkbox" data-gate-i="\${i}" \${state.gateChecks[i] ? 'checked' : ''}>
        <span><b>\${String(i + 1).padStart(2, '0')}.</b> \${escHtml(txt)}</span>
      </label>
    \`).join('');
  }

  function renderAll() {
    populateInputs();
    renderStepsEditor();
    renderPocsEditor();
    renderTimelineEditor();
    renderCvssEditor();
    renderEvidenceEditor();
    renderGateEditor();
    renderPreviewAndLinter();
  }

  // Image ingestion (auto-scales oversized screenshots >1600px wide for clean PDF/HTML size) & Custom Avatar compression
  function addImageFile(file) {
    if (!file || !file.type.startsWith('image/')) return;
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        let finalUrl = reader.result;
        const maxW = 1600;
        if (img.width > maxW) {
          const c = document.createElement('canvas');
          const ratio = maxW / img.width;
          c.width = maxW;
          c.height = Math.round(img.height * ratio);
          c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
          finalUrl = c.toDataURL('image/png');
        }
        state.evidence = state.evidence || [];
        state.evidence.push({
          dataUrl: finalUrl,
          caption: file.name ? file.name.replace(/\\.[^.]+$/, '') : 'Proof of concept exhibit',
          redacted: false
        });
        renderEvidenceEditor();
        renderPreviewAndLinter();
        toast('Added exhibit FIG-' + String(state.evidence.length).padStart(2, '0'));
      };
      img.onerror = () => toast('Could not decode image file');
      img.src = reader.result;
    };
    reader.readAsDataURL(file);
  }

  function ingestCustomAvatar(file) {
    if (!file || !file.type.startsWith('image/')) return;
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const c = document.createElement('canvas');
        c.width = 128; c.height = 128;
        const ctx = c.getContext('2d');
        const side = Math.min(img.width, img.height);
        const sx = (img.width - side) / 2;
        const sy = (img.height - side) / 2;
        ctx.drawImage(img, sx, sy, side, side, 0, 0, 128, 128);
        profile.avatarDataUrl = c.toDataURL('image/webp', 0.88);
        $('#avatarPreviewThumb').src = profile.avatarDataUrl;
        renderPreviewAndLinter();
        toast('Custom avatar/logo applied');
      };
      img.src = reader.result;
    };
    reader.readAsDataURL(file);
  }

  // Burn-In Canvas Redaction Modal
  let redIdx = -1, redImg = null, redBoxes = [], dragStart = null;
  const rCanvas = $('#redactCanvas');
  const rCtx = rCanvas.getContext('2d');

  function drawRedactionCanvas(previewBox) {
    if (!redImg) return;
    rCtx.clearRect(0, 0, rCanvas.width, rCanvas.height);
    rCtx.drawImage(redImg, 0, 0, rCanvas.width, rCanvas.height);
    const all = previewBox ? [...redBoxes, previewBox] : redBoxes;
    for (const b of all) {
      rCtx.fillStyle = '#000000';
      rCtx.fillRect(b.x, b.y, b.w, b.h);
      rCtx.strokeStyle = '#ff5c5c';
      rCtx.lineWidth = 2;
      rCtx.strokeRect(b.x + 1, b.y + 1, Math.max(0, b.w - 2), Math.max(0, b.h - 2));
      if (b.w > 64 && b.h > 18) {
        rCtx.fillStyle = '#f4f4f4';
        rCtx.font = 'bold 11px ui-monospace, monospace';
        rCtx.textAlign = 'center';
        rCtx.textBaseline = 'middle';
        rCtx.fillText('[REDACTED]', b.x + b.w / 2, b.y + b.h / 2);
      }
    }
  }

  function openRedactor(idx) {
    redIdx = idx; redBoxes = [];
    const ev = state.evidence[idx];
    if (!ev) return;
    const img = new Image();
    img.onload = () => {
      redImg = img;
      const scale = img.width > 1400 ? 1400 / img.width : 1;
      rCanvas.width = Math.round(img.width * scale);
      rCanvas.height = Math.round(img.height * scale);
      drawRedactionCanvas(null);
      $('#redactModal').classList.add('open');
    };
    img.src = ev.dataUrl;
  }

  function canvasCoords(e) {
    const rect = rCanvas.getBoundingClientRect();
    return {
      x: (e.clientX - rect.left) * (rCanvas.width / rect.width),
      y: (e.clientY - rect.top) * (rCanvas.height / rect.height)
    };
  }
  rCanvas.addEventListener('pointerdown', e => { dragStart = canvasCoords(e); rCanvas.setPointerCapture(e.pointerId); });
  rCanvas.addEventListener('pointermove', e => {
    if (!dragStart) return;
    const cur = canvasCoords(e);
    drawRedactionCanvas({ x: Math.min(dragStart.x, cur.x), y: Math.min(dragStart.y, cur.y), w: Math.abs(cur.x - dragStart.x), h: Math.abs(cur.y - dragStart.y) });
  });
  rCanvas.addEventListener('pointerup', e => {
    if (!dragStart) return;
    const cur = canvasCoords(e);
    const box = { x: Math.min(dragStart.x, cur.x), y: Math.min(dragStart.y, cur.y), w: Math.abs(cur.x - dragStart.x), h: Math.abs(cur.y - dragStart.y) };
    dragStart = null;
    if (box.w > 6 && box.h > 6) redBoxes.push(box);
    drawRedactionCanvas(null);
  });
  $('#btnRedactUndo').addEventListener('click', () => { redBoxes.pop(); drawRedactionCanvas(null); });
  $('#btnRedactCancel').addEventListener('click', () => $('#redactModal').classList.remove('open'));
  window.addEventListener('keydown', e => {
    if (e.key === 'Escape' && $('#redactModal').classList.contains('open')) {
      $('#redactModal').classList.remove('open');
    }
  });
  $('#btnRedactApply').addEventListener('click', () => {
    if (redIdx >= 0 && state.evidence[redIdx]) {
      drawRedactionCanvas(null);
      state.evidence[redIdx].dataUrl = rCanvas.toDataURL('image/png');
      state.evidence[redIdx].redacted = true;
      renderEvidenceEditor();
      renderPreviewAndLinter();
      toast('Redaction burned permanently into exhibit pixels');
    }
    $('#redactModal').classList.remove('open');
  });

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = filename;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  }

  function safeSlug() {
    const id = (state.reportId || 'BRS-REPORT').replace(/[^A-Za-z0-9_-]+/g, '-');
    const cv = calculateCVSS31(state.cvss);
    return (state.dateUtc || 'draft') + '_' + id + '_' + (state.programId || 'report') + '_' + cv.tier;
  }

  // Event Wiring
  $$('.preset-btn').forEach(btn => btn.addEventListener('click', () => {
    state = createReportFromPreset(btn.dataset.preset, null, profile);
    renderAll();
    toast('Loaded preset: ' + (PRESETS[btn.dataset.preset]?.label || btn.dataset.preset));
  }));
  $$('.ed-tab').forEach(tab => tab.addEventListener('click', () => {
    $$('.ed-tab').forEach(t => {
      const on = t === tab;
      t.classList.toggle('on', on);
      t.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    $$('.ed-panel').forEach(p => p.classList.toggle('on', p.id === tab.dataset.panel));
  }));
  $$('.mode-btn').forEach(btn => btn.addEventListener('click', () => {
    viewMode = btn.dataset.mode;
    $$('.mode-btn').forEach(b => {
      const on = b === btn;
      b.classList.toggle('on', on);
      b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
    applyChromeTheme();
  }));
  $$('.theme-btn').forEach(btn => btn.addEventListener('click', () => {
    reportTheme = btn.dataset.rtheme;
    $$('.theme-btn').forEach(b => {
      const on = b === btn;
      b.classList.toggle('on', on);
      b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
    applyChromeTheme();
    toast('Paper theme: ' + (reportTheme === 'light' ? 'Boardroom Light' : 'Obsidian Dark'));
  }));

  $('#topProgramSel').addEventListener('change', e => {
    state.programId = e.target.value;
    if ($('#f_programId')) $('#f_programId').value = state.programId;
    renderPreviewAndLinter();
    toast('Program adapter: ' + getProgram(state.programId).name);
  });

  document.addEventListener('input', e => {
    const t = e.target;
    if (t.id && t.id.startsWith('f_')) {
      state[t.id.slice(2)] = t.value;
      if (t.id === 'f_programId') $('#topProgramSel').value = t.value;
      renderPreviewAndLinter();
      return;
    }
    if (t.id === 'p_customAccentPick') {
      profile.customAccent = t.value;
      $('#p_customAccentHex').value = t.value;
      renderPreviewAndLinter();
      return;
    }
    if (t.id === 'p_customAccentHex') {
      const v = t.value.trim();
      if (/^#[0-9a-fA-F]{6}$/.test(v) || v === '') {
        profile.customAccent = v;
        if (v) $('#p_customAccentPick').value = v;
        renderPreviewAndLinter();
      }
      return;
    }
    if (t.id && t.id.startsWith('p_')) {
      const key = t.id.slice(2);
      const prevVal = profile[key];
      profile[key] = t.value;
      if (key === 'reportPrefix' && prevVal && state.reportId && state.reportId.startsWith(prevVal + '-')) {
        const cleanPref = t.value.replace(/[^A-Za-z0-9_-]/g, '');
        if (cleanPref) {
          state.reportId = cleanPref + state.reportId.slice(prevVal.length);
          if ($('#f_reportId')) $('#f_reportId').value = state.reportId;
        }
      }
      if (t.id === 'p_avatarStyle') $('#avatarPreviewThumb').src = resolveAvatarSrc(profile);
      renderPreviewAndLinter();
      return;
    }
    if (t.dataset.stepI !== undefined) { state.steps[Number(t.dataset.stepI)] = t.value; renderPreviewAndLinter(); return; }
    if (t.dataset.pocI !== undefined) { state.pocs[Number(t.dataset.pocI)][t.dataset.pocK] = t.value; renderPreviewAndLinter(); return; }
    if (t.dataset.tlI !== undefined) { state.timeline[Number(t.dataset.tlI)][t.dataset.tlK] = t.value; renderPreviewAndLinter(); return; }
    if (t.dataset.cvssNote !== undefined) { state.cvssNotes[t.dataset.cvssNote] = t.value; renderPreviewAndLinter(); return; }
    if (t.dataset.evCap !== undefined) { state.evidence[Number(t.dataset.evCap)].caption = t.value; renderPreviewAndLinter(); return; }
  });

  document.addEventListener('change', e => {
    const t = e.target;
    if (t.id && t.id.startsWith('att_')) { state.attest[t.id.slice(4)] = t.checked; renderPreviewAndLinter(); }
    else if (t.id && t.id.startsWith('p_') && t.type === 'checkbox') { profile[t.id.slice(2)] = t.checked; renderPreviewAndLinter(); }
    else if (t.dataset.gateI !== undefined) { state.gateChecks[Number(t.dataset.gateI)] = t.checked; renderPreviewAndLinter(); }
  });

  document.addEventListener('click', e => {
    const btn = e.target.closest('button');
    if (!btn) return;
    if (btn.dataset.cvssK) { state.cvss[btn.dataset.cvssK] = btn.dataset.cvssV; renderCvssEditor(); renderPreviewAndLinter(); return; }
    if (btn.dataset.act && btn.dataset.i !== undefined) {
      const i = Number(btn.dataset.i);
      if (btn.dataset.act === 'del') state.steps.splice(i, 1);
      if (btn.dataset.act === 'up' && i > 0) [state.steps[i - 1], state.steps[i]] = [state.steps[i], state.steps[i - 1]];
      if (btn.dataset.act === 'dn' && i < state.steps.length - 1) [state.steps[i + 1], state.steps[i]] = [state.steps[i], state.steps[i + 1]];
      renderStepsEditor(); renderPreviewAndLinter(); return;
    }
    if (btn.dataset.pocDel !== undefined) { state.pocs.splice(Number(btn.dataset.pocDel), 1); renderPocsEditor(); renderPreviewAndLinter(); return; }
    if (btn.dataset.tlDel !== undefined) { state.timeline.splice(Number(btn.dataset.tlDel), 1); renderTimelineEditor(); renderPreviewAndLinter(); return; }
    if (btn.dataset.evAct) {
      const i = Number(btn.dataset.i);
      if (btn.dataset.evAct === 'del') { state.evidence.splice(i, 1); renderEvidenceEditor(); renderPreviewAndLinter(); }
      else if (btn.dataset.evAct === 'redact') openRedactor(i);
    }
  });

  $('#btnApplyVec').addEventListener('click', () => {
    const parsed = parseVector31($('#cvssPasteInput').value);
    if (!parsed) { toast('Invalid CVSS 3.1 vector string'); return; }
    state.cvss = parsed;
    renderCvssEditor();
    renderPreviewAndLinter();
    toast('Applied CVSS v3.1 vector');
  });

  $('#btnAutoRedact').addEventListener('click', () => {
    const res = redactReport(state);
    state = res.report;
    renderAll();
    toast(res.replacements > 0 ? 'Auto-redacted ' + res.replacements + ' secret(s)' : 'No live secrets found to redact');
  });

  $('#btnAddStep').addEventListener('click', () => { state.steps.push(''); renderStepsEditor(); renderPreviewAndLinter(); });
  $('#btnAddPoc').addEventListener('click', () => { state.pocs.push({ label: 'Additional Artifact (Redacted)', lang: 'http', code: '' }); renderPocsEditor(); renderPreviewAndLinter(); });
  $('#btnAddTimeline').addEventListener('click', () => {
    state.timeline.push({ date: new Date().toISOString().replace('T', ' ').slice(0, 16) + ' UTC', event: '' });
    renderTimelineEditor(); renderPreviewAndLinter();
  });

  // Avatar upload / clear / profile import-export
  $('#btnUploadAvatar').addEventListener('click', () => $('#avatarFileInput').click());
  $('#avatarFileInput').addEventListener('change', e => { if (e.target.files?.[0]) ingestCustomAvatar(e.target.files[0]); e.target.value = ''; });
  $('#btnClearAvatar').addEventListener('click', () => {
    profile.avatarDataUrl = '';
    $('#avatarPreviewThumb').src = resolveAvatarSrc(profile);
    renderPreviewAndLinter();
    toast('Reverted to geometric SVG avatar');
  });
  $('#btnClearAccent').addEventListener('click', () => {
    profile.customAccent = '';
    $('#p_customAccentHex').value = '';
    renderPreviewAndLinter();
    toast('Restored palette vector accents');
  });
  $('#btnExportProfile').addEventListener('click', () => {
    downloadFile('bounty-studio-profile.json', JSON.stringify(profile, null, 2), 'application/json;charset=utf-8');
    toast('Exported customizable profile.json (works with CLI & MCP!)');
  });
  $('#btnImportProfile').addEventListener('click', () => $('#profileFileInput').click());
  $('#profileFileInput').addEventListener('change', e => {
    const f = e.target.files?.[0];
    if (!f) return;
    const r = new FileReader();
    r.onload = () => {
      try {
        profile = normalizeProfile(JSON.parse(r.result));
        renderAll();
        toast('Imported profile: ' + profile.name);
      } catch (err) { toast('Invalid profile JSON: ' + err.message); }
    };
    r.readAsText(f);
    e.target.value = '';
  });
  $('#btnResetProfile').addEventListener('click', () => {
    profile = normalizeProfile(DEFAULT_PROFILE);
    renderAll();
    toast('Reset researcher branding profile to defaults');
  });

  // Evidence Dropzone & Clipboard Paste
  const dz = $('#evDropzone'), fi = $('#evFileInput');
  dz.addEventListener('click', () => fi.click());
  fi.addEventListener('change', () => { Array.from(fi.files || []).forEach(addImageFile); fi.value = ''; });
  dz.addEventListener('dragover', e => { e.preventDefault(); dz.classList.add('drag'); });
  dz.addEventListener('dragleave', () => dz.classList.remove('drag'));
  dz.addEventListener('drop', e => { e.preventDefault(); dz.classList.remove('drag'); Array.from(e.dataTransfer.files || []).forEach(addImageFile); });
  window.addEventListener('paste', e => {
    for (const it of Array.from(e.clipboardData?.items || [])) {
      if (it.type && it.type.startsWith('image/')) addImageFile(it.getAsFile());
    }
  });

  // Exports (with non-blocking secret-leak warning guardrail)
  function warnIfSecretsPresent(okMsg) {
    const lint = lintReport(state, state.programId);
    if (lint.errCount > 0) {
      toast('WARNING: ' + lint.errCount + ' secret leak risk(s) detected! Check Gate tab -> Auto-Redact.');
    } else {
      toast(okMsg);
    }
  }
  $('#btnPrintPdf').addEventListener('click', () => {
    const lint = lintReport(state, state.programId);
    if (lint.errCount > 0) toast('WARNING: ' + lint.errCount + ' secret leak risk(s) detected before print!');
    window.print();
  });
  $('#btnCopyMd').addEventListener('click', async () => {
    const md = renderMarkdown(state, profile, state.programId);
    try {
      await navigator.clipboard.writeText(md);
      warnIfSecretsPresent('Copied ' + getProgram(state.programId).shortName + ' Markdown');
    } catch (_) {
      downloadFile(safeSlug() + '.md', md, 'text/markdown;charset=utf-8');
      warnIfSecretsPresent('Downloaded ' + safeSlug() + '.md');
    }
  });
  $('#btnDownloadMd').addEventListener('click', () => {
    downloadFile(safeSlug() + '.md', renderMarkdown(state, profile, state.programId), 'text/markdown;charset=utf-8');
    warnIfSecretsPresent('Downloaded ' + safeSlug() + '.md');
  });
  $('#btnExportHtml').addEventListener('click', () => {
    const html = renderStandaloneHtml(state, profile, { theme: reportTheme, woff2Base64: WOFF2_B64 });
    downloadFile(safeSlug() + '.html', html, 'text/html;charset=utf-8');
    warnIfSecretsPresent('Exported standalone zero-JS HTML dossier');
  });
  $('#btnSaveJson').addEventListener('click', () => {
    downloadFile(safeSlug() + '.json', JSON.stringify(state, null, 2), 'application/json;charset=utf-8');
    toast('Saved finding JSON (CLI & MCP ready)');
  });
  $('#btnLoadJson').addEventListener('click', () => $('#jsonFileInput').click());
  $('#jsonFileInput').addEventListener('change', e => {
    const f = e.target.files?.[0];
    if (!f) return;
    const r = new FileReader();
    r.onload = () => {
      try {
        const parsed = JSON.parse(r.result);
        const check = validateReport(parsed);
        if (!check.valid) throw new Error(check.errors[0]);
        state = normalizeReport(parsed);
        renderAll();
        toast('Loaded finding JSON: ' + f.name);
      } catch (err) { toast('Load failed: ' + err.message); }
    };
    r.readAsText(f);
    e.target.value = '';
  });

  // QA inspection hooks
  window.__BRS = {
    calculateCVSS31,
    parseVector31,
    lintReport: (r, p) => lintReport(r || state, p || state.programId),
    renderMarkdown: (p) => renderMarkdown(state, profile, p || state.programId),
    renderStandaloneHtml: (t) => renderStandaloneHtml(state, profile, { theme: t || reportTheme, woff2Base64: WOFF2_B64 }),
    getState: () => state,
    getProfile: () => profile
  };

  renderAll();
})();
`;

function buildHtml() {
  const coreBundle = buildCoreBundle();
  const fullJs = STUDIO_APP_JS
    .replace('__WOFF2_JSON__', JSON.stringify(WOFF2))
    .replace('__CORE_BUNDLE__', coreBundle);

  // Guard against literal </script> inside bundled JS
  if (fullJs.toLowerCase().includes('</script>')) {
    throw new Error('Bundled Studio JS contains unsafe literal </script> sequence');
  }

  // Verify bundled JS syntax with `node --check`
  const tmp = path.join(os.tmpdir(), `brs-studio-check-${Date.now()}.js`);
  fs.writeFileSync(tmp, fullJs, 'utf8');
  try {
    execFileSync(process.execPath, ['--check', tmp], { stdio: 'pipe' });
  } finally {
    if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
  }

  const groups = new Map();
  for (const p of PROGRAM_LIST) {
    if (!groups.has(p.category)) groups.set(p.category, []);
    groups.get(p.category).push(p);
  }
  const progOpts = Array.from(groups.entries()).map(([cat, list]) =>
    `<optgroup label="${cat}">${list.map(p => `<option value="${p.id}">${p.shortName}</option>`).join('')}</optgroup>`
  ).join('');

  const PRESET_BTN_LABELS = {
    web_api: 'Web / API',
    ai_agentic: 'AI / VRP',
    re_binary: 'Binary / RE',
    crypto_zkp: 'Crypto / ZKP',
    mobile_app: 'Mobile',
    blank: 'Blank'
  };
  const presetBtns = Object.values(PRESETS).map((p, idx) =>
    `<button type="button" class="btn px preset-btn${idx === 0 ? ' on' : ''}" data-preset="${p.id}">${PRESET_BTN_LABELS[p.id] || p.label}</button>`
  ).join('');

  return `<!doctype html>
<html lang="en" data-report-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src 'self' data: blob:; font-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'none';">
<link rel="icon" href="${FAV}">
<title>Bounty Report Studio v${VERSION} // Open-Source Manual &amp; Agentic Disclosure Workbench</title>
<style>
@font-face{font-family:DotGothic16;src:url('data:font/woff2;base64,${WOFF2}') format('woff2');font-style:normal;font-weight:400;font-display:block}
${STUDIO_UI_CSS}
${DOSSIER_CSS}
</style>
<style id="dynPageStyle">@page{size:A4;margin:10mm;background:#000000}</style>
</head>
<body data-mode="split" data-report-theme="dark">

<header class="topbar">
  <div class="brand-row">
    ${GLIDER_DARK_SVG}
    <span class="brand-title">BOUNTY REPORT STUDIO</span>
    <span class="ver-pill">v${VERSION}</span>
    <span class="priv-pill">100% OFFLINE &middot; ZERO TELEMETRY</span>
    <span class="score-pill" id="readinessPill">TRIAGE GATE --%</span>
    <span class="grp-hint" id="saveStatus">READY</span>
  </div>

  <div class="preset-bar" aria-label="Domain presets">
    ${presetBtns}
  </div>

  <div class="action-bar">
    <select class="sel-inline" id="topProgramSel" aria-label="Target bug bounty program">${progOpts}</select>
    <button type="button" class="btn sm mode-btn on" data-mode="split" aria-pressed="true">Split</button>
    <button type="button" class="btn sm mode-btn" data-mode="edit" aria-pressed="false">Edit</button>
    <button type="button" class="btn sm mode-btn" data-mode="preview" aria-pressed="false">Preview</button>
    <button type="button" class="btn sm theme-btn on" data-rtheme="dark" aria-pressed="true">Dark</button>
    <button type="button" class="btn sm theme-btn" data-rtheme="light" aria-pressed="false">Light</button>
    <button type="button" class="btn primary" id="btnCopyMd">Copy MD</button>
    <button type="button" class="btn" id="btnDownloadMd">.MD</button>
    <button type="button" class="btn primary" id="btnPrintPdf">Export PDF</button>
    <button type="button" class="btn" id="btnExportHtml">.HTML</button>
    <button type="button" class="btn sm" id="btnSaveJson">Save JSON</button>
    <button type="button" class="btn sm" id="btnLoadJson">Load JSON</button>
    <input type="file" id="jsonFileInput" aria-label="Import finding JSON file" accept=".json,application/json" hidden>
  </div>
</header>

<div class="workspace">
  <aside class="editor-pane" aria-label="Report editor">
    <nav class="ed-tabs" role="tablist" aria-label="Editor sections">
      <button type="button" class="ed-tab on" role="tab" aria-selected="true" aria-controls="tabDossier" data-panel="tabDossier">Dossier</button>
      <button type="button" class="ed-tab" role="tab" aria-selected="false" aria-controls="tabCvss" data-panel="tabCvss">CVSS 3.1</button>
      <button type="button" class="ed-tab" role="tab" aria-selected="false" aria-controls="tabGate" data-panel="tabGate">Gate (12)</button>
      <button type="button" class="ed-tab" role="tab" aria-selected="false" aria-controls="tabBrand" data-panel="tabBrand">Brand</button>
    </nav>

    <div class="ed-scroll">
      <!-- TAB 1: DOSSIER -->
      <div class="ed-panel on" id="tabDossier" role="tabpanel">
        <div class="grp">
          <div class="grp-h"><span class="grp-title">Target &amp; Scope Ledger</span><span class="grp-hint">Header metadata</span></div>
          <div class="row2">
            <div class="fld"><label for="f_reportId">Report ID</label><input type="text" id="f_reportId"></div>
            <div class="fld"><label for="f_dateUtc">Date (UTC)</label><input type="text" id="f_dateUtc"></div>
          </div>
          <div class="row2">
            <div class="fld"><label for="f_program">Program / Vendor</label><input type="text" id="f_program"></div>
            <div class="fld"><label for="f_programId">Program Adapter</label><select id="f_programId">${progOpts}</select></div>
          </div>
          <div class="row2">
            <div class="fld">
              <label for="f_vector">Domain Vector</label>
              <select id="f_vector">
                <option value="ai">AI Security Research</option>
                <option value="offsec">Offensive Security</option>
                <option value="re_hw">Reversing &amp; Hardware</option>
                <option value="crypto">Cryptography / ZKP</option>
              </select>
            </div>
            <div class="fld"><label for="f_reproRate">Reproducibility</label><input type="text" id="f_reproRate"></div>
          </div>
          <div class="fld"><label for="f_asset">Affected Asset / Scope</label><input type="text" id="f_asset"></div>
          <div class="row2">
            <div class="fld"><label for="f_version">Version / Build / Commit</label><input type="text" id="f_version"></div>
            <div class="fld"><label for="f_blastRadius">Blast Radius</label><input type="text" id="f_blastRadius"></div>
          </div>
          <div class="fld"><label for="f_cwe">Vulnerability Class / CWE</label><input type="text" id="f_cwe"></div>
          <div class="fld"><label for="f_title">Executive Title <span>[Class] in [Component] Allows [Impact]</span></label><textarea id="f_title" rows="2"></textarea></div>
        </div>

        <div class="grp">
          <div class="grp-h"><span class="grp-title">0x00 Summary &amp; 0x01 Boundary</span><span class="grp-hint">15-sec hook</span></div>
          <div class="fld"><label for="f_tldr">0x00 Executive Summary (TL;DR)</label><textarea id="f_tldr" rows="4"></textarea></div>
          <div class="fld"><label for="f_boundary">0x01 Security Boundary &amp; Attack Flow</label><textarea id="f_boundary" class="code" rows="5"></textarea></div>
        </div>

        <div class="grp">
          <div class="grp-h"><span class="grp-title">0x02 Impact Analysis</span><span class="grp-hint">Proven vs. Business risk</span></div>
          <div class="fld"><label for="f_provenImpact">Proven Impact (Controlled Canary)</label><textarea id="f_provenImpact" rows="3"></textarea></div>
          <div class="fld"><label for="f_businessImpact">Business &amp; Security Risk</label><textarea id="f_businessImpact" rows="4"></textarea></div>
        </div>

        <div class="grp">
          <div class="grp-h"><span class="grp-title">0x03 Root Cause Analysis</span><span class="grp-hint">Why it fails</span></div>
          <div class="fld"><label for="f_rootCause">Root Cause Explanation</label><textarea id="f_rootCause" rows="4"></textarea></div>
          <div class="fld"><label for="f_rootCauseCode">Vulnerable Logic / Decompiled Snippet (Optional)</label><textarea id="f_rootCauseCode" class="code" rows="5"></textarea></div>
        </div>

        <div class="grp">
          <div class="grp-h">
            <span class="grp-title">0x04 Steps to Reproduce</span>
            <button type="button" class="btn sm primary" id="btnAddStep">+ Step</button>
          </div>
          <div class="fld" style="margin-bottom:10px"><label for="f_prereqs">Prerequisites</label><textarea id="f_prereqs" rows="3"></textarea></div>
          <div id="stepsList"></div>
        </div>

        <div class="grp">
          <div class="grp-h">
            <span class="grp-title">0x05 Proof of Concept &amp; Exhibits</span>
            <button type="button" class="btn sm primary" id="btnAddPoc">+ PoC Block</button>
          </div>
          <div id="pocsList"></div>
          <div class="dropzone" id="evDropzone">
            Drop screenshots here, click to browse, or press <b>Ctrl+V</b> to paste.<br>
            <span class="grp-hint">Click "Redact" on any exhibit to permanently burn obsidian masks over sensitive pixels.</span>
            <input type="file" id="evFileInput" aria-label="Upload visual evidence images" accept="image/*" multiple hidden>
          </div>
          <div id="evidenceList"></div>
        </div>

        <div class="grp">
          <div class="grp-h"><span class="grp-title">0x06 Recommended Remediation</span><span class="grp-hint">Patch + Hardening</span></div>
          <div class="fld"><label for="f_remediationImmediate">Immediate Fix</label><textarea id="f_remediationImmediate" rows="3"></textarea></div>
          <div class="fld"><label for="f_remediationDiff">Proposed Patch Diff (Optional)</label><textarea id="f_remediationDiff" class="code" rows="5"></textarea></div>
          <div class="fld"><label for="f_remediationArch">Architectural Defense-in-Depth &amp; Regression Test</label><textarea id="f_remediationArch" rows="4"></textarea></div>
        </div>

        <div class="grp">
          <div class="grp-h">
            <span class="grp-title">0x07 Timeline &amp; Safe Harbor</span>
            <button type="button" class="btn sm primary" id="btnAddTimeline">+ UTC Event</button>
          </div>
          <div id="timelineList"></div>
          <div class="chk-list" style="margin-top:8px">
            <label class="chk-row"><input type="checkbox" id="att_scope"><span>Tested strictly within authorized in-scope assets.</span></label>
            <label class="chk-row"><input type="checkbox" id="att_minimal"><span>Minimal non-destructive PoC only.</span></label>
            <label class="chk-row"><input type="checkbox" id="att_noPii"><span>Zero third-party PII stored or exfiltrated.</span></label>
            <label class="chk-row"><input type="checkbox" id="att_cleanup"><span>Test artifacts cleaned up &amp; tokens redacted.</span></label>
          </div>
        </div>
      </div>

      <!-- TAB 2: CVSS 3.1 -->
      <div class="ed-panel" id="tabCvss" role="tabpanel">
        <div class="cvss-hero">
          <div>
            <div class="grp-title" id="cvssTierBadge">HIGH</div>
            <div class="grp-hint" id="cvssSubScores" style="margin-top:4px">Exploitability: -- | Impact: --</div>
          </div>
          <div class="cvss-big" id="cvssScoreBig">0.0</div>
        </div>
        <div class="cvss-vec-out" id="cvssVecString">CVSS:3.1/...</div>
        <div class="grp">
          <div class="grp-h"><span class="grp-title">Quick-Paste Vector Parser</span><span class="grp-hint">FIRST.org v3.1</span></div>
          <div style="display:flex;gap:6px">
            <input type="text" id="cvssPasteInput" aria-label="Paste CVSS v3.1 vector string" placeholder="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N" style="flex:1;background:var(--input);border:1px solid #2b2b38;padding:6px 8px;font-size:10.8px">
            <button type="button" class="btn primary sm" id="btnApplyVec">Apply</button>
          </div>
        </div>
        <div class="grp">
          <div class="grp-h"><span class="grp-title">Base Metrics &amp; Rationale</span><span class="grp-hint">Rendered in 0x02</span></div>
          <div id="cvssMetricsHost"></div>
        </div>
        <div class="grp">
          <div class="grp-h"><span class="grp-title">CVSS v4.0 Reference (Optional)</span><span class="grp-hint">Forward-compat</span></div>
          <div class="fld"><label for="f_cvss4">CVSS v4.0 Vector String</label><input type="text" id="f_cvss4" placeholder="CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:H/SI:N/SA:N"></div>
        </div>
      </div>

      <!-- TAB 3: PROGRAM-AWARE TRIAGE GATE -->
      <div class="ed-panel" id="tabGate" role="tabpanel">
        <div class="grp">
          <div class="grp-h">
            <span class="grp-title">Secret &amp; Triage Linter</span>
            <button type="button" class="btn sm primary" id="btnAutoRedact">Auto-Redact Secrets</button>
          </div>
          <div class="grp-hint" id="lintSummary" style="margin-bottom:8px">Scanning...</div>
          <div id="lintResults"></div>
        </div>
        <div class="grp">
          <div class="grp-h"><span class="grp-title" id="progIntelTitle">Program Playbook</span></div>
          <div class="grp-hint" id="progIntelScale" style="margin-bottom:8px"></div>
          <div class="prog-intel" id="progIntelBody"></div>
        </div>
        <div class="grp">
          <div class="grp-h"><span class="grp-title">16-Point Submission Flight Check</span><span class="grp-hint">Maximize trust &amp; payout</span></div>
          <div class="chk-list" id="gateList"></div>
        </div>
      </div>

      <!-- TAB 4: BRAND & THEME CUSTOMIZATION -->
      <div class="ed-panel" id="tabBrand" role="tabpanel">
        <div class="grp">
          <div class="grp-h">
            <span class="grp-title">Researcher / Team Identity</span>
            <div style="display:flex;gap:4px">
              <button type="button" class="btn sm primary" id="btnExportProfile">Export</button>
              <button type="button" class="btn sm" id="btnImportProfile">Import</button>
              <input type="file" id="profileFileInput" aria-label="Import researcher profile JSON" accept=".json,application/json" hidden>
            </div>
          </div>
          <div class="row2">
            <div class="fld"><label for="p_name">Display Name</label><input type="text" id="p_name"></div>
            <div class="fld"><label for="p_handle">Handle</label><input type="text" id="p_handle"></div>
          </div>
          <div class="row2">
            <div class="fld"><label for="p_role">Role / Title</label><input type="text" id="p_role"></div>
            <div class="fld"><label for="p_organization">Organization</label><input type="text" id="p_organization"></div>
          </div>
          <div class="row2">
            <div class="fld"><label for="p_website">Website / Portfolio</label><input type="text" id="p_website"></div>
            <div class="fld"><label for="p_reportPrefix">Report ID Prefix</label><input type="text" id="p_reportPrefix"></div>
          </div>
          <div class="fld"><label for="p_pgp">PGP / Encrypted Contact Note</label><input type="text" id="p_pgp"></div>
          <div class="fld"><label for="p_dossierTag">Header Dossier Tag</label><input type="text" id="p_dossierTag"></div>
          <div class="fld"><label for="p_classification">Classification Watermark</label><input type="text" id="p_classification"></div>
        </div>

        <div class="grp">
          <div class="grp-h"><span class="grp-title">Avatar / Team Logo</span><span class="grp-hint">Embedded locally</span></div>
          <div style="display:flex;align-items:center;gap:12px;margin-bottom:10px">
            <img id="avatarPreviewThumb" src="" alt="Avatar preview" style="width:48px;height:48px;border-radius:50%;object-fit:cover;border:1px solid var(--acc-dim);background:#000">
            <div style="display:flex;flex-wrap:wrap;gap:6px">
              <button type="button" class="btn sm primary" id="btnUploadAvatar">Upload Custom Image</button>
              <button type="button" class="btn sm" id="btnClearAvatar">Use SVG Mark</button>
              <input type="file" id="avatarFileInput" aria-label="Upload custom avatar or team logo" accept="image/*" hidden>
            </div>
          </div>
          <div class="fld">
            <label for="p_avatarStyle">Built-in Geometric Avatar</label>
            <select id="p_avatarStyle">
              <option value="prism_glider">Prism Glider (Hacker Emblem)</option>
              <option value="hex_badge">Hexagonal Lattice</option>
              <option value="minimal_shield">Minimal Verified Shield</option>
            </select>
          </div>
        </div>

        <div class="grp">
          <div class="grp-h"><span class="grp-title">Palette &amp; Typography</span><span class="grp-hint">Applies to HTML &amp; PDF</span></div>
          <div class="row2">
            <div class="fld">
              <label for="p_palette">Color Palette</label>
              <select id="p_palette">
                <option value="v4_prism">V4 Shell Zero (Prism)</option>
                <option value="mono_noir">Monochrome Editorial</option>
                <option value="cobalt_corp">Cobalt Enterprise</option>
                <option value="phosphor_crt">Phosphor Matrix</option>
                <option value="crimson_ops">Crimson Red-Team</option>
              </select>
            </div>
            <div class="fld">
              <label for="p_headingFont">Heading Typography</label>
              <select id="p_headingFont">
                <option value="pixel">DotGothic16 (Pixel Cyber)</option>
                <option value="mono">Technical Monospace</option>
                <option value="sans">Clean Editorial Sans</option>
              </select>
            </div>
          </div>
          <div class="fld">
            <label for="p_customAccentHex">Custom Accent Override (Optional #RRGGBB)</label>
            <div class="color-row">
              <input type="color" id="p_customAccentPick" aria-label="Custom accent color picker" value="#c260ff">
              <input type="text" id="p_customAccentHex" placeholder="Leave blank for vector-adaptive palette">
              <button type="button" class="btn sm" id="btnClearAccent">Reset</button>
            </div>
          </div>
          <div class="chk-list" style="margin-top:10px">
            <label class="chk-row"><input type="checkbox" id="p_showAvatar"><span>Show Researcher Avatar / Logo in Masthead</span></label>
            <label class="chk-row"><input type="checkbox" id="p_showGlider"><span>Show Geometric Emblem in Footer</span></label>
            <label class="chk-row"><input type="checkbox" id="p_showCvss4"><span>Display CVSS v4.0 Reference Pill</span></label>
            <label class="chk-row"><input type="checkbox" id="p_showAttestation"><span>Include Safe-Harbor &amp; Ethical Attestation</span></label>
          </div>
          <div style="margin-top:10px;display:flex;justify-content:flex-end">
            <button type="button" class="btn sm danger" id="btnResetProfile">Reset Profile Defaults</button>
          </div>
        </div>
      </div>
    </div>
  </aside>

  <main class="preview-pane" aria-label="Live report preview">
    <div class="preview-toolbar">
      <span>LIVE DOSSIER PREVIEW &middot; EXACT A4 PDF / STANDALONE HTML LAYOUT</span>
      <span>MIT Open Source &middot; Created by Matteo Pisani (@xonoxitron)</span>
    </div>
    <article class="dossier" id="dossierRoot" data-vec="offsec" data-theme="dark"></article>
  </main>
</div>

<div class="modal-bg" id="redactModal" role="dialog" aria-modal="true" aria-label="Exhibit redaction tool">
  <div class="modal">
    <div class="modal-h">
      <span>EXHIBIT REDACTION TOOL // BURN-IN OBSIDIAN MASK</span>
      <button type="button" class="btn sm" id="btnRedactCancel">Close</button>
    </div>
    <div class="modal-body"><canvas id="redactCanvas"></canvas></div>
    <div class="modal-f">
      <span>Click and drag over tokens, cookies, emails, or victim IDs to mask pixels permanently.</span>
      <div style="display:flex;gap:8px">
        <button type="button" class="btn" id="btnRedactUndo">Undo Box</button>
        <button type="button" class="btn primary" id="btnRedactApply">Burn Redaction &amp; Save</button>
      </div>
    </div>
  </div>
</div>

<div class="toast" id="toast" role="status" aria-live="polite"></div>

<script>
${fullJs}
</script>
</body>
</html>`;
}

function buildTemplates() {
  const tplDir = path.join(ROOT, 'templates');
  fs.mkdirSync(tplDir, { recursive: true });
  const map = [
    ['01-web-api-cloud.md', 'web_api', 'hackerone'],
    ['02-ai-agentic-vrp.md', 'ai_agentic', 'google_ai_vrp'],
    ['03-binary-re-hardware.md', 're_binary', 'google_vrp'],
    ['04-crypto-zkp-web3.md', 'crypto_zkp', 'immunefi'],
    ['05-mobile-app.md', 'mobile_app', 'apple_bounty']
  ];
  for (const [fname, presetId, progId] of map) {
    const rep = createReportFromPreset(presetId, progId, DEFAULT_PROFILE);
    rep.dateUtc = 'YYYY-MM-DD';
    const md = renderMarkdown(rep, DEFAULT_PROFILE, progId);
    fs.writeFileSync(path.join(tplDir, fname), md, 'utf8');
  }
}

fs.mkdirSync(path.join(ROOT, 'dist'), { recursive: true });
const outHtml = buildHtml();
const outPath = path.join(ROOT, 'dist', 'bounty-report-studio.html');
fs.writeFileSync(outPath, outHtml, 'utf8');
buildTemplates();
console.log(`Built ${outPath} (${Buffer.byteLength(outHtml, 'utf8').toLocaleString()} bytes) + 5 standalone Markdown templates.`);
