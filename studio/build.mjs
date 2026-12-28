#!/usr/bin/env node
/**
 * Deterministic Single-File Web Studio & Standalone Template Compiler.
 * Bundles core/*.mjs + DotGothic16 WOFF2 into zero-dependency dist/bounty-report-studio.html
 * with strict build-time SHA-256 script CSP, and regenerates templates/*.md cleanly.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { BUILTIN_AVATARS, DEFAULT_PROFILE, PRESETS, VERSION, createReportFromPreset, GLIDER_DARK_SVG } from '../core/presets.mjs';
import { PROGRAM_LIST } from '../core/programs.mjs';
import { DOSSIER_CSS, renderMarkdown } from '../core/renderers.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

const WOFF2 = fs.readFileSync(path.join(ROOT, 'studio', 'dotgothic16.woff2.b64'), 'utf8').trim();
const FAV = fs.readFileSync(path.join(ROOT, 'studio', 'favicon.datauri.txt'), 'utf8').trim();

function stripModuleSyntax(src) {
  return src
    .replace(/^\s*import\s+[\s\S]*?from\s+['"][^'"]+['"];?\s*$/gm, '')
    .replace(/^\s*export\s+\{[\s\S]*?\}\s+from\s+['"][^'"]+['"];?\s*$/gm, '')
    .replace(/^\s*export\s+(?=(const|let|var|function)\b)/gm, '');
}

function buildCoreBundle() {
  const order = ['cvss40.mjs', 'cvss31.mjs', 'programs.mjs', 'presets.mjs', 'validate.mjs', 'linter.mjs', 'manifest.mjs', 'renderers.mjs', 'sarif.mjs'];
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
  --acc:#fcbc4e;--acc-dim:rgba(252,188,78,.46);--topbar-h:76px;
  --prism:linear-gradient(90deg,rgba(194,96,255,.72) 0%,rgba(72,216,252,.62) 36%,rgba(68,242,146,.62) 70%,rgba(252,188,78,.56) 100%);
}
*{box-sizing:border-box;margin:0;padding:0}
html,body{min-height:100%;background:var(--bg);color:var(--fg);font-family:var(--mono);-webkit-font-smoothing:antialiased}
button,input,select,textarea{font-family:inherit;color:inherit}
:focus-visible{outline:2px solid var(--acc);outline-offset:2px}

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
.btn:hover:not(:disabled):not(.on){border-color:var(--acc);color:#fff}
.btn:disabled{opacity:.4;cursor:not-allowed}
.btn.on,.btn.on:hover:not(:disabled){background:#fff;color:#000;border-color:var(--acc);font-weight:600}
.btn.px{font-family:var(--px);text-transform:uppercase;font-size:9.8px;letter-spacing:.05em}
.btn.primary{border-color:var(--acc);color:#fff;background:rgba(255,255,255,.05)}
.btn.primary:hover:not(:disabled){background:#fff;color:#000}
.btn.danger{border-color:rgba(255,92,92,.45);color:#ff8686}
.btn.danger:hover:not(:disabled){background:#ff5c5c;color:#000;border-color:#ff5c5c}
.btn.sm{padding:4px 7px;font-size:9.5px}
.sel-inline{background:#0d0d14;color:#f4f4f4;border:1px solid #2b2b38;padding:4px 7px;font-size:10.2px;cursor:pointer;max-width:210px}

.workspace{display:grid;grid-template-columns:minmax(360px,475px) minmax(0,1fr);min-height:calc(100vh - var(--topbar-h))}
body[data-mode="edit"] .workspace{grid-template-columns:minmax(0,840px);justify-content:center}
body[data-mode="edit"] .preview-pane{display:none}
body[data-mode="preview"] .workspace{grid-template-columns:minmax(0,1fr)}
body[data-mode="preview"] .editor-pane{display:none}

.editor-pane{
  background:var(--panel);border-right:1px solid var(--line);
  display:flex;flex-direction:column;height:calc(100vh - var(--topbar-h));position:sticky;top:var(--topbar-h);
}
.ed-tabs{display:grid;grid-template-columns:repeat(4,1fr);border-bottom:1px solid var(--line);background:#08080d}
.ed-tab{
  background:none;border:none;border-bottom:2px solid transparent;padding:10px 4px;
  font-family:var(--px);font-size:10px;letter-spacing:.04em;color:var(--muted);cursor:pointer;text-transform:uppercase;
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
.fld label{display:flex;justify-content:space-between;align-items:center;gap:8px;font-size:9.4px;letter-spacing:.1em;text-transform:uppercase;color:#a8a8b8;margin-bottom:4px}
.fld input[type="text"],.fld select,.fld textarea{
  width:100%;background:var(--input);border:1px solid #2b2b38;color:var(--fg);
  padding:7px 9px;font-size:11.3px;line-height:1.48;transition:border-color .15s;
}
.fld input[type="text"]:focus,.fld select:focus,.fld textarea:focus{border-color:var(--acc)}
.fld textarea{resize:vertical;min-height:62px}
.fld textarea.code{font-size:10.6px;min-height:86px;line-height:1.45}
.row2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
.color-row{display:flex;gap:8px;align-items:center}
.color-row input[type="color"]{width:40px;height:32px;background:none;border:1px solid #2b2b38;cursor:pointer;padding:2px;flex:0 0 auto}
.paste-row{display:flex;gap:6px;align-items:center}
.paste-row input{flex:1;min-width:0;background:var(--input);border:1px solid #2b2b38;padding:6px 8px;font-size:10.8px}
.paste-row input:focus{border-color:var(--acc)}

.dyn-item{border:1px solid #23232e;background:#0b0b12;padding:9px;margin-bottom:8px}
.dyn-head{display:flex;justify-content:space-between;align-items:center;gap:6px;margin-bottom:6px;font-size:10px;color:var(--acc)}
.dyn-actions{display:flex;gap:4px}

.cvss-hero{display:flex;align-items:center;justify-content:space-between;gap:12px;border:1px solid var(--acc-dim);background:#07070c;padding:12px;margin-bottom:10px}
.cvss-big{font-family:var(--px);font-size:30px;line-height:1;font-variant-numeric:tabular-nums}
.cvss-vec-out{font-size:10px;color:#d6d6e2;background:#0f0f18;border:1px solid #282836;padding:6px 8px;margin-bottom:10px;word-break:break-all}
.cvss4-status{margin-top:8px;font-size:10.3px;line-height:1.45;padding:7px 9px;border:1px solid #252534;background:#07070c;color:var(--muted)}
.cvss4-status.ok{border-color:rgba(68,242,146,.52);background:rgba(68,242,146,.07);color:#d6ffe7}
.cvss4-status.ok.sev-critical{border-color:rgba(255,92,92,.62);background:rgba(255,92,92,.09);color:#ffd2d2}
.cvss4-status.ok.sev-high{border-color:rgba(252,188,78,.62);background:rgba(252,188,78,.09);color:#ffebc2}
.cvss4-status.ok.sev-medium{border-color:rgba(72,216,252,.58);background:rgba(72,216,252,.08);color:#ccf4ff}
.cvss4-status.err{border-color:rgba(255,92,92,.72);background:rgba(255,92,92,.11);color:#ffb3b3}
.fld input[aria-invalid="true"]{border-color:#ff5c5c !important}
.sarif-queue-bar{
  display:none;background:#0a0a12;border-bottom:1px solid var(--line);
  padding:7px 14px;gap:8px;align-items:center;flex-wrap:wrap;
}
.sarif-queue-bar.open{display:flex}
.sarif-queue-meta{display:flex;align-items:center;gap:6px;flex-wrap:wrap;font-size:10px;letter-spacing:.08em;color:var(--acc);text-transform:uppercase}
.sarif-queue-pills{display:flex;gap:5px;overflow-x:auto;flex:1;min-width:200px;padding:2px 0;align-items:center}
.sarif-pill{
  background:#0d0d16;color:#c8c8d6;border:1px solid #2b2b3a;padding:4px 8px;
  font-size:9.8px;cursor:pointer;display:inline-flex;align-items:center;gap:6px;white-space:nowrap;flex:0 0 auto;
}
.sarif-pill:hover{border-color:var(--acc);color:#fff}
.sarif-pill.on{background:#fff;color:#000;border-color:var(--acc);font-weight:700}
.sarif-pill .sq-tag{font-size:8.5px;padding:1px 4px;border:1px solid currentColor;letter-spacing:.06em}
.sarif-pill .sq-kev{color:#ff5c5c;border-color:#ff5c5c;font-weight:700}
.sarif-pill.on .sq-kev{color:#b91c1c;border-color:#b91c1c}
.manifest-body{padding:14px;overflow:auto;background:#06060b;width:100%;font-size:11px;line-height:1.55}
.manifest-kv{display:grid;grid-template-columns:150px minmax(0,1fr);gap:6px 12px;margin-top:10px;border:1px solid #242432;background:#0a0a12;padding:10px 12px}
.manifest-kv dt{font-size:9.5px;text-transform:uppercase;letter-spacing:.1em;color:var(--muted)}
.manifest-kv dd{color:var(--fg);word-break:break-all;font-size:10.5px}
.manifest-mismatches{margin-top:10px;padding-left:18px;color:#ffb3b3;font-size:10.5px}
.manifest-mismatches li{margin-bottom:4px}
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
  max-width:calc(100vw - 24px);overflow-wrap:anywhere;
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

@media(prefers-reduced-motion:reduce){
  .btn,.fld input,.fld select,.fld textarea,.toast{transition:none}
}
@media(max-width:1080px),(max-height:560px){
  .topbar{position:static}
}
@media(max-width:1080px){
  .workspace{grid-template-columns:minmax(0,1fr)}
  .editor-pane{height:auto;position:static;border-right:none;border-bottom:1px solid var(--line)}
}
@media(max-width:480px){
  .row2{grid-template-columns:minmax(0,1fr)}
  .preview-pane{padding:12px 10px 36px}
}
@page{size:A4;margin:10mm;background:#000}
@media print{
  html,body{background:#000 !important;margin:0 !important;padding:0 !important;-webkit-print-color-adjust:exact;print-color-adjust:exact}
  body[data-report-theme="light"],html[data-report-theme="light"]{background:#fff !important}
  .topbar,.sarif-queue-bar,.editor-pane,.preview-toolbar,.toast,.modal-bg{display:none !important}
  .workspace{display:block !important;min-height:0 !important}
  body[data-mode="edit"] .preview-pane,.preview-pane{display:block !important;padding:0 !important;background:none !important;overflow:visible !important}
  .dossier{max-width:none !important;width:100% !important;border:none !important;box-shadow:none !important;padding:4px 6px !important;margin:0 !important}
  .d-sec{display:block !important}
  .d-sec-off{display:flex;align-items:baseline;gap:10px;margin-bottom:8px;break-after:avoid}
  .d-fig,.d-impact-card,.d-masthead,.d-title-block,.d-prereqs-wrap,.d-attest{break-inside:avoid}
  .d-subh,.d-code-head{break-after:avoid}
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

  function safeLsGet(k) {
    try { return localStorage.getItem(k); } catch (_) { return null; }
  }

  let profile = (() => {
    try {
      const saved = safeLsGet(PROFILE_KEY);
      if (saved) return normalizeProfile(JSON.parse(saved));
    } catch (_) {}
    return normalizeProfile(DEFAULT_PROFILE);
  })();

  let state = (() => {
    try {
      const saved = safeLsGet(DRAFT_KEY);
      if (saved) {
        const parsed = JSON.parse(saved);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && validateReport(parsed).valid) {
          return normalizeReport(parsed);
        }
      }
    } catch (_) {}
    return createReportFromPreset('web_api', 'hackerone', profile);
  })();

  let reportTheme = 'dark';
  let viewMode = 'split';
  let toastTimer = 0;
  let quotaWarned = false;
  let lastReportPrefix = (profile.reportPrefix || 'BRS').replace(/[^A-Za-z0-9_-]/g, '') || 'BRS';
  let sarifQueue = [];
  let sarifQueueIdx = -1;
  let sarifQueueTools = [];
  let manifestTriggerEl = null;

  function toast(msg) {
    const t = $('#toast');
    t.textContent = msg;
    t.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.remove('show'), 2800);
  }

  function persist() {
    let draftOk = true;
    try { localStorage.setItem(PROFILE_KEY, JSON.stringify(profile)); } catch (_) {}
    try {
      localStorage.setItem(DRAFT_KEY, JSON.stringify(state));
      quotaWarned = false;
    } catch (_) {
      draftOk = false;
    }
    if (draftOk) {
      $('#saveStatus').textContent = 'AUTOSAVED LOCAL';
    } else {
      $('#saveStatus').textContent = 'STORAGE FULL (USE SAVE JSON)';
      if (!quotaWarned) {
        quotaWarned = true;
        toast('Browser storage full (large exhibits) - use Save JSON to back up your draft.');
      }
    }
  }

  // Keep --topbar-h synced with wrapped topbar height so sticky editor tabs are never clipped
  const topbarEl = $('.topbar');
  function syncTopbarHeight() {
    if (topbarEl) {
      document.documentElement.style.setProperty('--topbar-h', Math.ceil(topbarEl.getBoundingClientRect().height) + 'px');
    }
  }
  if (typeof ResizeObserver !== 'undefined' && topbarEl) {
    new ResizeObserver(syncTopbarHeight).observe(topbarEl);
  }
  window.addEventListener('resize', syncTopbarHeight);
  syncTopbarHeight();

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

  function effectiveFindingScore(rep) {
    if (rep && typeof rep.cvss4 === 'string' && rep.cvss4.trim() && parseVector40(rep.cvss4)) {
      const c4 = calculateCVSS40(rep.cvss4);
      return { score: c4.score, scoreNum: c4.scoreNum, tier: c4.tier, v4: true };
    }
    const c3 = calculateCVSS31(rep.cvss);
    return { score: c3.score, scoreNum: c3.scoreNum, tier: c3.tier, v4: false };
  }

  function renderSarifQueueBar() {
    const bar = $('#sarifQueueBar');
    if (!bar) return;
    if (sarifQueue.length <= 1) {
      bar.classList.remove('open');
      syncTopbarHeight();
      return;
    }
    bar.classList.add('open');
    const toolsLbl = sarifQueueTools.length ? ' · ' + sarifQueueTools.join(', ') : '';
    $('#sarifQueueLabel').textContent = 'SARIF FINDINGS (' + (sarifQueueIdx + 1) + '/' + sarifQueue.length + ')' + toolsLbl;
    $('#btnSarifPrev').disabled = sarifQueueIdx <= 0;
    $('#btnSarifNext').disabled = sarifQueueIdx >= sarifQueue.length - 1;
    $('#sarifQueuePills').innerHTML = sarifQueue.map((rep, idx) => {
      const eff = effectiveFindingScore(rep);
      const on = idx === sarifQueueIdx;
      const rule = rep.sarifSource?.ruleId || rep.cwe || rep.reportId;
      const loc = (rep.asset || '').slice(0, 34);
      const isRev = rep.sarifSource?.kind === 'review';
      return '<button type="button" class="sarif-pill' + (on ? ' on' : '') + '" data-sq-idx="' + idx + '"' + (on ? ' aria-current="true"' : '') + '>' +
        '<span>#' + (idx + 1) + '</span>' +
        '<span class="sq-tag">' + escHtml(eff.score + ' ' + eff.tier) + '</span>' +
        (rep.kev ? '<span class="sq-tag sq-kev">KEV</span>' : '') +
        (isRev ? '<span class="sq-tag">REVIEW</span>' : '') +
        '<span>' + escHtml(String(rule).slice(0, 28)) + (loc ? ' · ' + escHtml(loc) : '') + '</span>' +
        '</button>';
    }).join('');
    syncTopbarHeight();
  }

  function selectSarifFinding(idx) {
    if (!Number.isInteger(idx) || idx < 0 || idx >= sarifQueue.length) return false;
    if (sarifQueueIdx >= 0 && sarifQueueIdx < sarifQueue.length) {
      sarifQueue[sarifQueueIdx] = state;
    }
    sarifQueueIdx = idx;
    state = normalizeReport(sarifQueue[idx]);
    sarifQueue[idx] = state;
    $('#cvssPasteInput').value = '';
    renderAll();
    return true;
  }

  function loadSarifIntoStudio(rawSarif) {
    const res = importSarifToReports(rawSarif, { programId: state.programId, profile, redact: true });
    if (!res.reports.length) throw new Error('No importable results found in SARIF 2.1.0 file');
    const sorted = res.reports
      .map(r => normalizeReport(r))
      .sort((a, b) => effectiveFindingScore(b).scoreNum - effectiveFindingScore(a).scoreNum);
    sarifQueue = sorted;
    sarifQueueTools = res.summary.toolNames || [];
    sarifQueueIdx = 0;
    state = sorted[0];
    $('#cvssPasteInput').value = '';
    renderAll();
    return res;
  }

  function renderCvss4LiveStatus() {
    const box = $('#cvss4Status');
    const inp = $('#f_cvss4');
    if (!box) return;
    const raw = typeof state.cvss4 === 'string' ? state.cvss4.trim() : '';
    if (!raw) {
      box.className = 'cvss4-status';
      box.textContent = 'Optional - paste any FIRST.org CVSS:4.0/... vector for live MacroVector scoring (EQ1-EQ6).';
      if (inp) inp.removeAttribute('aria-invalid');
      return;
    }
    const check = inspectVector40(raw);
    if (!check.valid) {
      box.className = 'cvss4-status err';
      box.innerHTML = '<strong>[INVALID CVSS v4.0]</strong> ' + escHtml(check.error);
      if (inp) inp.setAttribute('aria-invalid', 'true');
      return;
    }
    const cv4 = calculateCVSS40(check.vector);
    box.className = 'cvss4-status ok sev-' + cv4.tier.toLowerCase();
    box.innerHTML = '<strong>CVSS v4.0: ' + escHtml(cv4.score) + ' ' + escHtml(cv4.tier) + '</strong> (' +
      escHtml(cv4.nomenclature) + ' &middot; MacroVector <code>' + escHtml(cv4.macroVector) + '</code> &middot; ' +
      escHtml(cv4.vrt) + ')';
    if (inp) inp.removeAttribute('aria-invalid');
  }

  function renderPreviewAndLinter() {
    if (sarifQueueIdx >= 0 && sarifQueueIdx < sarifQueue.length) {
      sarifQueue[sarifQueueIdx] = state;
    }
    applyChromeTheme();
    $('#dossierRoot').innerHTML = renderDossierInnerHtml(state, profile);

    const cv = calculateCVSS31(state.cvss);
    $('#cvssScoreBig').textContent = cv.score;
    $('#cvssTierBadge').textContent = cv.tier + ' · ' + cv.vrt + ' · MSRC ' + cv.msrc;
    $('#cvssSubScores').textContent = 'Exploitability: ' + cv.exploitability + ' | Impact: ' + cv.impact;
    $('#cvssVecString').textContent = cv.vector;
    renderCvss4LiveStatus();
    renderSarifQueueBar();

    const lint = lintReport(state, state.programId);
    $('#readinessPill').textContent = 'TRIAGE GATE ' + lint.readiness + '%';
    $('#readinessPill').style.borderColor = lint.errCount > 0 ? '#ff5c5c' : lint.readiness >= 85 ? '#44f292' : '#fcbc4e';
    $('#lintSummary').textContent = lint.errCount + ' blockers · ' + lint.warnCount + ' advisories · ' + lint.checkedCount + '/' + GATE_ITEMS.length + ' checks';
    const gateTab = $('#tabBtnGate');
    if (gateTab) gateTab.textContent = 'Gate (' + lint.checkedCount + '/' + GATE_ITEMS.length + ')';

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
      'reportId', 'dateUtc', 'program', 'programId', 'vector', 'asset', 'version', 'cwe', 'cve',
      'reproRate', 'blastRadius', 'title', 'tldr', 'boundary', 'provenImpact', 'businessImpact',
      'rootCause', 'rootCauseCode', 'prereqs', 'remediationImmediate', 'remediationDiff',
      'remediationArch', 'cvss4'
    ];
    for (const k of keys) {
      const el = $('#f_' + k);
      if (el) el.value = state[k] ?? '';
    }
    if ($('#f_epss')) $('#f_epss').value = (typeof state.epss === 'number' && Number.isFinite(state.epss)) ? String(state.epss) : '';
    if ($('#f_kev')) $('#f_kev').checked = state.kev === true;
    $('#topProgramSel').value = state.programId || 'hackerone';
    for (const ak of ['scope', 'minimal', 'noPii', 'cleanup']) {
      const cb = $('#att_' + ak);
      if (cb) cb.checked = !!state.attest[ak];
    }

    const pKeys = ['name', 'handle', 'role', 'organization', 'website', 'pgp', 'reportPrefix', 'classification', 'dossierTag', 'avatarStyle', 'palette', 'headingFont'];
    for (const pk of pKeys) {
      const el = $('#p_' + pk);
      if (el) el.value = profile[pk] ?? '';
    }
    const activeAcc = resolveThemeVars(profile, state.vector, 'dark').acc;
    $('#p_customAccentHex').value = profile.customAccent || '';
    $('#p_customAccentPick').value = profile.customAccent || activeAcc;
    for (const tb of ['showAvatar', 'showGlider', 'showCvss4', 'showAttestation']) {
      const cb = $('#p_' + tb);
      if (cb) cb.checked = !!profile[tb];
    }
    $('#avatarPreviewThumb').src = resolveAvatarSrc(profile);
    $$('.preset-btn').forEach(b => {
      const on = !!state.presetId && b.dataset.preset === state.presetId;
      b.classList.toggle('on', on);
      b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
  }

  function renderStepsEditor() {
    const len = (state.steps || []).length;
    $('#stepsList').innerHTML = (state.steps || []).map((s, i) => \`
      <div class="dyn-item">
        <div class="dyn-head">
          <span>STEP \${String(i + 1).padStart(2, '0')}</span>
          <div class="dyn-actions">
            <button type="button" class="btn sm" data-act="up" data-i="\${i}"\${i === 0 ? ' disabled' : ''}>Up</button>
            <button type="button" class="btn sm" data-act="dn" data-i="\${i}"\${i === len - 1 ? ' disabled' : ''}>Dn</button>
            <button type="button" class="btn sm danger" data-act="del" data-i="\${i}">Del</button>
          </div>
        </div>
        <div class="fld"><textarea rows="2" aria-label="Reproduction step \${i + 1}" data-step-i="\${i}">\${escHtml(s)}</textarea></div>
      </div>
    \`).join('');
  }

  function renderPocsEditor() {
    const baseLangs = ['http', 'bash', 'python', 'json', 'solidity', 'c', 'diff', 'text', 'javascript', 'typescript', 'rust', 'go', 'sql', 'yaml'];
    $('#pocsList').innerHTML = (state.pocs || []).map((p, i) => {
      const curLang = sanitizeCodeLang(p.lang);
      const langs = baseLangs.includes(curLang) ? baseLangs : [...baseLangs, curLang];
      return \`
      <div class="dyn-item">
        <div class="dyn-head">
          <span>POC BLOCK \${String(i + 1).padStart(2, '0')}</span>
          <button type="button" class="btn sm danger" data-poc-del="\${i}">Remove</button>
        </div>
        <div class="row2" style="margin-bottom:6px">
          <div class="fld"><input type="text" aria-label="PoC block \${i + 1} label" placeholder="Label" value="\${escHtml(p.label)}" data-poc-k="label" data-poc-i="\${i}"></div>
          <div class="fld"><select aria-label="PoC block \${i + 1} language" data-poc-k="lang" data-poc-i="\${i}">\${langs.map(l => '<option value="' + escHtml(l) + '"' + (curLang === l ? ' selected' : '') + '>' + escHtml(l.toUpperCase()) + '</option>').join('')}</select></div>
        </div>
        <div class="fld"><textarea class="code" rows="5" aria-label="PoC block \${i + 1} code" data-poc-k="code" data-poc-i="\${i}">\${escHtml(p.code)}</textarea></div>
      </div>
    \`;
    }).join('');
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
    $('#cvssMetricsHost').innerHTML = CVSS31_DEF.map(m => {
      const curVal = escHtml(state.cvss[m.key] || '');
      return \`
      <div class="metric-row">
        <div class="metric-lbl"><span>\${escHtml(m.name)} (\${m.key})</span><span>\${curVal}</span></div>
        <div class="seg-row">
          \${m.opts.map(([code, label]) => {
            const on = state.cvss[m.key] === code;
            return '<button type="button" class="seg ' + (on ? 'on' : '') + '" aria-pressed="' + (on ? 'true' : 'false') + '" data-cvss-k="' + m.key + '" data-cvss-v="' + code + '">' + code + ': ' + escHtml(label) + '</button>';
          }).join('')}
        </div>
        <div class="fld"><input type="text" aria-label="Justification for \${escHtml(m.name)}" placeholder="1-line factual justification for \${m.key}..." value="\${escHtml(state.cvssNotes[m.key] || '')}" data-cvss-note="\${m.key}"></div>
      </div>
    \`;
    }).join('');
  }

  function renderEvidenceEditor() {
    const items = state.evidence || [];
    if (!items.length) {
      $('#evidenceList').innerHTML = '<div class="grp-hint">No visual exhibits attached yet. Drop PNG/JPG/WebP files above, click, or press Ctrl+V to paste directly.</div>';
      return;
    }
    $('#evidenceList').innerHTML = items.map((ev, i) => \`
      <div class="ev-item">
        <img class="ev-thumb" src="\${escHtml(ev.dataUrl)}" alt="FIG-\${i + 1}">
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
    if (!Array.isArray(state.gateChecks) || state.gateChecks.length === 0) {
      state.gateChecks = GATE_ITEMS.map((_, i) => i < 12);
    } else if (state.gateChecks.length !== GATE_ITEMS.length) {
      state.gateChecks = GATE_ITEMS.map((_, i) => !!state.gateChecks[i]);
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

  // Always rasterize uploaded exhibits via canvas -> PNG (strips EXIF/GPS, normalizes SVG/AVIF/BMP, caps width at 1600px)
  function addImageFile(file) {
    if (!file || !file.type || !file.type.startsWith('image/')) {
      toast('Unsupported file type - please upload PNG, JPG, WebP, or GIF');
      return;
    }
    const reader = new FileReader();
    reader.onerror = () => toast('Failed to read image file');
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const maxW = 1600;
        const scale = img.width > maxW ? maxW / img.width : 1;
        const c = document.createElement('canvas');
        c.width = Math.max(1, Math.round(img.width * scale));
        c.height = Math.max(1, Math.round(img.height * scale));
        c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
        const finalUrl = c.toDataURL('image/png');
        if (!isSafeImageDataUrl(finalUrl)) {
          toast('Image encoding rejected by safety filter');
          return;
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
    if (!file || !file.type || !file.type.startsWith('image/')) {
      toast('Unsupported avatar file - upload PNG, JPG, WebP, or SVG');
      return;
    }
    const reader = new FileReader();
    reader.onerror = () => toast('Failed to read avatar file');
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
        let uri = c.toDataURL('image/webp', 0.88);
        if (!isSafeImageDataUrl(uri)) uri = c.toDataURL('image/png');
        if (!isSafeImageDataUrl(uri)) { toast('Avatar encoding failed'); return; }
        profile.avatarDataUrl = uri;
        $('#avatarPreviewThumb').src = profile.avatarDataUrl;
        renderPreviewAndLinter();
        toast('Custom avatar/logo applied');
      };
      img.onerror = () => toast('Could not decode avatar image');
      img.src = reader.result;
    };
    reader.readAsDataURL(file);
  }

  // Burn-In Canvas Redaction Modal (accessible focus trap, zero-box guard, clamped coordinates)
  let redIdx = -1, redEv = null, redImg = null, redBoxes = [], dragStart = null, redTriggerEl = null;
  const rCanvas = $('#redactCanvas');
  const rCtx = rCanvas.getContext('2d');

  function syncRedactorControls() {
    const n = redBoxes.length;
    $('#btnRedactUndo').disabled = n === 0;
    $('#btnRedactApply').disabled = n === 0;
    $('#btnRedactUndo').textContent = n > 0 ? 'Undo Box (' + n + ')' : 'Undo Box';
  }

  function closeRedactor(restoreFocus = true) {
    $('#redactModal').classList.remove('open');
    redIdx = -1; redEv = null; redImg = null; redBoxes = []; dragStart = null;
    syncRedactorControls();
    if (restoreFocus && redTriggerEl && document.contains(redTriggerEl)) {
      redTriggerEl.focus();
    }
    redTriggerEl = null;
  }

  function drawRedactionCanvas(previewBox) {
    if (!redImg) return;
    rCtx.clearRect(0, 0, rCanvas.width, rCanvas.height);
    rCtx.drawImage(redImg, 0, 0, rCanvas.width, rCanvas.height);
    const all = previewBox ? [...redBoxes, previewBox] : redBoxes;
    const scale = Math.max(1, rCanvas.width / 700);
    for (const b of all) {
      rCtx.fillStyle = '#000000';
      rCtx.fillRect(b.x, b.y, b.w, b.h);
      rCtx.strokeStyle = '#ff5c5c';
      rCtx.lineWidth = Math.round(2 * scale);
      rCtx.strokeRect(b.x + 1, b.y + 1, Math.max(0, b.w - 2), Math.max(0, b.h - 2));
      if (b.w > 64 * scale && b.h > 18 * scale) {
        rCtx.fillStyle = '#f4f4f4';
        rCtx.font = 'bold ' + Math.round(11 * scale) + 'px ui-monospace, monospace';
        rCtx.textAlign = 'center';
        rCtx.textBaseline = 'middle';
        rCtx.fillText('[REDACTED]', b.x + b.w / 2, b.y + b.h / 2);
      }
    }
  }

  function openRedactor(idx, triggerEl) {
    const ev = state.evidence[idx];
    if (!ev) return;
    redIdx = idx; redEv = ev; redBoxes = []; dragStart = null; redTriggerEl = triggerEl || null;
    syncRedactorControls();
    const img = new Image();
    img.onload = () => {
      if (state.evidence[redIdx] !== redEv) { closeRedactor(false); return; }
      redImg = img;
      const scale = img.width > 1600 ? 1600 / img.width : 1;
      rCanvas.width = Math.max(1, Math.round(img.width * scale));
      rCanvas.height = Math.max(1, Math.round(img.height * scale));
      drawRedactionCanvas(null);
      $('#redactModal').classList.add('open');
      $('#btnRedactCancel').focus();
    };
    img.onerror = () => { closeRedactor(true); toast('Could not load exhibit for redaction'); };
    img.src = ev.dataUrl;
  }

  function canvasCoords(e) {
    const rect = rCanvas.getBoundingClientRect();
    if (!rect.width || !rect.height) return { x: 0, y: 0 };
    const x = (e.clientX - rect.left) * (rCanvas.width / rect.width);
    const y = (e.clientY - rect.top) * (rCanvas.height / rect.height);
    return {
      x: Math.max(0, Math.min(rCanvas.width, x)),
      y: Math.max(0, Math.min(rCanvas.height, y))
    };
  }
  rCanvas.addEventListener('pointerdown', e => {
    if (e.pointerType === 'mouse' && e.button !== 0) return;
    dragStart = canvasCoords(e);
    rCanvas.setPointerCapture(e.pointerId);
  });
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
    if (box.w > 6 && box.h > 6) { redBoxes.push(box); syncRedactorControls(); }
    drawRedactionCanvas(null);
  });
  rCanvas.addEventListener('pointercancel', () => { dragStart = null; drawRedactionCanvas(null); });
  $('#btnRedactUndo').addEventListener('click', () => { redBoxes.pop(); syncRedactorControls(); drawRedactionCanvas(null); });
  $('#btnRedactCancel').addEventListener('click', () => closeRedactor(true));
  $('#redactModal').addEventListener('click', e => { if (e.target === $('#redactModal')) closeRedactor(true); });
  // Accessible SHA-256 Manifest Verification Modal
  function closeManifestModal(restoreFocus = true) {
    $('#manifestModal').classList.remove('open');
    if (restoreFocus && manifestTriggerEl && document.contains(manifestTriggerEl)) {
      manifestTriggerEl.focus();
    }
    manifestTriggerEl = null;
  }

  function openManifestVerifyResult(manifestObj, fileName = 'manifest.json', triggerEl = null) {
    manifestTriggerEl = triggerEl || $('#btnVerifyManifest');
    const res = verifyEvidenceManifest(manifestObj, state);
    const body = $('#manifestModalBody');
    const statusHtml = res.valid
      ? '<div class="lint-card ok"><strong>[VERIFIED]</strong><span>SHA-256 integrity verified with ZERO tamper across canonical report, PoCs, and visual exhibits (' + escHtml(fileName) + ').</span></div>'
      : '<div class="lint-card err"><strong>[MISMATCH]</strong><span>Integrity verification FAILED for ' + escHtml(fileName) + ' (' + res.mismatches.length + ' mismatch(es) detected).</span></div>';
    const kvHtml = '<dl class="manifest-kv">' +
      '<dt>Schema</dt><dd>' + escHtml(String(manifestObj?.schemaVersion || '-')) + '</dd>' +
      '<dt>Report ID</dt><dd>' + escHtml(String(manifestObj?.reportId || '-')) + ' (' + escHtml(String(manifestObj?.programId || '-')) + ')</dd>' +
      '<dt>Manifest Digest</dt><dd>' + escHtml(String(manifestObj?.bundleDigest || '-')) + '</dd>' +
      '<dt>Computed Digest</dt><dd>' + escHtml(String(res.computedBundleDigest || '-')) + '</dd>' +
      '<dt>Report SHA-256</dt><dd>' + escHtml(String(manifestObj?.reportSha256 || '-')) + '</dd>' +
      '<dt>PoCs / Exhibits</dt><dd>' + escHtml(String((manifestObj?.pocs || []).length) + ' PoC(s) / ' + String((manifestObj?.evidence || []).length) + ' exhibit(s)') + '</dd>' +
      '</dl>';
    const misHtml = res.mismatches.length
      ? '<ul class="manifest-mismatches">' + res.mismatches.map(m => '<li>' + escHtml(m) + '</li>').join('') + '</ul>'
      : '';
    body.innerHTML = statusHtml + kvHtml + misHtml;
    $('#manifestModal').classList.add('open');
    $('#btnManifestClose').focus();
    return res;
  }

  $('#btnManifestClose').addEventListener('click', () => closeManifestModal(true));
  $('#btnManifestLoadAnother').addEventListener('click', () => $('#manifestFileInput').click());
  $('#manifestModal').addEventListener('click', e => { if (e.target === $('#manifestModal')) closeManifestModal(true); });

  window.addEventListener('keydown', e => {
    const manModal = $('#manifestModal');
    if (manModal && manModal.classList.contains('open')) {
      if (e.key === 'Escape') { e.preventDefault(); closeManifestModal(true); return; }
      if (e.key === 'Tab') {
        const focusable = Array.from(manModal.querySelectorAll('button:not(:disabled)'));
        if (!focusable.length) return;
        const first = focusable[0], last = focusable[focusable.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
      }
      return;
    }
    const modal = $('#redactModal');
    if (!modal.classList.contains('open')) return;
    if (e.key === 'Escape') { e.preventDefault(); closeRedactor(true); return; }
    if (e.key === 'Tab') {
      const focusable = Array.from(modal.querySelectorAll('button:not(:disabled)'));
      if (!focusable.length) return;
      const first = focusable[0], last = focusable[focusable.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }
  });
  $('#btnRedactApply').addEventListener('click', () => {
    if (!redBoxes.length) { toast('Draw at least one redaction mask box first'); return; }
    if (redIdx >= 0 && state.evidence[redIdx] && state.evidence[redIdx] === redEv) {
      drawRedactionCanvas(null);
      state.evidence[redIdx].dataUrl = rCanvas.toDataURL('image/png');
      state.evidence[redIdx].redacted = true;
      const targetIdx = redIdx;
      closeRedactor(false);
      renderEvidenceEditor();
      renderPreviewAndLinter();
      const btn = document.querySelector('button[data-ev-act="redact"][data-i="' + targetIdx + '"]');
      if (btn) btn.focus();
      toast('Redaction burned permanently into exhibit pixels');
    } else {
      closeRedactor(true);
    }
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

  // Tab Activation + Keyboard Roving Tabindex
  const tabBtns = $$('.ed-tab');
  function activateTab(tab, focusIt = false) {
    tabBtns.forEach(t => {
      const on = t === tab;
      t.classList.toggle('on', on);
      t.setAttribute('aria-selected', on ? 'true' : 'false');
      t.setAttribute('tabindex', on ? '0' : '-1');
    });
    $$('.ed-panel').forEach(p => p.classList.toggle('on', p.id === tab.dataset.panel));
    if (focusIt) tab.focus();
  }
  tabBtns.forEach((tab, idx) => {
    tab.addEventListener('click', () => activateTab(tab, false));
    tab.addEventListener('keydown', e => {
      if (e.key === 'ArrowRight') { e.preventDefault(); activateTab(tabBtns[(idx + 1) % tabBtns.length], true); }
      else if (e.key === 'ArrowLeft') { e.preventDefault(); activateTab(tabBtns[(idx - 1 + tabBtns.length) % tabBtns.length], true); }
      else if (e.key === 'Home') { e.preventDefault(); activateTab(tabBtns[0], true); }
      else if (e.key === 'End') { e.preventDefault(); activateTab(tabBtns[tabBtns.length - 1], true); }
    });
  });

  // Event Wiring
  $$('.preset-btn').forEach(btn => btn.addEventListener('click', () => {
    sarifQueue = []; sarifQueueIdx = -1; sarifQueueTools = [];
    state = createReportFromPreset(btn.dataset.preset, null, profile);
    $('#cvssPasteInput').value = '';
    renderAll();
    toast('Loaded preset: ' + (PRESETS[btn.dataset.preset]?.label || btn.dataset.preset));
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
    if (t.id === 'f_epss') {
      const raw = t.value.trim();
      if (raw === '') {
        state.epss = null;
        renderPreviewAndLinter();
      } else {
        const n = Number(raw);
        if (Number.isFinite(n) && n >= 0 && n <= 1) {
          state.epss = Math.round(n * 100000) / 100000;
          renderPreviewAndLinter();
        }
      }
      return;
    }
    if (t.id && t.id.startsWith('f_') && t.type !== 'checkbox') {
      state[t.id.slice(2)] = t.value;
      if (t.id === 'f_programId') $('#topProgramSel').value = t.value;
      if (t.id === 'f_vector' && !profile.customAccent) {
        $('#p_customAccentPick').value = resolveThemeVars(profile, state.vector, 'dark').acc;
      }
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
        $('#p_customAccentPick').value = v || resolveThemeVars(profile, state.vector, 'dark').acc;
        renderPreviewAndLinter();
      }
      return;
    }
    if (t.id && t.id.startsWith('p_') && t.type !== 'checkbox') {
      const key = t.id.slice(2);
      profile[key] = t.value;
      if (key === 'reportPrefix') {
        const cleanPref = t.value.replace(/[^A-Za-z0-9_-]/g, '');
        if (cleanPref && state.reportId && state.reportId.startsWith(lastReportPrefix + '-')) {
          state.reportId = cleanPref + state.reportId.slice(lastReportPrefix.length);
          if ($('#f_reportId')) $('#f_reportId').value = state.reportId;
          lastReportPrefix = cleanPref;
        }
      }
      if (key === 'avatarStyle') {
        profile.avatarDataUrl = '';
        $('#avatarPreviewThumb').src = resolveAvatarSrc(profile);
      }
      if (key === 'palette' && !profile.customAccent) {
        $('#p_customAccentPick').value = resolveThemeVars(profile, state.vector, 'dark').acc;
      }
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
    if (t.id === 'f_kev') { state.kev = t.checked; renderPreviewAndLinter(); }
    else if (t.id && t.id.startsWith('att_')) { state.attest[t.id.slice(4)] = t.checked; renderPreviewAndLinter(); }
    else if (t.id && t.id.startsWith('p_') && t.type === 'checkbox') { profile[t.id.slice(2)] = t.checked; renderPreviewAndLinter(); }
    else if (t.dataset.gateI !== undefined) { state.gateChecks[Number(t.dataset.gateI)] = t.checked; renderPreviewAndLinter(); }
  });

  document.addEventListener('click', e => {
    const btn = e.target.closest('button');
    if (!btn || btn.disabled) return;
    if (btn.dataset.cvssK) {
      const k = btn.dataset.cvssK, v = btn.dataset.cvssV;
      state.cvss[k] = v;
      renderCvssEditor();
      renderPreviewAndLinter();
      const nextFocus = document.querySelector('button.seg[data-cvss-k="' + k + '"][data-cvss-v="' + v + '"]');
      if (nextFocus) nextFocus.focus();
      return;
    }
    if (btn.dataset.act && btn.dataset.i !== undefined) {
      const i = Number(btn.dataset.i), act = btn.dataset.act;
      let focusIdx = i;
      if (act === 'del') state.steps.splice(i, 1);
      if (act === 'up' && i > 0) { [state.steps[i - 1], state.steps[i]] = [state.steps[i], state.steps[i - 1]]; focusIdx = i - 1; }
      if (act === 'dn' && i < state.steps.length - 1) { [state.steps[i + 1], state.steps[i]] = [state.steps[i], state.steps[i + 1]]; focusIdx = i + 1; }
      renderStepsEditor();
      renderPreviewAndLinter();
      if (act === 'up' || act === 'dn') {
        const moved = document.querySelector('#stepsList button[data-act="' + act + '"][data-i="' + focusIdx + '"]:not(:disabled)')
          || document.querySelector('#stepsList textarea[data-step-i="' + focusIdx + '"]');
        if (moved) moved.focus();
      }
      return;
    }
    if (btn.dataset.pocDel !== undefined) { state.pocs.splice(Number(btn.dataset.pocDel), 1); renderPocsEditor(); renderPreviewAndLinter(); return; }
    if (btn.dataset.tlDel !== undefined) { state.timeline.splice(Number(btn.dataset.tlDel), 1); renderTimelineEditor(); renderPreviewAndLinter(); return; }
    if (btn.dataset.sqIdx !== undefined) {
      const targetIdx = Number(btn.dataset.sqIdx);
      if (selectSarifFinding(targetIdx)) {
        toast('Switched to SARIF finding #' + (targetIdx + 1) + ' of ' + sarifQueue.length);
      }
      return;
    }
    if (btn.dataset.evAct) {
      const i = Number(btn.dataset.i);
      if (btn.dataset.evAct === 'del') { state.evidence.splice(i, 1); renderEvidenceEditor(); renderPreviewAndLinter(); }
      else if (btn.dataset.evAct === 'redact') openRedactor(i, btn);
    }
  });

  $('#btnSarifPrev').addEventListener('click', () => {
    if (sarifQueueIdx > 0 && selectSarifFinding(sarifQueueIdx - 1)) {
      toast('Switched to SARIF finding #' + (sarifQueueIdx + 1) + ' of ' + sarifQueue.length);
    }
  });
  $('#btnSarifNext').addEventListener('click', () => {
    if (sarifQueueIdx < sarifQueue.length - 1 && selectSarifFinding(sarifQueueIdx + 1)) {
      toast('Switched to SARIF finding #' + (sarifQueueIdx + 1) + ' of ' + sarifQueue.length);
    }
  });
  $('#btnSarifExportAll').addEventListener('click', () => {
    if (!sarifQueue.length) return;
    sarifQueue[sarifQueueIdx] = state;
    const sarif = renderSarifJson(sarifQueue, profile, { programId: state.programId, redact: true });
    downloadFile(safeSlug() + '_all-' + sarifQueue.length + '.sarif', sarif, 'application/sarif+json;charset=utf-8');
    toast('Exported all ' + sarifQueue.length + ' queued findings as OASIS SARIF 2.1.0');
  });
  $('#btnSarifExportAllJson').addEventListener('click', () => {
    if (!sarifQueue.length) return;
    sarifQueue[sarifQueueIdx] = state;
    downloadFile(safeSlug() + '_all-' + sarifQueue.length + '.json', JSON.stringify({ reports: sarifQueue }, null, 2) + '\\n', 'application/json;charset=utf-8');
    toast('Exported all ' + sarifQueue.length + ' queued findings as JSON');
  });
  $('#btnSarifClearQueue').addEventListener('click', () => {
    sarifQueue = []; sarifQueueIdx = -1; sarifQueueTools = [];
    renderSarifQueueBar();
    toast('Closed SARIF findings queue (active draft preserved)');
  });

  $('#btnApplyVec').addEventListener('click', () => {
    const raw = $('#cvssPasteInput').value.trim();
    if (/^CVSS:4\.0\//i.test(raw)) {
      const v4 = inspectVector40(raw);
      if (!v4.valid) { toast('Invalid CVSS v4.0: ' + v4.error); return; }
      const cv4 = calculateCVSS40(v4.vector);
      state.cvss4 = cv4.vector;
      if ($('#f_cvss4')) $('#f_cvss4').value = cv4.vector;
      renderPreviewAndLinter();
      toast('Applied CVSS v4.0: ' + cv4.score + ' ' + cv4.tier + ' (MV ' + cv4.macroVector + ')');
      return;
    }
    const parsed = parseVector31(raw);
    if (!parsed) { toast('Invalid CVSS v3.1 or v4.0 vector string'); return; }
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
    $('#p_customAccentPick').value = resolveThemeVars(profile, state.vector, 'dark').acc;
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
    r.onerror = () => toast('Failed to read profile JSON');
    r.onload = () => {
      try {
        const parsed = JSON.parse(r.result);
        const check = validateProfile(parsed);
        if (!check.valid) throw new Error(check.errors[0]);
        profile = normalizeProfile(parsed);
        lastReportPrefix = (profile.reportPrefix || 'BRS').replace(/[^A-Za-z0-9_-]/g, '') || 'BRS';
        renderAll();
        toast('Imported profile: ' + profile.name);
      } catch (err) { toast('Invalid profile JSON: ' + err.message); }
    };
    r.readAsText(f);
    e.target.value = '';
  });
  $('#btnResetProfile').addEventListener('click', () => {
    profile = normalizeProfile(DEFAULT_PROFILE);
    lastReportPrefix = 'BRS';
    renderAll();
    toast('Reset researcher branding profile to defaults');
  });

  // Accessible Evidence Dropzone & Smart Clipboard Paste
  const dz = $('#evDropzone'), fi = $('#evFileInput');
  dz.addEventListener('click', () => fi.click());
  dz.addEventListener('keydown', e => {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fi.click(); }
  });
  fi.addEventListener('change', () => { Array.from(fi.files || []).forEach(addImageFile); fi.value = ''; });
  dz.addEventListener('dragover', e => { e.preventDefault(); dz.classList.add('drag'); });
  dz.addEventListener('dragleave', () => dz.classList.remove('drag'));
  dz.addEventListener('drop', e => {
    e.preventDefault(); dz.classList.remove('drag');
    Array.from(e.dataTransfer.files || []).forEach(addImageFile);
  });
  window.addEventListener('paste', e => {
    if ($('#redactModal').classList.contains('open')) return;
    const active = document.activeElement;
    const inTextField = active && (active.tagName === 'TEXTAREA' || (active.tagName === 'INPUT' && active.type === 'text'));
    if (inTextField && e.clipboardData?.getData('text/plain')) return;
    const imgItems = Array.from(e.clipboardData?.items || []).filter(it => it.type && it.type.startsWith('image/'));
    if (imgItems.length) {
      e.preventDefault();
      imgItems.forEach(it => addImageFile(it.getAsFile()));
    }
  });

  // Exports (with non-blocking secret-leak warning guardrail + clean PDF filename title)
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
    const origTitle = document.title;
    document.title = safeSlug();
    const restore = () => { document.title = origTitle; };
    window.addEventListener('afterprint', restore, { once: true });
    setTimeout(restore, 3000);
    window.print();
  });
  async function copyTextToClipboard(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (_) {}
    }
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-9999px';
    ta.style.left = '-9999px';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    const prevFocus = document.activeElement;
    ta.focus({ preventScroll: true });
    ta.select();
    try { ta.setSelectionRange(0, text.length); } catch (_) {}
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch (_) {
      ok = false;
    }
    ta.remove();
    if (prevFocus && typeof prevFocus.focus === 'function' && document.contains(prevFocus)) {
      prevFocus.focus({ preventScroll: true });
    }
    return ok;
  }
  $('#btnCopyMd').addEventListener('click', async () => {
    const md = renderMarkdown(state, profile, state.programId);
    const copied = await copyTextToClipboard(md);
    if (copied) {
      warnIfSecretsPresent('Copied ' + getProgram(state.programId).shortName + ' Markdown');
    } else {
      downloadFile(safeSlug() + '.md', md, 'text/markdown;charset=utf-8');
      warnIfSecretsPresent('Downloaded ' + safeSlug() + '.md');
    }
  });
  $('#btnCopyPrompt').addEventListener('click', async () => {
    const redCount = redactReport(state).replacements;
    const promptText = renderLlmPrompt(state, profile, state.programId, { mode: 'markdown', redact: true, includeRawSlot: true });
    const progShort = getProgram(state.programId).shortName;
    const copied = await copyTextToClipboard(promptText);
    if (copied) {
      toast(redCount > 0
        ? 'Copied LLM prompt (' + progShort + ') - ' + redCount + ' secret(s) auto-redacted'
        : 'Copied paste-ready LLM prompt (' + progShort + ')');
    } else {
      downloadFile(safeSlug() + '_prompt.md', promptText, 'text/markdown;charset=utf-8');
      toast(redCount > 0
        ? 'Downloaded LLM prompt (' + progShort + ') - ' + redCount + ' secret(s) auto-redacted'
        : 'Downloaded paste-ready LLM prompt (' + progShort + ')');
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
  $('#btnExportSarif').addEventListener('click', () => {
    const sarif = renderSarifJson(state, profile, { programId: state.programId, redact: true });
    downloadFile(safeSlug() + '.sarif', sarif, 'application/sarif+json;charset=utf-8');
    toast('Exported OASIS SARIF 2.1.0 (auto-redacted)');
  });
  $('#btnExportManifest').addEventListener('click', () => {
    const man = buildEvidenceManifest(state, profile, { redact: false });
    downloadFile(safeSlug() + '.manifest.json', JSON.stringify(man, null, 2) + '\\n', 'application/json;charset=utf-8');
    toast('Exported SHA-256 manifest (' + man.bundleDigest.slice(0, 12) + '...)');
  });
  $('#btnVerifyManifest').addEventListener('click', () => $('#manifestFileInput').click());
  $('#manifestFileInput').addEventListener('change', e => {
    const f = e.target.files?.[0];
    if (!f) return;
    const r = new FileReader();
    r.onerror = () => toast('Failed to read manifest JSON');
    r.onload = () => {
      try {
        const parsed = JSON.parse(r.result);
        const res = openManifestVerifyResult(parsed, f.name, $('#btnVerifyManifest'));
        toast(res.valid ? 'Manifest SHA-256 VERIFIED (zero tamper)' : 'Manifest verification FAILED (' + res.mismatches.length + ' mismatch)');
      } catch (err) { toast('Invalid manifest JSON: ' + err.message); }
    };
    r.readAsText(f);
    e.target.value = '';
  });
  $('#btnImportSarif').addEventListener('click', () => $('#sarifFileInput').click());
  $('#sarifFileInput').addEventListener('change', e => {
    const f = e.target.files?.[0];
    if (!f) return;
    const r = new FileReader();
    r.onerror = () => toast('Failed to read SARIF file');
    r.onload = () => {
      try {
        const res = loadSarifIntoStudio(r.result);
        toast('Imported SARIF 2.1.0 (' + res.summary.toolNames.join(', ') + '): ' + res.summary.importedCount + ' finding(s)');
      } catch (err) { toast('SARIF import failed: ' + err.message); }
    };
    r.readAsText(f);
    e.target.value = '';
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
    r.onerror = () => toast('Failed to read finding JSON');
    r.onload = () => {
      try {
        const parsed = JSON.parse(r.result);
        sarifQueue = []; sarifQueueIdx = -1; sarifQueueTools = [];
        if (isBoresightDraft(parsed)) {
          const imported = importBoresightDraft(parsed, { profile, redact: true });
          state = normalizeReport(imported.report);
          $('#cvssPasteInput').value = '';
          renderAll();
          toast('Imported BORESIGHT draft (' + imported.sourceEngine + '): ' + f.name);
          return;
        }
        const check = validateReport(parsed);
        if (!check.valid) throw new Error(check.errors[0]);
        state = normalizeReport(parsed);
        $('#cvssPasteInput').value = '';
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
    calculateCVSS40,
    parseVector31,
    parseVector40,
    inspectVector40,
    lintReport: (r, p) => lintReport(r || state, p || state.programId),
    renderMarkdown: (p) => renderMarkdown(state, profile, p || state.programId),
    renderLlmPrompt: (p, opts) => renderLlmPrompt(state, profile, p || state.programId, opts),
    renderStandaloneHtml: (t) => renderStandaloneHtml(state, profile, { theme: t || reportTheme, woff2Base64: WOFF2_B64 }),
    importSarifToReports: (raw, opts) => importSarifToReports(raw, { programId: state.programId, profile, ...(opts || {}) }),
    importBoresightDraft: (raw, opts) => importBoresightDraft(raw, { profile, ...(opts || {}) }),
    isBoresightDraft,
    loadSarifQueue: (raw) => loadSarifIntoStudio(raw),
    selectSarifFinding,
    getSarifQueue: () => ({ items: sarifQueue, activeIndex: sarifQueueIdx, tools: sarifQueueTools }),
    renderSarif: (opts) => renderSarif(state, profile, { programId: state.programId, ...(opts || {}) }),
    buildEvidenceManifest: (opts) => buildEvidenceManifest(state, profile, opts),
    verifyEvidenceManifest,
    openManifestVerifyResult,
    getState: () => state,
    getProfile: () => profile
  };

  renderAll();
})();
`;

function buildHtml() {
  const coreBundle = buildCoreBundle();
  const fullJs = STUDIO_APP_JS
    .replace('__WOFF2_JSON__', () => JSON.stringify(WOFF2))
    .replace('__CORE_BUNDLE__', () => coreBundle);

  // Guard against any HTML5 script end-tag sequence inside bundled JS
  if (/<\/script[\s/>]/i.test(fullJs)) {
    throw new Error('Bundled Studio JS contains unsafe </script sequence');
  }

  // Verify bundled JS syntax with `node --check` in private temp dir
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'brs-build-'));
  const tmpJs = path.join(tmpDir, 'studio-check.js');
  fs.writeFileSync(tmpJs, fullJs, 'utf8');
  try {
    execFileSync(process.execPath, ['--check', tmpJs], { stdio: 'pipe' });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const scriptBody = `\n${fullJs}\n`;
  const scriptSha = crypto.createHash('sha256').update(scriptBody, 'utf8').digest('base64');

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
    `<button type="button" class="btn px preset-btn${idx === 0 ? ' on' : ''}" aria-pressed="${idx === 0 ? 'true' : 'false'}" data-preset="${p.id}">${PRESET_BTN_LABELS[p.id] || p.label}</button>`
  ).join('');

  return `<!doctype html>
<html lang="en" data-report-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; img-src 'self' data: blob:; font-src data:; style-src 'unsafe-inline'; script-src 'sha256-${scriptSha}'; connect-src 'none';">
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
    <button type="button" class="btn primary" id="btnCopyPrompt" title="Copy paste-ready LLM prompt + carefully styled report template for any AI agent">Copy Prompt</button>
    <button type="button" class="btn" id="btnDownloadMd">.MD</button>
    <button type="button" class="btn primary" id="btnPrintPdf">Export PDF</button>
    <button type="button" class="btn" id="btnExportHtml">.HTML</button>
    <button type="button" class="btn sm" id="btnExportSarif">.SARIF</button>
    <button type="button" class="btn sm" id="btnImportSarif" title="Import OASIS SARIF 2.1.0 from BORESIGHT, METAMORPH, IRONFORGE, SHEARWALL, Semgrep, or CodeQL">Import SARIF</button>
    <button type="button" class="btn sm" id="btnExportManifest" title="Export deterministic SHA-256 cryptographic evidence manifest">SHA-256</button>
    <button type="button" class="btn sm" id="btnVerifyManifest" title="Verify a bounty-report-studio.manifest/v1 SHA-256 file offline against the active report">Verify SHA-256</button>
    <button type="button" class="btn sm" id="btnSaveJson">Save JSON</button>
    <button type="button" class="btn sm" id="btnLoadJson" title="Load Bounty Report Studio finding JSON or BORESIGHT draft JSON">Load JSON</button>
    <input type="file" id="jsonFileInput" aria-label="Import finding JSON or Boresight draft file" accept=".json,application/json" hidden>
    <input type="file" id="sarifFileInput" aria-label="Import OASIS SARIF 2.1.0 file" accept=".sarif,.json,application/sarif+json,application/json" hidden>
    <input type="file" id="manifestFileInput" aria-label="Verify SHA-256 evidence manifest JSON file" accept=".json,application/json" hidden>
  </div>
</header>

<section class="sarif-queue-bar" id="sarifQueueBar" aria-label="Imported SARIF findings switcher">
  <div class="sarif-queue-meta">
    <span id="sarifQueueLabel">SARIF FINDINGS</span>
    <button type="button" class="btn sm" id="btnSarifPrev" aria-label="Previous SARIF finding">Prev</button>
    <button type="button" class="btn sm" id="btnSarifNext" aria-label="Next SARIF finding">Next</button>
  </div>
  <div class="sarif-queue-pills" id="sarifQueuePills" role="list"></div>
  <div class="dyn-actions">
    <button type="button" class="btn sm primary" id="btnSarifExportAll">Export All .SARIF</button>
    <button type="button" class="btn sm" id="btnSarifExportAllJson">Export All .JSON</button>
    <button type="button" class="btn sm" id="btnSarifClearQueue">Close Queue</button>
  </div>
</section>

<div class="workspace">
  <aside class="editor-pane" aria-label="Report editor">
    <nav class="ed-tabs" role="tablist" aria-label="Editor sections">
      <button type="button" class="ed-tab on" id="tabBtnDossier" role="tab" tabindex="0" aria-selected="true" aria-controls="tabDossier" data-panel="tabDossier">Dossier</button>
      <button type="button" class="ed-tab" id="tabBtnCvss" role="tab" tabindex="-1" aria-selected="false" aria-controls="tabCvss" data-panel="tabCvss">CVSS 3.1/4.0</button>
      <button type="button" class="ed-tab" id="tabBtnGate" role="tab" tabindex="-1" aria-selected="false" aria-controls="tabGate" data-panel="tabGate">Gate (12/16)</button>
      <button type="button" class="ed-tab" id="tabBtnBrand" role="tab" tabindex="-1" aria-selected="false" aria-controls="tabBrand" data-panel="tabBrand">Brand</button>
    </nav>

    <div class="ed-scroll">
      <!-- TAB 1: DOSSIER -->
      <div class="ed-panel on" id="tabDossier" role="tabpanel" aria-labelledby="tabBtnDossier">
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
          <div class="row2">
            <div class="fld"><label for="f_cve">CVE ID(s) (Optional)</label><input type="text" id="f_cve" placeholder="e.g. CVE-2026-12345"></div>
            <div class="fld"><label for="f_epss">EPSS Score 0-1 (Optional)</label><input type="text" id="f_epss" placeholder="e.g. 0.875"></div>
          </div>
          <div class="fld" style="margin-bottom:9px">
            <label class="chk-row" style="text-transform:none;letter-spacing:0;color:var(--body)"><input type="checkbox" id="f_kev"><span>Listed in CISA Known Exploited Vulnerabilities (KEV) Catalog</span></label>
          </div>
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
          <div class="dropzone" id="evDropzone" role="button" tabindex="0">
            Drop screenshots here, click to browse, or press <b>Ctrl+V</b> to paste.<br>
            <span class="grp-hint">Images are rasterized locally (EXIF stripped). Click "Redact" to permanently burn obsidian masks.</span>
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
      <div class="ed-panel" id="tabCvss" role="tabpanel" aria-labelledby="tabBtnCvss">
        <div class="cvss-hero">
          <div>
            <div class="grp-title" id="cvssTierBadge">HIGH</div>
            <div class="grp-hint" id="cvssSubScores" style="margin-top:4px">Exploitability: -- | Impact: --</div>
          </div>
          <div class="cvss-big" id="cvssScoreBig">0.0</div>
        </div>
        <div class="cvss-vec-out" id="cvssVecString">CVSS:3.1/...</div>
        <div class="grp">
          <div class="grp-h"><span class="grp-title">Quick-Paste Vector Parser</span><span class="grp-hint">FIRST.org v3.1 / v4.0</span></div>
          <div class="paste-row">
            <input type="text" id="cvssPasteInput" aria-label="Paste CVSS v3.1 or v4.0 vector string" placeholder="CVSS:3.1/... or CVSS:4.0/...">
            <button type="button" class="btn primary sm" id="btnApplyVec">Apply</button>
          </div>
        </div>
        <div class="grp">
          <div class="grp-h"><span class="grp-title">Base Metrics &amp; Rationale</span><span class="grp-hint">Rendered in 0x02</span></div>
          <div id="cvssMetricsHost"></div>
        </div>
        <div class="grp">
          <div class="grp-h"><span class="grp-title">CVSS v4.0 MacroVector Scorer</span><span class="grp-hint">FIRST.org EQ1-EQ6</span></div>
          <div class="fld"><label for="f_cvss4">CVSS v4.0 Vector String</label><input type="text" id="f_cvss4" placeholder="CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:H/SI:N/SA:N"></div>
          <div class="cvss4-status" id="cvss4Status" role="status" aria-live="polite">Optional - paste any FIRST.org CVSS:4.0/... vector for live MacroVector scoring (EQ1-EQ6).</div>
        </div>
      </div>

      <!-- TAB 3: PROGRAM-AWARE TRIAGE GATE -->
      <div class="ed-panel" id="tabGate" role="tabpanel" aria-labelledby="tabBtnGate">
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
      <div class="ed-panel" id="tabBrand" role="tabpanel" aria-labelledby="tabBtnBrand">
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
            <img id="avatarPreviewThumb" src="${BUILTIN_AVATARS.prism_glider}" alt="Avatar preview" style="width:48px;height:48px;border-radius:50%;object-fit:cover;border:1px solid var(--acc-dim);background:#000">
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
              <input type="color" id="p_customAccentPick" aria-label="Custom accent color picker" value="#fcbc4e">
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
        <button type="button" class="btn" id="btnRedactUndo" disabled>Undo Box</button>
        <button type="button" class="btn primary" id="btnRedactApply" disabled>Burn Redaction &amp; Save</button>
      </div>
    </div>
  </div>
</div>

<div class="modal-bg" id="manifestModal" role="dialog" aria-modal="true" aria-label="SHA-256 manifest verification">
  <div class="modal">
    <div class="modal-h">
      <span>SHA-256 EVIDENCE MANIFEST VERIFIER // OFFLINE FIPS 180-4</span>
      <button type="button" class="btn sm" id="btnManifestClose">Close</button>
    </div>
    <div class="manifest-body" id="manifestModalBody"></div>
    <div class="modal-f">
      <span>Verifies canonical report JSON, all PoC blocks, and all visual exhibits offline in your browser.</span>
      <div style="display:flex;gap:8px">
        <button type="button" class="btn primary" id="btnManifestLoadAnother">Verify Another Manifest</button>
      </div>
    </div>
  </div>
</div>

<div class="toast" id="toast" role="status" aria-live="polite"></div>

<script>${scriptBody}</script>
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
    ['05-mobile-app.md', 'mobile_app', 'google_vrp']
  ];
  for (const [fname, presetId, progId] of map) {
    const rep = createReportFromPreset(presetId, progId, DEFAULT_PROFILE);
    rep.dateUtc = '2026-01-01';
    rep.timeline = rep.timeline.map(row => ({
      date: row.date.replace(/^\d{4}-\d{2}-\d{2}/, 'YYYY-MM-DD'),
      event: row.event
    }));
    const md = renderMarkdown(rep, DEFAULT_PROFILE, progId)
      .replace('**Date (UTC):** `2026-01-01`', '**Date (UTC):** `YYYY-MM-DD`');
    fs.writeFileSync(path.join(tplDir, fname), md, 'utf8');
  }
}

fs.mkdirSync(path.join(ROOT, 'dist'), { recursive: true });
const outHtml = buildHtml();
const outPath = path.join(ROOT, 'dist', 'bounty-report-studio.html');
fs.writeFileSync(outPath, outHtml, 'utf8');
buildTemplates();
console.log(`Built ${outPath} (${Buffer.byteLength(outHtml, 'utf8').toLocaleString()} bytes) + 5 standalone Markdown templates.`);
