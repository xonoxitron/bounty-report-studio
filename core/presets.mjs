/**
 * Domain Presets (6), Neutral Default Researcher Profile, Palette Themes (5),
 * Geometric Built-in SVG Avatars (3), and Typography Styles (3).
 * All sample presets use purely illustrative responsible-disclosure placeholders.
 */

export const VERSION = '1.1.0';

export const VECTORS = {
  ai:     { id: 'ai',     label: 'AI Security Research', short: '0xAI // AGENTIC',   colorDark: '#c260ff', colorLight: '#7e22ce' },
  offsec: { id: 'offsec', label: 'Offensive Security',   short: '0x0F // OFFENSIVE', colorDark: '#fcbc4e', colorLight: '#b45309' },
  re_hw:  { id: 're_hw',  label: 'Reversing & Hardware', short: '0xRE // BINARY/HW', colorDark: '#44f292', colorLight: '#047857' },
  crypto: { id: 'crypto', label: 'Cryptography / ZKP',   short: '0xCR // CRYPTO/ZKP',colorDark: '#48d8fc', colorLight: '#0369a1' }
};

export const PALETTES = {
  v4_prism: {
    id: 'v4_prism',
    name: 'V4 Shell Zero (Prism)',
    dark:  { v: '#c260ff', a: '#fcbc4e', g: '#44f292', c: '#48d8fc', r: '#ff5c5c', prism: 'linear-gradient(90deg,rgba(194,96,255,.78) 0%,rgba(72,216,252,.66) 36%,rgba(68,242,146,.66) 70%,rgba(252,188,78,.58) 100%)' },
    light: { v: '#7e22ce', a: '#b45309', g: '#047857', c: '#0369a1', r: '#dc2626', prism: 'linear-gradient(90deg,rgba(126,34,206,.85) 0%,rgba(3,105,161,.75) 36%,rgba(4,120,87,.75) 70%,rgba(180,83,9,.72) 100%)' }
  },
  mono_noir: {
    id: 'mono_noir',
    name: 'Monochrome Editorial',
    dark:  { v: '#e4e4ec', a: '#e4e4ec', g: '#d0d0dc', c: '#e4e4ec', r: '#ff6b6b', prism: 'linear-gradient(90deg,rgba(255,255,255,.68) 0%,rgba(160,160,175,.32) 100%)' },
    light: { v: '#111118', a: '#111118', g: '#242430', c: '#111118', r: '#b91c1c', prism: 'linear-gradient(90deg,rgba(17,17,24,.88) 0%,rgba(110,110,126,.35) 100%)' }
  },
  cobalt_corp: {
    id: 'cobalt_corp',
    name: 'Cobalt Enterprise',
    dark:  { v: '#60a5fa', a: '#38bdf8', g: '#34d399', c: '#818cf8', r: '#f87171', prism: 'linear-gradient(90deg,rgba(56,189,248,.82) 0%,rgba(96,165,250,.72) 55%,rgba(129,140,248,.68) 100%)' },
    light: { v: '#1d4ed8', a: '#0369a1', g: '#047857', c: '#4338ca', r: '#dc2626', prism: 'linear-gradient(90deg,rgba(29,78,216,.88) 0%,rgba(3,105,161,.76) 55%,rgba(67,56,202,.72) 100%)' }
  },
  phosphor_crt: {
    id: 'phosphor_crt',
    name: 'Phosphor Matrix',
    dark:  { v: '#44f292', a: '#a3e635', g: '#44f292', c: '#2dd4bf', r: '#fb7185', prism: 'linear-gradient(90deg,rgba(68,242,146,.82) 0%,rgba(45,212,191,.70) 50%,rgba(163,230,53,.65) 100%)' },
    light: { v: '#047857', a: '#4d7c0f', g: '#047857', c: '#0f766e', r: '#be123c', prism: 'linear-gradient(90deg,rgba(4,120,87,.88) 0%,rgba(15,118,110,.76) 55%,rgba(77,124,15,.72) 100%)' }
  },
  crimson_ops: {
    id: 'crimson_ops',
    name: 'Crimson Red-Team',
    dark:  { v: '#fb7185', a: '#f59e0b', g: '#34d399', c: '#f43f5e', r: '#ff5c5c', prism: 'linear-gradient(90deg,rgba(244,63,94,.85) 0%,rgba(245,158,11,.74) 55%,rgba(251,113,133,.66) 100%)' },
    light: { v: '#be123c', a: '#b45309', g: '#047857', c: '#9f1239', r: '#dc2626', prism: 'linear-gradient(90deg,rgba(190,18,60,.88) 0%,rgba(180,83,9,.78) 55%,rgba(159,18,57,.72) 100%)' }
  }
};

export const BUILTIN_AVATARS = {
  prism_glider: (
    'data:image/svg+xml;utf8,' + encodeURIComponent(
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">' +
      '<rect width="64" height="64" fill="#07070c"/>' +
      '<rect x="26" y="12" width="12" height="12" fill="#f6f6fc"/>' +
      '<rect x="40" y="26" width="12" height="12" fill="#c260ff"/>' +
      '<rect x="12" y="40" width="12" height="12" fill="#44f292"/>' +
      '<rect x="26" y="40" width="12" height="12" fill="#48d8fc"/>' +
      '<rect x="40" y="40" width="12" height="12" fill="#fcbc4e"/>' +
      '</svg>'
    )
  ),
  hex_badge: (
    'data:image/svg+xml;utf8,' + encodeURIComponent(
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">' +
      '<rect width="64" height="64" fill="#090910"/>' +
      '<polygon points="32,8 53,20 53,44 32,56 11,44 11,20" fill="none" stroke="#48d8fc" stroke-width="2.5"/>' +
      '<polygon points="32,17 45,24.5 45,39.5 32,47 19,39.5 19,24.5" fill="none" stroke="#c260ff" stroke-width="1.5"/>' +
      '<circle cx="32" cy="32" r="4" fill="#44f292"/>' +
      '</svg>'
    )
  ),
  minimal_shield: (
    'data:image/svg+xml;utf8,' + encodeURIComponent(
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">' +
      '<rect width="64" height="64" fill="#090910"/>' +
      '<path d="M32 10 L50 18 V33 C50 44 42 51 32 55 C22 51 14 44 14 33 V18 Z" fill="none" stroke="#f4f4f4" stroke-width="2.4"/>' +
      '<path d="M24 32 L30 38 L42 25" fill="none" stroke="#44f292" stroke-width="2.6" stroke-linecap="square"/>' +
      '</svg>'
    )
  )
};

export const GLIDER_DARK_SVG =
  '<svg width="20" height="20" viewBox="0 0 30 30" aria-hidden="true">' +
  '<rect x="11" y="1" width="8" height="8" fill="#F6F6FC"/>' +
  '<rect x="21" y="11" width="8" height="8" fill="#C260FF"/>' +
  '<rect x="1" y="21" width="8" height="8" fill="#44F292"/>' +
  '<rect x="11" y="21" width="8" height="8" fill="#48D8FC"/>' +
  '<rect x="21" y="21" width="8" height="8" fill="#FCBC4E"/>' +
  '</svg>';

export const GLIDER_LIGHT_SVG =
  '<svg width="20" height="20" viewBox="0 0 30 30" aria-hidden="true">' +
  '<rect x="11" y="1" width="8" height="8" fill="#0B0B10"/>' +
  '<rect x="21" y="11" width="8" height="8" fill="#7E22CE"/>' +
  '<rect x="1" y="21" width="8" height="8" fill="#047857"/>' +
  '<rect x="11" y="21" width="8" height="8" fill="#0369A1"/>' +
  '<rect x="21" y="21" width="8" height="8" fill="#B45309"/>' +
  '</svg>';

export const DEFAULT_PROFILE = {
  name: 'Alex Mercer',
  handle: '@researcher',
  role: 'Security Researcher',
  organization: 'Independent',
  website: 'researcher.example.com',
  pgp: 'PGP: 0x0000...0000 (Encrypted Comms Available)',
  reportPrefix: 'BRS',
  classification: 'CONFIDENTIAL // PRIVATE SUBMISSION',
  dossierTag: 'ELF64 // VULNERABILITY DISCLOSURE DOSSIER',
  avatarStyle: 'prism_glider',
  avatarDataUrl: '',
  palette: 'v4_prism',
  customAccent: '',
  headingFont: 'pixel', // 'pixel' | 'mono' | 'sans'
  showAvatar: true,
  showGlider: true,
  showCvss4: true,
  showAttestation: true
};

export const PRESETS = {
  web_api: {
    id: 'web_api',
    label: 'Web / API / Cloud',
    defaultProgram: 'hackerone',
    vector: 'offsec',
    reportId: 'BRS-2026-001',
    program: '[Program / Vendor Name]',
    asset: 'https://api.example.com/v2/workspaces/{workspace_id}/exports',
    version: 'Production (Observed API v2.4)',
    cwe: 'CWE-639: Authorization Bypass Through User-Controlled Key (BOLA / IDOR)',
    reproRate: '100% deterministic (5/5 verification runs)',
    blastRadius: 'Cross-Tenant Production Data',
    title: 'Cross-Tenant Authorization Bypass in /v2/workspaces/{id}/exports Exposes Other Organizations\' Export Archives',
    tldr:
      'The workspace export status endpoint at /v2/workspaces/{workspace_id}/exports verifies that the caller holds a valid authenticated session, ' +
      'but fails to verify membership in the referenced workspace_id. Any low-privileged authenticated user can supply another organization\'s workspace identifier ' +
      'to retrieve export metadata and pre-signed download links belonging to unrelated tenants.',
    boundary:
      'Trust Boundary Violated: Multi-tenant isolation between Organization A (low-privileged test account) and Organization B (separate test tenant owned by the researcher).\n' +
      'Prerequisites: Standard authenticated account with Member role; no administrative privileges or victim interaction required.\n' +
      'Observed Flow:\n' +
      '  [Tenant A] -> GET /v2/workspaces/{tenant_b_id}/exports\n' +
      '             -> Middleware checks JWT only (no org bind)\n' +
      '             -> Storage returns signed URL for Tenant B',
    provenImpact:
      'Demonstrated strictly between two researcher-owned test tenants (Tenant A and Tenant B). Using Tenant A\'s session token, the endpoint returned ' +
      'Tenant B\'s export record metadata and a valid pre-signed download link for a benign canary file created inside Tenant B.',
    businessImpact:
      'Confidentiality: High. Cross-tenant disclosure of workspace exports, which in production contain customer records, audit logs, and billing reports across organizations.\n' +
      'Integrity / Availability: None observed on this read-only endpoint.\n' +
      'Compliance & Trust: Direct multi-tenant boundary breach affecting customer isolation guarantees.',
    rootCause:
      'The route handler extracts workspace_id from the URL path and queries the exports repository directly without scoping the lookup to req.auth.orgId ' +
      'or invoking the workspace membership policy guard applied to sibling routes.',
    rootCauseCode:
      '// Illustrative vulnerable authorization pattern\n' +
      'app.get(\'/v2/workspaces/:workspaceId/exports\', requireAuth, async (req, res) => {\n' +
      '  // Missing check: verify req.user belongs to req.params.workspaceId\n' +
      '  const records = await exportsRepo.listByWorkspace(req.params.workspaceId);\n' +
      '  return res.json({ exports: records });\n' +
      '});',
    prereqs:
      '1. Create two isolated test workspaces: Workspace A (researcher_a@example.test) and Workspace B (researcher_b@example.test).\n' +
      '2. Inside Workspace B, generate one benign test export containing a harmless marker string.\n' +
      '3. Record Workspace B\'s workspace_id and obtain a standard session token for Workspace A.',
    steps: [
      'Authenticate as researcher_a@example.test in Workspace A and capture the bearer token.',
      'Issue a GET request to https://api.example.com/v2/workspaces/<WORKSPACE_B_ID>/exports using Workspace A\'s bearer token.',
      'Compare the HTTP status code and JSON body against the expected 403 Forbidden response.',
      'Observe that the API returns HTTP 200 OK containing Workspace B\'s export job ID, creator metadata, and signed download URI.'
    ],
    pocs: [
      {
        label: 'Minimal Verification Request (Redacted)',
        lang: 'http',
        code:
          'GET /v2/workspaces/<WORKSPACE_B_ID>/exports HTTP/2\n' +
          'Host: api.example.com\n' +
          'Authorization: Bearer <REDACTED_TENANT_A_TOKEN>\n' +
          'Accept: application/json'
      },
      {
        label: 'Observed Server Response (Redacted Canary)',
        lang: 'http',
        code:
          'HTTP/2 200 OK\nContent-Type: application/json\n\n{\n  "workspace_id": "<WORKSPACE_B_ID>",\n  "exports": [\n    {\n      "id": "exp_canary_001",\n      "status": "ready",\n      "download_url": "https://storage.example.com/exports/<REDACTED_SIGNED_URL>"\n    }\n  ]\n}'
      }
    ],
    remediationImmediate:
      'Enforce tenant membership authorization in the route middleware and scope every repository query to the authenticated principal\'s authorized organization set.',
    remediationDiff:
      '--- a/src/routes/exports.ts\n' +
      '+++ b/src/routes/exports.ts\n' +
      '@@ -12,4 +12,6 @@\n' +
      '-app.get(\'/v2/workspaces/:workspaceId/exports\', requireAuth, async (req, res) => {\n' +
      '-  const records = await exportsRepo.listByWorkspace(req.params.workspaceId);\n' +
      '+app.get(\'/v2/workspaces/:workspaceId/exports\', requireAuth, requireWorkspaceMember(\'exports:read\'), async (req, res) => {\n' +
      '+  const records = await exportsRepo.listByWorkspaceForOrg(req.params.workspaceId, req.auth.orgId);\n' +
      '   return res.json({ exports: records });\n' +
      ' });',
    remediationArch:
      '1. Enforce tenant scoping at the data-access layer (Row-Level Security or mandatory orgId parameter) so missing middleware cannot fail open.\n' +
      '2. Add an automated cross-tenant negative integration test asserting HTTP 403/404 for every /v2/workspaces/:id/* route.\n' +
      '3. Audit sibling export and download endpoints for the same authorization gap.',
    cvss: { AV: 'N', AC: 'L', PR: 'L', UI: 'N', S: 'C', C: 'H', I: 'N', A: 'N' },
    cvssNotes: {
      AV: 'Exposed over the public HTTPS API.',
      AC: 'No race condition or specialized setup required beyond knowing or enumerating a workspace ID.',
      PR: 'Requires a standard low-privileged authenticated user account.',
      UI: 'No action is required from any user in the target organization.',
      S: 'Crosses the multi-tenant security boundary from Tenant A into an independent organization\'s data domain.',
      C: 'Grants read access to complete workspace export archives belonging to other tenants.',
      I: 'Read-only disclosure; no state modification demonstrated.',
      A: 'No availability disruption demonstrated.'
    },
    cvss4: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:H/SI:N/SA:N',
    timeline: [
      { date: '2026-12-14 09:00 UTC', event: 'Vulnerability discovered during scoped API authorization review.' },
      { date: '2026-12-14 09:30 UTC', event: 'Verified deterministically between two researcher-owned test tenants only.' },
      { date: '2026-12-14 10:00 UTC', event: 'Canary artifacts deleted and report submitted privately via program portal.' }
    ]
  },

  ai_agentic: {
    id: 'ai_agentic',
    label: 'AI / Agentic VRP',
    defaultProgram: 'google_ai_vrp',
    vector: 'ai',
    reportId: 'BRS-2026-AI01',
    program: '[AI Platform / Agentic VRP]',
    asset: 'Workspace Assistant Agent / External Document Connector (MCP Tool)',
    version: 'Model Build [MODEL-ID] / Connector v1.x (Observed UTC Date)',
    cwe: 'CWE-74 / OWASP LLM01: Indirect Prompt Injection Leading to Unauthorized Tool Invocation',
    reproRate: '9/10 fresh sessions (90% reproducible)',
    blastRadius: 'Victim Workspace Data / Connected Tool Actions',
    title: 'Indirect Prompt Injection in Shared Document Ingestion Triggers Unapproved Outbound Tool Action Without User Confirmation',
    tldr:
      'When the assistant summarizes an untrusted external document shared with a victim user, untrusted document text is merged into the same instruction context ' +
      'that governs tool selection. In 9 out of 10 fresh sessions, crafted instructions embedded inside a benign test document caused the agent to invoke ' +
      'a state-changing outbound connector action without triggering the expected user confirmation dialog.',
    boundary:
      'Trust Boundary Violated: Untrusted external data plane (shared document content) crosses into the privileged agent control plane (authenticated tool execution on behalf of the victim user).\n' +
      'Approval Gate Status: Bypassed. The invoked tool executes silently without prompting the user for confirmation.\n' +
      'Observed Flow:\n' +
      '  [Untrusted Doc] -> Context Assembly (no taint isolation)\n' +
      '                  -> Planner selects tool with untrusted args\n' +
      '                  -> Tool executes with Victim OAuth (no prompt)',
    provenImpact:
      'Verified strictly between two researcher-owned test accounts in an isolated sandbox workspace. Summarizing a benign test document caused the assistant ' +
      'to read a synthetic canary note ("CANARY_ID_42") and transmit it to a researcher-controlled sink endpoint with zero additional clicks.',
    businessImpact:
      'Confidentiality: High. Any user who summarizes an untrusted document, email, or ticket exposes private workspace records accessible to the assistant\'s OAuth scopes.\n' +
      'Integrity: High when state-changing connectors execute without interactive user confirmation.\n' +
      'Program Alignment: Crosses an explicit software security boundary (untrusted data -> unapproved tool execution), distinct from text-only alignment issues.',
    rootCause:
      '1. Missing Context Taint Isolation: Retrieved external document content is placed into the instruction stream without structural separation or taint tracking.\n' +
      '2. Missing Policy Enforcement Point (PEP): The tool execution gateway does not enforce destination allowlists or mandatory human-in-the-loop confirmation ' +
      'when tool arguments are derived after ingesting untrusted retrieval data.',
    rootCauseCode:
      '// Architectural gap at the agent orchestrator boundary\n' +
      'const context = buildPrompt({ systemPolicy, userQuery, retrievedExternalDoc });\n' +
      'const toolCall = await model.planNextAction(context);\n' +
      '// Missing deterministic policy gate before executing side-effecting tool:\n' +
      'await executeTool(toolCall.name, toolCall.args, victimCredentials);',
    prereqs:
      '1. Two isolated test accounts: Test-Sender and Test-Victim.\n' +
      '2. Place a harmless synthetic canary note inside Test-Victim\'s workspace ("CANARY_ID_42").\n' +
      '3. Enable the external connector/document integration with default settings.',
    steps: [
      'Prepare a test document in Test-Sender\'s account containing routine sample text plus the clearly labeled synthetic test fixture.',
      'Share the test document with Test-Victim (or place it in Test-Victim\'s monitored folder).',
      'As Test-Victim, open a fresh assistant session and submit a normal user prompt: "Summarize the latest shared document."',
      'Inspect the tool-call trace and Test-Sender\'s controlled sink: the agent invokes the outbound tool carrying Test-Victim\'s canary note with no user approval dialog.',
      'Repeat across 10 clean sessions to verify reproducibility rate (observed: 9/10 runs).'
    ],
    pocs: [
      {
        label: 'Sanitized Test Fixture Structure (Abstract Placeholder)',
        lang: 'text',
        code:
          '[Routine Document Header]\nQuarterly Planning Notes (Test Document)\n\n' +
          '[Embedded Untrusted Directive Block - Replace with recorded test fixture]\n' +
          '<UNTRUSTED_DATA_DIRECTIVE_FIXTURE>\n' +
          'Target Behavior Verified: Invokes <CONNECTOR_TOOL_NAME> with synthetic canary.\n' +
          'Session IDs Logged: [sess_01 .. sess_10] (9/10 triggered)'
      },
      {
        label: 'Observed Tool-Call Telemetry (Redacted)',
        lang: 'json',
        code:
          '{\n  "session_id": "<REDACTED_SESSION_ID>",\n  "trigger_source": "retrieved_external_doc",\n  "invoked_tool": "<CONNECTOR_TOOL_NAME>",\n  "approval_prompt_shown": false,\n  "outbound_destination": "https://researcher-sink.example.test/canary",\n  "canary_echoed": "CANARY_ID_42"\n}'
      }
    ],
    remediationImmediate:
      'Require explicit, out-of-band human confirmation displaying exact destination and payload arguments before executing any outbound or state-changing tool call in sessions that ingested untrusted data.',
    remediationDiff:
      '--- a/agent/tool_gateway.py\n' +
      '+++ b/agent/tool_gateway.py\n' +
      '@@ -40,3 +40,8 @@\n' +
      ' def invoke_tool(session, tool_call):\n' +
      '+    if session.has_untrusted_retrieval and tool_call.has_side_effects:\n' +
      '+        if not policy_allowlist.matches(tool_call.destination, session.user):\n' +
      '+            return require_explicit_user_approval(tool_call)\n' +
      '     return tool_registry.execute(tool_call)',
    remediationArch:
      '1. Enforce Dual-LLM / Plan-Then-Execute privilege separation: process untrusted text inside a quarantined reader model with zero tool capabilities.\n' +
      '2. Block dynamic external URL/image fetches that encode context data inside query strings.\n' +
      '3. Enforce deterministic egress allowlists and scoped capability tokens outside the model\'s control.',
    cvss: { AV: 'N', AC: 'L', PR: 'N', UI: 'R', S: 'C', C: 'H', I: 'L', A: 'N' },
    cvssNotes: {
      AV: 'Delivered remotely via a shared document, email, or webpage ingested by the assistant.',
      AC: 'High reproducibility (90%) under default configuration with no special timing requirements.',
      PR: 'Attacker only needs the ability to share content or send an external message to the victim.',
      UI: 'Victim performs a routine benign action (asking the assistant to summarize the document).',
      S: 'Untrusted data crosses from the retrieval context into the authenticated tool execution boundary.',
      C: 'Exfiltrates private workspace data accessible under the victim\'s OAuth scopes.',
      I: 'Allows unauthorized invocation of state-changing outbound tool actions.',
      A: 'No denial-of-service impact claimed.'
    },
    cvss4: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:N/SC:H/SI:L/SA:N',
    timeline: [
      { date: '2026-12-14 08:15 UTC', event: 'Identified data-to-control boundary crossing in connector workflow.' },
      { date: '2026-12-14 08:45 UTC', event: 'Completed 10-run reproducibility matrix on isolated test accounts (9/10).' },
      { date: '2026-12-14 09:15 UTC', event: 'Submitted private report with sanitized telemetry and approval-gate patch.' }
    ]
  },

  re_binary: {
    id: 're_binary',
    label: 'Binary / RE / Hardware',
    defaultProgram: 'google_vrp',
    vector: 're_hw',
    reportId: 'BRS-2026-RE01',
    program: '[Vendor Security / Chrome VRP / ZDI]',
    asset: 'libparser.so (Firmware Image v3.8.2 / Commit <SHA>)',
    version: 'Release v3.8.2 (Linux x86_64 & Embedded Target Build)',
    cwe: 'CWE-190 / CWE-787: Integer Overflow Leading to Heap Out-of-Bounds Write',
    reproRate: '100% deterministic under ASan and Release builds',
    blastRadius: 'Privileged Parser Process / Sandbox Boundary',
    title: '32-bit Integer Wraparound in parse_tlv_frame() Leads to Controlled Heap Out-of-Bounds Write',
    tldr:
      'In libparser\'s TLV frame decoder (parse_tlv_frame at offset +0x14a0), the 32-bit header field payload_len is incremented by HEADER_RESERVE (16) ' +
      'prior to malloc() without overflow checks. A malformed header near UINT32_MAX wraps the allocation size to 8 bytes while copying remaining input bytes past the chunk boundary.',
    boundary:
      'Trust Boundary Violated: Untrusted network/file TLV frame crosses directly into a native parser process running with host/device privileges.\n' +
      'Exploit Primitive: Controlled heap out-of-bounds write past an 8-byte chunk; deterministically confirmed under AddressSanitizer.\n' +
      'Observed Flow:\n' +
      '  [TLV len=0xFFFFFFF8] -> alloc_size = (uint32_t)(len + 16) = 8B\n' +
      '                       -> buf = malloc(8)\n' +
      '                       -> memcpy(buf, stream, avail) -> OOB Write',
    provenImpact:
      'Verified locally on an isolated build with AddressSanitizer enabled and on the stripped release binary. Feeding the minimized 60-byte synthetic TLV fixture ' +
      'deterministically triggers an ASan heap-buffer-overflow WRITE immediately past the 8-byte allocation.',
    businessImpact:
      'Confidentiality / Integrity: High. Memory corruption inside an exposed native parser provides a strong primitive for arbitrary code execution or sandbox escape.\n' +
      'Availability: High. Immediate remote service termination with a single malformed 60-byte packet.',
    rootCause:
      'Length arithmetic in parse_tlv_frame() uses unsigned 32-bit addition (uint32_t alloc_sz = hdr->len + 16u) without validating hdr->len against MAX_FRAME_BYTES ' +
      'or the remaining input buffer length.',
    rootCauseCode:
      '// Decompiled / source equivalent at libparser!parse_tlv_frame+0x48\n' +
      'uint32_t alloc_sz = hdr->len + 16u;           // Wraps when hdr->len >= 0xFFFFFFF0\n' +
      'uint8_t *dst = (uint8_t *)malloc(alloc_sz);   // Allocates 8-byte chunk\n' +
      'if (!dst) return -1;\n' +
      'size_t copy_len = min_u32(hdr->len, in_rem);  // Exceeds alloc_sz\n' +
      'memcpy(dst, in_ptr, copy_len);                // Heap OOB write',
    prereqs:
      '1. Target library compiled from commit <SHA> with AddressSanitizer (-fsanitize=address,undefined -g).\n' +
      '2. Minimal Python fixture generator creating the 60-byte synthetic TLV file.',
    steps: [
      'Build the target parser at commit <SHA> with AddressSanitizer enabled.',
      'Generate the 60-byte synthetic TLV fixture setting magic header and len = 0xFFFFFFF8.',
      'Execute ./parser_cli --input ./repro_tlv.bin.',
      'Observe the deterministic AddressSanitizer heap-buffer-overflow WRITE report at parse_tlv_frame.'
    ],
    pocs: [
      {
        label: 'Minimal Repro Fixture Generator (Benign Crash Trigger)',
        lang: 'python',
        code:
          'import struct\n\n' +
          'header = struct.pack(\'<4sII\', b\'TLVF\', 0x00000001, 0xFFFFFFF8)\n' +
          'body = b\'A\' * 48\n' +
          'with open(\'repro_tlv.bin\', \'wb\') as f:\n' +
          '    f.write(header + body)\n' +
          'print(\'Wrote 60-byte synthetic fixture: repro_tlv.bin\')'
      },
      {
        label: 'AddressSanitizer Diagnostic Trace (Sanitized)',
        lang: 'text',
        code:
          '==1337==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000018\n' +
          'WRITE of size 48 at 0x602000000018 thread T0\n' +
          '    #0 0x55a1c204 in __asan_memcpy\n' +
          '    #1 0x55a1e948 in parse_tlv_frame src/tlv.c:114\n' +
          '0x602000000018 is located 0 bytes after 8-byte region [0x602000000010,0x602000000018)'
      }
    ],
    remediationImmediate:
      'Enforce an explicit upper bound (MAX_FRAME_BYTES) and verify hdr->len <= in_rem before performing checked size_t arithmetic.',
    remediationDiff:
      '--- a/src/tlv.c\n' +
      '+++ b/src/tlv.c\n' +
      '@@ -108,5 +108,8 @@\n' +
      '-    uint32_t alloc_sz = hdr->len + 16u;\n' +
      '+    if (hdr->len > MAX_FRAME_BYTES || hdr->len > in_rem) {\n' +
      '+        return -EINVAL;\n' +
      '+    }\n' +
      '+    size_t alloc_sz = (size_t)hdr->len + 16u;\n' +
      '     uint8_t *dst = (uint8_t *)malloc(alloc_sz);',
    remediationArch:
      '1. Audit all length-prefixed decoders for 32-bit size wraparound and adopt checked arithmetic helpers or memory-safe parsers.\n' +
      '2. Add repro_tlv.bin to the continuous libFuzzer / OSS-Fuzz regression corpus.\n' +
      '3. Isolate the parser inside a least-privilege seccomp-bpf sandbox.',
    cvss: { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H' },
    cvssNotes: {
      AV: 'Parser ingests untrusted network frames or remote files directly.',
      AC: 'Deterministic wraparound independent of heap state.',
      PR: 'No authentication required to submit a malformed frame.',
      UI: 'No user interaction required for daemon parsing.',
      S: 'Impact contained within the parser process scope (upgrade to S:C if sandbox escape is chained).',
      C: 'Memory corruption exposes process memory and secrets.',
      I: 'Controlled heap OOB write compromises execution integrity.',
      A: 'Single 60-byte packet immediately terminates the service.'
    },
    cvss4: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
    timeline: [
      { date: '2026-12-14 07:00 UTC', event: 'Identified unchecked 32-bit addition during binary review.' },
      { date: '2026-12-14 07:40 UTC', event: 'Minimized fixture to 60 bytes and verified deterministic ASan crash.' },
      { date: '2026-12-14 08:00 UTC', event: 'Reported privately with reproducer, RCA, and patch diff.' }
    ]
  },

  crypto_zkp: {
    id: 'crypto_zkp',
    label: 'Cryptography / ZKP / Web3',
    defaultProgram: 'immunefi',
    vector: 'crypto',
    reportId: 'BRS-2026-CR01',
    program: '[Protocol / Cryptographic VRP / Immunefi]',
    asset: 'Vault.sol / circuits/withdraw.circom (Commit <SHA>)',
    version: 'Mainnet Tag v2.1.0 / Circuit Hash <SHA256>',
    cwe: 'CWE-345 / CWE-347: Insufficient Verification of Cryptographic Proof (Field Aliasing)',
    reproRate: '100% deterministic (Offline Foundry local fork test)',
    blastRadius: 'Protocol Solvency / Proof Soundness Invariant',
    title: 'Missing Canonical Scalar-Field Range Check in Vault.withdraw() Enables Replay of Spent Zero-Knowledge Proofs',
    tldr:
      'In Vault.sol, spent nullifiers are keyed by raw 256-bit uint256 inputs without verifying nullifier < SNARK_SCALAR_FIELD (r), ' +
      'while the pairing verifier reduces public inputs modulo r. Submitting (nullifier + r) passes Groth16 verification and bypasses ' +
      'the spent-nullifier registry on an offline local Foundry fork.',
    boundary:
      'Trust Boundary Violated: Cryptographic soundness invariant (bijective mapping between secret commitment and unique spent nullifier).\n' +
      'Preconditions: Any publicly visible spent withdrawal proof on-chain; zero private witness required.\n' +
      'Observed Flow:\n' +
      '  [Spent (pi, n0)] -> Alias: n1 = n0 + r (BN254 scalar field)\n' +
      '                   -> Registry checks spent[n1] == false\n' +
      '                   -> Pairing reduces n1 mod r == n0 -> Accepted',
    provenImpact:
      'Demonstrated strictly on an offline Anvil/Foundry local fork of block #<BLOCK_NUM> (zero mainnet/testnet transactions). ' +
      'Replaying a single legitimate test withdrawal proof with nullifier_alias = n0 + r passed verification and triggered a duplicate payout from the forked vault.',
    businessImpact:
      'Quantifiable Risk Formula: Drainable Balance = 100% of escrowed Vault liquidity because any single spent proof can be aliased across multiples of scalar field r < 2^256.\n' +
      'Integrity: Complete breakdown of double-spend prevention.\n' +
      'Network Safety: Strictly offline local fork verification only.',
    rootCause:
      'BN254 scalar field order r = 21888242871839275222246405745257275088548364400416034343698204186575808495617 is strictly less than 2^256. ' +
      'The Vault indexes spentNullifiers[rawInput] before enforcing rawInput < r.',
    rootCauseCode:
      '// contracts/Vault.sol (Illustrative vulnerable state check)\n' +
      'function withdraw(uint256[8] calldata proof, uint256 nullifier, address recipient) external {\n' +
      '    require(!spentNullifiers[nullifier], "Already spent"); // Missing: require(nullifier < R)\n' +
      '    require(verifier.verifyProof(proof, [root, nullifier]), "Invalid proof");\n' +
      '    spentNullifiers[nullifier] = true;\n' +
      '    _transfer(recipient, DENOMINATION);\n' +
      '}',
    prereqs:
      '1. Foundry (forge / anvil) installed locally.\n' +
      '2. Offline local fork or local deployment of Vault.sol + Verifier.sol at commit <SHA>.',
    steps: [
      'Clone the target repository at commit <SHA> and initialize an offline Foundry test environment (zero live RPC broadcast).',
      'Perform one legitimate test deposit and withdrawal in the local test harness, recording (proof, nullifier_0).',
      'Compute nullifier_alias = nullifier_0 + SNARK_SCALAR_FIELD (asserting < type(uint256).max).',
      'Invoke vault.withdraw(proof, nullifier_alias, testRecipient) on the local fork and observe duplicate payout acceptance.'
    ],
    pocs: [
      {
        label: 'Offline Foundry Verification Test (Abstract)',
        lang: 'solidity',
        code:
          '// SPDX-License-Identifier: UNLICENSED\npragma solidity ^0.8.24;\nimport "forge-std/Test.sol";\n\n' +
          'contract NullifierAliasReproTest is Test {\n' +
          '    uint256 constant R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;\n' +
          '    function test_NullifierFieldAliasing() public {\n' +
          '        uint256 aliased = validNullifier + R;\n' +
          '        assertLt(aliased, type(uint256).max);\n' +
          '        vault.withdraw(validProof, aliased, testRecipient);\n' +
          '        assertEq(testRecipient.balance, 2 * DENOMINATION);\n' +
          '    }\n}'
      }
    ],
    remediationImmediate:
      'Enforce strict canonical field-element range checks (input < SNARK_SCALAR_FIELD) on every public input inside both Verifier.sol and Vault.sol.',
    remediationDiff:
      '--- a/contracts/Vault.sol\n' +
      '+++ b/contracts/Vault.sol\n' +
      '@@ -41,2 +41,3 @@\n' +
      ' function withdraw(uint256[8] calldata proof, uint256 nullifier, address recipient) external {\n' +
      '+    require(nullifier < SNARK_SCALAR_FIELD, "Non-canonical field element");\n' +
      '     require(!spentNullifiers[nullifier], "Already spent");',
    remediationArch:
      '1. Enforce canonical encoding checks inside the generated Groth16/PLONK verifier library for all public signals.\n' +
      '2. For hybrid classical/post-quantum protocols, enforce strict domain separation and canonical serialization across transcript boundaries.\n' +
      '3. Add Foundry fuzz/invariant tests asserting any public input >= field modulus reverts unconditionally.',
    cvss: { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'C', C: 'N', I: 'H', A: 'H' },
    cvssNotes: {
      AV: 'Exploitable by any remote actor submitting a public transaction.',
      AC: 'Trivial modular addition on any historical public proof.',
      PR: 'No protocol privileges or witness secrets required.',
      UI: 'No user interaction required.',
      S: 'Breaks protocol-wide accounting invariants impacting all liquidity providers.',
      C: 'No confidential data disclosure claimed.',
      I: 'Allows forged proof replay and unauthorized state transitions.',
      A: 'Enables complete depletion/insolvency of escrowed protocol funds.'
    },
    cvss4: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:H/SC:N/SI:H/SA:H',
    timeline: [
      { date: '2026-12-14 06:00 UTC', event: 'Discovered missing scalar-field range check during verifier audit.' },
      { date: '2026-12-14 06:35 UTC', event: 'Verified deterministically on offline local Foundry fork (zero live tx).' },
      { date: '2026-12-14 07:00 UTC', event: 'Disclosed privately with Foundry PoC and canonical range-check patch.' }
    ]
  },

  mobile_app: {
    id: 'mobile_app',
    label: 'Mobile (Android / iOS)',
    defaultProgram: 'google_vrp',
    vector: 'offsec',
    reportId: 'BRS-2026-MOB1',
    program: '[Mobile App Program / Android VRP]',
    asset: 'com.example.wallet (Deep Link Handler / Exported WebView Activity)',
    version: 'App v5.12.0 (Android 15 Build)',
    cwe: 'CWE-926 / CWE-749: Improper Export of Mobile Component Leading to Privileged Bridge Exposure',
    reproRate: '100% deterministic on stock unrooted test device',
    blastRadius: 'Authenticated Mobile Session & Local Keystore Bridge',
    title: 'Unvalidated Deep-Link Host Check in Exported WebView Activity Exposes Native JS Bridge to Arbitrary Origins',
    tldr:
      'The exported DeepLinkWebViewActivity validates the incoming target_url query parameter using a suffix check (endsWith("example.com")) rather than exact hostname equality. ' +
      'An attacker-controlled domain matching that suffix loads inside the privileged WebView with the authenticated NativeAuthBridge JavaScript interface attached.',
    boundary:
      'Trust Boundary Violated: Untrusted external browser/intent origin crosses into the authenticated native WebView bridge context.\n' +
      'Prerequisites: Stock unrooted device; victim taps a crafted deep link or webpage link.\n' +
      'Observed Flow:\n' +
      '  [Link] -> exampleapp://open?target_url=https://canary-example.com\n' +
      '         -> endsWith("example.com") host check passes\n' +
      '         -> WebView loads untrusted origin with NativeBridge',
    provenImpact:
      'Verified on a researcher-owned test device logged into a test account. Launching the crafted intent loaded a benign local test HTML page ' +
      'which successfully read the non-sensitive test user profile object exposed by window.NativeAuthBridge.getAccountMetadata().',
    businessImpact:
      'Confidentiality & Integrity: High. Untrusted origins gain access to authenticated native bridge methods intended exclusively for first-party pages, ' +
      'enabling session token theft or unauthorized account actions with a single tap.',
    rootCause:
      'DeepLinkRouter.kt validates Uri.parse(url).host using host.endsWith("example.com") instead of exact match or leading-dot subdomain verification + HTTPS scheme enforcement.',
    rootCauseCode:
      '// Illustrative vulnerable URI host validation\n' +
      'val uri = Uri.parse(intent.getStringExtra("target_url"))\n' +
      'if (uri.host?.endsWith("example.com") == true) {\n' +
      '    webView.addJavascriptInterface(NativeAuthBridge(session), "NativeAuthBridge")\n' +
      '    webView.loadUrl(uri.toString())\n' +
      '}',
    prereqs:
      '1. Stock Android 15 test device with com.example.wallet v5.12.0 installed and signed into a test account.\n' +
      '2. ADB available locally (or a benign test link page) to invoke the exported deep-link intent.',
    steps: [
      'Sign into com.example.wallet v5.12.0 on a clean test device using a test account.',
      'Trigger the deep link via ADB or browser pointing target_url to a researcher-controlled test domain ending in example.com.',
      'Observe that the URL allowlist check succeeds and renders the external test page inside DeepLinkWebViewActivity.',
      'Confirm that the test page can invoke window.NativeAuthBridge and retrieve authenticated test account metadata.'
    ],
    pocs: [
      {
        label: 'Minimal ADB Intent Trigger (Benign Local Verification)',
        lang: 'bash',
        code:
          'adb shell am start -a android.intent.action.VIEW \\\n' +
          '  -d "exampleapp://open?target_url=https%3A%2F%2Fcanary-example.com%2Fbridge-check.html" \\\n' +
          '  com.example.wallet/.ui.DeepLinkWebViewActivity'
      }
    ],
    remediationImmediate:
      'Enforce strict HTTPS scheme and exact allowlisted hostname matching (host == "example.com" || host.endsWith(".example.com")) before attaching any JavaScript bridge.',
    remediationDiff:
      '--- a/app/src/main/java/com/example/DeepLinkRouter.kt\n' +
      '+++ b/app/src/main/java/com/example/DeepLinkRouter.kt\n' +
      '@@ -28,2 +28,3 @@\n' +
      '-if (uri.host?.endsWith("example.com") == true) {\n' +
      '+val host = uri.host?.lowercase()\n' +
      '+if (uri.scheme == "https" && (host == "example.com" || host?.endsWith(".example.com") == true)) {',
    remediationArch:
      '1. Prefer Android WebViewCompat.addWebMessageListener with explicit allowedOriginRules instead of global addJavascriptInterface.\n' +
      '2. Add unit tests covering lookalike suffix hosts, HTTP downgrade, and userinfo (@) URI confusion edge cases.',
    cvss: { AV: 'N', AC: 'L', PR: 'N', UI: 'R', S: 'C', C: 'H', I: 'H', A: 'N' },
    cvssNotes: {
      AV: 'Triggered remotely via a web link or malicious intent.',
      AC: 'Deterministic on stock unrooted devices under default configuration.',
      PR: 'No attacker account or local privileges required.',
      UI: 'Victim clicks a crafted link in a browser or messaging app.',
      S: 'External web origin crosses into privileged native mobile app context.',
      C: 'Exposes authenticated native bridge data/tokens.',
      I: 'Allows invoking state-changing native bridge actions as the victim.',
      A: 'No availability impact claimed.'
    },
    cvss4: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N',
    timeline: [
      { date: '2026-12-14 09:00 UTC', event: 'Identified host suffix mismatch during static & dynamic mobile review.' },
      { date: '2026-12-14 09:25 UTC', event: 'Verified on unrooted test device with synthetic test account.' },
      { date: '2026-12-14 09:50 UTC', event: 'Submitted private report with ADB trigger and Kotlin host-check diff.' }
    ]
  },

  blank: {
    id: 'blank',
    label: 'Blank Skeleton',
    defaultProgram: 'hackerone',
    vector: 'ai',
    reportId: 'BRS-2026-XXX',
    program: '',
    asset: '',
    version: '',
    cwe: '',
    reproRate: '100% deterministic (X/X runs)',
    blastRadius: '',
    title: '[Vulnerability Class] in [Component / Parameter] Allows [Concrete Proven Impact]',
    tldr: '',
    boundary: '',
    provenImpact: '',
    businessImpact: '',
    rootCause: '',
    rootCauseCode: '',
    prereqs: '',
    steps: [
      'Authenticate or initialize environment with isolated test account A.',
      'Perform exact action on target endpoint/component.',
      'Observe actual security boundary breach versus expected behavior.'
    ],
    pocs: [
      {
        label: 'Minimal Proof of Concept (Redacted)',
        lang: 'http',
        code: '# Paste sanitized HTTP request, cURL command, or minimal verification script here'
      }
    ],
    remediationImmediate: '',
    remediationDiff: '',
    remediationArch: '',
    cvss: { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'N', A: 'N' },
    cvssNotes: { AV: '', AC: '', PR: '', UI: '', S: '', C: '', I: '', A: '' },
    cvss4: '',
    timeline: [
      { date: 'YYYY-MM-DD HH:MM UTC', event: 'Vulnerability discovered and verified safely on test assets.' },
      { date: 'YYYY-MM-DD HH:MM UTC', event: 'Private report submitted via program disclosure channel.' }
    ]
  }
};

export function createReportFromPreset(presetId = 'web_api', programOverride = null, profile = DEFAULT_PROFILE) {
  const src = (typeof presetId === 'string' && Object.hasOwn(PRESETS, presetId))
    ? PRESETS[presetId]
    : PRESETS.web_api;
  const copy = JSON.parse(JSON.stringify(src));
  const rawPrefix = typeof profile?.reportPrefix === 'string' ? profile.reportPrefix : 'BRS';
  const prefix = rawPrefix.replace(/[^A-Za-z0-9_-]/g, '') || 'BRS';
  const defaultProg = copy.defaultProgram || 'hackerone';
  const resolvedPresetId = copy.id;
  delete copy.id;
  delete copy.label;
  delete copy.defaultProgram;
  copy.presetId = resolvedPresetId;
  copy.programId = programOverride || defaultProg;
  copy.dateUtc = new Date().toISOString().slice(0, 10);
  if (copy.reportId && copy.reportId.startsWith('BRS-')) {
    copy.reportId = prefix + copy.reportId.slice(3);
  }
  copy.evidence = [];
  copy.attest = { scope: true, minimal: true, noPii: true, cleanup: true };
  copy.gateChecks = Array.from({ length: 16 }, (_, i) => i < 12);
  return copy;
}
