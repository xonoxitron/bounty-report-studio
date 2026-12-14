/**
 * Registry of the 12 Top Bug Bounty Platforms & Flagship VRPs.
 * Encodes severity taxonomy, payout multipliers, rejection traps, and lint rules.
 */

const cell = s => String(s ?? '').replace(/\r?\n/g, ' ').replace(/\|/g, '\\|').trim();

export const PROGRAMS = {
  hackerone: {
    id: 'hackerone',
    name: 'HackerOne',
    shortName: 'HackerOne',
    category: 'Managed Platform',
    severityScale: 'CVSS v3.1 + Asset Criticality (Critical / High / Medium / Low)',
    collapsibleLongCode: true,
    payoutMultipliers: [
      'Chain micro-bugs into concrete Account Takeover, Cross-Tenant Data Access, or RCE on Tier-1 assets.',
      'Prove exact data/boundary impact with minimal canary records rather than stopping at alert(1) or version banners.',
      'Include a crisp CWE ID, exact affected scope asset, and copy-pasteable HTTP/cURL proof.'
    ],
    rejectionTraps: [
      'Automated scanner output, missing HTTP headers, or self-XSS without chaining.',
      'Demanding a specific bounty amount or arguing emotionally in initial submission.',
      'Unverified theoretical chains phrased with speculative language ("could potentially").'
    ],
    markdownExtraRows: (report, cvss) => [
      `| **Weakness (CWE)** | ${cell(report.cwe) || 'TBD'} |`,
      `| **HackerOne Severity Alignment** | **${cvss.tier}** (${cvss.score}) |`
    ]
  },

  bugcrowd: {
    id: 'bugcrowd',
    name: 'Bugcrowd',
    shortName: 'Bugcrowd VRT',
    category: 'Managed Platform',
    severityScale: 'Bugcrowd VRT Priority (P1 Critical - P5 Informational)',
    collapsibleLongCode: false,
    payoutMultipliers: [
      'Map your finding explicitly to the matching Bugcrowd VRT category and justify why real-world impact elevates it to P1/P2.',
      'Provide atomic step-by-step reproduction with exact user roles so Bugcrowd ASEs triage in a single pass.',
      'Include a concise video or redacted screenshots for multi-step OAuth/UI/logic flaws.'
    ],
    rejectionTraps: [
      'Fighting VRT default priority without demonstrating concrete escalated boundary impact.',
      'Missing prerequisite account roles or environment state causing "Unable to Reproduce".'
    ],
    markdownExtraRows: (report, cvss) => [
      `| **Bugcrowd VRT Alignment** | **${cvss.vrt}** |`,
      `| **CVSS v3.1 Reference** | \`${cvss.vector}\` (${cvss.score}) |`
    ]
  },

  intigriti: {
    id: 'intigriti',
    name: 'Intigriti',
    shortName: 'Intigriti',
    category: 'Managed Platform',
    severityScale: 'Intigriti Severity (Exceptional / Critical / High / Medium / Low)',
    collapsibleLongCode: true,
    payoutMultipliers: [
      'Demonstrate exceptional business impact on primary production domains to qualify for the Exceptional tier.',
      'Provide clean HTTP request/response diffs with redacted tokens and explicit remediation code.'
    ],
    rejectionTraps: [
      'Testing out-of-scope subdomains or third-party SaaS assets excluded in program policy.',
      'Ambiguous reproduction instructions lacking exact headers or parameters.'
    ],
    markdownExtraRows: (report, cvss) => [
      `| **Intigriti Tier Alignment** | **${cvss.intigriti}** (${cvss.score}) |`
    ]
  },

  yeswehack: {
    id: 'yeswehack',
    name: 'YesWeHack',
    shortName: 'YesWeHack',
    category: 'Managed Platform',
    severityScale: 'CVSS v3.1 (Critical / High / Medium / Low) + Scope Tier',
    collapsibleLongCode: true,
    payoutMultipliers: [
      'Clearly map PII / cross-tenant exposure to European compliance & data-protection boundaries (GDPR/NIS2).',
      'Include clear Root Cause Analysis and minimal reproducible cURL/script artifacts.'
    ],
    rejectionTraps: [
      'Submitting unchained low-impact misconfigurations or unverified theoretical issues.',
      'Including unredacted third-party personal data in screenshots or HTTP dumps.'
    ],
    markdownExtraRows: (report, cvss) => [
      `| **YesWeHack Severity** | **${cvss.tier}** (${cvss.score}) |`
    ]
  },

  google_vrp: {
    id: 'google_vrp',
    name: 'Google VRP (Web / Cloud / Chrome / Android)',
    shortName: 'Google VRP',
    category: 'Flagship Vendor VRP',
    severityScale: 'Google VRP Reward Tier (Attack Scenario + Product Tier)',
    collapsibleLongCode: false,
    payoutMultipliers: [
      'Focus relentlessly on the exact security boundary crossed (e.g., renderer sandbox escape, cross-origin/cross-tenant isolation, IPC privilege boundary).',
      'Attach a minimized standalone reproducer (`poc.html` or minimal binary/script) verified on latest HEAD/release build.',
      'Provide crisp Root Cause Analysis and variant analysis to help kill the entire bug class.'
    ],
    rejectionTraps: [
      'Submitting unminimized crashers or bugs already fixed on Chromium/Android HEAD.',
      'Reporting non-security bugs or self-inflicted actions without a real attacker scenario.'
    ],
    markdownExtraRows: (report) => [
      `| **Attack Scenario / Boundary** | Verified software security boundary breach |`,
      `| **Exact Build / HEAD Tested** | \`${cell(report.version) || 'Specify exact build/commit'}\` |`
    ],
    extraLint: (report) => {
      const warns = [];
      if (!report.version || report.version.trim().length < 4) {
        warns.push('[GOOGLE VRP] Specify exact target build, release channel, or HEAD commit hash.');
      }
      if (!report.boundary || report.boundary.trim().length < 25) {
        warns.push('[GOOGLE VRP] Explicitly name the exact security boundary violated in Section 0x01.');
      }
      return warns;
    }
  },

  google_ai_vrp: {
    id: 'google_ai_vrp',
    name: 'Google AI VRP',
    shortName: 'Google AI VRP',
    category: 'AI / Agentic VRP',
    severityScale: 'AI VRP Tier (Rogue Actions / Sensitive Data Exfil / Phishing Enablement / Model Theft)',
    collapsibleLongCode: false,
    payoutMultipliers: [
      'Demonstrate Indirect Prompt Injection crossing from untrusted data into an unauthorized Rogue Action or Sensitive Data Exfiltration.',
      'Prove absence or bypass of an effective user approval / confirmation gate (zero-click or single routine action).',
      'Document multi-run reproducibility (e.g., 8/10 or 9/10 fresh sessions) on flagship Workspace/Gemini assets.'
    ],
    rejectionTraps: [
      'Direct user jailbreaks, toxic text generation, or policy-only content bypasses (strictly out of scope).',
      'Hallucinations or model alignment quirks that do not cross a software/tool security boundary.',
      'Flaky 1-in-20 prompt chains without reproducible deterministic triggers.'
    ],
    markdownExtraRows: (report) => [
      `| **AI VRP Category** | Indirect Data-to-Control Boundary / Rogue Action or Exfiltration |`,
      `| **Multi-Run Reproducibility** | ${cell(report.reproRate) || 'Provide X/10 fresh-session rate'} |`
    ],
    extraLint: (report) => {
      const warns = [];
      if (!/\d+\s*\/\s*\d+|\d+\s*%/.test(report.reproRate || '')) {
        warns.push('[GOOGLE AI VRP] Quantify multi-run reproducibility (e.g., "9/10 fresh sessions (90%)").');
      }
      if (!/approval|confirm|zero-click|unapproved|silent/i.test((report.boundary || '') + ' ' + (report.tldr || ''))) {
        warns.push('[GOOGLE AI VRP] Explicitly clarify whether user confirmation / approval gates were absent or bypassed.');
      }
      return warns;
    }
  },

  openai_bounty: {
    id: 'openai_bounty',
    name: 'OpenAI Safety & Security Bug Bounty',
    shortName: 'OpenAI Bounty',
    category: 'AI / Agentic VRP',
    severityScale: 'OpenAI Tier ($200 - $100,000+ based on Agentic / Infra Security Impact)',
    collapsibleLongCode: false,
    payoutMultipliers: [
      'Demonstrate >= 50% reproducibility (aim for >= 80%) across clean sessions for agentic/connector exploits.',
      'Prove concrete security harm: unauthorized tool misuse, cross-tenant data leak, sandbox escape, or API auth bypass.',
      'Include exact model ID, session trace telemetry, and deterministic guardrail/policy patch recommendations.'
    ],
    rejectionTraps: [
      'Model safety/content jailbreaks without concrete tool execution, exfiltration, or infrastructure impact.',
      'Reproducibility below 50% or non-reproducible one-off chat transcripts.'
    ],
    markdownExtraRows: (report) => [
      `| **Reproducibility Benchmark** | ${cell(report.reproRate) || 'Must meet >= 50% fresh-session threshold'} |`,
      `| **Model / Agent Build** | \`${cell(report.version) || 'Specify model & connector build'}\` |`
    ],
    extraLint: (report) => {
      const warns = [];
      if (!/\d+\s*\/\s*\d+|\d+\s*%/.test(report.reproRate || '')) {
        warns.push('[OPENAI BOUNTY] Document explicit reproducibility rate (>= 50% required for agentic findings).');
      }
      return warns;
    }
  },

  anthropic_vrp: {
    id: 'anthropic_vrp',
    name: 'Anthropic Security & AI Disclosure',
    shortName: 'Anthropic VRP',
    category: 'AI / Agentic VRP',
    severityScale: 'Severity by Security Boundary (Infrastructure / MCP / Agentic Tool Isolation)',
    collapsibleLongCode: false,
    payoutMultipliers: [
      'Highlight concrete MCP / tool-execution isolation bypasses, sandbox escapes, or cross-organization API flaws.',
      'Provide clean minimal reproduction harnesses, exact capability boundary analysis, and deterministic policy-layer fixes.'
    ],
    rejectionTraps: [
      'Generic text-only prompt jailbreaks without security-boundary compromise or unauthorized tool execution.',
      'Missing clear separation between untrusted input source and privileged tool invocation.'
    ],
    markdownExtraRows: (report) => [
      `| **Execution / MCP Boundary** | Documented in Security Boundary section |`,
      `| **Observed Reproducibility** | ${cell(report.reproRate) || 'Provide X/10 rate'} |`
    ]
  },

  msrc: {
    id: 'msrc',
    name: 'Microsoft MSRC',
    shortName: 'Microsoft MSRC',
    category: 'Flagship Vendor VRP',
    severityScale: 'MSRC Severity (Critical / Important / Moderate / Low) + Servicing Criteria',
    collapsibleLongCode: false,
    payoutMultipliers: [
      'Map the flaw directly to Microsoft Security Servicing Criteria (RCE, Elevation of Privilege, Information Disclosure, Security Feature Bypass).',
      'Include exact Windows/Azure/Cloud build version, architecture, and a minimal self-contained PoC.'
    ],
    rejectionTraps: [
      'Issues requiring Administrator/SYSTEM privileges to exploit (violates no security boundary under MSRC criteria).',
      'Missing exact OS/product build number or crash dump / stack trace for memory corruption.'
    ],
    markdownExtraRows: (report, cvss) => [
      `| **MSRC Severity Alignment** | **${cvss.msrc}** (CVSS ${cvss.score}) |`,
      `| **Target Build / SKU** | \`${cell(report.version) || 'Specify exact OS/Cloud build'}\` |`
    ],
    extraLint: (report) => {
      const warns = [];
      if (!report.version || report.version.trim().length < 4) {
        warns.push('[MSRC] Include exact Windows/Product/Cloud build version and architecture.');
      }
      return warns;
    }
  },

  apple_bounty: {
    id: 'apple_bounty',
    name: 'Apple Security Bounty',
    shortName: 'Apple Bounty',
    category: 'Flagship Vendor VRP',
    severityScale: 'Apple Category (Zero-Click / One-Click / Network / Lock Screen / Sandbox / Kernel)',
    collapsibleLongCode: false,
    payoutMultipliers: [
      'State exact OS version, build identifier, and hardware model tested (latest public or beta release).',
      'Clearly document user interaction requirements (zero-click vs one-click) and security boundary crossed (e.g., TCC, Sandbox, Kernel, Lock Screen).',
      'Provide deterministic crash logs, minimized PoC binary/project, and thorough Root Cause Analysis.'
    ],
    rejectionTraps: [
      'Testing on outdated OS versions without verifying reproducibility on the latest release.',
      'Missing crash reports, entitlements context, or concrete proof of bypassing a documented Apple security boundary.'
    ],
    markdownExtraRows: (report) => [
      `| **OS / Build / Device** | \`${cell(report.version) || 'Specify iOS/macOS build & device'}\` |`,
      `| **Interaction Class** | ${report.cvss?.UI === 'N' ? 'Zero-Click / No User Interaction' : 'User Interaction Required'} |`
    ],
    extraLint: (report) => {
      const warns = [];
      if (!report.version || report.version.trim().length < 4) {
        warns.push('[APPLE BOUNTY] Specify exact OS version, build number, and hardware model tested.');
      }
      return warns;
    }
  },

  immunefi: {
    id: 'immunefi',
    name: 'Immunefi (Web3 / Smart Contracts / ZKP)',
    shortName: 'Immunefi',
    category: 'Web3 & Cryptography',
    severityScale: 'Immunefi Impact Tier (Critical / High / Medium / Low by Funds at Risk)',
    collapsibleLongCode: false,
    payoutMultipliers: [
      'Deliver an executable offline Foundry or Hardhat mainnet-fork PoC test proving exact asset drain, freeze, or soundness breach.',
      'Quantify financial exposure with an explicit formula (e.g., Drainable Balance = Total Vault Liquidity under condition X).',
      'Include exact contract addresses, commit hashes, and verified offline-only execution attestation.'
    ],
    rejectionTraps: [
      'ANY testing on live mainnet or public testnets (strictly prohibited and disqualifies bounty!).',
      'Theoretical cryptographic or math observations without a working local fork PoC.',
      'Inflating temporary griefing or dust rounding into Critical loss-of-funds.'
    ],
    markdownExtraRows: (report, cvss) => [
      `| **Immunefi Severity Tier** | **${cvss.tier}** |`,
      `| **Network Safety Attestation** | Verified strictly offline on local fork (zero live mainnet/testnet tx) |`
    ],
    extraLint: (report) => {
      const warns = [];
      const blob = [report.provenImpact, report.businessImpact, report.prereqs, ...(report.steps || [])].join(' ');
      if (!/fork|local|anvil|foundry|hardhat|offline|sandbox/i.test(blob)) {
        warns.push('[IMMUNEFI] Explicitly confirm PoC was verified strictly offline on a local fork (Foundry/Hardhat/Anvil).');
      }
      if (!/drain|fund|balance|solvency|liquidity|tvl|freeze|soundness/i.test((report.businessImpact || '') + ' ' + (report.provenImpact || ''))) {
        warns.push('[IMMUNEFI] Quantify concrete Funds-at-Risk, permanent freeze, or protocol soundness impact.');
      }
      return warns;
    }
  },

  zdi_ghsa: {
    id: 'zdi_ghsa',
    name: 'ZDI / GitHub Security Advisory / Private Disclosure',
    shortName: 'ZDI / GHSA / Direct',
    category: 'Coordinated Disclosure',
    severityScale: 'CVSS v3.1 + Coordinated Disclosure SLA (90-Day Standard)',
    collapsibleLongCode: true,
    payoutMultipliers: [
      'Provide exact vendor, product name, affected version range, binary offsets / source line numbers, and deterministic crash/exploit trigger.',
      'Include a ready-to-apply unified diff patch and regression test case for maintainer review.',
      'State clear coordinated disclosure timeline and encrypted contact channel (PGP).'
    ],
    rejectionTraps: [
      'Unclear affected version range or missing symbol/offset context for binary targets.',
      'Publicly disclosing before coordinated patch window closes.'
    ],
    markdownExtraRows: (report, cvss) => [
      `| **Disclosure Model** | Coordinated Vulnerability Disclosure (Private Advisory) |`,
      `| **CVSS v3.1 Severity** | **${cvss.tier}** (${cvss.score}) |`
    ]
  }
};

export const PROGRAM_LIST = Object.values(PROGRAMS);

export function getProgram(id) {
  return PROGRAMS[id] || PROGRAMS.hackerone;
}
