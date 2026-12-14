# Supported Bug Bounty Programs Matrix (12 Adapters)

Bounty Report Studio natively adapts Markdown structure, metadata headers, severity mappings, and program-specific triage lint checks for **all 12 major global bounty platforms & flagship VRPs**:

| Adapter ID | Platform / Program | Category | Primary Severity Currency | Program-Specific Linter & Formatting |
| :--- | :--- | :--- | :--- | :--- |
| `hackerone` | **HackerOne** | Managed Platform | CVSS v3.1 + Asset Criticality | Collapsible `<details>` for long HTTP/PoC traces, Weakness/CWE header |
| `bugcrowd` | **Bugcrowd** | Managed Platform | Bugcrowd VRT (`P1` - `P5`) | Automatic VRT P1-P5 alignment badge + CVSS cross-reference |
| `intigriti` | **Intigriti** | Managed Platform | Exceptional / Critical / High / Medium / Low | Intigriti tier alignment + collapsible traces |
| `yeswehack` | **YesWeHack** | Managed Platform | CVSS v3.1 + Scope Tier | Collapsible traces + EU compliance impact guidance |
| `google_vrp` | **Google VRP (Web / Cloud / Chrome / Android)** | Flagship Vendor VRP | Attack Scenario + Product Tier | Enforces exact build/HEAD commit + explicit security boundary check |
| `google_ai_vrp` | **Google AI VRP** | AI / Agentic VRP | Rogue Action / Sensitive Data Exfil / Phishing / Model Theft | Enforces quantified multi-run reproducibility (`X/10`) + approval-gate bypass clarity |
| `openai_bounty` | **OpenAI Safety & Security Bug Bounty** | AI / Agentic VRP | Agentic / Infra Impact Tiers | Enforces reproducibility benchmark (`>= 50%` threshold) + model/connector build |
| `anthropic_vrp` | **Anthropic Security & AI Disclosure** | AI / Agentic VRP | MCP / Tool Isolation & Infra Boundary | Execution/MCP boundary table + deterministic guardrail fix guidance |
| `msrc` | **Microsoft MSRC** | Flagship Vendor VRP | MSRC (`Critical / Important / Moderate / Low`) | Maps CVSS to MSRC Servicing Criteria + enforces target OS/Cloud build |
| `apple_bounty` | **Apple Security Bounty** | Flagship Vendor VRP | Zero-Click / One-Click / Sandbox / Kernel | Surfaces Zero-Click vs Interaction class + enforces OS/build/device metadata |
| `immunefi` | **Immunefi (Web3 / Smart Contracts / ZKP)** | Web3 & Cryptography | Funds at Risk / Solvency / Freeze | Enforces offline local fork attestation (Foundry/Hardhat) + quantifiable exposure check |
| `zdi_ghsa` | **ZDI / GitHub Security Advisory / Private Disclosure** | Coordinated Disclosure | CVSS v3.1 + Coordinated SLA | Collapsible traces + unified patch diff & coordinated advisory header |
