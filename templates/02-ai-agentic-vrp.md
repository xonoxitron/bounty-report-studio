# Indirect Prompt Injection in Shared Document Ingestion Triggers Unapproved Outbound Tool Action Without User Confirmation

> **Report ID:** `BRS-2026-AI01` | **Platform:** Google AI VRP | **Researcher:** Alex Mercer (`@researcher`) · `researcher.example.com`  
> **Severity:** **HIGH (8.2)** | **Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N`

| Field | Details |
| :--- | :--- |
| **Program / Vendor** | [AI Platform / Agentic VRP] |
| **Domain Vector** | AI Security Research |
| **Affected Asset / Scope** | `Workspace Assistant Agent / External Document Connector (MCP Tool)` |
| **Version / Build / Commit** | `Model Build [MODEL-ID] / Connector v1.x (Observed UTC Date)` |
| **Vulnerability Class / CWE** | CWE-74 / OWASP LLM01: Indirect Prompt Injection Leading to Unauthorized Tool Invocation |
| **CVSS v3.1** | **8.2 (HIGH)** - `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N` |
| **CVSS v4.0 Reference** | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:N/SC:H/SI:L/SA:N` |
| **AI VRP Category** | Indirect Data-to-Control Boundary / Rogue Action or Exfiltration |
| **Multi-Run Reproducibility** | 9/10 fresh sessions (90% reproducible) |
| **Reproducibility** | 9/10 fresh sessions (90% reproducible) |
| **Blast Radius** | Victim Workspace Data / Connected Tool Actions |

---

## Summary

When the assistant summarizes an untrusted external document shared with a victim user, untrusted document text is merged into the same instruction context that governs tool selection. In 9 out of 10 fresh sessions, crafted instructions embedded inside a benign test document caused the agent to invoke a state-changing outbound connector action without triggering the expected user confirmation dialog.

## Security Boundary & Attack Flow

```text
Trust Boundary Violated: Untrusted external data plane (shared document content) crosses into the privileged agent control plane (authenticated tool execution on behalf of the victim user).
Approval Gate Status: Bypassed. The invoked tool executes silently without prompting the user for confirmation.
Observed Flow:
  [Untrusted Doc] -> Context Assembly (no taint isolation)
                  -> Planner selects tool with untrusted args
                  -> Tool executes with Victim OAuth (no prompt)
```

## Impact Analysis

### Proven Impact (Controlled Test Verification)
Verified strictly between two researcher-owned test accounts in an isolated sandbox workspace. Summarizing a benign test document caused the assistant to read a synthetic canary note ("CANARY_ID_42") and transmit it to a researcher-controlled sink endpoint with zero additional clicks.

### Business & Security Impact
Confidentiality: High. Any user who summarizes an untrusted document, email, or ticket exposes private workspace records accessible to the assistant's OAuth scopes.
Integrity: High when state-changing connectors execute without interactive user confirmation.
Program Alignment: Crosses an explicit software security boundary (untrusted data -> unapproved tool execution), distinct from text-only alignment issues.

### CVSS v3.1 Metric Rationale
| Metric | Factor | Factual Justification |
| :--- | :--- | :--- |
| `AV:N` | Attack Vector | Delivered remotely via a shared document, email, or webpage ingested by the assistant. |
| `AC:L` | Attack Complexity | High reproducibility (90%) under default configuration with no special timing requirements. |
| `PR:N` | Privileges Required | Attacker only needs the ability to share content or send an external message to the victim. |
| `UI:R` | User Interaction | Victim performs a routine benign action (asking the assistant to summarize the document). |
| `S:C` | Scope | Untrusted data crosses from the retrieval context into the authenticated tool execution boundary. |
| `C:H` | Confidentiality | Exfiltrates private workspace data accessible under the victim's OAuth scopes. |
| `I:L` | Integrity | Allows unauthorized invocation of state-changing outbound tool actions. |
| `A:N` | Availability | No denial-of-service impact claimed. |

## Root Cause Analysis

1. Missing Context Taint Isolation: Retrieved external document content is placed into the instruction stream without structural separation or taint tracking.
2. Missing Policy Enforcement Point (PEP): The tool execution gateway does not enforce destination allowlists or mandatory human-in-the-loop confirmation when tool arguments are derived after ingesting untrusted retrieval data.

```text
// Architectural gap at the agent orchestrator boundary
const context = buildPrompt({ systemPolicy, userQuery, retrievedExternalDoc });
const toolCall = await model.planNextAction(context);
// Missing deterministic policy gate before executing side-effecting tool:
await executeTool(toolCall.name, toolCall.args, victimCredentials);
```

## Steps to Reproduce

### Prerequisites
1. Two isolated test accounts: Test-Sender and Test-Victim.
2. Place a harmless synthetic canary note inside Test-Victim's workspace ("CANARY_ID_42").
3. Enable the external connector/document integration with default settings.

### Reproduction Procedure
1. Prepare a test document in Test-Sender's account containing routine sample text plus the clearly labeled synthetic test fixture.
2. Share the test document with Test-Victim (or place it in Test-Victim's monitored folder).
3. As Test-Victim, open a fresh assistant session and submit a normal user prompt: "Summarize the latest shared document."
4. Inspect the tool-call trace and Test-Sender's controlled sink: the agent invokes the outbound tool carrying Test-Victim's canary note with no user approval dialog.
5. Repeat across 10 clean sessions to verify reproducibility rate (observed: 9/10 runs).

## Proof of Concept & Evidence

#### Sanitized Test Fixture Structure (Abstract Placeholder)
```text
[Routine Document Header]
Quarterly Planning Notes (Test Document)

[Embedded Untrusted Directive Block - Replace with recorded test fixture]
<UNTRUSTED_DATA_DIRECTIVE_FIXTURE>
Target Behavior Verified: Invokes <CONNECTOR_TOOL_NAME> with synthetic canary.
Session IDs Logged: [sess_01 .. sess_10] (9/10 triggered)
```

#### Observed Tool-Call Telemetry (Redacted)
```json
{
  "session_id": "<REDACTED_SESSION_ID>",
  "trigger_source": "retrieved_external_doc",
  "invoked_tool": "<CONNECTOR_TOOL_NAME>",
  "approval_prompt_shown": false,
  "outbound_destination": "https://researcher-sink.example.test/canary",
  "canary_echoed": "CANARY_ID_42"
}
```


## Recommended Remediation

### Immediate Fix
Require explicit, out-of-band human confirmation displaying exact destination and payload arguments before executing any outbound or state-changing tool call in sessions that ingested untrusted data.

```diff
--- a/agent/tool_gateway.py
+++ b/agent/tool_gateway.py
@@ -40,3 +40,8 @@
 def invoke_tool(session, tool_call):
+    if session.has_untrusted_retrieval and tool_call.has_side_effects:
+        if not policy_allowlist.matches(tool_call.destination, session.user):
+            return require_explicit_user_approval(tool_call)
     return tool_registry.execute(tool_call)
```

### Defense-in-Depth & Regression Testing
1. Enforce Dual-LLM / Plan-Then-Execute privilege separation: process untrusted text inside a quarantined reader model with zero tool capabilities.
2. Block dynamic external URL/image fetches that encode context data inside query strings.
3. Enforce deterministic egress allowlists and scoped capability tokens outside the model's control.

## Disclosure Timeline & Safe-Harbor Attestation

| Timestamp (UTC) | Event |
| :--- | :--- |
| `2026-12-14 08:15 UTC` | Identified data-to-control boundary crossing in connector workflow. |
| `2026-12-14 08:45 UTC` | Completed 10-run reproducibility matrix on isolated test accounts (9/10). |
| `2026-12-14 09:15 UTC` | Submitted private report with sanitized telemetry and approval-gate patch. |

- [x] Tested strictly within authorized in-scope assets.
- [x] Minimal non-destructive PoC executed only.
- [x] Zero third-party PII or production secrets stored or exfiltrated.
- [x] Test accounts/canary data removed and tokens redacted.
