# Cross-Tenant Authorization Bypass in /v2/workspaces/{id}/exports Exposes Other Organizations' Export Archives

> **Report ID:** `BRS-2026-001` | **Platform:** HackerOne | **Researcher:** Alex Mercer (`@researcher`) · `researcher.example.com`  
> **Severity:** **HIGH (7.7)** | **Vector:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N`

| Field | Details |
| :--- | :--- |
| **Program / Vendor** | [Program / Vendor Name] |
| **Domain Vector** | Offensive Security |
| **Affected Asset / Scope** | `https://api.example.com/v2/workspaces/{workspace_id}/exports` |
| **Version / Build / Commit** | `Production (Observed API v2.4)` |
| **Vulnerability Class / CWE** | CWE-639: Authorization Bypass Through User-Controlled Key (BOLA / IDOR) |
| **CVSS v3.1** | **7.7 (HIGH)** - `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N` |
| **CVSS v4.0 Reference** | `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:H/SI:N/SA:N` |
| **Weakness (CWE)** | CWE-639: Authorization Bypass Through User-Controlled Key (BOLA / IDOR) |
| **HackerOne Severity Alignment** | **HIGH** (7.7) |
| **Reproducibility** | 100% deterministic (5/5 verification runs) |
| **Blast Radius** | Cross-Tenant Production Data |

---

## Summary

The workspace export status endpoint at /v2/workspaces/{workspace_id}/exports verifies that the caller holds a valid authenticated session, but fails to verify membership in the referenced workspace_id. Any low-privileged authenticated user can supply another organization's workspace identifier to retrieve export metadata and pre-signed download links belonging to unrelated tenants.

## Security Boundary & Attack Flow

```text
Trust Boundary Violated: Multi-tenant isolation between Organization A (low-privileged test account) and Organization B (separate test tenant owned by the researcher).
Prerequisites: Standard authenticated account with Member role; no administrative privileges or victim interaction required.
Observed Flow:
  [Tenant A Session] -> GET /v2/workspaces/{tenant_b_id}/exports
                     -> Middleware validates JWT only (no org bind)
                     -> Storage returns signed URL for Tenant B
```

## Impact Analysis

### Proven Impact (Controlled Test Verification)
Demonstrated strictly between two researcher-owned test tenants (Tenant A and Tenant B). Using Tenant A's session token, the endpoint returned Tenant B's export record metadata and a valid pre-signed download link for a benign canary file created inside Tenant B.

### Business & Security Impact
Confidentiality: High. Cross-tenant disclosure of workspace exports, which in production contain customer records, audit logs, and billing reports across organizations.
Integrity / Availability: None observed on this read-only endpoint.
Compliance & Trust: Direct multi-tenant boundary breach affecting customer isolation guarantees.

### CVSS v3.1 Metric Rationale
| Metric | Factor | Factual Justification |
| :--- | :--- | :--- |
| `AV:N` | Attack Vector | Exposed over the public HTTPS API. |
| `AC:L` | Attack Complexity | No race condition or specialized setup required beyond knowing or enumerating a workspace ID. |
| `PR:L` | Privileges Required | Requires a standard low-privileged authenticated user account. |
| `UI:N` | User Interaction | No action is required from any user in the target organization. |
| `S:C` | Scope | Crosses the multi-tenant security boundary from Tenant A into an independent organization's data domain. |
| `C:H` | Confidentiality | Grants read access to complete workspace export archives belonging to other tenants. |
| `I:N` | Integrity | Read-only disclosure; no state modification demonstrated. |
| `A:N` | Availability | No availability disruption demonstrated. |

## Root Cause Analysis

The route handler extracts workspace_id from the URL path and queries the exports repository directly without scoping the lookup to req.auth.orgId or invoking the workspace membership policy guard applied to sibling routes.

```text
// Illustrative vulnerable authorization pattern
app.get('/v2/workspaces/:workspaceId/exports', requireAuth, async (req, res) => {
  // Missing check: verify req.user belongs to req.params.workspaceId
  const records = await exportsRepo.listByWorkspace(req.params.workspaceId);
  return res.json({ exports: records });
});
```

## Steps to Reproduce

### Prerequisites
1. Create two isolated test workspaces: Workspace A (researcher_a@example.test) and Workspace B (researcher_b@example.test).
2. Inside Workspace B, generate one benign test export containing a harmless marker string.
3. Record Workspace B's workspace_id and obtain a standard session token for Workspace A.

### Reproduction Procedure
1. Authenticate as researcher_a@example.test in Workspace A and capture the bearer token.
2. Issue a GET request to https://api.example.com/v2/workspaces/<WORKSPACE_B_ID>/exports using Workspace A's bearer token.
3. Compare the HTTP status code and JSON body against the expected 403 Forbidden response.
4. Observe that the API returns HTTP 200 OK containing Workspace B's export job ID, creator metadata, and signed download URI.

## Proof of Concept & Evidence

#### Minimal Verification Request (Redacted)
```http
GET /v2/workspaces/<WORKSPACE_B_ID>/exports HTTP/2
Host: api.example.com
Authorization: Bearer <REDACTED_TENANT_A_TOKEN>
Accept: application/json
```

#### Observed Server Response (Redacted Canary)
```json
HTTP/2 200 OK
Content-Type: application/json

{
  "workspace_id": "<WORKSPACE_B_ID>",
  "exports": [
    {
      "id": "exp_canary_001",
      "status": "ready",
      "download_url": "https://storage.example.com/exports/<REDACTED_SIGNED_URL>"
    }
  ]
}
```


## Recommended Remediation

### Immediate Fix
Enforce tenant membership authorization in the route middleware and scope every repository query to the authenticated principal's authorized organization set.

```diff
--- a/src/routes/exports.ts
+++ b/src/routes/exports.ts
@@ -12,4 +12,6 @@
-app.get('/v2/workspaces/:workspaceId/exports', requireAuth, async (req, res) => {
-  const records = await exportsRepo.listByWorkspace(req.params.workspaceId);
+app.get('/v2/workspaces/:workspaceId/exports', requireAuth, requireWorkspaceMember('exports:read'), async (req, res) => {
+  const records = await exportsRepo.listByWorkspaceForOrg(req.params.workspaceId, req.auth.orgId);
   return res.json({ exports: records });
 });
```

### Defense-in-Depth & Regression Testing
1. Enforce tenant scoping at the data-access layer (Row-Level Security or mandatory orgId parameter) so missing middleware cannot fail open.
2. Add an automated cross-tenant negative integration test asserting HTTP 403/404 for every /v2/workspaces/:id/* route.
3. Audit sibling export and download endpoints for the same authorization gap.

## Disclosure Timeline & Safe-Harbor Attestation

| Timestamp (UTC) | Event |
| :--- | :--- |
| `2026-12-14 09:00 UTC` | Vulnerability discovered during scoped API authorization review. |
| `2026-12-14 09:30 UTC` | Verified deterministically between two researcher-owned test tenants only. |
| `2026-12-14 10:00 UTC` | Canary artifacts deleted and report submitted privately via program portal. |

- [x] Tested strictly within authorized in-scope assets.
- [x] Minimal non-destructive PoC executed only.
- [x] Zero third-party PII or production secrets stored or exfiltrated.
- [x] Test accounts/canary data removed and tokens redacted.
