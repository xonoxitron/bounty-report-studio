# Unvalidated Deep-Link Host Check in Exported WebView Activity Exposes Native JS Bridge to Arbitrary Origins

> **Report ID:** `BRS-2026-MOB1` | **Platform:** Apple Security Bounty | **Researcher:** Alex Mercer (`@researcher`) · `researcher.example.com`  
> **Severity:** **CRITICAL (9.3)** | **Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N`

| Field | Details |
| :--- | :--- |
| **Program / Vendor** | [Mobile App Program / Apple / Android VRP] |
| **Domain Vector** | Offensive Security |
| **Affected Asset / Scope** | `com.example.wallet (Deep Link Handler / Exported WebView Activity)` |
| **Version / Build / Commit** | `App v5.12.0 (Android 15 / iOS 18.x Build)` |
| **Vulnerability Class / CWE** | CWE-926 / CWE-749: Improper Export of Mobile Component Leading to Privileged Bridge Exposure |
| **CVSS v3.1** | **9.3 (CRITICAL)** - `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N` |
| **CVSS v4.0 Reference** | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N` |
| **OS / Build / Device** | `App v5.12.0 (Android 15 / iOS 18.x Build)` |
| **Interaction Class** | User Interaction Required |
| **Reproducibility** | 100% deterministic on stock unrooted test device |
| **Blast Radius** | Authenticated Mobile Session & Local Keystore Bridge |

---

## Summary

The exported DeepLinkWebViewActivity validates the incoming target_url query parameter using a suffix check (endsWith("example.com")) rather than exact hostname equality. An attacker-controlled domain matching that suffix loads inside the privileged WebView with the authenticated NativeAuthBridge JavaScript interface attached.

## Security Boundary & Attack Flow

```text
Trust Boundary Violated: Untrusted external browser/intent origin crosses into the authenticated native WebView bridge context.
Prerequisites: Stock unrooted device; victim taps a crafted deep link or webpage link.
Observed Flow:
  [External Link] -> app://open?target_url=https://evil-example.com
                  -> endsWith("example.com") check passes
                  -> WebView loads untrusted origin with NativeBridge
```

## Impact Analysis

### Proven Impact (Controlled Test Verification)
Verified on a researcher-owned test device logged into a test account. Launching the crafted intent loaded a benign local test HTML page which successfully read the non-sensitive test user profile object exposed by window.NativeAuthBridge.getAccountMetadata().

### Business & Security Impact
Confidentiality & Integrity: High. Untrusted origins gain access to authenticated native bridge methods intended exclusively for first-party pages, enabling session token theft or unauthorized account actions with a single tap.

### CVSS v3.1 Metric Rationale
| Metric | Factor | Factual Justification |
| :--- | :--- | :--- |
| `AV:N` | Attack Vector | Triggered remotely via a web link or malicious intent. |
| `AC:L` | Attack Complexity | Deterministic on stock unrooted devices under default configuration. |
| `PR:N` | Privileges Required | No attacker account or local privileges required. |
| `UI:R` | User Interaction | Victim clicks a crafted link in a browser or messaging app. |
| `S:C` | Scope | External web origin crosses into privileged native mobile app context. |
| `C:H` | Confidentiality | Exposes authenticated native bridge data/tokens. |
| `I:H` | Integrity | Allows invoking state-changing native bridge actions as the victim. |
| `A:N` | Availability | No availability impact claimed. |

## Root Cause Analysis

DeepLinkRouter.kt validates Uri.parse(url).host using host.endsWith("example.com") instead of exact match or leading-dot subdomain verification + HTTPS scheme enforcement.

```text
// Illustrative vulnerable URI host validation
val uri = Uri.parse(intent.getStringExtra("target_url"))
if (uri.host?.endsWith("example.com") == true) {
    webView.addJavascriptInterface(NativeAuthBridge(session), "NativeAuthBridge")
    webView.loadUrl(uri.toString())
}
```

## Steps to Reproduce

### Prerequisites
1. Stock Android 15 test device with com.example.wallet v5.12.0 installed and signed into a test account.
2. ADB available locally (or a benign test link page) to invoke the exported deep-link intent.

### Reproduction Procedure
1. Sign into com.example.wallet v5.12.0 on a clean test device using a test account.
2. Trigger the deep link via ADB or browser pointing target_url to a researcher-controlled test domain ending in example.com.
3. Observe that the URL allowlist check succeeds and renders the external test page inside DeepLinkWebViewActivity.
4. Confirm that the test page can invoke window.NativeAuthBridge and retrieve authenticated test account metadata.

## Proof of Concept & Evidence

#### Minimal ADB Intent Trigger (Benign Local Verification)
```bash
adb shell am start -a android.intent.action.VIEW \
  -d "exampleapp://open?target_url=https%3A%2F%2Fcanary-example.com%2Fbridge-check.html" \
  com.example.wallet/.ui.DeepLinkWebViewActivity
```


## Recommended Remediation

### Immediate Fix
Enforce strict HTTPS scheme and exact allowlisted hostname matching (host == "app.example.com" || host.endsWith(".example.com")) before attaching any JavaScript bridge.

```diff
--- a/app/src/main/java/com/example/DeepLinkRouter.kt
+++ b/app/src/main/java/com/example/DeepLinkRouter.kt
@@ -28,2 +28,3 @@
-if (uri.host?.endsWith("example.com") == true) {
+val host = uri.host?.lowercase()
+if (uri.scheme == "https" && (host == "example.com" || host?.endsWith(".example.com") == true)) {
```

### Defense-in-Depth & Regression Testing
1. Prefer Android WebViewCompat.addWebMessageListener with explicit allowedOriginRules instead of global addJavascriptInterface.
2. Add unit tests covering lookalike suffix hosts, HTTP downgrade, and userinfo (@) URI confusion edge cases.

## Disclosure Timeline & Safe-Harbor Attestation

| Timestamp (UTC) | Event |
| :--- | :--- |
| `2026-12-14 09:00 UTC` | Identified host suffix mismatch during static & dynamic mobile review. |
| `2026-12-14 09:25 UTC` | Verified on unrooted test device with synthetic test account. |
| `2026-12-14 09:50 UTC` | Submitted private report with ADB trigger and Kotlin host-check diff. |

- [x] Tested strictly within authorized in-scope assets.
- [x] Minimal non-destructive PoC executed only.
- [x] Zero third-party PII or production secrets stored or exfiltrated.
- [x] Test accounts/canary data removed and tokens redacted.
