# Missing Canonical Scalar-Field Range Check in Vault.withdraw() Enables Replay of Spent Zero-Knowledge Proofs

> **Report ID:** `BRS-2026-CR01` | **Date (UTC):** `YYYY-MM-DD` | **Platform:** Immunefi (Web3 / Smart Contracts / ZKP) | **Researcher:** Jane Doe (`@researcher`) · `researcher.example.com`  
> **Severity:** **CRITICAL (10.0)** | **Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:H/A:H`

| Field | Details |
| :--- | :--- |
| **Program / Vendor** | [Protocol / Cryptographic VRP / Immunefi] |
| **Domain Vector** | Cryptography / ZKP |
| **Affected Asset / Scope** | `Vault.sol / circuits/withdraw.circom (Commit <SHA>)` |
| **Version / Build / Commit** | `Mainnet Tag v2.1.0 / Circuit Hash <SHA256>` |
| **Vulnerability Class / CWE** | CWE-345 / CWE-347: Insufficient Verification of Cryptographic Proof (Field Aliasing) |
| **CVSS v3.1** | **10.0 (CRITICAL)** - `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:H/A:H` |
| **CVSS v4.0 (CVSS-B)** | **9.3 (CRITICAL)** - `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:H/SC:N/SI:H/SA:H` |
| **Immunefi Severity Tier** | **CRITICAL** |
| **Network Safety Attestation** | Verified strictly offline on local fork (zero live mainnet/testnet tx) |
| **Reproducibility** | 100% deterministic (Offline Foundry local fork test) |
| **Blast Radius** | Protocol Solvency / Proof Soundness Invariant |

---

## Summary

In Vault.sol, spent nullifiers are keyed by raw 256-bit uint256 inputs without verifying nullifier < SNARK_SCALAR_FIELD (r), while the pairing verifier reduces public inputs modulo r. Submitting (nullifier + r) passes Groth16 verification and bypasses the spent-nullifier registry on an offline local Foundry fork.

## Security Boundary & Attack Flow

```text
Trust Boundary Violated: Cryptographic soundness invariant (bijective mapping between secret commitment and unique spent nullifier).
Preconditions: Any publicly visible spent withdrawal proof on-chain; zero private witness required.
Observed Flow:
  [Spent (pi, n0)] -> Alias: n1 = n0 + r (BN254 scalar field)
                   -> Registry checks spent[n1] == false
                   -> Pairing reduces n1 mod r == n0 -> Accepted
```

## Impact Analysis

### Proven Impact (Controlled Test Verification)
Demonstrated strictly on an offline Anvil/Foundry local fork of block #<BLOCK_NUM> (zero mainnet/testnet transactions). Replaying a single legitimate test withdrawal proof with nullifier_alias = n0 + r passed verification and triggered a duplicate payout from the forked vault.

### Business & Security Impact
Quantifiable Risk Formula: Drainable Balance = 100% of escrowed Vault liquidity because any single spent proof can be aliased across multiples of scalar field r < 2^256.
Integrity: Complete breakdown of double-spend prevention.
Network Safety: Strictly offline local fork verification only.

### CVSS v3.1 Metric Rationale
| Metric | Factor | Factual Justification |
| :--- | :--- | :--- |
| `AV:N` | Attack Vector | Exploitable by any remote actor submitting a public transaction. |
| `AC:L` | Attack Complexity | Trivial modular addition on any historical public proof. |
| `PR:N` | Privileges Required | No protocol privileges or witness secrets required. |
| `UI:N` | User Interaction | No user interaction required. |
| `S:C` | Scope | Breaks protocol-wide accounting invariants impacting all liquidity providers. |
| `C:N` | Confidentiality | No confidential data disclosure claimed. |
| `I:H` | Integrity | Allows forged proof replay and unauthorized state transitions. |
| `A:H` | Availability | Enables complete depletion/insolvency of escrowed protocol funds. |

## Root Cause Analysis

BN254 scalar field order r = 21888242871839275222246405745257275088548364400416034343698204186575808495617 is strictly less than 2^256. The Vault indexes spentNullifiers[rawInput] before enforcing rawInput < r.

```
// contracts/Vault.sol (Illustrative vulnerable state check)
function withdraw(uint256[8] calldata proof, uint256 nullifier, address recipient) external {
    require(!spentNullifiers[nullifier], "Already spent"); // Missing: require(nullifier < R)
    require(verifier.verifyProof(proof, [root, nullifier]), "Invalid proof");
    spentNullifiers[nullifier] = true;
    _transfer(recipient, DENOMINATION);
}
```

## Steps to Reproduce

### Prerequisites
1. Foundry (forge / anvil) installed locally.
2. Offline local fork or local deployment of Vault.sol + Verifier.sol at commit <SHA>.

### Reproduction Procedure
1. Clone the target repository at commit <SHA> and initialize an offline Foundry test environment (zero live RPC broadcast).
2. Perform one legitimate test deposit and withdrawal in the local test harness, recording (proof, nullifier_0).
3. Compute nullifier_alias = nullifier_0 + SNARK_SCALAR_FIELD (asserting < type(uint256).max).
4. Invoke vault.withdraw(proof, nullifier_alias, testRecipient) on the local fork and observe duplicate payout acceptance.

## Proof of Concept & Evidence

### Offline Foundry Verification Test (Abstract)
```solidity
// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;
import "forge-std/Test.sol";

contract NullifierAliasReproTest is Test {
    uint256 constant R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    function test_NullifierFieldAliasing() public {
        uint256 aliased = validNullifier + R;
        assertLt(aliased, type(uint256).max);
        vault.withdraw(validProof, aliased, testRecipient);
        assertEq(testRecipient.balance, 2 * DENOMINATION);
    }
}
```

## Recommended Remediation

### Immediate Fix
Enforce strict canonical field-element range checks (input < SNARK_SCALAR_FIELD) on every public input inside both Verifier.sol and Vault.sol.

```diff
--- a/contracts/Vault.sol
+++ b/contracts/Vault.sol
@@ -41,2 +41,3 @@
 function withdraw(uint256[8] calldata proof, uint256 nullifier, address recipient) external {
+    require(nullifier < SNARK_SCALAR_FIELD, "Non-canonical field element");
     require(!spentNullifiers[nullifier], "Already spent");
```

### Defense-in-Depth & Regression Testing
1. Enforce canonical encoding checks inside the generated Groth16/PLONK verifier library for all public signals.
2. For hybrid classical/post-quantum protocols, enforce strict domain separation and canonical serialization across transcript boundaries.
3. Add Foundry fuzz/invariant tests asserting any public input >= field modulus reverts unconditionally.

## Disclosure Timeline & Safe-Harbor Attestation

| Timestamp (UTC) | Event |
| :--- | :--- |
| `YYYY-MM-DD 06:00 UTC` | Discovered missing scalar-field range check during verifier audit. |
| `YYYY-MM-DD 06:35 UTC` | Verified deterministically on offline local Foundry fork (zero live tx). |
| `YYYY-MM-DD 07:00 UTC` | Disclosed privately with Foundry PoC and canonical range-check patch. |

- [x] Tested strictly within authorized in-scope assets.
- [x] Minimal non-destructive PoC executed only.
- [x] Zero third-party PII or production secrets stored or exfiltrated.
- [x] Test accounts/canary data removed and tokens redacted.
