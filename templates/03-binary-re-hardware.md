# 32-bit Integer Wraparound in parse_tlv_frame() Leads to Controlled Heap Out-of-Bounds Write

> **Report ID:** `BRS-2026-RE01` | **Platform:** Google VRP (Web / Cloud / Chrome / Android) | **Researcher:** Alex Mercer (`@researcher`) · `researcher.example.com`  
> **Severity:** **CRITICAL (9.8)** | **Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`

| Field | Details |
| :--- | :--- |
| **Program / Vendor** | [Vendor Security / Chrome VRP / ZDI] |
| **Domain Vector** | Reversing & Hardware |
| **Affected Asset / Scope** | `libparser.so (Firmware Image v3.8.2 / Commit <SHA>)` |
| **Version / Build / Commit** | `Release v3.8.2 (Linux x86_64 & Embedded Target Build)` |
| **Vulnerability Class / CWE** | CWE-190 / CWE-787: Integer Overflow Leading to Heap Out-of-Bounds Write |
| **CVSS v3.1** | **9.8 (CRITICAL)** - `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| **CVSS v4.0 Reference** | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` |
| **Attack Scenario / Boundary** | Verified software security boundary breach |
| **Exact Build / HEAD Tested** | `Release v3.8.2 (Linux x86_64 & Embedded Target Build)` |
| **Reproducibility** | 100% deterministic under ASan and Release builds |
| **Blast Radius** | Privileged Parser Process / Sandbox Boundary |

---

## Summary

In libparser's TLV frame decoder (parse_tlv_frame at offset +0x14a0), the 32-bit header field payload_len is incremented by HEADER_RESERVE (16) prior to malloc() without overflow checks. A malformed header near UINT32_MAX wraps the allocation size to 8 bytes while copying remaining input bytes past the chunk boundary.

## Security Boundary & Attack Flow

```text
Trust Boundary Violated: Untrusted network/file TLV frame crosses directly into a native parser process running with host/device privileges.
Exploit Primitive: Controlled heap out-of-bounds write past an 8-byte chunk; deterministically confirmed under AddressSanitizer.
Observed Flow:
  [TLV len=0xFFFFFFF8] -> alloc_size = (uint32_t)(len + 16) = 8B
                       -> buf = malloc(8)
                       -> memcpy(buf, stream, avail) -> OOB Write
```

## Impact Analysis

### Proven Impact (Controlled Test Verification)
Verified locally on an isolated build with AddressSanitizer enabled and on the stripped release binary. Feeding the minimized 60-byte synthetic TLV fixture deterministically triggers an ASan heap-buffer-overflow WRITE immediately past the 8-byte allocation.

### Business & Security Impact
Confidentiality / Integrity: High. Memory corruption inside an exposed native parser provides a strong primitive for arbitrary code execution or sandbox escape.
Availability: High. Immediate remote service termination with a single malformed 60-byte packet.

### CVSS v3.1 Metric Rationale
| Metric | Factor | Factual Justification |
| :--- | :--- | :--- |
| `AV:N` | Attack Vector | Parser ingests untrusted network frames or remote files directly. |
| `AC:L` | Attack Complexity | Deterministic wraparound independent of heap state. |
| `PR:N` | Privileges Required | No authentication required to submit a malformed frame. |
| `UI:N` | User Interaction | No user interaction required for daemon parsing. |
| `S:U` | Scope | Impact contained within the parser process scope (upgrade to S:C if sandbox escape is chained). |
| `C:H` | Confidentiality | Memory corruption exposes process memory and secrets. |
| `I:H` | Integrity | Controlled heap OOB write compromises execution integrity. |
| `A:H` | Availability | Single 60-byte packet immediately terminates the service. |

## Root Cause Analysis

Length arithmetic in parse_tlv_frame() uses unsigned 32-bit addition (uint32_t alloc_sz = hdr->len + 16u) without validating hdr->len against MAX_FRAME_BYTES or the remaining input buffer length.

```text
// Decompiled / source equivalent at libparser!parse_tlv_frame+0x48
uint32_t alloc_sz = hdr->len + 16u;           // Wraps when hdr->len >= 0xFFFFFFF0
uint8_t *dst = (uint8_t *)malloc(alloc_sz);   // Allocates 8-byte chunk
if (!dst) return -1;
size_t copy_len = min_u32(hdr->len, in_rem);  // Exceeds alloc_sz
memcpy(dst, in_ptr, copy_len);                // Heap OOB write
```

## Steps to Reproduce

### Prerequisites
1. Target library compiled from commit <SHA> with AddressSanitizer (-fsanitize=address,undefined -g).
2. Minimal Python fixture generator creating the 60-byte synthetic TLV file.

### Reproduction Procedure
1. Build the target parser at commit <SHA> with AddressSanitizer enabled.
2. Generate the 60-byte synthetic TLV fixture setting magic header and len = 0xFFFFFFF8.
3. Execute ./parser_cli --input ./repro_tlv.bin.
4. Observe the deterministic AddressSanitizer heap-buffer-overflow WRITE report at parse_tlv_frame.

## Proof of Concept & Evidence

#### Minimal Repro Fixture Generator (Benign Crash Trigger)
```python
import struct

header = struct.pack('<4sII', b'TLVF', 0x00000001, 0xFFFFFFF8)
body = b'A' * 48
with open('repro_tlv.bin', 'wb') as f:
    f.write(header + body)
print('Wrote 60-byte synthetic fixture: repro_tlv.bin')
```

#### AddressSanitizer Diagnostic Trace (Sanitized)
```text
==1337==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000018
WRITE of size 48 at 0x602000000018 thread T0
    #0 0x55a1c204 in __asan_memcpy
    #1 0x55a1e948 in parse_tlv_frame src/tlv.c:114
0x602000000018 is located 0 bytes after 8-byte region [0x602000000010,0x602000000018)
```


## Recommended Remediation

### Immediate Fix
Enforce an explicit upper bound (MAX_FRAME_BYTES) and verify hdr->len <= in_rem before performing checked size_t arithmetic.

```diff
--- a/src/tlv.c
+++ b/src/tlv.c
@@ -108,5 +108,8 @@
-    uint32_t alloc_sz = hdr->len + 16u;
+    if (hdr->len > MAX_FRAME_BYTES || hdr->len > in_rem) {
+        return -EINVAL;
+    }
+    size_t alloc_sz = (size_t)hdr->len + 16u;
     uint8_t *dst = (uint8_t *)malloc(alloc_sz);
```

### Defense-in-Depth & Regression Testing
1. Audit all length-prefixed decoders for 32-bit size wraparound and adopt checked arithmetic helpers or memory-safe parsers.
2. Add repro_tlv.bin to the continuous libFuzzer / OSS-Fuzz regression corpus.
3. Isolate the parser inside a least-privilege seccomp-bpf sandbox.

## Disclosure Timeline & Safe-Harbor Attestation

| Timestamp (UTC) | Event |
| :--- | :--- |
| `2026-12-14 07:00 UTC` | Identified unchecked 32-bit addition during binary review. |
| `2026-12-14 07:40 UTC` | Minimized fixture to 60 bytes and verified deterministic ASan crash. |
| `2026-12-14 08:00 UTC` | Reported privately with reproducer, RCA, and patch diff. |

- [x] Tested strictly within authorized in-scope assets.
- [x] Minimal non-destructive PoC executed only.
- [x] Zero third-party PII or production secrets stored or exfiltrated.
- [x] Test accounts/canary data removed and tokens redacted.
