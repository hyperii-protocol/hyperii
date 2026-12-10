---
title: HCAP_REVOKED_CCBF
description: Root cause and operational response for Layer 4 512-byte Cascading Bloom Filter revocation rejections.
---

**Layer:** Layer 4 — CCBF Instant Revocation  
**Severity:** High (Attempted use of revoked capability or delegated descendant)  
**State Mutation:** **Zero**

## Meaning

`HCAP_REVOKED_CCBF` indicates that either the presented leaf `HCapTokenV3` or one of its ancestor capabilities in the delegation chain has been revoked inside the active **`512-byte` Cascading Bloom Filter (CCBF)**.

## Common Causes

1. **Post-Revocation Use:** An administrator revoked a compromised user session or delegated sub-token, and the client attempted another request with that revoked credential.
2. **Ancestor Chain Invalidation:** A root capability was revoked, immediately cascading revocation to all offline-attenuated child capabilities derived from it.

## Operator Remediation

- **Expected Defense:** No server action required — revocation took effect globally in sub-millisecond time (`74.31 µs/op`).
- **Client Recovery:** Prompt the user to re-authenticate and establish a fresh X-Wing session with a newly minted root `HCapTokenV3`.
