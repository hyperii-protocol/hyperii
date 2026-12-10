---
title: 0x04 — Human Enclave Gate Violation
description: Root cause, TOCTOU defense analysis, and remediation for Layer 5 Human-in-the-Loop (HITL) enclave rejection code 0x04.
---

**Layer:** Layer 5 — Parameter-Committed Human Enclave (HITL)  
**Error Code:** `0x04`  
**Severity:** Critical (Missing approval, expired signature, or TOCTOU parameter swap)  
**State Mutation:** **Zero**

## Meaning

Error **`0x04`** is returned whenever an operation guarded by `human_enclave = REQUIRED` fails Ed25519 signature verification over the canonical BLAKE3 parameter commitment (`40.42 µs/op`).

## Common Causes

1. **TOCTOU Parameter Swap Attack:** A human legitimately signed an approval for `target_id = 1`, and an attacker or compromised agent altered the execution request to `target_id = 99`. Because `target_id` is committed inside the BLAKE3 digest, the signature fails immediately with `0x04`.
2. **Unapproved Destructive Execution:** An autonomous AI workflow attempted to invoke a destructive operation without attaching a signed human approval bundle.
3. **Expired Approval Window:** The `expires_at_ms` timestamp committed inside the approval signature elapsed before the server processed the request.

## Operator Remediation

- **Verify Audit Logs:** Inspect the structured security event recording the attempted `action_name`, `target_id`, and session `HgeiV3`.
- **Legitimate Client Fix:** Ensure both client and server construct the BLAKE3 commitment using the exact same canonical field order (`action_name`, `target_id`, `nonce`, `expires_at_ms`) and check system clock synchronization.
