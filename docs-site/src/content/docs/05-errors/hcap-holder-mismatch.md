---
title: HCAP_HOLDER_MISMATCH
description: Root cause and remediation for Layer 4 Holder-of-Key HCapTokenV3 identity mismatches.
---

**Layer:** Layer 4 — Cryptographic Capabilities  
**Severity:** High (Suspected stolen-token replay)  
**State Mutation:** **Zero**

## Meaning

`HCAP_HOLDER_MISMATCH` occurs when the `audience_hgei` embedded inside the presented `HCapTokenV3` leaf capability does **not** match the cryptographic `HgeiV3` identity of the active X-Wing session.

## Common Causes

1. **Cross-Host Stolen Token Replay:** An attacker copied a serialized `HCapTokenV3` from a victim's browser or network capture and attempted to replay it from an attacker-controlled session.
2. **Delegation Target Mistake:** When attenuating an offline child token in WASM, the parent mistakenly bound `audience_hgei` to the parent's own identity instead of the delegate's `HgeiV3`.

## Operator Remediation

- **If triggered from an unexpected IP / session:** Active stolen-token replay was blocked deterministically (`74.31 µs/op`). Optionally revoke the exposed `token_id` via the `512-byte` CCBF so the token cannot be abused even on the original device.
- **If triggered during local delegation development:** Verify the child capability is attenuated against the target client's exact `HgeiV3`.
