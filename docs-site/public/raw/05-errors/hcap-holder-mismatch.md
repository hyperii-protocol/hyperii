---
source_url: "https://hyperii.pages.dev/05-errors/hcap-holder-mismatch/"
markdown_url: "https://hyperii.pages.dev/raw/05-errors/hcap-holder-mismatch.md"
title: "HCAP_HOLDER_MISMATCH"
section: "Error Catalog"
version: "3.0.0"
description: "Layer 4 capability-binding error explaining why HyperII blocks stolen HCapTokenV3 tokens when presented from an unauthorized HgeiV3 session."
---

**Layer:** Layer 4 — Cryptographic Capabilities  
**Severity:** High (Suspected stolen-token replay)  
**State Mutation:** **Zero**

## 1. What Happened (Plain English)

Someone presented an access pass (`HCapTokenV3`) that belongs to a **different device or session**. Unlike a standard JWT, HyperII refuses to accept a copied token from another host and blocks the request immediately.

## 2. Exact Wire / Runtime Trigger

During Layer 4 verification (`74.31 µs/op`), the `audience_hgei` embedded inside the leaf `HCapTokenV3` did not match the cryptographic `HgeiV3` identity authenticated during the active X-Wing session handshake. Common triggers:

- **Stolen Token Replay:** An attacker copied a serialized token from a victim browser and replayed it from an attacker session.
- **Delegation Binding Bug:** Offline WASM attenuation accidentally bound the child token to the parent's `HgeiV3` instead of the target worker's `HgeiV3`.

## 3. How to Fix (Client & Server)

- **Client:** When attenuating a delegated child capability offline in WASM, pass the exact recipient's `HgeiV3` as `audience_hgei`. Never share a session's root token across separate browser tabs or hosts with distinct session keys.
- **Server / Operator:** If observed from an unexpected source IP, treat the exposed `token_id` as compromised and immediately revoke it via the `512 B` [CCBF kill switch](/03-guides/ccbf-instant-revocation/).

## 4. How to Verify the Fix

- Re-issue or attenuate the capability targeting the active client's exact `HgeiV3` (`client.hgei`) and confirm the privileged operation succeeds.
- Replay the same token from a second `HyperIIClient` instance and confirm it deterministically rejects with `HCAP_HOLDER_MISMATCH`.
