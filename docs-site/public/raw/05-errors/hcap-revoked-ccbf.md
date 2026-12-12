---
source_url: "https://hyperii.pages.dev/05-errors/hcap-revoked-ccbf/"
markdown_url: "https://hyperii.pages.dev/raw/05-errors/hcap-revoked-ccbf.md"
title: "HCAP_REVOKED_CCBF"
section: "Error Catalog"
version: "3.0.0"
description: "Root cause and operational response for Layer 4 512-byte Cascading Bloom Filter revocation rejections."
---

**Layer:** Layer 4 — CCBF Instant Revocation  
**Severity:** High (Attempted use of revoked capability or delegated descendant)  
**State Mutation:** **Zero**

## 1. What Happened (Plain English)

The client attempted to use an access pass that has been cancelled by an administrator or security monitor (or derived from a cancelled parent pass). HyperII blocked the request globally in under a millisecond.

## 2. Exact Wire / Runtime Trigger

Layer 4 verification (`74.31 µs/op`) matched either the leaf `HCapTokenV3` ID or an ancestor `token_id` in the delegation chain against the active **`512-byte` Cascading Bloom Filter (CCBF)** broadcast over CPCP Lane `P0`.

## 3. How to Fix (Client & Server)

- **Client:** Clear the revoked capability bundle from memory, prompt the user to re-authenticate, establish a fresh X-Wing session, and request a newly minted root `HCapTokenV3`.
- **Server / Operator:** Expected defense after a security kill-switch event — verify the `HCAP_REVOKED_CCBF` metric increments and confirm no downstream handlers were invoked.

## 4. How to Verify the Fix

- Confirm the old token (and any offline-attenuated child tokens minted from it) still fail with `HCAP_REVOKED_CCBF`.
- Confirm a freshly minted token on a new authenticated session succeeds cleanly.
