---
source_url: "https://hyperii.pages.dev/05-errors/0x04-human-enclave/"
markdown_url: "https://hyperii.pages.dev/raw/05-errors/0x04-human-enclave.md"
title: "0x04 — Human Enclave Gate Violation"
section: "Error Catalog"
version: "3.1.0"
description: "Root cause, TOCTOU defense analysis, and remediation for Layer 5 Human-in-the-Loop (HITL) enclave rejection code 0x04."
---

**Layer:** Layer 5 — Parameter-Committed Human Enclave (HITL)  
**Error Code:** `0x04`  
**Severity:** Critical (Missing approval, expired signature, or TOCTOU parameter swap)  
**State Mutation:** **Zero**

## 1. What Happened (Plain English)

A high-risk or destructive operation required an explicit human sign-off locked to the exact target item, and the approval was either missing, expired, or did not match the actual target being modified. HyperII aborted the action with zero database changes.

## 2. Exact Wire / Runtime Trigger

An HCS operation flagged `human_enclave = REQUIRED` failed Ed25519 signature verification (`40.42 µs/op`) over the canonical BLAKE3 commitment (`domain_separator || action_name || target_resource_id || nonce(16B) || expires_at_ms`). Common triggers:

- **TOCTOU Parameter Swap:** A human approved `target_id = 1`, and a compromised agent or proxy swapped the request to `target_id = 99`.
- **Missing Approval Bundle:** An automated workflow invoked a guarded mutation without attaching a human Ed25519 approval.
- **Expired Approval Window:** `expires_at_ms` elapsed before server verification.

## 3. How to Fix (Client & Server)

- **Client:** Compute the commitment digest with `computeHitlCommitDigest(...)` over the exact final `action_name`, `target_resource_id`, fresh `16 B` nonce, and short future `expires_at_ms`, then sign with the authorized human enclave key (`signHitlApproval(...)`).
- **Server / Operator:** Inspect the structured audit log (`session_hgei`, `action_name`, `target_id`). If unexpected parameter mutation is detected, revoke the calling AI agent's `HCapTokenV3` immediately via the `512 B` CCBF.

## 4. How to Verify the Fix

- Submit a freshly signed approval matching the exact target ID and confirm the mutation commits cleanly.
- Submit the same signature with a modified target ID and confirm Layer 5 deterministically returns `0x04` with zero rows modified.
