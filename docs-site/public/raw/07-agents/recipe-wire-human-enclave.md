---
source_url: "https://hyperii.pages.dev/07-agents/recipe-wire-human-enclave/"
markdown_url: "https://hyperii.pages.dev/raw/07-agents/recipe-wire-human-enclave.md"
title: "Recipe: Wire a Human Enclave Gate (0x04)"
section: "AI Agent Recipes"
version: "3.0.0"
description: "Step-by-step recipe for binding a destructive or AI-triggered operation to a parameter-committed Ed25519 Human-in-the-Loop enclave approval."
---

Use this recipe whenever an operation performs a destructive, financial, or AI-proposed state mutation that must be immune to indirect prompt injection and TOCTOU parameter swaps.

## Step 1 — Mark Untrusted Inputs `Tainted<T>` (`0x05`)

Wrap any external prompt, comment, webhook, or user note in `Tainted<T>`. Require an explicit registered sanitizer (`Tainted::into_trusted_sink(Some(sanitizer))`) before passing text to downstream logic so unsanitized calls fail closed with **`0x05`**.

## Step 2 — Sign Parameter Commitment in Browser (`@hyperii/client`)

Compute the deterministic BLAKE3 commitment over the **exact execution parameters** — never a vague text summary:

```ts
const digest = computeHitlCommitDigest(
  'DELETE_RECORD',
  recordId,
  randomNonce16Bytes,
  BigInt(Date.now() + 60_000),
);
const signature = signHitlApproval(approverPrivateKey32, digest);
```

## Step 3 — Verify Commitment on Server Before Executing Side Effect

On the Rust server, recompute the BLAKE3 commitment directly from the **actual parsed execution parameters** (`action`, `recordId`, `nonce`, `expires_at_ms`) and verify the Ed25519 signature against the trusted approver public key (`40.42 µs/op`):

- Reject missing, expired, or invalid signatures immediately with **`0x04`** before opening any database transaction.
- Record used `nonce` values until `expires_at_ms` to prevent approval replay.

## Step 4 — Mandatory Adversarial Verification

1. **Benign Unsanitized Text Test:** Submit benign text with sanitizer policy `none` -> assert **`0x05`** and `0` rows modified.
2. **TOCTOU Swap Test:** Generate a valid approval for `recordId = "1"`, mutate the request to `recordId = "99"` -> assert **`0x04`** and `0` rows modified.
3. **Valid Approval Test:** Submit matching parameters with fresh nonce and valid Ed25519 signature -> assert success.
