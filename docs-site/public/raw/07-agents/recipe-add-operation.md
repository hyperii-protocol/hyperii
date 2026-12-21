---
source_url: "https://hyperii.pages.dev/07-agents/recipe-add-operation/"
markdown_url: "https://hyperii.pages.dev/raw/07-agents/recipe-add-operation.md"
title: "Recipe: Add a New Protocol Operation"
section: "AI Agent Recipes"
version: "3.1.0"
description: "Deterministic step-by-step recipe for developers and AI coding agents to define, implement, and test a new HyperII v3.0 operation safely."
---

Use this checklist when adding a new binary operation to a HyperII service.

## Step 1 — Declare the Operation in HCS v3

Add the operation to your `.hcs` contract with an explicit unique opcode, CPCP priority lane, capability scope, and idempotency policy:

```txt title="records.hcs"
operation archive_record {
  opcode = 22;
  lane = P1_INTERACTIVE;
  idempotency = FLIP_FENCED;
  capability = "records:archive";
  human_enclave = OPTIONAL;
}
```

Validate with `hyperii contract lint` and `hyperii contract compile`.

## Step 2 — Enforce Layer 2 & Layer 4 in Rust Handler

1. Verify the active session's `HCapTokenV3` permits `"records:archive"` and is not present in the `512-byte` CCBF (`74.31 µs/op`).
2. For state-mutating operations, pass `(nonce, blake3_payload_digest, now_ms, ttl_ms)` into `FlipGatekeeper::check_and_fence` so concurrent retries coalesce cleanly (`FLIP_DEDUPLICATED`).
3. Keep the module `#![forbid(unsafe_code)]` with zero panics or `.unwrap()` calls on untrusted wire input.

## Step 3 — Expose Typed Method in `@hyperii/client` Transport

Add a typed TypeScript method inside your single transport adapter calling `client.sealFrame(TrafficClass.Interactive, payload)` and returning the decoded response.

## Step 4 — Required Automated Tests

Before completing the change, add and verify:
- Happy-path execution test
- `HCAP_HOLDER_MISMATCH` and `HCAP_REVOKED_CCBF` rejection tests
- `5×` concurrent FLIP retry deduplication test (asserting exactly `1` committed side effect)
- `cargo clippy --workspace --all-targets --all-features -- -D warnings` + `cargo test --workspace --release`
