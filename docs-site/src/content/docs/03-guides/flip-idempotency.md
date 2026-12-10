---
title: FLIP — Fenced Lease-Idempotency Protocol
description: Eliminate duplicate database commits during unstable links and concurrent retry storms using BLAKE3 content-bound FLIP leases.
---

:::note[Plain-English Summary]
When a mobile user taps **Submit** five times on a shaky train connection, FLIP guarantees your database records the action **exactly once** — without hand-coding custom idempotency tables for every endpoint.
:::

**FLIP (Fenced Lease-Idempotency Protocol)** operates at **Layer 2** of the HyperII pipeline to guarantee **at-most-once state mutation** even under aggressive concurrent retry bursts (`5×` or higher).

<pre class="h2-flow-box" aria-label="FLIP Retry Storm Deduplication Flow">
5x Concurrent Client Retries (same FLIP nonce + BLAKE3 payload digest)
  ├── Retry #1 ──► FlipGatekeeper::check_and_fence() ──► ExecuteFirstTime      ──► 1 DB Commit
  ├── Retry #2 ──► FlipGatekeeper::check_and_fence() ──► CoalesceInFlightLease ──► FLIP_DEDUPLICATED (0 extra writes)
  ├── Retry #3 ──► FlipGatekeeper::check_and_fence() ──► CoalesceInFlightLease ──► FLIP_DEDUPLICATED (0 extra writes)
  ├── Retry #4 ──► FlipGatekeeper::check_and_fence() ──► CoalesceInFlightLease ──► FLIP_DEDUPLICATED (0 extra writes)
  └── Retry #5 ──► FlipGatekeeper::check_and_fence() ──► CoalesceInFlightLease ──► FLIP_DEDUPLICATED (0 extra writes)
</pre>

## How FLIP Differs from Ad-Hoc Idempotency Keys

| Property | Naive HTTP `Idempotency-Key` | **HyperII FLIP** |
| :--- | :--- | :--- |
| **Payload Integrity Binding** | Optional (often unverified) | Mandatory **BLAKE3** content digest |
| **Concurrent Race Protection** | Vulnerable without row locks | Deterministic in-flight lease fencing |
| **Scope Enforcement** | Global or user-supplied header | Bound to session `HgeiV3` + client nonce |
| **Observed `5×` Retry Storm Result** | Up to `5` duplicate rows if unlocked | Exactly **`1` committed row** (`4` coalesced) |

## Lifecycle of a Fenced Lease

1. **Digest Binding:** The client or server computes a 32-byte `BLAKE3` digest over the canonical mutation payload.
2. **Lease Evaluation (`FlipGatekeeper::check_and_fence`):**
   - **First Arrival:** Returns `FlipDecision::ExecuteFirstTime` and opens an active lease fenced by a monotonic token and TTL window.
   - **Concurrent Duplicate:** Returns `FlipDecision::CoalesceInFlightLease` (`FLIP_DEDUPLICATED`), preventing a second database transaction from ever starting.
   - **Completed Replay:** Returns the cached committed outcome deterministically without re-executing side effects.
   - **Payload Mismatch:** If an attacker reuses the same lease key with a *different* BLAKE3 payload digest, the mutation is rejected immediately.

## Rust Integration Snippet

```rust
use hyperii::hnx::flip::{FlipDecision, FlipGatekeeper};

let mut gatekeeper = FlipGatekeeper::new();
let digest = *blake3::hash(canonical_payload).as_bytes();

match gatekeeper.check_and_fence(nonce, &digest, now_ms, 60_000) {
    FlipDecision::ExecuteFirstTime { .. } => {
        // Execute database transaction once
    }
    FlipDecision::CoalesceInFlightLease { .. } => {
        // Return coalesced response (FLIP_DEDUPLICATED)
    }
    other => {
        // Handle cached completion or conflict
        let _ = other;
    }
}
```

See [Error Catalog: FLIP_DEDUPLICATED](/05-errors/flip-deduplicated/) for operational log interpretation.
