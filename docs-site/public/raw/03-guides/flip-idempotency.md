---
source_url: "https://hyperii.pages.dev/03-guides/flip-idempotency/"
markdown_url: "https://hyperii.pages.dev/raw/03-guides/flip-idempotency.md"
title: "FLIP — Fenced Lease-Idempotency Protocol"
section: "Engineering Guides"
version: "3.1.0"
description: "Eliminate duplicate database writes and retry storms using HyperII's BLAKE3 content-bound Layer 2 Fenced Lease-Idempotency Protocol (FLIP)."
---

> **Plain-English Summary**
**What FLIP solves:** When a user clicks "Pay" or "Publish" on a flaky mobile connection and their browser retries 5 times, traditional APIs often create 5 duplicate rows or double-charge the card. **FLIP** guarantees every logical action executes **exactly once**—automatically at Layer 2—while returning the exact same receipt to every retry.

## 1. Plain-English Analogy & Real-World Problem

### Everyday Analogy
Imagine a bank teller who stamps every deposit slip with a **unique ticket number (`flipKey`)**, a **sequence number (`fencingToken`)**, and a **cryptographic fingerprint of the dollar amount (`BLAKE3` hash)**:
- If you accidentally hand the teller **5 copies of the same ticket**, they deposit your money **once** and hand back the exact same receipt for copies 2–5.
- If someone tries to reuse your ticket number with a **different dollar amount**, the fingerprint mismatches and the teller rejects it immediately.
- If an old, delayed mail truck shows up 10 minutes later with an **older sequence number** (a "zombie write"), the teller sees a newer sequence already completed and discards the stale request.

### Why Traditional REST Idempotency Fails
In typical REST APIs, engineers manually wire Redis `SETNX` locks inside individual controllers. That approach fails when:
- One developer forgets to add the Redis middleware on a newly created endpoint.
- A client reuses an idempotency key with a mutated payload body and silently gets a stale success response.
- Two servers split-brain and a slow worker commits a stale write after a newer leader already moved on.

---

## 2. How FLIP Works Under the Hood (Layer 2)

```text
Client Retry Storm (5× identical POST with flipKey = 0x1001, fencingToken = 1)
   │
   ├── Req #1 ──▶ FlipGatekeeper.check_and_fence() ──▶ ExecuteFirstTime       ──▶ Writes 1 DB row & caches receipt
   ├── Req #2 ──▶ FlipGatekeeper.check_and_fence() ──▶ CoalesceInFlightLease  ──▶ Waits for #1 (FLIP_DEDUPLICATED)
   ├── Req #3 ──▶ FlipGatekeeper.check_and_fence() ──▶ ReplayedCachedReceipt  ──▶ Returns cached receipt (0 DB writes)
   ├── Req #4 ──▶ Same flipKey + DIFFERENT body    ──▶ PayloadDigestMismatch  ──▶ Rejected (prevents silent corruption)
   └── Req #5 ──▶ Older fencingToken < high-water  ──▶ StaleFencingToken      ──▶ Zombie write rejected
```

### The Three Inputs Bound to Every Lease
1. **`flipKey` (`u128` / `bigint`):** Unique logical operation key generated once by the client per user intent (e.g., per form submission or checkout click). Use `0` for read-only queries (`GET`).
2. **`payloadHash` (`[u8; 32]` BLAKE3):** Cryptographic digest of the exact request payload. Prevents accidental or malicious reuse of a `flipKey` for a different payload.
3. **`fencingToken` (`u64` / `bigint`):** Monotonically increasing epoch/lease counter preventing delayed "zombie" retries from overwriting newer state.

### All Four `FlipDecision` Outcomes

| Outcome | Meaning | Server Action |
| :--- | :--- | :--- |
| **`ExecuteFirstTime`** | First valid arrival for this `flipKey` + `fencingToken` | Execute database/business mutation and record receipt |
| **`CoalesceInFlightLease`** | Duplicate retry arrived while Req #1 is still running | Do NOT re-execute; signal [`FLIP_DEDUPLICATED`](/05-errors/flip-deduplicated/) |
| **`ReplayedCachedReceipt`** | Retry arrived after Req #1 already finished | Return identical original receipt with zero DB writes |
| **Rejection (Stale / Mismatch)** | Stale `fencingToken` or altered BLAKE3 body digest | Reject immediately without mutating state |

---

## 3. Hands-On Code Walkthrough

### Server Side (Rust — `hyperii`)

```rust
use hyperii::prelude::*;

let mut gate = FlipGatekeeper::new();
let flip_key: u128 = 0x0000_0000_0000_1001;
let body_hash = blake3_hash(br#"{"action":"create_order","amount":4900}"#);

// 1. First request executes once
match gate.check_and_fence(flip_key, body_hash, 1) {
    FlipDecision::ExecuteFirstTime { fencing_token } => {
        // Safe to write to PostgreSQL with fencing_token = 1
        assert_eq!(fencing_token, 1);
    }
    other => panic!("unexpected decision: {other:?}"),
}

// 2. Duplicate retry is automatically coalesced (0 duplicate writes!)
let retry = gate.check_and_fence(flip_key, body_hash, 1);
assert_eq!(retry, FlipDecision::CoalesceInFlightLease { fencing_token: 1 });
```

### Client Side (Browser WASM / TypeScript — `@hyperii/client`)

```ts

// Generate ONE flipKey when the user clicks "Submit" (reuse it across retries)
const flipKey = BigInt(Date.now());

const sealedFrame = client.sealFrame({
  trafficClass: TrafficClass.Interactive, // P2 interactive lane
  flipKey,
  fencingToken: 1n,
  opId: 10n,
  payload: new TextEncoder().encode(JSON.stringify({ title: 'Quarterly Report' })),
});

// When opening the response frame on the receiving peer:
const status = client.lastReceivedFlipStatus();
if (status === FlipStatus.CoalescedInFlight || status === FlipStatus.ReplayedCached) {
  console.log('Retry safely deduplicated by Layer 2 FLIP');
}
```

---

## 4. Common Pitfalls & Best Practices

- **Pitfall 1 — Regenerating `flipKey` inside your retry loop:** Always generate `flipKey` **before** the retry loop starts, so every retry of the same user click carries the **exact same `flipKey`**.
- **Pitfall 2 — Using non-zero `flipKey` on read-only queries:** For pure reads (`GET_POSTS`, `HEALTH`), pass `flipKey: 0n` and `fencingToken: 0n` so reads bypass lease tracking cleanly.
- **Pitfall 3 — Reusing an old `flipKey` after the user edits the form:** Generate a fresh `flipKey` whenever the user intentionally submits a *new* or *edited* form so the BLAKE3 payload digest always matches.

## Related Documentation
- Error reference: [`FLIP_DEDUPLICATED`](/05-errors/flip-deduplicated/)
- Next security layer: [HCapTokenV3 & Offline Delegation](/03-guides/hcap-offline-delegation/)
