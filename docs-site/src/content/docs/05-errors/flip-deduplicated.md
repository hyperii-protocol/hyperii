---
title: FLIP_DEDUPLICATED
description: Operational meaning of Layer 2 Fenced Lease-Idempotency Protocol coalescing events.
---

**Layer:** Layer 2 — FLIP Fenced Lease-Idempotency  
**Severity:** Informational (Successful duplicate protection)  
**State Mutation:** **Exactly One** (duplicate retries coalesced cleanly)

## Meaning

`FLIP_DEDUPLICATED` signals that a client submitted a valid, newly encrypted mutation frame whose **FLIP lease nonce and BLAKE3 content digest** matched an already active or recently completed mutation.

## Why This Is Healthy Behavior

During double-clicks, mobile radio reconnects, or `5×` concurrent retry storms, **FLIP** executes the database write **once** (`FlipDecision::ExecuteFirstTime`) and coalesces all duplicate arrivals (`FlipDecision::CoalesceInFlightLease`) without creating duplicate PostgreSQL rows.

## When to Investigate

- **Normal:** Occasional bursts during mobile connectivity drops or load-test retry verification.
- **Investigate if:** A client reuses the same FLIP nonce with a **different** payload digest — HyperII rejects that as a lease conflict, indicating a client bug generating non-unique nonces across distinct mutations.
