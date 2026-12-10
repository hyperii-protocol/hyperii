---
title: CCBF — 512-Byte Instant Revocation
description: Revoke compromised capabilities globally in under a millisecond using HyperII's fixed-size 512-byte Cascading Bloom Filter (CCBF).
---

Traditional stateless JWTs cannot be revoked immediately without adding a synchronous Redis or database lookup to every request. HyperII solves this with the **Cascading Bloom Filter (CCBF)** — a fixed **`512-byte` (`4,096-bit`)** probabilistic membership filter verified inline at Layer 4.

## Key Properties

- **Tiny Wire Footprint:** Exactly `512 bytes`, enabling immediate distribution over `P0` control frames across edge gateways and worker nodes without heavy CRL downloads.
- **Constant-Time Verification:** Layer 4 verification (full `HCapTokenV3` chain + `CCBF` check) executes in **`74.31 µs/op`**.
- **Chain-Wide Invalidations:** Revoking a root token ID invalidates both the parent capability and every offline-attenuated child token derived from it.
- **Deterministic Rejection:** Any request presenting a revoked capability immediately returns **`HCAP_REVOKED_CCBF`** before touching application handlers.

## Operational Revocation Flow

1. An administrator or automated anomaly detector triggers capability revocation for a compromised `token_id`.
2. The gateway inserts `token_id` into the active `512-byte` CCBF bitset and broadcasts the updated filter epoch on **CPCP Lane `P0` (Control)** so bulk traffic cannot delay revocation.
3. Subsequent requests bearing the revoked token — or any child token delegated from it — are rejected immediately with `HCAP_REVOKED_CCBF`.

See [Error Catalog: HCAP_REVOKED_CCBF](/05-errors/hcap-revoked-ccbf/) for triage steps and telemetry counters.
