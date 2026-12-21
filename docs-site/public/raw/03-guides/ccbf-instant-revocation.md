---
source_url: "https://hyperii.pages.dev/03-guides/ccbf-instant-revocation/"
markdown_url: "https://hyperii.pages.dev/raw/03-guides/ccbf-instant-revocation.md"
title: "CCBF — 512-Byte Instant Revocation"
section: "Engineering Guides"
version: "3.1.0"
description: "Revoke compromised sessions and delegated capabilities globally in sub-millisecond time using HyperII's fixed 512-byte Cascading Bloom Filter (CCBF) over P0."
---

> **Plain-English Summary**
**Why normal logout isn't truly instant:** Stateless JWTs stay valid until they expire (often 15–60 minutes) unless every single API call queries a central Redis/SQL blacklist. HyperII solves this by broadcasting a tiny **512-byte `CCBF` revocation filter** over the highest-priority `P0` wire lane—cancelling compromised tokens across every server in under a millisecond with **zero database lookups per request**.

## 1. Plain-English Analogy & The Revocation Dilemma

### Everyday Analogy
Think of **512 bytes** as a single **index card** distributed instantly over an emergency intercom (`P0` lane) to every security guard at every door of a building:
- When an employee loses their badge or an AI sub-agent misbehaves, the security desk updates that tiny 512-byte index card and pushes it on the emergency channel—skipping ahead of all delivery trucks (`P3` bulk downloads).
- Every guard checks the card in their pocket in nanoseconds without ever calling the main office database.

### Why Traditional Revocation Struggles at Scale
- **Short JWT TTLs only:** Still leave a 5–15 minute window where an attacker can drain data after logout or compromise.
- **Database / Redis revocation checks on every request:** Turn stateless auth back into a centralized database bottleneck and add tail latency to every API call.

---

## 2. How the 512-Byte `CCBF` Works Under the Hood

```text
Security Desk / Admin Revokes Compromised Token ID
   │
   ├─ 1. Insert revoked capability ID into fixed 512-byte Cascading Bloom Filter (CCBF)
   ├─ 2. Broadcast 512B CCBF frame on CPCP P0 (Highest-Priority Control Lane)
   │     └─ Preempts all P1 RPC, P2 Interactive, and P3 50 MiB Bulk Streams!
   ▼
Every HyperII Gateway Node
   ├─ 3. Atomically swaps in-memory 512B filter (O(1) memory, 0 DB lookups)
   └─ 4. Next frame using revoked token (or child token) ──▶ Instant drop: HCAP_REVOKED_CCBF
```

### Key Engineering Properties
- **Fixed Size (`512 bytes` / `4,096 bits`):** Small enough to fit inside a single standard network packet (`MTU 1500 B`) with zero fragmentation.
- **Cascading False-Positive Elimination:** Standard single-layer Bloom filters can suffer false positives when crowded; HyperII's cascading verification structure eliminates false rejections on active valid sibling tokens while keeping constant memory bounds.
- **`P0` Lane Preemption:** Even while a gateway is streaming a 50 MiB archive export on `P3`, the 512-byte `CCBF` broadcast travels on `P0` and applies immediately.

---

## 3. Operational Lifecycle — Step by Step

### Step 1: Trigger Revocation on Logout or Compromise
When a user signs out, rotates keys, or an administrator terminates a runaway AI agent:
1. Extract the compromised `token_id` (16 bytes) or root delegation lineage ID.
2. Insert the ID into the authority's `CCBF` revocation epoch.
3. Increment the revocation epoch and publish the 512-byte `CCBF` delta on `P0`.

### Step 2: Constant-Time Enforcement at Layer 4
Before executing any authorized handler, Layer 4 checks the presented `HCapTokenV3` (and every parent link in a delegated chain) against the active 512-byte `CCBF`:
- **Not revoked + valid `HgeiV3` holder** → proceeds to Layer 5.
- **Revoked in `CCBF`** → drops immediately with [`HCAP_REVOKED_CCBF`](/05-errors/hcap-revoked-ccbf/) and increments telemetry counter `hcap_revoked_ccbf_total`.

### Step 3: Clean Client Recovery
When a legitimate client receives `HCAP_REVOKED_CCBF` (for example, after an admin force-logout across devices):
1. Discard the cached `HCapTokenV3` and clear local session state.
2. Redirect the user to re-authenticate and establish a fresh Layer 1 X-Wing session.
3. **Never** blindly retry a revoked token in a tight loop!

---

## 4. Common Pitfalls & Checklist

- **Pitfall 1 — Sending revocations on `P2`/`P3`:** Always route `CCBF` broadcasts on **`TrafficClass::Control` (`P0`)** so bulk traffic can never delay a kill switch.
- **Pitfall 2 — Revoking only the child token when the parent was compromised:** Always revoke the **parent token ID**—HyperII verifies the entire delegation chain so revoking a parent invalidates all offline-delegated children simultaneously.
- **Verification Check:** Trigger a revocation while a valid session is active, send 1 more request with the revoked token, and verify immediate rejection with [`HCAP_REVOKED_CCBF`](/05-errors/hcap-revoked-ccbf/).

## Related Documentation
- Error reference: [`HCAP_REVOKED_CCBF`](/05-errors/hcap-revoked-ccbf/)
- Next layer: [AI Taint (0x05) & Human Enclave (0x04)](/03-guides/ai-taint-and-human-enclave/)
