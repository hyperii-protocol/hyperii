---
title: Five-Layer Defense Model
description: How HyperII v3.0 enforces end-to-end cryptographic secrecy, idempotency, zero-copy scheduling, capability authorization, and AI safety in five deterministic layers.
---

:::note[Plain-English Summary]
Think of HyperII as a five-checkpoint security corridor. Every incoming request must clear all five checkpoints in strict order — if any check fails, the message is dropped immediately before touching your business logic or database.
:::

HyperII v3.0 processes every incoming application frame through a strict, non-bypassable **five-layer verification pipeline**. A frame that fails any lower layer is dropped immediately in constant time before reaching application logic or database pools.

<pre class="h2-flow-box" aria-label="Five-Layer Verification Pipeline Flow">
Client (@hyperii/client WASM / Rust)
  │
  ▼  [Layer 1] X-Wing (ML-KEM-768 + X25519) + ChaCha20-Poly1305 AEAD ──► fail: AEAD_TAG_FAIL
  │
  ▼  [Layer 2] 64-Packet Anti-Replay + BLAKE3 FLIP Lease Fence      ──► fail: REPLAY_DROPPED / FLIP_DEDUPLICATED
  │
  ▼  [Layer 3] HES-Aligned v3 Zero-Copy (1.55 ns) + 4-Tier CPCP     ──► P0 Control preempts P3 Bulk
  │
  ▼  [Layer 4] HgeiV3 PoP + HCapTokenV3 Chain + 512 B CCBF Check    ──► fail: HCAP_HOLDER_MISMATCH / HCAP_REVOKED_CCBF
  │
  ▼  [Layer 5] Contract Tainted&lt;T&gt; Barrier + Ed25519 Human Enclave  ──► fail: 0x05 / 0x04
  │
  ▼  Application Handler &amp; PostgreSQL / Storage Commit
</pre>

| Layer | Subsystem | Primary Mechanisms | Failure Signal |
| :--- | :--- | :--- | :--- |
| **Layer 1** | Post-Quantum Wire Armor | X-Wing (`ML-KEM-768 + X25519`) KEM + `ChaCha20-Poly1305` AEAD (`32 B` overhead) | `AEAD_TAG_FAIL` |
| **Layer 2** | Anti-Replay & Idempotency | 64-packet sliding window + BLAKE3 **FLIP** Fenced Lease Idempotency | `REPLAY_DROPPED` / `FLIP_DEDUPLICATED` |
| **Layer 3** | Zero-Copy Wire & Priority | **HES-Aligned v3** (`1.55 ns/op`) + **4-Tier CPCP** priority queues | Backpressure / Shedding |
| **Layer 4** | Cryptographic Capabilities | **HgeiV3** holder-of-key **HCapTokenV3** + offline WASM attenuation + `512 B` **CCBF** | `HCAP_HOLDER_MISMATCH` / `HCAP_REVOKED_CCBF` |
| **Layer 5** | AI Provenance & Enclave | Contract `Tainted<T>` barrier + parameter-committed Ed25519 **HITL** approval | `0x05` / `0x04` |

## Layer 1 — Post-Quantum Wire Armor

Every client-to-server tunnel executes a hybrid **X-Wing** key exchange (`ML-KEM-768` lattice KEM combined with `X25519` elliptic-curve Diffie-Hellman) bound to Proof-of-Possession signatures. All subsequent application frames are encrypted with **ChaCha20-Poly1305 AEAD**.

- Even if TLS is terminated by a corporate proxy or MITM attacker (e.g., Burp Suite), the payload inside the tunnel remains completely opaque.
- Flipping even a **single bit** anywhere in the header or ciphertext deterministically triggers `AEAD_TAG_FAIL` without mutating session state.

## Layer 2 — Anti-Replay & FLIP Fenced Idempotency

Layer 2 protects state transitions against both malicious frame replays and accidental retry storms:

- **64-Packet Anti-Replay Window:** Monotonic packet sequence numbers reject duplicate or out-of-window wire frames with `REPLAY_DROPPED`.
- **FLIP (Fenced Lease-Idempotency Protocol):** Application mutations bind a BLAKE3 content digest and lease fence. Concurrent `5×` retry bursts coalesce into **exactly one** database commit (`FLIP_DEDUPLICATED` for the remaining 4 attempts).

## Layer 3 — Zero-Copy Framing & 4-Tier CPCP

Layer 3 eliminates serialization bottlenecks and head-of-line blocking:

- **HES-Aligned v3:** Fixed-alignment binary framing avoids intermediate DOM/JSON allocation (`1.55 ns/op`).
- **4-Tier CPCP (`P0`..`P3`):** Control and security revocation frames (`P0`) preempt interactive mutations (`P1`), standard reads (`P2`), and bulk streaming exports (`P3`), keeping interactive clicks instantaneous during a `50 MiB` background export (`2.254 MiB` steady-state RAM).

## Layer 4 — Holder-of-Key Capabilities & Instant CCBF Revocation

HyperII replaces ambient bearer tokens with **Holder-of-Key capabilities (`HCapTokenV3`)**:

- Each token is cryptographically bound to the holder's session identity (`HgeiV3`). Replaying a stolen token from another host fails immediately with `HCAP_HOLDER_MISMATCH`.
- Clients can **attenuate** capabilities offline inside WebAssembly (narrowing opcodes, cost budgets, or expiry without contacting the server).
- Revocations propagate in a compact **512-byte Cascading Bloom Filter (CCBF)** checked in `74.31 µs/op` (`HCAP_REVOKED_CCBF`).

## Layer 5 — AI Taint Barrier & Parameter-Committed Human Enclave

For AI-assisted and autonomous workflows, HyperII enforces security inside the wire contract:

- **Wire Taint Provenance (`0x05`):** Untrusted external inputs are typed `Tainted<T>`. Passing tainted text directly into a privileged sink without an authorized sanitizer fails deterministically with `0x05` — regardless of whether the text contains attack keywords.
- **Human-in-the-Loop Enclave (`0x04`):** Destructive actions require an Ed25519 signature over a BLAKE3 commitment binding the exact operation, target resource ID, nonce, and expiry (`40.42 µs/op`). Swapping target IDs (TOCTOU) fails immediately with `0x04`.
