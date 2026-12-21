# HyperII v3.0 — Architecture & Architectural Decision Guide

## 1. The 1+1+3 Architecture Model

HyperII v3.0 consolidates fragmented transport, authentication, idempotency, framing, and AI-safety middleware into one coherent binary protocol stack:

- **1 Identity Layer (`HgeiV3`):** Self-certifying 256-bit cryptographic identity derived deterministically from inception material (`HgeiV3::from_inception_bytes(...)`, encoded in Bech32m with prefix `hgei1...`). Eliminates brittle Certificate Authority chains for service-to-service and client identity.
- **1 Unified Wire Transport (`HNX v3` + `HES-Aligned v3`):** Fixed `16 B` short header + `16 B` Poly1305 AEAD tag (`32 B` total overhead) over hybrid post-quantum `X-Wing` (`ML-KEM-768 + X25519`) session keys, carrying zero-copy 64-byte aligned `HES` payloads and 4-tier `CPCP` priority scheduling (`P0`..`P3`).
- **3 Built-In Safety Planes:**
  1. **Idempotency & Replay Plane (`L2`):** 64-packet sliding anti-replay window + `BLAKE3` content-locked **FLIP** (Fenced Lease-Idempotency Protocol) coalescing concurrent retries.
  2. **Capability Authorization Plane (`L4`):** Holder-of-key `HCapTokenV3` tokens bound to the active session's `HgeiV3`, offline monotonic WASM attenuation, and `512 B` zero-false-positive Cascading Bloom Filter (`CCBF`) kill switches.
  3. **AI Provenance & Human Enclave Plane (`L5`):** Type-level and wire-level `Tainted<T>` quarantine (`0x05`) paired with parameter-committed Ed25519 Human-in-the-Loop (`HITL`) approval gates (`0x04`).

---

## 2. Decision Rubric: Native HyperII vs. Hybrid vs. Plain REST

| Criterion | Native HyperII | Hybrid (REST Public + HyperII Core) | Plain REST + CDN |
| :--- | :--- | :--- | :--- |
| **Use Case** | Financial ledgers, defense/gov APIs, zero-trust control planes, multi-agent AI orchestrators | SaaS dashboards, marketplaces, or existing Spring Boot / Express backends adding high-trust writes or AI tools | Marketing sites, documentation blogs, static catalogs, public read-only feeds |
| **Read Traffic** | `CPCP P2` / `P1` over HyperII | CDN-cached HTTP/JSON (`Cache-Control`, ETag) | CDN-cached HTTP/JSON |
| **State Mutations** | `FLIP_FENCED` over `P1` | Routed through HyperII backend / sidecar with `FLIP` | Standard REST |
| **Token Theft Risk** | Eliminated by `HgeiV3` holder-of-key PoP + `512 B` `CCBF` | Eliminated on protected endpoints via HyperII adapter | Mitigated externally (short-lived OAuth/JWT) |
| **AI Tool Calls** | Enforced on wire (`0x05` taint + `0x04` HITL) | Isolated to HyperII AI gateway (`hyperii-bridge` / `hyperii-hcs`) | Not applicable |

---

## 3. End-to-End Wire Lifecycle (Packet-by-Packet)

1. **Identity Derivation:** Both client and server derive `HgeiV3` identities (`hgei1...`) and Ed25519 `TransportKeyCert` / `HcapCapabilityToken` keys.
2. **Post-Quantum Handshake (`L1`):**
   - Server exposes its `1,216 B` `X-Wing` encapsulation public key (`handshakePublicKey()`).
   - Client calls `initiateHandshake(serverPk)` → produces `1,120 B` `X-Wing` ciphertext (`1,088 B` ML-KEM-768 + `32 B` X25519 EPK) and derives directional `c2s`/`s2c` AEAD traffic keys.
   - Client signs the handshake transcript Proof-of-Possession (`signHandshakePop(serverPk, ciphertext)`), binding the `X-Wing` session cryptographically to the client's `HgeiV3`.
   - Server calls `completeHandshake(ciphertext)` and verifies PoP before accepting frames.
3. **Frame Sealing (`L1`–`L3`):**
   - Caller supplies `trafficClass` (`P0`..`P3`), `opId`, `payload`, and (for mutations) non-zero `flipKey` + monotonic `fencingToken`.
   - Frame is aligned in `HES-Aligned v3` layout, sealed with `ChaCha20-Poly1305` (`16 B` header AAD + `16 B` tag), and dispatched onto the corresponding `CPCP` lane.
4. **Inbound Verification Order (Strict Fail-Closed Sequence):**
   1. `L1` AEAD tag check (`open_short_packet` / `openFrame`) → rejects tampered bytes with `AEAD_TAG_FAIL`.
   2. `L2` 64-packet anti-replay bitmask check → rejects duplicates/stale packets with `REPLAY_DROPPED`.
   3. `L3` `HesArenaVerifier` single-pass bounds & alignment check → rejects malformed frames with `HES_ALIGN_ERR`.
   4. `L4` `HCapTokenV3::verify_authenticated_invocation` (Ed25519 signature → `audience_hgei` holder match → `target_service_hgei` → expiry → `allowed_ops` → `max_cost_budget` → `CascadingBloomFilter::is_revoked`) → rejects stolen/revoked tokens with `HCAP_HOLDER_MISMATCH` / `HCAP_REVOKED_CCBF`.
   5. `L2` `FlipGatekeeper::check_and_fence` (on mutations) → coalesces retries (`FLIP_DEDUPLICATED`) or rejects mutated parameters / zombie leases.
   6. `L5` `Tainted<T>` sanitizer check (`0x05`) and `verify_ai_human_hitl_gate` (`0x04`) → executes business handler only after all 5 layers pass.

---

## 4. Common Architectural Pitfalls

- **Pitfall: Putting bulk exports on `P0Control`.** Always reserve `TrafficClass::P0Control` for handshakes, health probes, and `CCBF` kill-switch broadcasts so `P3Bulk` traffic can never starve security control frames.
- **Pitfall: Treating HyperII as an all-or-nothing rewrite.** In existing web/enterprise estates, start with a **Hybrid** topology: keep public reads on existing HTTP/CDN and move payment mutations, session revocations, and AI tool calls behind a HyperII endpoint first (see `references/06-hybrid-migration-and-legacy-bridges.md`).
