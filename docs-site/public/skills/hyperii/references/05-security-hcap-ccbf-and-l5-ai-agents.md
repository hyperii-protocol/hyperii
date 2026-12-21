# HyperII v3.0 — Security, Capabilities (`HCapTokenV3` / `CCBF`) & Layer 5 AI Agents

## 1. Layer 1 — Post-Quantum `X-Wing` + AEAD Sealing (`hyperii-crypto` / `hyperii-hnx`)

- **Key Encapsulation (`XWingKeyPair`):** Combines `ML-KEM-768` (`1,088 B` ciphertext) + `X25519` (`32 B` ephemeral PK) into a `1,216 B` public key and `1,120 B` ciphertext (`XWingCiphertext`).
  - Client encapsulates via `XWingKeyPair::encapsulate_to_ek_bytes(server_ek)` (or `client.initiateHandshake(serverPk)` in WASM).
  - Server decapsulates via `keypair.decapsulate(&ct)`.
- **AEAD Framing (`seal_short_packet` / `open_short_packet`):**
  - `16 B` `HnxShortHeaderV3` authenticated as AAD + `16 B` Poly1305 tag = **`32 B` total wire overhead**.
  - Any single-bit flip in header, ciphertext, or tag fails closed with `AEAD_TAG_FAIL`.
  - Use `chacha20_poly1305_seal/open` (default) or `aes_256_gcm_seal/open` where FIPS/AES-NI policy applies; wipe ephemeral secrets with `secure_zeroize`.

---

## 2. Layer 2 — Anti-Replay & BLAKE3 FLIP Idempotency (`hyperii-hnx`)

- **64-Packet Sliding Window (`HnxPathState`):** Tracks monotonic packet numbers in O(1) bitmask time inside `open_short_packet`; duplicate or aged packets return `REPLAY_DROPPED`.
- **FLIP Gatekeeper (`FlipGatekeeper::check_and_fence`):**
  - Inputs: `idempotency_key: u128`, `params_digest: [u8; 32]` (from `blake3_hash`), `fencing_token: u64`.
  - **5 Outcomes (`FlipDecision`):**
    1. `ExecuteFirstTime { fencing_token }` → proceed with single DB commit.
    2. `CoalesceInFlightLease { fencing_token }` → duplicate concurrent retry coalesced (`FLIP_DEDUPLICATED`).
    3. `ReplayCachedResult([u8; 32])` → already committed; return cached receipt (`FLIP_DEDUPLICATED`).
    4. `RejectParameterMismatch` → same `flip_key` reused with different payload digest → reject (`0x07`/`0x08`).
    5. `RejectStaleZombieFence { offered, required_min }` → stale client epoch attempted write → reject (`0x08`).

---

## 3. Layer 4 — Holder-of-Key `HCapTokenV3`, Offline Attenuation & 512B `CCBF`

### Issuing & Verifying Tokens (Rust)
```rust
use hyperii::crypto::{CascadingBloomFilter, HCapTokenV3, HgeiV3};

// Server verifies untrusted capability token BEFORE running handler:
token.verify_authenticated_invocation(
    &issuer_pk,            // 32-byte Ed25519 issuer public key
    &caller_session_hgei,  // Authenticated HgeiV3 from X-Wing PoP handshake
    &server_hgei,          // This service's HgeiV3
    op_id,                 // Requested numeric op_id (e.g., 10)
    requested_cost,        // Budget cost of this invocation
    now_utc_s,             // Current UTC epoch seconds
    &ccbf,                 // Live 512B CascadingBloomFilter
)?;
```
- **Why stolen tokens fail (`HCAP_HOLDER_MISMATCH`):** `audience_hgei` MUST equal the authenticated `caller_session_hgei` derived from the active connection's Ed25519 handshake PoP. Replaying a stolen token over an attacker's session fails immediately.
- **Offline Monotonic Attenuation:**
  - Rust: `parent_token.attenuate(&holder_sk, new_token_id, sub_agent_hgei, subset_ops, narrower_budget, narrower_expiry_s)?`
  - WASM/TS: `client.attenuateCapabilityOffline({ parentWireBytes, newTokenId, subAgentHgeiBech32m, subsetOps, narrowerBudget, narrowerExpirySeconds })`
  - Monotonicity is enforced mathematically: child `allowed_ops ⊆ parent.allowed_ops`, `narrower_budget <= parent.max_cost_budget`, and `narrower_expiry <= parent.grant_expiry_utc_s`.
- **Instant Revocation (`512 B` `CascadingBloomFilter`):**
  - Revoke a compromised token: `ccbf.insert_revoked(token.token_id);`
  - Broadcast the 512-byte bitset (`[u64; 64]`) over `TrafficClass::P0Control` (`op_id = 19`).
  - Zero false positives: `ccbf.is_revoked(&token_id)` does an O(1) 3-probe BLAKE3 Bloom check backed by exact exception/revocation sets.

---

## 4. Layer 5 — AI Taint Quarantine (`0x05`) & Human Enclave (`0x04`)

### Rust Server Enforcement (`hyperii-hcs`, feature `ai-safety`)
```rust
use hyperii::prelude::*;

// 1. Wrap ALL untrusted user/web/LLM text in Tainted<T> immediately at ingress:
let tainted = Tainted::new_untrusted(raw_prompt.to_string(), caller_hgei);

// 2. Enforce deterministic sanitizer policy (fails closed with 0x05 TaintPolicyViolation):
let sanitized = tainted.sanitize_with(|s| !s.is_empty() && s.len() <= 240 && !s.contains('\0'))?;
let clean_text = sanitized.into_trusted_sink()?;

// 3. Enforce parameter-committed Ed25519 Human Enclave approval (fails closed with 0x04):
verify_ai_human_hitl_gate(
    true,                   // requires_hitl
    &human_approver_pk,     // 32-byte Ed25519 public key of isolated human enclave
    &committed_msg_id_16,   // 16-byte BLAKE3 commitment binding (nonce16, op_id, target_resource_id)
    op_id,                  // u32 op_id (e.g., 21)
    human_signature_opt,    // Option<&[u8; 64]>
)?;
```

### Browser / Enclave Approval Signing (`@hyperii/client`)
```ts
const msgId = await HyperIIClient.computeHitlMsgId(nonce16, opId, targetResourceId);
const signature = await HyperIIClient.signHumanEnclaveApproval(
  humanSecretKey32,
  nonce16,
  opId,
  targetResourceId,
);
```
- **Defeats TOCTOU parameter swaps:** Because `computeHitlMsgId` cryptographically binds `(clientNonce16, opId, targetResourceId)`, an AI agent cannot take a human signature approved for `targetResourceId = 42` and replay it against `targetResourceId = 99`.
- **Defeats agent self-signing:** The server checks `human_approver_pk` against the registered human enclave public key — never against the AI agent's own `HgeiV3` keypair!

See `assets/ai-agent-l5-guard-pattern.ts` for a complete LLM tool-execution guard workflow.
