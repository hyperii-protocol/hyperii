# HyperII v3.0 — Rust Server & 12-Crate Implementation Guide

## 1. Verified 12-Crate Workspace Map (MSRV `1.93`, Dual `Apache-2.0 OR MIT`)

All protocol crates enforce `#![forbid(unsafe_code)]`. `unsafe` is strictly confined to `hyperii-ffi` and `hyperii-xdp`.

| # | Crate | Role & Key Verified Exports | Unsafe Allowed |
| :-: | :--- | :--- | :---: |
| 1 | `hyperii-hes` | Zero-copy `HES-Aligned v3` wire codec (`HesArenaVerifier`, `HesStructView`, `encode_hes_slice_ptr`, `verify_soa_column`) | No |
| 2 | `hyperii-crypto` | `HgeiV3`, `XWingKeyPair`, `XWingCiphertext`, `chacha20_poly1305_seal/open`, `aes_256_gcm_seal/open`, `blake3_hash/keyed_hash/derive_key`, `secure_zeroize`, `DomainContext`, `HCapTokenV3`, `CascadingBloomFilter` | No |
| 3 | `hyperii-hnx` | `HnxShortHeaderV3`, `HnxPathState`, `seal_short_packet`, `open_short_packet`, `TrafficClass`, `ClassCreditPools`, `FlipGatekeeper`, `FlipDecision`, `FlipRecord` | No |
| 4 | `hyperii-xdp` | eBPF/XDP line-rate ingress filter (`XdpFilterEngine`, `XdpAction`) | Yes (isolated) |
| 5 | `hyperii-hds-hnr` | Discovery locators, NAT traversal matrix, and native mesh routing | No |
| 6 | `hyperii-hcs` | `.hcs` contract parser/linter (`parse_hcs_contract`, `lint_hcs_contract`), `CanonicalErrorCategory` (`0x01`..`0x10`), `Tainted<T>`, `verify_ai_human_hitl_gate` | No |
| 7 | `hyperii-ffi` | C ABI exports for Python (`ctypes`), C/C++, Go, Java/JNI | Yes (isolated) |
| 8 | `hyperii-bridge` | Bidirectional legacy gateway (`HyperIIGatewayEngine`, `LegacyProtocol`, `handle_http_gateway_request`, `handle_websocket_stream_connection`) | No |
| 9 | `hyperii-wasm` | Compiled `wasm32-unknown-unknown` micro-kernel (`HyperIISession`) packaged inside `@hyperii/client` | No |
| 10 | `hyperii-sim` | Seeded deterministic chaos & partition simulator (`run_deterministic_simulation`, `SimulationReport`) | No |
| 11 | `hyperii-cli` | Native `hyperii` binary (`init`, `skill`, `verify-vectors`, `certify`, `contract`, `sim`, `studio`, `bridge`, `xdp`, etc.) | No |
| 12 | `hyperii` | **Unified facade crate (`cargo add hyperii`)** re-exporting `crypto`, `hes`, `hnx`, plus feature-gated `routing`, `ai-safety`, `server`, `xdp`, `sim`, and `hyperii::prelude::*` | No |

---

## 2. Adding `hyperii` to a Rust Service

```toml
# backend/Cargo.toml
[dependencies]
hyperii = { version = "3.1.0", features = ["server", "ai-safety"] }
# Optional additional features: "routing", "xdp", "sim", "full"
```

Every server crate MUST begin `src/main.rs` and `src/handlers.rs` with:
```rust
#![forbid(unsafe_code)]
use hyperii::prelude::*;
use hyperii::crypto::CascadingBloomFilter;
```

---

## 3. Server State & Handler Architecture Pattern

Keep HyperII security guards cleanly separated from your persistence engine so you can swap PostgreSQL (`sqlx`/`tokio-postgres`), SQLite (`rusqlite`), MySQL, MongoDB, or Redis without weakening wire safety:

```rust
pub struct AppState<S> {
    pub server_hgei: HgeiV3,
    pub flip_gatekeeper: FlipGatekeeper,
    pub cpcp_pools: ClassCreditPools,
    pub ccbf: CascadingBloomFilter,
    pub store: S,
}
```

### Mandatory Handler Ordering (Inputs → Guards → Persistence → Output)

1. **Verify Capability (`L4`):** Call `token.verify_authenticated_invocation(&issuer_pk, &caller_hgei, &state.server_hgei, op_id, cost, now_utc_s, &state.ccbf)?`.
2. **Enforce FLIP Idempotency (`L2` — on writes):** Hash canonical parameters with `blake3_hash(...)` and match `state.flip_gatekeeper.check_and_fence(flip_key, params_digest, fencing_token)`:
   - `FlipDecision::ExecuteFirstTime { fencing_token }` → execute DB write inside a transaction.
   - `FlipDecision::CoalesceInFlightLease { .. }` / `FlipDecision::ReplayCachedResult(_)` → return idempotent receipt without re-executing DB mutation.
   - `FlipDecision::RejectParameterMismatch` / `FlipDecision::RejectStaleZombieFence { .. }` → reject with `CanonicalErrorCategory::ConflictAlreadyExists` (`0x07`) or `PreconditionFailed` (`0x08`).
3. **Enforce Layer 5 AI Safety (`L5` — on AI/destructive ops):** Wrap untrusted inputs in `Tainted::new_untrusted(val, origin)`, run `sanitize_with(...)`, extract via `into_trusted_sink()?`, and call `verify_ai_human_hitl_gate(true, &human_pk, &msg_id, op_id, human_sig)?`.
4. **Commit Domain Mutation:** Only after Steps 1–3 succeed, execute your SQL/NoSQL write.

See `assets/rust-service-pattern.rs` for a complete, compile-ready module following this exact pattern.

---

## 4. Database & Async Runtime Wiring Tips

- **Database Configuration:** When scaffolded with `--db sqlite|postgres|mysql|mongodb|redis`, read `DATABASE_URL` (or `REDIS_URL`) from environment variables; never hardcode credentials in Rust source or commit `.env`.
- **Shared State Under Tokio / Axum:** Wrap mutable `FlipGatekeeper` and `CascadingBloomFilter` in `Arc<Mutex<...>>` or `Arc<RwLock<...>>` (keeping lock hold times strictly microsecond-scale: never hold a `Mutex` guard across an `.await` database call!).
- **Graceful Shutdown:** Drain active `P1`/`P2` handlers on `SIGINT`/`SIGTERM`, persist any in-flight FLIP receipts, and zeroize ephemeral key buffers with `secure_zeroize(&mut key_bytes)`.

---

## 5. Common Pitfalls

- **Pitfall: Calling `HCapTokenV3::verify_invocation` directly on untrusted tokens.** `verify_invocation` intentionally skips Ed25519 signature checks for pre-validated chains; always use `verify_authenticated_invocation(...)` at service entrypoints.
- **Pitfall: Hashing non-canonical JSON for FLIP `params_digest`.** Always build a deterministic canonical byte representation (e.g., sorted fields or `HES` wire bytes) before calling `blake3_hash` so legitimate retries produce the exact same 32-byte digest.
