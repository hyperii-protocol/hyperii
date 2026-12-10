//! # HyperII v3.0 (`hyperii`)
//!
//! Unified, memory-safe Rust facade for the **HyperII v3.0** communication architecture:
//!
//! - **Layer 1 (`crypto`):** Self-certifying 256-bit identities ([`crypto::HgeiV3`]),
//!   hybrid post-quantum key encapsulation (`X-Wing`: ML-KEM-768 + X25519), and RFC 8439
//!   `ChaCha20-Poly1305` / `AES-256-GCM` AEAD sealing.
//! - **Layer 2 (`hnx`):** 64-packet sliding anti-replay windows and content-locked
//!   Fenced Lease-Idempotency Protocol ([`hnx::FlipGatekeeper`]).
//! - **Layer 3 (`hes` & `hnx`):** Zero-copy 64-byte aligned wire validation
//!   ([`hes::HesArenaVerifier`]) and 4-tier `CPCP` priority scheduling
//!   ([`hnx::ClassCreditPools`]).
//! - **Layer 4 (`crypto` & `routing`):** Delegable holder-of-key capability tokens
//!   ([`crypto::HCapTokenV3`]) with instant 512-byte Cascading Bloom Filter revocation.
//! - **Layer 5 (`hcs`, feature `ai-safety`):** Interface-level `Tainted<T>` provenance
//!   quarantine and parameter-committed human enclave verification.
//!
//! # Quick Example
//!
//! ```rust
//! use hyperii::prelude::*;
//!
//! let id = HgeiV3::from_inception_bytes(b"hyperii.example/node-1");
//! assert!(id.to_bech32m().starts_with("hgei1"));
//!
//! let mut gate = FlipGatekeeper::new();
//! let body_hash = blake3_hash(b"payload-v1");
//! assert_eq!(
//!     gate.check_and_fence(0x0001_u128, body_hash, 1),
//!     FlipDecision::ExecuteFirstTime { fencing_token: 1 }
//! );
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(clippy::all)]

/// Canonical HyperII protocol wire version string exposed by this facade.
pub const PROTOCOL_VERSION: &str = "3.0.0-rc.2";

/// Core cryptographic primitives: `HgeiV3`, `X-Wing` KEM, `ChaCha20-Poly1305`, `BLAKE3`,
/// `HCapTokenV3`, and 512-byte Cascading Bloom Filter revocation.
pub use hyperii_crypto as crypto;

/// Zero-copy `HES-Aligned v3` wire serialization and single-pass bounds verification.
pub use hyperii_hes as hes;

/// `HNX v3` transport framing, 64-packet replay windows, 4-pool `CPCP`, and `FLIP` fencing.
pub use hyperii_hnx as hnx;

/// Discovery locators, NAT traversal matrix, and native mesh routing (`hyperii-hds-hnr`).
#[cfg(feature = "routing")]
pub use hyperii_hds_hnr as routing;

/// Formal `.hcs` contract parser/linter, `Tainted<T>` quarantine, and AI HITL governance.
#[cfg(feature = "ai-safety")]
pub use hyperii_hcs as hcs;

/// Bidirectional legacy protocol bridge and HTTP/WebSocket gateway engine (`hyperii-bridge`).
#[cfg(feature = "server")]
pub use hyperii_bridge as bridge;

/// Hardware offload and eBPF/XDP packet filtering primitives (`hyperii-xdp`).
#[cfg(feature = "xdp")]
pub use hyperii_xdp as xdp;

/// Seeded deterministic network, partition, and adversarial chaos simulator (`hyperii-sim`).
#[cfg(feature = "sim")]
pub use hyperii_sim as sim;

/// Curated imports for ergonomic application development with HyperII v3.0.
pub mod prelude {
    pub use crate::crypto::{
        aes_256_gcm_open, aes_256_gcm_seal, blake3_derive_key, blake3_hash, blake3_keyed_hash,
        chacha20_poly1305_open, chacha20_poly1305_seal, secure_zeroize, DomainContext, HCapTokenV3,
        HgeiV3, XWingCiphertext, XWingKeyPair,
    };
    pub use crate::hes::{encode_hes_slice_ptr, HesArenaVerifier, HesStructView};
    pub use crate::hnx::{
        open_short_packet, seal_short_packet, ClassCreditPools, FlipDecision, FlipGatekeeper,
        FlipRecord, HnxPathState, HnxShortHeaderV3, TrafficClass,
    };

    #[cfg(feature = "ai-safety")]
    pub use crate::hcs::{
        lint_hcs_contract, parse_hcs_contract, verify_ai_human_hitl_gate, CanonicalErrorCategory,
        Tainted,
    };

    #[cfg(feature = "server")]
    pub use crate::bridge::{HyperIIGatewayEngine, LegacyProtocol};

    #[cfg(feature = "xdp")]
    pub use crate::xdp::{XdpAction, XdpFilterEngine};

    #[cfg(feature = "sim")]
    pub use crate::sim::{run_deterministic_simulation, SimulationReport};
}

#[cfg(test)]
mod tests {
    use super::prelude::*;

    #[test]
    fn facade_identity_and_flip_smoke() {
        let id = HgeiV3::from_inception_bytes(b"hyperii:facade:test");
        assert!(id.to_bech32m().starts_with("hgei1"));

        let mut gate = FlipGatekeeper::new();
        let payload_hash = blake3_hash(b"body-1");
        assert_eq!(
            gate.check_and_fence(42, payload_hash, 1),
            FlipDecision::ExecuteFirstTime { fencing_token: 1 }
        );
        assert_eq!(
            gate.check_and_fence(42, payload_hash, 1),
            FlipDecision::CoalesceInFlightLease { fencing_token: 1 }
        );
    }

    #[cfg(feature = "ai-safety")]
    #[test]
    fn facade_ai_safety_taint_smoke() {
        let origin = HgeiV3::from_inception_bytes(b"hyperii:facade:origin");
        let tainted = Tainted::new_untrusted("untrusted external prompt".to_string(), origin);
        assert_eq!(tainted.provenance_hgei, origin);
        assert_eq!(
            tainted.into_trusted_sink(),
            Err(CanonicalErrorCategory::TaintPolicyViolation)
        );
    }
}
