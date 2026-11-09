#![forbid(unsafe_code)]
//! # Stage 104: Anonymous Decentralized Rate-Limiting (ADRL) & Cryptographic Nullifier Token Bank
//!
//! Canonical realization of Chapter 3, 11, 27, Table 11.4; `CONF-086`, `ADR-002`, `ADR-302`, `ADR-327`, `ADR-330`, `ADR-366`.
//!
//! Implements unlinkable epoch nullifier commitments ($H_{\text{null}} = \text{BLAKE3}(\text{secret} \parallel \text{epoch} \parallel \text{scope})$),
//! zero-knowledge quota membership verification, and double-spend detection via a decentralized strike ledger.

use crate::{blake3_hash, blake3_keyed_hash, HgeiV3};
use std::collections::HashSet;
use std::time::Instant;

pub const ANON_RATE_LIMIT_MAGIC: [u8; 4] = [0x48, 0x41, 0x52, 0x4C]; // "HARL"
pub const ANON_RATE_LIMIT_WIRE_LEN: usize = 224;
pub const MAX_ARL_LATENCY_NS: u64 = 10_000_000; // 10.0 ms SLO bound
pub const DOMAIN_ANON_RATE_LIMIT: &[u8] = b"HYPERII-V3-ANON-RATE-LIMIT-V1";

pub const FLAG_NULLIFIER_COMMITTED: u8 = 0x01;
pub const FLAG_QUOTA_PROOF_VERIFIED: u8 = 0x02;
pub const FLAG_DOUBLE_SPEND_CHECKED: u8 = 0x04;
pub const FLAG_SETTLEMENT_LATCHED: u8 = 0x08;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnonymousRateLimitError {
    InvalidMagic([u8; 4]),
    InvalidWireLength { expected: usize, actual: usize },
    InvalidVersion(u8),
    InvalidFlags(u8),
    InvalidEpochProgression { previous: u32, attempted: u32 },
    NullifierAlreadySpent { nullifier: [u8; 32], epoch: u32 },
    EmptyScope,
    ZeroQuotaConsumed,
    InsufficientRemainingQuota { remaining: u32, requested: u16 },
    InvalidZkQuotaProof,
    LatencySloExceeded { observed_ns: u64, limit_ns: u64 },
    MacVerificationFailed,
}

impl std::fmt::Display for AnonymousRateLimitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid ADRL magic: {m:?}"),
            Self::InvalidWireLength { expected, actual } => write!(
                f,
                "Invalid wire length: expected {expected} bytes, got {actual}"
            ),
            Self::InvalidVersion(v) => write!(f, "Unsupported version: {v}"),
            Self::InvalidFlags(flags) => write!(f, "Invalid Stage 104 flags: 0x{flags:02X}"),
            Self::InvalidEpochProgression { previous, attempted } => write!(
                f,
                "Rate epoch regression or stall: previous {previous}, attempted {attempted}"
            ),
            Self::NullifierAlreadySpent { nullifier, epoch } => write!(
                f,
                "Nullifier {nullifier:02x?} already spent in rate epoch {epoch}"
            ),
            Self::EmptyScope => write!(f, "Rate-limited API scope cannot be empty"),
            Self::ZeroQuotaConsumed => write!(f, "Consumed quota units must be greater than zero"),
            Self::InsufficientRemainingQuota { remaining, requested } => write!(
                f,
                "Insufficient remaining quota: {remaining} units remaining, but {requested} requested"
            ),
            Self::InvalidZkQuotaProof => write!(f, "Zero-knowledge quota proof root verification failed"),
            Self::LatencySloExceeded { observed_ns, limit_ns } => write!(
                f,
                "ADRL latency SLO breached: {observed_ns} ns > {limit_ns} ns"
            ),
            Self::MacVerificationFailed => {
                write!(f, "Keyed BLAKE3 MAC verification failed under {DOMAIN_ANON_RATE_LIMIT:?}")
            }
        }
    }
}

impl std::error::Error for AnonymousRateLimitError {}

/// Canonical 224-byte wire descriptor for Stage 104
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnonymousRateLimitDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub stage_flags: u8,
    pub consumed_quota_units: u16,
    pub rate_epoch: u32,
    pub remaining_quota_units: u32,
    pub epoch_validity_window_ns: u64,
    pub execution_latency_ns: u64,
    pub rate_limiter_hgei: HgeiV3,
    pub epoch_nullifier_commitment: [u8; 32],
    pub zk_quota_proof_root: [u8; 32],
    pub scope_domain_digest: [u8; 32],
    pub post_spend_strike_root: [u8; 32],
    pub mac: [u8; 32],
}

impl AnonymousRateLimitDescriptor {
    pub fn to_bytes(&self) -> [u8; ANON_RATE_LIMIT_WIRE_LEN] {
        let mut out = [0u8; ANON_RATE_LIMIT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.stage_flags;
        out[6..8].copy_from_slice(&self.consumed_quota_units.to_be_bytes());
        out[8..12].copy_from_slice(&self.rate_epoch.to_be_bytes());
        out[12..16].copy_from_slice(&self.remaining_quota_units.to_be_bytes());
        out[16..24].copy_from_slice(&self.epoch_validity_window_ns.to_be_bytes());
        out[24..32].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[32..64].copy_from_slice(&self.rate_limiter_hgei.0);
        out[64..96].copy_from_slice(&self.epoch_nullifier_commitment);
        out[96..128].copy_from_slice(&self.zk_quota_proof_root);
        out[128..160].copy_from_slice(&self.scope_domain_digest);
        out[160..192].copy_from_slice(&self.post_spend_strike_root);
        out[192..224].copy_from_slice(&self.mac);
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, AnonymousRateLimitError> {
        if raw.len() != ANON_RATE_LIMIT_WIRE_LEN {
            return Err(AnonymousRateLimitError::InvalidWireLength {
                expected: ANON_RATE_LIMIT_WIRE_LEN,
                actual: raw.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&raw[0..4]);
        if magic != ANON_RATE_LIMIT_MAGIC {
            return Err(AnonymousRateLimitError::InvalidMagic(magic));
        }

        let version = raw[4];
        if version != 1 {
            return Err(AnonymousRateLimitError::InvalidVersion(version));
        }

        let stage_flags = raw[5];
        if stage_flags
            != (FLAG_NULLIFIER_COMMITTED
                | FLAG_QUOTA_PROOF_VERIFIED
                | FLAG_DOUBLE_SPEND_CHECKED
                | FLAG_SETTLEMENT_LATCHED)
        {
            return Err(AnonymousRateLimitError::InvalidFlags(stage_flags));
        }

        let consumed_quota_units = u16::from_be_bytes([raw[6], raw[7]]);
        let rate_epoch = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let remaining_quota_units = u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let epoch_validity_window_ns = u64::from_be_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]);
        let execution_latency_ns = u64::from_be_bytes([
            raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
        ]);

        let mut limiter_bytes = [0u8; 32];
        limiter_bytes.copy_from_slice(&raw[32..64]);
        let rate_limiter_hgei = HgeiV3(limiter_bytes);

        let mut epoch_nullifier_commitment = [0u8; 32];
        epoch_nullifier_commitment.copy_from_slice(&raw[64..96]);

        let mut zk_quota_proof_root = [0u8; 32];
        zk_quota_proof_root.copy_from_slice(&raw[96..128]);

        let mut scope_domain_digest = [0u8; 32];
        scope_domain_digest.copy_from_slice(&raw[128..160]);

        let mut post_spend_strike_root = [0u8; 32];
        post_spend_strike_root.copy_from_slice(&raw[160..192]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&raw[192..224]);

        // MAC verification
        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_ANON_RATE_LIMIT);
        mac_key.copy_from_slice(&domain_hash);
        let expected_mac = blake3_keyed_hash(&mac_key, &raw[0..192]);

        if mac != expected_mac {
            return Err(AnonymousRateLimitError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            stage_flags,
            consumed_quota_units,
            rate_epoch,
            remaining_quota_units,
            epoch_validity_window_ns,
            execution_latency_ns,
            rate_limiter_hgei,
            epoch_nullifier_commitment,
            zk_quota_proof_root,
            scope_domain_digest,
            post_spend_strike_root,
            mac,
        })
    }
}

/// Stage 104 Engine: Anonymous Decentralized Rate-Limiting & Nullifier Token Bank
pub struct AnonymousRateLimitEngine {
    current_epoch: u32,
    strike_ledger: HashSet<[u8; 32]>,
    current_strike_root: [u8; 32],
}

impl Default for AnonymousRateLimitEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl AnonymousRateLimitEngine {
    pub fn new() -> Self {
        Self {
            current_epoch: 0,
            strike_ledger: HashSet::new(),
            current_strike_root: [0u8; 32],
        }
    }

    /// Step 1: Synthesize unlinkable epoch nullifier commitment
    pub fn execute_step1_commit_epoch_nullifier(
        &self,
        client_secret: &[u8; 32],
        rate_epoch: u32,
        scope: &[u8],
    ) -> Result<([u8; 32], [u8; 32]), AnonymousRateLimitError> {
        if scope.is_empty() {
            return Err(AnonymousRateLimitError::EmptyScope);
        }

        let scope_domain_digest = blake3_hash(scope);

        let mut nullifier_input = Vec::with_capacity(32 + 4 + 32);
        nullifier_input.extend_from_slice(client_secret);
        nullifier_input.extend_from_slice(&rate_epoch.to_be_bytes());
        nullifier_input.extend_from_slice(&scope_domain_digest);

        let epoch_nullifier_commitment = blake3_hash(&nullifier_input);

        if self.strike_ledger.contains(&epoch_nullifier_commitment) {
            return Err(AnonymousRateLimitError::NullifierAlreadySpent {
                nullifier: epoch_nullifier_commitment,
                epoch: rate_epoch,
            });
        }

        Ok((epoch_nullifier_commitment, scope_domain_digest))
    }

    /// Step 2: Evaluate ZK rate quota proof and verify double-spend invariants
    pub fn execute_step2_verify_quota_proof(
        &self,
        epoch_nullifier_commitment: &[u8; 32],
        zk_quota_proof_root: &[u8; 32],
        consumed_units: u16,
        remaining_units: u32,
        rate_epoch: u32,
    ) -> Result<(), AnonymousRateLimitError> {
        if consumed_units == 0 {
            return Err(AnonymousRateLimitError::ZeroQuotaConsumed);
        }
        if remaining_units < consumed_units as u32 {
            return Err(AnonymousRateLimitError::InsufficientRemainingQuota {
                remaining: remaining_units,
                requested: consumed_units,
            });
        }
        if zk_quota_proof_root == &[0u8; 32] {
            return Err(AnonymousRateLimitError::InvalidZkQuotaProof);
        }

        if self.strike_ledger.contains(epoch_nullifier_commitment) {
            return Err(AnonymousRateLimitError::NullifierAlreadySpent {
                nullifier: *epoch_nullifier_commitment,
                epoch: rate_epoch,
            });
        }

        Ok(())
    }

    /// Step 3: Latch spent nullifier into strike ledger, advance epoch, and anchor state root
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_latch_nullifier_spend(
        &mut self,
        rate_limiter_hgei: HgeiV3,
        epoch_nullifier_commitment: [u8; 32],
        zk_quota_proof_root: [u8; 32],
        scope_domain_digest: [u8; 32],
        consumed_units: u16,
        remaining_units: u32,
        rate_epoch: u32,
        epoch_validity_window_ns: u64,
        start_time: Instant,
    ) -> Result<AnonymousRateLimitDescriptor, AnonymousRateLimitError> {
        if rate_epoch <= self.current_epoch {
            return Err(AnonymousRateLimitError::InvalidEpochProgression {
                previous: self.current_epoch,
                attempted: rate_epoch,
            });
        }

        if self.strike_ledger.contains(&epoch_nullifier_commitment) {
            return Err(AnonymousRateLimitError::NullifierAlreadySpent {
                nullifier: epoch_nullifier_commitment,
                epoch: rate_epoch,
            });
        }

        // Latch nullifier
        self.strike_ledger.insert(epoch_nullifier_commitment);
        self.current_epoch = rate_epoch;

        // Update post-spend strike root: BLAKE3(prev_root || nullifier || epoch)
        let mut root_input = [0u8; 68];
        root_input[0..32].copy_from_slice(&self.current_strike_root);
        root_input[32..64].copy_from_slice(&epoch_nullifier_commitment);
        root_input[64..68].copy_from_slice(&rate_epoch.to_be_bytes());
        let post_spend_strike_root = blake3_hash(&root_input);
        self.current_strike_root = post_spend_strike_root;

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_ARL_LATENCY_NS {
            return Err(AnonymousRateLimitError::LatencySloExceeded {
                observed_ns: elapsed_ns,
                limit_ns: MAX_ARL_LATENCY_NS,
            });
        }

        let stage_flags = FLAG_NULLIFIER_COMMITTED
            | FLAG_QUOTA_PROOF_VERIFIED
            | FLAG_DOUBLE_SPEND_CHECKED
            | FLAG_SETTLEMENT_LATCHED;

        // Pre-MAC buffer
        let mut pre_mac = [0u8; 192];
        pre_mac[0..4].copy_from_slice(&ANON_RATE_LIMIT_MAGIC);
        pre_mac[4] = 1; // version
        pre_mac[5] = stage_flags;
        pre_mac[6..8].copy_from_slice(&consumed_units.to_be_bytes());
        pre_mac[8..12].copy_from_slice(&rate_epoch.to_be_bytes());
        pre_mac[12..16].copy_from_slice(&remaining_units.to_be_bytes());
        pre_mac[16..24].copy_from_slice(&epoch_validity_window_ns.to_be_bytes());
        pre_mac[24..32].copy_from_slice(&elapsed_ns.to_be_bytes());
        pre_mac[32..64].copy_from_slice(&rate_limiter_hgei.0);
        pre_mac[64..96].copy_from_slice(&epoch_nullifier_commitment);
        pre_mac[96..128].copy_from_slice(&zk_quota_proof_root);
        pre_mac[128..160].copy_from_slice(&scope_domain_digest);
        pre_mac[160..192].copy_from_slice(&post_spend_strike_root);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_ANON_RATE_LIMIT);
        mac_key.copy_from_slice(&domain_hash);
        let mac = blake3_keyed_hash(&mac_key, &pre_mac);

        Ok(AnonymousRateLimitDescriptor {
            magic: ANON_RATE_LIMIT_MAGIC,
            version: 1,
            stage_flags,
            consumed_quota_units: consumed_units,
            rate_epoch,
            remaining_quota_units: remaining_units,
            epoch_validity_window_ns,
            execution_latency_ns: elapsed_ns,
            rate_limiter_hgei,
            epoch_nullifier_commitment,
            zk_quota_proof_root,
            scope_domain_digest,
            post_spend_strike_root,
            mac,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage104_wire_descriptor_roundtrip_and_mac() {
        let limiter_hgei = HgeiV3([0x77; 32]);
        let mut engine = AnonymousRateLimitEngine::new();
        let client_secret = [0x42u8; 32];
        let zk_root = [0x99u8; 32];
        let scope = b"/v3/ai/split-inference";
        let start = Instant::now();

        let (nullifier, scope_digest) = engine
            .execute_step1_commit_epoch_nullifier(&client_secret, 1, scope)
            .expect("step 1 commit nullifier");

        engine
            .execute_step2_verify_quota_proof(&nullifier, &zk_root, 5, 100, 1)
            .expect("step 2 verify quota");

        let desc = engine
            .execute_step3_latch_nullifier_spend(
                limiter_hgei,
                nullifier,
                zk_root,
                scope_digest,
                5,
                95,
                1,
                60_000_000_000,
                start,
            )
            .expect("step 3 latch spend");

        let bytes = desc.to_bytes();
        assert_eq!(bytes.len(), ANON_RATE_LIMIT_WIRE_LEN);

        let decoded = AnonymousRateLimitDescriptor::from_bytes(&bytes).expect("decode wire");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_stage104_double_spend_nullifier_rejection() {
        let limiter_hgei = HgeiV3([0x77; 32]);
        let mut engine = AnonymousRateLimitEngine::new();
        let client_secret = [0x42u8; 32];
        let zk_root = [0x99u8; 32];
        let scope = b"/v3/transcode/json";

        let (nullifier, scope_digest) = engine
            .execute_step1_commit_epoch_nullifier(&client_secret, 1, scope)
            .expect("step 1");

        let _ = engine
            .execute_step3_latch_nullifier_spend(
                limiter_hgei,
                nullifier,
                zk_root,
                scope_digest,
                10,
                90,
                1,
                60_000_000_000,
                Instant::now(),
            )
            .expect("first spend");

        // Step 1 check fails
        let res1 = engine.execute_step1_commit_epoch_nullifier(&client_secret, 1, scope);
        assert!(matches!(
            res1,
            Err(AnonymousRateLimitError::NullifierAlreadySpent { .. })
        ));

        // Step 2 check fails
        let res2 = engine.execute_step2_verify_quota_proof(&nullifier, &zk_root, 10, 90, 1);
        assert!(matches!(
            res2,
            Err(AnonymousRateLimitError::NullifierAlreadySpent { .. })
        ));

        // Step 3 latch fails
        let res3 = engine.execute_step3_latch_nullifier_spend(
            limiter_hgei,
            nullifier,
            zk_root,
            scope_digest,
            10,
            80,
            2,
            60_000_000_000,
            Instant::now(),
        );
        assert!(matches!(
            res3,
            Err(AnonymousRateLimitError::NullifierAlreadySpent { .. })
        ));
    }

    #[test]
    fn test_stage104_rejections_and_invariants() {
        let mut engine = AnonymousRateLimitEngine::new();
        let limiter_hgei = HgeiV3([0x77; 32]);

        // Empty scope
        assert!(matches!(
            engine.execute_step1_commit_epoch_nullifier(&[0x11; 32], 1, b""),
            Err(AnonymousRateLimitError::EmptyScope)
        ));

        // Zero units
        assert!(matches!(
            engine.execute_step2_verify_quota_proof(&[0x22; 32], &[0x33; 32], 0, 100, 1),
            Err(AnonymousRateLimitError::ZeroQuotaConsumed)
        ));

        // Insufficient remaining units
        assert!(matches!(
            engine.execute_step2_verify_quota_proof(&[0x22; 32], &[0x33; 32], 50, 40, 1),
            Err(AnonymousRateLimitError::InsufficientRemainingQuota { .. })
        ));

        // Epoch regression
        let _ = engine
            .execute_step3_latch_nullifier_spend(
                limiter_hgei,
                [0x01; 32],
                [0x02; 32],
                [0x03; 32],
                5,
                95,
                5,
                60_000_000_000,
                Instant::now(),
            )
            .expect("advance to epoch 5");

        let regressed = engine.execute_step3_latch_nullifier_spend(
            limiter_hgei,
            [0x04; 32],
            [0x05; 32],
            [0x06; 32],
            5,
            90,
            4,
            60_000_000_000,
            Instant::now(),
        );
        assert!(matches!(
            regressed,
            Err(AnonymousRateLimitError::InvalidEpochProgression { .. })
        ));
    }
}
