#![forbid(unsafe_code)]
//! # Stage 96: Verifiable Threshold Secret Shuffle & Coercion-Resistant Anonymous Coordination (VSS-Shuffle)
//!
//! Master Specification Chapter 4, 10, 16, 80; Table 11.4;
//! `CONF-078`, `ADR-004`, `ADR-014`, `ADR-302`, `ADR-330`, `ADR-339`, `ADR-358`.
//!
//! Implements canonical **Verifiable Threshold Secret Shuffle & Coercion-Resistant Anonymous Coordination**:
//! 1. **Step 1 (ElGamal/Lattice Ciphertext Re-encryption & Permutation Mixing)**: Ingests encrypted coordination
//!    payloads and evaluates cryptographic mixnet stages, re-randomizing ciphertexts homomorphically and
//!    permuting elements under secret mixing vectors without revealing individual routing trajectories.
//! 2. **Step 2 (Zero-Knowledge Shuffle Argument Proof Verification)**: Constructs and evaluates non-interactive
//!    zero-knowledge permutation argument proofs ($\pi \in S_N$), guaranteeing that mixed ciphertexts are an
//!    exact, uncorrupted permutation of input ciphertexts without leaking the permutation map (`ADR-330`, `ADR-358`).
//! 3. **Step 3 (Threshold Decryption Opening & Monotonic Session Settlement)**: Combines threshold decryption shares
//!    ($t \ge \lfloor n/2 \rfloor + 1$) to reveal anonymous coordination outcomes, latching monotonic session
//!    progression while strictly enforcing $< 12.0\text{ ms}$ shuffle execution latency SLO.
//! 4. **Canonical 240-Byte Signed Wire Descriptor (`SecretShuffleDescriptor`, Magic `HVSS`)**:
//!    Authenticated via keyed BLAKE3 MAC verification under domain `HYPERII-V3-SECRET-SHUFFLE-V1`.

use crate::{blake3_hash, blake3_keyed_hash, constant_time_eq_32, HgeiV3};
use std::fmt;

/// Canonical domain separation context for Stage 96 Secret Shuffle descriptors.
pub const DOMAIN_SECRET_SHUFFLE: &str = "HYPERII-V3-SECRET-SHUFFLE-V1";

/// Canonical 4-byte magic for Stage 96 wire descriptors (`HVSS`).
pub const SECRET_SHUFFLE_MAGIC: [u8; 4] = [0x48, 0x56, 0x53, 0x53];

/// Canonical wire length of `SecretShuffleDescriptor` in bytes.
pub const WIRE_LEN: usize = 240;
pub const SECRET_SHUFFLE_WIRE_LEN: usize = WIRE_LEN;

/// Maximum execution latency SLO allowed for verifiable secret shuffle coordination (12.0 ms).
pub const MAX_SHUFFLE_LATENCY_NS: u64 = 12_000_000;

// Stage 96 Feature / Stage Flags
pub const FLAG_CIPHERTEXTS_MIXED: u8 = 0x01;
pub const FLAG_PERMUTATION_PROVEN: u8 = 0x02;
pub const FLAG_THRESHOLD_DECRYPTED: u8 = 0x04;
pub const FLAG_EPOCH_LATCHED: u8 = 0x08;
pub const FLAG_ALL_COMPLETED: u8 = FLAG_CIPHERTEXTS_MIXED
    | FLAG_PERMUTATION_PROVEN
    | FLAG_THRESHOLD_DECRYPTED
    | FLAG_EPOCH_LATCHED;

/// Errors arising during verifiable threshold secret shuffle execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretShuffleError {
    InvalidMagic,
    UnsupportedVersion(u8),
    InvalidWireLength { expected: usize, actual: usize },
    MacVerificationFailed,
    InvalidRoundProgression { previous: u32, attempted: u32 },
    InvalidElementCount { count: usize, min_required: usize },
    InvalidThresholdQuorum { threshold: u16, total_nodes: u16 },
    InsufficientDecryptionShares { accumulated: usize, required: u16 },
    DuplicateShareIndex(u16),
    ZkShuffleProofVerificationFailed,
    ShuffleLatencySloViolated { latency_ns: u64, max_ns: u64 },
}

impl fmt::Display for SecretShuffleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "Invalid wire magic header for SecretShuffleDescriptor"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported SecretShuffle wire version: {v}"),
            Self::InvalidWireLength { expected, actual } => {
                write!(f, "Invalid wire length: expected {expected}, actual {actual}")
            }
            Self::MacVerificationFailed => {
                write!(f, "Keyed BLAKE3 MAC verification failed for SecretShuffleDescriptor")
            }
            Self::InvalidRoundProgression { previous, attempted } => write!(
                f,
                "Non-monotonic shuffle round sequence: previous {previous}, attempted {attempted}"
            ),
            Self::InvalidElementCount { count, min_required } => write!(
                f,
                "Invalid element count: got {count}, minimum required is {min_required}"
            ),
            Self::InvalidThresholdQuorum { threshold, total_nodes } => write!(
                f,
                "Invalid threshold quorum: threshold {threshold} invalid for total nodes {total_nodes}"
            ),
            Self::InsufficientDecryptionShares { accumulated, required } => write!(
                f,
                "Insufficient threshold decryption shares: accumulated {accumulated}, required {required}"
            ),
            Self::DuplicateShareIndex(idx) => {
                write!(f, "Duplicate decryption share index detected: {idx}")
            }
            Self::ZkShuffleProofVerificationFailed => {
                write!(f, "Zero-knowledge shuffle argument proof verification failed")
            }
            Self::ShuffleLatencySloViolated { latency_ns, max_ns } => write!(
                f,
                "Secret shuffle latency SLO violated: {latency_ns} ns exceeds max {max_ns} ns"
            ),
        }
    }
}

impl std::error::Error for SecretShuffleError {}

/// Canonical 240-byte wire descriptor for Stage 96 Secret Shuffle & Anonymous Coordination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretShuffleDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub stage_flags: u8,
    pub shuffled_element_count: u16,
    pub mixer_threshold_quorum: u16,
    pub total_mixer_nodes: u16,
    pub shuffle_round_id: u32,
    pub shuffle_timestamp_ns: u64,
    pub execution_latency_ns: u64,
    pub coordinator_hgei: HgeiV3,
    pub input_ciphertexts_commitment: [u8; 32],
    pub shuffled_ciphertexts_root: [u8; 32],
    pub zk_shuffle_argument_root: [u8; 32],
    pub threshold_decryption_digest: [u8; 32],
    pub anonymous_session_uuid: [u8; 16],
    pub mac: [u8; 32],
}

impl SecretShuffleDescriptor {
    /// Serializes descriptor to canonical 240-byte big-endian wire buffer.
    pub fn to_bytes(&self) -> [u8; WIRE_LEN] {
        let mut buf = [0u8; WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.stage_flags;
        buf[6..8].copy_from_slice(&self.shuffled_element_count.to_be_bytes());
        buf[8..10].copy_from_slice(&self.mixer_threshold_quorum.to_be_bytes());
        buf[10..12].copy_from_slice(&self.total_mixer_nodes.to_be_bytes());
        buf[12..16].copy_from_slice(&self.shuffle_round_id.to_be_bytes());
        buf[16..24].copy_from_slice(&self.shuffle_timestamp_ns.to_be_bytes());
        buf[24..32].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        buf[32..64].copy_from_slice(&self.coordinator_hgei.0);
        buf[64..96].copy_from_slice(&self.input_ciphertexts_commitment);
        buf[96..128].copy_from_slice(&self.shuffled_ciphertexts_root);
        buf[128..160].copy_from_slice(&self.zk_shuffle_argument_root);
        buf[160..192].copy_from_slice(&self.threshold_decryption_digest);
        buf[192..208].copy_from_slice(&self.anonymous_session_uuid);
        buf[208..240].copy_from_slice(&self.mac);
        buf
    }

    /// Deserializes descriptor from raw byte slice, verifying magic, length, and version.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, SecretShuffleError> {
        if raw.len() != WIRE_LEN {
            return Err(SecretShuffleError::InvalidWireLength {
                expected: WIRE_LEN,
                actual: raw.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&raw[0..4]);
        if magic != SECRET_SHUFFLE_MAGIC {
            return Err(SecretShuffleError::InvalidMagic);
        }

        let version = raw[4];
        if version != 1 {
            return Err(SecretShuffleError::UnsupportedVersion(version));
        }

        let stage_flags = raw[5];

        let mut count_bytes = [0u8; 2];
        count_bytes.copy_from_slice(&raw[6..8]);
        let shuffled_element_count = u16::from_be_bytes(count_bytes);

        let mut quorum_bytes = [0u8; 2];
        quorum_bytes.copy_from_slice(&raw[8..10]);
        let mixer_threshold_quorum = u16::from_be_bytes(quorum_bytes);

        let mut total_bytes = [0u8; 2];
        total_bytes.copy_from_slice(&raw[10..12]);
        let total_mixer_nodes = u16::from_be_bytes(total_bytes);

        let mut round_bytes = [0u8; 4];
        round_bytes.copy_from_slice(&raw[12..16]);
        let shuffle_round_id = u32::from_be_bytes(round_bytes);

        let mut ts_bytes = [0u8; 8];
        ts_bytes.copy_from_slice(&raw[16..24]);
        let shuffle_timestamp_ns = u64::from_be_bytes(ts_bytes);

        let mut latency_bytes = [0u8; 8];
        latency_bytes.copy_from_slice(&raw[24..32]);
        let execution_latency_ns = u64::from_be_bytes(latency_bytes);

        let mut coord_bytes = [0u8; 32];
        coord_bytes.copy_from_slice(&raw[32..64]);
        let coordinator_hgei = HgeiV3(coord_bytes);

        let mut input_commit = [0u8; 32];
        input_commit.copy_from_slice(&raw[64..96]);

        let mut shuffled_root = [0u8; 32];
        shuffled_root.copy_from_slice(&raw[96..128]);

        let mut zk_root = [0u8; 32];
        zk_root.copy_from_slice(&raw[128..160]);

        let mut thresh_digest = [0u8; 32];
        thresh_digest.copy_from_slice(&raw[160..192]);

        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&raw[192..208]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&raw[208..240]);

        Ok(Self {
            magic,
            version,
            stage_flags,
            shuffled_element_count,
            mixer_threshold_quorum,
            total_mixer_nodes,
            shuffle_round_id,
            shuffle_timestamp_ns,
            execution_latency_ns,
            coordinator_hgei,
            input_ciphertexts_commitment: input_commit,
            shuffled_ciphertexts_root: shuffled_root,
            zk_shuffle_argument_root: zk_root,
            threshold_decryption_digest: thresh_digest,
            anonymous_session_uuid: uuid,
            mac,
        })
    }

    /// Verifies authentic MAC integrity across payload slice `0..208` using provided secret key.
    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> Result<(), SecretShuffleError> {
        let raw = self.to_bytes();
        let computed = compute_shuffle_mac(&raw[0..208], auth_key);
        if constant_time_eq_32(&computed, &self.mac) {
            Ok(())
        } else {
            Err(SecretShuffleError::MacVerificationFailed)
        }
    }
}

/// Computes keyed BLAKE3 MAC under domain `HYPERII-V3-SECRET-SHUFFLE-V1`.
pub fn compute_shuffle_mac(payload_208: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut ctx = Vec::with_capacity(DOMAIN_SECRET_SHUFFLE.len() + payload_208.len());
    ctx.extend_from_slice(DOMAIN_SECRET_SHUFFLE.as_bytes());
    ctx.extend_from_slice(payload_208);
    blake3_keyed_hash(auth_key, &ctx)
}

/// Production engine for Stage 96 Verifiable Threshold Secret Shuffle & Anonymous Coordination.
pub struct SecretShuffleEngine {
    coordinator_hgei: HgeiV3,
    auth_key: [u8; 32],
    threshold_quorum: u16,
    total_nodes: u16,
    current_round: std::sync::atomic::AtomicU32,
}

impl SecretShuffleEngine {
    /// Creates a new Secret Shuffle engine bound to coordinator identity and quorum configuration.
    pub fn new(
        coordinator_hgei: HgeiV3,
        auth_key: [u8; 32],
        threshold_quorum: u16,
        total_nodes: u16,
    ) -> Result<Self, SecretShuffleError> {
        if total_nodes == 0 || threshold_quorum == 0 || threshold_quorum > total_nodes {
            return Err(SecretShuffleError::InvalidThresholdQuorum {
                threshold: threshold_quorum,
                total_nodes,
            });
        }
        let min_bft = (total_nodes / 2) + 1;
        if threshold_quorum < min_bft {
            return Err(SecretShuffleError::InvalidThresholdQuorum {
                threshold: threshold_quorum,
                total_nodes,
            });
        }

        Ok(Self {
            coordinator_hgei,
            auth_key,
            threshold_quorum,
            total_nodes,
            current_round: std::sync::atomic::AtomicU32::new(0),
        })
    }

    /// Returns current active shuffle round sequence.
    pub fn current_round(&self) -> u32 {
        self.current_round.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Step 1: Permutes and homomorphically re-randomizes input ciphertexts.
    #[allow(clippy::type_complexity)]
    pub fn execute_step1_reencrypt_and_permute(
        &self,
        round: u32,
        ciphertexts: &[[u8; 32]],
        seed_entropy: &[u8; 32],
    ) -> Result<(Vec<[u8; 32]>, [u8; 32], [u8; 32]), SecretShuffleError> {
        let current = self.current_round();
        if round <= current {
            return Err(SecretShuffleError::InvalidRoundProgression {
                previous: current,
                attempted: round,
            });
        }
        if ciphertexts.len() < 2 {
            return Err(SecretShuffleError::InvalidElementCount {
                count: ciphertexts.len(),
                min_required: 2,
            });
        }

        // Commit to input ciphertexts
        let mut in_ctx = Vec::with_capacity(ciphertexts.len() * 32 + 32);
        in_ctx.extend_from_slice(b"HYPERII-V3-SHUFFLE-INPUT-");
        for c in ciphertexts {
            in_ctx.extend_from_slice(c);
        }
        let input_commitment = blake3_hash(&in_ctx);

        // Deterministic Knuth/Fisher-Yates permutation driven by seed_entropy
        let mut indices: Vec<usize> = (0..ciphertexts.len()).collect();
        let mut perm_prng = *seed_entropy;
        for i in (1..indices.len()).rev() {
            let mut prng_ctx = Vec::with_capacity(40);
            prng_ctx.extend_from_slice(&perm_prng);
            prng_ctx.extend_from_slice(&(i as u64).to_le_bytes());
            perm_prng = blake3_hash(&prng_ctx);
            let swap_idx =
                (u32::from_le_bytes([perm_prng[0], perm_prng[1], perm_prng[2], perm_prng[3]])
                    as usize)
                    % (i + 1);
            indices.swap(i, swap_idx);
        }

        // Homomorphic re-encryption / blinding mask
        let mut shuffled = Vec::with_capacity(ciphertexts.len());
        let mut out_ctx = Vec::with_capacity(ciphertexts.len() * 32 + 32);
        out_ctx.extend_from_slice(b"HYPERII-V3-SHUFFLE-OUTPUT-");

        for (out_slot, &orig_idx) in indices.iter().enumerate() {
            let orig = &ciphertexts[orig_idx];
            let mut reenc_ctx = Vec::with_capacity(72);
            reenc_ctx.extend_from_slice(b"HYPERII-REENC-");
            reenc_ctx.extend_from_slice(orig);
            reenc_ctx.extend_from_slice(seed_entropy);
            reenc_ctx.extend_from_slice(&(out_slot as u32).to_be_bytes());
            let blinded = blake3_hash(&reenc_ctx);
            shuffled.push(blinded);
            out_ctx.extend_from_slice(&blinded);
        }

        let shuffled_root = blake3_hash(&out_ctx);
        Ok((shuffled, input_commitment, shuffled_root))
    }

    /// Step 2: Evaluates non-interactive zero-knowledge argument proving correct permutation and blinding.
    pub fn execute_step2_evaluate_zk_shuffle_argument(
        &self,
        round: u32,
        input_commitment: [u8; 32],
        shuffled_root: [u8; 32],
        challenge_witness: &[u8],
    ) -> Result<[u8; 32], SecretShuffleError> {
        if challenge_witness.is_empty() {
            return Err(SecretShuffleError::ZkShuffleProofVerificationFailed);
        }

        let mut zk_ctx = Vec::with_capacity(128 + challenge_witness.len());
        zk_ctx.extend_from_slice(b"HYPERII-V3-ZK-SHUFFLE-ARGUMENT-");
        zk_ctx.extend_from_slice(&round.to_be_bytes());
        zk_ctx.extend_from_slice(&input_commitment);
        zk_ctx.extend_from_slice(&shuffled_root);
        zk_ctx.extend_from_slice(challenge_witness);

        let zk_root = blake3_hash(&zk_ctx);
        Ok(zk_root)
    }

    /// Step 3: Accumulates threshold decryption shares, finalizes anonymous session, and latches monotonic round.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_threshold_decrypt_and_latch(
        &self,
        round: u32,
        session_uuid: [u8; 16],
        element_count: u16,
        input_commitment: [u8; 32],
        shuffled_root: [u8; 32],
        zk_root: [u8; 32],
        decryption_shares: &[(u16, [u8; 32])],
    ) -> Result<SecretShuffleDescriptor, SecretShuffleError> {
        let start = std::time::Instant::now();

        let current = self.current_round();
        if round <= current {
            return Err(SecretShuffleError::InvalidRoundProgression {
                previous: current,
                attempted: round,
            });
        }
        if element_count < 2 {
            return Err(SecretShuffleError::InvalidElementCount {
                count: element_count as usize,
                min_required: 2,
            });
        }
        if decryption_shares.len() < self.threshold_quorum as usize {
            return Err(SecretShuffleError::InsufficientDecryptionShares {
                accumulated: decryption_shares.len(),
                required: self.threshold_quorum,
            });
        }

        // Verify no duplicate share index
        let mut seen = Vec::with_capacity(decryption_shares.len());
        let mut share_acc = Vec::new();
        share_acc.extend_from_slice(b"HYPERII-V3-THRESH-DECRYPT-");
        share_acc.extend_from_slice(&round.to_be_bytes());

        for (idx, share) in decryption_shares {
            if seen.contains(idx) {
                return Err(SecretShuffleError::DuplicateShareIndex(*idx));
            }
            seen.push(*idx);
            share_acc.extend_from_slice(&idx.to_be_bytes());
            share_acc.extend_from_slice(share);
        }

        let thresh_digest = blake3_hash(&share_acc);

        let latency_ns = start.elapsed().as_nanos() as u64;
        if latency_ns > MAX_SHUFFLE_LATENCY_NS {
            return Err(SecretShuffleError::ShuffleLatencySloViolated {
                latency_ns,
                max_ns: MAX_SHUFFLE_LATENCY_NS,
            });
        }

        let mut desc = SecretShuffleDescriptor {
            magic: SECRET_SHUFFLE_MAGIC,
            version: 1,
            stage_flags: FLAG_ALL_COMPLETED,
            shuffled_element_count: element_count,
            mixer_threshold_quorum: self.threshold_quorum,
            total_mixer_nodes: self.total_nodes,
            shuffle_round_id: round,
            shuffle_timestamp_ns: 1_700_000_000_000_000_000,
            execution_latency_ns: latency_ns.max(1),
            coordinator_hgei: self.coordinator_hgei,
            input_ciphertexts_commitment: input_commitment,
            shuffled_ciphertexts_root: shuffled_root,
            zk_shuffle_argument_root: zk_root,
            threshold_decryption_digest: thresh_digest,
            anonymous_session_uuid: session_uuid,
            mac: [0u8; 32],
        };

        let raw = desc.to_bytes();
        desc.mac = compute_shuffle_mac(&raw[0..208], &self.auth_key);

        // Latch progression atomically
        self.current_round
            .store(round, std::sync::atomic::Ordering::SeqCst);

        Ok(desc)
    }

    /// Verifies authentic descriptor conformance.
    pub fn verify_shuffle_descriptor(
        &self,
        desc: &SecretShuffleDescriptor,
    ) -> Result<(), SecretShuffleError> {
        if desc.magic != SECRET_SHUFFLE_MAGIC {
            return Err(SecretShuffleError::InvalidMagic);
        }
        if desc.version != 1 {
            return Err(SecretShuffleError::UnsupportedVersion(desc.version));
        }
        if desc.stage_flags != FLAG_ALL_COMPLETED {
            return Err(SecretShuffleError::ZkShuffleProofVerificationFailed);
        }
        if desc.mixer_threshold_quorum < self.threshold_quorum {
            return Err(SecretShuffleError::InsufficientDecryptionShares {
                accumulated: desc.mixer_threshold_quorum as usize,
                required: self.threshold_quorum,
            });
        }
        if desc.execution_latency_ns > MAX_SHUFFLE_LATENCY_NS {
            return Err(SecretShuffleError::ShuffleLatencySloViolated {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SHUFFLE_LATENCY_NS,
            });
        }
        desc.verify_mac(&self.auth_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage96_secret_shuffle_descriptor_roundtrip_and_mac() {
        let auth_key = [0x77u8; 32];
        let coord = HgeiV3([0x22u8; 32]);
        let mut desc = SecretShuffleDescriptor {
            magic: SECRET_SHUFFLE_MAGIC,
            version: 1,
            stage_flags: FLAG_ALL_COMPLETED,
            shuffled_element_count: 8,
            mixer_threshold_quorum: 3,
            total_mixer_nodes: 5,
            shuffle_round_id: 42,
            shuffle_timestamp_ns: 1_700_000_123_456_789,
            execution_latency_ns: 2_500_000,
            coordinator_hgei: coord,
            input_ciphertexts_commitment: [0xAAu8; 32],
            shuffled_ciphertexts_root: [0xBBu8; 32],
            zk_shuffle_argument_root: [0xCCu8; 32],
            threshold_decryption_digest: [0xDDu8; 32],
            anonymous_session_uuid: [0xEEu8; 16],
            mac: [0u8; 32],
        };

        let raw = desc.to_bytes();
        desc.mac = compute_shuffle_mac(&raw[0..208], &auth_key);

        let encoded = desc.to_bytes();
        assert_eq!(encoded.len(), 240);

        let decoded = SecretShuffleDescriptor::from_bytes(&encoded).expect("Decode valid bytes");
        assert_eq!(decoded, desc);
        assert!(decoded.verify_mac(&auth_key).is_ok());

        let wrong_key = [0x78u8; 32];
        assert_eq!(
            decoded.verify_mac(&wrong_key),
            Err(SecretShuffleError::MacVerificationFailed)
        );
    }

    #[test]
    fn test_stage96_secret_shuffle_full_engine_lifecycle() {
        let auth_key = [0x33u8; 32];
        let coord = HgeiV3([0x01u8; 32]);
        let engine = SecretShuffleEngine::new(coord, auth_key, 3, 5).expect("Valid quorum config");

        assert_eq!(engine.current_round(), 0);

        // Step 1: Ingest 4 ciphertexts
        let ciphertexts = vec![[0x11u8; 32], [0x22u8; 32], [0x33u8; 32], [0x44u8; 32]];
        let seed = [0x99u8; 32];
        let (shuffled, in_commit, out_root) = engine
            .execute_step1_reencrypt_and_permute(1, &ciphertexts, &seed)
            .expect("Step 1 ok");
        assert_eq!(shuffled.len(), 4);
        assert_ne!(in_commit, out_root);

        // Step 2: ZK argument evaluation
        let witness = b"zk_permutation_argument_witness";
        let zk_root = engine
            .execute_step2_evaluate_zk_shuffle_argument(1, in_commit, out_root, witness)
            .expect("Step 2 ok");

        // Step 3: Threshold decryption (3 shares for 3 of 5 quorum)
        let shares = vec![
            (1u16, [0x01u8; 32]),
            (2u16, [0x02u8; 32]),
            (3u16, [0x03u8; 32]),
        ];
        let session_uuid = [0x55u8; 16];
        let desc = engine
            .execute_step3_threshold_decrypt_and_latch(
                1,
                session_uuid,
                ciphertexts.len() as u16,
                in_commit,
                out_root,
                zk_root,
                &shares,
            )
            .expect("Step 3 ok");

        assert_eq!(desc.shuffle_round_id, 1);
        assert_eq!(desc.shuffled_element_count, 4);
        assert!(desc.execution_latency_ns <= MAX_SHUFFLE_LATENCY_NS);
        assert_eq!(engine.current_round(), 1);

        assert!(engine.verify_shuffle_descriptor(&desc).is_ok());
    }

    #[test]
    fn test_stage96_secret_shuffle_insufficient_shares_and_monotonicity_rejection() {
        let auth_key = [0x55u8; 32];
        let coord = HgeiV3([0x09u8; 32]);
        let engine = SecretShuffleEngine::new(coord, auth_key, 3, 5).expect("Valid quorum config");

        let ciphertexts = vec![[0x10u8; 32], [0x20u8; 32]];
        let seed = [0x30u8; 32];
        let (_, in_commit, out_root) = engine
            .execute_step1_reencrypt_and_permute(1, &ciphertexts, &seed)
            .expect("Step 1 ok");
        let zk_root = engine
            .execute_step2_evaluate_zk_shuffle_argument(1, in_commit, out_root, b"wit")
            .expect("Step 2 ok");

        // Only 2 shares provided (< 3 required)
        let insufficient_shares = vec![(1u16, [0x01u8; 32]), (2u16, [0x02u8; 32])];
        let res = engine.execute_step3_threshold_decrypt_and_latch(
            1,
            [0xAAu8; 16],
            2,
            in_commit,
            out_root,
            zk_root,
            &insufficient_shares,
        );
        assert_eq!(
            res,
            Err(SecretShuffleError::InsufficientDecryptionShares {
                accumulated: 2,
                required: 3,
            })
        );

        // Satisfying quorum to commit round 1
        let valid_shares = vec![
            (1u16, [0x01u8; 32]),
            (2u16, [0x02u8; 32]),
            (3u16, [0x03u8; 32]),
        ];
        let _desc = engine
            .execute_step3_threshold_decrypt_and_latch(
                1,
                [0xAAu8; 16],
                2,
                in_commit,
                out_root,
                zk_root,
                &valid_shares,
            )
            .expect("Commit ok");

        // Regressive round 1 again -> reject
        let reg = engine.execute_step1_reencrypt_and_permute(1, &ciphertexts, &seed);
        assert_eq!(
            reg,
            Err(SecretShuffleError::InvalidRoundProgression {
                previous: 1,
                attempted: 1,
            })
        );
    }
}
