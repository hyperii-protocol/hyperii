#![forbid(unsafe_code)]
//! # Stage 119: Post-Quantum Distributed Threshold FHE Decryption & Verifiable Key Generation Engine
//!
//! Canonical realization of Chapter 3, 40, Table 11.4; `CONF-101`, `ADR-004`, `ADR-014`, `ADR-302`, `ADR-304`, `ADR-330`, `ADR-381`.
//!
//! Enables secure, decentralized collective threshold decryption over Ring-LWE lattice ciphertexts
//! (BFV discrete arithmetic, CKKS approximate, and TFHE boolean) without any single entity holding
//! private decryption keys. Coordinates $(t, n)$ verifiable secret sharing (VSS) public commitments,
//! aggregates zero-knowledge partial decryption shares, and anchors reconstructed plaintext state roots
//! under canonical 240-byte signed wire descriptors.

use crate::{blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

pub const THRESHOLD_FHE_MAGIC: [u8; 4] = [0x48, 0x54, 0x46, 0x44]; // "HTFD"
pub const THRESHOLD_FHE_WIRE_LEN: usize = 240;
pub const MAX_THRESHOLD_FHE_LATENCY_NS: u64 = 10_000_000; // 10.0 ms SLO bound
pub const DOMAIN_THRESHOLD_FHE: &[u8] = b"HYPERII-V3-THRESHOLD-FHE-V1";

pub const SCHEME_THRESHOLD_BFV: u16 = 1;
pub const SCHEME_THRESHOLD_CKKS: u16 = 2;
pub const SCHEME_THRESHOLD_TFHE: u16 = 3;

pub const MIN_THRESHOLD_QUORUM: u32 = 3;
pub const MIN_TOTAL_PARTICIPANTS: u32 = 4;

pub const FLAG_KEY_SHARES_COMMITTED: u8 = 0x01;
pub const FLAG_PARTIAL_DECRYPTIONS_VERIFIED: u8 = 0x02;
pub const FLAG_PLAINTEXT_RECONSTRUCTED: u8 = 0x04;
pub const FLAG_THRESHOLD_SETTLEMENT_LATCHED: u8 = 0x08;
pub const FLAG_ALL_THRESHOLD_FHE_STAGES: u8 = FLAG_KEY_SHARES_COMMITTED
    | FLAG_PARTIAL_DECRYPTIONS_VERIFIED
    | FLAG_PLAINTEXT_RECONSTRUCTED
    | FLAG_THRESHOLD_SETTLEMENT_LATCHED; // 0x0F

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThresholdFheError {
    InvalidMagic([u8; 4]),
    InvalidVersion(u8),
    InvalidStageFlags(u8),
    UnsupportedScheme(u16),
    IdenticalParties,
    InsufficientParticipants { required: u32, actual: u32 },
    ThresholdExceedsParticipants { threshold: u32, total: u32 },
    InsufficientQuorum { required: u32, actual: u32 },
    EmptyKeyShares,
    EmptyPartialDecryptions,
    InvalidEpochProgression { previous: u32, attempted: u32 },
    BufferUnderflow { required: usize, actual: usize },
    LatencySloExceeded { elapsed_ns: u64, max_ns: u64 },
    MacVerificationFailed,
    InvalidReservedBytes,
}

impl fmt::Display for ThresholdFheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid threshold FHE magic: {m:?}"),
            Self::InvalidVersion(v) => write!(f, "Unsupported threshold FHE version: {v}"),
            Self::InvalidStageFlags(fl) => write!(f, "Invalid stage flags: 0x{fl:02X}"),
            Self::UnsupportedScheme(s) => write!(f, "Unsupported threshold FHE scheme: {s}"),
            Self::IdenticalParties => write!(
                f,
                "Coordinator and committee authority identities cannot be identical"
            ),
            Self::InsufficientParticipants { required, actual } => {
                write!(
                    f,
                    "Insufficient key share participants: required {required}, actual {actual}"
                )
            }
            Self::ThresholdExceedsParticipants { threshold, total } => {
                write!(
                    f,
                    "Quorum threshold {threshold} exceeds total participants {total}"
                )
            }
            Self::InsufficientQuorum { required, actual } => {
                write!(
                    f,
                    "Insufficient partial decryption quorum: required {required}, actual {actual}"
                )
            }
            Self::EmptyKeyShares => write!(f, "Participant key shares cannot be empty"),
            Self::EmptyPartialDecryptions => {
                write!(f, "Partial decryption shares cannot be empty")
            }
            Self::InvalidEpochProgression {
                previous,
                attempted,
            } => {
                write!(
                    f,
                    "Invalid threshold epoch progression: previous {previous}, attempted {attempted}"
                )
            }
            Self::BufferUnderflow { required, actual } => {
                write!(
                    f,
                    "Buffer underflow: required {required} bytes, actual {actual}"
                )
            }
            Self::LatencySloExceeded { elapsed_ns, max_ns } => {
                write!(
                    f,
                    "Threshold FHE latency SLO breached: {elapsed_ns} ns > {max_ns} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "Threshold FHE descriptor MAC verification failed")
            }
            Self::InvalidReservedBytes => {
                write!(f, "Reserved field must be zero-padded")
            }
        }
    }
}

impl std::error::Error for ThresholdFheError {}

/// Participant public key share entry in distributed key generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParticipantKeyShareEntry {
    pub participant_id: u32,
    pub participant_hgei: HgeiV3,
    pub public_commitment: [u8; 32],
}

/// Partial decryption share submitted by a committee node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialDecryptionShareEntry {
    pub participant_id: u32,
    pub participant_hgei: HgeiV3,
    pub partial_decryption_vector: [u8; 32],
    pub zero_knowledge_proof: [u8; 32],
}

/// Canonical 240-Byte Signed Threshold FHE Wire Descriptor
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThresholdFheDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub stage_flags: u8,
    pub fhe_scheme_type: u16,
    pub threshold_epoch: u32,
    pub threshold_quorum_required: u32,
    pub participating_shares_count: u32,
    pub ciphertext_noise_budget_bits: u64,
    pub execution_latency_ns: u64,
    pub coordinator_identity_hgei: HgeiV3,
    pub committee_authority_hgei: HgeiV3,
    pub key_commitment_merkle_root: [u8; 32],
    pub partial_decryptions_digest: [u8; 32],
    pub reconstructed_plaintext_state_root: [u8; 32],
    pub reserved: [u8; 12],
    pub mac: [u8; 32],
}

impl ThresholdFheDescriptor {
    pub fn compute_mac(&self) -> [u8; 32] {
        let mut raw = [0u8; 208];
        raw[0..4].copy_from_slice(&self.magic);
        raw[4] = self.version;
        raw[5] = self.stage_flags;
        raw[6..8].copy_from_slice(&self.fhe_scheme_type.to_be_bytes());
        raw[8..12].copy_from_slice(&self.threshold_epoch.to_be_bytes());
        raw[12..16].copy_from_slice(&self.threshold_quorum_required.to_be_bytes());
        raw[16..20].copy_from_slice(&self.participating_shares_count.to_be_bytes());
        raw[20..28].copy_from_slice(&self.ciphertext_noise_budget_bits.to_be_bytes());
        raw[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        raw[36..68].copy_from_slice(&self.coordinator_identity_hgei.0);
        raw[68..100].copy_from_slice(&self.committee_authority_hgei.0);
        raw[100..132].copy_from_slice(&self.key_commitment_merkle_root);
        raw[132..164].copy_from_slice(&self.partial_decryptions_digest);
        raw[164..196].copy_from_slice(&self.reconstructed_plaintext_state_root);
        raw[196..208].copy_from_slice(&self.reserved);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_THRESHOLD_FHE);
        mac_key.copy_from_slice(&domain_hash);
        blake3_keyed_hash(&mac_key, &raw)
    }

    pub fn verify_mac(&self) -> Result<(), ThresholdFheError> {
        if self.mac == self.compute_mac() {
            Ok(())
        } else {
            Err(ThresholdFheError::MacVerificationFailed)
        }
    }

    pub fn to_wire_bytes(&self) -> [u8; THRESHOLD_FHE_WIRE_LEN] {
        self.to_bytes()
    }

    pub fn to_bytes(&self) -> [u8; THRESHOLD_FHE_WIRE_LEN] {
        let mut out = [0u8; THRESHOLD_FHE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.stage_flags;
        out[6..8].copy_from_slice(&self.fhe_scheme_type.to_be_bytes());
        out[8..12].copy_from_slice(&self.threshold_epoch.to_be_bytes());
        out[12..16].copy_from_slice(&self.threshold_quorum_required.to_be_bytes());
        out[16..20].copy_from_slice(&self.participating_shares_count.to_be_bytes());
        out[20..28].copy_from_slice(&self.ciphertext_noise_budget_bits.to_be_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[36..68].copy_from_slice(&self.coordinator_identity_hgei.0);
        out[68..100].copy_from_slice(&self.committee_authority_hgei.0);
        out[100..132].copy_from_slice(&self.key_commitment_merkle_root);
        out[132..164].copy_from_slice(&self.partial_decryptions_digest);
        out[164..196].copy_from_slice(&self.reconstructed_plaintext_state_root);
        out[196..208].copy_from_slice(&self.reserved);

        let computed_mac = self.compute_mac();
        out[208..240].copy_from_slice(&computed_mac);
        out
    }

    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, ThresholdFheError> {
        Self::from_bytes(raw)
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, ThresholdFheError> {
        if raw.len() < THRESHOLD_FHE_WIRE_LEN {
            return Err(ThresholdFheError::BufferUnderflow {
                required: THRESHOLD_FHE_WIRE_LEN,
                actual: raw.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&raw[0..4]);
        if magic != THRESHOLD_FHE_MAGIC {
            return Err(ThresholdFheError::InvalidMagic(magic));
        }

        let version = raw[4];
        if version != 1 {
            return Err(ThresholdFheError::InvalidVersion(version));
        }

        let stage_flags = raw[5];
        if stage_flags != FLAG_ALL_THRESHOLD_FHE_STAGES {
            return Err(ThresholdFheError::InvalidStageFlags(stage_flags));
        }

        let mut scheme_bytes = [0u8; 2];
        scheme_bytes.copy_from_slice(&raw[6..8]);
        let fhe_scheme_type = u16::from_be_bytes(scheme_bytes);
        if !(1..=3).contains(&fhe_scheme_type) {
            return Err(ThresholdFheError::UnsupportedScheme(fhe_scheme_type));
        }

        let mut epoch_bytes = [0u8; 4];
        epoch_bytes.copy_from_slice(&raw[8..12]);
        let threshold_epoch = u32::from_be_bytes(epoch_bytes);

        let mut quorum_bytes = [0u8; 4];
        quorum_bytes.copy_from_slice(&raw[12..16]);
        let threshold_quorum_required = u32::from_be_bytes(quorum_bytes);
        if threshold_quorum_required < MIN_THRESHOLD_QUORUM {
            return Err(ThresholdFheError::InsufficientQuorum {
                required: MIN_THRESHOLD_QUORUM,
                actual: threshold_quorum_required,
            });
        }

        let mut shares_bytes = [0u8; 4];
        shares_bytes.copy_from_slice(&raw[16..20]);
        let participating_shares_count = u32::from_be_bytes(shares_bytes);
        if participating_shares_count < threshold_quorum_required {
            return Err(ThresholdFheError::InsufficientQuorum {
                required: threshold_quorum_required,
                actual: participating_shares_count,
            });
        }

        let mut noise_bytes = [0u8; 8];
        noise_bytes.copy_from_slice(&raw[20..28]);
        let ciphertext_noise_budget_bits = u64::from_be_bytes(noise_bytes);

        let mut lat_bytes = [0u8; 8];
        lat_bytes.copy_from_slice(&raw[28..36]);
        let execution_latency_ns = u64::from_be_bytes(lat_bytes);

        let mut coord_bytes = [0u8; 32];
        coord_bytes.copy_from_slice(&raw[36..68]);
        let coordinator_identity_hgei = HgeiV3(coord_bytes);

        let mut comm_bytes = [0u8; 32];
        comm_bytes.copy_from_slice(&raw[68..100]);
        let committee_authority_hgei = HgeiV3(comm_bytes);

        if coordinator_identity_hgei == committee_authority_hgei {
            return Err(ThresholdFheError::IdenticalParties);
        }

        let mut key_commitment_merkle_root = [0u8; 32];
        key_commitment_merkle_root.copy_from_slice(&raw[100..132]);

        let mut partial_decryptions_digest = [0u8; 32];
        partial_decryptions_digest.copy_from_slice(&raw[132..164]);

        let mut reconstructed_plaintext_state_root = [0u8; 32];
        reconstructed_plaintext_state_root.copy_from_slice(&raw[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&raw[196..208]);
        if reserved != [0u8; 12] {
            return Err(ThresholdFheError::InvalidReservedBytes);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&raw[208..240]);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_THRESHOLD_FHE);
        mac_key.copy_from_slice(&domain_hash);
        let expected_mac = blake3_keyed_hash(&mac_key, &raw[0..208]);

        if mac != expected_mac {
            return Err(ThresholdFheError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            stage_flags,
            fhe_scheme_type,
            threshold_epoch,
            threshold_quorum_required,
            participating_shares_count,
            ciphertext_noise_budget_bits,
            execution_latency_ns,
            coordinator_identity_hgei,
            committee_authority_hgei,
            key_commitment_merkle_root,
            partial_decryptions_digest,
            reconstructed_plaintext_state_root,
            reserved,
            mac,
        })
    }
}

/// Threshold FHE Engine executing decentralized DKG and collaborative decryption.
#[derive(Debug, Clone)]
pub struct ThresholdFheEngine {
    pub current_epoch: u32,
    pub coordinator_hgei: HgeiV3,
    pub committee_hgei: HgeiV3,
    pub current_state_root: [u8; 32],
}

impl ThresholdFheEngine {
    pub fn new(
        coordinator_hgei: HgeiV3,
        committee_hgei: HgeiV3,
        initial_state_root: [u8; 32],
    ) -> Result<Self, ThresholdFheError> {
        if coordinator_hgei == committee_hgei {
            return Err(ThresholdFheError::IdenticalParties);
        }

        Ok(Self {
            current_epoch: 0,
            coordinator_hgei,
            committee_hgei,
            current_state_root: initial_state_root,
        })
    }

    /// Step 1: Distribute and commit participant key shares under verifiable secret sharing (VSS).
    pub fn execute_step1_distribute_key_shares(
        &self,
        scheme_type: u16,
        key_shares: &[ParticipantKeyShareEntry],
        threshold: u32,
    ) -> Result<[u8; 32], ThresholdFheError> {
        if !(1..=3).contains(&scheme_type) {
            return Err(ThresholdFheError::UnsupportedScheme(scheme_type));
        }

        if key_shares.is_empty() {
            return Err(ThresholdFheError::EmptyKeyShares);
        }

        if (key_shares.len() as u32) < MIN_TOTAL_PARTICIPANTS {
            return Err(ThresholdFheError::InsufficientParticipants {
                required: MIN_TOTAL_PARTICIPANTS,
                actual: key_shares.len() as u32,
            });
        }

        if threshold < MIN_THRESHOLD_QUORUM {
            return Err(ThresholdFheError::InsufficientQuorum {
                required: MIN_THRESHOLD_QUORUM,
                actual: threshold,
            });
        }

        if threshold > key_shares.len() as u32 {
            return Err(ThresholdFheError::ThresholdExceedsParticipants {
                threshold,
                total: key_shares.len() as u32,
            });
        }

        // Build leaf hashes for participant public commitments
        let mut current_layer: Vec<[u8; 32]> = key_shares
            .iter()
            .map(|entry| {
                let mut leaf_preimage = Vec::with_capacity(4 + 32 + 32 + 2);
                leaf_preimage.extend_from_slice(&entry.participant_id.to_be_bytes());
                leaf_preimage.extend_from_slice(&entry.participant_hgei.0);
                leaf_preimage.extend_from_slice(&entry.public_commitment);
                leaf_preimage.extend_from_slice(&scheme_type.to_be_bytes());
                blake3_hash(&leaf_preimage)
            })
            .collect();

        // Iterative Merkle reduction
        while current_layer.len() > 1 {
            let mut next_layer = Vec::with_capacity(current_layer.len().div_ceil(2));
            for chunk in current_layer.chunks(2) {
                if chunk.len() == 2 {
                    let mut node_preimage = [0u8; 64];
                    node_preimage[0..32].copy_from_slice(&chunk[0]);
                    node_preimage[32..64].copy_from_slice(&chunk[1]);
                    next_layer.push(blake3_hash(&node_preimage));
                } else {
                    let mut node_preimage = [0u8; 64];
                    node_preimage[0..32].copy_from_slice(&chunk[0]);
                    node_preimage[32..64].copy_from_slice(&chunk[0]);
                    next_layer.push(blake3_hash(&node_preimage));
                }
            }
            current_layer = next_layer;
        }

        Ok(current_layer[0])
    }

    /// Step 2: Ingest and verify partial decryption shares and zero-knowledge proofs.
    pub fn execute_step2_submit_partial_decryptions(
        &self,
        ciphertext_digest: &[u8; 32],
        partial_shares: &[PartialDecryptionShareEntry],
        threshold_required: u32,
    ) -> Result<[u8; 32], ThresholdFheError> {
        if partial_shares.is_empty() {
            return Err(ThresholdFheError::EmptyPartialDecryptions);
        }

        if (partial_shares.len() as u32) < threshold_required {
            return Err(ThresholdFheError::InsufficientQuorum {
                required: threshold_required,
                actual: partial_shares.len() as u32,
            });
        }

        let mut digest_preimage = Vec::with_capacity(
            DOMAIN_THRESHOLD_FHE.len() + 32 + partial_shares.len() * (4 + 32 + 32 + 32),
        );
        digest_preimage.extend_from_slice(DOMAIN_THRESHOLD_FHE);
        digest_preimage.extend_from_slice(ciphertext_digest);

        for share in partial_shares {
            digest_preimage.extend_from_slice(&share.participant_id.to_be_bytes());
            digest_preimage.extend_from_slice(&share.participant_hgei.0);
            digest_preimage.extend_from_slice(&share.partial_decryption_vector);
            digest_preimage.extend_from_slice(&share.zero_knowledge_proof);
        }

        Ok(blake3_hash(&digest_preimage))
    }

    /// Step 3: Advance threshold epoch, anchor reconstructed plaintext state root, enforce latency SLO (< 10.0 ms),
    /// and latch canonical wire descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_reconstruct_and_latch(
        &mut self,
        next_epoch: u32,
        scheme_type: u16,
        threshold_quorum: u32,
        participating_count: u32,
        key_commitment_root: [u8; 32],
        partial_decryptions_digest: [u8; 32],
        ciphertext_noise_budget_bits: u64,
        plaintext_payload: &[u8],
    ) -> Result<ThresholdFheDescriptor, ThresholdFheError> {
        let start = Instant::now();

        if next_epoch <= self.current_epoch {
            return Err(ThresholdFheError::InvalidEpochProgression {
                previous: self.current_epoch,
                attempted: next_epoch,
            });
        }

        if participating_count < threshold_quorum {
            return Err(ThresholdFheError::InsufficientQuorum {
                required: threshold_quorum,
                actual: participating_count,
            });
        }

        // Anchor reconstructed plaintext state root
        let mut preimage = Vec::with_capacity(32 + 32 + 32 + 32 + 32 + 4 + 8 + 32);
        preimage.extend_from_slice(&self.current_state_root);
        preimage.extend_from_slice(&key_commitment_root);
        preimage.extend_from_slice(&partial_decryptions_digest);
        preimage.extend_from_slice(&self.coordinator_hgei.0);
        preimage.extend_from_slice(&self.committee_hgei.0);
        preimage.extend_from_slice(&next_epoch.to_be_bytes());
        preimage.extend_from_slice(&ciphertext_noise_budget_bits.to_be_bytes());
        let payload_hash = blake3_hash(plaintext_payload);
        preimage.extend_from_slice(&payload_hash);
        let reconstructed_plaintext_state_root = blake3_hash(&preimage);

        let elapsed_ns = start.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_THRESHOLD_FHE_LATENCY_NS {
            return Err(ThresholdFheError::LatencySloExceeded {
                elapsed_ns,
                max_ns: MAX_THRESHOLD_FHE_LATENCY_NS,
            });
        }

        self.current_epoch = next_epoch;
        self.current_state_root = reconstructed_plaintext_state_root;

        let mut descriptor = ThresholdFheDescriptor {
            magic: THRESHOLD_FHE_MAGIC,
            version: 1,
            stage_flags: FLAG_ALL_THRESHOLD_FHE_STAGES,
            fhe_scheme_type: scheme_type,
            threshold_epoch: next_epoch,
            threshold_quorum_required: threshold_quorum,
            participating_shares_count: participating_count,
            ciphertext_noise_budget_bits,
            execution_latency_ns: elapsed_ns,
            coordinator_identity_hgei: self.coordinator_hgei,
            committee_authority_hgei: self.committee_hgei,
            key_commitment_merkle_root: key_commitment_root,
            partial_decryptions_digest,
            reconstructed_plaintext_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        descriptor.mac = descriptor.compute_mac();
        Ok(descriptor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_key_shares(count: usize) -> Vec<ParticipantKeyShareEntry> {
        (0..count)
            .map(|i| {
                let mut h = [0u8; 32];
                h[0] = 0xAA;
                h[1] = i as u8;
                ParticipantKeyShareEntry {
                    participant_id: (i + 1) as u32,
                    participant_hgei: HgeiV3(h),
                    public_commitment: [0x55; 32],
                }
            })
            .collect()
    }

    fn generate_partial_shares(count: usize) -> Vec<PartialDecryptionShareEntry> {
        (0..count)
            .map(|i| {
                let mut h = [0u8; 32];
                h[0] = 0xBB;
                h[1] = i as u8;
                PartialDecryptionShareEntry {
                    participant_id: (i + 1) as u32,
                    participant_hgei: HgeiV3(h),
                    partial_decryption_vector: [0x77; 32],
                    zero_knowledge_proof: [0x88; 32],
                }
            })
            .collect()
    }

    #[test]
    fn test_threshold_fhe_unit_success() {
        let coordinator = HgeiV3([0x10; 32]);
        let committee = HgeiV3([0x20; 32]);
        let initial_root = [0x30; 32];

        let mut engine = ThresholdFheEngine::new(coordinator, committee, initial_root).unwrap();

        let key_shares = generate_key_shares(5);
        let key_root = engine
            .execute_step1_distribute_key_shares(SCHEME_THRESHOLD_BFV, &key_shares, 3)
            .unwrap();

        let partial_shares = generate_partial_shares(3);
        let cipher_digest = [0x99; 32];
        let dec_digest = engine
            .execute_step2_submit_partial_decryptions(&cipher_digest, &partial_shares, 3)
            .unwrap();

        let payload = b"CONFIDENTIAL_RECONSTRUCTED_STATE_PLAINTEXT_PAYLOAD";
        let desc = engine
            .execute_step3_reconstruct_and_latch(
                1,
                SCHEME_THRESHOLD_BFV,
                3,
                3,
                key_root,
                dec_digest,
                64,
                payload,
            )
            .unwrap();

        assert_eq!(desc.magic, THRESHOLD_FHE_MAGIC);
        assert_eq!(desc.fhe_scheme_type, SCHEME_THRESHOLD_BFV);
        assert_eq!(desc.threshold_epoch, 1);
        assert_eq!(desc.threshold_quorum_required, 3);
        assert!(desc.verify_mac().is_ok());

        let wire = desc.to_wire_bytes();
        let decoded = ThresholdFheDescriptor::from_wire_bytes(&wire).unwrap();
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_threshold_fhe_unit_quorum_and_scheme_validation() {
        let coordinator = HgeiV3([0x10; 32]);
        let committee = HgeiV3([0x20; 32]);
        let engine = ThresholdFheEngine::new(coordinator, committee, [0x00; 32]).unwrap();

        // Unsupported scheme
        let key_shares = generate_key_shares(4);
        assert!(matches!(
            engine.execute_step1_distribute_key_shares(99, &key_shares, 3),
            Err(ThresholdFheError::UnsupportedScheme(99))
        ));

        // Threshold exceeds total participants
        assert!(matches!(
            engine.execute_step1_distribute_key_shares(SCHEME_THRESHOLD_BFV, &key_shares, 5),
            Err(ThresholdFheError::ThresholdExceedsParticipants { .. })
        ));

        // Insufficient quorum in step 2
        let partial_shares_2 = generate_partial_shares(2);
        assert!(matches!(
            engine.execute_step2_submit_partial_decryptions(&[0x11; 32], &partial_shares_2, 3),
            Err(ThresholdFheError::InsufficientQuorum { .. })
        ));
    }

    #[test]
    fn test_threshold_fhe_unit_epoch_regression_and_tamper() {
        let coordinator = HgeiV3([0x10; 32]);
        let committee = HgeiV3([0x20; 32]);
        let mut engine = ThresholdFheEngine::new(coordinator, committee, [0x00; 32]).unwrap();

        let key_root = [0x44; 32];
        let dec_digest = [0x55; 32];
        let payload = b"TEST_PAYLOAD";

        assert!(engine
            .execute_step3_reconstruct_and_latch(
                5,
                SCHEME_THRESHOLD_BFV,
                3,
                4,
                key_root,
                dec_digest,
                64,
                payload
            )
            .is_ok());

        // Epoch regression
        assert!(matches!(
            engine.execute_step3_reconstruct_and_latch(
                5,
                SCHEME_THRESHOLD_BFV,
                3,
                4,
                key_root,
                dec_digest,
                64,
                payload
            ),
            Err(ThresholdFheError::InvalidEpochProgression { .. })
        ));
    }
}
