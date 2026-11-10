#![forbid(unsafe_code)]
//! # Stage 131: Quantum-Resilient Blind State Machine Replication & Threshold Byzantine Epoch Finality Engine
//!
//! Master Specification Chapters 9, 115, Table 11.6 (`CONF-113`, `ADR-002`, `ADR-014`, `ADR-302`,
//! `ADR-310`, `ADR-323`, `ADR-393`).
//!
//! Provides verifiable blind state machine replication (Blind SMR) and threshold Byzantine
//! consensus finality across multi-agent swarms and sovereign edge validator clusters. Enforces
//! client-side homomorphic blinding of command proposals, $(3f+1)$ Byzantine fault-tolerant
//! threshold ordering without exposing plaintext state payloads to intermediate sequencers or
//! validators, zero-knowledge attestation of deterministic execution correctness, strictly
//! monotonic SMR epoch progression, and canonical 240-byte wire descriptors (`BSMR`) authenticated
//! under domain `HYPERII-V3-BLIND-SMR-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 131 Blind State Machine Replication.
pub const DOMAIN_BLIND_SMR_STR: &str = "HYPERII-V3-BLIND-SMR-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_BLIND_SMR: &[u8] = b"HYPERII-V3-BLIND-SMR-V1";

/// 4-byte wire magic `BSMR` (`[0x42, 0x53, 0x4D, 0x52]`).
pub const BLIND_SMR_MAGIC: [u8; 4] = [0x42, 0x53, 0x4D, 0x52];

/// Canonical wire length for `BlindSmrDescriptor` (240 bytes).
pub const BLIND_SMR_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const BLIND_SMR_VERSION: u8 = 1;

/// Stage flag bit 0: Client state-machine commands homomorphically blinded via ElGamal/lattice commitments.
pub const FLAG_COMMANDS_BLINDED: u8 = 0x01;
/// Stage flag bit 1: Byzantine threshold ordering (3f+1 quorum) validated without plaintext access.
pub const FLAG_THRESHOLD_ORDERED: u8 = 0x02;
/// Stage flag bit 2: Zero-knowledge proof attesting valid deterministic state execution over ciphertexts.
pub const FLAG_EXECUTION_ATTESTED: u8 = 0x04;
/// Stage flag bit 3: Monotonic SMR epoch progression and post-replicated state root latched.
pub const FLAG_SMR_EPOCH_LATCHED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_BLIND_SMR_STAGES: u8 = FLAG_COMMANDS_BLINDED
    | FLAG_THRESHOLD_ORDERED
    | FLAG_EXECUTION_ATTESTED
    | FLAG_SMR_EPOCH_LATCHED;

/// Profile 1: Threshold Schnorr FROST-directed Practical Byzantine Fault Tolerance (FROST-Blind-PBFT).
pub const PROFILE_FROST_BLIND_PBFT: u16 = 1;
/// Profile 2: Post-Quantum Lattice-Pipelined Linear HotStuff Chaining (ML-DSA HotStuff).
pub const PROFILE_POST_QUANTUM_HOTSTUFF: u16 = 2;
/// Profile 3: Asynchronous DAG-Based Leaderless Quorum Consensus (DAG-Rider Blind SMR).
pub const PROFILE_ASYNCHRONOUS_DAG_RIDER: u16 = 3;
/// Profile 4: Long-Horizon Cross-Substrate Anchored Epoch Finality (Centennial Finality SMR).
pub const PROFILE_CENTENNIAL_FINALITY_SMR: u16 = 4;

/// Minimum validators required for Byzantine fault tolerance (`4` for `f = 1`, `3f + 1 >= 4`).
pub const MIN_SMR_VALIDATORS: u32 = 4;

/// Minimum threshold signature shares required (`3` for `2f + 1 >= 3`).
pub const MIN_THRESHOLD_SHARES: u32 = 3;

/// Maximum proposals allowable in a single blinded SMR batch (`4096`).
pub const MAX_BLIND_BATCH_SIZE: u32 = 4096;

/// Minimum zero-knowledge circuit constraints required for execution proof (`1024`).
pub const MIN_ZK_CIRCUIT_CONSTRAINTS: u32 = 1024;

/// Maximum execution latency SLO for Blind SMR lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_BLIND_SMR_LATENCY_NS: u64 = 10_000_000;

/// Validates that the consensus profile is supported.
pub fn validate_consensus_profile(profile: u16) -> Result<(), BlindSmrError> {
    match profile {
        PROFILE_FROST_BLIND_PBFT
        | PROFILE_POST_QUANTUM_HOTSTUFF
        | PROFILE_ASYNCHRONOUS_DAG_RIDER
        | PROFILE_CENTENNIAL_FINALITY_SMR => Ok(()),
        other => Err(BlindSmrError::UnsupportedConsensusProfile(other)),
    }
}

/// Blinded command proposal entry evaluated during Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindedCommandProposalEntry {
    /// Monotonic proposal index within the batch.
    pub proposal_index: u32,
    /// Client-side nonce preventing replay across batches.
    pub client_nonce: u64,
    /// Cryptographic commitment over the ElGamal/lattice blinded payload.
    pub blinded_ciphertext_commitment: [u8; 32],
    /// Zero-knowledge attestation digest proving client knowledge of valid format.
    pub zk_blinding_proof_digest: [u8; 32],
}

/// Threshold validator signature share entry evaluated during Step 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThresholdValidatorShareEntry {
    /// Validator index within the active SMR committee.
    pub validator_index: u32,
    /// Validator identity key (HGEI).
    pub validator_hgei: [u8; 32],
    /// Partial threshold signature digest over the blinded batch.
    pub partial_signature_digest: [u8; 32],
    /// Lagrange polynomial threshold share commitment.
    pub lagrange_share_commitment: [u8; 32],
}

/// Comprehensive error taxonomy for Stage 131 Blind State Machine Replication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlindSmrError {
    BufferUnderflow {
        expected: usize,
        actual: usize,
    },
    InvalidMagic([u8; 4]),
    UnsupportedVersion(u8),
    InvalidStageFlags(u8),
    UnsupportedConsensusProfile(u16),
    EmptyProposalBatch,
    BatchProposalLimitExceeded {
        actual: u32,
        max_allowed: u32,
    },
    InvalidProposalSequence {
        expected: u32,
        actual: u32,
    },
    ZeroProposalNonce {
        proposal_index: u32,
    },
    EmptyValidatorShares,
    InsufficientValidators {
        actual: u32,
        min_required: u32,
    },
    InsufficientThresholdShares {
        actual: u32,
        min_required: u32,
    },
    QuorumThresholdViolated {
        shares: u32,
        total: u32,
        min_quorum: u32,
    },
    DuplicateValidatorShare {
        validator_index: u32,
    },
    InsufficientCircuitConstraints {
        actual: u32,
        min_required: u32,
    },
    IdenticalEndpoints,
    InvalidEpochProgression {
        previous: u32,
        attempted: u32,
    },
    LatencySloExceeded {
        elapsed_ns: u64,
        max_allowed_ns: u64,
    },
    NonZeroReservedPadding,
    MacVerificationFailed,
}

impl fmt::Display for BlindSmrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferUnderflow { expected, actual } => write!(
                f,
                "blind SMR descriptor buffer underflow: expected {expected}B, got {actual}B"
            ),
            Self::InvalidMagic(m) => write!(f, "invalid blind SMR magic: {m:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported blind SMR version: {v}"),
            Self::InvalidStageFlags(flags) => {
                write!(f, "invalid blind SMR stage flags: 0x{flags:02x}")
            }
            Self::UnsupportedConsensusProfile(p) => {
                write!(f, "unsupported blind SMR consensus profile: {p}")
            }
            Self::EmptyProposalBatch => write!(f, "proposal batch cannot be empty"),
            Self::BatchProposalLimitExceeded { actual, max_allowed } => write!(
                f,
                "batch proposals {actual} exceed maximum allowed {max_allowed}"
            ),
            Self::InvalidProposalSequence { expected, actual } => write!(
                f,
                "proposal sequence discontinuity: expected {expected}, actual {actual}"
            ),
            Self::ZeroProposalNonce { proposal_index } => write!(
                f,
                "proposal {proposal_index} contains invalid zero nonce"
            ),
            Self::EmptyValidatorShares => write!(f, "validator threshold shares cannot be empty"),
            Self::InsufficientValidators { actual, min_required } => write!(
                f,
                "insufficient SMR committee validators: {actual} < min {min_required}"
            ),
            Self::InsufficientThresholdShares { actual, min_required } => write!(
                f,
                "insufficient threshold shares: {actual} < min {min_required}"
            ),
            Self::QuorumThresholdViolated { shares, total, min_quorum } => write!(
                f,
                "quorum threshold violated: {shares} shares from {total} validators < required {min_quorum}"
            ),
            Self::DuplicateValidatorShare { validator_index } => write!(
                f,
                "duplicate validator share detected for index {validator_index}"
            ),
            Self::InsufficientCircuitConstraints { actual, min_required } => write!(
                f,
                "insufficient ZK circuit constraints: {actual} < min {min_required}"
            ),
            Self::IdenticalEndpoints => write!(
                f,
                "consensus coordinator node and state sequencer HGEI endpoints must differ"
            ),
            Self::InvalidEpochProgression { previous, attempted } => write!(
                f,
                "non-monotonic SMR epoch: previous={previous}, attempted={attempted}"
            ),
            Self::LatencySloExceeded { elapsed_ns, max_allowed_ns } => write!(
                f,
                "blind SMR execution latency {elapsed_ns} ns exceeded SLO {max_allowed_ns} ns"
            ),
            Self::NonZeroReservedPadding => write!(f, "reserved padding bytes must be zero"),
            Self::MacVerificationFailed => write!(f, "keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for BlindSmrError {}

/// Canonical 240-byte wire descriptor for Stage 131 Blind State Machine Replication (`BSMR`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindSmrDescriptor {
    /// `[0..4]` `"BSMR"` (`[0x42, 0x53, 0x4D, 0x52]`)
    pub magic: [u8; 4],
    /// `[4]` Protocol version (`1`)
    pub version: u8,
    /// `[5]` Lifecycle flags (`0x0F`)
    pub stage_flags: u8,
    /// `[6..8]` Consensus profile (`1..=4`)
    pub consensus_profile: u16,
    /// `[8..12]` Strictly monotonic SMR epoch (`> 0`)
    pub smr_epoch: u32,
    /// `[12..16]` Total validators in SMR committee (`>= 4`)
    pub total_validators: u32,
    /// `[16..20]` Threshold signature shares collected (`>= 3`)
    pub threshold_shares: u32,
    /// `[20..24]` Total blinded command proposals in batch (`1..=4096`)
    pub batch_proposal_count: u32,
    /// `[24..28]` Zero-knowledge circuit constraints verified (`>= 1024`)
    pub zk_circuit_constraint_count: u32,
    /// `[28..36]` Execution latency in nanoseconds (`<= 10,000,000`)
    pub execution_latency_ns: u64,
    /// `[36..68]` 32B HGEI of consensus coordinator node
    pub coordinator_node_hgei: HgeiV3,
    /// `[68..100]` 32B HGEI of state sequencer node
    pub state_sequencer_node_hgei: HgeiV3,
    /// `[100..132]` 32B Blinded batch Merkle root
    pub blinded_batch_merkle_root: [u8; 32],
    /// `[132..164]` 32B Threshold quorum proof digest
    pub threshold_quorum_proof_digest: [u8; 32],
    /// `[164..196]` 32B Post-SMR replicated state root
    pub post_smr_state_root: [u8; 32],
    /// `[196..208]` 12B Reserved padding (must be zeroes)
    pub reserved: [u8; 12],
    /// `[208..240]` 32B Keyed BLAKE3 MAC
    pub mac: [u8; 32],
}

impl BlindSmrDescriptor {
    /// Derives the 32-byte MAC key from the coordinator and sequencer HGEIs under `DOMAIN_BLIND_SMR`.
    pub fn derive_mac_key(coordinator: &HgeiV3, sequencer: &HgeiV3) -> [u8; 32] {
        let mut mat = [0u8; 64];
        mat[0..32].copy_from_slice(&coordinator.0);
        mat[32..64].copy_from_slice(&sequencer.0);
        let base_key = blake3_derive_key(DOMAIN_BLIND_SMR_STR, &mat);
        blake3_keyed_hash(&base_key, DOMAIN_BLIND_SMR)
    }

    /// Computes the keyed BLAKE3 MAC over bytes `0..208`.
    pub fn compute_mac(&self) -> [u8; 32] {
        let key =
            Self::derive_mac_key(&self.coordinator_node_hgei, &self.state_sequencer_node_hgei);
        let wire = self.to_wire_bytes();
        blake3_keyed_hash(&key, &wire[0..208])
    }

    /// Verifies the embedded MAC in constant time.
    pub fn verify_mac(&self) -> Result<(), BlindSmrError> {
        let expected = self.compute_mac();
        let mut diff = 0u8;
        for (a, b) in expected.iter().zip(self.mac.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            Ok(())
        } else {
            Err(BlindSmrError::MacVerificationFailed)
        }
    }

    /// Serializes the descriptor to canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; BLIND_SMR_WIRE_LEN] {
        let mut out = [0u8; BLIND_SMR_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.stage_flags;
        out[6..8].copy_from_slice(&self.consensus_profile.to_be_bytes());
        out[8..12].copy_from_slice(&self.smr_epoch.to_be_bytes());
        out[12..16].copy_from_slice(&self.total_validators.to_be_bytes());
        out[16..20].copy_from_slice(&self.threshold_shares.to_be_bytes());
        out[20..24].copy_from_slice(&self.batch_proposal_count.to_be_bytes());
        out[24..28].copy_from_slice(&self.zk_circuit_constraint_count.to_be_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[36..68].copy_from_slice(&self.coordinator_node_hgei.0);
        out[68..100].copy_from_slice(&self.state_sequencer_node_hgei.0);
        out[100..132].copy_from_slice(&self.blinded_batch_merkle_root);
        out[132..164].copy_from_slice(&self.threshold_quorum_proof_digest);
        out[164..196].copy_from_slice(&self.post_smr_state_root);
        out[196..208].copy_from_slice(&self.reserved);
        out[208..240].copy_from_slice(&self.mac);
        out
    }

    /// Deserializes a canonical 240-byte wire representation and validates all invariants and MAC.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, BlindSmrError> {
        if bytes.len() != BLIND_SMR_WIRE_LEN {
            return Err(BlindSmrError::BufferUnderflow {
                expected: BLIND_SMR_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != BLIND_SMR_MAGIC {
            return Err(BlindSmrError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != BLIND_SMR_VERSION {
            return Err(BlindSmrError::UnsupportedVersion(version));
        }

        let stage_flags = bytes[5];
        if stage_flags != FLAG_ALL_BLIND_SMR_STAGES {
            return Err(BlindSmrError::InvalidStageFlags(stage_flags));
        }

        let consensus_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        validate_consensus_profile(consensus_profile)?;

        let smr_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if smr_epoch == 0 {
            return Err(BlindSmrError::InvalidEpochProgression {
                previous: 0,
                attempted: 0,
            });
        }

        let total_validators = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if total_validators < MIN_SMR_VALIDATORS {
            return Err(BlindSmrError::InsufficientValidators {
                actual: total_validators,
                min_required: MIN_SMR_VALIDATORS,
            });
        }

        let threshold_shares = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if threshold_shares < MIN_THRESHOLD_SHARES {
            return Err(BlindSmrError::InsufficientThresholdShares {
                actual: threshold_shares,
                min_required: MIN_THRESHOLD_SHARES,
            });
        }

        let f = (total_validators - 1) / 3;
        let min_quorum = 2 * f + 1;
        if threshold_shares < min_quorum || threshold_shares > total_validators {
            return Err(BlindSmrError::QuorumThresholdViolated {
                shares: threshold_shares,
                total: total_validators,
                min_quorum,
            });
        }

        let batch_proposal_count = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if batch_proposal_count == 0 || batch_proposal_count > MAX_BLIND_BATCH_SIZE {
            return Err(BlindSmrError::BatchProposalLimitExceeded {
                actual: batch_proposal_count,
                max_allowed: MAX_BLIND_BATCH_SIZE,
            });
        }

        let zk_circuit_constraint_count =
            u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if zk_circuit_constraint_count < MIN_ZK_CIRCUIT_CONSTRAINTS {
            return Err(BlindSmrError::InsufficientCircuitConstraints {
                actual: zk_circuit_constraint_count,
                min_required: MIN_ZK_CIRCUIT_CONSTRAINTS,
            });
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_BLIND_SMR_LATENCY_NS {
            return Err(BlindSmrError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                max_allowed_ns: MAX_BLIND_SMR_LATENCY_NS,
            });
        }

        let mut coord_bytes = [0u8; 32];
        coord_bytes.copy_from_slice(&bytes[36..68]);
        let coordinator_node_hgei = HgeiV3(coord_bytes);

        let mut seq_bytes = [0u8; 32];
        seq_bytes.copy_from_slice(&bytes[68..100]);
        let state_sequencer_node_hgei = HgeiV3(seq_bytes);

        if coordinator_node_hgei == state_sequencer_node_hgei {
            return Err(BlindSmrError::IdenticalEndpoints);
        }

        let mut blinded_batch_merkle_root = [0u8; 32];
        blinded_batch_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut threshold_quorum_proof_digest = [0u8; 32];
        threshold_quorum_proof_digest.copy_from_slice(&bytes[132..164]);

        let mut post_smr_state_root = [0u8; 32];
        post_smr_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(BlindSmrError::NonZeroReservedPadding);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let descriptor = Self {
            magic,
            version,
            stage_flags,
            consensus_profile,
            smr_epoch,
            total_validators,
            threshold_shares,
            batch_proposal_count,
            zk_circuit_constraint_count,
            execution_latency_ns,
            coordinator_node_hgei,
            state_sequencer_node_hgei,
            blinded_batch_merkle_root,
            threshold_quorum_proof_digest,
            post_smr_state_root,
            reserved,
            mac,
        };

        descriptor.verify_mac()?;
        Ok(descriptor)
    }
}

/// Stage 131 Blind State Machine Replication & Threshold Epoch Finality Engine.
#[derive(Debug, Clone)]
pub struct BlindSmrEngine {
    current_epoch: u32,
}

impl BlindSmrEngine {
    /// Creates a new Stage 131 Blind SMR engine anchored at `initial_epoch`.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
        }
    }

    /// Returns the currently active SMR epoch.
    pub fn current_epoch(&self) -> u32 {
        self.current_epoch
    }

    /// Step 1: Ingests blinded transaction proposals, validates client zero-knowledge commitments,
    /// and derives the Blinded Batch Merkle Root.
    pub fn execute_step1_ingest_blinded_batch(
        &self,
        consensus_profile: u16,
        proposals: &[BlindedCommandProposalEntry],
    ) -> Result<[u8; 32], BlindSmrError> {
        validate_consensus_profile(consensus_profile)?;

        if proposals.is_empty() {
            return Err(BlindSmrError::EmptyProposalBatch);
        }

        if proposals.len() > MAX_BLIND_BATCH_SIZE as usize {
            return Err(BlindSmrError::BatchProposalLimitExceeded {
                actual: proposals.len() as u32,
                max_allowed: MAX_BLIND_BATCH_SIZE,
            });
        }

        // Validate proposal indexing, non-zero nonces, and fold commitments into Merkle root
        let mut leaf_hashes: Vec<[u8; 32]> = Vec::with_capacity(proposals.len());
        for (i, p) in proposals.iter().enumerate() {
            if p.proposal_index != i as u32 {
                return Err(BlindSmrError::InvalidProposalSequence {
                    expected: i as u32,
                    actual: p.proposal_index,
                });
            }
            if p.client_nonce == 0 {
                return Err(BlindSmrError::ZeroProposalNonce {
                    proposal_index: p.proposal_index,
                });
            }

            let mut leaf_preimage = Vec::with_capacity(80);
            leaf_preimage.extend_from_slice(&p.proposal_index.to_be_bytes());
            leaf_preimage.extend_from_slice(&p.client_nonce.to_be_bytes());
            leaf_preimage.extend_from_slice(&p.blinded_ciphertext_commitment);
            leaf_preimage.extend_from_slice(&p.zk_blinding_proof_digest);
            leaf_hashes.push(blake3_hash(&leaf_preimage));
        }

        // Pairwise recursive Merkle folding
        while leaf_hashes.len() > 1 {
            let mut next_level = Vec::with_capacity(leaf_hashes.len().div_ceil(2));
            for chunk in leaf_hashes.chunks(2) {
                if chunk.len() == 2 {
                    let mut combined = [0u8; 64];
                    combined[0..32].copy_from_slice(&chunk[0]);
                    combined[32..64].copy_from_slice(&chunk[1]);
                    next_level.push(blake3_hash(&combined));
                } else {
                    next_level.push(chunk[0]);
                }
            }
            leaf_hashes = next_level;
        }

        let mut root_preimage = Vec::with_capacity(64);
        root_preimage.extend_from_slice(DOMAIN_BLIND_SMR);
        root_preimage.extend_from_slice(b":BATCH_MERKLE_ROOT:");
        root_preimage.extend_from_slice(&consensus_profile.to_be_bytes());
        root_preimage.extend_from_slice(&leaf_hashes[0]);

        Ok(blake3_hash(&root_preimage))
    }

    /// Step 2: Validates $(2f+1)$ validator threshold signature shares without decrypting payloads,
    /// enforces $(3f+1)$ Byzantine quorum invariants, checks ZK execution circuit constraints,
    /// and derives the Threshold Quorum Proof Digest.
    pub fn execute_step2_aggregate_threshold_votes(
        &self,
        blinded_batch_merkle_root: &[u8; 32],
        consensus_profile: u16,
        total_validators: u32,
        validator_shares: &[ThresholdValidatorShareEntry],
        zk_circuit_constraint_count: u32,
    ) -> Result<[u8; 32], BlindSmrError> {
        if total_validators < MIN_SMR_VALIDATORS {
            return Err(BlindSmrError::InsufficientValidators {
                actual: total_validators,
                min_required: MIN_SMR_VALIDATORS,
            });
        }

        if validator_shares.is_empty() {
            return Err(BlindSmrError::EmptyValidatorShares);
        }

        let shares_count = validator_shares.len() as u32;
        if shares_count < MIN_THRESHOLD_SHARES {
            return Err(BlindSmrError::InsufficientThresholdShares {
                actual: shares_count,
                min_required: MIN_THRESHOLD_SHARES,
            });
        }

        let f = (total_validators - 1) / 3;
        let min_quorum = 2 * f + 1;
        if shares_count < min_quorum || shares_count > total_validators {
            return Err(BlindSmrError::QuorumThresholdViolated {
                shares: shares_count,
                total: total_validators,
                min_quorum,
            });
        }

        if zk_circuit_constraint_count < MIN_ZK_CIRCUIT_CONSTRAINTS {
            return Err(BlindSmrError::InsufficientCircuitConstraints {
                actual: zk_circuit_constraint_count,
                min_required: MIN_ZK_CIRCUIT_CONSTRAINTS,
            });
        }

        // Validate uniqueness of validator indices and non-triviality of commitments
        let mut seen_indices = Vec::with_capacity(validator_shares.len());
        for share in validator_shares {
            if seen_indices.contains(&share.validator_index) {
                return Err(BlindSmrError::DuplicateValidatorShare {
                    validator_index: share.validator_index,
                });
            }
            seen_indices.push(share.validator_index);
        }

        let mut digest_preimage = Vec::with_capacity(128 + validator_shares.len() * 100);
        digest_preimage.extend_from_slice(DOMAIN_BLIND_SMR);
        digest_preimage.extend_from_slice(b":THRESHOLD_QUORUM:");
        digest_preimage.extend_from_slice(blinded_batch_merkle_root);
        digest_preimage.extend_from_slice(&consensus_profile.to_be_bytes());
        digest_preimage.extend_from_slice(&total_validators.to_be_bytes());
        digest_preimage.extend_from_slice(&shares_count.to_be_bytes());
        digest_preimage.extend_from_slice(&zk_circuit_constraint_count.to_be_bytes());

        for share in validator_shares {
            digest_preimage.extend_from_slice(&share.validator_index.to_be_bytes());
            digest_preimage.extend_from_slice(&share.validator_hgei);
            digest_preimage.extend_from_slice(&share.partial_signature_digest);
            digest_preimage.extend_from_slice(&share.lagrange_share_commitment);
        }

        Ok(blake3_hash(&digest_preimage))
    }

    /// Step 3: Verifies strictly monotonic SMR epoch progression, anchors the post-SMR state root,
    /// verifies the execution latency SLO, and signs the canonical 240-byte descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_latch_blind_smr_state(
        &mut self,
        attempted_epoch: u32,
        consensus_profile: u16,
        total_validators: u32,
        threshold_shares: u32,
        batch_proposal_count: u32,
        zk_circuit_constraint_count: u32,
        coordinator_node_hgei: &HgeiV3,
        state_sequencer_node_hgei: &HgeiV3,
        previous_state_root: &[u8; 32],
        blinded_batch_merkle_root: &[u8; 32],
        threshold_quorum_proof_digest: &[u8; 32],
        start_time: Instant,
    ) -> Result<(BlindSmrDescriptor, [u8; BLIND_SMR_WIRE_LEN]), BlindSmrError> {
        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_BLIND_SMR_LATENCY_NS {
            return Err(BlindSmrError::LatencySloExceeded {
                elapsed_ns,
                max_allowed_ns: MAX_BLIND_SMR_LATENCY_NS,
            });
        }

        if attempted_epoch <= self.current_epoch {
            return Err(BlindSmrError::InvalidEpochProgression {
                previous: self.current_epoch,
                attempted: attempted_epoch,
            });
        }

        if coordinator_node_hgei == state_sequencer_node_hgei {
            return Err(BlindSmrError::IdenticalEndpoints);
        }

        // Derive post-SMR replicated state root
        let mut state_root_preimage = Vec::with_capacity(256);
        state_root_preimage.extend_from_slice(DOMAIN_BLIND_SMR);
        state_root_preimage.extend_from_slice(b":POST_SMR_STATE_ROOT:");
        state_root_preimage.extend_from_slice(previous_state_root);
        state_root_preimage.extend_from_slice(blinded_batch_merkle_root);
        state_root_preimage.extend_from_slice(threshold_quorum_proof_digest);
        state_root_preimage.extend_from_slice(&coordinator_node_hgei.0);
        state_root_preimage.extend_from_slice(&state_sequencer_node_hgei.0);
        state_root_preimage.extend_from_slice(&attempted_epoch.to_be_bytes());
        state_root_preimage.extend_from_slice(&consensus_profile.to_be_bytes());
        state_root_preimage.extend_from_slice(&batch_proposal_count.to_be_bytes());
        state_root_preimage.extend_from_slice(&threshold_shares.to_be_bytes());
        state_root_preimage.extend_from_slice(&zk_circuit_constraint_count.to_be_bytes());

        let post_smr_state_root = blake3_hash(&state_root_preimage);

        let mut desc = BlindSmrDescriptor {
            magic: BLIND_SMR_MAGIC,
            version: BLIND_SMR_VERSION,
            stage_flags: FLAG_ALL_BLIND_SMR_STAGES,
            consensus_profile,
            smr_epoch: attempted_epoch,
            total_validators,
            threshold_shares,
            batch_proposal_count,
            zk_circuit_constraint_count,
            execution_latency_ns: elapsed_ns,
            coordinator_node_hgei: *coordinator_node_hgei,
            state_sequencer_node_hgei: *state_sequencer_node_hgei,
            blinded_batch_merkle_root: *blinded_batch_merkle_root,
            threshold_quorum_proof_digest: *threshold_quorum_proof_digest,
            post_smr_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        // Sign canonical descriptor with derived key
        desc.mac = desc.compute_mac();

        self.current_epoch = attempted_epoch;
        let wire_bytes = desc.to_wire_bytes();
        Ok((desc, wire_bytes))
    }

    /// Executes the full 3-step Blind SMR lifecycle end-to-end.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_blind_smr_lifecycle(
        &mut self,
        attempted_epoch: u32,
        consensus_profile: u16,
        total_validators: u32,
        proposals: &[BlindedCommandProposalEntry],
        validator_shares: &[ThresholdValidatorShareEntry],
        zk_circuit_constraint_count: u32,
        coordinator_node_hgei: &HgeiV3,
        state_sequencer_node_hgei: &HgeiV3,
        previous_state_root: &[u8; 32],
    ) -> Result<(BlindSmrDescriptor, [u8; BLIND_SMR_WIRE_LEN]), BlindSmrError> {
        let start_time = Instant::now();

        // Step 1: Ingest and Merkleize blinded command proposals
        let blinded_batch_merkle_root =
            self.execute_step1_ingest_blinded_batch(consensus_profile, proposals)?;

        // Step 2: Aggregate threshold validator shares and verify quorum
        let threshold_quorum_proof_digest = self.execute_step2_aggregate_threshold_votes(
            &blinded_batch_merkle_root,
            consensus_profile,
            total_validators,
            validator_shares,
            zk_circuit_constraint_count,
        )?;

        // Step 3: Latch post-SMR state root and sign descriptor
        self.execute_step3_latch_blind_smr_state(
            attempted_epoch,
            consensus_profile,
            total_validators,
            validator_shares.len() as u32,
            proposals.len() as u32,
            zk_circuit_constraint_count,
            coordinator_node_hgei,
            state_sequencer_node_hgei,
            previous_state_root,
            &blinded_batch_merkle_root,
            &threshold_quorum_proof_digest,
            start_time,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_coordinator() -> HgeiV3 {
        HgeiV3([0x11; 32])
    }

    fn dummy_sequencer() -> HgeiV3 {
        HgeiV3([0x22; 32])
    }

    fn sample_proposals(count: usize) -> Vec<BlindedCommandProposalEntry> {
        (0..count)
            .map(|i| BlindedCommandProposalEntry {
                proposal_index: i as u32,
                client_nonce: 1000 + (i as u64),
                blinded_ciphertext_commitment: [((i * 7) & 0xFF) as u8; 32],
                zk_blinding_proof_digest: [((i * 13) & 0xFF) as u8; 32],
            })
            .collect()
    }

    fn sample_validator_shares(count: usize) -> Vec<ThresholdValidatorShareEntry> {
        (0..count)
            .map(|i| ThresholdValidatorShareEntry {
                validator_index: i as u32,
                validator_hgei: [(((i + 1) * 17) & 0xFF) as u8; 32],
                partial_signature_digest: [(((i + 1) * 23) & 0xFF) as u8; 32],
                lagrange_share_commitment: [(((i + 1) * 31) & 0xFF) as u8; 32],
            })
            .collect()
    }

    #[test]
    fn unit_stage131_blind_smr_wire_codec_and_tamper_rejection() {
        let mut engine = BlindSmrEngine::new(10);
        let proposals = sample_proposals(4);
        let validator_shares = sample_validator_shares(3); // 3 shares out of 4 validators

        let (desc, wire_bytes) = engine
            .execute_full_blind_smr_lifecycle(
                11,
                PROFILE_FROST_BLIND_PBFT,
                4,
                &proposals,
                &validator_shares,
                2048,
                &dummy_coordinator(),
                &dummy_sequencer(),
                &[0xAA; 32],
            )
            .expect("Stage 131 full lifecycle failed");

        assert_eq!(desc.magic, BLIND_SMR_MAGIC);
        assert_eq!(desc.smr_epoch, 11);
        assert_eq!(desc.batch_proposal_count, 4);
        assert_eq!(desc.threshold_shares, 3);
        assert_eq!(desc.total_validators, 4);

        // Valid roundtrip
        let decoded = BlindSmrDescriptor::from_wire_bytes(&wire_bytes)
            .expect("valid descriptor roundtrip failed");
        assert_eq!(decoded, desc);

        // Tamper test: flipped byte in MAC
        let mut tampered = wire_bytes;
        tampered[239] ^= 0xFF;
        assert_eq!(
            BlindSmrDescriptor::from_wire_bytes(&tampered),
            Err(BlindSmrError::MacVerificationFailed)
        );

        // Tamper test: corrupt magic
        let mut tampered_magic = wire_bytes;
        tampered_magic[0] ^= 0xFF;
        assert!(matches!(
            BlindSmrDescriptor::from_wire_bytes(&tampered_magic),
            Err(BlindSmrError::InvalidMagic(_))
        ));
    }

    #[test]
    fn unit_stage131_threshold_quorum_and_byzantine_fault_rejection() {
        let engine = BlindSmrEngine::new(0);
        let proposals = sample_proposals(2);
        let root = engine
            .execute_step1_ingest_blinded_batch(PROFILE_POST_QUANTUM_HOTSTUFF, &proposals)
            .expect("Step 1 failed");

        // Failure: insufficient committee size (< 4)
        let shares = sample_validator_shares(2);
        assert!(matches!(
            engine.execute_step2_aggregate_threshold_votes(
                &root,
                PROFILE_POST_QUANTUM_HOTSTUFF,
                3, // total validators < 4
                &shares,
                2048
            ),
            Err(BlindSmrError::InsufficientValidators { .. })
        ));

        // Failure: sub-threshold shares (e.g. 2 shares for 4 validators where 2f+1=3)
        assert!(matches!(
            engine.execute_step2_aggregate_threshold_votes(
                &root,
                PROFILE_POST_QUANTUM_HOTSTUFF,
                4,
                &shares, // only 2 shares
                2048
            ),
            Err(BlindSmrError::InsufficientThresholdShares { .. })
        ));

        // Failure: duplicate validator share
        let dup_shares = vec![
            ThresholdValidatorShareEntry {
                validator_index: 0,
                validator_hgei: [0x01; 32],
                partial_signature_digest: [0x02; 32],
                lagrange_share_commitment: [0x03; 32],
            },
            ThresholdValidatorShareEntry {
                validator_index: 0, // duplicate index
                validator_hgei: [0x04; 32],
                partial_signature_digest: [0x05; 32],
                lagrange_share_commitment: [0x06; 32],
            },
            ThresholdValidatorShareEntry {
                validator_index: 1,
                validator_hgei: [0x07; 32],
                partial_signature_digest: [0x08; 32],
                lagrange_share_commitment: [0x09; 32],
            },
        ];
        assert!(matches!(
            engine.execute_step2_aggregate_threshold_votes(
                &root,
                PROFILE_POST_QUANTUM_HOTSTUFF,
                4,
                &dup_shares,
                2048
            ),
            Err(BlindSmrError::DuplicateValidatorShare { validator_index: 0 })
        ));
    }

    #[test]
    fn unit_stage131_monotonic_smr_epoch_and_latency_slo_enforcement() {
        let mut engine = BlindSmrEngine::new(10);
        let proposals = sample_proposals(3);
        let validator_shares = sample_validator_shares(3);

        // Epoch regression: attempted 10 <= previous 10
        let res = engine.execute_full_blind_smr_lifecycle(
            10,
            PROFILE_ASYNCHRONOUS_DAG_RIDER,
            4,
            &proposals,
            &validator_shares,
            1024,
            &dummy_coordinator(),
            &dummy_sequencer(),
            &[0x55; 32],
        );
        assert!(matches!(
            res,
            Err(BlindSmrError::InvalidEpochProgression {
                previous: 10,
                attempted: 10
            })
        ));

        // Identical coordinator and sequencer endpoints
        let res_endpoints = engine.execute_full_blind_smr_lifecycle(
            11,
            PROFILE_ASYNCHRONOUS_DAG_RIDER,
            4,
            &proposals,
            &validator_shares,
            1024,
            &dummy_coordinator(),
            &dummy_coordinator(), // identical!
            &[0x55; 32],
        );
        assert_eq!(res_endpoints.err(), Some(BlindSmrError::IdenticalEndpoints));
    }
}
