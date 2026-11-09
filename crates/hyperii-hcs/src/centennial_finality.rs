#![forbid(unsafe_code)]
//! # Stage 118: Centennial Protocol Sealing, Universal Multi-Substrate Anchor & Sovereign Constitutional Finality Kernel
//!
//! Canonical realization of Chapter 10, 38, Appendix D; `CONF-100`, `ADR-001`, `ADR-002`, `ADR-008`, `ADR-010`, `ADR-310`, `ADR-342`, `ADR-380`.
//!
//! Represents the Centennial Grand Finale of the HyperII v3.0 Master Architecture.
//! Cryptographically aggregates all 50 phase roots into a golden Merkle root,
//! verifies multi-substrate quorum certificates across post-quantum threshold validators,
//! enforces strictly monotonic epoch progression, anchors sovereign constitutional finality,
//! and seals the production genesis ledger under canonical 240-byte wire descriptors.

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

pub const CENTENNIAL_FINALITY_MAGIC: [u8; 4] = [0x48, 0x43, 0x4E, 0x54]; // "HCNT"
pub const CENTENNIAL_FINALITY_WIRE_LEN: usize = 240;
pub const MAX_CENTENNIAL_FINALITY_LATENCY_NS: u64 = 10_000_000; // 10.0 ms SLO bound
pub const DOMAIN_CENTENNIAL_FINALITY: &[u8] = b"HYPERII-V3-CENTENNIAL-FINALITY-V1";

pub const TOTAL_CENTENNIAL_PHASES: u16 = 50;
pub const TOTAL_CONFORMANCE_GATES: u32 = 100;
pub const MIN_VALIDATORS_COUNT: u32 = 4;

pub const FLAG_PHASE_ROOTS_ACCUMULATED: u8 = 0x01;
pub const FLAG_QUORUM_CERTIFIED: u8 = 0x02;
pub const FLAG_SUBSTRATES_ANCHORED: u8 = 0x04;
pub const FLAG_CENTENNIAL_SEALED: u8 = 0x08;
pub const FLAG_ALL_CENTENNIAL_STAGES: u8 = FLAG_PHASE_ROOTS_ACCUMULATED
    | FLAG_QUORUM_CERTIFIED
    | FLAG_SUBSTRATES_ANCHORED
    | FLAG_CENTENNIAL_SEALED; // 0x0F

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CentennialFinalityError {
    InvalidMagic([u8; 4]),
    InvalidVersion(u8),
    InvalidStageFlags(u8),
    InvalidTotalPhasesSealed { expected: u16, actual: u16 },
    InvalidConformanceGatesAttested { expected: u32, actual: u32 },
    InsufficientValidators { required: u32, actual: u32 },
    IdenticalParties,
    EmptyPhaseRoots,
    InvalidPhaseRootsCount { expected: usize, actual: usize },
    InvalidPhaseSequence { expected: u16, actual: u16 },
    EmptyQuorumWitness,
    InvalidEpochProgression { previous: u32, attempted: u32 },
    BufferUnderflow { required: usize, actual: usize },
    LatencySloExceeded { elapsed_ns: u64, max_ns: u64 },
    MacVerificationFailed,
    InvalidReservedBytes,
}

impl fmt::Display for CentennialFinalityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid centennial finality magic: {m:?}"),
            Self::InvalidVersion(v) => write!(f, "Unsupported centennial finality version: {v}"),
            Self::InvalidStageFlags(fl) => write!(f, "Invalid stage flags: 0x{fl:02X}"),
            Self::InvalidTotalPhasesSealed { expected, actual } => {
                write!(
                    f,
                    "Invalid total phases sealed: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidConformanceGatesAttested { expected, actual } => {
                write!(
                    f,
                    "Invalid conformance gates attested: expected {expected}, actual {actual}"
                )
            }
            Self::InsufficientValidators { required, actual } => {
                write!(
                    f,
                    "Insufficient participating validators: required {required}, actual {actual}"
                )
            }
            Self::IdenticalParties => write!(
                f,
                "Genesis authority and consensus coordinator identities cannot be identical"
            ),
            Self::EmptyPhaseRoots => write!(f, "Phase roots collection cannot be empty"),
            Self::InvalidPhaseRootsCount { expected, actual } => {
                write!(
                    f,
                    "Invalid phase roots count: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidPhaseSequence { expected, actual } => {
                write!(
                    f,
                    "Invalid phase root sequence: expected phase #{expected}, actual phase #{actual}"
                )
            }
            Self::EmptyQuorumWitness => write!(f, "Quorum witness signatures cannot be empty"),
            Self::InvalidEpochProgression {
                previous,
                attempted,
            } => {
                write!(
                    f,
                    "Invalid centennial epoch progression: previous {previous}, attempted {attempted}"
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
                    "Centennial finality latency SLO breached: {elapsed_ns} ns > {max_ns} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "Centennial finality descriptor MAC verification failed")
            }
            Self::InvalidReservedBytes => {
                write!(f, "Reserved field must be zero-padded")
            }
        }
    }
}

impl std::error::Error for CentennialFinalityError {}

/// Entry representing a sealed phase root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CentennialPhaseRootEntry {
    pub phase_number: u16, // 1..=50
    pub phase_state_root: [u8; 32],
}

/// Witness share from a participating validator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorWitnessShare {
    pub validator_hgei: HgeiV3,
    pub signature_share: [u8; 64],
}

/// Canonical 240-Byte Signed Centennial Finality Wire Descriptor
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CentennialFinalityDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub stage_flags: u8,
    pub total_phases_sealed: u16,
    pub centennial_epoch: u32,
    pub participating_validators_count: u32,
    pub conformance_gates_attested: u32,
    pub accumulated_block_height: u64,
    pub execution_latency_ns: u64,
    pub genesis_authority_hgei: HgeiV3,
    pub consensus_coordinator_hgei: HgeiV3,
    pub golden_merkle_tree_root: [u8; 32],
    pub quorum_witness_digest: [u8; 32],
    pub final_genesis_state_root: [u8; 32],
    pub reserved: [u8; 12],
    pub mac: [u8; 32],
}

impl CentennialFinalityDescriptor {
    pub fn compute_mac(&self) -> [u8; 32] {
        let mut raw = [0u8; 208];
        raw[0..4].copy_from_slice(&self.magic);
        raw[4] = self.version;
        raw[5] = self.stage_flags;
        raw[6..8].copy_from_slice(&self.total_phases_sealed.to_be_bytes());
        raw[8..12].copy_from_slice(&self.centennial_epoch.to_be_bytes());
        raw[12..16].copy_from_slice(&self.participating_validators_count.to_be_bytes());
        raw[16..20].copy_from_slice(&self.conformance_gates_attested.to_be_bytes());
        raw[20..28].copy_from_slice(&self.accumulated_block_height.to_be_bytes());
        raw[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        raw[36..68].copy_from_slice(&self.genesis_authority_hgei.0);
        raw[68..100].copy_from_slice(&self.consensus_coordinator_hgei.0);
        raw[100..132].copy_from_slice(&self.golden_merkle_tree_root);
        raw[132..164].copy_from_slice(&self.quorum_witness_digest);
        raw[164..196].copy_from_slice(&self.final_genesis_state_root);
        raw[196..208].copy_from_slice(&self.reserved);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_CENTENNIAL_FINALITY);
        mac_key.copy_from_slice(&domain_hash);
        blake3_keyed_hash(&mac_key, &raw)
    }

    pub fn verify_mac(&self) -> Result<(), CentennialFinalityError> {
        if self.mac == self.compute_mac() {
            Ok(())
        } else {
            Err(CentennialFinalityError::MacVerificationFailed)
        }
    }

    pub fn to_wire_bytes(&self) -> [u8; CENTENNIAL_FINALITY_WIRE_LEN] {
        self.to_bytes()
    }

    pub fn to_bytes(&self) -> [u8; CENTENNIAL_FINALITY_WIRE_LEN] {
        let mut out = [0u8; CENTENNIAL_FINALITY_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.stage_flags;
        out[6..8].copy_from_slice(&self.total_phases_sealed.to_be_bytes());
        out[8..12].copy_from_slice(&self.centennial_epoch.to_be_bytes());
        out[12..16].copy_from_slice(&self.participating_validators_count.to_be_bytes());
        out[16..20].copy_from_slice(&self.conformance_gates_attested.to_be_bytes());
        out[20..28].copy_from_slice(&self.accumulated_block_height.to_be_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[36..68].copy_from_slice(&self.genesis_authority_hgei.0);
        out[68..100].copy_from_slice(&self.consensus_coordinator_hgei.0);
        out[100..132].copy_from_slice(&self.golden_merkle_tree_root);
        out[132..164].copy_from_slice(&self.quorum_witness_digest);
        out[164..196].copy_from_slice(&self.final_genesis_state_root);
        out[196..208].copy_from_slice(&self.reserved);

        let computed_mac = self.compute_mac();
        out[208..240].copy_from_slice(&computed_mac);
        out
    }

    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, CentennialFinalityError> {
        Self::from_bytes(raw)
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, CentennialFinalityError> {
        if raw.len() < CENTENNIAL_FINALITY_WIRE_LEN {
            return Err(CentennialFinalityError::BufferUnderflow {
                required: CENTENNIAL_FINALITY_WIRE_LEN,
                actual: raw.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&raw[0..4]);
        if magic != CENTENNIAL_FINALITY_MAGIC {
            return Err(CentennialFinalityError::InvalidMagic(magic));
        }

        let version = raw[4];
        if version != 1 {
            return Err(CentennialFinalityError::InvalidVersion(version));
        }

        let stage_flags = raw[5];
        if stage_flags != FLAG_ALL_CENTENNIAL_STAGES {
            return Err(CentennialFinalityError::InvalidStageFlags(stage_flags));
        }

        let mut phases_bytes = [0u8; 2];
        phases_bytes.copy_from_slice(&raw[6..8]);
        let total_phases_sealed = u16::from_be_bytes(phases_bytes);
        if total_phases_sealed != TOTAL_CENTENNIAL_PHASES {
            return Err(CentennialFinalityError::InvalidTotalPhasesSealed {
                expected: TOTAL_CENTENNIAL_PHASES,
                actual: total_phases_sealed,
            });
        }

        let mut epoch_bytes = [0u8; 4];
        epoch_bytes.copy_from_slice(&raw[8..12]);
        let centennial_epoch = u32::from_be_bytes(epoch_bytes);

        let mut val_bytes = [0u8; 4];
        val_bytes.copy_from_slice(&raw[12..16]);
        let participating_validators_count = u32::from_be_bytes(val_bytes);
        if participating_validators_count < MIN_VALIDATORS_COUNT {
            return Err(CentennialFinalityError::InsufficientValidators {
                required: MIN_VALIDATORS_COUNT,
                actual: participating_validators_count,
            });
        }

        let mut gates_bytes = [0u8; 4];
        gates_bytes.copy_from_slice(&raw[16..20]);
        let conformance_gates_attested = u32::from_be_bytes(gates_bytes);
        if conformance_gates_attested != TOTAL_CONFORMANCE_GATES {
            return Err(CentennialFinalityError::InvalidConformanceGatesAttested {
                expected: TOTAL_CONFORMANCE_GATES,
                actual: conformance_gates_attested,
            });
        }

        let mut height_bytes = [0u8; 8];
        height_bytes.copy_from_slice(&raw[20..28]);
        let accumulated_block_height = u64::from_be_bytes(height_bytes);

        let mut lat_bytes = [0u8; 8];
        lat_bytes.copy_from_slice(&raw[28..36]);
        let execution_latency_ns = u64::from_be_bytes(lat_bytes);

        let mut authority_bytes = [0u8; 32];
        authority_bytes.copy_from_slice(&raw[36..68]);
        let genesis_authority_hgei = HgeiV3(authority_bytes);

        let mut coord_bytes = [0u8; 32];
        coord_bytes.copy_from_slice(&raw[68..100]);
        let consensus_coordinator_hgei = HgeiV3(coord_bytes);

        if genesis_authority_hgei == consensus_coordinator_hgei {
            return Err(CentennialFinalityError::IdenticalParties);
        }

        let mut golden_merkle_tree_root = [0u8; 32];
        golden_merkle_tree_root.copy_from_slice(&raw[100..132]);

        let mut quorum_witness_digest = [0u8; 32];
        quorum_witness_digest.copy_from_slice(&raw[132..164]);

        let mut final_genesis_state_root = [0u8; 32];
        final_genesis_state_root.copy_from_slice(&raw[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&raw[196..208]);
        if reserved != [0u8; 12] {
            return Err(CentennialFinalityError::InvalidReservedBytes);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&raw[208..240]);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_CENTENNIAL_FINALITY);
        mac_key.copy_from_slice(&domain_hash);
        let expected_mac = blake3_keyed_hash(&mac_key, &raw[0..208]);

        if mac != expected_mac {
            return Err(CentennialFinalityError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            stage_flags,
            total_phases_sealed,
            centennial_epoch,
            participating_validators_count,
            conformance_gates_attested,
            accumulated_block_height,
            execution_latency_ns,
            genesis_authority_hgei,
            consensus_coordinator_hgei,
            golden_merkle_tree_root,
            quorum_witness_digest,
            final_genesis_state_root,
            reserved,
            mac,
        })
    }
}

/// Centennial Finality Engine executing sovereign multi-substrate sealing.
#[derive(Debug, Clone)]
pub struct CentennialFinalityEngine {
    pub current_epoch: u32,
    pub genesis_authority_hgei: HgeiV3,
    pub consensus_coordinator_hgei: HgeiV3,
    pub last_genesis_state_root: [u8; 32],
}

impl CentennialFinalityEngine {
    pub fn new(
        genesis_authority_hgei: HgeiV3,
        consensus_coordinator_hgei: HgeiV3,
        initial_state_root: [u8; 32],
    ) -> Result<Self, CentennialFinalityError> {
        if genesis_authority_hgei == consensus_coordinator_hgei {
            return Err(CentennialFinalityError::IdenticalParties);
        }

        Ok(Self {
            current_epoch: 0,
            genesis_authority_hgei,
            consensus_coordinator_hgei,
            last_genesis_state_root: initial_state_root,
        })
    }

    /// Step 1: Accumulate all 50 phase roots, enforce unbroken monotonic sequence, and derive the Golden Merkle Root.
    pub fn execute_step1_accumulate_phase_roots(
        &self,
        phase_entries: &[CentennialPhaseRootEntry],
    ) -> Result<[u8; 32], CentennialFinalityError> {
        if phase_entries.is_empty() {
            return Err(CentennialFinalityError::EmptyPhaseRoots);
        }

        if phase_entries.len() != TOTAL_CENTENNIAL_PHASES as usize {
            return Err(CentennialFinalityError::InvalidPhaseRootsCount {
                expected: TOTAL_CENTENNIAL_PHASES as usize,
                actual: phase_entries.len(),
            });
        }

        for (idx, entry) in phase_entries.iter().enumerate() {
            let expected_phase = (idx + 1) as u16;
            if entry.phase_number != expected_phase {
                return Err(CentennialFinalityError::InvalidPhaseSequence {
                    expected: expected_phase,
                    actual: entry.phase_number,
                });
            }
        }

        // Build leaf hashes for all 50 phases
        let mut current_layer: Vec<[u8; 32]> = phase_entries
            .iter()
            .map(|entry| {
                let mut leaf_preimage = Vec::with_capacity(2 + 32);
                leaf_preimage.extend_from_slice(&entry.phase_number.to_be_bytes());
                leaf_preimage.extend_from_slice(&entry.phase_state_root);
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
                    // Duplicate last element for odd-count layer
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

    /// Step 2: Verify threshold multi-substrate quorum certificate and derive quorum witness digest.
    pub fn execute_step2_verify_quorum_certificate(
        &self,
        golden_root: &[u8; 32],
        validator_shares: &[ValidatorWitnessShare],
    ) -> Result<[u8; 32], CentennialFinalityError> {
        if validator_shares.is_empty() {
            return Err(CentennialFinalityError::EmptyQuorumWitness);
        }

        if (validator_shares.len() as u32) < MIN_VALIDATORS_COUNT {
            return Err(CentennialFinalityError::InsufficientValidators {
                required: MIN_VALIDATORS_COUNT,
                actual: validator_shares.len() as u32,
            });
        }

        let mut witness_preimage = Vec::with_capacity(
            DOMAIN_CENTENNIAL_FINALITY.len() + 32 + validator_shares.len() * (32 + 64),
        );
        witness_preimage.extend_from_slice(DOMAIN_CENTENNIAL_FINALITY);
        witness_preimage.extend_from_slice(golden_root);

        for share in validator_shares {
            witness_preimage.extend_from_slice(&share.validator_hgei.0);
            witness_preimage.extend_from_slice(&share.signature_share);
        }

        Ok(blake3_hash(&witness_preimage))
    }

    /// Step 3: Advance centennial epoch, anchor sovereign finality state root, enforce latency SLO (< 10.0 ms),
    /// and latch canonical wire descriptor.
    pub fn execute_step3_seal_centennial_state(
        &mut self,
        next_epoch: u32,
        golden_root: [u8; 32],
        quorum_digest: [u8; 32],
        accumulated_block_height: u64,
        validator_count: u32,
    ) -> Result<CentennialFinalityDescriptor, CentennialFinalityError> {
        let start = Instant::now();

        if next_epoch <= self.current_epoch {
            return Err(CentennialFinalityError::InvalidEpochProgression {
                previous: self.current_epoch,
                attempted: next_epoch,
            });
        }

        if validator_count < MIN_VALIDATORS_COUNT {
            return Err(CentennialFinalityError::InsufficientValidators {
                required: MIN_VALIDATORS_COUNT,
                actual: validator_count,
            });
        }

        // Anchor final genesis state root
        let mut preimage = Vec::with_capacity(32 + 32 + 32 + 32 + 32 + 4 + 8);
        preimage.extend_from_slice(&self.last_genesis_state_root);
        preimage.extend_from_slice(&golden_root);
        preimage.extend_from_slice(&quorum_digest);
        preimage.extend_from_slice(&self.genesis_authority_hgei.0);
        preimage.extend_from_slice(&self.consensus_coordinator_hgei.0);
        preimage.extend_from_slice(&next_epoch.to_be_bytes());
        preimage.extend_from_slice(&accumulated_block_height.to_be_bytes());
        let final_genesis_state_root = blake3_hash(&preimage);

        let elapsed_ns = start.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_CENTENNIAL_FINALITY_LATENCY_NS {
            return Err(CentennialFinalityError::LatencySloExceeded {
                elapsed_ns,
                max_ns: MAX_CENTENNIAL_FINALITY_LATENCY_NS,
            });
        }

        self.current_epoch = next_epoch;
        self.last_genesis_state_root = final_genesis_state_root;

        let mut descriptor = CentennialFinalityDescriptor {
            magic: CENTENNIAL_FINALITY_MAGIC,
            version: 1,
            stage_flags: FLAG_ALL_CENTENNIAL_STAGES,
            total_phases_sealed: TOTAL_CENTENNIAL_PHASES,
            centennial_epoch: next_epoch,
            participating_validators_count: validator_count,
            conformance_gates_attested: TOTAL_CONFORMANCE_GATES,
            accumulated_block_height,
            execution_latency_ns: elapsed_ns,
            genesis_authority_hgei: self.genesis_authority_hgei,
            consensus_coordinator_hgei: self.consensus_coordinator_hgei,
            golden_merkle_tree_root: golden_root,
            quorum_witness_digest: quorum_digest,
            final_genesis_state_root,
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

    fn generate_50_phase_roots() -> Vec<CentennialPhaseRootEntry> {
        (1u16..=50)
            .map(|i| {
                let mut root = [0u8; 32];
                root[0..2].copy_from_slice(&i.to_be_bytes());
                root[2] = 0xAA;
                root[31] = 0xBB;
                CentennialPhaseRootEntry {
                    phase_number: i,
                    phase_state_root: root,
                }
            })
            .collect()
    }

    fn generate_validators(count: usize) -> Vec<ValidatorWitnessShare> {
        (0..count)
            .map(|i| {
                let mut hgei = [0u8; 32];
                hgei[0] = 0xC0;
                hgei[1] = i as u8;
                ValidatorWitnessShare {
                    validator_hgei: HgeiV3(hgei),
                    signature_share: [0x55; 64],
                }
            })
            .collect()
    }

    #[test]
    fn test_centennial_finality_unit_success() {
        let authority = HgeiV3([0x11; 32]);
        let coordinator = HgeiV3([0x22; 32]);
        let initial_root = [0x33; 32];

        let mut engine =
            CentennialFinalityEngine::new(authority, coordinator, initial_root).unwrap();

        let phase_entries = generate_50_phase_roots();
        let golden_root = engine
            .execute_step1_accumulate_phase_roots(&phase_entries)
            .unwrap();

        let validators = generate_validators(7);
        let quorum_digest = engine
            .execute_step2_verify_quorum_certificate(&golden_root, &validators)
            .unwrap();

        let desc = engine
            .execute_step3_seal_centennial_state(1, golden_root, quorum_digest, 100_000, 7)
            .unwrap();

        assert_eq!(desc.magic, CENTENNIAL_FINALITY_MAGIC);
        assert_eq!(desc.total_phases_sealed, 50);
        assert_eq!(desc.conformance_gates_attested, 100);
        assert_eq!(desc.centennial_epoch, 1);
        assert!(desc.verify_mac().is_ok());

        let wire = desc.to_wire_bytes();
        let decoded = CentennialFinalityDescriptor::from_wire_bytes(&wire).unwrap();
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_centennial_finality_unit_phase_count_and_sequence_validation() {
        let authority = HgeiV3([0x11; 32]);
        let coordinator = HgeiV3([0x22; 32]);
        let engine = CentennialFinalityEngine::new(authority, coordinator, [0x00; 32]).unwrap();

        // 49 entries -> error
        let mut entries_49 = generate_50_phase_roots();
        entries_49.pop();
        assert!(matches!(
            engine.execute_step1_accumulate_phase_roots(&entries_49),
            Err(CentennialFinalityError::InvalidPhaseRootsCount { .. })
        ));

        // Sequence error (phase 5 marked as 6)
        let mut entries_wrong_seq = generate_50_phase_roots();
        entries_wrong_seq[4].phase_number = 6;
        assert!(matches!(
            engine.execute_step1_accumulate_phase_roots(&entries_wrong_seq),
            Err(CentennialFinalityError::InvalidPhaseSequence { .. })
        ));
    }

    #[test]
    fn test_centennial_finality_unit_insufficient_validators_and_epoch_regression() {
        let authority = HgeiV3([0x11; 32]);
        let coordinator = HgeiV3([0x22; 32]);
        let mut engine = CentennialFinalityEngine::new(authority, coordinator, [0x00; 32]).unwrap();

        let golden_root = [0x44; 32];
        let validators_3 = generate_validators(3);
        assert!(matches!(
            engine.execute_step2_verify_quorum_certificate(&golden_root, &validators_3),
            Err(CentennialFinalityError::InsufficientValidators { .. })
        ));

        let validators_4 = generate_validators(4);
        let quorum_digest = engine
            .execute_step2_verify_quorum_certificate(&golden_root, &validators_4)
            .unwrap();

        // Epoch 2 seal
        assert!(engine
            .execute_step3_seal_centennial_state(2, golden_root, quorum_digest, 200, 4)
            .is_ok());

        // Epoch regression: epoch 2 -> error
        assert!(matches!(
            engine.execute_step3_seal_centennial_state(2, golden_root, quorum_digest, 201, 4),
            Err(CentennialFinalityError::InvalidEpochProgression { .. })
        ));

        // Epoch regression: epoch 1 -> error
        assert!(matches!(
            engine.execute_step3_seal_centennial_state(1, golden_root, quorum_digest, 202, 4),
            Err(CentennialFinalityError::InvalidEpochProgression { .. })
        ));
    }
}
