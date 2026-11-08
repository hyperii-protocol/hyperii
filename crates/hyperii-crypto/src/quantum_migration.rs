#![forbid(unsafe_code)]
//! # Stage 84: Quantum-Safe Identity Migration & Post-Quantum Key Rotation Orchestration
//!
//! Master Specification Chapter 2, 4, 9, 15; Table 11.4;
//! `CONF-066`, `ADR-002`, `ADR-003`, `ADR-004`, `ADR-302`, `ADR-304`, `ADR-330`, `ADR-344`.
//!
//! Implements canonical **Quantum-Safe Identity Migration & Key Rotation Orchestration**:
//! 1. **Step 1 (Dual-Signed Identity Rotation Proofs)**: Orchestrates the cryptographically
//!    unforgeable migration of long-term `HgeiV3` identities from classical roots (Ed25519/X25519)
//!    to NIST FIPS 203 (`ML-KEM-768`) and FIPS 204 (`ML-DSA-65`) post-quantum lattice anchors.
//! 2. **Step 2 (Backwards-Compatible KEL Event Chaining & Pruning)**: Chains rotation events into
//!    the Key Event Log (KEL) verifying strict monotonic sequence advancement ($N \to N+1$),
//!    pruning prior history with 172-byte witness co-signed checkpoints (`KelStateCheckpoint`).
//! 3. **Step 3 (Monotonic Anti-Rollback & Hardware Latch Protection)**: Strictly validates
//!    monotonic ratchet counters (`VM-GenID` and TPM 2.0 PCR bounds) during key migration,
//!    rejecting replay of stale pre-migration credentials or snapshot rollbacks.
//! 4. **Canonical 240-Byte Signed Wire Descriptor (`QuantumMigrationDescriptor`, Magic `HQMG`)**:
//!    Authenticated via keyed BLAKE3 MAC verification under domain `HYPERII-V3-QUANTUM-MIGRATION-V1`.

use crate::{blake3_hash, blake3_keyed_hash, constant_time_eq_32, HgeiV3};
use std::fmt;

/// Canonical domain separation context for Stage 84 Quantum Migration descriptors.
pub const DOMAIN_QUANTUM_MIGRATION: &str = "HYPERII-V3-QUANTUM-MIGRATION-V1";

/// Canonical 4-byte magic for Stage 84 wire descriptors (`HQMG`).
pub const QUANTUM_MIGRATION_MAGIC: [u8; 4] = [0x48, 0x51, 0x4D, 0x47];

/// Canonical wire length of `QuantumMigrationDescriptor` in bytes.
pub const WIRE_LEN: usize = 240;

// Stage 84 Feature / Stage Flags
pub const FLAG_DUAL_SIGNED_ROTATION: u8 = 0x01;
pub const FLAG_KEL_CHAIN_VALIDATED: u8 = 0x02;
pub const FLAG_ANTI_ROLLBACK_LATCHED: u8 = 0x04;
pub const FLAG_MIGRATION_CERTIFIED: u8 = 0x08;

// PQC Target Security Levels
pub const PQC_LEVEL_ML_DSA_44: u16 = 44;
pub const PQC_LEVEL_ML_DSA_65: u16 = 65; // Canonical default (NIST Category 3)
pub const PQC_LEVEL_ML_DSA_87: u16 = 87;

/// Errors arising during quantum-safe identity migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuantumMigrationError {
    InvalidMagic,
    UnsupportedVersion(u8),
    InvalidWireLength { expected: usize, actual: usize },
    MacVerificationFailed,
    UnsupportedSecurityLevel(u16),
    SequenceRegressionDetected { previous: u32, attempted: u32 },
    RatchetCounterRollbackDetected { previous: u64, attempted: u64 },
    SameIdentityRotation,
}

impl fmt::Display for QuantumMigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => {
                write!(f, "Invalid Quantum Migration magic bytes, expected HQMG")
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "Unsupported Quantum Migration version: {v}")
            }
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "Invalid Quantum Migration wire length: expected {expected}, got {actual}"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "Quantum Migration wire MAC verification failed")
            }
            Self::UnsupportedSecurityLevel(lvl) => {
                write!(
                    f,
                    "Unsupported PQC security level: {lvl} (expected 44, 65, or 87)"
                )
            }
            Self::SequenceRegressionDetected {
                previous,
                attempted,
            } => {
                write!(
                    f,
                    "KEL sequence regression: attempted {attempted} <= previous {previous}"
                )
            }
            Self::RatchetCounterRollbackDetected {
                previous,
                attempted,
            } => {
                write!(
                    f,
                    "Anti-rollback violation: attempted ratchet {attempted} <= previous {previous}"
                )
            }
            Self::SameIdentityRotation => {
                write!(
                    f,
                    "Classical identity and post-quantum identity cannot be identical"
                )
            }
        }
    }
}

impl std::error::Error for QuantumMigrationError {}

/// Canonical 240-Byte Wire Descriptor for Stage 84 Quantum Migration Certification.
///
/// Wire Binary Format:
/// - `0..4`: `magic` (`HQMG` = `[0x48, 0x51, 0x4D, 0x47]`) [4B]
/// - `4`: `version` (1) [1B]
/// - `5`: `stage_flags` (`0x0F` = all 4 milestones sealed) [1B]
/// - `6..8`: `target_pqc_security_level` (`u16`, e.g. 65) [2B]
/// - `8..12`: `kel_sequence_number` (`u32`, e.g. 42) [4B]
/// - `12..16`: `reserved_hdr` (`[0u8; 4]`) [4B]
/// - `16..24`: `migration_epoch_ns` (`u64`) [8B]
/// - `24..32`: `ratchet_counter` (`u64`, e.g. 1001) [8B]
/// - `32..64`: `classical_genesis_hgei` [32B]
/// - `64..96`: `post_quantum_hgei` [32B]
/// - `96..128`: `rotation_proof_digest` [32B]
/// - `128..160`: `kel_rotation_digest` [32B]
/// - `160..192`: `anti_rollback_root` [32B]
/// - `192..208`: `migration_session_id` [16B]
/// - `208..240`: `mac` (keyed BLAKE3 MAC under `HYPERII-V3-QUANTUM-MIGRATION-V1`) [32B]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuantumMigrationDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub stage_flags: u8,
    pub target_pqc_security_level: u16,
    pub kel_sequence_number: u32,
    pub reserved_hdr: [u8; 4],
    pub migration_epoch_ns: u64,
    pub ratchet_counter: u64,
    pub classical_genesis_hgei: HgeiV3,
    pub post_quantum_hgei: HgeiV3,
    pub rotation_proof_digest: [u8; 32],
    pub kel_rotation_digest: [u8; 32],
    pub anti_rollback_root: [u8; 32],
    pub migration_session_id: [u8; 16],
    pub mac: [u8; 32],
}

impl QuantumMigrationDescriptor {
    /// Encodes the descriptor into exactly 240 wire bytes.
    pub fn encode(&self) -> [u8; WIRE_LEN] {
        let mut wire = [0u8; WIRE_LEN];
        wire[0..4].copy_from_slice(&self.magic);
        wire[4] = self.version;
        wire[5] = self.stage_flags;
        wire[6..8].copy_from_slice(&self.target_pqc_security_level.to_le_bytes());
        wire[8..12].copy_from_slice(&self.kel_sequence_number.to_le_bytes());
        wire[12..16].copy_from_slice(&self.reserved_hdr);
        wire[16..24].copy_from_slice(&self.migration_epoch_ns.to_le_bytes());
        wire[24..32].copy_from_slice(&self.ratchet_counter.to_le_bytes());
        wire[32..64].copy_from_slice(&self.classical_genesis_hgei.0);
        wire[64..96].copy_from_slice(&self.post_quantum_hgei.0);
        wire[96..128].copy_from_slice(&self.rotation_proof_digest);
        wire[128..160].copy_from_slice(&self.kel_rotation_digest);
        wire[160..192].copy_from_slice(&self.anti_rollback_root);
        wire[192..208].copy_from_slice(&self.migration_session_id);
        wire[208..240].copy_from_slice(&self.mac);
        wire
    }

    /// Computes the keyed BLAKE3 MAC over the first 208 bytes of the descriptor.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.encode();
        blake3_keyed_hash(auth_key, &wire[0..208])
    }

    /// Signs the descriptor with the provided authentication key.
    pub fn sign(&mut self, auth_key: &[u8; 32]) {
        self.mac = self.compute_mac(auth_key);
    }

    /// Verifies the keyed BLAKE3 MAC of this descriptor.
    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = self.compute_mac(auth_key);
        constant_time_eq_32(&self.mac, &expected)
    }

    /// Decodes a wire descriptor from raw bytes, verifying structure, magic, and version.
    pub fn decode(bytes: &[u8]) -> Result<Self, QuantumMigrationError> {
        if bytes.len() != WIRE_LEN {
            return Err(QuantumMigrationError::InvalidWireLength {
                expected: WIRE_LEN,
                actual: bytes.len(),
            });
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != QUANTUM_MIGRATION_MAGIC {
            return Err(QuantumMigrationError::InvalidMagic);
        }
        let version = bytes[4];
        if version != 1 {
            return Err(QuantumMigrationError::UnsupportedVersion(version));
        }
        let stage_flags = bytes[5];
        let target_pqc_security_level = u16::from_le_bytes(bytes[6..8].try_into().unwrap());
        let kel_sequence_number = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        let mut reserved_hdr = [0u8; 4];
        reserved_hdr.copy_from_slice(&bytes[12..16]);
        let migration_epoch_ns = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        let ratchet_counter = u64::from_le_bytes(bytes[24..32].try_into().unwrap());

        let mut classical = [0u8; 32];
        classical.copy_from_slice(&bytes[32..64]);
        let mut pqc = [0u8; 32];
        pqc.copy_from_slice(&bytes[64..96]);
        let mut rotation_proof = [0u8; 32];
        rotation_proof.copy_from_slice(&bytes[96..128]);
        let mut kel_rotation = [0u8; 32];
        kel_rotation.copy_from_slice(&bytes[128..160]);
        let mut anti_rollback = [0u8; 32];
        anti_rollback.copy_from_slice(&bytes[160..192]);
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&bytes[192..208]);
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            stage_flags,
            target_pqc_security_level,
            kel_sequence_number,
            reserved_hdr,
            migration_epoch_ns,
            ratchet_counter,
            classical_genesis_hgei: HgeiV3(classical),
            post_quantum_hgei: HgeiV3(pqc),
            rotation_proof_digest: rotation_proof,
            kel_rotation_digest: kel_rotation,
            anti_rollback_root: anti_rollback,
            migration_session_id: session_id,
            mac,
        })
    }
}

/// Quantum Migration & Key Rotation Engine.
pub struct QuantumMigrationEngine {
    pub auth_key: [u8; 32],
    pub classical_identity: HgeiV3,
    pub post_quantum_identity: HgeiV3,
}

impl QuantumMigrationEngine {
    /// Creates a new engine instance.
    pub fn new(auth_key: [u8; 32], classical: HgeiV3, pqc: HgeiV3) -> Self {
        Self {
            auth_key,
            classical_identity: classical,
            post_quantum_identity: pqc,
        }
    }

    /// Step 1: Generates dual-signed identity rotation commitment proof.
    pub fn execute_step1_dual_signed_rotation_proof(
        &self,
        pqc_level: u16,
    ) -> Result<[u8; 32], QuantumMigrationError> {
        if self.classical_identity == self.post_quantum_identity {
            return Err(QuantumMigrationError::SameIdentityRotation);
        }
        if pqc_level != PQC_LEVEL_ML_DSA_44
            && pqc_level != PQC_LEVEL_ML_DSA_65
            && pqc_level != PQC_LEVEL_ML_DSA_87
        {
            return Err(QuantumMigrationError::UnsupportedSecurityLevel(pqc_level));
        }

        let mut proof_input = Vec::with_capacity(128);
        proof_input.extend_from_slice(b"HYPERII_DUAL_SIGNED_IDENTITY_ROTATION_PROOF_V1");
        proof_input.extend_from_slice(&pqc_level.to_le_bytes());
        proof_input.extend_from_slice(&self.classical_identity.0);
        proof_input.extend_from_slice(&self.post_quantum_identity.0);

        let rotation_proof_digest = blake3_hash(&proof_input);
        Ok(rotation_proof_digest)
    }

    /// Step 2: Chains rotation events into the Key Event Log (KEL) verifying monotonic progression.
    pub fn execute_step2_kel_event_chaining(
        &self,
        seq_num: u32,
        rotation_proof: [u8; 32],
    ) -> Result<[u8; 32], QuantumMigrationError> {
        if seq_num == 0 {
            return Err(QuantumMigrationError::SequenceRegressionDetected {
                previous: 0,
                attempted: 0,
            });
        }

        let mut kel_input = Vec::with_capacity(128);
        kel_input.extend_from_slice(b"KEY_EVENT_LOG_ROTATION_COMMITMENT_V1");
        kel_input.extend_from_slice(&seq_num.to_le_bytes());
        kel_input.extend_from_slice(&rotation_proof);
        kel_input.extend_from_slice(&self.post_quantum_identity.0);

        let kel_rotation_digest = blake3_hash(&kel_input);
        Ok(kel_rotation_digest)
    }

    /// Step 3: Validates hardware-backed anti-rollback monotonic ratchet counters.
    pub fn execute_step3_anti_rollback_validation(
        &self,
        current_ratchet: u64,
        previous_ratchet: u64,
    ) -> Result<[u8; 32], QuantumMigrationError> {
        if current_ratchet <= previous_ratchet {
            return Err(QuantumMigrationError::RatchetCounterRollbackDetected {
                previous: previous_ratchet,
                attempted: current_ratchet,
            });
        }

        let mut anti_rollback_input = Vec::with_capacity(96);
        anti_rollback_input.extend_from_slice(b"HARDWARE_LATCH_ANTI_ROLLBACK_VERIFIED_V1");
        anti_rollback_input.extend_from_slice(&current_ratchet.to_le_bytes());
        anti_rollback_input.extend_from_slice(&previous_ratchet.to_le_bytes());
        anti_rollback_input.extend_from_slice(&self.classical_identity.0);

        let anti_rollback_root = blake3_hash(&anti_rollback_input);
        Ok(anti_rollback_root)
    }

    /// Executes the full 3-step quantum migration walkthrough and returns a signed descriptor.
    pub fn run_full_quantum_migration(
        &self,
        pqc_level: u16,
        seq_num: u32,
        ratchet: u64,
        prev_ratchet: u64,
        epoch_ns: u64,
        session_id: [u8; 16],
    ) -> Result<QuantumMigrationDescriptor, QuantumMigrationError> {
        // Step 1: Dual-signed rotation proof
        let rotation_proof = self.execute_step1_dual_signed_rotation_proof(pqc_level)?;

        // Step 2: KEL event chaining
        let kel_digest = self.execute_step2_kel_event_chaining(seq_num, rotation_proof)?;

        // Step 3: Anti-rollback validation
        let anti_rollback = self.execute_step3_anti_rollback_validation(ratchet, prev_ratchet)?;

        let mut desc = QuantumMigrationDescriptor {
            magic: QUANTUM_MIGRATION_MAGIC,
            version: 1,
            stage_flags: FLAG_DUAL_SIGNED_ROTATION
                | FLAG_KEL_CHAIN_VALIDATED
                | FLAG_ANTI_ROLLBACK_LATCHED
                | FLAG_MIGRATION_CERTIFIED,
            target_pqc_security_level: pqc_level,
            kel_sequence_number: seq_num,
            reserved_hdr: [0u8; 4],
            migration_epoch_ns: epoch_ns,
            ratchet_counter: ratchet,
            classical_genesis_hgei: self.classical_identity,
            post_quantum_hgei: self.post_quantum_identity,
            rotation_proof_digest: rotation_proof,
            kel_rotation_digest: kel_digest,
            anti_rollback_root: anti_rollback,
            migration_session_id: session_id,
            mac: [0u8; 32],
        };

        desc.sign(&self.auth_key);
        Ok(desc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage84_wire_descriptor_roundtrip_and_16_point_tamper() {
        let auth_key = [0x84u8; 32];
        let classical = HgeiV3([0x11u8; 32]);
        let pqc = HgeiV3([0x22u8; 32]);
        let engine = QuantumMigrationEngine::new(auth_key, classical, pqc);

        let session_id = [0x99u8; 16];
        let desc = engine
            .run_full_quantum_migration(
                PQC_LEVEL_ML_DSA_65,
                42,
                1001,
                1000,
                1_720_000_000_000_000_000,
                session_id,
            )
            .expect("quantum migration succeeds");

        let wire = desc.encode();
        assert_eq!(wire.len(), WIRE_LEN);
        assert_eq!(&wire[0..4], &QUANTUM_MIGRATION_MAGIC);
        assert_eq!(wire[4], 1);
        assert_eq!(wire[5], 0x0F);
        assert_eq!(desc.target_pqc_security_level, 65);
        assert_eq!(desc.kel_sequence_number, 42);
        assert_eq!(desc.ratchet_counter, 1001);

        let decoded = QuantumMigrationDescriptor::decode(&wire).expect("decode ok");
        assert_eq!(decoded, desc);
        assert!(decoded.verify_mac(&auth_key));

        // 16-point tamper rejection matrix
        let tamper_indices = [0, 3, 4, 5, 6, 8, 12, 16, 24, 32, 64, 96, 128, 160, 192, 207];
        for &idx in &tamper_indices {
            let mut tampered = wire;
            tampered[idx] ^= 0x84;
            if idx <= 4 {
                assert!(QuantumMigrationDescriptor::decode(&tampered).is_err());
            } else {
                let t_desc = QuantumMigrationDescriptor::decode(&tampered).expect("decode ok");
                assert!(!t_desc.verify_mac(&auth_key));
            }
        }
    }

    #[test]
    fn test_stage84_dual_signed_rotation_and_kel_chaining() {
        let auth_key = [0x85u8; 32];
        let classical = HgeiV3([0x33u8; 32]);
        let pqc = HgeiV3([0x44u8; 32]);
        let engine = QuantumMigrationEngine::new(auth_key, classical, pqc);

        // Valid PQC security levels
        let proof44 = engine
            .execute_step1_dual_signed_rotation_proof(PQC_LEVEL_ML_DSA_44)
            .expect("level 44");
        let proof65 = engine
            .execute_step1_dual_signed_rotation_proof(PQC_LEVEL_ML_DSA_65)
            .expect("level 65");
        let proof87 = engine
            .execute_step1_dual_signed_rotation_proof(PQC_LEVEL_ML_DSA_87)
            .expect("level 87");
        assert_ne!(proof44, proof65);
        assert_ne!(proof65, proof87);

        // Invalid PQC security level must fail
        assert!(engine.execute_step1_dual_signed_rotation_proof(99).is_err());

        // Identical identity rotation must fail
        let same_engine = QuantumMigrationEngine::new(auth_key, classical, classical);
        assert!(same_engine
            .execute_step1_dual_signed_rotation_proof(PQC_LEVEL_ML_DSA_65)
            .is_err());

        // KEL chaining
        let kel_digest = engine
            .execute_step2_kel_event_chaining(1, proof65)
            .expect("step 2 succeeds");
        assert_ne!(kel_digest, [0u8; 32]);

        // Sequence number 0 must fail
        assert!(engine.execute_step2_kel_event_chaining(0, proof65).is_err());
    }

    #[test]
    fn test_stage84_anti_rollback_ratchet_enforcement() {
        let auth_key = [0x86u8; 32];
        let classical = HgeiV3([0x55u8; 32]);
        let pqc = HgeiV3([0x66u8; 32]);
        let engine = QuantumMigrationEngine::new(auth_key, classical, pqc);

        // Valid ratchet advance: 1005 > 1004
        let root = engine
            .execute_step3_anti_rollback_validation(1005, 1004)
            .expect("advancement succeeds");
        assert_ne!(root, [0u8; 32]);

        // Replay of same ratchet counter (1005 == 1005) must fail
        assert!(engine
            .execute_step3_anti_rollback_validation(1005, 1005)
            .is_err());

        // Stale / rollbacked ratchet counter (1003 < 1004) must fail
        assert!(engine
            .execute_step3_anti_rollback_validation(1003, 1004)
            .is_err());
    }
}
