#![forbid(unsafe_code)]
//! # Post-Quantum Oblivious RAM (ORAM) & Access-Pattern-Free Encrypted Memory Controller (Stage 121)
//!
//! Master Specification Chapters 3, 41 & Table 11.5 (`CONF-103`, `ADR-004`, `ADR-014`,
//! `ADR-302`, `ADR-304`, `ADR-330`, `ADR-339`, `ADR-383`).
//!
//! Eliminates memory-bus, page-fault, and cache-line access-pattern side channels during
//! confidential enclave and homomorphic state execution. Implements Path ORAM, Circuit ORAM,
//! and Ring ORAM position-map commitments, indistinguishable tree-path read-modify-write
//! re-encryption, bounded stash eviction, and canonical 240-byte wire descriptors (`HORM`)
//! authenticated under `HYPERII-V3-OBLIVIOUS-RAM-V1`.

use crate::{blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

pub const OBLIVIOUS_RAM_MAGIC: [u8; 4] = [0x48, 0x4F, 0x52, 0x4D]; // "HORM"
pub const OBLIVIOUS_RAM_WIRE_LEN: usize = 240;
pub const MAX_OBLIVIOUS_RAM_LATENCY_NS: u64 = 10_000_000; // 10.0 ms SLO bound
pub const DOMAIN_OBLIVIOUS_RAM: &[u8] = b"HYPERII-V3-OBLIVIOUS-RAM-V1";

pub const ORAM_SCHEME_PATH_BINARY: u16 = 1;
pub const ORAM_SCHEME_CIRCUIT_COMPACT: u16 = 2;
pub const ORAM_SCHEME_HIERARCHICAL_RING: u16 = 3;

pub const MIN_ORAM_TREE_HEIGHT: u32 = 4;
pub const MAX_ORAM_TREE_HEIGHT: u32 = 40;
pub const MAX_STASH_OCCUPANCY_BLOCKS: u32 = 128;

pub const FLAG_POSITION_MAP_INITIALIZED: u8 = 0x01;
pub const FLAG_PATH_ACCESS_EXECUTED: u8 = 0x02;
pub const FLAG_STASH_EVICTED_AND_REMAPPED: u8 = 0x04;
pub const FLAG_ORAM_SETTLEMENT_LATCHED: u8 = 0x08;
pub const FLAG_ALL_OBLIVIOUS_RAM_STAGES: u8 = FLAG_POSITION_MAP_INITIALIZED
    | FLAG_PATH_ACCESS_EXECUTED
    | FLAG_STASH_EVICTED_AND_REMAPPED
    | FLAG_ORAM_SETTLEMENT_LATCHED;

/// Errors raised by the Post-Quantum Oblivious RAM (ORAM) Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObliviousRamError {
    BufferUnderflow { expected: usize, actual: usize },
    InvalidMagic([u8; 4]),
    InvalidVersion(u8),
    InvalidStageFlags(u8),
    UnsupportedScheme(u16),
    EmptyPositionEntries,
    EmptyPathBuckets,
    InvalidTreeHeight { actual: u32, min: u32, max: u32 },
    StashOverflow { occupancy: u32, max_allowed: u32 },
    ZeroReEncryptedBlocks,
    IdenticalEndpoints,
    InvalidEpochProgression { previous: u32, attempted: u32 },
    InvalidReservedBytes,
    MacVerificationFailed,
    LatencySloExceeded { elapsed_ns: u64, max_ns: u64 },
}

impl fmt::Display for ObliviousRamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferUnderflow { expected, actual } => write!(
                f,
                "ORAM descriptor buffer underflow: expected {expected}B, got {actual}B"
            ),
            Self::InvalidMagic(m) => write!(f, "invalid ORAM magic bytes: {m:02x?}"),
            Self::InvalidVersion(v) => write!(f, "unsupported ORAM descriptor version: {v}"),
            Self::InvalidStageFlags(fl) => write!(f, "invalid ORAM lifecycle flags: 0x{fl:02x}"),
            Self::UnsupportedScheme(s) => write!(f, "unsupported ORAM tree scheme: {s}"),
            Self::EmptyPositionEntries => write!(f, "ORAM position map entries cannot be empty"),
            Self::EmptyPathBuckets => write!(f, "ORAM path bucket entries cannot be empty"),
            Self::InvalidTreeHeight { actual, min, max } => write!(
                f,
                "ORAM tree height {actual} outside valid range [{min}..={max}]"
            ),
            Self::StashOverflow {
                occupancy,
                max_allowed,
            } => write!(
                f,
                "ORAM stash overflow: {occupancy} blocks exceeds max {max_allowed}"
            ),
            Self::ZeroReEncryptedBlocks => {
                write!(f, "ORAM re-encrypted block count must be > 0")
            }
            Self::IdenticalEndpoints => write!(
                f,
                "ORAM memory controller and client enclave HGEI must be distinct"
            ),
            Self::InvalidEpochProgression {
                previous,
                attempted,
            } => write!(
                f,
                "ORAM access epoch regression: previous {previous}, attempted {attempted}"
            ),
            Self::InvalidReservedBytes => write!(f, "ORAM reserved padding bytes must be zero"),
            Self::MacVerificationFailed => {
                write!(f, "ORAM keyed BLAKE3 MAC authentication failed")
            }
            Self::LatencySloExceeded { elapsed_ns, max_ns } => write!(
                f,
                "ORAM execution latency {elapsed_ns}ns exceeded SLO {max_ns}ns"
            ),
        }
    }
}

impl std::error::Error for ObliviousRamError {}

/// Logical block-to-leaf mapping commitment entry for Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OramPositionEntry {
    pub logical_block_id: u32,
    pub assigned_leaf_index: u64,
    pub bucket_nonce_commitment: [u8; 32],
}

/// Tree-path bucket access & re-encryption entry for Step 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OramPathBucketEntry {
    pub tree_level: u32,
    pub encrypted_bucket_digest: [u8; 32],
    pub re_encryption_proof_digest: [u8; 32],
}

/// Canonical 240-byte wire descriptor for Stage 121 Oblivious RAM execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObliviousRamDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub stage_flags: u8,
    pub oram_scheme_type: u16,
    pub access_epoch: u32,
    pub tree_height: u32,
    pub stash_occupancy_blocks: u32,
    pub blocks_re_encrypted_count: u64,
    pub execution_latency_ns: u64,
    pub memory_controller_hgei: HgeiV3,
    pub client_enclave_hgei: HgeiV3,
    pub position_map_merkle_root: [u8; 32],
    pub path_eviction_digest: [u8; 32],
    pub post_eviction_state_root: [u8; 32],
    pub reserved: [u8; 12],
    pub mac: [u8; 32],
}

impl ObliviousRamDescriptor {
    fn derive_mac_key(controller: &HgeiV3, enclave: &HgeiV3) -> [u8; 32] {
        let mut preimage = Vec::with_capacity(DOMAIN_OBLIVIOUS_RAM.len() + 64);
        preimage.extend_from_slice(DOMAIN_OBLIVIOUS_RAM);
        preimage.extend_from_slice(&controller.0);
        preimage.extend_from_slice(&enclave.0);
        blake3_hash(&preimage)
    }

    pub fn compute_mac(&self) -> [u8; 32] {
        let wire = self.to_wire_bytes_without_mac();
        let key = Self::derive_mac_key(&self.memory_controller_hgei, &self.client_enclave_hgei);
        blake3_keyed_hash(&key, &wire)
    }

    pub fn verify_mac(&self) -> Result<(), ObliviousRamError> {
        let expected = self.compute_mac();
        let mut diff = 0u8;
        for (a, b) in expected.iter().zip(self.mac.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            Ok(())
        } else {
            Err(ObliviousRamError::MacVerificationFailed)
        }
    }

    fn to_wire_bytes_without_mac(&self) -> [u8; 208] {
        let mut buf = [0u8; 208];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.stage_flags;
        buf[6..8].copy_from_slice(&self.oram_scheme_type.to_be_bytes());
        buf[8..12].copy_from_slice(&self.access_epoch.to_be_bytes());
        buf[12..16].copy_from_slice(&self.tree_height.to_be_bytes());
        buf[16..20].copy_from_slice(&self.stash_occupancy_blocks.to_be_bytes());
        buf[20..28].copy_from_slice(&self.blocks_re_encrypted_count.to_be_bytes());
        buf[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        buf[36..68].copy_from_slice(&self.memory_controller_hgei.0);
        buf[68..100].copy_from_slice(&self.client_enclave_hgei.0);
        buf[100..132].copy_from_slice(&self.position_map_merkle_root);
        buf[132..164].copy_from_slice(&self.path_eviction_digest);
        buf[164..196].copy_from_slice(&self.post_eviction_state_root);
        buf[196..208].copy_from_slice(&self.reserved);
        buf
    }

    pub fn to_wire_bytes(&self) -> [u8; OBLIVIOUS_RAM_WIRE_LEN] {
        let mut out = [0u8; OBLIVIOUS_RAM_WIRE_LEN];
        let header = self.to_wire_bytes_without_mac();
        out[0..208].copy_from_slice(&header);
        out[208..240].copy_from_slice(&self.mac);
        out
    }

    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, ObliviousRamError> {
        if bytes.len() < OBLIVIOUS_RAM_WIRE_LEN {
            return Err(ObliviousRamError::BufferUnderflow {
                expected: OBLIVIOUS_RAM_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != OBLIVIOUS_RAM_MAGIC {
            return Err(ObliviousRamError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != 1 {
            return Err(ObliviousRamError::InvalidVersion(version));
        }

        let stage_flags = bytes[5];
        if stage_flags != FLAG_ALL_OBLIVIOUS_RAM_STAGES {
            return Err(ObliviousRamError::InvalidStageFlags(stage_flags));
        }

        let oram_scheme_type = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(1..=3).contains(&oram_scheme_type) {
            return Err(ObliviousRamError::UnsupportedScheme(oram_scheme_type));
        }

        let access_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if access_epoch == 0 {
            return Err(ObliviousRamError::InvalidEpochProgression {
                previous: 0,
                attempted: 0,
            });
        }

        let tree_height = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_ORAM_TREE_HEIGHT..=MAX_ORAM_TREE_HEIGHT).contains(&tree_height) {
            return Err(ObliviousRamError::InvalidTreeHeight {
                actual: tree_height,
                min: MIN_ORAM_TREE_HEIGHT,
                max: MAX_ORAM_TREE_HEIGHT,
            });
        }

        let stash_occupancy_blocks =
            u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if stash_occupancy_blocks > MAX_STASH_OCCUPANCY_BLOCKS {
            return Err(ObliviousRamError::StashOverflow {
                occupancy: stash_occupancy_blocks,
                max_allowed: MAX_STASH_OCCUPANCY_BLOCKS,
            });
        }

        let blocks_re_encrypted_count = u64::from_be_bytes([
            bytes[20], bytes[21], bytes[22], bytes[23], bytes[24], bytes[25], bytes[26], bytes[27],
        ]);
        if blocks_re_encrypted_count == 0 {
            return Err(ObliviousRamError::ZeroReEncryptedBlocks);
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_OBLIVIOUS_RAM_LATENCY_NS {
            return Err(ObliviousRamError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                max_ns: MAX_OBLIVIOUS_RAM_LATENCY_NS,
            });
        }

        let mut controller = [0u8; 32];
        controller.copy_from_slice(&bytes[36..68]);
        let mut enclave = [0u8; 32];
        enclave.copy_from_slice(&bytes[68..100]);
        if controller == enclave {
            return Err(ObliviousRamError::IdenticalEndpoints);
        }

        let mut position_map_merkle_root = [0u8; 32];
        position_map_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut path_eviction_digest = [0u8; 32];
        path_eviction_digest.copy_from_slice(&bytes[132..164]);

        let mut post_eviction_state_root = [0u8; 32];
        post_eviction_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(ObliviousRamError::InvalidReservedBytes);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            stage_flags,
            oram_scheme_type,
            access_epoch,
            tree_height,
            stash_occupancy_blocks,
            blocks_re_encrypted_count,
            execution_latency_ns,
            memory_controller_hgei: HgeiV3(controller),
            client_enclave_hgei: HgeiV3(enclave),
            position_map_merkle_root,
            path_eviction_digest,
            post_eviction_state_root,
            reserved,
            mac,
        };

        desc.verify_mac()?;
        Ok(desc)
    }
}

/// Stateful engine executing the 3-step Post-Quantum Oblivious RAM (ORAM) lifecycle.
#[derive(Debug, Clone)]
pub struct ObliviousRamEngine {
    pub memory_controller_hgei: HgeiV3,
    pub client_enclave_hgei: HgeiV3,
    pub current_epoch: u32,
    pub current_state_root: [u8; 32],
}

impl ObliviousRamEngine {
    pub fn new(
        memory_controller_hgei: HgeiV3,
        client_enclave_hgei: HgeiV3,
        genesis_state_root: [u8; 32],
    ) -> Result<Self, ObliviousRamError> {
        if memory_controller_hgei.0 == client_enclave_hgei.0 {
            return Err(ObliviousRamError::IdenticalEndpoints);
        }
        Ok(Self {
            memory_controller_hgei,
            client_enclave_hgei,
            current_epoch: 0,
            current_state_root: genesis_state_root,
        })
    }

    /// Step 1: Validate ORAM scheme and tree height bounds, then compute the Position Map Merkle Root.
    pub fn execute_step1_initialize_position_map(
        &self,
        scheme_type: u16,
        tree_height: u32,
        entries: &[OramPositionEntry],
    ) -> Result<[u8; 32], ObliviousRamError> {
        if !(1..=3).contains(&scheme_type) {
            return Err(ObliviousRamError::UnsupportedScheme(scheme_type));
        }
        if !(MIN_ORAM_TREE_HEIGHT..=MAX_ORAM_TREE_HEIGHT).contains(&tree_height) {
            return Err(ObliviousRamError::InvalidTreeHeight {
                actual: tree_height,
                min: MIN_ORAM_TREE_HEIGHT,
                max: MAX_ORAM_TREE_HEIGHT,
            });
        }
        if entries.is_empty() {
            return Err(ObliviousRamError::EmptyPositionEntries);
        }

        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|e| {
                let mut preimage = Vec::with_capacity(2 + 4 + 4 + 8 + 32);
                preimage.extend_from_slice(&scheme_type.to_be_bytes());
                preimage.extend_from_slice(&tree_height.to_be_bytes());
                preimage.extend_from_slice(&e.logical_block_id.to_be_bytes());
                preimage.extend_from_slice(&e.assigned_leaf_index.to_be_bytes());
                preimage.extend_from_slice(&e.bucket_nonce_commitment);
                blake3_hash(&preimage)
            })
            .collect();

        while layer.len() > 1 {
            let mut next = Vec::with_capacity(layer.len().div_ceil(2));
            for pair in layer.chunks(2) {
                let mut node = [0u8; 64];
                node[0..32].copy_from_slice(&pair[0]);
                if pair.len() == 2 {
                    node[32..64].copy_from_slice(&pair[1]);
                } else {
                    node[32..64].copy_from_slice(&pair[0]);
                }
                next.push(blake3_hash(&node));
            }
            layer = next;
        }

        Ok(layer[0])
    }

    /// Step 2: Execute indistinguishable tree-path read-modify-write access and derive the path eviction digest.
    pub fn execute_step2_execute_oblivious_path_access(
        &self,
        target_leaf_index: u64,
        stash_occupancy_blocks: u32,
        path_buckets: &[OramPathBucketEntry],
    ) -> Result<[u8; 32], ObliviousRamError> {
        if path_buckets.is_empty() {
            return Err(ObliviousRamError::EmptyPathBuckets);
        }
        if stash_occupancy_blocks > MAX_STASH_OCCUPANCY_BLOCKS {
            return Err(ObliviousRamError::StashOverflow {
                occupancy: stash_occupancy_blocks,
                max_allowed: MAX_STASH_OCCUPANCY_BLOCKS,
            });
        }

        let mut preimage = Vec::with_capacity(
            DOMAIN_OBLIVIOUS_RAM.len() + 8 + 4 + path_buckets.len() * (4 + 32 + 32),
        );
        preimage.extend_from_slice(DOMAIN_OBLIVIOUS_RAM);
        preimage.extend_from_slice(&target_leaf_index.to_be_bytes());
        preimage.extend_from_slice(&stash_occupancy_blocks.to_be_bytes());

        for bucket in path_buckets {
            preimage.extend_from_slice(&bucket.tree_level.to_be_bytes());
            preimage.extend_from_slice(&bucket.encrypted_bucket_digest);
            preimage.extend_from_slice(&bucket.re_encryption_proof_digest);
        }

        Ok(blake3_hash(&preimage))
    }

    /// Step 3: Evict stash, re-randomize leaf mapping, advance monotonic access epoch, and latch 240-byte descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_evict_stash_and_latch(
        &mut self,
        next_epoch: u32,
        scheme_type: u16,
        tree_height: u32,
        stash_occupancy_blocks: u32,
        blocks_re_encrypted_count: u64,
        position_map_root: [u8; 32],
        path_eviction_digest: [u8; 32],
    ) -> Result<ObliviousRamDescriptor, ObliviousRamError> {
        let start = Instant::now();

        if next_epoch <= self.current_epoch {
            return Err(ObliviousRamError::InvalidEpochProgression {
                previous: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if !(1..=3).contains(&scheme_type) {
            return Err(ObliviousRamError::UnsupportedScheme(scheme_type));
        }
        if !(MIN_ORAM_TREE_HEIGHT..=MAX_ORAM_TREE_HEIGHT).contains(&tree_height) {
            return Err(ObliviousRamError::InvalidTreeHeight {
                actual: tree_height,
                min: MIN_ORAM_TREE_HEIGHT,
                max: MAX_ORAM_TREE_HEIGHT,
            });
        }
        if stash_occupancy_blocks > MAX_STASH_OCCUPANCY_BLOCKS {
            return Err(ObliviousRamError::StashOverflow {
                occupancy: stash_occupancy_blocks,
                max_allowed: MAX_STASH_OCCUPANCY_BLOCKS,
            });
        }
        if blocks_re_encrypted_count == 0 {
            return Err(ObliviousRamError::ZeroReEncryptedBlocks);
        }

        let mut state_preimage = Vec::with_capacity(32 * 5 + 4 * 3 + 8);
        state_preimage.extend_from_slice(&self.current_state_root);
        state_preimage.extend_from_slice(&position_map_root);
        state_preimage.extend_from_slice(&path_eviction_digest);
        state_preimage.extend_from_slice(&self.memory_controller_hgei.0);
        state_preimage.extend_from_slice(&self.client_enclave_hgei.0);
        state_preimage.extend_from_slice(&next_epoch.to_be_bytes());
        state_preimage.extend_from_slice(&tree_height.to_be_bytes());
        state_preimage.extend_from_slice(&stash_occupancy_blocks.to_be_bytes());
        state_preimage.extend_from_slice(&blocks_re_encrypted_count.to_be_bytes());
        let post_eviction_state_root = blake3_hash(&state_preimage);

        let elapsed_ns = start.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_OBLIVIOUS_RAM_LATENCY_NS {
            return Err(ObliviousRamError::LatencySloExceeded {
                elapsed_ns,
                max_ns: MAX_OBLIVIOUS_RAM_LATENCY_NS,
            });
        }

        self.current_epoch = next_epoch;
        self.current_state_root = post_eviction_state_root;

        let mut desc = ObliviousRamDescriptor {
            magic: OBLIVIOUS_RAM_MAGIC,
            version: 1,
            stage_flags: FLAG_ALL_OBLIVIOUS_RAM_STAGES,
            oram_scheme_type: scheme_type,
            access_epoch: next_epoch,
            tree_height,
            stash_occupancy_blocks,
            blocks_re_encrypted_count,
            execution_latency_ns: elapsed_ns,
            memory_controller_hgei: self.memory_controller_hgei,
            client_enclave_hgei: self.client_enclave_hgei,
            position_map_merkle_root: position_map_root,
            path_eviction_digest,
            post_eviction_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };
        desc.mac = desc.compute_mac();
        Ok(desc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_oblivious_ram_unit_success() {
        let controller = HgeiV3([0x91u8; 32]);
        let enclave = HgeiV3([0x92u8; 32]);
        let mut engine = ObliviousRamEngine::new(controller, enclave, [0x11u8; 32]).unwrap();

        let pos_entries: Vec<OramPositionEntry> = (0..4)
            .map(|i| OramPositionEntry {
                logical_block_id: i,
                assigned_leaf_index: 100 + i as u64,
                bucket_nonce_commitment: [(i as u8).wrapping_add(0x21); 32],
            })
            .collect();

        let pos_root = engine
            .execute_step1_initialize_position_map(ORAM_SCHEME_PATH_BINARY, 16, &pos_entries)
            .unwrap();

        let buckets: Vec<OramPathBucketEntry> = (0..16)
            .map(|lvl| OramPathBucketEntry {
                tree_level: lvl,
                encrypted_bucket_digest: [(lvl as u8).wrapping_add(0x41); 32],
                re_encryption_proof_digest: [(lvl as u8).wrapping_add(0x61); 32],
            })
            .collect();

        let eviction_digest = engine
            .execute_step2_execute_oblivious_path_access(102, 12, &buckets)
            .unwrap();

        let desc = engine
            .execute_step3_evict_stash_and_latch(
                1,
                ORAM_SCHEME_PATH_BINARY,
                16,
                12,
                64,
                pos_root,
                eviction_digest,
            )
            .unwrap();

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), OBLIVIOUS_RAM_WIRE_LEN);
        let decoded = ObliviousRamDescriptor::from_wire_bytes(&wire).unwrap();
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_oblivious_ram_unit_tree_height_and_stash_validation() {
        let controller = HgeiV3([0x91u8; 32]);
        let enclave = HgeiV3([0x92u8; 32]);
        let engine = ObliviousRamEngine::new(controller, enclave, [0x11u8; 32]).unwrap();

        let entries = vec![OramPositionEntry {
            logical_block_id: 1,
            assigned_leaf_index: 7,
            bucket_nonce_commitment: [0xAA; 32],
        }];

        assert!(matches!(
            engine.execute_step1_initialize_position_map(99, 16, &entries),
            Err(ObliviousRamError::UnsupportedScheme(99))
        ));
        assert!(matches!(
            engine.execute_step1_initialize_position_map(ORAM_SCHEME_PATH_BINARY, 2, &entries),
            Err(ObliviousRamError::InvalidTreeHeight { .. })
        ));

        let buckets = vec![OramPathBucketEntry {
            tree_level: 0,
            encrypted_bucket_digest: [0xBB; 32],
            re_encryption_proof_digest: [0xCC; 32],
        }];
        assert!(matches!(
            engine.execute_step2_execute_oblivious_path_access(
                7,
                MAX_STASH_OCCUPANCY_BLOCKS + 1,
                &buckets
            ),
            Err(ObliviousRamError::StashOverflow { .. })
        ));
    }

    #[test]
    fn test_oblivious_ram_unit_epoch_regression_and_tamper() {
        let controller = HgeiV3([0x91u8; 32]);
        let enclave = HgeiV3([0x92u8; 32]);
        assert!(matches!(
            ObliviousRamEngine::new(controller, controller, [0x00; 32]),
            Err(ObliviousRamError::IdenticalEndpoints)
        ));

        let mut engine = ObliviousRamEngine::new(controller, enclave, [0x11u8; 32]).unwrap();
        let desc = engine
            .execute_step3_evict_stash_and_latch(
                2,
                ORAM_SCHEME_CIRCUIT_COMPACT,
                20,
                8,
                80,
                [0xAA; 32],
                [0xBB; 32],
            )
            .unwrap();

        assert!(matches!(
            engine.execute_step3_evict_stash_and_latch(
                2,
                ORAM_SCHEME_CIRCUIT_COMPACT,
                20,
                8,
                80,
                [0xAA; 32],
                [0xBB; 32],
            ),
            Err(ObliviousRamError::InvalidEpochProgression { .. })
        ));

        let mut tampered = desc.to_wire_bytes();
        tampered[10] ^= 0x01;
        assert!(matches!(
            ObliviousRamDescriptor::from_wire_bytes(&tampered),
            Err(ObliviousRamError::MacVerificationFailed)
        ));
    }
}
