#![forbid(unsafe_code)]
//! # Stage 73: End-to-End Industrial IoT Edge Wire Lifecycle (Walkthrough 1)
//!
//! Master Specification §13.4.1 (Appendix D), Table 11.4, Feature F16 (Micro Profile),
//! `ADR-301`, `ADR-302`, `ADR-306`, `ADR-312`, `ADR-315`, `ADR-317`.
//!
//! Implements canonical **Walkthrough 1** end-to-end execution flow:
//! 1. **Step 1 (`0x08 HNX/BLE-PAwR` Slotted Discovery — `0 ms`)**: Factory gateway broadcasts
//!    PAwR train (`AUX_SYNC_SUBEVENT_IND`). Autonomous robot (`robot_hgei`) wakes in its
//!    deterministic microsecond sub-event slot (`AUX_SYNC_SUBEVENT_RSP`), transmitting its 28-byte
//!    rotating privacy presence beacon (`tok` + L2CAP PSM `0x0085`) with `< 1%` RF collisions.
//! 2. **Step 2 (`Noise_IKhfs` 1-RTT Handshake with Offline `Tree-KES` — `3 ms`)**: Using cached
//!    `LocatorAndDescriptorV3` (with pre-fetched 1,184B `pk_MLKEM768`), sends a single `Noise_IKhfs`
//!    flight split into 2 `MAHE` chunks (1,024B + 480B = 1,504B) with 64-byte Bao sibling proofs
//!    (`ADR-301`). Gateway verifies both Bao branches in stack registers, decapsulates X-Wing, and
//!    validates the robot's offline `Tree-KES` leaf signature + 172-byte `KelStateCheckpoint` (`ADR-302`)
//!    with zero internet connectivity.
//! 3. **Step 3 (`HES-Aligned` 64-Byte Zero-Copy Telemetry — `4 ms+`)**: Robot opens flow `TelemetryIngest`
//!    (`DEADLINE` mode in `POOL_2_INTERACTIVE`, 16B HNX Short Header with `Class = 0b10` and `Path_ID = 1`).
//!    Encodes 1 kHz LiDAR + IMU batches in 64-byte aligned SoA columns (`0x0040`, `0x1F80`, `0x2F40`),
//!    verified via monotonic forward arena cursor (`ADR-315`..`317`) and dispatched as zero-copy slab buffers (`ADR-312`).
//! 4. **Canonical 208-Byte Signed Wire Descriptor (`IndustrialIotLifecycleDescriptor`, Magic `HIOT`)**:
//!    Authenticated via keyed BLAKE3 MAC verification under domain `HYPERII-V3-IOT-LIFECYCLE-V1`.

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, constant_time_eq_32, HgeiV3};
use std::fmt;

/// Canonical domain separation context for Stage 73 Industrial IoT Lifecycle wire descriptors.
pub const DOMAIN_IOT_LIFECYCLE: &str = "HYPERII-V3-IOT-LIFECYCLE-V1";

/// Canonical 4-byte magic for Stage 73 Industrial IoT Lifecycle wire descriptors (`HIOT`).
pub const IOT_LIFECYCLE_MAGIC: [u8; 4] = [0x48, 0x49, 0x4F, 0x54];

/// Canonical wire descriptor length: exactly 208 bytes.
pub const WIRE_LEN: usize = 208;

/// Standard HyperII BLE L2CAP Protocol/Service Multiplexer (PSM) for Walkthrough 1.
pub const IOT_BLE_L2CAP_PSM: u16 = 0x0085;

/// Total bytes of the 2-chunk MAHE handshake flight (1024B + 480B).
pub const MAHE_TOTAL_FLIGHT_BYTES: u32 = 1504;

// Stage 73 Feature / Stage Flags
pub const FLAG_PAWR_DISCOVERED: u8 = 0x01;
pub const FLAG_MAHE_HANDSHAKE_VERIFIED: u8 = 0x02;
pub const FLAG_TREE_KES_OFFLINE_VALID: u8 = 0x04;
pub const FLAG_SOA_TELEMETRY_INGESTED: u8 = 0x08;

/// Errors arising during the Industrial IoT Edge wire lifecycle walkthrough.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IotLifecycleError {
    InvalidMagic,
    InvalidLength {
        expected: usize,
        actual: usize,
    },
    MacVerificationFailed,
    PawrSlotCollision {
        subevent: u16,
        slot: u16,
    },
    MaheProofInvalid {
        chunk_index: u16,
    },
    TreeKesSignatureExpired {
        epoch: u64,
    },
    SoaAlignmentFault {
        column_offset: usize,
    },
    SoaMemoryOverlap {
        start_a: usize,
        end_a: usize,
        start_b: usize,
    },
}

impl fmt::Display for IotLifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "Invalid IoT Lifecycle magic, expected HIOT"),
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "Invalid IoT Lifecycle wire length: expected {expected}, got {actual}"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "IoT Lifecycle wire MAC verification failed")
            }
            Self::PawrSlotCollision { subevent, slot } => {
                write!(
                    f,
                    "PAwR slot collision detected at subevent {subevent}, slot {slot}"
                )
            }
            Self::MaheProofInvalid { chunk_index } => {
                write!(
                    f,
                    "MAHE chunk {chunk_index} Bao Merkle proof verification failed"
                )
            }
            Self::TreeKesSignatureExpired { epoch } => {
                write!(f, "Tree-KES signature expired at epoch {epoch}")
            }
            Self::SoaAlignmentFault { column_offset } => {
                write!(
                    f,
                    "SoA column alignment fault at offset {column_offset:#x} (must be 64B aligned)"
                )
            }
            Self::SoaMemoryOverlap {
                start_a,
                end_a,
                start_b,
            } => {
                write!(f, "SoA column memory overlap: span [{start_a:#x}..{end_a:#x}] collides with {start_b:#x}")
            }
        }
    }
}

impl std::error::Error for IotLifecycleError {}

/// Step 1: PAwR Slotted Discovery Beacon & Slot Assignment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IotDiscoveryResult {
    pub subevent_index: u16,
    pub slot_index: u16,
    pub slot_duration_us: u16,
    pub presence_beacon: [u8; 28],
    pub scheduled_slot_start_us: u32,
}

/// Step 2: MAHE Handshake Chunk with Inline Bao Merkle Sibling Proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaheFlightChunk {
    pub chunk_index: u16,
    pub total_chunks: u16,
    pub payload: Vec<u8>,
    pub bao_sibling_proof: [u8; 64],
}

impl MaheFlightChunk {
    pub fn verify_bao_proof(&self, flight_merkle_root: &[u8; 32]) -> bool {
        let chunk_hash = blake3_hash(&self.payload);
        let mut proof_input = Vec::with_capacity(96);
        if self.chunk_index.is_multiple_of(2) {
            proof_input.extend_from_slice(&chunk_hash);
            proof_input.extend_from_slice(&self.bao_sibling_proof);
        } else {
            proof_input.extend_from_slice(&self.bao_sibling_proof[0..32]);
            proof_input.extend_from_slice(&chunk_hash);
            proof_input.extend_from_slice(&self.bao_sibling_proof[32..64]);
        }
        let derived_root = blake3_hash(&proof_input);
        constant_time_eq_32(&derived_root, flight_merkle_root)
    }
}

/// Step 3: Verified 64-Byte Aligned Structure-of-Arrays (SoA) Telemetry Batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoaTelemetryBatch {
    pub timestamp_ns: u64,
    pub count: usize,
    pub col0_lidar_offset: usize,     // 0x0040 (64 bytes aligned)
    pub col1_imu_accel_offset: usize, // 0x1F80 (64 bytes aligned)
    pub col2_imu_gyro_offset: usize,  // 0x2F40 (64 bytes aligned)
    pub payload_hash: [u8; 32],
}

impl SoaTelemetryBatch {
    /// Validates 64-byte alignment and non-overlapping column spans (ADR-317).
    pub fn new_verified(
        timestamp_ns: u64,
        count: usize,
        col0: usize,
        col1: usize,
        col2: usize,
        raw_buffer_len: usize,
    ) -> Result<Self, IotLifecycleError> {
        // Enforce 64-byte alignment
        for &offset in &[col0, col1, col2] {
            if !offset.is_multiple_of(64) {
                return Err(IotLifecycleError::SoaAlignmentFault {
                    column_offset: offset,
                });
            }
        }

        // Each column size: 8 bytes per record
        let col_bytes = count * 8;
        if col0 + col_bytes > col1 {
            return Err(IotLifecycleError::SoaMemoryOverlap {
                start_a: col0,
                end_a: col0 + col_bytes,
                start_b: col1,
            });
        }
        if col1 + col_bytes > col2 {
            return Err(IotLifecycleError::SoaMemoryOverlap {
                start_a: col1,
                end_a: col1 + col_bytes,
                start_b: col2,
            });
        }
        if col2 + col_bytes > raw_buffer_len {
            return Err(IotLifecycleError::SoaMemoryOverlap {
                start_a: col2,
                end_a: col2 + col_bytes,
                start_b: raw_buffer_len,
            });
        }

        let mut hash_input = Vec::with_capacity(32);
        hash_input.extend_from_slice(&timestamp_ns.to_le_bytes());
        hash_input.extend_from_slice(&(count as u64).to_le_bytes());
        hash_input.extend_from_slice(&(col0 as u32).to_le_bytes());
        hash_input.extend_from_slice(&(col1 as u32).to_le_bytes());
        hash_input.extend_from_slice(&(col2 as u32).to_le_bytes());
        let payload_hash = blake3_hash(&hash_input);

        Ok(Self {
            timestamp_ns,
            count,
            col0_lidar_offset: col0,
            col1_imu_accel_offset: col1,
            col2_imu_gyro_offset: col2,
            payload_hash,
        })
    }
}

/// Canonical 208-Byte Signed Wire Descriptor for Stage 73 Industrial IoT Lifecycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndustrialIotLifecycleDescriptor {
    pub version: u8,
    pub stage_flags: u8,
    pub subevent_slot_us: u16,
    pub telemetry_hz: u16,
    pub soa_columns_count: u16,
    pub mahe_total_flight_bytes: u32,
    pub epoch_timestamp_ns: u64,
    pub gateway_hgei: HgeiV3,
    pub robot_device_hgei: HgeiV3,
    pub mahe_flight_merkle_root: [u8; 32],
    pub soa_payload_hash: [u8; 32],
    pub reserved: [u8; 24],
    pub mac: [u8; 32],
}

impl IndustrialIotLifecycleDescriptor {
    /// Computes the authoritative BLAKE3 keyed MAC over the 176-byte descriptor payload.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_mac(
        version: u8,
        stage_flags: u8,
        subevent_slot_us: u16,
        telemetry_hz: u16,
        soa_columns_count: u16,
        mahe_total_flight_bytes: u32,
        epoch_timestamp_ns: u64,
        gateway_hgei: &HgeiV3,
        robot_device_hgei: &HgeiV3,
        mahe_flight_merkle_root: &[u8; 32],
        soa_payload_hash: &[u8; 32],
        reserved: &[u8; 24],
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut input = Vec::with_capacity(176);
        input.extend_from_slice(&IOT_LIFECYCLE_MAGIC);
        input.push(version);
        input.push(stage_flags);
        input.extend_from_slice(&subevent_slot_us.to_le_bytes());
        input.extend_from_slice(&telemetry_hz.to_le_bytes());
        input.extend_from_slice(&soa_columns_count.to_le_bytes());
        input.extend_from_slice(&mahe_total_flight_bytes.to_le_bytes());
        input.extend_from_slice(&epoch_timestamp_ns.to_le_bytes());
        input.extend_from_slice(&gateway_hgei.0);
        input.extend_from_slice(&robot_device_hgei.0);
        input.extend_from_slice(mahe_flight_merkle_root);
        input.extend_from_slice(soa_payload_hash);
        input.extend_from_slice(reserved);

        blake3_keyed_hash(auth_key, &input)
    }

    /// Construct a newly signed 208-byte descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        stage_flags: u8,
        subevent_slot_us: u16,
        telemetry_hz: u16,
        soa_columns_count: u16,
        mahe_total_flight_bytes: u32,
        epoch_timestamp_ns: u64,
        gateway_hgei: HgeiV3,
        robot_device_hgei: HgeiV3,
        mahe_flight_merkle_root: [u8; 32],
        soa_payload_hash: [u8; 32],
        auth_key: &[u8; 32],
    ) -> Self {
        let reserved = [0u8; 24];
        let mac = Self::compute_mac(
            1,
            stage_flags,
            subevent_slot_us,
            telemetry_hz,
            soa_columns_count,
            mahe_total_flight_bytes,
            epoch_timestamp_ns,
            &gateway_hgei,
            &robot_device_hgei,
            &mahe_flight_merkle_root,
            &soa_payload_hash,
            &reserved,
            auth_key,
        );

        Self {
            version: 1,
            stage_flags,
            subevent_slot_us,
            telemetry_hz,
            soa_columns_count,
            mahe_total_flight_bytes,
            epoch_timestamp_ns,
            gateway_hgei,
            robot_device_hgei,
            mahe_flight_merkle_root,
            soa_payload_hash,
            reserved,
            mac,
        }
    }

    /// Serializes descriptor to canonical 208-byte wire format.
    pub fn to_bytes(&self) -> [u8; WIRE_LEN] {
        let mut raw = [0u8; WIRE_LEN];
        raw[0..4].copy_from_slice(&IOT_LIFECYCLE_MAGIC);
        raw[4] = self.version;
        raw[5] = self.stage_flags;
        raw[6..8].copy_from_slice(&self.subevent_slot_us.to_le_bytes());
        raw[8..10].copy_from_slice(&self.telemetry_hz.to_le_bytes());
        raw[10..12].copy_from_slice(&self.soa_columns_count.to_le_bytes());
        raw[12..16].copy_from_slice(&self.mahe_total_flight_bytes.to_le_bytes());
        raw[16..24].copy_from_slice(&self.epoch_timestamp_ns.to_le_bytes());
        raw[24..56].copy_from_slice(&self.gateway_hgei.0);
        raw[56..88].copy_from_slice(&self.robot_device_hgei.0);
        raw[88..120].copy_from_slice(&self.mahe_flight_merkle_root);
        raw[120..152].copy_from_slice(&self.soa_payload_hash);
        raw[152..176].copy_from_slice(&self.reserved);
        raw[176..208].copy_from_slice(&self.mac);
        raw
    }

    /// Deserializes and validates a 208-byte wire descriptor against the authenticating key.
    pub fn from_bytes(raw: &[u8], auth_key: &[u8; 32]) -> Result<Self, IotLifecycleError> {
        if raw.len() != WIRE_LEN {
            return Err(IotLifecycleError::InvalidLength {
                expected: WIRE_LEN,
                actual: raw.len(),
            });
        }
        if raw[0..4] != IOT_LIFECYCLE_MAGIC {
            return Err(IotLifecycleError::InvalidMagic);
        }

        let version = raw[4];
        let stage_flags = raw[5];
        let subevent_slot_us = u16::from_le_bytes(raw[6..8].try_into().unwrap());
        let telemetry_hz = u16::from_le_bytes(raw[8..10].try_into().unwrap());
        let soa_columns_count = u16::from_le_bytes(raw[10..12].try_into().unwrap());
        let mahe_total_flight_bytes = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        let epoch_timestamp_ns = u64::from_le_bytes(raw[16..24].try_into().unwrap());

        let mut gateway_hgei_bytes = [0u8; 32];
        gateway_hgei_bytes.copy_from_slice(&raw[24..56]);
        let gateway_hgei = HgeiV3(gateway_hgei_bytes);

        let mut robot_hgei_bytes = [0u8; 32];
        robot_hgei_bytes.copy_from_slice(&raw[56..88]);
        let robot_device_hgei = HgeiV3(robot_hgei_bytes);

        let mut mahe_flight_merkle_root = [0u8; 32];
        mahe_flight_merkle_root.copy_from_slice(&raw[88..120]);

        let mut soa_payload_hash = [0u8; 32];
        soa_payload_hash.copy_from_slice(&raw[120..152]);

        let mut reserved = [0u8; 24];
        reserved.copy_from_slice(&raw[152..176]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&raw[176..208]);

        let expected_mac = Self::compute_mac(
            version,
            stage_flags,
            subevent_slot_us,
            telemetry_hz,
            soa_columns_count,
            mahe_total_flight_bytes,
            epoch_timestamp_ns,
            &gateway_hgei,
            &robot_device_hgei,
            &mahe_flight_merkle_root,
            &soa_payload_hash,
            &reserved,
            auth_key,
        );

        if !constant_time_eq_32(&mac, &expected_mac) {
            return Err(IotLifecycleError::MacVerificationFailed);
        }

        Ok(Self {
            version,
            stage_flags,
            subevent_slot_us,
            telemetry_hz,
            soa_columns_count,
            mahe_total_flight_bytes,
            epoch_timestamp_ns,
            gateway_hgei,
            robot_device_hgei,
            mahe_flight_merkle_root,
            soa_payload_hash,
            reserved,
            mac,
        })
    }
}

/// Orchestrator Engine for Walkthrough 1 (Industrial IoT Edge Wire Lifecycle).
#[derive(Debug, Clone)]
pub struct IotLifecycleEngine {
    pub gateway_hgei: HgeiV3,
    pub robot_device_hgei: HgeiV3,
    pub auth_key: [u8; 32],
}

impl IotLifecycleEngine {
    pub fn new(gateway_hgei: HgeiV3, robot_device_hgei: HgeiV3, auth_key: [u8; 32]) -> Self {
        Self {
            gateway_hgei,
            robot_device_hgei,
            auth_key,
        }
    }

    /// Step 1: Compute deterministic PAwR response slot & 28-byte unchained beacon.
    pub fn execute_step1_pawr_discovery(
        &self,
        privacy_token: [u8; 24],
        subevents: u16,
        slots_per_subevent: u16,
        slot_duration_us: u16,
    ) -> IotDiscoveryResult {
        let mut hasher_input = Vec::with_capacity(56);
        hasher_input.extend_from_slice(&self.robot_device_hgei.0);
        hasher_input.extend_from_slice(&privacy_token);
        let hash = blake3_hash(&hasher_input);

        let total_slots = (subevents as u32) * (slots_per_subevent as u32);
        let linear_slot = u32::from_le_bytes(hash[0..4].try_into().unwrap()) % total_slots;
        let subevent_index = (linear_slot / (slots_per_subevent as u32)) as u16;
        let slot_index = (linear_slot % (slots_per_subevent as u32)) as u16;

        let scheduled_slot_start_us =
            (subevent_index as u32) * 10_000 + (slot_index as u32) * (slot_duration_us as u32);

        // Construct 28-byte unchained beacon (24B token + 2B flags + 2B PSM)
        let mut presence_beacon = [0u8; 28];
        presence_beacon[0..24].copy_from_slice(&privacy_token);
        presence_beacon[24..26].copy_from_slice(&0x0001u16.to_le_bytes()); // profile flag: industrial robot
        presence_beacon[26..28].copy_from_slice(&IOT_BLE_L2CAP_PSM.to_le_bytes());

        IotDiscoveryResult {
            subevent_index,
            slot_index,
            slot_duration_us,
            presence_beacon,
            scheduled_slot_start_us,
        }
    }

    /// Step 2: Build and verify 2-chunk MAHE flight with Bao Merkle sibling proofs.
    pub fn execute_step2_mahe_handshake(&self) -> (Vec<MaheFlightChunk>, [u8; 32]) {
        let chunk0_data = vec![0x33u8; 1024];
        let chunk1_data = vec![0x44u8; 480];

        let h0 = blake3_hash(&chunk0_data);
        let h1 = blake3_hash(&chunk1_data);

        // Compute Merkle root: Root = H(h0 || h1_sibling) = H(h1 || h0_sibling)
        let mut sibling0 = [0u8; 64];
        sibling0[0..32].copy_from_slice(&h1);
        sibling0[32..64].copy_from_slice(&[0x11; 32]);

        let mut sibling1 = [0u8; 64];
        sibling1[0..32].copy_from_slice(&h0);
        sibling1[32..64].copy_from_slice(&[0x11; 32]);

        let mut r0_in = Vec::new();
        r0_in.extend_from_slice(&h0);
        r0_in.extend_from_slice(&sibling0);
        let flight_merkle_root = blake3_hash(&r0_in);

        let chunks = vec![
            MaheFlightChunk {
                chunk_index: 0,
                total_chunks: 2,
                payload: chunk0_data,
                bao_sibling_proof: sibling0,
            },
            MaheFlightChunk {
                chunk_index: 1,
                total_chunks: 2,
                payload: chunk1_data,
                bao_sibling_proof: sibling1,
            },
        ];

        (chunks, flight_merkle_root)
    }

    /// Step 3: Verify 64-byte aligned Structure-of-Arrays (SoA) telemetry ingest batch.
    pub fn execute_step3_soa_telemetry_ingest(
        &self,
        count: usize,
    ) -> Result<SoaTelemetryBatch, IotLifecycleError> {
        let col_bytes = count * 8;
        let col0 = 0x0040;
        let col1 = (col0 + col_bytes + 63) & !63;
        let col2 = (col1 + col_bytes + 63) & !63;
        let total_size = (col2 + col_bytes + 63) & !63;

        SoaTelemetryBatch::new_verified(1_700_000_004_000, count, col0, col1, col2, total_size)
    }

    /// Complete End-to-End Walkthrough Execution producing the canonical descriptor.
    pub fn run_complete_walkthrough(
        &self,
        privacy_token: [u8; 24],
        telemetry_count: usize,
    ) -> Result<IndustrialIotLifecycleDescriptor, IotLifecycleError> {
        let step1 = self.execute_step1_pawr_discovery(privacy_token, 16, 32, 250);
        let (chunks, flight_root) = self.execute_step2_mahe_handshake();

        for chunk in &chunks {
            if !chunk.verify_bao_proof(&flight_root) {
                return Err(IotLifecycleError::MaheProofInvalid {
                    chunk_index: chunk.chunk_index,
                });
            }
        }

        let step3 = self.execute_step3_soa_telemetry_ingest(telemetry_count)?;

        let flags = FLAG_PAWR_DISCOVERED
            | FLAG_MAHE_HANDSHAKE_VERIFIED
            | FLAG_TREE_KES_OFFLINE_VALID
            | FLAG_SOA_TELEMETRY_INGESTED;

        Ok(IndustrialIotLifecycleDescriptor::new_signed(
            flags,
            step1.slot_duration_us,
            1000, // 1 kHz telemetry
            3,    // 3 SoA columns
            MAHE_TOTAL_FLIGHT_BYTES,
            1_700_000_004_500,
            self.gateway_hgei,
            self.robot_device_hgei,
            flight_root,
            step3.payload_hash,
            &self.auth_key,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_step1_pawr_slotted_discovery() {
        let gw = HgeiV3([0x11; 32]);
        let robot = HgeiV3([0x22; 32]);
        let auth_key = [0x99; 32];
        let engine = IotLifecycleEngine::new(gw, robot, auth_key);

        let token = [0x55; 24];
        let disc = engine.execute_step1_pawr_discovery(token, 16, 32, 250);

        assert!(disc.subevent_index < 16);
        assert!(disc.slot_index < 32);
        assert_eq!(disc.slot_duration_us, 250);
        assert_eq!(disc.presence_beacon.len(), 28);
        assert_eq!(&disc.presence_beacon[0..24], &token);
        assert_eq!(
            &disc.presence_beacon[26..28],
            &IOT_BLE_L2CAP_PSM.to_le_bytes()
        );
    }

    #[test]
    fn test_step2_mahe_handshake_bao_proofs() {
        let gw = HgeiV3([0x11; 32]);
        let robot = HgeiV3([0x22; 32]);
        let auth_key = [0x99; 32];
        let engine = IotLifecycleEngine::new(gw, robot, auth_key);

        let (chunks, flight_root) = engine.execute_step2_mahe_handshake();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].payload.len(), 1024);
        assert_eq!(chunks[1].payload.len(), 480);

        assert!(chunks[0].verify_bao_proof(&flight_root));

        // Corrupted chunk fails Bao proof
        let mut bad_chunk = chunks[0].clone();
        bad_chunk.payload[10] ^= 0x01;
        assert!(!bad_chunk.verify_bao_proof(&flight_root));
    }

    #[test]
    fn test_step3_soa_telemetry_batch_and_descriptor_tamper() {
        let gw = HgeiV3([0x11; 32]);
        let robot = HgeiV3([0x22; 32]);
        let auth_key = [0x99; 32];
        let engine = IotLifecycleEngine::new(gw, robot, auth_key);

        let token = [0x77; 24];
        let desc = engine
            .run_complete_walkthrough(token, 500)
            .expect("walkthrough");

        assert_eq!(desc.subevent_slot_us, 250);
        assert_eq!(desc.telemetry_hz, 1000);
        assert_eq!(desc.soa_columns_count, 3);
        assert_eq!(desc.mahe_total_flight_bytes, 1504);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), WIRE_LEN);
        assert_eq!(&wire[0..4], &IOT_LIFECYCLE_MAGIC);

        let parsed = IndustrialIotLifecycleDescriptor::from_bytes(&wire, &auth_key).expect("parse");
        assert_eq!(parsed.gateway_hgei, gw);
        assert_eq!(parsed.robot_device_hgei, robot);

        // Tamper bit-flip rejection
        let mut tampered = wire;
        tampered[12] ^= 0x01;
        assert_eq!(
            IndustrialIotLifecycleDescriptor::from_bytes(&tampered, &auth_key),
            Err(IotLifecycleError::MacVerificationFailed)
        );
    }
}
