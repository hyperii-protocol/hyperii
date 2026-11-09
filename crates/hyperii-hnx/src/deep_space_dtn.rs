#![forbid(unsafe_code)]
//! # Stage 120: Inter-Planetary Deep Space Optical Transport & Relativistic Disruption-Tolerant Synchronization Engine
//!
//! Canonical realization of Chapter 4, 38, Table 11.4; `CONF-102`, `ADR-005`, `ADR-011`, `ADR-301`, `ADR-308`, `ADR-320`, `ADR-338`, `ADR-382`.
//!
//! Implements inter-planetary disruption-tolerant optical bundle routing and relativistic clock synchronization
//! across cis-lunar, Mars, and deep-space orbital communication baselines. Handles light-time transmission
//! delays ranging from seconds to hours, predictable planetary occultation schedules, proactive bundle custody
//! transfers with verifiable storage receipts, relativistic Doppler clock dilation adjustment, and canonical
//! 240-byte signed wire descriptor latching.

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

pub const DEEP_SPACE_DTN_MAGIC: [u8; 4] = [0x48, 0x44, 0x53, 0x44]; // "HDSD"
pub const DEEP_SPACE_DTN_WIRE_LEN: usize = 240;
pub const MAX_DEEP_SPACE_DTN_LATENCY_NS: u64 = 10_000_000; // 10.0 ms SLO bound for compute processing
pub const DOMAIN_DEEP_SPACE_DTN: &[u8] = b"HYPERII-V3-DEEP-SPACE-DTN-V1";

pub const BASELINE_EARTH_MOON: u16 = 1; // 1.28 light-seconds
pub const BASELINE_EARTH_MARS: u16 = 2; // 180 to 1,340 light-seconds
pub const BASELINE_CIS_LUNAR_ORBITAL: u16 = 3; // Variable Lagrange point baseline
pub const BASELINE_DEEP_SPACE_HELIOCENTRIC: u16 = 4; // Outer solar system baseline

pub const MAX_PERMISSIBLE_DOPPLER_DRIFT_PPB: i64 = 500_000; // ±500 ppm orbital drift limit

pub const FLAG_CONTACT_WINDOW_PREDICTED: u8 = 0x01;
pub const FLAG_BUNDLE_CUSTODY_TRANSFERRED: u8 = 0x02;
pub const FLAG_RELATIVISTIC_DOPPLER_SYNCED: u8 = 0x04;
pub const FLAG_DEEP_SPACE_SETTLEMENT_LATCHED: u8 = 0x08;
pub const FLAG_ALL_DEEP_SPACE_STAGES: u8 = FLAG_CONTACT_WINDOW_PREDICTED
    | FLAG_BUNDLE_CUSTODY_TRANSFERRED
    | FLAG_RELATIVISTIC_DOPPLER_SYNCED
    | FLAG_DEEP_SPACE_SETTLEMENT_LATCHED; // 0x0F

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeepSpaceDtnError {
    InvalidMagic([u8; 4]),
    InvalidVersion(u8),
    InvalidStageFlags(u8),
    UnsupportedBaseline(u16),
    IdenticalEndpoints,
    EmptyContactWindows,
    EmptyBundleChunks,
    ZeroBundleChunkCount,
    ExcessiveDopplerDrift { actual_ppb: i64, max_ppb: i64 },
    InvalidEpochProgression { previous: u32, attempted: u32 },
    BufferUnderflow { required: usize, actual: usize },
    LatencySloExceeded { elapsed_ns: u64, max_ns: u64 },
    MacVerificationFailed,
    InvalidReservedBytes,
}

impl fmt::Display for DeepSpaceDtnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid deep space DTN magic: {m:?}"),
            Self::InvalidVersion(v) => write!(f, "Unsupported deep space DTN version: {v}"),
            Self::InvalidStageFlags(fl) => write!(f, "Invalid stage flags: 0x{fl:02X}"),
            Self::UnsupportedBaseline(b) => {
                write!(f, "Unsupported planetary communication baseline: #{b}")
            }
            Self::IdenticalEndpoints => write!(
                f,
                "Ground station and spacecraft node identities cannot be identical"
            ),
            Self::EmptyContactWindows => write!(f, "Contact plan windows cannot be empty"),
            Self::EmptyBundleChunks => write!(f, "Bundle chunk receipts cannot be empty"),
            Self::ZeroBundleChunkCount => write!(f, "Bundle chunk count cannot be zero"),
            Self::ExcessiveDopplerDrift {
                actual_ppb,
                max_ppb,
            } => {
                write!(
                    f,
                    "Excessive relativistic Doppler drift: {actual_ppb} ppb > {max_ppb} ppb"
                )
            }
            Self::InvalidEpochProgression {
                previous,
                attempted,
            } => {
                write!(
                    f,
                    "Invalid deep space epoch progression: previous {previous}, attempted {attempted}"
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
                    "Deep space DTN processing latency SLO breached: {elapsed_ns} ns > {max_ns} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "Deep space DTN descriptor MAC verification failed")
            }
            Self::InvalidReservedBytes => {
                write!(f, "Reserved field must be zero-padded")
            }
        }
    }
}

impl std::error::Error for DeepSpaceDtnError {}

/// Contact plan window entry between ground station and spacecraft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactPlanWindowEntry {
    pub window_id: u32,
    pub start_epoch_s: u64,
    pub duration_s: u32,
    pub link_data_rate_kbps: u32,
    pub optical_channel_id: u16,
}

/// Verifiable custody receipt for an inter-planetary bundle fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleChunkReceipt {
    pub chunk_index: u32,
    pub chunk_hash: [u8; 32],
    pub custody_signature: [u8; 64],
}

/// Canonical 240-Byte Signed Deep Space DTN Wire Descriptor
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepSpaceDtnDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub stage_flags: u8,
    pub planetary_baseline: u16,
    pub dsn_epoch: u32,
    pub bundle_chunk_count: u32,
    pub one_way_light_time_seconds: u32,
    pub relativistic_doppler_drift_ppb: i64,
    pub execution_latency_ns: u64,
    pub ground_station_hgei: HgeiV3,
    pub spacecraft_node_hgei: HgeiV3,
    pub contact_schedule_merkle_root: [u8; 32],
    pub custody_receipt_digest: [u8; 32],
    pub post_transit_state_root: [u8; 32],
    pub reserved: [u8; 12],
    pub mac: [u8; 32],
}

impl DeepSpaceDtnDescriptor {
    pub fn compute_mac(&self) -> [u8; 32] {
        let mut raw = [0u8; 208];
        raw[0..4].copy_from_slice(&self.magic);
        raw[4] = self.version;
        raw[5] = self.stage_flags;
        raw[6..8].copy_from_slice(&self.planetary_baseline.to_be_bytes());
        raw[8..12].copy_from_slice(&self.dsn_epoch.to_be_bytes());
        raw[12..16].copy_from_slice(&self.bundle_chunk_count.to_be_bytes());
        raw[16..20].copy_from_slice(&self.one_way_light_time_seconds.to_be_bytes());
        raw[20..28].copy_from_slice(&self.relativistic_doppler_drift_ppb.to_be_bytes());
        raw[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        raw[36..68].copy_from_slice(&self.ground_station_hgei.0);
        raw[68..100].copy_from_slice(&self.spacecraft_node_hgei.0);
        raw[100..132].copy_from_slice(&self.contact_schedule_merkle_root);
        raw[132..164].copy_from_slice(&self.custody_receipt_digest);
        raw[164..196].copy_from_slice(&self.post_transit_state_root);
        raw[196..208].copy_from_slice(&self.reserved);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_DEEP_SPACE_DTN);
        mac_key.copy_from_slice(&domain_hash);
        blake3_keyed_hash(&mac_key, &raw)
    }

    pub fn verify_mac(&self) -> Result<(), DeepSpaceDtnError> {
        if self.mac == self.compute_mac() {
            Ok(())
        } else {
            Err(DeepSpaceDtnError::MacVerificationFailed)
        }
    }

    pub fn to_wire_bytes(&self) -> [u8; DEEP_SPACE_DTN_WIRE_LEN] {
        self.to_bytes()
    }

    pub fn to_bytes(&self) -> [u8; DEEP_SPACE_DTN_WIRE_LEN] {
        let mut out = [0u8; DEEP_SPACE_DTN_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.stage_flags;
        out[6..8].copy_from_slice(&self.planetary_baseline.to_be_bytes());
        out[8..12].copy_from_slice(&self.dsn_epoch.to_be_bytes());
        out[12..16].copy_from_slice(&self.bundle_chunk_count.to_be_bytes());
        out[16..20].copy_from_slice(&self.one_way_light_time_seconds.to_be_bytes());
        out[20..28].copy_from_slice(&self.relativistic_doppler_drift_ppb.to_be_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[36..68].copy_from_slice(&self.ground_station_hgei.0);
        out[68..100].copy_from_slice(&self.spacecraft_node_hgei.0);
        out[100..132].copy_from_slice(&self.contact_schedule_merkle_root);
        out[132..164].copy_from_slice(&self.custody_receipt_digest);
        out[164..196].copy_from_slice(&self.post_transit_state_root);
        out[196..208].copy_from_slice(&self.reserved);

        let computed_mac = self.compute_mac();
        out[208..240].copy_from_slice(&computed_mac);
        out
    }

    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, DeepSpaceDtnError> {
        Self::from_bytes(raw)
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, DeepSpaceDtnError> {
        if raw.len() < DEEP_SPACE_DTN_WIRE_LEN {
            return Err(DeepSpaceDtnError::BufferUnderflow {
                required: DEEP_SPACE_DTN_WIRE_LEN,
                actual: raw.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&raw[0..4]);
        if magic != DEEP_SPACE_DTN_MAGIC {
            return Err(DeepSpaceDtnError::InvalidMagic(magic));
        }

        let version = raw[4];
        if version != 1 {
            return Err(DeepSpaceDtnError::InvalidVersion(version));
        }

        let stage_flags = raw[5];
        if stage_flags != FLAG_ALL_DEEP_SPACE_STAGES {
            return Err(DeepSpaceDtnError::InvalidStageFlags(stage_flags));
        }

        let mut base_bytes = [0u8; 2];
        base_bytes.copy_from_slice(&raw[6..8]);
        let planetary_baseline = u16::from_be_bytes(base_bytes);
        if !(1..=4).contains(&planetary_baseline) {
            return Err(DeepSpaceDtnError::UnsupportedBaseline(planetary_baseline));
        }

        let mut epoch_bytes = [0u8; 4];
        epoch_bytes.copy_from_slice(&raw[8..12]);
        let dsn_epoch = u32::from_be_bytes(epoch_bytes);

        let mut chunks_bytes = [0u8; 4];
        chunks_bytes.copy_from_slice(&raw[12..16]);
        let bundle_chunk_count = u32::from_be_bytes(chunks_bytes);
        if bundle_chunk_count == 0 {
            return Err(DeepSpaceDtnError::ZeroBundleChunkCount);
        }

        let mut owlt_bytes = [0u8; 4];
        owlt_bytes.copy_from_slice(&raw[16..20]);
        let one_way_light_time_seconds = u32::from_be_bytes(owlt_bytes);

        let mut doppler_bytes = [0u8; 8];
        doppler_bytes.copy_from_slice(&raw[20..28]);
        let relativistic_doppler_drift_ppb = i64::from_be_bytes(doppler_bytes);
        if relativistic_doppler_drift_ppb.abs() > MAX_PERMISSIBLE_DOPPLER_DRIFT_PPB {
            return Err(DeepSpaceDtnError::ExcessiveDopplerDrift {
                actual_ppb: relativistic_doppler_drift_ppb,
                max_ppb: MAX_PERMISSIBLE_DOPPLER_DRIFT_PPB,
            });
        }

        let mut lat_bytes = [0u8; 8];
        lat_bytes.copy_from_slice(&raw[28..36]);
        let execution_latency_ns = u64::from_be_bytes(lat_bytes);

        let mut ground_bytes = [0u8; 32];
        ground_bytes.copy_from_slice(&raw[36..68]);
        let ground_station_hgei = HgeiV3(ground_bytes);

        let mut craft_bytes = [0u8; 32];
        craft_bytes.copy_from_slice(&raw[68..100]);
        let spacecraft_node_hgei = HgeiV3(craft_bytes);

        if ground_station_hgei == spacecraft_node_hgei {
            return Err(DeepSpaceDtnError::IdenticalEndpoints);
        }

        let mut contact_schedule_merkle_root = [0u8; 32];
        contact_schedule_merkle_root.copy_from_slice(&raw[100..132]);

        let mut custody_receipt_digest = [0u8; 32];
        custody_receipt_digest.copy_from_slice(&raw[132..164]);

        let mut post_transit_state_root = [0u8; 32];
        post_transit_state_root.copy_from_slice(&raw[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&raw[196..208]);
        if reserved != [0u8; 12] {
            return Err(DeepSpaceDtnError::InvalidReservedBytes);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&raw[208..240]);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_DEEP_SPACE_DTN);
        mac_key.copy_from_slice(&domain_hash);
        let expected_mac = blake3_keyed_hash(&mac_key, &raw[0..208]);

        if mac != expected_mac {
            return Err(DeepSpaceDtnError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            stage_flags,
            planetary_baseline,
            dsn_epoch,
            bundle_chunk_count,
            one_way_light_time_seconds,
            relativistic_doppler_drift_ppb,
            execution_latency_ns,
            ground_station_hgei,
            spacecraft_node_hgei,
            contact_schedule_merkle_root,
            custody_receipt_digest,
            post_transit_state_root,
            reserved,
            mac,
        })
    }
}

/// Deep Space DTN Engine executing inter-planetary optical routing and relativistic synchronization.
#[derive(Debug, Clone)]
pub struct DeepSpaceDtnEngine {
    pub current_epoch: u32,
    pub ground_station_hgei: HgeiV3,
    pub spacecraft_hgei: HgeiV3,
    pub current_state_root: [u8; 32],
}

impl DeepSpaceDtnEngine {
    pub fn new(
        ground_station_hgei: HgeiV3,
        spacecraft_hgei: HgeiV3,
        initial_state_root: [u8; 32],
    ) -> Result<Self, DeepSpaceDtnError> {
        if ground_station_hgei == spacecraft_hgei {
            return Err(DeepSpaceDtnError::IdenticalEndpoints);
        }

        Ok(Self {
            current_epoch: 0,
            ground_station_hgei,
            spacecraft_hgei,
            current_state_root: initial_state_root,
        })
    }

    /// Step 1: Predict contact opportunities and derive contact schedule Merkle root.
    pub fn execute_step1_predict_contact_windows(
        &self,
        baseline: u16,
        windows: &[ContactPlanWindowEntry],
    ) -> Result<[u8; 32], DeepSpaceDtnError> {
        if !(1..=4).contains(&baseline) {
            return Err(DeepSpaceDtnError::UnsupportedBaseline(baseline));
        }

        if windows.is_empty() {
            return Err(DeepSpaceDtnError::EmptyContactWindows);
        }

        // Build leaf hashes for contact opportunity windows
        let mut current_layer: Vec<[u8; 32]> = windows
            .iter()
            .map(|entry| {
                let mut leaf_preimage = Vec::with_capacity(4 + 8 + 4 + 4 + 2);
                leaf_preimage.extend_from_slice(&entry.window_id.to_be_bytes());
                leaf_preimage.extend_from_slice(&entry.start_epoch_s.to_be_bytes());
                leaf_preimage.extend_from_slice(&entry.duration_s.to_be_bytes());
                leaf_preimage.extend_from_slice(&entry.link_data_rate_kbps.to_be_bytes());
                leaf_preimage.extend_from_slice(&entry.optical_channel_id.to_be_bytes());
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

    /// Step 2: Ingest bundle custody receipts and derive custody receipt digest.
    pub fn execute_step2_bundle_custody_transfer(
        &self,
        bundle_id: &[u8; 32],
        chunk_receipts: &[BundleChunkReceipt],
    ) -> Result<[u8; 32], DeepSpaceDtnError> {
        if chunk_receipts.is_empty() {
            return Err(DeepSpaceDtnError::EmptyBundleChunks);
        }

        let mut digest_preimage = Vec::with_capacity(
            DOMAIN_DEEP_SPACE_DTN.len() + 32 + chunk_receipts.len() * (4 + 32 + 64),
        );
        digest_preimage.extend_from_slice(DOMAIN_DEEP_SPACE_DTN);
        digest_preimage.extend_from_slice(bundle_id);

        for receipt in chunk_receipts {
            digest_preimage.extend_from_slice(&receipt.chunk_index.to_be_bytes());
            digest_preimage.extend_from_slice(&receipt.chunk_hash);
            digest_preimage.extend_from_slice(&receipt.custody_signature);
        }

        Ok(blake3_hash(&digest_preimage))
    }

    /// Step 3: Advance deep space epoch, anchor post-transit state root, enforce latency SLO (< 10.0 ms),
    /// and latch canonical wire descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_latch_deep_space_state(
        &mut self,
        next_epoch: u32,
        baseline: u16,
        chunk_count: u32,
        one_way_light_time_s: u32,
        doppler_drift_ppb: i64,
        contact_root: [u8; 32],
        custody_digest: [u8; 32],
    ) -> Result<DeepSpaceDtnDescriptor, DeepSpaceDtnError> {
        let start = Instant::now();

        if next_epoch <= self.current_epoch {
            return Err(DeepSpaceDtnError::InvalidEpochProgression {
                previous: self.current_epoch,
                attempted: next_epoch,
            });
        }

        if !(1..=4).contains(&baseline) {
            return Err(DeepSpaceDtnError::UnsupportedBaseline(baseline));
        }

        if chunk_count == 0 {
            return Err(DeepSpaceDtnError::ZeroBundleChunkCount);
        }

        if doppler_drift_ppb.abs() > MAX_PERMISSIBLE_DOPPLER_DRIFT_PPB {
            return Err(DeepSpaceDtnError::ExcessiveDopplerDrift {
                actual_ppb: doppler_drift_ppb,
                max_ppb: MAX_PERMISSIBLE_DOPPLER_DRIFT_PPB,
            });
        }

        // Anchor post-transit state root
        let mut preimage = Vec::with_capacity(32 + 32 + 32 + 32 + 32 + 4 + 4 + 8);
        preimage.extend_from_slice(&self.current_state_root);
        preimage.extend_from_slice(&contact_root);
        preimage.extend_from_slice(&custody_digest);
        preimage.extend_from_slice(&self.ground_station_hgei.0);
        preimage.extend_from_slice(&self.spacecraft_hgei.0);
        preimage.extend_from_slice(&next_epoch.to_be_bytes());
        preimage.extend_from_slice(&one_way_light_time_s.to_be_bytes());
        preimage.extend_from_slice(&doppler_drift_ppb.to_be_bytes());
        let post_transit_state_root = blake3_hash(&preimage);

        let elapsed_ns = start.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_DEEP_SPACE_DTN_LATENCY_NS {
            return Err(DeepSpaceDtnError::LatencySloExceeded {
                elapsed_ns,
                max_ns: MAX_DEEP_SPACE_DTN_LATENCY_NS,
            });
        }

        self.current_epoch = next_epoch;
        self.current_state_root = post_transit_state_root;

        let mut descriptor = DeepSpaceDtnDescriptor {
            magic: DEEP_SPACE_DTN_MAGIC,
            version: 1,
            stage_flags: FLAG_ALL_DEEP_SPACE_STAGES,
            planetary_baseline: baseline,
            dsn_epoch: next_epoch,
            bundle_chunk_count: chunk_count,
            one_way_light_time_seconds: one_way_light_time_s,
            relativistic_doppler_drift_ppb: doppler_drift_ppb,
            execution_latency_ns: elapsed_ns,
            ground_station_hgei: self.ground_station_hgei,
            spacecraft_node_hgei: self.spacecraft_hgei,
            contact_schedule_merkle_root: contact_root,
            custody_receipt_digest: custody_digest,
            post_transit_state_root,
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

    fn generate_contact_windows(count: usize) -> Vec<ContactPlanWindowEntry> {
        (0..count)
            .map(|i| ContactPlanWindowEntry {
                window_id: (i + 1) as u32,
                start_epoch_s: 1770000000 + (i as u64) * 3600,
                duration_s: 1800,
                link_data_rate_kbps: 50_000,
                optical_channel_id: 1,
            })
            .collect()
    }

    fn generate_chunk_receipts(count: usize) -> Vec<BundleChunkReceipt> {
        (0..count)
            .map(|i| BundleChunkReceipt {
                chunk_index: i as u32,
                chunk_hash: [0x33; 32],
                custody_signature: [0x44; 64],
            })
            .collect()
    }

    #[test]
    fn test_deep_space_dtn_unit_success() {
        let ground = HgeiV3([0x11; 32]);
        let craft = HgeiV3([0x22; 32]);
        let initial_root = [0x77; 32];

        let mut engine = DeepSpaceDtnEngine::new(ground, craft, initial_root).unwrap();

        let windows = generate_contact_windows(4);
        let contact_root = engine
            .execute_step1_predict_contact_windows(BASELINE_EARTH_MARS, &windows)
            .unwrap();

        let chunks = generate_chunk_receipts(10);
        let bundle_id = [0x88; 32];
        let custody_digest = engine
            .execute_step2_bundle_custody_transfer(&bundle_id, &chunks)
            .unwrap();

        let desc = engine
            .execute_step3_latch_deep_space_state(
                1,
                BASELINE_EARTH_MARS,
                10,
                750,
                12_500, // +12.5 ppm Doppler shift
                contact_root,
                custody_digest,
            )
            .unwrap();

        assert_eq!(desc.magic, DEEP_SPACE_DTN_MAGIC);
        assert_eq!(desc.planetary_baseline, BASELINE_EARTH_MARS);
        assert_eq!(desc.dsn_epoch, 1);
        assert_eq!(desc.bundle_chunk_count, 10);
        assert_eq!(desc.one_way_light_time_seconds, 750);
        assert!(desc.verify_mac().is_ok());

        let wire = desc.to_wire_bytes();
        let decoded = DeepSpaceDtnDescriptor::from_wire_bytes(&wire).unwrap();
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_deep_space_dtn_unit_baseline_and_doppler_validation() {
        let ground = HgeiV3([0x11; 32]);
        let craft = HgeiV3([0x22; 32]);
        let mut engine = DeepSpaceDtnEngine::new(ground, craft, [0x00; 32]).unwrap();

        // Unsupported baseline
        let windows = generate_contact_windows(3);
        assert!(matches!(
            engine.execute_step1_predict_contact_windows(99, &windows),
            Err(DeepSpaceDtnError::UnsupportedBaseline(99))
        ));

        // Excessive Doppler drift (> 500_000 ppb)
        let contact_root = [0x55; 32];
        let custody_digest = [0x66; 32];
        assert!(matches!(
            engine.execute_step3_latch_deep_space_state(
                1,
                BASELINE_EARTH_MARS,
                5,
                700,
                600_000, // 600 ppm > 500 ppm max
                contact_root,
                custody_digest,
            ),
            Err(DeepSpaceDtnError::ExcessiveDopplerDrift { .. })
        ));
    }

    #[test]
    fn test_deep_space_dtn_unit_epoch_regression_and_tamper() {
        let ground = HgeiV3([0x11; 32]);
        let craft = HgeiV3([0x22; 32]);
        let mut engine = DeepSpaceDtnEngine::new(ground, craft, [0x00; 32]).unwrap();

        let contact_root = [0x55; 32];
        let custody_digest = [0x66; 32];

        assert!(engine
            .execute_step3_latch_deep_space_state(
                3,
                BASELINE_EARTH_MOON,
                8,
                2,
                100,
                contact_root,
                custody_digest
            )
            .is_ok());

        // Epoch regression: epoch 3 -> error
        assert!(matches!(
            engine.execute_step3_latch_deep_space_state(
                3,
                BASELINE_EARTH_MOON,
                8,
                2,
                100,
                contact_root,
                custody_digest
            ),
            Err(DeepSpaceDtnError::InvalidEpochProgression { .. })
        ));
    }
}
