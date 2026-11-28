#![forbid(unsafe_code)]

//! Stage 321 (`SNFR` — ADR-552 / CONF-303 / Chapter 305):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Cryo-Fluxon Rapid-Reset & Single-Flux-Quantum (SFQ) Control Sequencer
//! Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across SFQ fluxon control lanes, a fixed 240-byte zero-padding
//! `#[repr(C)]` wire descriptor (`SNFR`), keyed BLAKE3 authentication bound to
//! `HYPERII-V3-SNFR-CRYO-FLUXON-SEQUENCER-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 321 (`SNFR`).
pub const SNFR_MAGIC: [u8; 4] = [0x53, 0x4E, 0x46, 0x52];
/// Wire protocol version for Stage 321 descriptors.
pub const SNFR_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnfrDescriptor`].
pub const SNFR_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 321 descriptors.
pub const SNFR_FLAG_SFQ_LOCKED: u8 = 0x01;
pub const SNFR_FLAG_FLUXON_RESET_ARMED: u8 = 0x02;
pub const SNFR_FLAG_CRYO_BUS_ISOLATED: u8 = 0x04;
pub const SNFR_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNFR_DEFAULT_FLAGS: u8 = SNFR_FLAG_SFQ_LOCKED
    | SNFR_FLAG_FLUXON_RESET_ARMED
    | SNFR_FLAG_CRYO_BUS_ISOLATED
    | SNFR_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic SFQ fluxon rapid-reset & control sequencer profiles.
pub const PROFILE_SFQ_FLUXON_RAPID_PULSE_SEQUENCING: u16 = 0x0101;
pub const PROFILE_RSFQ_PHASE_SLIP_SYNCHRONIZATION: u16 = 0x0102;
pub const PROFILE_CRYO_BUS_FLUXON_ISOLATION_RESET: u16 = 0x0103;

/// Maximum permitted cryo-fluxon sequencer execution latency (10.00 ms).
pub const MAX_SNFR_LATENCY_NS: u64 = 10_000_000;
/// Minimum required SFQ pulse timing fidelity (0.995000 = 995,000 ppm).
pub const MIN_SNFR_PULSE_TIMING_PPM: u32 = 995_000;
/// Minimum required fluxon residual reset suppression (26.00 dB = 2,600 x100).
pub const MIN_SNFR_RESET_SUPPRESSION_DB_X100: u32 = 2_600;
/// Minimum required Josephson junction phase-lock margin (0.994000 = 994,000 ppm).
pub const MIN_SNFR_PHASE_LOCK_PPM: u32 = 994_000;
/// Minimum required cryogenic control bus crosstalk isolation (29.00 dB = 2,900 x100).
pub const MIN_SNFR_BUS_ISOLATION_DB_X100: u32 = 2_900;

/// Cryptographic domain separation string for Stage 321 keyed MACs.
pub const SNFR_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNFR-CRYO-FLUXON-SEQUENCER-V1";

/// Error variants surfaced by Stage 321 cryo-fluxon sequencer synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnfrError {
    InvalidLength {
        expected: usize,
        actual: usize,
    },
    InvalidMagic([u8; 4]),
    UnsupportedVersion(u8),
    InvalidFlags(u8),
    UnknownProfile(u16),
    NonMonotonicEpoch {
        last_epoch: u32,
        provided_epoch: u32,
    },
    EmptyFluxonLaneSet,
    LaneOutOfBounds {
        index: usize,
        field: &'static str,
        value: u32,
    },
    ThresholdBelowMinimum {
        index: usize,
        field: &'static str,
        value: u32,
        minimum: u32,
    },
    LatencySloExceeded {
        latency_ns: u64,
        max_ns: u64,
    },
    InvalidMerkleRoot,
    InvalidTelemetryDigest,
    InvalidPostStateRoot,
    InvalidMac,
}

impl fmt::Display for SnfrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNFR byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNFR magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNFR wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNFR flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNFR sequencer profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNFR epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyFluxonLaneSet => write!(f, "SNFR fluxon lane set cannot be empty"),
            Self::LaneOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNFR lane[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNFR lane[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNFR execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNFR fluxon lane Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNFR telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNFR latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNFR keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for SnfrError {}

/// Per-lane SFQ fluxon pulse & Josephson flux-bias control sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnfrFluxonLaneNode {
    pub fluxon_lane_id: u32,
    pub sfq_pulse_timing_fidelity_ppm: u32,
    pub fluxon_reset_suppression_db_x100: u32,
    pub josephson_phase_lock_margin_ppm: u32,
    pub cryo_bus_crosstalk_isolation_db_x100: u32,
    pub sfq_clock_frequency_mhz: u32,
    pub fluxon_timing_jitter_fs: u32,
    pub fluxon_schedule_digest: [u8; 32],
}

impl SnfrFluxonLaneNode {
    /// Deterministic BLAKE3 leaf hash representing this cryo-fluxon control lane.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNFRLEAF");
        buf[8..12].copy_from_slice(&self.fluxon_lane_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.sfq_pulse_timing_fidelity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.fluxon_reset_suppression_db_x100.to_le_bytes());
        buf[20..24].copy_from_slice(&self.josephson_phase_lock_margin_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.cryo_bus_crosstalk_isolation_db_x100.to_le_bytes());
        buf[28..32].copy_from_slice(&self.sfq_clock_frequency_mhz.to_le_bytes());
        buf[32..36].copy_from_slice(&self.fluxon_timing_jitter_fs.to_le_bytes());
        buf[36..68].copy_from_slice(&self.fluxon_schedule_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 321 (`SNFR`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnfrDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_lanes_count: u32,
    pub mean_sfq_pulse_timing_fidelity_ppm: u32,
    pub mean_fluxon_reset_suppression_db_x100: u32,
    pub mean_josephson_phase_lock_margin_ppm: u32,
    pub mean_cryo_bus_crosstalk_isolation_db_x100: u32,
    pub mean_sfq_clock_frequency_mhz: u32,
    pub mean_fluxon_timing_jitter_fs: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub lane_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnfrDescriptor>() == SNFR_DESCRIPTOR_BYTES);

/// Validated cryo-fluxon lane batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnfrValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_lanes_count: u32,
    pub mean_sfq_pulse_timing_fidelity_ppm: u32,
    pub mean_fluxon_reset_suppression_db_x100: u32,
    pub mean_josephson_phase_lock_margin_ppm: u32,
    pub mean_cryo_bus_crosstalk_isolation_db_x100: u32,
    pub mean_sfq_clock_frequency_mhz: u32,
    pub mean_fluxon_timing_jitter_fs: u32,
    pub lane_merkle_root: [u8; 32],
}

/// Validates whether a Stage 321 cryo-fluxon sequencer profile identifier is supported.
#[must_use]
pub const fn is_valid_snfr_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_SFQ_FLUXON_RAPID_PULSE_SEQUENCING
            | PROFILE_RSFQ_PHASE_SLIP_SYNCHRONIZATION
            | PROFILE_CRYO_BUS_FLUXON_ISOLATION_RESET
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over fluxon lanes.
#[must_use]
pub fn derive_merkle_root_snfr(lanes: &[SnfrFluxonLaneNode]) -> [u8; 32] {
    if lanes.is_empty() {
        return blake3_hash(b"SNFR-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = lanes.iter().map(SnfrFluxonLaneNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNFR");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over cryo-fluxon lane means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snfr(
    profile_id: u16,
    epoch: u32,
    evaluated_lanes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    lane_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNFR-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_lanes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(lane_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snfr(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    lane_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNFR-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(lane_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNFR_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snfr_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(SNFR_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(SNFR_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

fn check_snfr_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_bound: u32,
) -> Result<(), SnfrError> {
    if value > max_bound {
        return Err(SnfrError::LaneOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnfrError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnfrDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNFR_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNFR_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_lanes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_sfq_pulse_timing_fidelity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_fluxon_reset_suppression_db_x100.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_josephson_phase_lock_margin_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_cryo_bus_crosstalk_isolation_db_x100.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_sfq_clock_frequency_mhz.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_fluxon_timing_jitter_fs.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.lane_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnfrError> {
        if bytes.len() != SNFR_DESCRIPTOR_BYTES {
            return Err(SnfrError::InvalidLength {
                expected: SNFR_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_lanes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_sfq_pulse_timing_fidelity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_fluxon_reset_suppression_db_x100 =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_josephson_phase_lock_margin_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_cryo_bus_crosstalk_isolation_db_x100 =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_sfq_clock_frequency_mhz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_fluxon_timing_jitter_fs =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut lane_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        lane_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_lanes_count,
            mean_sfq_pulse_timing_fidelity_ppm,
            mean_fluxon_reset_suppression_db_x100,
            mean_josephson_phase_lock_margin_ppm,
            mean_cryo_bus_crosstalk_isolation_db_x100,
            mean_sfq_clock_frequency_mhz,
            mean_fluxon_timing_jitter_fs,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            lane_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 321 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_lanes: Option<&[SnfrFluxonLaneNode]>,
    ) -> Result<Self, SnfrError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNFR_MAGIC {
            return Err(SnfrError::InvalidMagic(desc.magic));
        }
        if desc.version != SNFR_WIRE_VERSION {
            return Err(SnfrError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNFR_DEFAULT_FLAGS {
            return Err(SnfrError::InvalidFlags(desc.flags));
        }
        if !is_valid_snfr_profile(desc.profile_id) {
            return Err(SnfrError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_lanes_count == 0 {
            return Err(SnfrError::EmptyFluxonLaneSet);
        }
        if desc.execution_latency_ns > MAX_SNFR_LATENCY_NS {
            return Err(SnfrError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNFR_LATENCY_NS,
            });
        }

        if let Some(lanes) = expected_lanes {
            if lanes.len() != desc.evaluated_lanes_count as usize {
                return Err(SnfrError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snfr(lanes);
            if desc.lane_merkle_root != expected_merkle {
                return Err(SnfrError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snfr(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_lanes_count,
            [
                desc.mean_sfq_pulse_timing_fidelity_ppm,
                desc.mean_fluxon_reset_suppression_db_x100,
                desc.mean_josephson_phase_lock_margin_ppm,
                desc.mean_cryo_bus_crosstalk_isolation_db_x100,
                desc.mean_sfq_clock_frequency_mhz,
                desc.mean_fluxon_timing_jitter_fs,
            ],
            desc.execution_latency_ns,
            &desc.lane_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnfrError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snfr(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.lane_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnfrError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snfr_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnfrError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 321 Cryo-Fluxon Reset & SFQ Control Sequencer.
#[derive(Debug, Clone)]
pub struct SnfrFluxonSequencerEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnfrFluxonSequencerEngine {
    /// Initializes a new cryo-fluxon sequencer engine with genesis root `SNFR-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNFR-GENESIS-ROOT-V1"),
            total_latched_operations: 0,
            mac_key,
            tx_master_hgei,
            rx_target_hgei,
        }
    }

    #[must_use]
    pub const fn last_epoch(&self) -> u32 {
        self.last_epoch
    }

    #[must_use]
    pub const fn last_state_root(&self) -> [u8; 32] {
        self.last_state_root
    }

    #[must_use]
    pub const fn total_latched_operations(&self) -> u64 {
        self.total_latched_operations
    }

    #[must_use]
    pub const fn mac_key(&self) -> [u8; 32] {
        self.mac_key
    }

    /// Step 1: Validates profile, strict monotonic epoch, fluxon lane bounds, and aggregates means.
    pub fn step1_validate_lanes(
        &self,
        profile_id: u16,
        epoch: u32,
        lanes: &[SnfrFluxonLaneNode],
    ) -> Result<SnfrValidatedBatch, SnfrError> {
        if !is_valid_snfr_profile(profile_id) {
            return Err(SnfrError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnfrError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if lanes.is_empty() {
            return Err(SnfrError::EmptyFluxonLaneSet);
        }

        let mut sum_timing: u64 = 0;
        let mut sum_reset: u64 = 0;
        let mut sum_phase: u64 = 0;
        let mut sum_isolation: u64 = 0;
        let mut sum_freq: u64 = 0;
        let mut sum_jitter: u64 = 0;

        for (index, lane) in lanes.iter().enumerate() {
            check_snfr_min_bound(
                index,
                "sfq_pulse_timing_fidelity_ppm",
                lane.sfq_pulse_timing_fidelity_ppm,
                MIN_SNFR_PULSE_TIMING_PPM,
                1_000_000,
            )?;
            check_snfr_min_bound(
                index,
                "fluxon_reset_suppression_db_x100",
                lane.fluxon_reset_suppression_db_x100,
                MIN_SNFR_RESET_SUPPRESSION_DB_X100,
                5_500,
            )?;
            check_snfr_min_bound(
                index,
                "josephson_phase_lock_margin_ppm",
                lane.josephson_phase_lock_margin_ppm,
                MIN_SNFR_PHASE_LOCK_PPM,
                1_000_000,
            )?;
            check_snfr_min_bound(
                index,
                "cryo_bus_crosstalk_isolation_db_x100",
                lane.cryo_bus_crosstalk_isolation_db_x100,
                MIN_SNFR_BUS_ISOLATION_DB_X100,
                6_000,
            )?;
            if !(5_000..=120_000).contains(&lane.sfq_clock_frequency_mhz) {
                return Err(SnfrError::LaneOutOfBounds {
                    index,
                    field: "sfq_clock_frequency_mhz",
                    value: lane.sfq_clock_frequency_mhz,
                });
            }
            if !(50..=4_500).contains(&lane.fluxon_timing_jitter_fs) {
                return Err(SnfrError::LaneOutOfBounds {
                    index,
                    field: "fluxon_timing_jitter_fs",
                    value: lane.fluxon_timing_jitter_fs,
                });
            }

            sum_timing += u64::from(lane.sfq_pulse_timing_fidelity_ppm);
            sum_reset += u64::from(lane.fluxon_reset_suppression_db_x100);
            sum_phase += u64::from(lane.josephson_phase_lock_margin_ppm);
            sum_isolation += u64::from(lane.cryo_bus_crosstalk_isolation_db_x100);
            sum_freq += u64::from(lane.sfq_clock_frequency_mhz);
            sum_jitter += u64::from(lane.fluxon_timing_jitter_fs);
        }

        let count = lanes.len() as u64;
        Ok(SnfrValidatedBatch {
            profile_id,
            epoch,
            evaluated_lanes_count: lanes.len() as u32,
            mean_sfq_pulse_timing_fidelity_ppm: (sum_timing / count) as u32,
            mean_fluxon_reset_suppression_db_x100: (sum_reset / count) as u32,
            mean_josephson_phase_lock_margin_ppm: (sum_phase / count) as u32,
            mean_cryo_bus_crosstalk_isolation_db_x100: (sum_isolation / count) as u32,
            mean_sfq_clock_frequency_mhz: (sum_freq / count) as u32,
            mean_fluxon_timing_jitter_fs: (sum_jitter / count) as u32,
            lane_merkle_root: derive_merkle_root_snfr(lanes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnfrDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnfrValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnfrDescriptor, SnfrError> {
        if execution_latency_ns > MAX_SNFR_LATENCY_NS {
            return Err(SnfrError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNFR_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snfr(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_lanes_count,
            [
                batch.mean_sfq_pulse_timing_fidelity_ppm,
                batch.mean_fluxon_reset_suppression_db_x100,
                batch.mean_josephson_phase_lock_margin_ppm,
                batch.mean_cryo_bus_crosstalk_isolation_db_x100,
                batch.mean_sfq_clock_frequency_mhz,
                batch.mean_fluxon_timing_jitter_fs,
            ],
            execution_latency_ns,
            &batch.lane_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snfr(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.lane_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnfrDescriptor {
            magic: SNFR_MAGIC,
            version: SNFR_WIRE_VERSION,
            flags: SNFR_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_lanes_count: batch.evaluated_lanes_count,
            mean_sfq_pulse_timing_fidelity_ppm: batch.mean_sfq_pulse_timing_fidelity_ppm,
            mean_fluxon_reset_suppression_db_x100: batch.mean_fluxon_reset_suppression_db_x100,
            mean_josephson_phase_lock_margin_ppm: batch.mean_josephson_phase_lock_margin_ppm,
            mean_cryo_bus_crosstalk_isolation_db_x100: batch
                .mean_cryo_bus_crosstalk_isolation_db_x100,
            mean_sfq_clock_frequency_mhz: batch.mean_sfq_clock_frequency_mhz,
            mean_fluxon_timing_jitter_fs: batch.mean_fluxon_timing_jitter_fs,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            lane_merkle_root: batch.lane_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snfr_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnfrDescriptor,
        lanes: &[SnfrFluxonLaneNode],
    ) -> Result<[u8; SNFR_DESCRIPTOR_BYTES], SnfrError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnfrError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnfrDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(lanes))?;

        self.last_epoch = verified.epoch;
        self.last_state_root = verified.latched_post_state_root;
        self.total_latched_operations += 1;
        Ok(wire)
    }

    /// Executes the full 3-step pipeline (validate -> synthesize -> verify & latch).
    pub fn execute_and_latch(
        &mut self,
        profile_id: u16,
        epoch: u32,
        lanes: &[SnfrFluxonLaneNode],
        execution_latency_ns: u64,
    ) -> Result<(SnfrDescriptor, [u8; SNFR_DESCRIPTOR_BYTES]), SnfrError> {
        let batch = self.step1_validate_lanes(profile_id, epoch, lanes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, lanes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a cryo-fluxon lane node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snfr_node(index: u32, epoch: u32) -> SnfrFluxonLaneNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNFRNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnfrFluxonLaneNode {
        fluxon_lane_id: index + 1,
        sfq_pulse_timing_fidelity_ppm: 997_700 + (index * 17 + epoch * 7) % 2_100,
        fluxon_reset_suppression_db_x100: 3_150 + (index * 47 + epoch * 19) % 850,
        josephson_phase_lock_margin_ppm: 997_200 + (index * 19 + epoch * 7) % 2_600,
        cryo_bus_crosstalk_isolation_db_x100: 3_540 + (index * 59 + epoch * 23) % 960,
        sfq_clock_frequency_mhz: 28_000 + (index * 1_450 + epoch * 650) % 24_000,
        fluxon_timing_jitter_fs: 185 + (index * 37 + epoch * 17) % 410,
        fluxon_schedule_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnfrFluxonSequencerEngine {
        SnfrFluxonSequencerEngine::new(
            blake3_hash(b"SNFR-UNIT-MAC-KEY"),
            blake3_hash(b"SNFR-UNIT-TX-HGEI"),
            blake3_hash(b"SNFR-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snfr_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnfrDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_SFQ_FLUXON_RAPID_PULSE_SEQUENCING,
            PROFILE_RSFQ_PHASE_SLIP_SYNCHRONIZATION,
            PROFILE_CRYO_BUS_FLUXON_ISOLATION_RESET,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let lanes: Vec<SnfrFluxonLaneNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snfr_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNFR_LATENCY_NS
            } else {
                285_000 + (step as u64) * 35_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &lanes, latency)
                .expect("valid Stage 321 SNFR latch must succeed");
            assert_eq!(desc.magic, SNFR_MAGIC);
            assert_eq!(desc.version, SNFR_WIRE_VERSION);
            assert_eq!(desc.flags, SNFR_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnfrDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&lanes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snfr_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_lanes(0xAAAA, 1, &[make_test_snfr_node(0, 1)]),
            Err(SnfrError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_lanes(PROFILE_SFQ_FLUXON_RAPID_PULSE_SEQUENCING, 1, &[]),
            Err(SnfrError::EmptyFluxonLaneSet)
        ));

        let mut low_timing = vec![make_test_snfr_node(0, 1), make_test_snfr_node(1, 1)];
        low_timing[1].sfq_pulse_timing_fidelity_ppm = MIN_SNFR_PULSE_TIMING_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_RSFQ_PHASE_SLIP_SYNCHRONIZATION,
                1,
                &low_timing,
                140_000
            ),
            Err(SnfrError::ThresholdBelowMinimum {
                index: 1,
                field: "sfq_pulse_timing_fidelity_ppm",
                ..
            })
        ));

        let mut low_reset = vec![make_test_snfr_node(0, 1)];
        low_reset[0].fluxon_reset_suppression_db_x100 = MIN_SNFR_RESET_SUPPRESSION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_CRYO_BUS_FLUXON_ISOLATION_RESET,
                1,
                &low_reset,
                140_000
            ),
            Err(SnfrError::ThresholdBelowMinimum {
                field: "fluxon_reset_suppression_db_x100",
                ..
            })
        ));

        let mut high_jitter = vec![make_test_snfr_node(0, 1)];
        high_jitter[0].fluxon_timing_jitter_fs = 4_501;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_CRYO_BUS_FLUXON_ISOLATION_RESET,
                1,
                &high_jitter,
                140_000
            ),
            Err(SnfrError::LaneOutOfBounds {
                field: "fluxon_timing_jitter_fs",
                ..
            })
        ));

        let good = vec![make_test_snfr_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SFQ_FLUXON_RAPID_PULSE_SEQUENCING,
                1,
                &good,
                MAX_SNFR_LATENCY_NS + 1
            ),
            Err(SnfrError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnfrDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnfrError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snfr_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snfr_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snfr(&single),
            derive_merkle_root_snfr(&single)
        );
        let five: Vec<SnfrFluxonLaneNode> = (0..5).map(|idx| make_test_snfr_node(idx, 3)).collect();
        let eight: Vec<SnfrFluxonLaneNode> =
            (0..8).map(|idx| make_test_snfr_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snfr(&five);
        let r8 = derive_merkle_root_snfr(&eight);
        assert_ne!(r5, derive_merkle_root_snfr(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snfr(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snfr(&[]),
            blake3_hash(b"SNFR-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snfr_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snfr_node(0, 1);
        n.sfq_pulse_timing_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_lanes(PROFILE_SFQ_FLUXON_RAPID_PULSE_SEQUENCING, 1, &[n]),
            Err(SnfrError::LaneOutOfBounds {
                field: "sfq_pulse_timing_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_snfr_node(0, 1);
        n.fluxon_reset_suppression_db_x100 = 5_501;
        assert!(matches!(
            engine.step1_validate_lanes(PROFILE_SFQ_FLUXON_RAPID_PULSE_SEQUENCING, 1, &[n]),
            Err(SnfrError::LaneOutOfBounds {
                field: "fluxon_reset_suppression_db_x100",
                ..
            })
        ));

        let mut n = make_test_snfr_node(0, 1);
        n.josephson_phase_lock_margin_ppm = MIN_SNFR_PHASE_LOCK_PPM - 1;
        assert!(matches!(
            engine.step1_validate_lanes(
                PROFILE_SFQ_FLUXON_RAPID_PULSE_SEQUENCING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnfrError::ThresholdBelowMinimum {
                field: "josephson_phase_lock_margin_ppm",
                ..
            })
        ));
        n.josephson_phase_lock_margin_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_lanes(
                PROFILE_SFQ_FLUXON_RAPID_PULSE_SEQUENCING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnfrError::LaneOutOfBounds {
                field: "josephson_phase_lock_margin_ppm",
                ..
            })
        ));

        let mut n = make_test_snfr_node(0, 1);
        n.cryo_bus_crosstalk_isolation_db_x100 = MIN_SNFR_BUS_ISOLATION_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_lanes(
                PROFILE_SFQ_FLUXON_RAPID_PULSE_SEQUENCING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnfrError::ThresholdBelowMinimum {
                field: "cryo_bus_crosstalk_isolation_db_x100",
                ..
            })
        ));
        n.cryo_bus_crosstalk_isolation_db_x100 = 6_001;
        assert!(matches!(
            engine.step1_validate_lanes(
                PROFILE_SFQ_FLUXON_RAPID_PULSE_SEQUENCING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnfrError::LaneOutOfBounds {
                field: "cryo_bus_crosstalk_isolation_db_x100",
                ..
            })
        ));

        let mut n = make_test_snfr_node(0, 1);
        n.sfq_clock_frequency_mhz = 4_999;
        assert!(matches!(
            engine.step1_validate_lanes(
                PROFILE_SFQ_FLUXON_RAPID_PULSE_SEQUENCING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnfrError::LaneOutOfBounds {
                field: "sfq_clock_frequency_mhz",
                ..
            })
        ));
        n.sfq_clock_frequency_mhz = 120_001;
        assert!(matches!(
            engine.step1_validate_lanes(
                PROFILE_SFQ_FLUXON_RAPID_PULSE_SEQUENCING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnfrError::LaneOutOfBounds {
                field: "sfq_clock_frequency_mhz",
                ..
            })
        ));

        let mut n = make_test_snfr_node(0, 1);
        n.fluxon_timing_jitter_fs = 49;
        assert!(matches!(
            engine.step1_validate_lanes(PROFILE_SFQ_FLUXON_RAPID_PULSE_SEQUENCING, 1, &[n]),
            Err(SnfrError::LaneOutOfBounds {
                field: "fluxon_timing_jitter_fs",
                ..
            })
        ));

        let lanes = vec![make_test_snfr_node(0, 1), make_test_snfr_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_RSFQ_PHASE_SLIP_SYNCHRONIZATION, 1, &lanes, 275_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNFR");
        assert_eq!(wire[4], SNFR_WIRE_VERSION);
        assert_eq!(wire[5], SNFR_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_RSFQ_PHASE_SLIP_SYNCHRONIZATION
        );
        assert_eq!(
            u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]),
            1
        );
        assert_eq!(
            u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]),
            2
        );
        assert_eq!(
            u64::from_le_bytes(wire[40..48].try_into().unwrap()),
            275_000
        );
        assert_eq!(&wire[112..144], &desc.lane_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnfrDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_lanes must succeed"),
            desc
        );
    }
}
