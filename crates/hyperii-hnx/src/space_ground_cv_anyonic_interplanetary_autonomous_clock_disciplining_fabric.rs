#![forbid(unsafe_code)]

//! Stage 308 (`HANA` — ADR-539 / CONF-290 / Chapter 292):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Autonomous Deep-Space Optical Clock Disciplining & Relativistic
//! Time-Dilation Lock Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across deep-space optical lattice clock nodes, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`HANA`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-HANA-AUTONOMOUS-CLOCK-DISCIPLINING-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 308 (`HANA`).
pub const HANA_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x41];
/// Wire protocol version for Stage 308 descriptors.
pub const HANA_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HanaDescriptor`].
pub const HANA_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 308 descriptors.
pub const HANA_FLAG_CLOCK_DISCIPLINED: u8 = 0x01;
pub const HANA_FLAG_REDSHIFT_COMPENSATED: u8 = 0x02;
pub const HANA_FLAG_TWO_WAY_SYNCED: u8 = 0x04;
pub const HANA_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANA_DEFAULT_FLAGS: u8 = HANA_FLAG_CLOCK_DISCIPLINED
    | HANA_FLAG_REDSHIFT_COMPENSATED
    | HANA_FLAG_TWO_WAY_SYNCED
    | HANA_FLAG_PQ_AUTHENTICATED;

/// Supported autonomous deep-space optical clock disciplining profiles.
pub const PROFILE_OPTICAL_LATTICE_FLYWHEEL_LOCK: u16 = 0x0201;
pub const PROFILE_RELATIVISTIC_REDSHIFT_COMPENSATOR: u16 = 0x0202;
pub const PROFILE_TWO_WAY_OPTICAL_EPOCH_DISCIPLINE: u16 = 0x0203;

/// Maximum permitted clock-disciplining execution latency (10.00 ms).
pub const MAX_HANA_LATENCY_NS: u64 = 10_000_000;
/// Maximum permitted Allan deviation floor (2,500 x 1e-18).
pub const MAX_HANA_ALLAN_FLOOR_E18: u32 = 2_500;
/// Maximum permitted holdover phase drift (150 ps).
pub const MAX_HANA_HOLDOVER_DRIFT_PS: u32 = 150;
/// Minimum required disciplinary loop lock fidelity (0.994000 = 994,000 ppm).
pub const MIN_HANA_LOCK_FIDELITY_PPM: u32 = 994_000;
/// Minimum required epoch synchronization timing margin (50 ns).
pub const MIN_HANA_SYNC_MARGIN_NS: u32 = 50;

/// Cryptographic domain separation string for Stage 308 keyed MACs.
pub const HANA_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANA-AUTONOMOUS-CLOCK-DISCIPLINING-V1";

/// Error variants surfaced by Stage 308 optical clock disciplining and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HanaError {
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
    EmptyClockNodeSet,
    ClockNodeOutOfBounds {
        index: usize,
        field: &'static str,
        value: u32,
    },
    LockFidelityBelowThreshold {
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

impl fmt::Display for HanaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANA byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HANA magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANA wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANA flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HANA clock profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HANA epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyClockNodeSet => write!(f, "HANA clock node set cannot be empty"),
            Self::ClockNodeOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HANA clock[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::LockFidelityBelowThreshold {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HANA clock[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANA execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HANA clock Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HANA telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HANA latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HANA keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for HanaError {}

/// Per-node autonomous deep-space optical clock & relativistic shift telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanaClockNode {
    pub clock_id: u32,
    pub allan_deviation_floor_e18: u32,
    pub relativistic_shift_compensation_ppm: u32,
    pub holdover_phase_drift_ps: u32,
    pub two_way_optical_timing_precision_fs: u32,
    pub disciplinary_loop_lock_fidelity_ppm: u32,
    pub epoch_sync_margin_ns: u32,
    pub clock_telemetry_digest: [u8; 32],
}

impl HanaClockNode {
    /// Deterministic BLAKE3 leaf hash representing this optical clock disciplining node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANALEAF");
        buf[8..12].copy_from_slice(&self.clock_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.allan_deviation_floor_e18.to_le_bytes());
        buf[16..20].copy_from_slice(&self.relativistic_shift_compensation_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.holdover_phase_drift_ps.to_le_bytes());
        buf[24..28].copy_from_slice(&self.two_way_optical_timing_precision_fs.to_le_bytes());
        buf[28..32].copy_from_slice(&self.disciplinary_loop_lock_fidelity_ppm.to_le_bytes());
        buf[32..36].copy_from_slice(&self.epoch_sync_margin_ns.to_le_bytes());
        buf[36..68].copy_from_slice(&self.clock_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 308 (`HANA`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HanaDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_clocks_count: u32,
    pub mean_allan_deviation_floor_e18: u32,
    pub mean_relativistic_shift_compensation_ppm: u32,
    pub mean_holdover_phase_drift_ps: u32,
    pub mean_two_way_optical_timing_precision_fs: u32,
    pub mean_disciplinary_loop_lock_fidelity_ppm: u32,
    pub mean_epoch_sync_margin_ns: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub clock_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HanaDescriptor>() == HANA_DESCRIPTOR_BYTES);

/// Validated clock disciplining batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanaValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_clocks_count: u32,
    pub mean_allan_deviation_floor_e18: u32,
    pub mean_relativistic_shift_compensation_ppm: u32,
    pub mean_holdover_phase_drift_ps: u32,
    pub mean_two_way_optical_timing_precision_fs: u32,
    pub mean_disciplinary_loop_lock_fidelity_ppm: u32,
    pub mean_epoch_sync_margin_ns: u32,
    pub clock_merkle_root: [u8; 32],
}

/// Validates whether an optical clock disciplining profile identifier is supported.
#[must_use]
pub const fn is_valid_hana_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_OPTICAL_LATTICE_FLYWHEEL_LOCK
            | PROFILE_RELATIVISTIC_REDSHIFT_COMPENSATOR
            | PROFILE_TWO_WAY_OPTICAL_EPOCH_DISCIPLINE
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over clock leaves.
#[must_use]
pub fn derive_merkle_root_hana(clocks: &[HanaClockNode]) -> [u8; 32] {
    if clocks.is_empty() {
        return blake3_hash(b"HANA-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = clocks.iter().map(HanaClockNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HANA");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over optical clock means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hana(
    profile_id: u16,
    epoch: u32,
    evaluated_clocks_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    clock_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HANA-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_clocks_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(clock_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hana(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    clock_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HANA-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(clock_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HANA_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hana_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(HANA_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(HANA_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

impl HanaDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANA_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANA_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_clocks_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_allan_deviation_floor_e18.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_relativistic_shift_compensation_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_holdover_phase_drift_ps.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_two_way_optical_timing_precision_fs.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_disciplinary_loop_lock_fidelity_ppm.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_epoch_sync_margin_ns.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.clock_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HanaError> {
        if bytes.len() != HANA_DESCRIPTOR_BYTES {
            return Err(HanaError::InvalidLength {
                expected: HANA_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_clocks_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_allan_deviation_floor_e18 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_relativistic_shift_compensation_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_holdover_phase_drift_ps =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_two_way_optical_timing_precision_fs =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_disciplinary_loop_lock_fidelity_ppm =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_epoch_sync_margin_ns =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut clock_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        clock_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_clocks_count,
            mean_allan_deviation_floor_e18,
            mean_relativistic_shift_compensation_ppm,
            mean_holdover_phase_drift_ps,
            mean_two_way_optical_timing_precision_fs,
            mean_disciplinary_loop_lock_fidelity_ppm,
            mean_epoch_sync_margin_ns,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            clock_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 308 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_clocks: Option<&[HanaClockNode]>,
    ) -> Result<Self, HanaError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANA_MAGIC {
            return Err(HanaError::InvalidMagic(desc.magic));
        }
        if desc.version != HANA_WIRE_VERSION {
            return Err(HanaError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANA_DEFAULT_FLAGS {
            return Err(HanaError::InvalidFlags(desc.flags));
        }
        if !is_valid_hana_profile(desc.profile_id) {
            return Err(HanaError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_clocks_count == 0 {
            return Err(HanaError::EmptyClockNodeSet);
        }
        if desc.execution_latency_ns > MAX_HANA_LATENCY_NS {
            return Err(HanaError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANA_LATENCY_NS,
            });
        }

        if let Some(clocks) = expected_clocks {
            if clocks.len() != desc.evaluated_clocks_count as usize {
                return Err(HanaError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hana(clocks);
            if desc.clock_merkle_root != expected_merkle {
                return Err(HanaError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hana(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_clocks_count,
            [
                desc.mean_allan_deviation_floor_e18,
                desc.mean_relativistic_shift_compensation_ppm,
                desc.mean_holdover_phase_drift_ps,
                desc.mean_two_way_optical_timing_precision_fs,
                desc.mean_disciplinary_loop_lock_fidelity_ppm,
                desc.mean_epoch_sync_margin_ns,
            ],
            desc.execution_latency_ns,
            &desc.clock_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HanaError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hana(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.clock_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HanaError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hana_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HanaError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 308 Autonomous Optical Clock Disciplining.
#[derive(Debug, Clone)]
pub struct HanaClockDiscipliningEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HanaClockDiscipliningEngine {
    /// Initializes a new optical clock disciplining engine with genesis state root `HANA-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HANA-GENESIS-ROOT-V1"),
            total_latched_frames: 0,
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
    pub const fn total_latched_frames(&self) -> u64 {
        self.total_latched_frames
    }

    #[must_use]
    pub const fn mac_key(&self) -> [u8; 32] {
        self.mac_key
    }

    /// Step 1: Validates profile, strict monotonic epoch, clock stability thresholds, and aggregates means.
    pub fn step1_validate_clocks(
        &self,
        profile_id: u16,
        epoch: u32,
        clocks: &[HanaClockNode],
    ) -> Result<HanaValidatedBatch, HanaError> {
        if !is_valid_hana_profile(profile_id) {
            return Err(HanaError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HanaError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if clocks.is_empty() {
            return Err(HanaError::EmptyClockNodeSet);
        }

        let mut sum_allan: u64 = 0;
        let mut sum_shift: u64 = 0;
        let mut sum_drift: u64 = 0;
        let mut sum_prec: u64 = 0;
        let mut sum_lock: u64 = 0;
        let mut sum_margin: u64 = 0;

        for (index, clk) in clocks.iter().enumerate() {
            if !(1..=MAX_HANA_ALLAN_FLOOR_E18).contains(&clk.allan_deviation_floor_e18) {
                return Err(HanaError::ClockNodeOutOfBounds {
                    index,
                    field: "allan_deviation_floor_e18",
                    value: clk.allan_deviation_floor_e18,
                });
            }
            if !(990_000..=1_010_000).contains(&clk.relativistic_shift_compensation_ppm) {
                return Err(HanaError::ClockNodeOutOfBounds {
                    index,
                    field: "relativistic_shift_compensation_ppm",
                    value: clk.relativistic_shift_compensation_ppm,
                });
            }
            if clk.holdover_phase_drift_ps > MAX_HANA_HOLDOVER_DRIFT_PS {
                return Err(HanaError::ClockNodeOutOfBounds {
                    index,
                    field: "holdover_phase_drift_ps",
                    value: clk.holdover_phase_drift_ps,
                });
            }
            if !(1..=50_000).contains(&clk.two_way_optical_timing_precision_fs) {
                return Err(HanaError::ClockNodeOutOfBounds {
                    index,
                    field: "two_way_optical_timing_precision_fs",
                    value: clk.two_way_optical_timing_precision_fs,
                });
            }
            if clk.disciplinary_loop_lock_fidelity_ppm > 1_000_000 {
                return Err(HanaError::ClockNodeOutOfBounds {
                    index,
                    field: "disciplinary_loop_lock_fidelity_ppm",
                    value: clk.disciplinary_loop_lock_fidelity_ppm,
                });
            }
            if clk.disciplinary_loop_lock_fidelity_ppm < MIN_HANA_LOCK_FIDELITY_PPM {
                return Err(HanaError::LockFidelityBelowThreshold {
                    index,
                    field: "disciplinary_loop_lock_fidelity_ppm",
                    value: clk.disciplinary_loop_lock_fidelity_ppm,
                    minimum: MIN_HANA_LOCK_FIDELITY_PPM,
                });
            }
            if clk.epoch_sync_margin_ns > 100_000 {
                return Err(HanaError::ClockNodeOutOfBounds {
                    index,
                    field: "epoch_sync_margin_ns",
                    value: clk.epoch_sync_margin_ns,
                });
            }
            if clk.epoch_sync_margin_ns < MIN_HANA_SYNC_MARGIN_NS {
                return Err(HanaError::LockFidelityBelowThreshold {
                    index,
                    field: "epoch_sync_margin_ns",
                    value: clk.epoch_sync_margin_ns,
                    minimum: MIN_HANA_SYNC_MARGIN_NS,
                });
            }

            sum_allan += u64::from(clk.allan_deviation_floor_e18);
            sum_shift += u64::from(clk.relativistic_shift_compensation_ppm);
            sum_drift += u64::from(clk.holdover_phase_drift_ps);
            sum_prec += u64::from(clk.two_way_optical_timing_precision_fs);
            sum_lock += u64::from(clk.disciplinary_loop_lock_fidelity_ppm);
            sum_margin += u64::from(clk.epoch_sync_margin_ns);
        }

        let count = clocks.len() as u64;
        Ok(HanaValidatedBatch {
            profile_id,
            epoch,
            evaluated_clocks_count: clocks.len() as u32,
            mean_allan_deviation_floor_e18: (sum_allan / count) as u32,
            mean_relativistic_shift_compensation_ppm: (sum_shift / count) as u32,
            mean_holdover_phase_drift_ps: (sum_drift / count) as u32,
            mean_two_way_optical_timing_precision_fs: (sum_prec / count) as u32,
            mean_disciplinary_loop_lock_fidelity_ppm: (sum_lock / count) as u32,
            mean_epoch_sync_margin_ns: (sum_margin / count) as u32,
            clock_merkle_root: derive_merkle_root_hana(clocks),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HanaDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HanaValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HanaDescriptor, HanaError> {
        if execution_latency_ns > MAX_HANA_LATENCY_NS {
            return Err(HanaError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANA_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hana(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_clocks_count,
            [
                batch.mean_allan_deviation_floor_e18,
                batch.mean_relativistic_shift_compensation_ppm,
                batch.mean_holdover_phase_drift_ps,
                batch.mean_two_way_optical_timing_precision_fs,
                batch.mean_disciplinary_loop_lock_fidelity_ppm,
                batch.mean_epoch_sync_margin_ns,
            ],
            execution_latency_ns,
            &batch.clock_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hana(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.clock_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HanaDescriptor {
            magic: HANA_MAGIC,
            version: HANA_WIRE_VERSION,
            flags: HANA_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_clocks_count: batch.evaluated_clocks_count,
            mean_allan_deviation_floor_e18: batch.mean_allan_deviation_floor_e18,
            mean_relativistic_shift_compensation_ppm: batch
                .mean_relativistic_shift_compensation_ppm,
            mean_holdover_phase_drift_ps: batch.mean_holdover_phase_drift_ps,
            mean_two_way_optical_timing_precision_fs: batch
                .mean_two_way_optical_timing_precision_fs,
            mean_disciplinary_loop_lock_fidelity_ppm: batch
                .mean_disciplinary_loop_lock_fidelity_ppm,
            mean_epoch_sync_margin_ns: batch.mean_epoch_sync_margin_ns,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            clock_merkle_root: batch.clock_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hana_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HanaDescriptor,
        clocks: &[HanaClockNode],
    ) -> Result<[u8; HANA_DESCRIPTOR_BYTES], HanaError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HanaError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified = HanaDescriptor::verify_bytes(
            &wire,
            &self.mac_key,
            &self.last_state_root,
            Some(clocks),
        )?;

        self.last_epoch = verified.epoch;
        self.last_state_root = verified.latched_post_state_root;
        self.total_latched_frames += 1;
        Ok(wire)
    }

    /// Executes the full 3-step pipeline (validate -> synthesize -> verify & latch).
    pub fn execute_and_latch(
        &mut self,
        profile_id: u16,
        epoch: u32,
        clocks: &[HanaClockNode],
        execution_latency_ns: u64,
    ) -> Result<(HanaDescriptor, [u8; HANA_DESCRIPTOR_BYTES]), HanaError> {
        let batch = self.step1_validate_clocks(profile_id, epoch, clocks)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, clocks)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing an autonomous optical clock node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hana_node(index: u32, epoch: u32) -> HanaClockNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANANODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HanaClockNode {
        clock_id: index + 1,
        allan_deviation_floor_e18: 420 + (index * 19 + epoch * 7) % 350,
        relativistic_shift_compensation_ppm: 999_800 + (index * 23 + epoch * 9) % 400,
        holdover_phase_drift_ps: 14 + (index * 3 + epoch * 2) % 35,
        two_way_optical_timing_precision_fs: 240 + (index * 29 + epoch * 11) % 380,
        disciplinary_loop_lock_fidelity_ppm: 997_900 + (index * 17 + epoch * 5) % 1_900,
        epoch_sync_margin_ns: 650 + (index * 41 + epoch * 13) % 900,
        clock_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HanaClockDiscipliningEngine {
        HanaClockDiscipliningEngine::new(
            blake3_hash(b"HANA-UNIT-MAC-KEY"),
            blake3_hash(b"HANA-UNIT-TX-HGEI"),
            blake3_hash(b"HANA-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hana_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HanaDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_OPTICAL_LATTICE_FLYWHEEL_LOCK,
            PROFILE_RELATIVISTIC_REDSHIFT_COMPENSATOR,
            PROFILE_TWO_WAY_OPTICAL_EPOCH_DISCIPLINE,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let clocks: Vec<HanaClockNode> = (0..(4 + step as u32))
                .map(|idx| make_test_hana_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HANA_LATENCY_NS
            } else {
                395_000 + (step as u64) * 55_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &clocks, latency)
                .expect("valid Stage 308 HANA latch must succeed");
            assert_eq!(desc.magic, HANA_MAGIC);
            assert_eq!(desc.version, HANA_WIRE_VERSION);
            assert_eq!(desc.flags, HANA_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HanaDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&clocks))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hana_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_clocks(0x4444, 1, &[make_test_hana_node(0, 1)]),
            Err(HanaError::UnknownProfile(0x4444))
        ));
        assert!(matches!(
            engine.step1_validate_clocks(PROFILE_OPTICAL_LATTICE_FLYWHEEL_LOCK, 1, &[]),
            Err(HanaError::EmptyClockNodeSet)
        ));

        let mut high_allan = vec![make_test_hana_node(0, 1), make_test_hana_node(1, 1)];
        high_allan[1].allan_deviation_floor_e18 = MAX_HANA_ALLAN_FLOOR_E18 + 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_RELATIVISTIC_REDSHIFT_COMPENSATOR,
                1,
                &high_allan,
                190_000
            ),
            Err(HanaError::ClockNodeOutOfBounds {
                index: 1,
                field: "allan_deviation_floor_e18",
                ..
            })
        ));

        let mut low_lock = vec![make_test_hana_node(0, 1)];
        low_lock[0].disciplinary_loop_lock_fidelity_ppm = MIN_HANA_LOCK_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_TWO_WAY_OPTICAL_EPOCH_DISCIPLINE,
                1,
                &low_lock,
                190_000
            ),
            Err(HanaError::LockFidelityBelowThreshold {
                field: "disciplinary_loop_lock_fidelity_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_hana_node(0, 1)];
        low_margin[0].epoch_sync_margin_ns = MIN_HANA_SYNC_MARGIN_NS - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_TWO_WAY_OPTICAL_EPOCH_DISCIPLINE,
                1,
                &low_margin,
                190_000
            ),
            Err(HanaError::LockFidelityBelowThreshold {
                field: "epoch_sync_margin_ns",
                ..
            })
        ));

        let good = vec![make_test_hana_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_OPTICAL_LATTICE_FLYWHEEL_LOCK,
                1,
                &good,
                MAX_HANA_LATENCY_NS + 1
            ),
            Err(HanaError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HanaDescriptor::from_bytes_unchecked(&[0u8; 241]),
            Err(HanaError::InvalidLength {
                expected: 240,
                actual: 241
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hana_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hana_node(0, 8)];
        assert_eq!(
            derive_merkle_root_hana(&single),
            derive_merkle_root_hana(&single)
        );
        let seven: Vec<HanaClockNode> = (0..7).map(|idx| make_test_hana_node(idx, 8)).collect();
        let eight: Vec<HanaClockNode> = (0..8).map(|idx| make_test_hana_node(idx, 8)).collect();
        let r7 = derive_merkle_root_hana(&seven);
        let r8 = derive_merkle_root_hana(&eight);
        assert_ne!(r7, derive_merkle_root_hana(&single));
        assert_ne!(r7, r8);
        assert_ne!(r8, [0u8; 32]);
    }
}
