#![forbid(unsafe_code)]

//! Stage 322 (`HANH` — ADR-553 / CONF-304 / Chapter 306):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Autonomous Optical Fine-Beam Pointing & Sub-Microradian
//! Acquisition Tracking Mesh Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across deep-space optical beam terminals, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`HANH`), keyed BLAKE3 authentication bound to
//! `HYPERII-V3-HANH-FINE-BEAM-ACQUISITION-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 322 (`HANH`).
pub const HANH_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x48];
/// Wire protocol version for Stage 322 descriptors.
pub const HANH_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HanhDescriptor`].
pub const HANH_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 322 descriptors.
pub const HANH_FLAG_BEAM_POINTING_LOCKED: u8 = 0x01;
pub const HANH_FLAG_BEACON_ACQUIRED: u8 = 0x02;
pub const HANH_FLAG_POINT_AHEAD_COMPENSATED: u8 = 0x04;
pub const HANH_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANH_DEFAULT_FLAGS: u8 = HANH_FLAG_BEAM_POINTING_LOCKED
    | HANH_FLAG_BEACON_ACQUIRED
    | HANH_FLAG_POINT_AHEAD_COMPENSATED
    | HANH_FLAG_PQ_AUTHENTICATED;

/// Supported fine-beam pointing & sub-microradian acquisition profiles.
pub const PROFILE_SUB_MICRORADIAN_FINE_BEAM_TRACKING: u16 = 0x0201;
pub const PROFILE_INTERPLANETARY_BEACON_ACQUISITION_LOCK: u16 = 0x0202;
pub const PROFILE_CLOSED_LOOP_FSM_POINTING_STABILIZATION: u16 = 0x0203;

/// Maximum permitted fine-beam acquisition execution latency (10.00 ms).
pub const MAX_HANH_LATENCY_NS: u64 = 10_000_000;
/// Minimum required fine-beam pointing lock stability (0.995000 = 995,000 ppm).
pub const MIN_HANH_POINTING_STABILITY_PPM: u32 = 995_000;
/// Minimum required beacon acquisition probability (0.994000 = 994,000 ppm).
pub const MIN_HANH_ACQUISITION_PROB_PPM: u32 = 994_000;
/// Minimum required fast-steering mirror loop margin (18.00 dB = 1,800 x100).
pub const MIN_HANH_LOOP_MARGIN_DB_X100: u32 = 1_800;
/// Minimum required relativistic point-ahead compensation fidelity (0.993000 = 993,000 ppm).
pub const MIN_HANH_POINT_AHEAD_PPM: u32 = 993_000;
/// Minimum required continuous track handoff continuity (0.996000 = 996,000 ppm).
pub const MIN_HANH_TRACK_HANDOFF_PPM: u32 = 996_000;

/// Cryptographic domain separation string for Stage 322 keyed MACs.
pub const HANH_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANH-FINE-BEAM-ACQUISITION-V1";

/// Error variants surfaced by Stage 322 fine-beam acquisition routing and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HanhError {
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
    EmptyBeamTerminalSet,
    TerminalOutOfBounds {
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

impl fmt::Display for HanhError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANH byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HANH magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANH wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANH flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HANH fine-beam profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HANH epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyBeamTerminalSet => write!(f, "HANH beam terminal set cannot be empty"),
            Self::TerminalOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HANH terminal[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HANH terminal[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANH execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HANH beam terminal Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HANH telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HANH latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HANH keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for HanhError {}

/// Per-terminal optical fine-beam pointing & beacon acquisition telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanhBeamTerminalNode {
    pub beam_terminal_id: u32,
    pub pointing_lock_stability_ppm: u32,
    pub beacon_acquisition_probability_ppm: u32,
    pub fine_steering_loop_margin_db_x100: u32,
    pub residual_pointing_jitter_nrad: u32,
    pub point_ahead_compensation_ppm: u32,
    pub continuous_track_handoff_ppm: u32,
    pub beam_ephemeris_digest: [u8; 32],
}

impl HanhBeamTerminalNode {
    /// Deterministic BLAKE3 leaf hash representing this optical fine-beam terminal.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANHLEAF");
        buf[8..12].copy_from_slice(&self.beam_terminal_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.pointing_lock_stability_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.beacon_acquisition_probability_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.fine_steering_loop_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.residual_pointing_jitter_nrad.to_le_bytes());
        buf[28..32].copy_from_slice(&self.point_ahead_compensation_ppm.to_le_bytes());
        buf[32..36].copy_from_slice(&self.continuous_track_handoff_ppm.to_le_bytes());
        buf[36..68].copy_from_slice(&self.beam_ephemeris_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 322 (`HANH`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HanhDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_terminals_count: u32,
    pub mean_pointing_lock_stability_ppm: u32,
    pub mean_beacon_acquisition_probability_ppm: u32,
    pub mean_fine_steering_loop_margin_db_x100: u32,
    pub mean_residual_pointing_jitter_nrad: u32,
    pub mean_point_ahead_compensation_ppm: u32,
    pub mean_continuous_track_handoff_ppm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub terminal_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HanhDescriptor>() == HANH_DESCRIPTOR_BYTES);

/// Validated beam terminal batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanhValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_terminals_count: u32,
    pub mean_pointing_lock_stability_ppm: u32,
    pub mean_beacon_acquisition_probability_ppm: u32,
    pub mean_fine_steering_loop_margin_db_x100: u32,
    pub mean_residual_pointing_jitter_nrad: u32,
    pub mean_point_ahead_compensation_ppm: u32,
    pub mean_continuous_track_handoff_ppm: u32,
    pub terminal_merkle_root: [u8; 32],
}

/// Validates whether a Stage 322 fine-beam acquisition profile identifier is supported.
#[must_use]
pub const fn is_valid_hanh_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_SUB_MICRORADIAN_FINE_BEAM_TRACKING
            | PROFILE_INTERPLANETARY_BEACON_ACQUISITION_LOCK
            | PROFILE_CLOSED_LOOP_FSM_POINTING_STABILIZATION
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over beam terminals.
#[must_use]
pub fn derive_merkle_root_hanh(terminals: &[HanhBeamTerminalNode]) -> [u8; 32] {
    if terminals.is_empty() {
        return blake3_hash(b"HANH-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = terminals
        .iter()
        .map(HanhBeamTerminalNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HANH");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over fine-beam terminal means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hanh(
    profile_id: u16,
    epoch: u32,
    evaluated_terminals_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    terminal_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HANH-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_terminals_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(terminal_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hanh(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    terminal_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HANH-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(terminal_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HANH_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hanh_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(HANH_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(HANH_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

fn check_hanh_threshold_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_bound: u32,
) -> Result<(), HanhError> {
    if value > max_bound {
        return Err(HanhError::TerminalOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HanhError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HanhDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANH_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANH_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_terminals_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_pointing_lock_stability_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_beacon_acquisition_probability_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_fine_steering_loop_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_residual_pointing_jitter_nrad.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_point_ahead_compensation_ppm.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_continuous_track_handoff_ppm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.terminal_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HanhError> {
        if bytes.len() != HANH_DESCRIPTOR_BYTES {
            return Err(HanhError::InvalidLength {
                expected: HANH_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_terminals_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_pointing_lock_stability_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_beacon_acquisition_probability_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_fine_steering_loop_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_residual_pointing_jitter_nrad =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_point_ahead_compensation_ppm =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_continuous_track_handoff_ppm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut terminal_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        terminal_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_terminals_count,
            mean_pointing_lock_stability_ppm,
            mean_beacon_acquisition_probability_ppm,
            mean_fine_steering_loop_margin_db_x100,
            mean_residual_pointing_jitter_nrad,
            mean_point_ahead_compensation_ppm,
            mean_continuous_track_handoff_ppm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            terminal_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 322 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_terminals: Option<&[HanhBeamTerminalNode]>,
    ) -> Result<Self, HanhError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANH_MAGIC {
            return Err(HanhError::InvalidMagic(desc.magic));
        }
        if desc.version != HANH_WIRE_VERSION {
            return Err(HanhError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANH_DEFAULT_FLAGS {
            return Err(HanhError::InvalidFlags(desc.flags));
        }
        if !is_valid_hanh_profile(desc.profile_id) {
            return Err(HanhError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_terminals_count == 0 {
            return Err(HanhError::EmptyBeamTerminalSet);
        }
        if desc.execution_latency_ns > MAX_HANH_LATENCY_NS {
            return Err(HanhError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANH_LATENCY_NS,
            });
        }

        if let Some(terminals) = expected_terminals {
            if terminals.len() != desc.evaluated_terminals_count as usize {
                return Err(HanhError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hanh(terminals);
            if desc.terminal_merkle_root != expected_merkle {
                return Err(HanhError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hanh(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_terminals_count,
            [
                desc.mean_pointing_lock_stability_ppm,
                desc.mean_beacon_acquisition_probability_ppm,
                desc.mean_fine_steering_loop_margin_db_x100,
                desc.mean_residual_pointing_jitter_nrad,
                desc.mean_point_ahead_compensation_ppm,
                desc.mean_continuous_track_handoff_ppm,
            ],
            desc.execution_latency_ns,
            &desc.terminal_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HanhError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hanh(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.terminal_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HanhError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hanh_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HanhError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 322 Fine-Beam Pointing & Acquisition Mesh Fabric.
#[derive(Debug, Clone)]
pub struct HanhFineBeamAcquisitionEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HanhFineBeamAcquisitionEngine {
    /// Initializes a new fine-beam acquisition engine with genesis root `HANH-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HANH-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, terminal pointing thresholds, and aggregates means.
    pub fn step1_validate_terminals(
        &self,
        profile_id: u16,
        epoch: u32,
        terminals: &[HanhBeamTerminalNode],
    ) -> Result<HanhValidatedBatch, HanhError> {
        if !is_valid_hanh_profile(profile_id) {
            return Err(HanhError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HanhError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if terminals.is_empty() {
            return Err(HanhError::EmptyBeamTerminalSet);
        }

        let mut sum_pointing: u64 = 0;
        let mut sum_acq: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_jitter: u64 = 0;
        let mut sum_ahead: u64 = 0;
        let mut sum_handoff: u64 = 0;

        for (index, term) in terminals.iter().enumerate() {
            check_hanh_threshold_bound(
                index,
                "pointing_lock_stability_ppm",
                term.pointing_lock_stability_ppm,
                MIN_HANH_POINTING_STABILITY_PPM,
                1_000_000,
            )?;
            check_hanh_threshold_bound(
                index,
                "beacon_acquisition_probability_ppm",
                term.beacon_acquisition_probability_ppm,
                MIN_HANH_ACQUISITION_PROB_PPM,
                1_000_000,
            )?;
            check_hanh_threshold_bound(
                index,
                "fine_steering_loop_margin_db_x100",
                term.fine_steering_loop_margin_db_x100,
                MIN_HANH_LOOP_MARGIN_DB_X100,
                5_000,
            )?;
            if !(20..=1_500).contains(&term.residual_pointing_jitter_nrad) {
                return Err(HanhError::TerminalOutOfBounds {
                    index,
                    field: "residual_pointing_jitter_nrad",
                    value: term.residual_pointing_jitter_nrad,
                });
            }
            check_hanh_threshold_bound(
                index,
                "point_ahead_compensation_ppm",
                term.point_ahead_compensation_ppm,
                MIN_HANH_POINT_AHEAD_PPM,
                1_000_000,
            )?;
            check_hanh_threshold_bound(
                index,
                "continuous_track_handoff_ppm",
                term.continuous_track_handoff_ppm,
                MIN_HANH_TRACK_HANDOFF_PPM,
                1_000_000,
            )?;

            sum_pointing += u64::from(term.pointing_lock_stability_ppm);
            sum_acq += u64::from(term.beacon_acquisition_probability_ppm);
            sum_margin += u64::from(term.fine_steering_loop_margin_db_x100);
            sum_jitter += u64::from(term.residual_pointing_jitter_nrad);
            sum_ahead += u64::from(term.point_ahead_compensation_ppm);
            sum_handoff += u64::from(term.continuous_track_handoff_ppm);
        }

        let count = terminals.len() as u64;
        Ok(HanhValidatedBatch {
            profile_id,
            epoch,
            evaluated_terminals_count: terminals.len() as u32,
            mean_pointing_lock_stability_ppm: (sum_pointing / count) as u32,
            mean_beacon_acquisition_probability_ppm: (sum_acq / count) as u32,
            mean_fine_steering_loop_margin_db_x100: (sum_margin / count) as u32,
            mean_residual_pointing_jitter_nrad: (sum_jitter / count) as u32,
            mean_point_ahead_compensation_ppm: (sum_ahead / count) as u32,
            mean_continuous_track_handoff_ppm: (sum_handoff / count) as u32,
            terminal_merkle_root: derive_merkle_root_hanh(terminals),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HanhDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HanhValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HanhDescriptor, HanhError> {
        if execution_latency_ns > MAX_HANH_LATENCY_NS {
            return Err(HanhError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANH_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hanh(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_terminals_count,
            [
                batch.mean_pointing_lock_stability_ppm,
                batch.mean_beacon_acquisition_probability_ppm,
                batch.mean_fine_steering_loop_margin_db_x100,
                batch.mean_residual_pointing_jitter_nrad,
                batch.mean_point_ahead_compensation_ppm,
                batch.mean_continuous_track_handoff_ppm,
            ],
            execution_latency_ns,
            &batch.terminal_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hanh(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.terminal_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HanhDescriptor {
            magic: HANH_MAGIC,
            version: HANH_WIRE_VERSION,
            flags: HANH_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_terminals_count: batch.evaluated_terminals_count,
            mean_pointing_lock_stability_ppm: batch.mean_pointing_lock_stability_ppm,
            mean_beacon_acquisition_probability_ppm: batch.mean_beacon_acquisition_probability_ppm,
            mean_fine_steering_loop_margin_db_x100: batch.mean_fine_steering_loop_margin_db_x100,
            mean_residual_pointing_jitter_nrad: batch.mean_residual_pointing_jitter_nrad,
            mean_point_ahead_compensation_ppm: batch.mean_point_ahead_compensation_ppm,
            mean_continuous_track_handoff_ppm: batch.mean_continuous_track_handoff_ppm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            terminal_merkle_root: batch.terminal_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hanh_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HanhDescriptor,
        terminals: &[HanhBeamTerminalNode],
    ) -> Result<[u8; HANH_DESCRIPTOR_BYTES], HanhError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HanhError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified = HanhDescriptor::verify_bytes(
            &wire,
            &self.mac_key,
            &self.last_state_root,
            Some(terminals),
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
        terminals: &[HanhBeamTerminalNode],
        execution_latency_ns: u64,
    ) -> Result<(HanhDescriptor, [u8; HANH_DESCRIPTOR_BYTES]), HanhError> {
        let batch = self.step1_validate_terminals(profile_id, epoch, terminals)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, terminals)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a fine-beam terminal node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hanh_node(index: u32, epoch: u32) -> HanhBeamTerminalNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANHNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HanhBeamTerminalNode {
        beam_terminal_id: index + 1,
        pointing_lock_stability_ppm: 997_600 + (index * 17 + epoch * 7) % 2_200,
        beacon_acquisition_probability_ppm: 997_300 + (index * 19 + epoch * 7) % 2_500,
        fine_steering_loop_margin_db_x100: 2_680 + (index * 47 + epoch * 23) % 920,
        residual_pointing_jitter_nrad: 115 + (index * 19 + epoch * 7) % 210,
        point_ahead_compensation_ppm: 996_900 + (index * 23 + epoch * 9) % 2_800,
        continuous_track_handoff_ppm: 998_500 + (index * 13 + epoch * 5) % 1_400,
        beam_ephemeris_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HanhFineBeamAcquisitionEngine {
        HanhFineBeamAcquisitionEngine::new(
            blake3_hash(b"HANH-UNIT-MAC-KEY"),
            blake3_hash(b"HANH-UNIT-TX-HGEI"),
            blake3_hash(b"HANH-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hanh_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HanhDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_SUB_MICRORADIAN_FINE_BEAM_TRACKING,
            PROFILE_INTERPLANETARY_BEACON_ACQUISITION_LOCK,
            PROFILE_CLOSED_LOOP_FSM_POINTING_STABILIZATION,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let terminals: Vec<HanhBeamTerminalNode> = (0..(3 + step as u32))
                .map(|idx| make_test_hanh_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HANH_LATENCY_NS
            } else {
                325_000 + (step as u64) * 40_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &terminals, latency)
                .expect("valid Stage 322 HANH latch must succeed");
            assert_eq!(desc.magic, HANH_MAGIC);
            assert_eq!(desc.version, HANH_WIRE_VERSION);
            assert_eq!(desc.flags, HANH_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed = HanhDescriptor::verify_bytes(
                &wire,
                &engine.mac_key(),
                &prev_root,
                Some(&terminals),
            )
            .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hanh_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_terminals(0xBBBB, 1, &[make_test_hanh_node(0, 1)]),
            Err(HanhError::UnknownProfile(0xBBBB))
        ));
        assert!(matches!(
            engine.step1_validate_terminals(PROFILE_SUB_MICRORADIAN_FINE_BEAM_TRACKING, 1, &[]),
            Err(HanhError::EmptyBeamTerminalSet)
        ));

        let mut low_pt = vec![make_test_hanh_node(0, 1), make_test_hanh_node(1, 1)];
        low_pt[1].pointing_lock_stability_ppm = MIN_HANH_POINTING_STABILITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_INTERPLANETARY_BEACON_ACQUISITION_LOCK,
                1,
                &low_pt,
                150_000
            ),
            Err(HanhError::ThresholdBelowMinimum {
                index: 1,
                field: "pointing_lock_stability_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_hanh_node(0, 1)];
        low_margin[0].fine_steering_loop_margin_db_x100 = MIN_HANH_LOOP_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_CLOSED_LOOP_FSM_POINTING_STABILIZATION,
                1,
                &low_margin,
                150_000
            ),
            Err(HanhError::ThresholdBelowMinimum {
                field: "fine_steering_loop_margin_db_x100",
                ..
            })
        ));

        let mut high_jitter = vec![make_test_hanh_node(0, 1)];
        high_jitter[0].residual_pointing_jitter_nrad = 1_501;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_CLOSED_LOOP_FSM_POINTING_STABILIZATION,
                1,
                &high_jitter,
                150_000
            ),
            Err(HanhError::TerminalOutOfBounds {
                field: "residual_pointing_jitter_nrad",
                ..
            })
        ));

        let good = vec![make_test_hanh_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SUB_MICRORADIAN_FINE_BEAM_TRACKING,
                1,
                &good,
                MAX_HANH_LATENCY_NS + 1
            ),
            Err(HanhError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HanhDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HanhError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hanh_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hanh_node(0, 3)];
        assert_eq!(
            derive_merkle_root_hanh(&single),
            derive_merkle_root_hanh(&single)
        );
        let five: Vec<HanhBeamTerminalNode> =
            (0..5).map(|idx| make_test_hanh_node(idx, 3)).collect();
        let eight: Vec<HanhBeamTerminalNode> =
            (0..8).map(|idx| make_test_hanh_node(idx, 3)).collect();
        let r5 = derive_merkle_root_hanh(&five);
        let r8 = derive_merkle_root_hanh(&eight);
        assert_ne!(r5, derive_merkle_root_hanh(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_hanh(&reversed), r5);
        assert_eq!(
            derive_merkle_root_hanh(&[]),
            blake3_hash(b"HANH-EMPTY-MERKLE")
        );
    }

    #[test]
    fn hanh_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_hanh_node(0, 1);
        n.pointing_lock_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_terminals(PROFILE_SUB_MICRORADIAN_FINE_BEAM_TRACKING, 1, &[n]),
            Err(HanhError::TerminalOutOfBounds {
                field: "pointing_lock_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_hanh_node(0, 1);
        n.beacon_acquisition_probability_ppm = MIN_HANH_ACQUISITION_PROB_PPM - 1;
        assert!(matches!(
            engine.step1_validate_terminals(
                PROFILE_SUB_MICRORADIAN_FINE_BEAM_TRACKING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanhError::ThresholdBelowMinimum {
                field: "beacon_acquisition_probability_ppm",
                ..
            })
        ));
        n.beacon_acquisition_probability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_terminals(
                PROFILE_SUB_MICRORADIAN_FINE_BEAM_TRACKING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanhError::TerminalOutOfBounds {
                field: "beacon_acquisition_probability_ppm",
                ..
            })
        ));

        let mut n = make_test_hanh_node(0, 1);
        n.fine_steering_loop_margin_db_x100 = 5_001;
        assert!(matches!(
            engine.step1_validate_terminals(PROFILE_SUB_MICRORADIAN_FINE_BEAM_TRACKING, 1, &[n]),
            Err(HanhError::TerminalOutOfBounds {
                field: "fine_steering_loop_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_hanh_node(0, 1);
        n.residual_pointing_jitter_nrad = 19;
        assert!(matches!(
            engine.step1_validate_terminals(PROFILE_SUB_MICRORADIAN_FINE_BEAM_TRACKING, 1, &[n]),
            Err(HanhError::TerminalOutOfBounds {
                field: "residual_pointing_jitter_nrad",
                ..
            })
        ));

        let mut n = make_test_hanh_node(0, 1);
        n.point_ahead_compensation_ppm = MIN_HANH_POINT_AHEAD_PPM - 1;
        assert!(matches!(
            engine.step1_validate_terminals(
                PROFILE_SUB_MICRORADIAN_FINE_BEAM_TRACKING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanhError::ThresholdBelowMinimum {
                field: "point_ahead_compensation_ppm",
                ..
            })
        ));
        n.point_ahead_compensation_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_terminals(
                PROFILE_SUB_MICRORADIAN_FINE_BEAM_TRACKING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanhError::TerminalOutOfBounds {
                field: "point_ahead_compensation_ppm",
                ..
            })
        ));

        let mut n = make_test_hanh_node(0, 1);
        n.continuous_track_handoff_ppm = MIN_HANH_TRACK_HANDOFF_PPM - 1;
        assert!(matches!(
            engine.step1_validate_terminals(
                PROFILE_SUB_MICRORADIAN_FINE_BEAM_TRACKING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanhError::ThresholdBelowMinimum {
                field: "continuous_track_handoff_ppm",
                ..
            })
        ));
        n.continuous_track_handoff_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_terminals(
                PROFILE_SUB_MICRORADIAN_FINE_BEAM_TRACKING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanhError::TerminalOutOfBounds {
                field: "continuous_track_handoff_ppm",
                ..
            })
        ));

        let terms = vec![make_test_hanh_node(0, 1), make_test_hanh_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_INTERPLANETARY_BEACON_ACQUISITION_LOCK,
                1,
                &terms,
                310_000,
            )
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HANH");
        assert_eq!(wire[4], HANH_WIRE_VERSION);
        assert_eq!(wire[5], HANH_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_INTERPLANETARY_BEACON_ACQUISITION_LOCK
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
            310_000
        );
        assert_eq!(&wire[112..144], &desc.terminal_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HanhDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_terminals must succeed"),
            desc
        );
    }
}
