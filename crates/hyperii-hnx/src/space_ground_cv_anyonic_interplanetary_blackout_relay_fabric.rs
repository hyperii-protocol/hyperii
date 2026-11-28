#![forbid(unsafe_code)]

//! Stage 314 (`HAND` — ADR-545 / CONF-296 / Chapter 298):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Autonomous Solar-Conjunction Blackout & Orbital DTN Bundle
//! Congestion Relay Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across solar-conjunction relay hops, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`HAND`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-HAND-SOLAR-BLACKOUT-RELAY-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 314 (`HAND`).
pub const HAND_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x44];
/// Wire protocol version for Stage 314 descriptors.
pub const HAND_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HandDescriptor`].
pub const HAND_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 314 descriptors.
pub const HAND_FLAG_CONJUNCTION_BYPASSED: u8 = 0x01;
pub const HAND_FLAG_SHAPIRO_DELAY_LOCKED: u8 = 0x02;
pub const HAND_FLAG_DTN_BACKPRESSURE_PACED: u8 = 0x04;
pub const HAND_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAND_DEFAULT_FLAGS: u8 = HAND_FLAG_CONJUNCTION_BYPASSED
    | HAND_FLAG_SHAPIRO_DELAY_LOCKED
    | HAND_FLAG_DTN_BACKPRESSURE_PACED
    | HAND_FLAG_PQ_AUTHENTICATED;

/// Supported solar-conjunction blackout relay & DTN congestion pacing profiles.
pub const PROFILE_SOLAR_CONJUNCTION_L4_L5_DETOUR: u16 = 0x0201;
pub const PROFILE_SHAPIRO_GRAVITATIONAL_DELAY_LOCK: u16 = 0x0202;
pub const PROFILE_DTN_BUNDLE_BACKPRESSURE_PACING: u16 = 0x0203;

/// Maximum permitted blackout relay orchestration latency (10.00 ms).
pub const MAX_HAND_LATENCY_NS: u64 = 10_000_000;
/// Minimum required solar elongation bypass fidelity (0.994000 = 994,000 ppm).
pub const MIN_HAND_BYPASS_FIDELITY_PPM: u32 = 994_000;
/// Minimum required coronal scintillation rejection (14.00 dB = 1,400 x100).
pub const MIN_HAND_SCINTILLATION_REJECTION_DB_X100: u32 = 1_400;
/// Minimum required Shapiro gravitational delay tracking accuracy (0.995000 = 995,000 ppm).
pub const MIN_HAND_SHAPIRO_ACCURACY_PPM: u32 = 995_000;
/// Minimum required DTN custody queue headroom (0.800000 = 800,000 ppm).
pub const MIN_HAND_QUEUE_HEADROOM_PPM: u32 = 800_000;
/// Minimum required L4/L5 relay detour link margin (7.50 dB = 750 x100).
pub const MIN_HAND_DETOUR_MARGIN_DB_X100: u32 = 750;
/// Minimum required bundle delivery continuity (0.996000 = 996,000 ppm).
pub const MIN_HAND_DELIVERY_CONTINUITY_PPM: u32 = 996_000;

/// Cryptographic domain separation string for Stage 314 keyed MACs.
pub const HAND_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAND-SOLAR-BLACKOUT-RELAY-V1";

/// Error variants surfaced by Stage 314 blackout relay routing and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandError {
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
    EmptyRelayHopSet,
    RelayHopOutOfBounds {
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

impl fmt::Display for HandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAND byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HAND magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAND wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAND flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HAND relay profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HAND epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyRelayHopSet => write!(f, "HAND relay hop set cannot be empty"),
            Self::RelayHopOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HAND hop[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HAND hop[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAND execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAND relay Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAND telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAND latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAND keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for HandError {}

/// Per-hop solar-conjunction blackout bypass & DTN bundle congestion telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandBlackoutRelayNode {
    pub relay_hop_id: u32,
    pub solar_elongation_bypass_fidelity_ppm: u32,
    pub coronal_scintillation_rejection_db_x100: u32,
    pub shapiro_delay_tracking_accuracy_ppm: u32,
    pub dtn_custody_queue_headroom_ppm: u32,
    pub relay_detour_margin_db_x100: u32,
    pub bundle_delivery_continuity_ppm: u32,
    pub conjunction_ephemeris_digest: [u8; 32],
}

impl HandBlackoutRelayNode {
    /// Deterministic BLAKE3 leaf hash representing this blackout relay hop.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANDLEAF");
        buf[8..12].copy_from_slice(&self.relay_hop_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.solar_elongation_bypass_fidelity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.coronal_scintillation_rejection_db_x100.to_le_bytes());
        buf[20..24].copy_from_slice(&self.shapiro_delay_tracking_accuracy_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.dtn_custody_queue_headroom_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.relay_detour_margin_db_x100.to_le_bytes());
        buf[32..36].copy_from_slice(&self.bundle_delivery_continuity_ppm.to_le_bytes());
        buf[36..68].copy_from_slice(&self.conjunction_ephemeris_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 314 (`HAND`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_hops_count: u32,
    pub mean_solar_elongation_bypass_fidelity_ppm: u32,
    pub mean_coronal_scintillation_rejection_db_x100: u32,
    pub mean_shapiro_delay_tracking_accuracy_ppm: u32,
    pub mean_dtn_custody_queue_headroom_ppm: u32,
    pub mean_relay_detour_margin_db_x100: u32,
    pub mean_bundle_delivery_continuity_ppm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub relay_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HandDescriptor>() == HAND_DESCRIPTOR_BYTES);

/// Validated blackout relay batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_hops_count: u32,
    pub mean_solar_elongation_bypass_fidelity_ppm: u32,
    pub mean_coronal_scintillation_rejection_db_x100: u32,
    pub mean_shapiro_delay_tracking_accuracy_ppm: u32,
    pub mean_dtn_custody_queue_headroom_ppm: u32,
    pub mean_relay_detour_margin_db_x100: u32,
    pub mean_bundle_delivery_continuity_ppm: u32,
    pub relay_merkle_root: [u8; 32],
}

/// Validates whether a Stage 314 blackout relay profile identifier is supported.
#[must_use]
pub const fn is_valid_hand_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_SOLAR_CONJUNCTION_L4_L5_DETOUR
            | PROFILE_SHAPIRO_GRAVITATIONAL_DELAY_LOCK
            | PROFILE_DTN_BUNDLE_BACKPRESSURE_PACING
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over blackout relay hops.
#[must_use]
pub fn derive_merkle_root_hand(hops: &[HandBlackoutRelayNode]) -> [u8; 32] {
    if hops.is_empty() {
        return blake3_hash(b"HAND-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = hops.iter().map(HandBlackoutRelayNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAND");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over blackout relay means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hand(
    profile_id: u16,
    epoch: u32,
    evaluated_hops_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    relay_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAND-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_hops_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(relay_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hand(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    relay_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAND-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(relay_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAND_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hand_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(HAND_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(HAND_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

fn check_hand_threshold_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_bound: u32,
) -> Result<(), HandError> {
    if value > max_bound {
        return Err(HandError::RelayHopOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HandError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HandDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAND_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAND_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_hops_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_solar_elongation_bypass_fidelity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(
            &self
                .mean_coronal_scintillation_rejection_db_x100
                .to_le_bytes(),
        );
        out[24..28].copy_from_slice(&self.mean_shapiro_delay_tracking_accuracy_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_dtn_custody_queue_headroom_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_relay_detour_margin_db_x100.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_bundle_delivery_continuity_ppm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.relay_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HandError> {
        if bytes.len() != HAND_DESCRIPTOR_BYTES {
            return Err(HandError::InvalidLength {
                expected: HAND_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_hops_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_solar_elongation_bypass_fidelity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_coronal_scintillation_rejection_db_x100 =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_shapiro_delay_tracking_accuracy_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_dtn_custody_queue_headroom_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_relay_detour_margin_db_x100 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_bundle_delivery_continuity_ppm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut relay_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        relay_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_hops_count,
            mean_solar_elongation_bypass_fidelity_ppm,
            mean_coronal_scintillation_rejection_db_x100,
            mean_shapiro_delay_tracking_accuracy_ppm,
            mean_dtn_custody_queue_headroom_ppm,
            mean_relay_detour_margin_db_x100,
            mean_bundle_delivery_continuity_ppm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            relay_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 314 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_hops: Option<&[HandBlackoutRelayNode]>,
    ) -> Result<Self, HandError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAND_MAGIC {
            return Err(HandError::InvalidMagic(desc.magic));
        }
        if desc.version != HAND_WIRE_VERSION {
            return Err(HandError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAND_DEFAULT_FLAGS {
            return Err(HandError::InvalidFlags(desc.flags));
        }
        if !is_valid_hand_profile(desc.profile_id) {
            return Err(HandError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_hops_count == 0 {
            return Err(HandError::EmptyRelayHopSet);
        }
        if desc.execution_latency_ns > MAX_HAND_LATENCY_NS {
            return Err(HandError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAND_LATENCY_NS,
            });
        }

        if let Some(hops) = expected_hops {
            if hops.len() != desc.evaluated_hops_count as usize {
                return Err(HandError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hand(hops);
            if desc.relay_merkle_root != expected_merkle {
                return Err(HandError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hand(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_hops_count,
            [
                desc.mean_solar_elongation_bypass_fidelity_ppm,
                desc.mean_coronal_scintillation_rejection_db_x100,
                desc.mean_shapiro_delay_tracking_accuracy_ppm,
                desc.mean_dtn_custody_queue_headroom_ppm,
                desc.mean_relay_detour_margin_db_x100,
                desc.mean_bundle_delivery_continuity_ppm,
            ],
            desc.execution_latency_ns,
            &desc.relay_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HandError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hand(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.relay_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HandError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hand_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HandError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 314 Solar-Conjunction Blackout Relay & DTN Pacing.
#[derive(Debug, Clone)]
pub struct HandBlackoutRelayEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HandBlackoutRelayEngine {
    /// Initializes a new blackout relay engine with genesis root `HAND-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAND-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, relay bounds, and aggregates means.
    pub fn step1_validate_hops(
        &self,
        profile_id: u16,
        epoch: u32,
        hops: &[HandBlackoutRelayNode],
    ) -> Result<HandValidatedBatch, HandError> {
        if !is_valid_hand_profile(profile_id) {
            return Err(HandError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HandError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if hops.is_empty() {
            return Err(HandError::EmptyRelayHopSet);
        }

        let mut sum_bypass: u64 = 0;
        let mut sum_scint: u64 = 0;
        let mut sum_shapiro: u64 = 0;
        let mut sum_queue: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_cont: u64 = 0;

        for (index, hop) in hops.iter().enumerate() {
            check_hand_threshold_bound(
                index,
                "solar_elongation_bypass_fidelity_ppm",
                hop.solar_elongation_bypass_fidelity_ppm,
                MIN_HAND_BYPASS_FIDELITY_PPM,
                1_000_000,
            )?;
            check_hand_threshold_bound(
                index,
                "coronal_scintillation_rejection_db_x100",
                hop.coronal_scintillation_rejection_db_x100,
                MIN_HAND_SCINTILLATION_REJECTION_DB_X100,
                6_000,
            )?;
            check_hand_threshold_bound(
                index,
                "shapiro_delay_tracking_accuracy_ppm",
                hop.shapiro_delay_tracking_accuracy_ppm,
                MIN_HAND_SHAPIRO_ACCURACY_PPM,
                1_000_000,
            )?;
            check_hand_threshold_bound(
                index,
                "dtn_custody_queue_headroom_ppm",
                hop.dtn_custody_queue_headroom_ppm,
                MIN_HAND_QUEUE_HEADROOM_PPM,
                1_000_000,
            )?;
            check_hand_threshold_bound(
                index,
                "relay_detour_margin_db_x100",
                hop.relay_detour_margin_db_x100,
                MIN_HAND_DETOUR_MARGIN_DB_X100,
                4_000,
            )?;
            check_hand_threshold_bound(
                index,
                "bundle_delivery_continuity_ppm",
                hop.bundle_delivery_continuity_ppm,
                MIN_HAND_DELIVERY_CONTINUITY_PPM,
                1_000_000,
            )?;

            sum_bypass += u64::from(hop.solar_elongation_bypass_fidelity_ppm);
            sum_scint += u64::from(hop.coronal_scintillation_rejection_db_x100);
            sum_shapiro += u64::from(hop.shapiro_delay_tracking_accuracy_ppm);
            sum_queue += u64::from(hop.dtn_custody_queue_headroom_ppm);
            sum_margin += u64::from(hop.relay_detour_margin_db_x100);
            sum_cont += u64::from(hop.bundle_delivery_continuity_ppm);
        }

        let count = hops.len() as u64;
        Ok(HandValidatedBatch {
            profile_id,
            epoch,
            evaluated_hops_count: hops.len() as u32,
            mean_solar_elongation_bypass_fidelity_ppm: (sum_bypass / count) as u32,
            mean_coronal_scintillation_rejection_db_x100: (sum_scint / count) as u32,
            mean_shapiro_delay_tracking_accuracy_ppm: (sum_shapiro / count) as u32,
            mean_dtn_custody_queue_headroom_ppm: (sum_queue / count) as u32,
            mean_relay_detour_margin_db_x100: (sum_margin / count) as u32,
            mean_bundle_delivery_continuity_ppm: (sum_cont / count) as u32,
            relay_merkle_root: derive_merkle_root_hand(hops),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HandDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HandValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HandDescriptor, HandError> {
        if execution_latency_ns > MAX_HAND_LATENCY_NS {
            return Err(HandError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAND_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hand(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_hops_count,
            [
                batch.mean_solar_elongation_bypass_fidelity_ppm,
                batch.mean_coronal_scintillation_rejection_db_x100,
                batch.mean_shapiro_delay_tracking_accuracy_ppm,
                batch.mean_dtn_custody_queue_headroom_ppm,
                batch.mean_relay_detour_margin_db_x100,
                batch.mean_bundle_delivery_continuity_ppm,
            ],
            execution_latency_ns,
            &batch.relay_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hand(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.relay_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HandDescriptor {
            magic: HAND_MAGIC,
            version: HAND_WIRE_VERSION,
            flags: HAND_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_hops_count: batch.evaluated_hops_count,
            mean_solar_elongation_bypass_fidelity_ppm: batch
                .mean_solar_elongation_bypass_fidelity_ppm,
            mean_coronal_scintillation_rejection_db_x100: batch
                .mean_coronal_scintillation_rejection_db_x100,
            mean_shapiro_delay_tracking_accuracy_ppm: batch
                .mean_shapiro_delay_tracking_accuracy_ppm,
            mean_dtn_custody_queue_headroom_ppm: batch.mean_dtn_custody_queue_headroom_ppm,
            mean_relay_detour_margin_db_x100: batch.mean_relay_detour_margin_db_x100,
            mean_bundle_delivery_continuity_ppm: batch.mean_bundle_delivery_continuity_ppm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            relay_merkle_root: batch.relay_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hand_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HandDescriptor,
        hops: &[HandBlackoutRelayNode],
    ) -> Result<[u8; HAND_DESCRIPTOR_BYTES], HandError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HandError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HandDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(hops))?;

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
        hops: &[HandBlackoutRelayNode],
        execution_latency_ns: u64,
    ) -> Result<(HandDescriptor, [u8; HAND_DESCRIPTOR_BYTES]), HandError> {
        let batch = self.step1_validate_hops(profile_id, epoch, hops)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, hops)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a blackout relay hop node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hand_node(index: u32, epoch: u32) -> HandBlackoutRelayNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANDNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HandBlackoutRelayNode {
        relay_hop_id: index + 1,
        solar_elongation_bypass_fidelity_ppm: 997_700 + (index * 19 + epoch * 7) % 2_100,
        coronal_scintillation_rejection_db_x100: 2_250 + (index * 53 + epoch * 23) % 950,
        shapiro_delay_tracking_accuracy_ppm: 998_200 + (index * 13 + epoch * 5) % 1_700,
        dtn_custody_queue_headroom_ppm: 915_000 + (index * 450 + epoch * 190) % 75_000,
        relay_detour_margin_db_x100: 1_380 + (index * 41 + epoch * 17) % 720,
        bundle_delivery_continuity_ppm: 998_400 + (index * 17 + epoch * 7) % 1_500,
        conjunction_ephemeris_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HandBlackoutRelayEngine {
        HandBlackoutRelayEngine::new(
            blake3_hash(b"HAND-UNIT-MAC-KEY"),
            blake3_hash(b"HAND-UNIT-TX-HGEI"),
            blake3_hash(b"HAND-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hand_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HandDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_SOLAR_CONJUNCTION_L4_L5_DETOUR,
            PROFILE_SHAPIRO_GRAVITATIONAL_DELAY_LOCK,
            PROFILE_DTN_BUNDLE_BACKPRESSURE_PACING,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let hops: Vec<HandBlackoutRelayNode> = (0..(3 + step as u32))
                .map(|idx| make_test_hand_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HAND_LATENCY_NS
            } else {
                380_000 + (step as u64) * 45_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &hops, latency)
                .expect("valid Stage 314 HAND latch must succeed");
            assert_eq!(desc.magic, HAND_MAGIC);
            assert_eq!(desc.version, HAND_WIRE_VERSION);
            assert_eq!(desc.flags, HAND_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HandDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&hops))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hand_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_hops(0x7777, 1, &[make_test_hand_node(0, 1)]),
            Err(HandError::UnknownProfile(0x7777))
        ));
        assert!(matches!(
            engine.step1_validate_hops(PROFILE_SOLAR_CONJUNCTION_L4_L5_DETOUR, 1, &[]),
            Err(HandError::EmptyRelayHopSet)
        ));

        let mut low_bypass = vec![make_test_hand_node(0, 1), make_test_hand_node(1, 1)];
        low_bypass[1].solar_elongation_bypass_fidelity_ppm = MIN_HAND_BYPASS_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SHAPIRO_GRAVITATIONAL_DELAY_LOCK,
                1,
                &low_bypass,
                155_000
            ),
            Err(HandError::ThresholdBelowMinimum {
                index: 1,
                field: "solar_elongation_bypass_fidelity_ppm",
                ..
            })
        ));

        let mut low_cont = vec![make_test_hand_node(0, 1)];
        low_cont[0].bundle_delivery_continuity_ppm = MIN_HAND_DELIVERY_CONTINUITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_DTN_BUNDLE_BACKPRESSURE_PACING,
                1,
                &low_cont,
                155_000
            ),
            Err(HandError::ThresholdBelowMinimum {
                field: "bundle_delivery_continuity_ppm",
                ..
            })
        ));

        let mut high_margin = vec![make_test_hand_node(0, 1)];
        high_margin[0].relay_detour_margin_db_x100 = 4_001;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_DTN_BUNDLE_BACKPRESSURE_PACING,
                1,
                &high_margin,
                155_000
            ),
            Err(HandError::RelayHopOutOfBounds {
                field: "relay_detour_margin_db_x100",
                ..
            })
        ));

        let good = vec![make_test_hand_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SOLAR_CONJUNCTION_L4_L5_DETOUR,
                1,
                &good,
                MAX_HAND_LATENCY_NS + 1
            ),
            Err(HandError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HandDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HandError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hand_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hand_node(0, 3)];
        assert_eq!(
            derive_merkle_root_hand(&single),
            derive_merkle_root_hand(&single)
        );
        let five: Vec<HandBlackoutRelayNode> =
            (0..5).map(|idx| make_test_hand_node(idx, 3)).collect();
        let eight: Vec<HandBlackoutRelayNode> =
            (0..8).map(|idx| make_test_hand_node(idx, 3)).collect();
        let r5 = derive_merkle_root_hand(&five);
        let r8 = derive_merkle_root_hand(&eight);
        assert_ne!(r5, derive_merkle_root_hand(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);
    }
}
