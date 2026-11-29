#![forbid(unsafe_code)]

//! Stage 344 (`HANT` — ADR-575 / CONF-326 / Chapter 328):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Autonomous Ionospheric-Auroral TEC Burst & Polar-Link Hardening Mesh Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across ionospheric-auroral optical relay nodes, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`HANT`), keyed BLAKE3 authentication bound
//! to `HYPERII-V3-HANT-AURORAL-HARDENING-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 344 (`HANT`).
pub const HANT_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x54];
/// Wire protocol version for Stage 344 descriptors.
pub const HANT_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HantDescriptor`].
pub const HANT_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 344 descriptors.
pub const HANT_FLAG_IONOSPHERIC_BURST_COMPENSATED: u8 = 0x01;
pub const HANT_FLAG_AURORAL_OVAL_BYPASS_ACTIVE: u8 = 0x02;
pub const HANT_FLAG_POLAR_CARRIER_LOCKED: u8 = 0x04;
pub const HANT_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANT_DEFAULT_FLAGS: u8 = HANT_FLAG_IONOSPHERIC_BURST_COMPENSATED
    | HANT_FLAG_AURORAL_OVAL_BYPASS_ACTIVE
    | HANT_FLAG_POLAR_CARRIER_LOCKED
    | HANT_FLAG_PQ_AUTHENTICATED;

/// Supported ionospheric-auroral TEC burst & polar-link hardening profiles.
pub const PROFILE_POLAR_AURORAL_OVAL_HARDENING: u16 = 0x0201;
pub const PROFILE_IONOSPHERIC_TEC_BURST_ADAPTATION: u16 = 0x0202;
pub const PROFILE_HIGH_LATITUDE_OPTICAL_CARRIER_SYNC: u16 = 0x0203;

/// Maximum permitted auroral-hardening engine execution latency (10.00 ms).
pub const MAX_HANT_LATENCY_NS: u64 = 10_000_000;
/// Minimum required auroral intensity scintillation suppression (0.995000 = 995,000 ppm).
pub const MIN_HANT_AURORAL_SUPPRESSION_PPM: u32 = 995_000;
/// Minimum required polar optical carrier phase lock (0.996000 = 996,000 ppm).
pub const MIN_HANT_POLAR_CARRIER_LOCK_PPM: u32 = 996_000;
/// Minimum required polar optical link margin (20.50 dB = 2,050 x100).
pub const MIN_HANT_LINK_MARGIN_DB_X100: u32 = 2_050;
/// Minimum required ionospheric TEC burst mitigation fidelity (0.994000 = 994,000 ppm).
pub const MIN_HANT_TEC_MITIGATION_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 344 keyed MACs.
pub const HANT_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANT-AURORAL-HARDENING-V1";

/// Error variants surfaced by Stage 344 auroral-hardening synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HantError {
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
    EmptyAuroralNodeSet,
    AuroralOutOfBounds {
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

impl fmt::Display for HantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANT byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HANT magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANT wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANT flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HANT auroral profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HANT epoch {provided_epoch} (last latched: {last_epoch})"
            ),
            Self::EmptyAuroralNodeSet => write!(f, "empty HANT auroral node set"),
            Self::AuroralOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HANT auroral node {index} field `{field}` out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HANT auroral node {index} field `{field}` = {value} below minimum {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANT latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "invalid HANT auroral Merkle root"),
            Self::InvalidTelemetryDigest => write!(f, "invalid HANT telemetry digest"),
            Self::InvalidPostStateRoot => write!(f, "invalid HANT latched post-state root"),
            Self::InvalidMac => write!(f, "invalid HANT keyed BLAKE3 MAC"),
        }
    }
}

impl std::error::Error for HantError {}

/// Per-node ionospheric-auroral TEC burst & polar-link telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HantAuroralNode {
    pub auroral_node_id: u32,
    pub auroral_scintillation_suppression_ppm: u32,
    pub polar_carrier_phase_lock_ppm: u32,
    pub polar_optical_link_margin_db_x100: u32,
    pub ionospheric_tec_mitigation_ppm: u32,
    pub auroral_flux_density_ktecu: u32,
    pub polar_handover_slew_ms: u32,
    pub auroral_telemetry_digest: [u8; 32],
}

impl HantAuroralNode {
    /// Deterministic BLAKE3 leaf hash representing this auroral-hardening node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANTLEAF");
        buf[8..12].copy_from_slice(&self.auroral_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.auroral_scintillation_suppression_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.polar_carrier_phase_lock_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.polar_optical_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.ionospheric_tec_mitigation_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.auroral_flux_density_ktecu.to_le_bytes());
        buf[32..36].copy_from_slice(&self.polar_handover_slew_ms.to_le_bytes());
        buf[36..68].copy_from_slice(&self.auroral_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 344 (`HANT`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HantDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_auroral_scintillation_suppression_ppm: u32,
    pub mean_polar_carrier_phase_lock_ppm: u32,
    pub mean_polar_optical_link_margin_db_x100: u32,
    pub mean_ionospheric_tec_mitigation_ppm: u32,
    pub mean_auroral_flux_density_ktecu: u32,
    pub mean_polar_handover_slew_ms: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub auroral_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HantDescriptor>() == HANT_DESCRIPTOR_BYTES);

/// Validated auroral-hardening batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HantValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_auroral_scintillation_suppression_ppm: u32,
    pub mean_polar_carrier_phase_lock_ppm: u32,
    pub mean_polar_optical_link_margin_db_x100: u32,
    pub mean_ionospheric_tec_mitigation_ppm: u32,
    pub mean_auroral_flux_density_ktecu: u32,
    pub mean_polar_handover_slew_ms: u32,
    pub auroral_merkle_root: [u8; 32],
}

/// Validates whether a Stage 344 auroral-hardening profile identifier is supported.
#[must_use]
pub const fn is_valid_hant_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_POLAR_AURORAL_OVAL_HARDENING
            | PROFILE_IONOSPHERIC_TEC_BURST_ADAPTATION
            | PROFILE_HIGH_LATITUDE_OPTICAL_CARRIER_SYNC
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over auroral nodes.
#[must_use]
pub fn derive_merkle_root_hant(nodes: &[HantAuroralNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HANT-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(HantAuroralNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HANT");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over auroral-hardening means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hant(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    auroral_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HANT-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(auroral_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hant(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    auroral_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HANT-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(auroral_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HANT_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hant_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HANT_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_hant_threshold_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HantError> {
    if value > max_allowed {
        return Err(HantError::AuroralOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HantError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HantDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANT_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANT_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(
            &self
                .mean_auroral_scintillation_suppression_ppm
                .to_le_bytes(),
        );
        out[20..24].copy_from_slice(&self.mean_polar_carrier_phase_lock_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_polar_optical_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_ionospheric_tec_mitigation_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_auroral_flux_density_ktecu.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_polar_handover_slew_ms.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.auroral_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HantError> {
        if bytes.len() != HANT_DESCRIPTOR_BYTES {
            return Err(HantError::InvalidLength {
                expected: HANT_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_auroral_scintillation_suppression_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_polar_carrier_phase_lock_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_polar_optical_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_ionospheric_tec_mitigation_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_auroral_flux_density_ktecu =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_polar_handover_slew_ms =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut auroral_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        auroral_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_auroral_scintillation_suppression_ppm,
            mean_polar_carrier_phase_lock_ppm,
            mean_polar_optical_link_margin_db_x100,
            mean_ionospheric_tec_mitigation_ppm,
            mean_auroral_flux_density_ktecu,
            mean_polar_handover_slew_ms,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            auroral_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 344 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HantAuroralNode]>,
    ) -> Result<Self, HantError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANT_MAGIC {
            return Err(HantError::InvalidMagic(desc.magic));
        }
        if desc.version != HANT_WIRE_VERSION {
            return Err(HantError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANT_DEFAULT_FLAGS {
            return Err(HantError::InvalidFlags(desc.flags));
        }
        if !is_valid_hant_profile(desc.profile_id) {
            return Err(HantError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HantError::EmptyAuroralNodeSet);
        }
        if desc.execution_latency_ns > MAX_HANT_LATENCY_NS {
            return Err(HantError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANT_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HantError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hant(nodes);
            if desc.auroral_merkle_root != expected_merkle {
                return Err(HantError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hant(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_auroral_scintillation_suppression_ppm,
                desc.mean_polar_carrier_phase_lock_ppm,
                desc.mean_polar_optical_link_margin_db_x100,
                desc.mean_ionospheric_tec_mitigation_ppm,
                desc.mean_auroral_flux_density_ktecu,
                desc.mean_polar_handover_slew_ms,
            ],
            desc.execution_latency_ns,
            &desc.auroral_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HantError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hant(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.auroral_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HantError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hant_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HantError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 344 Ionospheric-Auroral TEC & Polar Hardening Fabric.
#[derive(Debug, Clone)]
pub struct HantAuroralHardeningEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HantAuroralHardeningEngine {
    /// Initializes a new auroral-hardening engine with genesis root `HANT-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HANT-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, auroral bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HantAuroralNode],
    ) -> Result<HantValidatedBatch, HantError> {
        if !is_valid_hant_profile(profile_id) {
            return Err(HantError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HantError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HantError::EmptyAuroralNodeSet);
        }

        let mut sum_aur: u64 = 0;
        let mut sum_lock: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_tec: u64 = 0;
        let mut sum_flux: u64 = 0;
        let mut sum_slew: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_hant_threshold_bound(
                index,
                "auroral_scintillation_suppression_ppm",
                node.auroral_scintillation_suppression_ppm,
                MIN_HANT_AURORAL_SUPPRESSION_PPM,
                1_000_000,
            )?;
            check_hant_threshold_bound(
                index,
                "polar_carrier_phase_lock_ppm",
                node.polar_carrier_phase_lock_ppm,
                MIN_HANT_POLAR_CARRIER_LOCK_PPM,
                1_000_000,
            )?;
            check_hant_threshold_bound(
                index,
                "polar_optical_link_margin_db_x100",
                node.polar_optical_link_margin_db_x100,
                MIN_HANT_LINK_MARGIN_DB_X100,
                6_500,
            )?;
            check_hant_threshold_bound(
                index,
                "ionospheric_tec_mitigation_ppm",
                node.ionospheric_tec_mitigation_ppm,
                MIN_HANT_TEC_MITIGATION_PPM,
                1_000_000,
            )?;
            if !(10..=2_400).contains(&node.auroral_flux_density_ktecu) {
                return Err(HantError::AuroralOutOfBounds {
                    index,
                    field: "auroral_flux_density_ktecu",
                    value: node.auroral_flux_density_ktecu,
                });
            }
            if !(20..=1_800).contains(&node.polar_handover_slew_ms) {
                return Err(HantError::AuroralOutOfBounds {
                    index,
                    field: "polar_handover_slew_ms",
                    value: node.polar_handover_slew_ms,
                });
            }

            sum_aur += u64::from(node.auroral_scintillation_suppression_ppm);
            sum_lock += u64::from(node.polar_carrier_phase_lock_ppm);
            sum_margin += u64::from(node.polar_optical_link_margin_db_x100);
            sum_tec += u64::from(node.ionospheric_tec_mitigation_ppm);
            sum_flux += u64::from(node.auroral_flux_density_ktecu);
            sum_slew += u64::from(node.polar_handover_slew_ms);
        }

        let count = nodes.len() as u64;
        Ok(HantValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_auroral_scintillation_suppression_ppm: (sum_aur / count) as u32,
            mean_polar_carrier_phase_lock_ppm: (sum_lock / count) as u32,
            mean_polar_optical_link_margin_db_x100: (sum_margin / count) as u32,
            mean_ionospheric_tec_mitigation_ppm: (sum_tec / count) as u32,
            mean_auroral_flux_density_ktecu: (sum_flux / count) as u32,
            mean_polar_handover_slew_ms: (sum_slew / count) as u32,
            auroral_merkle_root: derive_merkle_root_hant(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HantDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HantValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HantDescriptor, HantError> {
        if execution_latency_ns > MAX_HANT_LATENCY_NS {
            return Err(HantError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANT_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hant(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_auroral_scintillation_suppression_ppm,
                batch.mean_polar_carrier_phase_lock_ppm,
                batch.mean_polar_optical_link_margin_db_x100,
                batch.mean_ionospheric_tec_mitigation_ppm,
                batch.mean_auroral_flux_density_ktecu,
                batch.mean_polar_handover_slew_ms,
            ],
            execution_latency_ns,
            &batch.auroral_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hant(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.auroral_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HantDescriptor {
            magic: HANT_MAGIC,
            version: HANT_WIRE_VERSION,
            flags: HANT_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_auroral_scintillation_suppression_ppm: batch
                .mean_auroral_scintillation_suppression_ppm,
            mean_polar_carrier_phase_lock_ppm: batch.mean_polar_carrier_phase_lock_ppm,
            mean_polar_optical_link_margin_db_x100: batch.mean_polar_optical_link_margin_db_x100,
            mean_ionospheric_tec_mitigation_ppm: batch.mean_ionospheric_tec_mitigation_ppm,
            mean_auroral_flux_density_ktecu: batch.mean_auroral_flux_density_ktecu,
            mean_polar_handover_slew_ms: batch.mean_polar_handover_slew_ms,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            auroral_merkle_root: batch.auroral_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hant_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HantDescriptor,
        nodes: &[HantAuroralNode],
    ) -> Result<[u8; HANT_DESCRIPTOR_BYTES], HantError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HantError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HantDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HantAuroralNode],
        execution_latency_ns: u64,
    ) -> Result<(HantDescriptor, [u8; HANT_DESCRIPTOR_BYTES]), HantError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing an auroral-hardening node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hant_node(index: u32, epoch: u32) -> HantAuroralNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANTNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HantAuroralNode {
        auroral_node_id: index + 1,
        auroral_scintillation_suppression_ppm: 997_550 + (index * 19 + epoch * 7) % 2_250,
        polar_carrier_phase_lock_ppm: 998_200 + (index * 17 + epoch * 5) % 1_700,
        polar_optical_link_margin_db_x100: 2_760 + (index * 53 + epoch * 23) % 1_050,
        ionospheric_tec_mitigation_ppm: 996_850 + (index * 23 + epoch * 11) % 2_950,
        auroral_flux_density_ktecu: 140 + (index * 47 + epoch * 19) % 720,
        polar_handover_slew_ms: 85 + (index * 29 + epoch * 13) % 440,
        auroral_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HantAuroralHardeningEngine {
        HantAuroralHardeningEngine::new(
            blake3_hash(b"HANT-UNIT-MAC-KEY"),
            blake3_hash(b"HANT-UNIT-TX-HGEI"),
            blake3_hash(b"HANT-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hant_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HantDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_POLAR_AURORAL_OVAL_HARDENING,
            PROFILE_IONOSPHERIC_TEC_BURST_ADAPTATION,
            PROFILE_HIGH_LATITUDE_OPTICAL_CARRIER_SYNC,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HantAuroralNode> = (0..(3 + step as u32))
                .map(|idx| make_test_hant_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HANT_LATENCY_NS
            } else {
                260_000 + (step as u64) * 30_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 344 HANT latch must succeed");
            assert_eq!(desc.magic, HANT_MAGIC);
            assert_eq!(desc.version, HANT_WIRE_VERSION);
            assert_eq!(desc.flags, HANT_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HantDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hant_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xBBBB, 1, &[make_test_hant_node(0, 1)]),
            Err(HantError::UnknownProfile(0xBBBB))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_POLAR_AURORAL_OVAL_HARDENING, 1, &[]),
            Err(HantError::EmptyAuroralNodeSet)
        ));

        let mut low_aur = vec![make_test_hant_node(0, 1), make_test_hant_node(1, 1)];
        low_aur[1].auroral_scintillation_suppression_ppm = MIN_HANT_AURORAL_SUPPRESSION_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_IONOSPHERIC_TEC_BURST_ADAPTATION,
                1,
                &low_aur,
                140_000
            ),
            Err(HantError::ThresholdBelowMinimum {
                index: 1,
                field: "auroral_scintillation_suppression_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_hant_node(0, 1)];
        low_margin[0].polar_optical_link_margin_db_x100 = MIN_HANT_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_HIGH_LATITUDE_OPTICAL_CARRIER_SYNC,
                1,
                &low_margin,
                140_000
            ),
            Err(HantError::ThresholdBelowMinimum {
                field: "polar_optical_link_margin_db_x100",
                ..
            })
        ));

        let mut high_slew = vec![make_test_hant_node(0, 1)];
        high_slew[0].polar_handover_slew_ms = 1_801;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_HIGH_LATITUDE_OPTICAL_CARRIER_SYNC,
                1,
                &high_slew,
                140_000
            ),
            Err(HantError::AuroralOutOfBounds {
                field: "polar_handover_slew_ms",
                ..
            })
        ));

        let good = vec![make_test_hant_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_POLAR_AURORAL_OVAL_HARDENING,
                1,
                &good,
                MAX_HANT_LATENCY_NS + 1
            ),
            Err(HantError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HantDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HantError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hant_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hant_node(0, 3)];
        assert_eq!(
            derive_merkle_root_hant(&single),
            derive_merkle_root_hant(&single)
        );
        let five: Vec<HantAuroralNode> = (0..5).map(|idx| make_test_hant_node(idx, 3)).collect();
        let eight: Vec<HantAuroralNode> = (0..8).map(|idx| make_test_hant_node(idx, 3)).collect();
        let r5 = derive_merkle_root_hant(&five);
        let r8 = derive_merkle_root_hant(&eight);
        assert_ne!(r5, derive_merkle_root_hant(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_hant(&reversed), r5);
        assert_eq!(
            derive_merkle_root_hant(&[]),
            blake3_hash(b"HANT-EMPTY-MERKLE")
        );
    }

    #[test]
    fn hant_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_hant_node(0, 1);
        n.auroral_scintillation_suppression_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_POLAR_AURORAL_OVAL_HARDENING, 1, &[n]),
            Err(HantError::AuroralOutOfBounds {
                field: "auroral_scintillation_suppression_ppm",
                ..
            })
        ));

        let mut n = make_test_hant_node(0, 1);
        n.polar_carrier_phase_lock_ppm = MIN_HANT_POLAR_CARRIER_LOCK_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_POLAR_AURORAL_OVAL_HARDENING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HantError::ThresholdBelowMinimum {
                field: "polar_carrier_phase_lock_ppm",
                ..
            })
        ));
        n.polar_carrier_phase_lock_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_POLAR_AURORAL_OVAL_HARDENING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HantError::AuroralOutOfBounds {
                field: "polar_carrier_phase_lock_ppm",
                ..
            })
        ));

        let mut n = make_test_hant_node(0, 1);
        n.polar_optical_link_margin_db_x100 = 6_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_POLAR_AURORAL_OVAL_HARDENING, 1, &[n]),
            Err(HantError::AuroralOutOfBounds {
                field: "polar_optical_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_hant_node(0, 1);
        n.ionospheric_tec_mitigation_ppm = MIN_HANT_TEC_MITIGATION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_POLAR_AURORAL_OVAL_HARDENING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HantError::ThresholdBelowMinimum {
                field: "ionospheric_tec_mitigation_ppm",
                ..
            })
        ));
        n.ionospheric_tec_mitigation_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_POLAR_AURORAL_OVAL_HARDENING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HantError::AuroralOutOfBounds {
                field: "ionospheric_tec_mitigation_ppm",
                ..
            })
        ));

        let mut n = make_test_hant_node(0, 1);
        n.auroral_flux_density_ktecu = 9;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_POLAR_AURORAL_OVAL_HARDENING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HantError::AuroralOutOfBounds {
                field: "auroral_flux_density_ktecu",
                ..
            })
        ));
        n.auroral_flux_density_ktecu = 2_401;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_POLAR_AURORAL_OVAL_HARDENING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HantError::AuroralOutOfBounds {
                field: "auroral_flux_density_ktecu",
                ..
            })
        ));

        let mut n = make_test_hant_node(0, 1);
        n.polar_handover_slew_ms = 19;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_POLAR_AURORAL_OVAL_HARDENING, 1, &[n]),
            Err(HantError::AuroralOutOfBounds {
                field: "polar_handover_slew_ms",
                ..
            })
        ));

        let nodes = vec![make_test_hant_node(0, 1), make_test_hant_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_IONOSPHERIC_TEC_BURST_ADAPTATION, 1, &nodes, 255_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HANT");
        assert_eq!(wire[4], HANT_WIRE_VERSION);
        assert_eq!(wire[5], HANT_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_IONOSPHERIC_TEC_BURST_ADAPTATION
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
            255_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.auroral_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HantDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn hant_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HantAuroralNode {
            auroral_node_id: 1,
            auroral_scintillation_suppression_ppm: MIN_HANT_AURORAL_SUPPRESSION_PPM,
            polar_carrier_phase_lock_ppm: MIN_HANT_POLAR_CARRIER_LOCK_PPM,
            polar_optical_link_margin_db_x100: MIN_HANT_LINK_MARGIN_DB_X100,
            ionospheric_tec_mitigation_ppm: MIN_HANT_TEC_MITIGATION_PPM,
            auroral_flux_density_ktecu: 10,
            polar_handover_slew_ms: 20,
            auroral_telemetry_digest: blake3_hash(b"MIN-AURORAL-NODE"),
        };
        let max_node = HantAuroralNode {
            auroral_node_id: 2,
            auroral_scintillation_suppression_ppm: 1_000_000,
            polar_carrier_phase_lock_ppm: 1_000_000,
            polar_optical_link_margin_db_x100: 6_500,
            ionospheric_tec_mitigation_ppm: 1_000_000,
            auroral_flux_density_ktecu: 2_400,
            polar_handover_slew_ms: 1_800,
            auroral_telemetry_digest: blake3_hash(b"MAX-AURORAL-NODE"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_HIGH_LATITUDE_OPTICAL_CARRIER_SYNC,
                1,
                &[min_node, max_node],
                MAX_HANT_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_auroral_scintillation_suppression_ppm, 997_500);
        assert_eq!(desc.mean_polar_carrier_phase_lock_ppm, 998_000);
        assert_eq!(desc.mean_polar_optical_link_margin_db_x100, 4_275);
        assert_eq!(desc.mean_ionospheric_tec_mitigation_ppm, 997_000);
        assert_eq!(desc.mean_auroral_flux_density_ktecu, 1_205);
        assert_eq!(desc.mean_polar_handover_slew_ms, 910);
        assert_eq!(desc.execution_latency_ns, MAX_HANT_LATENCY_NS);
    }
}
