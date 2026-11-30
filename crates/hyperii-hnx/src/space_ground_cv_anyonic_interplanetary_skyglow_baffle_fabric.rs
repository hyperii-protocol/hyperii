#![forbid(unsafe_code)]

//! Stage 392 (`HAOR`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Urban Light-Dome Skyglow & Coronal
//! Stray-Photon Spatial-Spectral Baffle Mesh Fabric (`ADR-623`, `CONF-374`,
//! Chapter 376).
//!
//! Enforces stray-photon baffle rejection, field-stop optical contrast, chromatic
//! sodium/LED notch isolation, quantum-channel SNR margin, sky-background surface
//! brightness and field-stop aperture bounds, and `< 10.00 ms` SLO gates over canonical
//! 240-byte wire frames authenticated under `HYPERII-V3-HAOR-SKYGLOW-BAFFLE-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 392 (`HAOR`).
pub const HAOR_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x52];
/// Wire protocol version for Stage 392 descriptors.
pub const HAOR_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaorDescriptor`].
pub const HAOR_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 392 descriptors.
pub const HAOR_FLAG_CORONAL_BAFFLED: u8 = 0x01;
pub const HAOR_FLAG_NA_LED_NOTCHED: u8 = 0x02;
pub const HAOR_FLAG_QUANTUM_SNR_LOCKED: u8 = 0x04;
pub const HAOR_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAOR_DEFAULT_FLAGS: u8 = HAOR_FLAG_CORONAL_BAFFLED
    | HAOR_FLAG_NA_LED_NOTCHED
    | HAOR_FLAG_QUANTUM_SNR_LOCKED
    | HAOR_FLAG_PQ_AUTHENTICATED;

/// Supported urban light-dome skyglow & coronal stray-photon baffle profiles.
pub const PROFILE_CITY_DOME_SODIUM_NOTCH: u16 = 0x0201;
pub const PROFILE_CORONAL_VANE_BLACKENING: u16 = 0x0202;
pub const PROFILE_ADAPTIVE_FIELD_STOP_IRIS: u16 = 0x0203;

/// Maximum permitted skyglow baffle fabric execution latency (10.00 ms).
pub const MAX_HAOR_LATENCY_NS: u64 = 10_000_000;
/// Minimum required coronal stray-photon rejection (32.50 dB = 3,250 x100).
pub const MIN_HAOR_STRAY_PHOTON_REJECTION_DB_X100: u32 = 3_250;
/// Minimum required field-stop optical contrast (0.995000 = 995,000 ppm).
pub const MIN_HAOR_FIELD_STOP_CONTRAST_PPM: u32 = 995_000;
/// Minimum required chromatic sodium/LED notch isolation (0.996000 = 996,000 ppm).
pub const MIN_HAOR_CHROMATIC_NOTCH_ISOLATION_PPM: u32 = 996_000;
/// Minimum required quantum-channel SNR margin (0.994000 = 994,000 ppm).
pub const MIN_HAOR_QUANTUM_SNR_MARGIN_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 392 keyed MACs.
pub const HAOR_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAOR-SKYGLOW-BAFFLE-V1";

/// Error variants surfaced by Stage 392 skyglow & stray-photon baffle engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaorError {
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
    EmptyBaffleNodeSet,
    BaffleOutOfBounds {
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

impl fmt::Display for HaorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAOR descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAOR magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAOR wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAOR flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HAOR profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HAOR non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyBaffleNodeSet => {
                write!(f, "HAOR skyglow baffle node slice must not be empty")
            }
            Self::BaffleOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HAOR baffle node {index} field `{field}` out of bounds: {value}"
                )
            }
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => {
                write!(
                    f,
                    "HAOR baffle node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAOR latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAOR skyglow baffle Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAOR telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAOR latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAOR keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HaorError {}

/// Single urban light-dome skyglow & coronal stray-photon baffle telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaorSkyglowBaffleNode {
    pub terminal_node_id: u32,
    pub stray_photon_rejection_db_x100: u32,
    pub field_stop_contrast_ppm: u32,
    pub chromatic_notch_isolation_ppm: u32,
    pub quantum_snr_margin_ppm: u32,
    pub sky_background_mag_arcsec2_x100: u32,
    pub field_stop_aperture_urad: u32,
    pub baffle_telemetry_digest: [u8; 32],
}

impl HaorSkyglowBaffleNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAORLEAF");
        buf[8..12].copy_from_slice(&self.terminal_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.stray_photon_rejection_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.field_stop_contrast_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.chromatic_notch_isolation_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.quantum_snr_margin_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.sky_background_mag_arcsec2_x100.to_le_bytes());
        buf[32..36].copy_from_slice(&self.field_stop_aperture_urad.to_le_bytes());
        buf[36..68].copy_from_slice(&self.baffle_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 392 (`HAOR`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaorDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_stray_photon_rejection_db_x100: u32,
    pub mean_field_stop_contrast_ppm: u32,
    pub mean_chromatic_notch_isolation_ppm: u32,
    pub mean_quantum_snr_margin_ppm: u32,
    pub mean_sky_background_mag_arcsec2_x100: u32,
    pub mean_field_stop_aperture_urad: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub baffle_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaorDescriptor>() == HAOR_DESCRIPTOR_BYTES);

/// Validated skyglow baffle optical compensation batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaorValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_stray_photon_rejection_db_x100: u32,
    pub mean_field_stop_contrast_ppm: u32,
    pub mean_chromatic_notch_isolation_ppm: u32,
    pub mean_quantum_snr_margin_ppm: u32,
    pub mean_sky_background_mag_arcsec2_x100: u32,
    pub mean_field_stop_aperture_urad: u32,
    pub baffle_merkle_root: [u8; 32],
}

/// Validates whether a Stage 392 skyglow baffle profile identifier is supported.
#[must_use]
pub const fn is_valid_haor_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_CITY_DOME_SODIUM_NOTCH
            | PROFILE_CORONAL_VANE_BLACKENING
            | PROFILE_ADAPTIVE_FIELD_STOP_IRIS
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over baffle nodes.
#[must_use]
pub fn derive_merkle_root_haor(nodes: &[HaorSkyglowBaffleNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAOR-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(HaorSkyglowBaffleNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAOR");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over baffle means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haor(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    baffle_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAOR-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(baffle_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haor(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    baffle_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAOR-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(baffle_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAOR_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haor_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAOR_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haor_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaorError> {
    if value > max_allowed {
        return Err(HaorError::BaffleOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaorError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HaorDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAOR_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAOR_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_stray_photon_rejection_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_field_stop_contrast_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_chromatic_notch_isolation_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_quantum_snr_margin_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_sky_background_mag_arcsec2_x100.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_field_stop_aperture_urad.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.baffle_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HaorError> {
        if bytes.len() != HAOR_DESCRIPTOR_BYTES {
            return Err(HaorError::InvalidLength {
                expected: HAOR_DESCRIPTOR_BYTES,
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
        let mean_stray_photon_rejection_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_field_stop_contrast_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_chromatic_notch_isolation_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_quantum_snr_margin_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_sky_background_mag_arcsec2_x100 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_field_stop_aperture_urad =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut baffle_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        baffle_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_stray_photon_rejection_db_x100,
            mean_field_stop_contrast_ppm,
            mean_chromatic_notch_isolation_ppm,
            mean_quantum_snr_margin_ppm,
            mean_sky_background_mag_arcsec2_x100,
            mean_field_stop_aperture_urad,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            baffle_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 392 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaorSkyglowBaffleNode]>,
    ) -> Result<Self, HaorError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAOR_MAGIC {
            return Err(HaorError::InvalidMagic(desc.magic));
        }
        if desc.version != HAOR_WIRE_VERSION {
            return Err(HaorError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAOR_DEFAULT_FLAGS {
            return Err(HaorError::InvalidFlags(desc.flags));
        }
        if !is_valid_haor_profile(desc.profile_id) {
            return Err(HaorError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HaorError::EmptyBaffleNodeSet);
        }
        if desc.execution_latency_ns > MAX_HAOR_LATENCY_NS {
            return Err(HaorError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAOR_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HaorError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_haor(nodes);
            if desc.baffle_merkle_root != expected_merkle {
                return Err(HaorError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haor(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_stray_photon_rejection_db_x100,
                desc.mean_field_stop_contrast_ppm,
                desc.mean_chromatic_notch_isolation_ppm,
                desc.mean_quantum_snr_margin_ppm,
                desc.mean_sky_background_mag_arcsec2_x100,
                desc.mean_field_stop_aperture_urad,
            ],
            desc.execution_latency_ns,
            &desc.baffle_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaorError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haor(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.baffle_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaorError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haor_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaorError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 392 Urban Skyglow & Stray-Photon Baffle Fabric.
#[derive(Debug, Clone)]
pub struct HaorSkyglowBaffleEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaorSkyglowBaffleEngine {
    /// Initializes a new skyglow baffle engine with genesis root `HAOR-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAOR-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, baffle bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaorSkyglowBaffleNode],
    ) -> Result<HaorValidatedBatch, HaorError> {
        if !is_valid_haor_profile(profile_id) {
            return Err(HaorError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaorError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaorError::EmptyBaffleNodeSet);
        }

        let mut sum_rej: u64 = 0;
        let mut sum_con: u64 = 0;
        let mut sum_not: u64 = 0;
        let mut sum_snr: u64 = 0;
        let mut sum_sky: u64 = 0;
        let mut sum_ap: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haor_min_bound(
                index,
                "stray_photon_rejection_db_x100",
                node.stray_photon_rejection_db_x100,
                MIN_HAOR_STRAY_PHOTON_REJECTION_DB_X100,
                7_800,
            )?;
            check_haor_min_bound(
                index,
                "field_stop_contrast_ppm",
                node.field_stop_contrast_ppm,
                MIN_HAOR_FIELD_STOP_CONTRAST_PPM,
                1_000_000,
            )?;
            check_haor_min_bound(
                index,
                "chromatic_notch_isolation_ppm",
                node.chromatic_notch_isolation_ppm,
                MIN_HAOR_CHROMATIC_NOTCH_ISOLATION_PPM,
                1_000_000,
            )?;
            check_haor_min_bound(
                index,
                "quantum_snr_margin_ppm",
                node.quantum_snr_margin_ppm,
                MIN_HAOR_QUANTUM_SNR_MARGIN_PPM,
                1_000_000,
            )?;
            if !(1_550..=2_250).contains(&node.sky_background_mag_arcsec2_x100) {
                return Err(HaorError::BaffleOutOfBounds {
                    index,
                    field: "sky_background_mag_arcsec2_x100",
                    value: node.sky_background_mag_arcsec2_x100,
                });
            }
            if !(12..=320).contains(&node.field_stop_aperture_urad) {
                return Err(HaorError::BaffleOutOfBounds {
                    index,
                    field: "field_stop_aperture_urad",
                    value: node.field_stop_aperture_urad,
                });
            }

            sum_rej += u64::from(node.stray_photon_rejection_db_x100);
            sum_con += u64::from(node.field_stop_contrast_ppm);
            sum_not += u64::from(node.chromatic_notch_isolation_ppm);
            sum_snr += u64::from(node.quantum_snr_margin_ppm);
            sum_sky += u64::from(node.sky_background_mag_arcsec2_x100);
            sum_ap += u64::from(node.field_stop_aperture_urad);
        }

        let count = nodes.len() as u64;
        Ok(HaorValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_stray_photon_rejection_db_x100: (sum_rej / count) as u32,
            mean_field_stop_contrast_ppm: (sum_con / count) as u32,
            mean_chromatic_notch_isolation_ppm: (sum_not / count) as u32,
            mean_quantum_snr_margin_ppm: (sum_snr / count) as u32,
            mean_sky_background_mag_arcsec2_x100: (sum_sky / count) as u32,
            mean_field_stop_aperture_urad: (sum_ap / count) as u32,
            baffle_merkle_root: derive_merkle_root_haor(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HaorDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaorValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaorDescriptor, HaorError> {
        if execution_latency_ns > MAX_HAOR_LATENCY_NS {
            return Err(HaorError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOR_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haor(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_stray_photon_rejection_db_x100,
                batch.mean_field_stop_contrast_ppm,
                batch.mean_chromatic_notch_isolation_ppm,
                batch.mean_quantum_snr_margin_ppm,
                batch.mean_sky_background_mag_arcsec2_x100,
                batch.mean_field_stop_aperture_urad,
            ],
            execution_latency_ns,
            &batch.baffle_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haor(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.baffle_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaorDescriptor {
            magic: HAOR_MAGIC,
            version: HAOR_WIRE_VERSION,
            flags: HAOR_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_stray_photon_rejection_db_x100: batch.mean_stray_photon_rejection_db_x100,
            mean_field_stop_contrast_ppm: batch.mean_field_stop_contrast_ppm,
            mean_chromatic_notch_isolation_ppm: batch.mean_chromatic_notch_isolation_ppm,
            mean_quantum_snr_margin_ppm: batch.mean_quantum_snr_margin_ppm,
            mean_sky_background_mag_arcsec2_x100: batch.mean_sky_background_mag_arcsec2_x100,
            mean_field_stop_aperture_urad: batch.mean_field_stop_aperture_urad,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            baffle_merkle_root: batch.baffle_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haor_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HaorDescriptor,
        nodes: &[HaorSkyglowBaffleNode],
    ) -> Result<[u8; HAOR_DESCRIPTOR_BYTES], HaorError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HaorError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HaorDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HaorSkyglowBaffleNode],
        execution_latency_ns: u64,
    ) -> Result<(HaorDescriptor, [u8; HAOR_DESCRIPTOR_BYTES]), HaorError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a skyglow baffle optical node for tests and CLI sweeps.
#[must_use]
pub fn make_test_haor_node(index: u32, epoch: u32) -> HaorSkyglowBaffleNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HAORNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HaorSkyglowBaffleNode {
        terminal_node_id: index + 1,
        stray_photon_rejection_db_x100: 4_250 + (index * 49 + epoch * 23) % 1_850,
        field_stop_contrast_ppm: 997_610 + (index * 19 + epoch * 7) % 2_190,
        chromatic_notch_isolation_ppm: 998_280 + (index * 17 + epoch * 5) % 1_520,
        quantum_snr_margin_ppm: 996_760 + (index * 23 + epoch * 11) % 2_940,
        sky_background_mag_arcsec2_x100: 1_720 + (index * 29 + epoch * 13) % 450,
        field_stop_aperture_urad: 24 + (index * 17 + epoch * 9) % 160,
        baffle_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaorSkyglowBaffleEngine {
        HaorSkyglowBaffleEngine::new(
            blake3_hash(b"HAOR-UNIT-MAC-KEY"),
            blake3_hash(b"HAOR-UNIT-TX-HGEI"),
            blake3_hash(b"HAOR-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haor_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HaorDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_CITY_DOME_SODIUM_NOTCH,
            PROFILE_CORONAL_VANE_BLACKENING,
            PROFILE_ADAPTIVE_FIELD_STOP_IRIS,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaorSkyglowBaffleNode> = (0..(3 + step as u32))
                .map(|idx| make_test_haor_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HAOR_LATENCY_NS
            } else {
                200_000 + (step as u64) * 30_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 392 HAOR latch must succeed");
            assert_eq!(desc.magic, HAOR_MAGIC);
            assert_eq!(desc.version, HAOR_WIRE_VERSION);
            assert_eq!(desc.flags, HAOR_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HaorDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn haor_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xBBBB, 1, &[make_test_haor_node(0, 1)]),
            Err(HaorError::UnknownProfile(0xBBBB))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CITY_DOME_SODIUM_NOTCH, 1, &[]),
            Err(HaorError::EmptyBaffleNodeSet)
        ));

        let mut low_rej = vec![make_test_haor_node(0, 1), make_test_haor_node(1, 1)];
        low_rej[1].stray_photon_rejection_db_x100 = MIN_HAOR_STRAY_PHOTON_REJECTION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_CORONAL_VANE_BLACKENING, 1, &low_rej, 160_000),
            Err(HaorError::ThresholdBelowMinimum {
                index: 1,
                field: "stray_photon_rejection_db_x100",
                ..
            })
        ));

        let mut low_con = vec![make_test_haor_node(0, 1)];
        low_con[0].field_stop_contrast_ppm = MIN_HAOR_FIELD_STOP_CONTRAST_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_ADAPTIVE_FIELD_STOP_IRIS, 1, &low_con, 160_000),
            Err(HaorError::ThresholdBelowMinimum {
                field: "field_stop_contrast_ppm",
                ..
            })
        ));

        let mut high_ap = vec![make_test_haor_node(0, 1)];
        high_ap[0].field_stop_aperture_urad = 321;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_ADAPTIVE_FIELD_STOP_IRIS, 1, &high_ap, 160_000),
            Err(HaorError::BaffleOutOfBounds {
                field: "field_stop_aperture_urad",
                ..
            })
        ));

        let good = vec![make_test_haor_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_CITY_DOME_SODIUM_NOTCH,
                1,
                &good,
                MAX_HAOR_LATENCY_NS + 1
            ),
            Err(HaorError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HaorDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HaorError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn haor_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_haor_node(0, 3)];
        assert_eq!(
            derive_merkle_root_haor(&single),
            derive_merkle_root_haor(&single)
        );
        let five: Vec<HaorSkyglowBaffleNode> =
            (0..5).map(|idx| make_test_haor_node(idx, 3)).collect();
        let eight: Vec<HaorSkyglowBaffleNode> =
            (0..8).map(|idx| make_test_haor_node(idx, 3)).collect();
        let r5 = derive_merkle_root_haor(&five);
        let r8 = derive_merkle_root_haor(&eight);
        assert_ne!(r5, derive_merkle_root_haor(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_haor(&reversed), r5);
        assert_eq!(
            derive_merkle_root_haor(&[]),
            blake3_hash(b"HAOR-EMPTY-MERKLE")
        );
    }

    #[test]
    fn haor_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_haor_node(0, 1);
        n.stray_photon_rejection_db_x100 = 7_801;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CITY_DOME_SODIUM_NOTCH, 1, &[n]),
            Err(HaorError::BaffleOutOfBounds {
                field: "stray_photon_rejection_db_x100",
                ..
            })
        ));

        let mut n = make_test_haor_node(0, 1);
        n.field_stop_contrast_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CITY_DOME_SODIUM_NOTCH, 1, &[n]),
            Err(HaorError::BaffleOutOfBounds {
                field: "field_stop_contrast_ppm",
                ..
            })
        ));

        let mut n = make_test_haor_node(0, 1);
        n.chromatic_notch_isolation_ppm = MIN_HAOR_CHROMATIC_NOTCH_ISOLATION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_CITY_DOME_SODIUM_NOTCH,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaorError::ThresholdBelowMinimum {
                field: "chromatic_notch_isolation_ppm",
                ..
            })
        ));
        n.chromatic_notch_isolation_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CITY_DOME_SODIUM_NOTCH, 1, &[n]),
            Err(HaorError::BaffleOutOfBounds {
                field: "chromatic_notch_isolation_ppm",
                ..
            })
        ));

        let mut n = make_test_haor_node(0, 1);
        n.quantum_snr_margin_ppm = MIN_HAOR_QUANTUM_SNR_MARGIN_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_CITY_DOME_SODIUM_NOTCH,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaorError::ThresholdBelowMinimum {
                field: "quantum_snr_margin_ppm",
                ..
            })
        ));
        n.quantum_snr_margin_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CITY_DOME_SODIUM_NOTCH, 1, &[n]),
            Err(HaorError::BaffleOutOfBounds {
                field: "quantum_snr_margin_ppm",
                ..
            })
        ));

        let mut n = make_test_haor_node(0, 1);
        n.sky_background_mag_arcsec2_x100 = 1_549;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_CITY_DOME_SODIUM_NOTCH,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaorError::BaffleOutOfBounds {
                field: "sky_background_mag_arcsec2_x100",
                ..
            })
        ));
        n.sky_background_mag_arcsec2_x100 = 2_251;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CITY_DOME_SODIUM_NOTCH, 1, &[n]),
            Err(HaorError::BaffleOutOfBounds {
                field: "sky_background_mag_arcsec2_x100",
                ..
            })
        ));

        let mut n = make_test_haor_node(0, 1);
        n.field_stop_aperture_urad = 11;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CITY_DOME_SODIUM_NOTCH, 1, &[n]),
            Err(HaorError::BaffleOutOfBounds {
                field: "field_stop_aperture_urad",
                ..
            })
        ));

        let nodes = vec![make_test_haor_node(0, 1), make_test_haor_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_CORONAL_VANE_BLACKENING, 1, &nodes, 230_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HAOR");
        assert_eq!(wire[4], HAOR_WIRE_VERSION);
        assert_eq!(wire[5], HAOR_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_CORONAL_VANE_BLACKENING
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
            230_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.baffle_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HaorDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn haor_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HaorSkyglowBaffleNode {
            terminal_node_id: 1,
            stray_photon_rejection_db_x100: MIN_HAOR_STRAY_PHOTON_REJECTION_DB_X100,
            field_stop_contrast_ppm: MIN_HAOR_FIELD_STOP_CONTRAST_PPM,
            chromatic_notch_isolation_ppm: MIN_HAOR_CHROMATIC_NOTCH_ISOLATION_PPM,
            quantum_snr_margin_ppm: MIN_HAOR_QUANTUM_SNR_MARGIN_PPM,
            sky_background_mag_arcsec2_x100: 1_550,
            field_stop_aperture_urad: 12,
            baffle_telemetry_digest: blake3_hash(b"MIN-BAFFLE"),
        };
        let max_node = HaorSkyglowBaffleNode {
            terminal_node_id: 2,
            stray_photon_rejection_db_x100: 7_800,
            field_stop_contrast_ppm: 1_000_000,
            chromatic_notch_isolation_ppm: 1_000_000,
            quantum_snr_margin_ppm: 1_000_000,
            sky_background_mag_arcsec2_x100: 2_250,
            field_stop_aperture_urad: 320,
            baffle_telemetry_digest: blake3_hash(b"MAX-BAFFLE"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_ADAPTIVE_FIELD_STOP_IRIS,
                1,
                &[min_node, max_node],
                MAX_HAOR_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_stray_photon_rejection_db_x100, 5_525);
        assert_eq!(desc.mean_field_stop_contrast_ppm, 997_500);
        assert_eq!(desc.mean_chromatic_notch_isolation_ppm, 998_000);
        assert_eq!(desc.mean_quantum_snr_margin_ppm, 997_000);
        assert_eq!(desc.mean_sky_background_mag_arcsec2_x100, 1_900);
        assert_eq!(desc.mean_field_stop_aperture_urad, 166);
    }
}
