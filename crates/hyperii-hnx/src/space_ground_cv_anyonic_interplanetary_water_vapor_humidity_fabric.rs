#![forbid(unsafe_code)]

//! Stage 378 (`HAOK`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Tropospheric Water-Vapor Continuum
//! Absorption & Dual-Band Humidity-Profile Optical Link Fabric (`ADR-609`, `CONF-360`,
//! Chapter 362).
//!
//! Enforces water-vapor absorption compensation, continuum transmission locking, slant-path
//! humidity link margins, hygrometer-FEC coherence, precipitable water vapor and radiometer
//! sampling rate bounds, and `< 10.00 ms` SLO gates over canonical 240-byte wire frames
//! authenticated with keyed BLAKE3 MACs under
//! `HYPERII-V3-HAOK-WATER-VAPOR-HUMIDITY-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 378 (`HAOK`).
pub const HAOK_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x4B];
/// Wire protocol version for Stage 378 descriptors.
pub const HAOK_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaokDescriptor`].
pub const HAOK_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 378 descriptors.
pub const HAOK_FLAG_WV_CONTINUUM_LOCKED: u8 = 0x01;
pub const HAOK_FLAG_HYGROMETER_SYNCED: u8 = 0x02;
pub const HAOK_FLAG_SLANT_PWV_COMPENSATED: u8 = 0x04;
pub const HAOK_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAOK_DEFAULT_FLAGS: u8 = HAOK_FLAG_WV_CONTINUUM_LOCKED
    | HAOK_FLAG_HYGROMETER_SYNCED
    | HAOK_FLAG_SLANT_PWV_COMPENSATED
    | HAOK_FLAG_PQ_AUTHENTICATED;

/// Supported tropospheric water-vapor continuum & humidity-profile link profiles.
pub const PROFILE_DUAL_BAND_1550_PWV_BRIDGE: u16 = 0x0201;
pub const PROFILE_SLANT_RADIOMETER_FEC_ADAPT: u16 = 0x0202;
pub const PROFILE_DRY_SITE_TROPO_ABSORB_NULL: u16 = 0x0203;

/// Maximum permitted water-vapor humidity fabric execution latency (10.00 ms).
pub const MAX_HAOK_LATENCY_NS: u64 = 10_000_000;
/// Minimum required water-vapor continuum compensation fidelity (0.995000 = 995,000 ppm).
pub const MIN_HAOK_WV_COMP_FIDELITY_PPM: u32 = 995_000;
/// Minimum required continuum transmission lock efficiency (0.996000 = 996,000 ppm).
pub const MIN_HAOK_CONTINUUM_LOCK_PPM: u32 = 996_000;
/// Minimum required slant-path humidity link margin (29.00 dB = 2,900 x100).
pub const MIN_HAOK_HUMIDITY_MARGIN_DB_X100: u32 = 2_900;
/// Minimum required radiometer-FEC rate coherence (0.994000 = 994,000 ppm).
pub const MIN_HAOK_HYGROMETER_COHERENCE_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 378 keyed MACs.
pub const HAOK_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAOK-WATER-VAPOR-HUMIDITY-V1";

/// Error variants surfaced by Stage 378 tropospheric water-vapor link engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaokError {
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
    EmptyHumidityNodeSet,
    HumidityOutOfBounds {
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

impl fmt::Display for HaokError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAOK descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAOK magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAOK wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAOK flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HAOK profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HAOK non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyHumidityNodeSet => {
                write!(f, "HAOK water-vapor humidity node slice must not be empty")
            }
            Self::HumidityOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HAOK humidity node {index} field `{field}` out of bounds: {value}"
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
                    "HAOK humidity node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAOK latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAOK humidity Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAOK telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAOK latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAOK keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HaokError {}

/// Single tropospheric water-vapor continuum & humidity relay telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaokWaterVaporNode {
    pub terminal_node_id: u32,
    pub water_vapor_comp_fidelity_ppm: u32,
    pub continuum_transmission_lock_ppm: u32,
    pub slant_path_humidity_margin_db_x100: u32,
    pub hygrometer_fec_coherence_ppm: u32,
    pub precipitable_water_vapor_um: u32,
    pub radiometer_sample_rate_hz: u32,
    pub humidity_telemetry_digest: [u8; 32],
}

impl HaokWaterVaporNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAOKLEAF");
        buf[8..12].copy_from_slice(&self.terminal_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.water_vapor_comp_fidelity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.continuum_transmission_lock_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.slant_path_humidity_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.hygrometer_fec_coherence_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.precipitable_water_vapor_um.to_le_bytes());
        buf[32..36].copy_from_slice(&self.radiometer_sample_rate_hz.to_le_bytes());
        buf[36..68].copy_from_slice(&self.humidity_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 378 (`HAOK`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaokDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_water_vapor_comp_fidelity_ppm: u32,
    pub mean_continuum_transmission_lock_ppm: u32,
    pub mean_slant_path_humidity_margin_db_x100: u32,
    pub mean_hygrometer_fec_coherence_ppm: u32,
    pub mean_precipitable_water_vapor_um: u32,
    pub mean_radiometer_sample_rate_hz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub humidity_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaokDescriptor>() == HAOK_DESCRIPTOR_BYTES);

/// Validated water-vapor continuum mesh batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaokValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_water_vapor_comp_fidelity_ppm: u32,
    pub mean_continuum_transmission_lock_ppm: u32,
    pub mean_slant_path_humidity_margin_db_x100: u32,
    pub mean_hygrometer_fec_coherence_ppm: u32,
    pub mean_precipitable_water_vapor_um: u32,
    pub mean_radiometer_sample_rate_hz: u32,
    pub humidity_merkle_root: [u8; 32],
}

/// Validates whether a Stage 378 water-vapor continuum profile identifier is supported.
#[must_use]
pub const fn is_valid_haok_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_DUAL_BAND_1550_PWV_BRIDGE
            | PROFILE_SLANT_RADIOMETER_FEC_ADAPT
            | PROFILE_DRY_SITE_TROPO_ABSORB_NULL
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over humidity nodes.
#[must_use]
pub fn derive_merkle_root_haok(nodes: &[HaokWaterVaporNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAOK-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(HaokWaterVaporNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAOK");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over humidity means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haok(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    humidity_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAOK-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(humidity_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haok(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    humidity_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAOK-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(humidity_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAOK_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haok_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAOK_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haok_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaokError> {
    if value > max_allowed {
        return Err(HaokError::HumidityOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaokError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HaokDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAOK_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAOK_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_water_vapor_comp_fidelity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_continuum_transmission_lock_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_slant_path_humidity_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_hygrometer_fec_coherence_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_precipitable_water_vapor_um.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_radiometer_sample_rate_hz.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.humidity_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HaokError> {
        if bytes.len() != HAOK_DESCRIPTOR_BYTES {
            return Err(HaokError::InvalidLength {
                expected: HAOK_DESCRIPTOR_BYTES,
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
        let mean_water_vapor_comp_fidelity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_continuum_transmission_lock_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_slant_path_humidity_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_hygrometer_fec_coherence_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_precipitable_water_vapor_um =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_radiometer_sample_rate_hz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut humidity_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        humidity_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_water_vapor_comp_fidelity_ppm,
            mean_continuum_transmission_lock_ppm,
            mean_slant_path_humidity_margin_db_x100,
            mean_hygrometer_fec_coherence_ppm,
            mean_precipitable_water_vapor_um,
            mean_radiometer_sample_rate_hz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            humidity_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 378 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaokWaterVaporNode]>,
    ) -> Result<Self, HaokError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAOK_MAGIC {
            return Err(HaokError::InvalidMagic(desc.magic));
        }
        if desc.version != HAOK_WIRE_VERSION {
            return Err(HaokError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAOK_DEFAULT_FLAGS {
            return Err(HaokError::InvalidFlags(desc.flags));
        }
        if !is_valid_haok_profile(desc.profile_id) {
            return Err(HaokError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HaokError::EmptyHumidityNodeSet);
        }
        if desc.execution_latency_ns > MAX_HAOK_LATENCY_NS {
            return Err(HaokError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAOK_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HaokError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_haok(nodes);
            if desc.humidity_merkle_root != expected_merkle {
                return Err(HaokError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haok(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_water_vapor_comp_fidelity_ppm,
                desc.mean_continuum_transmission_lock_ppm,
                desc.mean_slant_path_humidity_margin_db_x100,
                desc.mean_hygrometer_fec_coherence_ppm,
                desc.mean_precipitable_water_vapor_um,
                desc.mean_radiometer_sample_rate_hz,
            ],
            desc.execution_latency_ns,
            &desc.humidity_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaokError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haok(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.humidity_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaokError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haok_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaokError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 378 Tropospheric Water-Vapor Continuum Mesh.
#[derive(Debug, Clone)]
pub struct HaokWaterVaporEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaokWaterVaporEngine {
    /// Initializes a new water-vapor continuum engine with genesis root `HAOK-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAOK-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, water-vapor bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaokWaterVaporNode],
    ) -> Result<HaokValidatedBatch, HaokError> {
        if !is_valid_haok_profile(profile_id) {
            return Err(HaokError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaokError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaokError::EmptyHumidityNodeSet);
        }

        let mut sum_wv: u64 = 0;
        let mut sum_cont: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_coh: u64 = 0;
        let mut sum_pwv: u64 = 0;
        let mut sum_rate: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haok_min_bound(
                index,
                "water_vapor_comp_fidelity_ppm",
                node.water_vapor_comp_fidelity_ppm,
                MIN_HAOK_WV_COMP_FIDELITY_PPM,
                1_000_000,
            )?;
            check_haok_min_bound(
                index,
                "continuum_transmission_lock_ppm",
                node.continuum_transmission_lock_ppm,
                MIN_HAOK_CONTINUUM_LOCK_PPM,
                1_000_000,
            )?;
            check_haok_min_bound(
                index,
                "slant_path_humidity_margin_db_x100",
                node.slant_path_humidity_margin_db_x100,
                MIN_HAOK_HUMIDITY_MARGIN_DB_X100,
                7_100,
            )?;
            check_haok_min_bound(
                index,
                "hygrometer_fec_coherence_ppm",
                node.hygrometer_fec_coherence_ppm,
                MIN_HAOK_HYGROMETER_COHERENCE_PPM,
                1_000_000,
            )?;
            if !(150..=45_000).contains(&node.precipitable_water_vapor_um) {
                return Err(HaokError::HumidityOutOfBounds {
                    index,
                    field: "precipitable_water_vapor_um",
                    value: node.precipitable_water_vapor_um,
                });
            }
            if !(5..=2_500).contains(&node.radiometer_sample_rate_hz) {
                return Err(HaokError::HumidityOutOfBounds {
                    index,
                    field: "radiometer_sample_rate_hz",
                    value: node.radiometer_sample_rate_hz,
                });
            }

            sum_wv += u64::from(node.water_vapor_comp_fidelity_ppm);
            sum_cont += u64::from(node.continuum_transmission_lock_ppm);
            sum_margin += u64::from(node.slant_path_humidity_margin_db_x100);
            sum_coh += u64::from(node.hygrometer_fec_coherence_ppm);
            sum_pwv += u64::from(node.precipitable_water_vapor_um);
            sum_rate += u64::from(node.radiometer_sample_rate_hz);
        }

        let count = nodes.len() as u64;
        Ok(HaokValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_water_vapor_comp_fidelity_ppm: (sum_wv / count) as u32,
            mean_continuum_transmission_lock_ppm: (sum_cont / count) as u32,
            mean_slant_path_humidity_margin_db_x100: (sum_margin / count) as u32,
            mean_hygrometer_fec_coherence_ppm: (sum_coh / count) as u32,
            mean_precipitable_water_vapor_um: (sum_pwv / count) as u32,
            mean_radiometer_sample_rate_hz: (sum_rate / count) as u32,
            humidity_merkle_root: derive_merkle_root_haok(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HaokDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaokValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaokDescriptor, HaokError> {
        if execution_latency_ns > MAX_HAOK_LATENCY_NS {
            return Err(HaokError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOK_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haok(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_water_vapor_comp_fidelity_ppm,
                batch.mean_continuum_transmission_lock_ppm,
                batch.mean_slant_path_humidity_margin_db_x100,
                batch.mean_hygrometer_fec_coherence_ppm,
                batch.mean_precipitable_water_vapor_um,
                batch.mean_radiometer_sample_rate_hz,
            ],
            execution_latency_ns,
            &batch.humidity_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haok(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.humidity_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaokDescriptor {
            magic: HAOK_MAGIC,
            version: HAOK_WIRE_VERSION,
            flags: HAOK_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_water_vapor_comp_fidelity_ppm: batch.mean_water_vapor_comp_fidelity_ppm,
            mean_continuum_transmission_lock_ppm: batch.mean_continuum_transmission_lock_ppm,
            mean_slant_path_humidity_margin_db_x100: batch.mean_slant_path_humidity_margin_db_x100,
            mean_hygrometer_fec_coherence_ppm: batch.mean_hygrometer_fec_coherence_ppm,
            mean_precipitable_water_vapor_um: batch.mean_precipitable_water_vapor_um,
            mean_radiometer_sample_rate_hz: batch.mean_radiometer_sample_rate_hz,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            humidity_merkle_root: batch.humidity_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haok_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HaokDescriptor,
        nodes: &[HaokWaterVaporNode],
    ) -> Result<[u8; HAOK_DESCRIPTOR_BYTES], HaokError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HaokError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HaokDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HaokWaterVaporNode],
        execution_latency_ns: u64,
    ) -> Result<(HaokDescriptor, [u8; HAOK_DESCRIPTOR_BYTES]), HaokError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a water-vapor humidity optical node for tests and CLI sweeps.
#[must_use]
pub fn make_test_haok_node(index: u32, epoch: u32) -> HaokWaterVaporNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HAOKNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HaokWaterVaporNode {
        terminal_node_id: index + 1,
        water_vapor_comp_fidelity_ppm: 997_780 + (index * 23 + epoch * 9) % 1_980,
        continuum_transmission_lock_ppm: 998_420 + (index * 19 + epoch * 7) % 1_410,
        slant_path_humidity_margin_db_x100: 3_880 + (index * 53 + epoch * 17) % 1_860,
        hygrometer_fec_coherence_ppm: 996_910 + (index * 21 + epoch * 11) % 2_790,
        precipitable_water_vapor_um: 820 + (index * 410 + epoch * 190) % 12_400,
        radiometer_sample_rate_hz: 45 + (index * 37 + epoch * 13) % 980,
        humidity_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaokWaterVaporEngine {
        HaokWaterVaporEngine::new(
            blake3_hash(b"HAOK-UNIT-MAC-KEY"),
            blake3_hash(b"HAOK-UNIT-TX-HGEI"),
            blake3_hash(b"HAOK-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haok_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HaokDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_DUAL_BAND_1550_PWV_BRIDGE,
            PROFILE_SLANT_RADIOMETER_FEC_ADAPT,
            PROFILE_DRY_SITE_TROPO_ABSORB_NULL,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaokWaterVaporNode> = (0..(3 + step as u32))
                .map(|idx| make_test_haok_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HAOK_LATENCY_NS
            } else {
                215_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 378 HAOK latch must succeed");
            assert_eq!(desc.magic, HAOK_MAGIC);
            assert_eq!(desc.version, HAOK_WIRE_VERSION);
            assert_eq!(desc.flags, HAOK_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HaokDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn haok_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_haok_node(0, 1)]),
            Err(HaokError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DUAL_BAND_1550_PWV_BRIDGE, 1, &[]),
            Err(HaokError::EmptyHumidityNodeSet)
        ));

        let mut low_wv = vec![make_test_haok_node(0, 1), make_test_haok_node(1, 1)];
        low_wv[1].water_vapor_comp_fidelity_ppm = MIN_HAOK_WV_COMP_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_SLANT_RADIOMETER_FEC_ADAPT, 1, &low_wv, 150_000),
            Err(HaokError::ThresholdBelowMinimum {
                index: 1,
                field: "water_vapor_comp_fidelity_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_haok_node(0, 1)];
        low_margin[0].slant_path_humidity_margin_db_x100 = MIN_HAOK_HUMIDITY_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_DRY_SITE_TROPO_ABSORB_NULL, 1, &low_margin, 150_000),
            Err(HaokError::ThresholdBelowMinimum {
                field: "slant_path_humidity_margin_db_x100",
                ..
            })
        ));

        let mut high_pwv = vec![make_test_haok_node(0, 1)];
        high_pwv[0].precipitable_water_vapor_um = 45_001;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_DRY_SITE_TROPO_ABSORB_NULL, 1, &high_pwv, 150_000),
            Err(HaokError::HumidityOutOfBounds {
                field: "precipitable_water_vapor_um",
                ..
            })
        ));

        let good = vec![make_test_haok_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_DUAL_BAND_1550_PWV_BRIDGE,
                1,
                &good,
                MAX_HAOK_LATENCY_NS + 1
            ),
            Err(HaokError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HaokDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HaokError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn haok_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_haok_node(0, 3)];
        assert_eq!(
            derive_merkle_root_haok(&single),
            derive_merkle_root_haok(&single)
        );
        let five: Vec<HaokWaterVaporNode> = (0..5).map(|idx| make_test_haok_node(idx, 3)).collect();
        let eight: Vec<HaokWaterVaporNode> =
            (0..8).map(|idx| make_test_haok_node(idx, 3)).collect();
        let r5 = derive_merkle_root_haok(&five);
        let r8 = derive_merkle_root_haok(&eight);
        assert_ne!(r5, derive_merkle_root_haok(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_haok(&reversed), r5);
        assert_eq!(
            derive_merkle_root_haok(&[]),
            blake3_hash(b"HAOK-EMPTY-MERKLE")
        );
    }

    #[test]
    fn haok_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_haok_node(0, 1);
        n.water_vapor_comp_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DUAL_BAND_1550_PWV_BRIDGE, 1, &[n]),
            Err(HaokError::HumidityOutOfBounds {
                field: "water_vapor_comp_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_haok_node(0, 1);
        n.continuum_transmission_lock_ppm = MIN_HAOK_CONTINUUM_LOCK_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_DUAL_BAND_1550_PWV_BRIDGE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaokError::ThresholdBelowMinimum {
                field: "continuum_transmission_lock_ppm",
                ..
            })
        ));
        n.continuum_transmission_lock_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DUAL_BAND_1550_PWV_BRIDGE, 1, &[n]),
            Err(HaokError::HumidityOutOfBounds {
                field: "continuum_transmission_lock_ppm",
                ..
            })
        ));

        let mut n = make_test_haok_node(0, 1);
        n.slant_path_humidity_margin_db_x100 = 7_101;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DUAL_BAND_1550_PWV_BRIDGE, 1, &[n]),
            Err(HaokError::HumidityOutOfBounds {
                field: "slant_path_humidity_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_haok_node(0, 1);
        n.hygrometer_fec_coherence_ppm = MIN_HAOK_HYGROMETER_COHERENCE_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_DUAL_BAND_1550_PWV_BRIDGE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaokError::ThresholdBelowMinimum {
                field: "hygrometer_fec_coherence_ppm",
                ..
            })
        ));
        n.hygrometer_fec_coherence_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DUAL_BAND_1550_PWV_BRIDGE, 1, &[n]),
            Err(HaokError::HumidityOutOfBounds {
                field: "hygrometer_fec_coherence_ppm",
                ..
            })
        ));

        let mut n = make_test_haok_node(0, 1);
        n.precipitable_water_vapor_um = 149;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DUAL_BAND_1550_PWV_BRIDGE, 1, &[n]),
            Err(HaokError::HumidityOutOfBounds {
                field: "precipitable_water_vapor_um",
                ..
            })
        ));

        let mut n = make_test_haok_node(0, 1);
        n.radiometer_sample_rate_hz = 4;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_DUAL_BAND_1550_PWV_BRIDGE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaokError::HumidityOutOfBounds {
                field: "radiometer_sample_rate_hz",
                ..
            })
        ));
        n.radiometer_sample_rate_hz = 2_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DUAL_BAND_1550_PWV_BRIDGE, 1, &[n]),
            Err(HaokError::HumidityOutOfBounds {
                field: "radiometer_sample_rate_hz",
                ..
            })
        ));

        let nodes = vec![make_test_haok_node(0, 1), make_test_haok_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_SLANT_RADIOMETER_FEC_ADAPT, 1, &nodes, 225_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HAOK");
        assert_eq!(wire[4], HAOK_WIRE_VERSION);
        assert_eq!(wire[5], HAOK_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_SLANT_RADIOMETER_FEC_ADAPT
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
            225_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.humidity_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HaokDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn haok_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HaokWaterVaporNode {
            terminal_node_id: 1,
            water_vapor_comp_fidelity_ppm: MIN_HAOK_WV_COMP_FIDELITY_PPM,
            continuum_transmission_lock_ppm: MIN_HAOK_CONTINUUM_LOCK_PPM,
            slant_path_humidity_margin_db_x100: MIN_HAOK_HUMIDITY_MARGIN_DB_X100,
            hygrometer_fec_coherence_ppm: MIN_HAOK_HYGROMETER_COHERENCE_PPM,
            precipitable_water_vapor_um: 150,
            radiometer_sample_rate_hz: 5,
            humidity_telemetry_digest: blake3_hash(b"MIN-HUMIDITY"),
        };
        let max_node = HaokWaterVaporNode {
            terminal_node_id: 2,
            water_vapor_comp_fidelity_ppm: 1_000_000,
            continuum_transmission_lock_ppm: 1_000_000,
            slant_path_humidity_margin_db_x100: 7_100,
            hygrometer_fec_coherence_ppm: 1_000_000,
            precipitable_water_vapor_um: 45_000,
            radiometer_sample_rate_hz: 2_500,
            humidity_telemetry_digest: blake3_hash(b"MAX-HUMIDITY"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_DRY_SITE_TROPO_ABSORB_NULL,
                1,
                &[min_node, max_node],
                MAX_HAOK_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_water_vapor_comp_fidelity_ppm, 997_500);
        assert_eq!(desc.mean_continuum_transmission_lock_ppm, 998_000);
        assert_eq!(desc.mean_slant_path_humidity_margin_db_x100, 5_000);
        assert_eq!(desc.mean_hygrometer_fec_coherence_ppm, 997_000);
        assert_eq!(desc.mean_precipitable_water_vapor_um, 22_575);
        assert_eq!(desc.mean_radiometer_sample_rate_hz, 1_252);
        assert_eq!(desc.execution_latency_ns, MAX_HAOK_LATENCY_NS);
    }
}
