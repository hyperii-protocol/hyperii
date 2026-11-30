#![forbid(unsafe_code)]

//! Stage 386 (`HAOO`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Volcanic Ash & Stratospheric
//! Sulfate-Aerosol Plume Optical Attenuation Compensation Mesh Fabric (`ADR-617`,
//! `CONF-368`, Chapter 370).
//!
//! Enforces volcanic plume attenuation recovery, site-diversity reroute fidelity,
//! aerosol optical link margins, polarimetric depolarization cleanup, aerosol optical
//! depth and plume altitude bounds, and `< 10.00 ms` SLO gates over canonical
//! 240-byte wire frames authenticated with keyed BLAKE3 MACs under
//! `HYPERII-V3-HAOO-VOLCANIC-PLUME-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 386 (`HAOO`).
pub const HAOO_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x4F];
/// Wire protocol version for Stage 386 descriptors.
pub const HAOO_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaooDescriptor`].
pub const HAOO_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 386 descriptors.
pub const HAOO_FLAG_PLUME_VECTOR_ROUTED: u8 = 0x01;
pub const HAOO_FLAG_LWIR_AEROSOL_BYPASS: u8 = 0x02;
pub const HAOO_FLAG_POLARIMETRIC_CLEANED: u8 = 0x04;
pub const HAOO_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAOO_DEFAULT_FLAGS: u8 = HAOO_FLAG_PLUME_VECTOR_ROUTED
    | HAOO_FLAG_LWIR_AEROSOL_BYPASS
    | HAOO_FLAG_POLARIMETRIC_CLEANED
    | HAOO_FLAG_PQ_AUTHENTICATED;

/// Supported volcanic ash & stratospheric sulfate-aerosol plume compensation profiles.
pub const PROFILE_STRATO_SULFATE_LWIR_BYPASS: u16 = 0x0201;
pub const PROFILE_TEPHRA_PLUME_DIVERSITY_REROUTE: u16 = 0x0202;
pub const PROFILE_AEROSOL_MIE_PHASE_CLEANUP: u16 = 0x0203;

/// Maximum permitted volcanic plume fabric execution latency (10.00 ms).
pub const MAX_HAOO_LATENCY_NS: u64 = 10_000_000;
/// Minimum required volcanic plume attenuation recovery (0.995000 = 995,000 ppm).
pub const MIN_HAOO_PLUME_ATTENUATION_RECOVERY_PPM: u32 = 995_000;
/// Minimum required aerosol site-reroute fidelity (0.996000 = 996,000 ppm).
pub const MIN_HAOO_SITE_REROUTE_FIDELITY_PPM: u32 = 996_000;
/// Minimum required aerosol link margin (31.00 dB = 3,100 x100).
pub const MIN_HAOO_AEROSOL_LINK_MARGIN_DB_X100: u32 = 3_100;
/// Minimum required polarimetric depolarization cleanup (0.994000 = 994,000 ppm).
pub const MIN_HAOO_DEPOLARIZATION_CLEANUP_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 386 keyed MACs.
pub const HAOO_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAOO-VOLCANIC-PLUME-V1";

/// Error variants surfaced by Stage 386 volcanic plume optical compensation engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaooError {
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
    EmptyPlumeNodeSet,
    PlumeOutOfBounds {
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

impl fmt::Display for HaooError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAOO descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAOO magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAOO wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAOO flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HAOO profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HAOO non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyPlumeNodeSet => {
                write!(f, "HAOO volcanic plume node slice must not be empty")
            }
            Self::PlumeOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HAOO plume node {index} field `{field}` out of bounds: {value}"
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
                    "HAOO plume node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAOO latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAOO volcanic plume Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAOO telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAOO latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAOO keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HaooError {}

/// Single volcanic ash & stratospheric sulfate-aerosol optical relay telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaooVolcanicPlumeNode {
    pub terminal_node_id: u32,
    pub plume_attenuation_recovery_ppm: u32,
    pub site_reroute_fidelity_ppm: u32,
    pub aerosol_link_margin_db_x100: u32,
    pub depolarization_cleanup_ppm: u32,
    pub aerosol_optical_depth_x1000: u32,
    pub plume_altitude_dam: u32,
    pub plume_telemetry_digest: [u8; 32],
}

impl HaooVolcanicPlumeNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAOOLEAF");
        buf[8..12].copy_from_slice(&self.terminal_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.plume_attenuation_recovery_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.site_reroute_fidelity_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.aerosol_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.depolarization_cleanup_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.aerosol_optical_depth_x1000.to_le_bytes());
        buf[32..36].copy_from_slice(&self.plume_altitude_dam.to_le_bytes());
        buf[36..68].copy_from_slice(&self.plume_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 386 (`HAOO`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaooDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_plume_attenuation_recovery_ppm: u32,
    pub mean_site_reroute_fidelity_ppm: u32,
    pub mean_aerosol_link_margin_db_x100: u32,
    pub mean_depolarization_cleanup_ppm: u32,
    pub mean_aerosol_optical_depth_x1000: u32,
    pub mean_plume_altitude_dam: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub plume_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaooDescriptor>() == HAOO_DESCRIPTOR_BYTES);

/// Validated volcanic plume optical compensation batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaooValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_plume_attenuation_recovery_ppm: u32,
    pub mean_site_reroute_fidelity_ppm: u32,
    pub mean_aerosol_link_margin_db_x100: u32,
    pub mean_depolarization_cleanup_ppm: u32,
    pub mean_aerosol_optical_depth_x1000: u32,
    pub mean_plume_altitude_dam: u32,
    pub plume_merkle_root: [u8; 32],
}

/// Validates whether a Stage 386 volcanic plume compensation profile identifier is supported.
#[must_use]
pub const fn is_valid_haoo_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_STRATO_SULFATE_LWIR_BYPASS
            | PROFILE_TEPHRA_PLUME_DIVERSITY_REROUTE
            | PROFILE_AEROSOL_MIE_PHASE_CLEANUP
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over volcanic plume nodes.
#[must_use]
pub fn derive_merkle_root_haoo(nodes: &[HaooVolcanicPlumeNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAOO-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(HaooVolcanicPlumeNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAOO");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over volcanic plume means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haoo(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    plume_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAOO-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(plume_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haoo(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    plume_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAOO-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(plume_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAOO_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haoo_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAOO_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haoo_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaooError> {
    if value > max_allowed {
        return Err(HaooError::PlumeOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaooError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HaooDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAOO_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAOO_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_plume_attenuation_recovery_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_site_reroute_fidelity_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_aerosol_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_depolarization_cleanup_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_aerosol_optical_depth_x1000.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_plume_altitude_dam.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.plume_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HaooError> {
        if bytes.len() != HAOO_DESCRIPTOR_BYTES {
            return Err(HaooError::InvalidLength {
                expected: HAOO_DESCRIPTOR_BYTES,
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
        let mean_plume_attenuation_recovery_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_site_reroute_fidelity_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_aerosol_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_depolarization_cleanup_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_aerosol_optical_depth_x1000 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_plume_altitude_dam =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut plume_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        plume_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_plume_attenuation_recovery_ppm,
            mean_site_reroute_fidelity_ppm,
            mean_aerosol_link_margin_db_x100,
            mean_depolarization_cleanup_ppm,
            mean_aerosol_optical_depth_x1000,
            mean_plume_altitude_dam,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            plume_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 386 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaooVolcanicPlumeNode]>,
    ) -> Result<Self, HaooError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAOO_MAGIC {
            return Err(HaooError::InvalidMagic(desc.magic));
        }
        if desc.version != HAOO_WIRE_VERSION {
            return Err(HaooError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAOO_DEFAULT_FLAGS {
            return Err(HaooError::InvalidFlags(desc.flags));
        }
        if !is_valid_haoo_profile(desc.profile_id) {
            return Err(HaooError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HaooError::EmptyPlumeNodeSet);
        }
        if desc.execution_latency_ns > MAX_HAOO_LATENCY_NS {
            return Err(HaooError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAOO_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HaooError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_haoo(nodes);
            if desc.plume_merkle_root != expected_merkle {
                return Err(HaooError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haoo(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_plume_attenuation_recovery_ppm,
                desc.mean_site_reroute_fidelity_ppm,
                desc.mean_aerosol_link_margin_db_x100,
                desc.mean_depolarization_cleanup_ppm,
                desc.mean_aerosol_optical_depth_x1000,
                desc.mean_plume_altitude_dam,
            ],
            desc.execution_latency_ns,
            &desc.plume_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaooError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haoo(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.plume_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaooError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haoo_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaooError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 386 Volcanic Plume Optical Compensation Fabric.
#[derive(Debug, Clone)]
pub struct HaooVolcanicPlumeEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaooVolcanicPlumeEngine {
    /// Initializes a new volcanic plume compensation engine with genesis root `HAOO-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAOO-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, plume bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaooVolcanicPlumeNode],
    ) -> Result<HaooValidatedBatch, HaooError> {
        if !is_valid_haoo_profile(profile_id) {
            return Err(HaooError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaooError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaooError::EmptyPlumeNodeSet);
        }

        let mut sum_rec: u64 = 0;
        let mut sum_rte: u64 = 0;
        let mut sum_mrg: u64 = 0;
        let mut sum_dep: u64 = 0;
        let mut sum_aod: u64 = 0;
        let mut sum_alt: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haoo_min_bound(
                index,
                "plume_attenuation_recovery_ppm",
                node.plume_attenuation_recovery_ppm,
                MIN_HAOO_PLUME_ATTENUATION_RECOVERY_PPM,
                1_000_000,
            )?;
            check_haoo_min_bound(
                index,
                "site_reroute_fidelity_ppm",
                node.site_reroute_fidelity_ppm,
                MIN_HAOO_SITE_REROUTE_FIDELITY_PPM,
                1_000_000,
            )?;
            check_haoo_min_bound(
                index,
                "aerosol_link_margin_db_x100",
                node.aerosol_link_margin_db_x100,
                MIN_HAOO_AEROSOL_LINK_MARGIN_DB_X100,
                7_500,
            )?;
            check_haoo_min_bound(
                index,
                "depolarization_cleanup_ppm",
                node.depolarization_cleanup_ppm,
                MIN_HAOO_DEPOLARIZATION_CLEANUP_PPM,
                1_000_000,
            )?;
            if !(15..=2_400).contains(&node.aerosol_optical_depth_x1000) {
                return Err(HaooError::PlumeOutOfBounds {
                    index,
                    field: "aerosol_optical_depth_x1000",
                    value: node.aerosol_optical_depth_x1000,
                });
            }
            if !(350..=4_200).contains(&node.plume_altitude_dam) {
                return Err(HaooError::PlumeOutOfBounds {
                    index,
                    field: "plume_altitude_dam",
                    value: node.plume_altitude_dam,
                });
            }

            sum_rec += u64::from(node.plume_attenuation_recovery_ppm);
            sum_rte += u64::from(node.site_reroute_fidelity_ppm);
            sum_mrg += u64::from(node.aerosol_link_margin_db_x100);
            sum_dep += u64::from(node.depolarization_cleanup_ppm);
            sum_aod += u64::from(node.aerosol_optical_depth_x1000);
            sum_alt += u64::from(node.plume_altitude_dam);
        }

        let count = nodes.len() as u64;
        Ok(HaooValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_plume_attenuation_recovery_ppm: (sum_rec / count) as u32,
            mean_site_reroute_fidelity_ppm: (sum_rte / count) as u32,
            mean_aerosol_link_margin_db_x100: (sum_mrg / count) as u32,
            mean_depolarization_cleanup_ppm: (sum_dep / count) as u32,
            mean_aerosol_optical_depth_x1000: (sum_aod / count) as u32,
            mean_plume_altitude_dam: (sum_alt / count) as u32,
            plume_merkle_root: derive_merkle_root_haoo(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HaooDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaooValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaooDescriptor, HaooError> {
        if execution_latency_ns > MAX_HAOO_LATENCY_NS {
            return Err(HaooError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOO_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haoo(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_plume_attenuation_recovery_ppm,
                batch.mean_site_reroute_fidelity_ppm,
                batch.mean_aerosol_link_margin_db_x100,
                batch.mean_depolarization_cleanup_ppm,
                batch.mean_aerosol_optical_depth_x1000,
                batch.mean_plume_altitude_dam,
            ],
            execution_latency_ns,
            &batch.plume_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haoo(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.plume_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaooDescriptor {
            magic: HAOO_MAGIC,
            version: HAOO_WIRE_VERSION,
            flags: HAOO_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_plume_attenuation_recovery_ppm: batch.mean_plume_attenuation_recovery_ppm,
            mean_site_reroute_fidelity_ppm: batch.mean_site_reroute_fidelity_ppm,
            mean_aerosol_link_margin_db_x100: batch.mean_aerosol_link_margin_db_x100,
            mean_depolarization_cleanup_ppm: batch.mean_depolarization_cleanup_ppm,
            mean_aerosol_optical_depth_x1000: batch.mean_aerosol_optical_depth_x1000,
            mean_plume_altitude_dam: batch.mean_plume_altitude_dam,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            plume_merkle_root: batch.plume_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haoo_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HaooDescriptor,
        nodes: &[HaooVolcanicPlumeNode],
    ) -> Result<[u8; HAOO_DESCRIPTOR_BYTES], HaooError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HaooError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HaooDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HaooVolcanicPlumeNode],
        execution_latency_ns: u64,
    ) -> Result<(HaooDescriptor, [u8; HAOO_DESCRIPTOR_BYTES]), HaooError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a volcanic plume optical relay node for tests and CLI sweeps.
#[must_use]
pub fn make_test_haoo_node(index: u32, epoch: u32) -> HaooVolcanicPlumeNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HAOONODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HaooVolcanicPlumeNode {
        terminal_node_id: index + 1,
        plume_attenuation_recovery_ppm: 997_830 + (index * 23 + epoch * 9) % 1_910,
        site_reroute_fidelity_ppm: 998_470 + (index * 19 + epoch * 7) % 1_360,
        aerosol_link_margin_db_x100: 4_060 + (index * 53 + epoch * 17) % 1_940,
        depolarization_cleanup_ppm: 996_950 + (index * 21 + epoch * 11) % 2_750,
        aerosol_optical_depth_x1000: 95 + (index * 73 + epoch * 29) % 1_120,
        plume_altitude_dam: 1_150 + (index * 120 + epoch * 45) % 1_650,
        plume_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaooVolcanicPlumeEngine {
        HaooVolcanicPlumeEngine::new(
            blake3_hash(b"HAOO-UNIT-MAC-KEY"),
            blake3_hash(b"HAOO-UNIT-TX-HGEI"),
            blake3_hash(b"HAOO-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haoo_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HaooDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_STRATO_SULFATE_LWIR_BYPASS,
            PROFILE_TEPHRA_PLUME_DIVERSITY_REROUTE,
            PROFILE_AEROSOL_MIE_PHASE_CLEANUP,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaooVolcanicPlumeNode> = (0..(3 + step as u32))
                .map(|idx| make_test_haoo_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HAOO_LATENCY_NS
            } else {
                205_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 386 HAOO latch must succeed");
            assert_eq!(desc.magic, HAOO_MAGIC);
            assert_eq!(desc.version, HAOO_WIRE_VERSION);
            assert_eq!(desc.flags, HAOO_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HaooDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn haoo_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_haoo_node(0, 1)]),
            Err(HaooError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_STRATO_SULFATE_LWIR_BYPASS, 1, &[]),
            Err(HaooError::EmptyPlumeNodeSet)
        ));

        let mut low_rec = vec![make_test_haoo_node(0, 1), make_test_haoo_node(1, 1)];
        low_rec[1].plume_attenuation_recovery_ppm = MIN_HAOO_PLUME_ATTENUATION_RECOVERY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_TEPHRA_PLUME_DIVERSITY_REROUTE, 1, &low_rec, 150_000),
            Err(HaooError::ThresholdBelowMinimum {
                index: 1,
                field: "plume_attenuation_recovery_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_haoo_node(0, 1)];
        low_margin[0].aerosol_link_margin_db_x100 = MIN_HAOO_AEROSOL_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_AEROSOL_MIE_PHASE_CLEANUP, 1, &low_margin, 150_000),
            Err(HaooError::ThresholdBelowMinimum {
                field: "aerosol_link_margin_db_x100",
                ..
            })
        ));

        let mut high_alt = vec![make_test_haoo_node(0, 1)];
        high_alt[0].plume_altitude_dam = 4_201;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_AEROSOL_MIE_PHASE_CLEANUP, 1, &high_alt, 150_000),
            Err(HaooError::PlumeOutOfBounds {
                field: "plume_altitude_dam",
                ..
            })
        ));

        let good = vec![make_test_haoo_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_STRATO_SULFATE_LWIR_BYPASS,
                1,
                &good,
                MAX_HAOO_LATENCY_NS + 1
            ),
            Err(HaooError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HaooDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HaooError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn haoo_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_haoo_node(0, 3)];
        assert_eq!(
            derive_merkle_root_haoo(&single),
            derive_merkle_root_haoo(&single)
        );
        let five: Vec<HaooVolcanicPlumeNode> =
            (0..5).map(|idx| make_test_haoo_node(idx, 3)).collect();
        let eight: Vec<HaooVolcanicPlumeNode> =
            (0..8).map(|idx| make_test_haoo_node(idx, 3)).collect();
        let r5 = derive_merkle_root_haoo(&five);
        let r8 = derive_merkle_root_haoo(&eight);
        assert_ne!(r5, derive_merkle_root_haoo(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_haoo(&reversed), r5);
        assert_eq!(
            derive_merkle_root_haoo(&[]),
            blake3_hash(b"HAOO-EMPTY-MERKLE")
        );
    }

    #[test]
    fn haoo_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_haoo_node(0, 1);
        n.plume_attenuation_recovery_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_STRATO_SULFATE_LWIR_BYPASS, 1, &[n]),
            Err(HaooError::PlumeOutOfBounds {
                field: "plume_attenuation_recovery_ppm",
                ..
            })
        ));

        let mut n = make_test_haoo_node(0, 1);
        n.site_reroute_fidelity_ppm = MIN_HAOO_SITE_REROUTE_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_STRATO_SULFATE_LWIR_BYPASS,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaooError::ThresholdBelowMinimum {
                field: "site_reroute_fidelity_ppm",
                ..
            })
        ));
        n.site_reroute_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_STRATO_SULFATE_LWIR_BYPASS, 1, &[n]),
            Err(HaooError::PlumeOutOfBounds {
                field: "site_reroute_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_haoo_node(0, 1);
        n.aerosol_link_margin_db_x100 = 7_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_STRATO_SULFATE_LWIR_BYPASS, 1, &[n]),
            Err(HaooError::PlumeOutOfBounds {
                field: "aerosol_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_haoo_node(0, 1);
        n.depolarization_cleanup_ppm = MIN_HAOO_DEPOLARIZATION_CLEANUP_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_STRATO_SULFATE_LWIR_BYPASS,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaooError::ThresholdBelowMinimum {
                field: "depolarization_cleanup_ppm",
                ..
            })
        ));
        n.depolarization_cleanup_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_STRATO_SULFATE_LWIR_BYPASS, 1, &[n]),
            Err(HaooError::PlumeOutOfBounds {
                field: "depolarization_cleanup_ppm",
                ..
            })
        ));

        let mut n = make_test_haoo_node(0, 1);
        n.aerosol_optical_depth_x1000 = 14;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_STRATO_SULFATE_LWIR_BYPASS,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaooError::PlumeOutOfBounds {
                field: "aerosol_optical_depth_x1000",
                ..
            })
        ));
        n.aerosol_optical_depth_x1000 = 2_401;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_STRATO_SULFATE_LWIR_BYPASS, 1, &[n]),
            Err(HaooError::PlumeOutOfBounds {
                field: "aerosol_optical_depth_x1000",
                ..
            })
        ));

        let mut n = make_test_haoo_node(0, 1);
        n.plume_altitude_dam = 349;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_STRATO_SULFATE_LWIR_BYPASS, 1, &[n]),
            Err(HaooError::PlumeOutOfBounds {
                field: "plume_altitude_dam",
                ..
            })
        ));

        let nodes = vec![make_test_haoo_node(0, 1), make_test_haoo_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_TEPHRA_PLUME_DIVERSITY_REROUTE, 1, &nodes, 215_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HAOO");
        assert_eq!(wire[4], HAOO_WIRE_VERSION);
        assert_eq!(wire[5], HAOO_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_TEPHRA_PLUME_DIVERSITY_REROUTE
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
            215_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.plume_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HaooDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn haoo_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HaooVolcanicPlumeNode {
            terminal_node_id: 1,
            plume_attenuation_recovery_ppm: MIN_HAOO_PLUME_ATTENUATION_RECOVERY_PPM,
            site_reroute_fidelity_ppm: MIN_HAOO_SITE_REROUTE_FIDELITY_PPM,
            aerosol_link_margin_db_x100: MIN_HAOO_AEROSOL_LINK_MARGIN_DB_X100,
            depolarization_cleanup_ppm: MIN_HAOO_DEPOLARIZATION_CLEANUP_PPM,
            aerosol_optical_depth_x1000: 15,
            plume_altitude_dam: 350,
            plume_telemetry_digest: blake3_hash(b"MIN-PLUME"),
        };
        let max_node = HaooVolcanicPlumeNode {
            terminal_node_id: 2,
            plume_attenuation_recovery_ppm: 1_000_000,
            site_reroute_fidelity_ppm: 1_000_000,
            aerosol_link_margin_db_x100: 7_500,
            depolarization_cleanup_ppm: 1_000_000,
            aerosol_optical_depth_x1000: 2_400,
            plume_altitude_dam: 4_200,
            plume_telemetry_digest: blake3_hash(b"MAX-PLUME"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_AEROSOL_MIE_PHASE_CLEANUP,
                1,
                &[min_node, max_node],
                MAX_HAOO_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_plume_attenuation_recovery_ppm, 997_500);
        assert_eq!(desc.mean_site_reroute_fidelity_ppm, 998_000);
        assert_eq!(desc.mean_aerosol_link_margin_db_x100, 5_300);
        assert_eq!(desc.mean_depolarization_cleanup_ppm, 997_000);
        assert_eq!(desc.mean_aerosol_optical_depth_x1000, 1_207);
        assert_eq!(desc.mean_plume_altitude_dam, 2_275);
        assert_eq!(desc.execution_latency_ns, MAX_HAOO_LATENCY_NS);
    }
}
