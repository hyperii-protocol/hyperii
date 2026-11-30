#![forbid(unsafe_code)]

//! Stage 368 (`HAOF`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Optical Faraday-Rotation &
//! Magneto-Ionospheric Dispersion Compensation Mesh Fabric (`ADR-599`, `CONF-350`, Chapter 352).
//!
//! Enforces geomagnetic Faraday rotation compensation, Stokes orthogonal polarization
//! purity, magneto-ionospheric link margins, plasma dispersion coherence, rotation
//! angle and TEC rotation rate bounds, and `< 10.00 ms` SLO gates over canonical 240-byte
//! wire frames authenticated with keyed BLAKE3 MACs under
//! `HYPERII-V3-HAOF-FARADAY-ROTATION-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 368 (`HAOF`).
pub const HAOF_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x46];
/// Wire protocol version for Stage 368 descriptors.
pub const HAOF_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaofDescriptor`].
pub const HAOF_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 368 descriptors.
pub const HAOF_FLAG_FARADAY_PHASE_TRACKED: u8 = 0x01;
pub const HAOF_FLAG_IONOSPHERIC_CAL_LOCKED: u8 = 0x02;
pub const HAOF_FLAG_ORTHO_POL_COMPENSATED: u8 = 0x04;
pub const HAOF_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAOF_DEFAULT_FLAGS: u8 = HAOF_FLAG_FARADAY_PHASE_TRACKED
    | HAOF_FLAG_IONOSPHERIC_CAL_LOCKED
    | HAOF_FLAG_ORTHO_POL_COMPENSATED
    | HAOF_FLAG_PQ_AUTHENTICATED;

/// Supported optical Faraday-rotation & magneto-ionospheric dispersion profiles.
pub const PROFILE_GEOMAGNETIC_FARADAY_RETARDER: u16 = 0x0201;
pub const PROFILE_MAGNETO_IONOSPHERIC_TEC_TRACK: u16 = 0x0202;
pub const PROFILE_DUAL_ORTHOGONAL_STOKES_SERVO: u16 = 0x0203;

/// Maximum permitted Faraday rotation engine execution latency (10.00 ms).
pub const MAX_HAOF_LATENCY_NS: u64 = 10_000_000;
/// Minimum required geomagnetic Faraday rotation compensation (0.996000 = 996,000 ppm).
pub const MIN_HAOF_FARADAY_COMPENSATION_PPM: u32 = 996_000;
/// Minimum required Stokes polarization purity (0.995000 = 995,000 ppm).
pub const MIN_HAOF_STOKES_PURITY_PPM: u32 = 995_000;
/// Minimum required magneto-ionospheric link margin (25.50 dB = 2,550 x100).
pub const MIN_HAOF_MAGNETO_LINK_MARGIN_DB_X100: u32 = 2_550;
/// Minimum required magneto-ionospheric dispersion coherence (0.994000 = 994,000 ppm).
pub const MIN_HAOF_DISPERSION_COHERENCE_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 368 keyed MACs.
pub const HAOF_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAOF-FARADAY-ROTATION-V1";

/// Error variants surfaced by Stage 368 optical Faraday-rotation & dispersion engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaofError {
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
    EmptyFaradayNodeSet,
    FaradayOutOfBounds {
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

impl fmt::Display for HaofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAOF descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAOF magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAOF wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAOF flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HAOF profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HAOF non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyFaradayNodeSet => write!(f, "HAOF Faraday node slice must not be empty"),
            Self::FaradayOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HAOF Faraday node {index} field `{field}` out of bounds: {value}"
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
                    "HAOF Faraday node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAOF latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAOF Faraday Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAOF telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAOF latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAOF keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HaofError {}

/// Single optical Faraday-rotation & magneto-ionospheric dispersion telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaofFaradayRotationNode {
    pub terminal_node_id: u32,
    pub faraday_compensation_ppm: u32,
    pub stokes_purity_ppm: u32,
    pub magneto_link_margin_db_x100: u32,
    pub dispersion_coherence_ppm: u32,
    pub faraday_angle_mdeg: u32,
    pub tec_rotation_rate_mhz: u32,
    pub faraday_telemetry_digest: [u8; 32],
}

impl HaofFaradayRotationNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAOFLEAF");
        buf[8..12].copy_from_slice(&self.terminal_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.faraday_compensation_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.stokes_purity_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.magneto_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.dispersion_coherence_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.faraday_angle_mdeg.to_le_bytes());
        buf[32..36].copy_from_slice(&self.tec_rotation_rate_mhz.to_le_bytes());
        buf[36..68].copy_from_slice(&self.faraday_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 368 (`HAOF`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaofDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_faraday_compensation_ppm: u32,
    pub mean_stokes_purity_ppm: u32,
    pub mean_magneto_link_margin_db_x100: u32,
    pub mean_dispersion_coherence_ppm: u32,
    pub mean_faraday_angle_mdeg: u32,
    pub mean_tec_rotation_rate_mhz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub faraday_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaofDescriptor>() == HAOF_DESCRIPTOR_BYTES);

/// Validated Faraday-rotation dispersion mesh batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaofValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_faraday_compensation_ppm: u32,
    pub mean_stokes_purity_ppm: u32,
    pub mean_magneto_link_margin_db_x100: u32,
    pub mean_dispersion_coherence_ppm: u32,
    pub mean_faraday_angle_mdeg: u32,
    pub mean_tec_rotation_rate_mhz: u32,
    pub faraday_merkle_root: [u8; 32],
}

/// Validates whether a Stage 368 Faraday-rotation profile identifier is supported.
#[must_use]
pub const fn is_valid_haof_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_GEOMAGNETIC_FARADAY_RETARDER
            | PROFILE_MAGNETO_IONOSPHERIC_TEC_TRACK
            | PROFILE_DUAL_ORTHOGONAL_STOKES_SERVO
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over Faraday nodes.
#[must_use]
pub fn derive_merkle_root_haof(nodes: &[HaofFaradayRotationNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAOF-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(HaofFaradayRotationNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAOF");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over Faraday means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haof(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    faraday_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAOF-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(faraday_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haof(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    faraday_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAOF-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(faraday_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAOF_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haof_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAOF_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haof_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaofError> {
    if value > max_allowed {
        return Err(HaofError::FaradayOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaofError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HaofDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAOF_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAOF_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_faraday_compensation_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_stokes_purity_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_magneto_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_dispersion_coherence_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_faraday_angle_mdeg.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_tec_rotation_rate_mhz.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.faraday_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HaofError> {
        if bytes.len() != HAOF_DESCRIPTOR_BYTES {
            return Err(HaofError::InvalidLength {
                expected: HAOF_DESCRIPTOR_BYTES,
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
        let mean_faraday_compensation_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_stokes_purity_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_magneto_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_dispersion_coherence_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_faraday_angle_mdeg =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_tec_rotation_rate_mhz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut faraday_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        faraday_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_faraday_compensation_ppm,
            mean_stokes_purity_ppm,
            mean_magneto_link_margin_db_x100,
            mean_dispersion_coherence_ppm,
            mean_faraday_angle_mdeg,
            mean_tec_rotation_rate_mhz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            faraday_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 368 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaofFaradayRotationNode]>,
    ) -> Result<Self, HaofError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAOF_MAGIC {
            return Err(HaofError::InvalidMagic(desc.magic));
        }
        if desc.version != HAOF_WIRE_VERSION {
            return Err(HaofError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAOF_DEFAULT_FLAGS {
            return Err(HaofError::InvalidFlags(desc.flags));
        }
        if !is_valid_haof_profile(desc.profile_id) {
            return Err(HaofError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HaofError::EmptyFaradayNodeSet);
        }
        if desc.execution_latency_ns > MAX_HAOF_LATENCY_NS {
            return Err(HaofError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAOF_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HaofError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_haof(nodes);
            if desc.faraday_merkle_root != expected_merkle {
                return Err(HaofError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haof(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_faraday_compensation_ppm,
                desc.mean_stokes_purity_ppm,
                desc.mean_magneto_link_margin_db_x100,
                desc.mean_dispersion_coherence_ppm,
                desc.mean_faraday_angle_mdeg,
                desc.mean_tec_rotation_rate_mhz,
            ],
            desc.execution_latency_ns,
            &desc.faraday_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaofError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haof(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.faraday_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaofError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haof_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaofError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 368 Optical Faraday-Rotation & Dispersion Mesh.
#[derive(Debug, Clone)]
pub struct HaofFaradayRotationEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaofFaradayRotationEngine {
    /// Initializes a new Faraday-rotation dispersion engine with genesis root `HAOF-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAOF-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, Faraday bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaofFaradayRotationNode],
    ) -> Result<HaofValidatedBatch, HaofError> {
        if !is_valid_haof_profile(profile_id) {
            return Err(HaofError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaofError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaofError::EmptyFaradayNodeSet);
        }

        let mut sum_comp: u64 = 0;
        let mut sum_stokes: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_coh: u64 = 0;
        let mut sum_angle: u64 = 0;
        let mut sum_rate: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haof_min_bound(
                index,
                "faraday_compensation_ppm",
                node.faraday_compensation_ppm,
                MIN_HAOF_FARADAY_COMPENSATION_PPM,
                1_000_000,
            )?;
            check_haof_min_bound(
                index,
                "stokes_purity_ppm",
                node.stokes_purity_ppm,
                MIN_HAOF_STOKES_PURITY_PPM,
                1_000_000,
            )?;
            check_haof_min_bound(
                index,
                "magneto_link_margin_db_x100",
                node.magneto_link_margin_db_x100,
                MIN_HAOF_MAGNETO_LINK_MARGIN_DB_X100,
                6_400,
            )?;
            check_haof_min_bound(
                index,
                "dispersion_coherence_ppm",
                node.dispersion_coherence_ppm,
                MIN_HAOF_DISPERSION_COHERENCE_PPM,
                1_000_000,
            )?;
            if !(5..=4_500).contains(&node.faraday_angle_mdeg) {
                return Err(HaofError::FaradayOutOfBounds {
                    index,
                    field: "faraday_angle_mdeg",
                    value: node.faraday_angle_mdeg,
                });
            }
            if !(10..=1_800).contains(&node.tec_rotation_rate_mhz) {
                return Err(HaofError::FaradayOutOfBounds {
                    index,
                    field: "tec_rotation_rate_mhz",
                    value: node.tec_rotation_rate_mhz,
                });
            }

            sum_comp += u64::from(node.faraday_compensation_ppm);
            sum_stokes += u64::from(node.stokes_purity_ppm);
            sum_margin += u64::from(node.magneto_link_margin_db_x100);
            sum_coh += u64::from(node.dispersion_coherence_ppm);
            sum_angle += u64::from(node.faraday_angle_mdeg);
            sum_rate += u64::from(node.tec_rotation_rate_mhz);
        }

        let count = nodes.len() as u64;
        Ok(HaofValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_faraday_compensation_ppm: (sum_comp / count) as u32,
            mean_stokes_purity_ppm: (sum_stokes / count) as u32,
            mean_magneto_link_margin_db_x100: (sum_margin / count) as u32,
            mean_dispersion_coherence_ppm: (sum_coh / count) as u32,
            mean_faraday_angle_mdeg: (sum_angle / count) as u32,
            mean_tec_rotation_rate_mhz: (sum_rate / count) as u32,
            faraday_merkle_root: derive_merkle_root_haof(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HaofDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaofValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaofDescriptor, HaofError> {
        if execution_latency_ns > MAX_HAOF_LATENCY_NS {
            return Err(HaofError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOF_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haof(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_faraday_compensation_ppm,
                batch.mean_stokes_purity_ppm,
                batch.mean_magneto_link_margin_db_x100,
                batch.mean_dispersion_coherence_ppm,
                batch.mean_faraday_angle_mdeg,
                batch.mean_tec_rotation_rate_mhz,
            ],
            execution_latency_ns,
            &batch.faraday_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haof(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.faraday_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaofDescriptor {
            magic: HAOF_MAGIC,
            version: HAOF_WIRE_VERSION,
            flags: HAOF_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_faraday_compensation_ppm: batch.mean_faraday_compensation_ppm,
            mean_stokes_purity_ppm: batch.mean_stokes_purity_ppm,
            mean_magneto_link_margin_db_x100: batch.mean_magneto_link_margin_db_x100,
            mean_dispersion_coherence_ppm: batch.mean_dispersion_coherence_ppm,
            mean_faraday_angle_mdeg: batch.mean_faraday_angle_mdeg,
            mean_tec_rotation_rate_mhz: batch.mean_tec_rotation_rate_mhz,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            faraday_merkle_root: batch.faraday_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haof_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HaofDescriptor,
        nodes: &[HaofFaradayRotationNode],
    ) -> Result<[u8; HAOF_DESCRIPTOR_BYTES], HaofError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HaofError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HaofDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HaofFaradayRotationNode],
        execution_latency_ns: u64,
    ) -> Result<(HaofDescriptor, [u8; HAOF_DESCRIPTOR_BYTES]), HaofError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a Faraday-rotation terminal node for tests and CLI sweeps.
#[must_use]
pub fn make_test_haof_node(index: u32, epoch: u32) -> HaofFaradayRotationNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HAOFNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HaofFaradayRotationNode {
        terminal_node_id: index + 1,
        faraday_compensation_ppm: 998_440 + (index * 17 + epoch * 7) % 1_400,
        stokes_purity_ppm: 997_800 + (index * 19 + epoch * 9) % 2_000,
        magneto_link_margin_db_x100: 3_480 + (index * 51 + epoch * 19) % 1_500,
        dispersion_coherence_ppm: 997_000 + (index * 23 + epoch * 11) % 2_750,
        faraday_angle_mdeg: 210 + (index * 85 + epoch * 35) % 2_200,
        tec_rotation_rate_mhz: 85 + (index * 30 + epoch * 15) % 620,
        faraday_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaofFaradayRotationEngine {
        HaofFaradayRotationEngine::new(
            blake3_hash(b"HAOF-UNIT-MAC-KEY"),
            blake3_hash(b"HAOF-UNIT-TX-HGEI"),
            blake3_hash(b"HAOF-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haof_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HaofDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_GEOMAGNETIC_FARADAY_RETARDER,
            PROFILE_MAGNETO_IONOSPHERIC_TEC_TRACK,
            PROFILE_DUAL_ORTHOGONAL_STOKES_SERVO,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaofFaradayRotationNode> = (0..(3 + step as u32))
                .map(|idx| make_test_haof_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HAOF_LATENCY_NS
            } else {
                230_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 368 HAOF latch must succeed");
            assert_eq!(desc.magic, HAOF_MAGIC);
            assert_eq!(desc.version, HAOF_WIRE_VERSION);
            assert_eq!(desc.flags, HAOF_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HaofDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn haof_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_haof_node(0, 1)]),
            Err(HaofError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GEOMAGNETIC_FARADAY_RETARDER, 1, &[]),
            Err(HaofError::EmptyFaradayNodeSet)
        ));

        let mut low_comp = vec![make_test_haof_node(0, 1), make_test_haof_node(1, 1)];
        low_comp[1].faraday_compensation_ppm = MIN_HAOF_FARADAY_COMPENSATION_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_MAGNETO_IONOSPHERIC_TEC_TRACK, 1, &low_comp, 140_000),
            Err(HaofError::ThresholdBelowMinimum {
                index: 1,
                field: "faraday_compensation_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_haof_node(0, 1)];
        low_margin[0].magneto_link_margin_db_x100 = MIN_HAOF_MAGNETO_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_DUAL_ORTHOGONAL_STOKES_SERVO,
                1,
                &low_margin,
                140_000
            ),
            Err(HaofError::ThresholdBelowMinimum {
                field: "magneto_link_margin_db_x100",
                ..
            })
        ));

        let mut high_rate = vec![make_test_haof_node(0, 1)];
        high_rate[0].tec_rotation_rate_mhz = 1_801;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_DUAL_ORTHOGONAL_STOKES_SERVO, 1, &high_rate, 140_000),
            Err(HaofError::FaradayOutOfBounds {
                field: "tec_rotation_rate_mhz",
                ..
            })
        ));

        let good = vec![make_test_haof_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_GEOMAGNETIC_FARADAY_RETARDER,
                1,
                &good,
                MAX_HAOF_LATENCY_NS + 1
            ),
            Err(HaofError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HaofDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HaofError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn haof_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_haof_node(0, 3)];
        assert_eq!(
            derive_merkle_root_haof(&single),
            derive_merkle_root_haof(&single)
        );
        let five: Vec<HaofFaradayRotationNode> =
            (0..5).map(|idx| make_test_haof_node(idx, 3)).collect();
        let eight: Vec<HaofFaradayRotationNode> =
            (0..8).map(|idx| make_test_haof_node(idx, 3)).collect();
        let r5 = derive_merkle_root_haof(&five);
        let r8 = derive_merkle_root_haof(&eight);
        assert_ne!(r5, derive_merkle_root_haof(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_haof(&reversed), r5);
        assert_eq!(
            derive_merkle_root_haof(&[]),
            blake3_hash(b"HAOF-EMPTY-MERKLE")
        );
    }

    #[test]
    fn haof_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_haof_node(0, 1);
        n.faraday_compensation_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GEOMAGNETIC_FARADAY_RETARDER, 1, &[n]),
            Err(HaofError::FaradayOutOfBounds {
                field: "faraday_compensation_ppm",
                ..
            })
        ));

        let mut n = make_test_haof_node(0, 1);
        n.stokes_purity_ppm = MIN_HAOF_STOKES_PURITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_GEOMAGNETIC_FARADAY_RETARDER,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaofError::ThresholdBelowMinimum {
                field: "stokes_purity_ppm",
                ..
            })
        ));
        n.stokes_purity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GEOMAGNETIC_FARADAY_RETARDER, 1, &[n]),
            Err(HaofError::FaradayOutOfBounds {
                field: "stokes_purity_ppm",
                ..
            })
        ));

        let mut n = make_test_haof_node(0, 1);
        n.magneto_link_margin_db_x100 = 6_401;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GEOMAGNETIC_FARADAY_RETARDER, 1, &[n]),
            Err(HaofError::FaradayOutOfBounds {
                field: "magneto_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_haof_node(0, 1);
        n.dispersion_coherence_ppm = MIN_HAOF_DISPERSION_COHERENCE_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_GEOMAGNETIC_FARADAY_RETARDER,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaofError::ThresholdBelowMinimum {
                field: "dispersion_coherence_ppm",
                ..
            })
        ));
        n.dispersion_coherence_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GEOMAGNETIC_FARADAY_RETARDER, 1, &[n]),
            Err(HaofError::FaradayOutOfBounds {
                field: "dispersion_coherence_ppm",
                ..
            })
        ));

        let mut n = make_test_haof_node(0, 1);
        n.faraday_angle_mdeg = 4;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_GEOMAGNETIC_FARADAY_RETARDER,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaofError::FaradayOutOfBounds {
                field: "faraday_angle_mdeg",
                ..
            })
        ));
        n.faraday_angle_mdeg = 4_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GEOMAGNETIC_FARADAY_RETARDER, 1, &[n]),
            Err(HaofError::FaradayOutOfBounds {
                field: "faraday_angle_mdeg",
                ..
            })
        ));

        let mut n = make_test_haof_node(0, 1);
        n.tec_rotation_rate_mhz = 9;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GEOMAGNETIC_FARADAY_RETARDER, 1, &[n]),
            Err(HaofError::FaradayOutOfBounds {
                field: "tec_rotation_rate_mhz",
                ..
            })
        ));

        let nodes = vec![make_test_haof_node(0, 1), make_test_haof_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_MAGNETO_IONOSPHERIC_TEC_TRACK, 1, &nodes, 245_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HAOF");
        assert_eq!(wire[4], HAOF_WIRE_VERSION);
        assert_eq!(wire[5], HAOF_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_MAGNETO_IONOSPHERIC_TEC_TRACK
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
            245_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.faraday_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HaofDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn haof_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HaofFaradayRotationNode {
            terminal_node_id: 1,
            faraday_compensation_ppm: MIN_HAOF_FARADAY_COMPENSATION_PPM,
            stokes_purity_ppm: MIN_HAOF_STOKES_PURITY_PPM,
            magneto_link_margin_db_x100: MIN_HAOF_MAGNETO_LINK_MARGIN_DB_X100,
            dispersion_coherence_ppm: MIN_HAOF_DISPERSION_COHERENCE_PPM,
            faraday_angle_mdeg: 5,
            tec_rotation_rate_mhz: 10,
            faraday_telemetry_digest: blake3_hash(b"MIN-FARADAY-ROTATION"),
        };
        let max_node = HaofFaradayRotationNode {
            terminal_node_id: 2,
            faraday_compensation_ppm: 1_000_000,
            stokes_purity_ppm: 1_000_000,
            magneto_link_margin_db_x100: 6_400,
            dispersion_coherence_ppm: 1_000_000,
            faraday_angle_mdeg: 4_500,
            tec_rotation_rate_mhz: 1_800,
            faraday_telemetry_digest: blake3_hash(b"MAX-FARADAY-ROTATION"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_DUAL_ORTHOGONAL_STOKES_SERVO,
                1,
                &[min_node, max_node],
                MAX_HAOF_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_faraday_compensation_ppm, 998_000);
        assert_eq!(desc.mean_stokes_purity_ppm, 997_500);
        assert_eq!(desc.mean_magneto_link_margin_db_x100, 4_475);
        assert_eq!(desc.mean_dispersion_coherence_ppm, 997_000);
        assert_eq!(desc.mean_faraday_angle_mdeg, 2_252);
        assert_eq!(desc.mean_tec_rotation_rate_mhz, 905);
        assert_eq!(desc.execution_latency_ns, MAX_HAOF_LATENCY_NS);
    }
}
