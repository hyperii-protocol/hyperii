#![forbid(unsafe_code)]

//! Stage 361 (`SNKX`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding Sub-Kelvin Silver-Sinter Heat-Exchanger & Kapitza Boundary Resistance
//! Guard Engine (`ADR-592`, `CONF-343`, Chapter 345).
//!
//! Enforces sub-kelvin thermal conductance efficiency, Kapitza acoustic impedance matching,
//! thermal-phonon boundary isolation, mixing-chamber equilibrium, sintered surface area
//! bounds, and `< 10.00 ms` execution latency SLOs over canonical 240-byte wire frames
//! authenticated under `HYPERII-V3-SNKX-KAPITZA-SINTER-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 361 (`SNKX`).
pub const SNKX_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4B, 0x58];
/// Wire protocol version for Stage 361 descriptors.
pub const SNKX_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnkxDescriptor`].
pub const SNKX_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 361 descriptors.
pub const SNKX_FLAG_KAPITZA_BRIDGE_LOCKED: u8 = 0x01;
pub const SNKX_FLAG_SINTER_SURFACE_WETTED: u8 = 0x02;
pub const SNKX_FLAG_PHONON_IMPEDANCE_MATCHED: u8 = 0x04;
pub const SNKX_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNKX_DEFAULT_FLAGS: u8 = SNKX_FLAG_KAPITZA_BRIDGE_LOCKED
    | SNKX_FLAG_SINTER_SURFACE_WETTED
    | SNKX_FLAG_PHONON_IMPEDANCE_MATCHED
    | SNKX_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic silver-sinter & Kapitza boundary profiles.
pub const PROFILE_FINE_SILVER_SINTER_MIXING: u16 = 0x0101;
pub const PROFILE_STEP_GRADED_KAPITZA_BRIDGE: u16 = 0x0102;
pub const PROFILE_SUPERFLUID_HE4_COLD_FINGER: u16 = 0x0103;

/// Maximum permitted Kapitza sinter guard engine execution latency (10.00 ms).
pub const MAX_SNKX_LATENCY_NS: u64 = 10_000_000;
/// Minimum required sub-kelvin thermal conductance efficiency (0.995000 = 995,000 ppm).
pub const MIN_SNKX_THERMAL_CONDUCTANCE_PPM: u32 = 995_000;
/// Minimum required Kapitza impedance match stability (0.996000 = 996,000 ppm).
pub const MIN_SNKX_KAPITZA_MATCH_STABILITY_PPM: u32 = 996_000;
/// Minimum required thermal boundary isolation (35.50 dB = 3,550 x100).
pub const MIN_SNKX_BOUNDARY_ISOLATION_DB_X100: u32 = 3_550;
/// Minimum required mixing-chamber thermal equilibrium (0.994000 = 994,000 ppm).
pub const MIN_SNKX_MIXING_EQUILIBRIUM_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 361 keyed MACs.
pub const SNKX_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNKX-KAPITZA-SINTER-V1";

/// Error variants surfaced by Stage 361 Kapitza & silver-sinter engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnkxError {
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
    EmptySinterNodeSet,
    SinterOutOfBounds {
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

impl fmt::Display for SnkxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNKX descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNKX magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNKX wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNKX flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNKX profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNKX non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptySinterNodeSet => write!(f, "SNKX sinter node slice must not be empty"),
            Self::SinterOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNKX sinter node {index} field `{field}` out of bounds: {value}"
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
                    "SNKX sinter node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNKX latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNKX sinter Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNKX telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNKX latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNKX keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SnkxError {}

/// Single cryogenic silver-sinter & Kapitza boundary resistance telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnkxKapitzaSinterNode {
    pub sinter_node_id: u32,
    pub thermal_conductance_ppm: u32,
    pub kapitza_match_stability_ppm: u32,
    pub boundary_isolation_db_x100: u32,
    pub mixing_equilibrium_ppm: u32,
    pub sinter_surface_area_cm2: u32,
    pub kapitza_boundary_drop_mk: u32,
    pub sinter_telemetry_digest: [u8; 32],
}

impl SnkxKapitzaSinterNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNKXLEAF");
        buf[8..12].copy_from_slice(&self.sinter_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.thermal_conductance_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.kapitza_match_stability_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.boundary_isolation_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.mixing_equilibrium_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.sinter_surface_area_cm2.to_le_bytes());
        buf[32..36].copy_from_slice(&self.kapitza_boundary_drop_mk.to_le_bytes());
        buf[36..68].copy_from_slice(&self.sinter_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 361 (`SNKX`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnkxDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_exchangers_count: u32,
    pub mean_thermal_conductance_ppm: u32,
    pub mean_kapitza_match_stability_ppm: u32,
    pub mean_boundary_isolation_db_x100: u32,
    pub mean_mixing_equilibrium_ppm: u32,
    pub mean_sinter_surface_area_cm2: u32,
    pub mean_kapitza_boundary_drop_mk: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub sinter_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnkxDescriptor>() == SNKX_DESCRIPTOR_BYTES);

/// Validated Kapitza sinter batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnkxValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_exchangers_count: u32,
    pub mean_thermal_conductance_ppm: u32,
    pub mean_kapitza_match_stability_ppm: u32,
    pub mean_boundary_isolation_db_x100: u32,
    pub mean_mixing_equilibrium_ppm: u32,
    pub mean_sinter_surface_area_cm2: u32,
    pub mean_kapitza_boundary_drop_mk: u32,
    pub sinter_merkle_root: [u8; 32],
}

/// Validates whether a Stage 361 Kapitza sinter profile identifier is supported.
#[must_use]
pub const fn is_valid_snkx_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_FINE_SILVER_SINTER_MIXING
            | PROFILE_STEP_GRADED_KAPITZA_BRIDGE
            | PROFILE_SUPERFLUID_HE4_COLD_FINGER
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over sinter nodes.
#[must_use]
pub fn derive_merkle_root_snkx(nodes: &[SnkxKapitzaSinterNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNKX-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SnkxKapitzaSinterNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNKX");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over sinter means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snkx(
    profile_id: u16,
    epoch: u32,
    evaluated_exchangers_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    sinter_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNKX-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_exchangers_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(sinter_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snkx(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    sinter_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNKX-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(sinter_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNKX_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snkx_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNKX_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snkx_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnkxError> {
    if value > max_allowed {
        return Err(SnkxError::SinterOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnkxError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnkxDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNKX_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNKX_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_exchangers_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_thermal_conductance_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_kapitza_match_stability_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_boundary_isolation_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_mixing_equilibrium_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_sinter_surface_area_cm2.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_kapitza_boundary_drop_mk.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.sinter_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnkxError> {
        if bytes.len() != SNKX_DESCRIPTOR_BYTES {
            return Err(SnkxError::InvalidLength {
                expected: SNKX_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_exchangers_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_thermal_conductance_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_kapitza_match_stability_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_boundary_isolation_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_mixing_equilibrium_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_sinter_surface_area_cm2 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_kapitza_boundary_drop_mk =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut sinter_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        sinter_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_exchangers_count,
            mean_thermal_conductance_ppm,
            mean_kapitza_match_stability_ppm,
            mean_boundary_isolation_db_x100,
            mean_mixing_equilibrium_ppm,
            mean_sinter_surface_area_cm2,
            mean_kapitza_boundary_drop_mk,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            sinter_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 361 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnkxKapitzaSinterNode]>,
    ) -> Result<Self, SnkxError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNKX_MAGIC {
            return Err(SnkxError::InvalidMagic(desc.magic));
        }
        if desc.version != SNKX_WIRE_VERSION {
            return Err(SnkxError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNKX_DEFAULT_FLAGS {
            return Err(SnkxError::InvalidFlags(desc.flags));
        }
        if !is_valid_snkx_profile(desc.profile_id) {
            return Err(SnkxError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_exchangers_count == 0 {
            return Err(SnkxError::EmptySinterNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNKX_LATENCY_NS {
            return Err(SnkxError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNKX_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_exchangers_count as usize {
                return Err(SnkxError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snkx(nodes);
            if desc.sinter_merkle_root != expected_merkle {
                return Err(SnkxError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snkx(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_exchangers_count,
            [
                desc.mean_thermal_conductance_ppm,
                desc.mean_kapitza_match_stability_ppm,
                desc.mean_boundary_isolation_db_x100,
                desc.mean_mixing_equilibrium_ppm,
                desc.mean_sinter_surface_area_cm2,
                desc.mean_kapitza_boundary_drop_mk,
            ],
            desc.execution_latency_ns,
            &desc.sinter_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnkxError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snkx(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.sinter_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnkxError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snkx_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnkxError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 361 Silver-Sinter & Kapitza Resistance Guard.
#[derive(Debug, Clone)]
pub struct SnkxKapitzaSinterEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnkxKapitzaSinterEngine {
    /// Initializes a new Kapitza sinter guard engine with genesis root `SNKX-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNKX-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, sinter bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnkxKapitzaSinterNode],
    ) -> Result<SnkxValidatedBatch, SnkxError> {
        if !is_valid_snkx_profile(profile_id) {
            return Err(SnkxError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnkxError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnkxError::EmptySinterNodeSet);
        }

        let mut sum_cond: u64 = 0;
        let mut sum_match: u64 = 0;
        let mut sum_iso: u64 = 0;
        let mut sum_eq: u64 = 0;
        let mut sum_area: u64 = 0;
        let mut sum_drop: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snkx_min_bound(
                index,
                "thermal_conductance_ppm",
                node.thermal_conductance_ppm,
                MIN_SNKX_THERMAL_CONDUCTANCE_PPM,
                1_000_000,
            )?;
            check_snkx_min_bound(
                index,
                "kapitza_match_stability_ppm",
                node.kapitza_match_stability_ppm,
                MIN_SNKX_KAPITZA_MATCH_STABILITY_PPM,
                1_000_000,
            )?;
            check_snkx_min_bound(
                index,
                "boundary_isolation_db_x100",
                node.boundary_isolation_db_x100,
                MIN_SNKX_BOUNDARY_ISOLATION_DB_X100,
                6_600,
            )?;
            check_snkx_min_bound(
                index,
                "mixing_equilibrium_ppm",
                node.mixing_equilibrium_ppm,
                MIN_SNKX_MIXING_EQUILIBRIUM_PPM,
                1_000_000,
            )?;
            if !(10..=2_400).contains(&node.sinter_surface_area_cm2) {
                return Err(SnkxError::SinterOutOfBounds {
                    index,
                    field: "sinter_surface_area_cm2",
                    value: node.sinter_surface_area_cm2,
                });
            }
            if !(1..=120).contains(&node.kapitza_boundary_drop_mk) {
                return Err(SnkxError::SinterOutOfBounds {
                    index,
                    field: "kapitza_boundary_drop_mk",
                    value: node.kapitza_boundary_drop_mk,
                });
            }

            sum_cond += u64::from(node.thermal_conductance_ppm);
            sum_match += u64::from(node.kapitza_match_stability_ppm);
            sum_iso += u64::from(node.boundary_isolation_db_x100);
            sum_eq += u64::from(node.mixing_equilibrium_ppm);
            sum_area += u64::from(node.sinter_surface_area_cm2);
            sum_drop += u64::from(node.kapitza_boundary_drop_mk);
        }

        let count = nodes.len() as u64;
        Ok(SnkxValidatedBatch {
            profile_id,
            epoch,
            evaluated_exchangers_count: nodes.len() as u32,
            mean_thermal_conductance_ppm: (sum_cond / count) as u32,
            mean_kapitza_match_stability_ppm: (sum_match / count) as u32,
            mean_boundary_isolation_db_x100: (sum_iso / count) as u32,
            mean_mixing_equilibrium_ppm: (sum_eq / count) as u32,
            mean_sinter_surface_area_cm2: (sum_area / count) as u32,
            mean_kapitza_boundary_drop_mk: (sum_drop / count) as u32,
            sinter_merkle_root: derive_merkle_root_snkx(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnkxDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnkxValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnkxDescriptor, SnkxError> {
        if execution_latency_ns > MAX_SNKX_LATENCY_NS {
            return Err(SnkxError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNKX_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snkx(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_exchangers_count,
            [
                batch.mean_thermal_conductance_ppm,
                batch.mean_kapitza_match_stability_ppm,
                batch.mean_boundary_isolation_db_x100,
                batch.mean_mixing_equilibrium_ppm,
                batch.mean_sinter_surface_area_cm2,
                batch.mean_kapitza_boundary_drop_mk,
            ],
            execution_latency_ns,
            &batch.sinter_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snkx(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.sinter_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnkxDescriptor {
            magic: SNKX_MAGIC,
            version: SNKX_WIRE_VERSION,
            flags: SNKX_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_exchangers_count: batch.evaluated_exchangers_count,
            mean_thermal_conductance_ppm: batch.mean_thermal_conductance_ppm,
            mean_kapitza_match_stability_ppm: batch.mean_kapitza_match_stability_ppm,
            mean_boundary_isolation_db_x100: batch.mean_boundary_isolation_db_x100,
            mean_mixing_equilibrium_ppm: batch.mean_mixing_equilibrium_ppm,
            mean_sinter_surface_area_cm2: batch.mean_sinter_surface_area_cm2,
            mean_kapitza_boundary_drop_mk: batch.mean_kapitza_boundary_drop_mk,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            sinter_merkle_root: batch.sinter_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snkx_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnkxDescriptor,
        nodes: &[SnkxKapitzaSinterNode],
    ) -> Result<[u8; SNKX_DESCRIPTOR_BYTES], SnkxError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnkxError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnkxDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnkxKapitzaSinterNode],
        execution_latency_ns: u64,
    ) -> Result<(SnkxDescriptor, [u8; SNKX_DESCRIPTOR_BYTES]), SnkxError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a Kapitza sinter telemetry node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snkx_node(index: u32, epoch: u32) -> SnkxKapitzaSinterNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNKXNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnkxKapitzaSinterNode {
        sinter_node_id: index + 1,
        thermal_conductance_ppm: 997_700 + (index * 19 + epoch * 7) % 2_100,
        kapitza_match_stability_ppm: 998_300 + (index * 17 + epoch * 5) % 1_550,
        boundary_isolation_db_x100: 4_180 + (index * 51 + epoch * 21) % 1_450,
        mixing_equilibrium_ppm: 996_850 + (index * 23 + epoch * 11) % 2_900,
        sinter_surface_area_cm2: 180 + (index * 65 + epoch * 25) % 1_100,
        kapitza_boundary_drop_mk: 4 + (index * 3 + epoch * 2) % 48,
        sinter_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnkxKapitzaSinterEngine {
        SnkxKapitzaSinterEngine::new(
            blake3_hash(b"SNKX-UNIT-MAC-KEY"),
            blake3_hash(b"SNKX-UNIT-TX-HGEI"),
            blake3_hash(b"SNKX-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snkx_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnkxDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_FINE_SILVER_SINTER_MIXING,
            PROFILE_STEP_GRADED_KAPITZA_BRIDGE,
            PROFILE_SUPERFLUID_HE4_COLD_FINGER,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnkxKapitzaSinterNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snkx_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNKX_LATENCY_NS
            } else {
                205_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 361 SNKX latch must succeed");
            assert_eq!(desc.magic, SNKX_MAGIC);
            assert_eq!(desc.version, SNKX_WIRE_VERSION);
            assert_eq!(desc.flags, SNKX_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnkxDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snkx_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snkx_node(0, 1)]),
            Err(SnkxError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_FINE_SILVER_SINTER_MIXING, 1, &[]),
            Err(SnkxError::EmptySinterNodeSet)
        ));

        let mut low_cond = vec![make_test_snkx_node(0, 1), make_test_snkx_node(1, 1)];
        low_cond[1].thermal_conductance_ppm = MIN_SNKX_THERMAL_CONDUCTANCE_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_STEP_GRADED_KAPITZA_BRIDGE, 1, &low_cond, 140_000),
            Err(SnkxError::ThresholdBelowMinimum {
                index: 1,
                field: "thermal_conductance_ppm",
                ..
            })
        ));

        let mut low_iso = vec![make_test_snkx_node(0, 1)];
        low_iso[0].boundary_isolation_db_x100 = MIN_SNKX_BOUNDARY_ISOLATION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_SUPERFLUID_HE4_COLD_FINGER, 1, &low_iso, 140_000),
            Err(SnkxError::ThresholdBelowMinimum {
                field: "boundary_isolation_db_x100",
                ..
            })
        ));

        let mut high_drop = vec![make_test_snkx_node(0, 1)];
        high_drop[0].kapitza_boundary_drop_mk = 121;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_SUPERFLUID_HE4_COLD_FINGER, 1, &high_drop, 140_000),
            Err(SnkxError::SinterOutOfBounds {
                field: "kapitza_boundary_drop_mk",
                ..
            })
        ));

        let good = vec![make_test_snkx_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_FINE_SILVER_SINTER_MIXING,
                1,
                &good,
                MAX_SNKX_LATENCY_NS + 1
            ),
            Err(SnkxError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnkxDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnkxError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snkx_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snkx_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snkx(&single),
            derive_merkle_root_snkx(&single)
        );
        let five: Vec<SnkxKapitzaSinterNode> =
            (0..5).map(|idx| make_test_snkx_node(idx, 3)).collect();
        let eight: Vec<SnkxKapitzaSinterNode> =
            (0..8).map(|idx| make_test_snkx_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snkx(&five);
        let r8 = derive_merkle_root_snkx(&eight);
        assert_ne!(r5, derive_merkle_root_snkx(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snkx(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snkx(&[]),
            blake3_hash(b"SNKX-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snkx_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snkx_node(0, 1);
        n.thermal_conductance_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_FINE_SILVER_SINTER_MIXING, 1, &[n]),
            Err(SnkxError::SinterOutOfBounds {
                field: "thermal_conductance_ppm",
                ..
            })
        ));

        let mut n = make_test_snkx_node(0, 1);
        n.kapitza_match_stability_ppm = MIN_SNKX_KAPITZA_MATCH_STABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_FINE_SILVER_SINTER_MIXING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnkxError::ThresholdBelowMinimum {
                field: "kapitza_match_stability_ppm",
                ..
            })
        ));
        n.kapitza_match_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_FINE_SILVER_SINTER_MIXING, 1, &[n]),
            Err(SnkxError::SinterOutOfBounds {
                field: "kapitza_match_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_snkx_node(0, 1);
        n.boundary_isolation_db_x100 = 6_601;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_FINE_SILVER_SINTER_MIXING, 1, &[n]),
            Err(SnkxError::SinterOutOfBounds {
                field: "boundary_isolation_db_x100",
                ..
            })
        ));

        let mut n = make_test_snkx_node(0, 1);
        n.mixing_equilibrium_ppm = MIN_SNKX_MIXING_EQUILIBRIUM_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_FINE_SILVER_SINTER_MIXING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnkxError::ThresholdBelowMinimum {
                field: "mixing_equilibrium_ppm",
                ..
            })
        ));
        n.mixing_equilibrium_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_FINE_SILVER_SINTER_MIXING, 1, &[n]),
            Err(SnkxError::SinterOutOfBounds {
                field: "mixing_equilibrium_ppm",
                ..
            })
        ));

        let mut n = make_test_snkx_node(0, 1);
        n.sinter_surface_area_cm2 = 9;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_FINE_SILVER_SINTER_MIXING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnkxError::SinterOutOfBounds {
                field: "sinter_surface_area_cm2",
                ..
            })
        ));
        n.sinter_surface_area_cm2 = 2_401;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_FINE_SILVER_SINTER_MIXING, 1, &[n]),
            Err(SnkxError::SinterOutOfBounds {
                field: "sinter_surface_area_cm2",
                ..
            })
        ));

        let mut n = make_test_snkx_node(0, 1);
        n.kapitza_boundary_drop_mk = 0;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_FINE_SILVER_SINTER_MIXING, 1, &[n]),
            Err(SnkxError::SinterOutOfBounds {
                field: "kapitza_boundary_drop_mk",
                ..
            })
        ));

        let nodes = vec![make_test_snkx_node(0, 1), make_test_snkx_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_STEP_GRADED_KAPITZA_BRIDGE, 1, &nodes, 230_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNKX");
        assert_eq!(wire[4], SNKX_WIRE_VERSION);
        assert_eq!(wire[5], SNKX_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_STEP_GRADED_KAPITZA_BRIDGE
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
        assert_eq!(&wire[112..144], &desc.sinter_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnkxDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn snkx_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnkxKapitzaSinterNode {
            sinter_node_id: 1,
            thermal_conductance_ppm: MIN_SNKX_THERMAL_CONDUCTANCE_PPM,
            kapitza_match_stability_ppm: MIN_SNKX_KAPITZA_MATCH_STABILITY_PPM,
            boundary_isolation_db_x100: MIN_SNKX_BOUNDARY_ISOLATION_DB_X100,
            mixing_equilibrium_ppm: MIN_SNKX_MIXING_EQUILIBRIUM_PPM,
            sinter_surface_area_cm2: 10,
            kapitza_boundary_drop_mk: 1,
            sinter_telemetry_digest: blake3_hash(b"MIN-KAPITZA-SINTER"),
        };
        let max_node = SnkxKapitzaSinterNode {
            sinter_node_id: 2,
            thermal_conductance_ppm: 1_000_000,
            kapitza_match_stability_ppm: 1_000_000,
            boundary_isolation_db_x100: 6_600,
            mixing_equilibrium_ppm: 1_000_000,
            sinter_surface_area_cm2: 2_400,
            kapitza_boundary_drop_mk: 120,
            sinter_telemetry_digest: blake3_hash(b"MAX-KAPITZA-SINTER"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_SUPERFLUID_HE4_COLD_FINGER,
                1,
                &[min_node, max_node],
                MAX_SNKX_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_thermal_conductance_ppm, 997_500);
        assert_eq!(desc.mean_kapitza_match_stability_ppm, 998_000);
        assert_eq!(desc.mean_boundary_isolation_db_x100, 5_075);
        assert_eq!(desc.mean_mixing_equilibrium_ppm, 997_000);
        assert_eq!(desc.mean_sinter_surface_area_cm2, 1_205);
        assert_eq!(desc.mean_kapitza_boundary_drop_mk, 60);
        assert_eq!(desc.execution_latency_ns, MAX_SNKX_LATENCY_NS);
    }
}
