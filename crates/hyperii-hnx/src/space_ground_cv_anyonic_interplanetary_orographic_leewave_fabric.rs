#![forbid(unsafe_code)]

//! Stage 388 (`HAOP`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Orographic Mountain-Lee-Wave &
//! Standing Rotor Clear-Air Turbulence Compensation Mesh Fabric (`ADR-619`,
//! `CONF-370`, Chapter 372).
//!
//! Enforces mountain-lee-wave Strehl phase lock, standing rotor shear rejection,
//! ridgeline optical link margins, tomographic phase-conjugation fidelity, vertical
//! updraft velocity and lee wavelength bounds, and `< 10.00 ms` SLO gates over
//! canonical 240-byte wire frames authenticated with keyed BLAKE3 MACs under
//! `HYPERII-V3-HAOP-OROGRAPHIC-LEEWAVE-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 388 (`HAOP`).
pub const HAOP_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x50];
/// Wire protocol version for Stage 388 descriptors.
pub const HAOP_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaopDescriptor`].
pub const HAOP_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 388 descriptors.
pub const HAOP_FLAG_LEEWAVE_PHASE_CONJUGATED: u8 = 0x01;
pub const HAOP_FLAG_ROTOR_SHEAR_NULLIFIED: u8 = 0x02;
pub const HAOP_FLAG_RIDGELINE_HANDOFF_ARMED: u8 = 0x04;
pub const HAOP_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAOP_DEFAULT_FLAGS: u8 = HAOP_FLAG_LEEWAVE_PHASE_CONJUGATED
    | HAOP_FLAG_ROTOR_SHEAR_NULLIFIED
    | HAOP_FLAG_RIDGELINE_HANDOFF_ARMED
    | HAOP_FLAG_PQ_AUTHENTICATED;

/// Supported orographic lee-wave & standing rotor compensation profiles.
pub const PROFILE_OROG_TOMOGRAPHIC_PHASE_CONJ: u16 = 0x0201;
pub const PROFILE_ROTOR_EDDY_FEEDFORWARD_AO: u16 = 0x0202;
pub const PROFILE_DOWNWIND_RIDGE_DIVERSITY_MESH: u16 = 0x0203;

/// Maximum permitted orographic lee-wave fabric execution latency (10.00 ms).
pub const MAX_HAOP_LATENCY_NS: u64 = 10_000_000;
/// Minimum required lee-wave Strehl phase lock (0.995000 = 995,000 ppm).
pub const MIN_HAOP_LEEWAVE_STREHL_LOCK_PPM: u32 = 995_000;
/// Minimum required rotor-zone shear rejection (0.996000 = 996,000 ppm).
pub const MIN_HAOP_ROTOR_SHEAR_REJECTION_PPM: u32 = 996_000;
/// Minimum required ridgeline optical link margin (31.50 dB = 3,150 x100).
pub const MIN_HAOP_RIDGELINE_LINK_MARGIN_DB_X100: u32 = 3_150;
/// Minimum required tomographic phase-conjugation fidelity (0.994000 = 994,000 ppm).
pub const MIN_HAOP_PHASE_CONJUGATION_FIDELITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 388 keyed MACs.
pub const HAOP_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAOP-OROGRAPHIC-LEEWAVE-V1";

/// Error variants surfaced by Stage 388 orographic lee-wave compensation engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaopError {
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
    EmptyLeewaveNodeSet,
    LeewaveOutOfBounds {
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

impl fmt::Display for HaopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAOP descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAOP magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAOP wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAOP flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HAOP profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HAOP non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyLeewaveNodeSet => {
                write!(f, "HAOP orographic lee-wave node slice must not be empty")
            }
            Self::LeewaveOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HAOP lee-wave node {index} field `{field}` out of bounds: {value}"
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
                    "HAOP lee-wave node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAOP latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAOP orographic lee-wave Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAOP telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAOP latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAOP keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HaopError {}

/// Single orographic mountain-lee-wave & standing rotor optical telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaopOrographicLeewaveNode {
    pub terminal_node_id: u32,
    pub leewave_strehl_lock_ppm: u32,
    pub rotor_shear_rejection_ppm: u32,
    pub ridgeline_link_margin_db_x100: u32,
    pub phase_conjugation_fidelity_ppm: u32,
    pub vertical_updraft_dm_s: u32,
    pub leewave_wavelength_hm: u32,
    pub leewave_telemetry_digest: [u8; 32],
}

impl HaopOrographicLeewaveNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAOPLEAF");
        buf[8..12].copy_from_slice(&self.terminal_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.leewave_strehl_lock_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.rotor_shear_rejection_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.ridgeline_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.phase_conjugation_fidelity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.vertical_updraft_dm_s.to_le_bytes());
        buf[32..36].copy_from_slice(&self.leewave_wavelength_hm.to_le_bytes());
        buf[36..68].copy_from_slice(&self.leewave_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 388 (`HAOP`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaopDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_leewave_strehl_lock_ppm: u32,
    pub mean_rotor_shear_rejection_ppm: u32,
    pub mean_ridgeline_link_margin_db_x100: u32,
    pub mean_phase_conjugation_fidelity_ppm: u32,
    pub mean_vertical_updraft_dm_s: u32,
    pub mean_leewave_wavelength_hm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub leewave_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaopDescriptor>() == HAOP_DESCRIPTOR_BYTES);

/// Validated orographic lee-wave optical compensation batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaopValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_leewave_strehl_lock_ppm: u32,
    pub mean_rotor_shear_rejection_ppm: u32,
    pub mean_ridgeline_link_margin_db_x100: u32,
    pub mean_phase_conjugation_fidelity_ppm: u32,
    pub mean_vertical_updraft_dm_s: u32,
    pub mean_leewave_wavelength_hm: u32,
    pub leewave_merkle_root: [u8; 32],
}

/// Validates whether a Stage 388 orographic lee-wave profile identifier is supported.
#[must_use]
pub const fn is_valid_haop_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_OROG_TOMOGRAPHIC_PHASE_CONJ
            | PROFILE_ROTOR_EDDY_FEEDFORWARD_AO
            | PROFILE_DOWNWIND_RIDGE_DIVERSITY_MESH
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over lee-wave nodes.
#[must_use]
pub fn derive_merkle_root_haop(nodes: &[HaopOrographicLeewaveNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAOP-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(HaopOrographicLeewaveNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAOP");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over lee-wave means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haop(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    leewave_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAOP-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(leewave_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haop(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    leewave_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAOP-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(leewave_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAOP_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haop_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAOP_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haop_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaopError> {
    if value > max_allowed {
        return Err(HaopError::LeewaveOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaopError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HaopDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAOP_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAOP_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_leewave_strehl_lock_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_rotor_shear_rejection_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_ridgeline_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_phase_conjugation_fidelity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_vertical_updraft_dm_s.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_leewave_wavelength_hm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.leewave_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HaopError> {
        if bytes.len() != HAOP_DESCRIPTOR_BYTES {
            return Err(HaopError::InvalidLength {
                expected: HAOP_DESCRIPTOR_BYTES,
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
        let mean_leewave_strehl_lock_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_rotor_shear_rejection_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_ridgeline_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_phase_conjugation_fidelity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_vertical_updraft_dm_s =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_leewave_wavelength_hm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut leewave_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        leewave_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_leewave_strehl_lock_ppm,
            mean_rotor_shear_rejection_ppm,
            mean_ridgeline_link_margin_db_x100,
            mean_phase_conjugation_fidelity_ppm,
            mean_vertical_updraft_dm_s,
            mean_leewave_wavelength_hm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            leewave_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 388 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaopOrographicLeewaveNode]>,
    ) -> Result<Self, HaopError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAOP_MAGIC {
            return Err(HaopError::InvalidMagic(desc.magic));
        }
        if desc.version != HAOP_WIRE_VERSION {
            return Err(HaopError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAOP_DEFAULT_FLAGS {
            return Err(HaopError::InvalidFlags(desc.flags));
        }
        if !is_valid_haop_profile(desc.profile_id) {
            return Err(HaopError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HaopError::EmptyLeewaveNodeSet);
        }
        if desc.execution_latency_ns > MAX_HAOP_LATENCY_NS {
            return Err(HaopError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAOP_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HaopError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_haop(nodes);
            if desc.leewave_merkle_root != expected_merkle {
                return Err(HaopError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haop(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_leewave_strehl_lock_ppm,
                desc.mean_rotor_shear_rejection_ppm,
                desc.mean_ridgeline_link_margin_db_x100,
                desc.mean_phase_conjugation_fidelity_ppm,
                desc.mean_vertical_updraft_dm_s,
                desc.mean_leewave_wavelength_hm,
            ],
            desc.execution_latency_ns,
            &desc.leewave_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaopError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haop(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.leewave_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaopError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haop_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaopError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 388 Orographic Lee-Wave Optical Compensation Fabric.
#[derive(Debug, Clone)]
pub struct HaopOrographicLeewaveEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaopOrographicLeewaveEngine {
    /// Initializes a new orographic lee-wave engine with genesis root `HAOP-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAOP-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, lee-wave bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaopOrographicLeewaveNode],
    ) -> Result<HaopValidatedBatch, HaopError> {
        if !is_valid_haop_profile(profile_id) {
            return Err(HaopError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaopError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaopError::EmptyLeewaveNodeSet);
        }

        let mut sum_str: u64 = 0;
        let mut sum_rot: u64 = 0;
        let mut sum_mrg: u64 = 0;
        let mut sum_con: u64 = 0;
        let mut sum_upd: u64 = 0;
        let mut sum_wvl: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haop_min_bound(
                index,
                "leewave_strehl_lock_ppm",
                node.leewave_strehl_lock_ppm,
                MIN_HAOP_LEEWAVE_STREHL_LOCK_PPM,
                1_000_000,
            )?;
            check_haop_min_bound(
                index,
                "rotor_shear_rejection_ppm",
                node.rotor_shear_rejection_ppm,
                MIN_HAOP_ROTOR_SHEAR_REJECTION_PPM,
                1_000_000,
            )?;
            check_haop_min_bound(
                index,
                "ridgeline_link_margin_db_x100",
                node.ridgeline_link_margin_db_x100,
                MIN_HAOP_RIDGELINE_LINK_MARGIN_DB_X100,
                7_600,
            )?;
            check_haop_min_bound(
                index,
                "phase_conjugation_fidelity_ppm",
                node.phase_conjugation_fidelity_ppm,
                MIN_HAOP_PHASE_CONJUGATION_FIDELITY_PPM,
                1_000_000,
            )?;
            if !(10..=380).contains(&node.vertical_updraft_dm_s) {
                return Err(HaopError::LeewaveOutOfBounds {
                    index,
                    field: "vertical_updraft_dm_s",
                    value: node.vertical_updraft_dm_s,
                });
            }
            if !(25..=450).contains(&node.leewave_wavelength_hm) {
                return Err(HaopError::LeewaveOutOfBounds {
                    index,
                    field: "leewave_wavelength_hm",
                    value: node.leewave_wavelength_hm,
                });
            }

            sum_str += u64::from(node.leewave_strehl_lock_ppm);
            sum_rot += u64::from(node.rotor_shear_rejection_ppm);
            sum_mrg += u64::from(node.ridgeline_link_margin_db_x100);
            sum_con += u64::from(node.phase_conjugation_fidelity_ppm);
            sum_upd += u64::from(node.vertical_updraft_dm_s);
            sum_wvl += u64::from(node.leewave_wavelength_hm);
        }

        let count = nodes.len() as u64;
        Ok(HaopValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_leewave_strehl_lock_ppm: (sum_str / count) as u32,
            mean_rotor_shear_rejection_ppm: (sum_rot / count) as u32,
            mean_ridgeline_link_margin_db_x100: (sum_mrg / count) as u32,
            mean_phase_conjugation_fidelity_ppm: (sum_con / count) as u32,
            mean_vertical_updraft_dm_s: (sum_upd / count) as u32,
            mean_leewave_wavelength_hm: (sum_wvl / count) as u32,
            leewave_merkle_root: derive_merkle_root_haop(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HaopDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaopValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaopDescriptor, HaopError> {
        if execution_latency_ns > MAX_HAOP_LATENCY_NS {
            return Err(HaopError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOP_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haop(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_leewave_strehl_lock_ppm,
                batch.mean_rotor_shear_rejection_ppm,
                batch.mean_ridgeline_link_margin_db_x100,
                batch.mean_phase_conjugation_fidelity_ppm,
                batch.mean_vertical_updraft_dm_s,
                batch.mean_leewave_wavelength_hm,
            ],
            execution_latency_ns,
            &batch.leewave_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haop(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.leewave_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaopDescriptor {
            magic: HAOP_MAGIC,
            version: HAOP_WIRE_VERSION,
            flags: HAOP_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_leewave_strehl_lock_ppm: batch.mean_leewave_strehl_lock_ppm,
            mean_rotor_shear_rejection_ppm: batch.mean_rotor_shear_rejection_ppm,
            mean_ridgeline_link_margin_db_x100: batch.mean_ridgeline_link_margin_db_x100,
            mean_phase_conjugation_fidelity_ppm: batch.mean_phase_conjugation_fidelity_ppm,
            mean_vertical_updraft_dm_s: batch.mean_vertical_updraft_dm_s,
            mean_leewave_wavelength_hm: batch.mean_leewave_wavelength_hm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            leewave_merkle_root: batch.leewave_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haop_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HaopDescriptor,
        nodes: &[HaopOrographicLeewaveNode],
    ) -> Result<[u8; HAOP_DESCRIPTOR_BYTES], HaopError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HaopError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HaopDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HaopOrographicLeewaveNode],
        execution_latency_ns: u64,
    ) -> Result<(HaopDescriptor, [u8; HAOP_DESCRIPTOR_BYTES]), HaopError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing an orographic lee-wave optical node for tests and CLI sweeps.
#[must_use]
pub fn make_test_haop_node(index: u32, epoch: u32) -> HaopOrographicLeewaveNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HAOPNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HaopOrographicLeewaveNode {
        terminal_node_id: index + 1,
        leewave_strehl_lock_ppm: 997_620 + (index * 19 + epoch * 7) % 2_180,
        rotor_shear_rejection_ppm: 998_310 + (index * 17 + epoch * 5) % 1_490,
        ridgeline_link_margin_db_x100: 4_110 + (index * 49 + epoch * 23) % 1_750,
        phase_conjugation_fidelity_ppm: 996_840 + (index * 23 + epoch * 11) % 2_860,
        vertical_updraft_dm_s: 25 + (index * 17 + epoch * 9) % 180,
        leewave_wavelength_hm: 48 + (index * 19 + epoch * 13) % 210,
        leewave_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaopOrographicLeewaveEngine {
        HaopOrographicLeewaveEngine::new(
            blake3_hash(b"HAOP-UNIT-MAC-KEY"),
            blake3_hash(b"HAOP-UNIT-TX-HGEI"),
            blake3_hash(b"HAOP-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haop_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HaopDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_OROG_TOMOGRAPHIC_PHASE_CONJ,
            PROFILE_ROTOR_EDDY_FEEDFORWARD_AO,
            PROFILE_DOWNWIND_RIDGE_DIVERSITY_MESH,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaopOrographicLeewaveNode> = (0..(3 + step as u32))
                .map(|idx| make_test_haop_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HAOP_LATENCY_NS
            } else {
                195_000 + (step as u64) * 30_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 388 HAOP latch must succeed");
            assert_eq!(desc.magic, HAOP_MAGIC);
            assert_eq!(desc.version, HAOP_WIRE_VERSION);
            assert_eq!(desc.flags, HAOP_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HaopDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn haop_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xBBBB, 1, &[make_test_haop_node(0, 1)]),
            Err(HaopError::UnknownProfile(0xBBBB))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_OROG_TOMOGRAPHIC_PHASE_CONJ, 1, &[]),
            Err(HaopError::EmptyLeewaveNodeSet)
        ));

        let mut low_strehl = vec![make_test_haop_node(0, 1), make_test_haop_node(1, 1)];
        low_strehl[1].leewave_strehl_lock_ppm = MIN_HAOP_LEEWAVE_STREHL_LOCK_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_ROTOR_EDDY_FEEDFORWARD_AO, 1, &low_strehl, 160_000),
            Err(HaopError::ThresholdBelowMinimum {
                index: 1,
                field: "leewave_strehl_lock_ppm",
                ..
            })
        ));

        let mut low_rot = vec![make_test_haop_node(0, 1)];
        low_rot[0].rotor_shear_rejection_ppm = MIN_HAOP_ROTOR_SHEAR_REJECTION_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_DOWNWIND_RIDGE_DIVERSITY_MESH, 1, &low_rot, 160_000),
            Err(HaopError::ThresholdBelowMinimum {
                field: "rotor_shear_rejection_ppm",
                ..
            })
        ));

        let mut high_wvl = vec![make_test_haop_node(0, 1)];
        high_wvl[0].leewave_wavelength_hm = 451;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_DOWNWIND_RIDGE_DIVERSITY_MESH, 1, &high_wvl, 160_000),
            Err(HaopError::LeewaveOutOfBounds {
                field: "leewave_wavelength_hm",
                ..
            })
        ));

        let good = vec![make_test_haop_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_OROG_TOMOGRAPHIC_PHASE_CONJ,
                1,
                &good,
                MAX_HAOP_LATENCY_NS + 1
            ),
            Err(HaopError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HaopDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HaopError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn haop_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_haop_node(0, 3)];
        assert_eq!(
            derive_merkle_root_haop(&single),
            derive_merkle_root_haop(&single)
        );
        let five: Vec<HaopOrographicLeewaveNode> =
            (0..5).map(|idx| make_test_haop_node(idx, 3)).collect();
        let eight: Vec<HaopOrographicLeewaveNode> =
            (0..8).map(|idx| make_test_haop_node(idx, 3)).collect();
        let r5 = derive_merkle_root_haop(&five);
        let r8 = derive_merkle_root_haop(&eight);
        assert_ne!(r5, derive_merkle_root_haop(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_haop(&reversed), r5);
        assert_eq!(
            derive_merkle_root_haop(&[]),
            blake3_hash(b"HAOP-EMPTY-MERKLE")
        );
    }

    #[test]
    fn haop_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_haop_node(0, 1);
        n.leewave_strehl_lock_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_OROG_TOMOGRAPHIC_PHASE_CONJ, 1, &[n]),
            Err(HaopError::LeewaveOutOfBounds {
                field: "leewave_strehl_lock_ppm",
                ..
            })
        ));

        let mut n = make_test_haop_node(0, 1);
        n.rotor_shear_rejection_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_OROG_TOMOGRAPHIC_PHASE_CONJ, 1, &[n]),
            Err(HaopError::LeewaveOutOfBounds {
                field: "rotor_shear_rejection_ppm",
                ..
            })
        ));

        let mut n = make_test_haop_node(0, 1);
        n.ridgeline_link_margin_db_x100 = MIN_HAOP_RIDGELINE_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_OROG_TOMOGRAPHIC_PHASE_CONJ,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaopError::ThresholdBelowMinimum {
                field: "ridgeline_link_margin_db_x100",
                ..
            })
        ));
        n.ridgeline_link_margin_db_x100 = 7_601;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_OROG_TOMOGRAPHIC_PHASE_CONJ, 1, &[n]),
            Err(HaopError::LeewaveOutOfBounds {
                field: "ridgeline_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_haop_node(0, 1);
        n.phase_conjugation_fidelity_ppm = MIN_HAOP_PHASE_CONJUGATION_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_OROG_TOMOGRAPHIC_PHASE_CONJ,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaopError::ThresholdBelowMinimum {
                field: "phase_conjugation_fidelity_ppm",
                ..
            })
        ));
        n.phase_conjugation_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_OROG_TOMOGRAPHIC_PHASE_CONJ, 1, &[n]),
            Err(HaopError::LeewaveOutOfBounds {
                field: "phase_conjugation_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_haop_node(0, 1);
        n.vertical_updraft_dm_s = 9;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_OROG_TOMOGRAPHIC_PHASE_CONJ,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaopError::LeewaveOutOfBounds {
                field: "vertical_updraft_dm_s",
                ..
            })
        ));
        n.vertical_updraft_dm_s = 381;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_OROG_TOMOGRAPHIC_PHASE_CONJ, 1, &[n]),
            Err(HaopError::LeewaveOutOfBounds {
                field: "vertical_updraft_dm_s",
                ..
            })
        ));

        let mut n = make_test_haop_node(0, 1);
        n.leewave_wavelength_hm = 24;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_OROG_TOMOGRAPHIC_PHASE_CONJ, 1, &[n]),
            Err(HaopError::LeewaveOutOfBounds {
                field: "leewave_wavelength_hm",
                ..
            })
        ));

        let nodes = vec![make_test_haop_node(0, 1), make_test_haop_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_ROTOR_EDDY_FEEDFORWARD_AO, 1, &nodes, 230_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HAOP");
        assert_eq!(wire[4], HAOP_WIRE_VERSION);
        assert_eq!(wire[5], HAOP_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_ROTOR_EDDY_FEEDFORWARD_AO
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
        assert_eq!(&wire[112..144], &desc.leewave_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HaopDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn haop_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HaopOrographicLeewaveNode {
            terminal_node_id: 1,
            leewave_strehl_lock_ppm: MIN_HAOP_LEEWAVE_STREHL_LOCK_PPM,
            rotor_shear_rejection_ppm: MIN_HAOP_ROTOR_SHEAR_REJECTION_PPM,
            ridgeline_link_margin_db_x100: MIN_HAOP_RIDGELINE_LINK_MARGIN_DB_X100,
            phase_conjugation_fidelity_ppm: MIN_HAOP_PHASE_CONJUGATION_FIDELITY_PPM,
            vertical_updraft_dm_s: 10,
            leewave_wavelength_hm: 25,
            leewave_telemetry_digest: blake3_hash(b"MIN-LEEWAVE"),
        };
        let max_node = HaopOrographicLeewaveNode {
            terminal_node_id: 2,
            leewave_strehl_lock_ppm: 1_000_000,
            rotor_shear_rejection_ppm: 1_000_000,
            ridgeline_link_margin_db_x100: 7_600,
            phase_conjugation_fidelity_ppm: 1_000_000,
            vertical_updraft_dm_s: 380,
            leewave_wavelength_hm: 450,
            leewave_telemetry_digest: blake3_hash(b"MAX-LEEWAVE"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_DOWNWIND_RIDGE_DIVERSITY_MESH,
                1,
                &[min_node, max_node],
                MAX_HAOP_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_leewave_strehl_lock_ppm, 997_500);
        assert_eq!(desc.mean_rotor_shear_rejection_ppm, 998_000);
        assert_eq!(desc.mean_ridgeline_link_margin_db_x100, 5_375);
        assert_eq!(desc.mean_phase_conjugation_fidelity_ppm, 997_000);
        assert_eq!(desc.mean_vertical_updraft_dm_s, 195);
        assert_eq!(desc.mean_leewave_wavelength_hm, 237);
    }
}
