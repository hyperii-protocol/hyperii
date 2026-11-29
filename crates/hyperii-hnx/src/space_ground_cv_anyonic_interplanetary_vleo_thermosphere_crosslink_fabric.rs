#![forbid(unsafe_code)]

//! Stage 346 (`HANU` — ADR-577 / CONF-328 / Chapter 330):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Autonomous Upper-Thermosphere VLEO Constellation Crosslink &
//! Drag-Compensated Optical Hardening Mesh Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across upper-thermosphere VLEO optical crosslink nodes, a fixed
//! 240-byte zero-padding `#[repr(C)]` wire descriptor (`HANU`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-HANU-VLEO-THERMOSPHERE-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 346 (`HANU`).
pub const HANU_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x55];
/// Wire protocol version for Stage 346 descriptors.
pub const HANU_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HanuDescriptor`].
pub const HANU_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 346 descriptors.
pub const HANU_FLAG_DRAG_COMPENSATED: u8 = 0x01;
pub const HANU_FLAG_ATOMIC_OXYGEN_HARDENED: u8 = 0x02;
pub const HANU_FLAG_VLEO_MESH_LOCKED: u8 = 0x04;
pub const HANU_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANU_DEFAULT_FLAGS: u8 = HANU_FLAG_DRAG_COMPENSATED
    | HANU_FLAG_ATOMIC_OXYGEN_HARDENED
    | HANU_FLAG_VLEO_MESH_LOCKED
    | HANU_FLAG_PQ_AUTHENTICATED;

/// Supported upper-thermosphere VLEO crosslink & drag-compensated optical profiles.
pub const PROFILE_VLEO_DRAG_COMPENSATED_CROSSLINK: u16 = 0x0201;
pub const PROFILE_ATOMIC_OXYGEN_OPTICS_HANDOVER: u16 = 0x0202;
pub const PROFILE_THERMOSPHERIC_GRAVITY_WAVE_TRACK: u16 = 0x0203;

/// Maximum permitted VLEO crosslink engine execution latency (10.00 ms).
pub const MAX_HANU_LATENCY_NS: u64 = 10_000_000;
/// Minimum required thermosphere crosslink fidelity (0.995000 = 995,000 ppm).
pub const MIN_HANU_CROSSLINK_FIDELITY_PPM: u32 = 995_000;
/// Minimum required drag-compensated laser pointing stability (0.996000 = 996,000 ppm).
pub const MIN_HANU_DRAG_POINTING_PPM: u32 = 996_000;
/// Minimum required VLEO optical link margin (21.50 dB = 2,150 x100).
pub const MIN_HANU_LINK_MARGIN_DB_X100: u32 = 2_150;
/// Minimum required atomic-oxygen shroud optical transmissivity (0.994000 = 994,000 ppm).
pub const MIN_HANU_SHROUD_TRANSMISSIVITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 346 keyed MACs.
pub const HANU_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANU-VLEO-THERMOSPHERE-V1";

/// Error variants surfaced by Stage 346 VLEO crosslink synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HanuError {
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
    EmptyVleoNodeSet,
    VleoOutOfBounds {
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

impl fmt::Display for HanuError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANU byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HANU magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANU wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANU flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HANU VLEO profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HANU epoch {provided_epoch} (last latched: {last_epoch})"
            ),
            Self::EmptyVleoNodeSet => write!(f, "empty HANU VLEO crosslink node set"),
            Self::VleoOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HANU VLEO node {index} field `{field}` out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HANU VLEO node {index} field `{field}` = {value} below minimum {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANU latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "invalid HANU VLEO Merkle root"),
            Self::InvalidTelemetryDigest => write!(f, "invalid HANU telemetry digest"),
            Self::InvalidPostStateRoot => write!(f, "invalid HANU latched post-state root"),
            Self::InvalidMac => write!(f, "invalid HANU keyed BLAKE3 MAC"),
        }
    }
}

impl std::error::Error for HanuError {}

/// Per-node upper-thermosphere VLEO crosslink & drag-compensation telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanuVleoCrosslinkNode {
    pub vleo_node_id: u32,
    pub thermosphere_crosslink_fidelity_ppm: u32,
    pub drag_compensated_pointing_ppm: u32,
    pub vleo_optical_link_margin_db_x100: u32,
    pub ao_shroud_transmissivity_ppm: u32,
    pub orbital_altitude_km: u32,
    pub thermospheric_shear_mps: u32,
    pub vleo_telemetry_digest: [u8; 32],
}

impl HanuVleoCrosslinkNode {
    /// Deterministic BLAKE3 leaf hash representing this VLEO crosslink node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANULEAF");
        buf[8..12].copy_from_slice(&self.vleo_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.thermosphere_crosslink_fidelity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.drag_compensated_pointing_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.vleo_optical_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.ao_shroud_transmissivity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.orbital_altitude_km.to_le_bytes());
        buf[32..36].copy_from_slice(&self.thermospheric_shear_mps.to_le_bytes());
        buf[36..68].copy_from_slice(&self.vleo_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 346 (`HANU`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HanuDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_thermosphere_crosslink_fidelity_ppm: u32,
    pub mean_drag_compensated_pointing_ppm: u32,
    pub mean_vleo_optical_link_margin_db_x100: u32,
    pub mean_ao_shroud_transmissivity_ppm: u32,
    pub mean_orbital_altitude_km: u32,
    pub mean_thermospheric_shear_mps: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub vleo_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HanuDescriptor>() == HANU_DESCRIPTOR_BYTES);

/// Validated VLEO crosslink batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanuValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_thermosphere_crosslink_fidelity_ppm: u32,
    pub mean_drag_compensated_pointing_ppm: u32,
    pub mean_vleo_optical_link_margin_db_x100: u32,
    pub mean_ao_shroud_transmissivity_ppm: u32,
    pub mean_orbital_altitude_km: u32,
    pub mean_thermospheric_shear_mps: u32,
    pub vleo_merkle_root: [u8; 32],
}

/// Validates whether a Stage 346 VLEO crosslink profile identifier is supported.
#[must_use]
pub const fn is_valid_hanu_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_VLEO_DRAG_COMPENSATED_CROSSLINK
            | PROFILE_ATOMIC_OXYGEN_OPTICS_HANDOVER
            | PROFILE_THERMOSPHERIC_GRAVITY_WAVE_TRACK
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over VLEO crosslink nodes.
#[must_use]
pub fn derive_merkle_root_hanu(nodes: &[HanuVleoCrosslinkNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HANU-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(HanuVleoCrosslinkNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HANU");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over VLEO crosslink means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hanu(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    vleo_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HANU-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(vleo_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hanu(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    vleo_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HANU-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(vleo_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HANU_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hanu_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HANU_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_hanu_threshold_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HanuError> {
    if value > max_allowed {
        return Err(HanuError::VleoOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HanuError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HanuDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANU_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANU_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_thermosphere_crosslink_fidelity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_drag_compensated_pointing_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_vleo_optical_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_ao_shroud_transmissivity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_orbital_altitude_km.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_thermospheric_shear_mps.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.vleo_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HanuError> {
        if bytes.len() != HANU_DESCRIPTOR_BYTES {
            return Err(HanuError::InvalidLength {
                expected: HANU_DESCRIPTOR_BYTES,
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
        let mean_thermosphere_crosslink_fidelity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_drag_compensated_pointing_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_vleo_optical_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_ao_shroud_transmissivity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_orbital_altitude_km =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_thermospheric_shear_mps =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut vleo_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        vleo_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_thermosphere_crosslink_fidelity_ppm,
            mean_drag_compensated_pointing_ppm,
            mean_vleo_optical_link_margin_db_x100,
            mean_ao_shroud_transmissivity_ppm,
            mean_orbital_altitude_km,
            mean_thermospheric_shear_mps,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            vleo_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 346 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HanuVleoCrosslinkNode]>,
    ) -> Result<Self, HanuError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANU_MAGIC {
            return Err(HanuError::InvalidMagic(desc.magic));
        }
        if desc.version != HANU_WIRE_VERSION {
            return Err(HanuError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANU_DEFAULT_FLAGS {
            return Err(HanuError::InvalidFlags(desc.flags));
        }
        if !is_valid_hanu_profile(desc.profile_id) {
            return Err(HanuError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HanuError::EmptyVleoNodeSet);
        }
        if desc.execution_latency_ns > MAX_HANU_LATENCY_NS {
            return Err(HanuError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANU_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HanuError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hanu(nodes);
            if desc.vleo_merkle_root != expected_merkle {
                return Err(HanuError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hanu(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_thermosphere_crosslink_fidelity_ppm,
                desc.mean_drag_compensated_pointing_ppm,
                desc.mean_vleo_optical_link_margin_db_x100,
                desc.mean_ao_shroud_transmissivity_ppm,
                desc.mean_orbital_altitude_km,
                desc.mean_thermospheric_shear_mps,
            ],
            desc.execution_latency_ns,
            &desc.vleo_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HanuError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hanu(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.vleo_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HanuError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hanu_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HanuError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 346 Upper-Thermosphere VLEO Crosslink Fabric.
#[derive(Debug, Clone)]
pub struct HanuVleoCrosslinkEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HanuVleoCrosslinkEngine {
    /// Initializes a new VLEO crosslink engine with genesis root `HANU-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HANU-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, VLEO crosslink bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HanuVleoCrosslinkNode],
    ) -> Result<HanuValidatedBatch, HanuError> {
        if !is_valid_hanu_profile(profile_id) {
            return Err(HanuError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HanuError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HanuError::EmptyVleoNodeSet);
        }

        let mut sum_fid: u64 = 0;
        let mut sum_ptr: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_trans: u64 = 0;
        let mut sum_alt: u64 = 0;
        let mut sum_shear: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_hanu_threshold_bound(
                index,
                "thermosphere_crosslink_fidelity_ppm",
                node.thermosphere_crosslink_fidelity_ppm,
                MIN_HANU_CROSSLINK_FIDELITY_PPM,
                1_000_000,
            )?;
            check_hanu_threshold_bound(
                index,
                "drag_compensated_pointing_ppm",
                node.drag_compensated_pointing_ppm,
                MIN_HANU_DRAG_POINTING_PPM,
                1_000_000,
            )?;
            check_hanu_threshold_bound(
                index,
                "vleo_optical_link_margin_db_x100",
                node.vleo_optical_link_margin_db_x100,
                MIN_HANU_LINK_MARGIN_DB_X100,
                6_500,
            )?;
            check_hanu_threshold_bound(
                index,
                "ao_shroud_transmissivity_ppm",
                node.ao_shroud_transmissivity_ppm,
                MIN_HANU_SHROUD_TRANSMISSIVITY_PPM,
                1_000_000,
            )?;
            if !(180..=450).contains(&node.orbital_altitude_km) {
                return Err(HanuError::VleoOutOfBounds {
                    index,
                    field: "orbital_altitude_km",
                    value: node.orbital_altitude_km,
                });
            }
            if !(5..=1_200).contains(&node.thermospheric_shear_mps) {
                return Err(HanuError::VleoOutOfBounds {
                    index,
                    field: "thermospheric_shear_mps",
                    value: node.thermospheric_shear_mps,
                });
            }

            sum_fid += u64::from(node.thermosphere_crosslink_fidelity_ppm);
            sum_ptr += u64::from(node.drag_compensated_pointing_ppm);
            sum_margin += u64::from(node.vleo_optical_link_margin_db_x100);
            sum_trans += u64::from(node.ao_shroud_transmissivity_ppm);
            sum_alt += u64::from(node.orbital_altitude_km);
            sum_shear += u64::from(node.thermospheric_shear_mps);
        }

        let count = nodes.len() as u64;
        Ok(HanuValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_thermosphere_crosslink_fidelity_ppm: (sum_fid / count) as u32,
            mean_drag_compensated_pointing_ppm: (sum_ptr / count) as u32,
            mean_vleo_optical_link_margin_db_x100: (sum_margin / count) as u32,
            mean_ao_shroud_transmissivity_ppm: (sum_trans / count) as u32,
            mean_orbital_altitude_km: (sum_alt / count) as u32,
            mean_thermospheric_shear_mps: (sum_shear / count) as u32,
            vleo_merkle_root: derive_merkle_root_hanu(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HanuDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HanuValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HanuDescriptor, HanuError> {
        if execution_latency_ns > MAX_HANU_LATENCY_NS {
            return Err(HanuError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANU_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hanu(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_thermosphere_crosslink_fidelity_ppm,
                batch.mean_drag_compensated_pointing_ppm,
                batch.mean_vleo_optical_link_margin_db_x100,
                batch.mean_ao_shroud_transmissivity_ppm,
                batch.mean_orbital_altitude_km,
                batch.mean_thermospheric_shear_mps,
            ],
            execution_latency_ns,
            &batch.vleo_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hanu(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.vleo_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HanuDescriptor {
            magic: HANU_MAGIC,
            version: HANU_WIRE_VERSION,
            flags: HANU_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_thermosphere_crosslink_fidelity_ppm: batch
                .mean_thermosphere_crosslink_fidelity_ppm,
            mean_drag_compensated_pointing_ppm: batch.mean_drag_compensated_pointing_ppm,
            mean_vleo_optical_link_margin_db_x100: batch.mean_vleo_optical_link_margin_db_x100,
            mean_ao_shroud_transmissivity_ppm: batch.mean_ao_shroud_transmissivity_ppm,
            mean_orbital_altitude_km: batch.mean_orbital_altitude_km,
            mean_thermospheric_shear_mps: batch.mean_thermospheric_shear_mps,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            vleo_merkle_root: batch.vleo_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hanu_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HanuDescriptor,
        nodes: &[HanuVleoCrosslinkNode],
    ) -> Result<[u8; HANU_DESCRIPTOR_BYTES], HanuError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HanuError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HanuDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HanuVleoCrosslinkNode],
        execution_latency_ns: u64,
    ) -> Result<(HanuDescriptor, [u8; HANU_DESCRIPTOR_BYTES]), HanuError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a VLEO crosslink node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hanu_node(index: u32, epoch: u32) -> HanuVleoCrosslinkNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANUNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HanuVleoCrosslinkNode {
        vleo_node_id: index + 1,
        thermosphere_crosslink_fidelity_ppm: 997_650 + (index * 19 + epoch * 7) % 2_150,
        drag_compensated_pointing_ppm: 998_300 + (index * 17 + epoch * 5) % 1_600,
        vleo_optical_link_margin_db_x100: 2_890 + (index * 53 + epoch * 23) % 1_050,
        ao_shroud_transmissivity_ppm: 996_950 + (index * 23 + epoch * 11) % 2_850,
        orbital_altitude_km: 235 + (index * 17 + epoch * 7) % 175,
        thermospheric_shear_mps: 65 + (index * 31 + epoch * 13) % 480,
        vleo_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HanuVleoCrosslinkEngine {
        HanuVleoCrosslinkEngine::new(
            blake3_hash(b"HANU-UNIT-MAC-KEY"),
            blake3_hash(b"HANU-UNIT-TX-HGEI"),
            blake3_hash(b"HANU-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hanu_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HanuDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_VLEO_DRAG_COMPENSATED_CROSSLINK,
            PROFILE_ATOMIC_OXYGEN_OPTICS_HANDOVER,
            PROFILE_THERMOSPHERIC_GRAVITY_WAVE_TRACK,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HanuVleoCrosslinkNode> = (0..(3 + step as u32))
                .map(|idx| make_test_hanu_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HANU_LATENCY_NS
            } else {
                265_000 + (step as u64) * 30_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 346 HANU latch must succeed");
            assert_eq!(desc.magic, HANU_MAGIC);
            assert_eq!(desc.version, HANU_WIRE_VERSION);
            assert_eq!(desc.flags, HANU_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HanuDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hanu_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xBBBB, 1, &[make_test_hanu_node(0, 1)]),
            Err(HanuError::UnknownProfile(0xBBBB))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_VLEO_DRAG_COMPENSATED_CROSSLINK, 1, &[]),
            Err(HanuError::EmptyVleoNodeSet)
        ));

        let mut low_fid = vec![make_test_hanu_node(0, 1), make_test_hanu_node(1, 1)];
        low_fid[1].thermosphere_crosslink_fidelity_ppm = MIN_HANU_CROSSLINK_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_ATOMIC_OXYGEN_OPTICS_HANDOVER, 1, &low_fid, 140_000),
            Err(HanuError::ThresholdBelowMinimum {
                index: 1,
                field: "thermosphere_crosslink_fidelity_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_hanu_node(0, 1)];
        low_margin[0].vleo_optical_link_margin_db_x100 = MIN_HANU_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_THERMOSPHERIC_GRAVITY_WAVE_TRACK,
                1,
                &low_margin,
                140_000
            ),
            Err(HanuError::ThresholdBelowMinimum {
                field: "vleo_optical_link_margin_db_x100",
                ..
            })
        ));

        let mut high_shear = vec![make_test_hanu_node(0, 1)];
        high_shear[0].thermospheric_shear_mps = 1_201;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_THERMOSPHERIC_GRAVITY_WAVE_TRACK,
                1,
                &high_shear,
                140_000
            ),
            Err(HanuError::VleoOutOfBounds {
                field: "thermospheric_shear_mps",
                ..
            })
        ));

        let good = vec![make_test_hanu_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_VLEO_DRAG_COMPENSATED_CROSSLINK,
                1,
                &good,
                MAX_HANU_LATENCY_NS + 1
            ),
            Err(HanuError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HanuDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HanuError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hanu_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hanu_node(0, 3)];
        assert_eq!(
            derive_merkle_root_hanu(&single),
            derive_merkle_root_hanu(&single)
        );
        let five: Vec<HanuVleoCrosslinkNode> =
            (0..5).map(|idx| make_test_hanu_node(idx, 3)).collect();
        let eight: Vec<HanuVleoCrosslinkNode> =
            (0..8).map(|idx| make_test_hanu_node(idx, 3)).collect();
        let r5 = derive_merkle_root_hanu(&five);
        let r8 = derive_merkle_root_hanu(&eight);
        assert_ne!(r5, derive_merkle_root_hanu(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_hanu(&reversed), r5);
        assert_eq!(
            derive_merkle_root_hanu(&[]),
            blake3_hash(b"HANU-EMPTY-MERKLE")
        );
    }

    #[test]
    fn hanu_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_hanu_node(0, 1);
        n.thermosphere_crosslink_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_VLEO_DRAG_COMPENSATED_CROSSLINK, 1, &[n]),
            Err(HanuError::VleoOutOfBounds {
                field: "thermosphere_crosslink_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_hanu_node(0, 1);
        n.drag_compensated_pointing_ppm = MIN_HANU_DRAG_POINTING_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_VLEO_DRAG_COMPENSATED_CROSSLINK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanuError::ThresholdBelowMinimum {
                field: "drag_compensated_pointing_ppm",
                ..
            })
        ));
        n.drag_compensated_pointing_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_VLEO_DRAG_COMPENSATED_CROSSLINK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanuError::VleoOutOfBounds {
                field: "drag_compensated_pointing_ppm",
                ..
            })
        ));

        let mut n = make_test_hanu_node(0, 1);
        n.vleo_optical_link_margin_db_x100 = 6_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_VLEO_DRAG_COMPENSATED_CROSSLINK, 1, &[n]),
            Err(HanuError::VleoOutOfBounds {
                field: "vleo_optical_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_hanu_node(0, 1);
        n.ao_shroud_transmissivity_ppm = MIN_HANU_SHROUD_TRANSMISSIVITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_VLEO_DRAG_COMPENSATED_CROSSLINK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanuError::ThresholdBelowMinimum {
                field: "ao_shroud_transmissivity_ppm",
                ..
            })
        ));
        n.ao_shroud_transmissivity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_VLEO_DRAG_COMPENSATED_CROSSLINK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanuError::VleoOutOfBounds {
                field: "ao_shroud_transmissivity_ppm",
                ..
            })
        ));

        let mut n = make_test_hanu_node(0, 1);
        n.orbital_altitude_km = 179;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_VLEO_DRAG_COMPENSATED_CROSSLINK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanuError::VleoOutOfBounds {
                field: "orbital_altitude_km",
                ..
            })
        ));
        n.orbital_altitude_km = 451;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_VLEO_DRAG_COMPENSATED_CROSSLINK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanuError::VleoOutOfBounds {
                field: "orbital_altitude_km",
                ..
            })
        ));

        let mut n = make_test_hanu_node(0, 1);
        n.thermospheric_shear_mps = 4;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_VLEO_DRAG_COMPENSATED_CROSSLINK, 1, &[n]),
            Err(HanuError::VleoOutOfBounds {
                field: "thermospheric_shear_mps",
                ..
            })
        ));

        let nodes = vec![make_test_hanu_node(0, 1), make_test_hanu_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_ATOMIC_OXYGEN_OPTICS_HANDOVER, 1, &nodes, 260_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HANU");
        assert_eq!(wire[4], HANU_WIRE_VERSION);
        assert_eq!(wire[5], HANU_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_ATOMIC_OXYGEN_OPTICS_HANDOVER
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
            260_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.vleo_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HanuDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn hanu_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HanuVleoCrosslinkNode {
            vleo_node_id: 1,
            thermosphere_crosslink_fidelity_ppm: MIN_HANU_CROSSLINK_FIDELITY_PPM,
            drag_compensated_pointing_ppm: MIN_HANU_DRAG_POINTING_PPM,
            vleo_optical_link_margin_db_x100: MIN_HANU_LINK_MARGIN_DB_X100,
            ao_shroud_transmissivity_ppm: MIN_HANU_SHROUD_TRANSMISSIVITY_PPM,
            orbital_altitude_km: 180,
            thermospheric_shear_mps: 5,
            vleo_telemetry_digest: blake3_hash(b"MIN-VLEO-NODE"),
        };
        let max_node = HanuVleoCrosslinkNode {
            vleo_node_id: 2,
            thermosphere_crosslink_fidelity_ppm: 1_000_000,
            drag_compensated_pointing_ppm: 1_000_000,
            vleo_optical_link_margin_db_x100: 6_500,
            ao_shroud_transmissivity_ppm: 1_000_000,
            orbital_altitude_km: 450,
            thermospheric_shear_mps: 1_200,
            vleo_telemetry_digest: blake3_hash(b"MAX-VLEO-NODE"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_THERMOSPHERIC_GRAVITY_WAVE_TRACK,
                1,
                &[min_node, max_node],
                MAX_HANU_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_thermosphere_crosslink_fidelity_ppm, 997_500);
        assert_eq!(desc.mean_drag_compensated_pointing_ppm, 998_000);
        assert_eq!(desc.mean_vleo_optical_link_margin_db_x100, 4_325);
        assert_eq!(desc.mean_ao_shroud_transmissivity_ppm, 997_000);
        assert_eq!(desc.mean_orbital_altitude_km, 315);
        assert_eq!(desc.mean_thermospheric_shear_mps, 602);
        assert_eq!(desc.execution_latency_ns, MAX_HANU_LATENCY_NS);
    }
}
