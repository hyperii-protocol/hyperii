#![forbid(unsafe_code)]

//! Stage 324 (`HANI` — ADR-555 / CONF-306 / Chapter 308):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Autonomous Orbital All-Optical Photonic Switching & Quantum Memory
//! Buffer Arbitration Mesh Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across orbital photonic switching nodes, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`HANI`), keyed BLAKE3 authentication bound to
//! `HYPERII-V3-HANI-PHOTONIC-SWITCHING-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 324 (`HANI`).
pub const HANI_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x49];
/// Wire protocol version for Stage 324 descriptors.
pub const HANI_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaniDescriptor`].
pub const HANI_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 324 descriptors.
pub const HANI_FLAG_PHOTONIC_FABRIC_LOCKED: u8 = 0x01;
pub const HANI_FLAG_QUANTUM_MEMORY_SYNCHRONIZED: u8 = 0x02;
pub const HANI_FLAG_WAVELENGTH_ROUTED: u8 = 0x04;
pub const HANI_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANI_DEFAULT_FLAGS: u8 = HANI_FLAG_PHOTONIC_FABRIC_LOCKED
    | HANI_FLAG_QUANTUM_MEMORY_SYNCHRONIZED
    | HANI_FLAG_WAVELENGTH_ROUTED
    | HANI_FLAG_PQ_AUTHENTICATED;

/// Supported orbital all-optical photonic switching & quantum buffer arbitration profiles.
pub const PROFILE_ALL_OPTICAL_PHOTONIC_CROSSCONNECT: u16 = 0x0201;
pub const PROFILE_QUANTUM_MEMORY_BUFFER_ARBITRATION: u16 = 0x0202;
pub const PROFILE_INTERPLANETARY_WAVELENGTH_BURST_MESH: u16 = 0x0203;

/// Maximum permitted photonic switching execution latency (10.00 ms).
pub const MAX_HANI_LATENCY_NS: u64 = 10_000_000;
/// Minimum required all-optical photonic switching fidelity (0.995000 = 995,000 ppm).
pub const MIN_HANI_SWITCH_FIDELITY_PPM: u32 = 995_000;
/// Minimum required quantum memory buffer coherence retention (0.994000 = 994,000 ppm).
pub const MIN_HANI_BUFFER_COHERENCE_PPM: u32 = 994_000;
/// Minimum required all-optical extinction ratio margin (19.00 dB = 1,900 x100).
pub const MIN_HANI_OPTICAL_EXTINCTION_DB_X100: u32 = 1_900;
/// Minimum required wavelength-division routing precision (0.993000 = 993,000 ppm).
pub const MIN_HANI_ROUTING_PRECISION_PPM: u32 = 993_000;
/// Minimum required photonic buffer handoff continuity (0.996000 = 996,000 ppm).
pub const MIN_HANI_BUFFER_CONTINUITY_PPM: u32 = 996_000;

/// Cryptographic domain separation string for Stage 324 keyed MACs.
pub const HANI_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANI-PHOTONIC-SWITCHING-V1";

/// Error variants surfaced by Stage 324 photonic switching routing and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaniError {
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
    EmptyPhotonicNodeSet,
    NodeOutOfBounds {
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

impl fmt::Display for HaniError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANI byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HANI magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANI wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANI flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HANI photonic switch profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HANI epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyPhotonicNodeSet => write!(f, "HANI photonic node set cannot be empty"),
            Self::NodeOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HANI node[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HANI node[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANI execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HANI photonic Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HANI telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HANI latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HANI keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for HaniError {}

/// Per-node orbital all-optical photonic switch & quantum memory buffer sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaniPhotonicSwitchNode {
    pub photonic_node_id: u32,
    pub photonic_switch_fidelity_ppm: u32,
    pub quantum_buffer_coherence_ppm: u32,
    pub all_optical_extinction_db_x100: u32,
    pub switch_reconfig_latency_ns: u32,
    pub wavelength_routing_precision_ppm: u32,
    pub optical_buffer_continuity_ppm: u32,
    pub photonic_route_digest: [u8; 32],
}

impl HaniPhotonicSwitchNode {
    /// Deterministic BLAKE3 leaf hash representing this orbital photonic switch node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANILEAF");
        buf[8..12].copy_from_slice(&self.photonic_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.photonic_switch_fidelity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.quantum_buffer_coherence_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.all_optical_extinction_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.switch_reconfig_latency_ns.to_le_bytes());
        buf[28..32].copy_from_slice(&self.wavelength_routing_precision_ppm.to_le_bytes());
        buf[32..36].copy_from_slice(&self.optical_buffer_continuity_ppm.to_le_bytes());
        buf[36..68].copy_from_slice(&self.photonic_route_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 324 (`HANI`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaniDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_photonic_switch_fidelity_ppm: u32,
    pub mean_quantum_buffer_coherence_ppm: u32,
    pub mean_all_optical_extinction_db_x100: u32,
    pub mean_switch_reconfig_latency_ns: u32,
    pub mean_wavelength_routing_precision_ppm: u32,
    pub mean_optical_buffer_continuity_ppm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub photonic_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaniDescriptor>() == HANI_DESCRIPTOR_BYTES);

/// Validated photonic switching node batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaniValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_photonic_switch_fidelity_ppm: u32,
    pub mean_quantum_buffer_coherence_ppm: u32,
    pub mean_all_optical_extinction_db_x100: u32,
    pub mean_switch_reconfig_latency_ns: u32,
    pub mean_wavelength_routing_precision_ppm: u32,
    pub mean_optical_buffer_continuity_ppm: u32,
    pub photonic_merkle_root: [u8; 32],
}

/// Validates whether a Stage 324 photonic switching profile identifier is supported.
#[must_use]
pub const fn is_valid_hani_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_ALL_OPTICAL_PHOTONIC_CROSSCONNECT
            | PROFILE_QUANTUM_MEMORY_BUFFER_ARBITRATION
            | PROFILE_INTERPLANETARY_WAVELENGTH_BURST_MESH
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over photonic nodes.
#[must_use]
pub fn derive_merkle_root_hani(nodes: &[HaniPhotonicSwitchNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HANI-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(HaniPhotonicSwitchNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HANI");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over photonic switch node means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hani(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    photonic_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HANI-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(photonic_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hani(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    photonic_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HANI-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(photonic_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HANI_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hani_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HANI_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_hani_threshold_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaniError> {
    if value > max_allowed {
        return Err(HaniError::NodeOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaniError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HaniDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANI_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANI_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_photonic_switch_fidelity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_quantum_buffer_coherence_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_all_optical_extinction_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_switch_reconfig_latency_ns.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_wavelength_routing_precision_ppm.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_optical_buffer_continuity_ppm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.photonic_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HaniError> {
        if bytes.len() != HANI_DESCRIPTOR_BYTES {
            return Err(HaniError::InvalidLength {
                expected: HANI_DESCRIPTOR_BYTES,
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
        let mean_photonic_switch_fidelity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_quantum_buffer_coherence_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_all_optical_extinction_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_switch_reconfig_latency_ns =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_wavelength_routing_precision_ppm =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_optical_buffer_continuity_ppm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut photonic_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        photonic_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_photonic_switch_fidelity_ppm,
            mean_quantum_buffer_coherence_ppm,
            mean_all_optical_extinction_db_x100,
            mean_switch_reconfig_latency_ns,
            mean_wavelength_routing_precision_ppm,
            mean_optical_buffer_continuity_ppm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            photonic_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 324 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaniPhotonicSwitchNode]>,
    ) -> Result<Self, HaniError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANI_MAGIC {
            return Err(HaniError::InvalidMagic(desc.magic));
        }
        if desc.version != HANI_WIRE_VERSION {
            return Err(HaniError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANI_DEFAULT_FLAGS {
            return Err(HaniError::InvalidFlags(desc.flags));
        }
        if !is_valid_hani_profile(desc.profile_id) {
            return Err(HaniError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HaniError::EmptyPhotonicNodeSet);
        }
        if desc.execution_latency_ns > MAX_HANI_LATENCY_NS {
            return Err(HaniError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANI_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HaniError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hani(nodes);
            if desc.photonic_merkle_root != expected_merkle {
                return Err(HaniError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hani(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_photonic_switch_fidelity_ppm,
                desc.mean_quantum_buffer_coherence_ppm,
                desc.mean_all_optical_extinction_db_x100,
                desc.mean_switch_reconfig_latency_ns,
                desc.mean_wavelength_routing_precision_ppm,
                desc.mean_optical_buffer_continuity_ppm,
            ],
            desc.execution_latency_ns,
            &desc.photonic_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaniError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hani(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.photonic_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaniError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hani_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaniError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 324 Orbital Photonic Switching & Quantum Buffer Arbitration.
#[derive(Debug, Clone)]
pub struct HaniPhotonicSwitchingEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaniPhotonicSwitchingEngine {
    /// Initializes a new photonic switching engine with genesis root `HANI-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HANI-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, photonic node bounds, and aggregates means.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaniPhotonicSwitchNode],
    ) -> Result<HaniValidatedBatch, HaniError> {
        if !is_valid_hani_profile(profile_id) {
            return Err(HaniError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaniError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaniError::EmptyPhotonicNodeSet);
        }

        let mut sum_switch: u64 = 0;
        let mut sum_coherence: u64 = 0;
        let mut sum_extinction: u64 = 0;
        let mut sum_reconfig: u64 = 0;
        let mut sum_routing: u64 = 0;
        let mut sum_continuity: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_hani_threshold_bound(
                index,
                "photonic_switch_fidelity_ppm",
                node.photonic_switch_fidelity_ppm,
                MIN_HANI_SWITCH_FIDELITY_PPM,
                1_000_000,
            )?;
            check_hani_threshold_bound(
                index,
                "quantum_buffer_coherence_ppm",
                node.quantum_buffer_coherence_ppm,
                MIN_HANI_BUFFER_COHERENCE_PPM,
                1_000_000,
            )?;
            check_hani_threshold_bound(
                index,
                "all_optical_extinction_db_x100",
                node.all_optical_extinction_db_x100,
                MIN_HANI_OPTICAL_EXTINCTION_DB_X100,
                5_500,
            )?;
            if !(15..=2_000).contains(&node.switch_reconfig_latency_ns) {
                return Err(HaniError::NodeOutOfBounds {
                    index,
                    field: "switch_reconfig_latency_ns",
                    value: node.switch_reconfig_latency_ns,
                });
            }
            check_hani_threshold_bound(
                index,
                "wavelength_routing_precision_ppm",
                node.wavelength_routing_precision_ppm,
                MIN_HANI_ROUTING_PRECISION_PPM,
                1_000_000,
            )?;
            check_hani_threshold_bound(
                index,
                "optical_buffer_continuity_ppm",
                node.optical_buffer_continuity_ppm,
                MIN_HANI_BUFFER_CONTINUITY_PPM,
                1_000_000,
            )?;

            sum_switch += u64::from(node.photonic_switch_fidelity_ppm);
            sum_coherence += u64::from(node.quantum_buffer_coherence_ppm);
            sum_extinction += u64::from(node.all_optical_extinction_db_x100);
            sum_reconfig += u64::from(node.switch_reconfig_latency_ns);
            sum_routing += u64::from(node.wavelength_routing_precision_ppm);
            sum_continuity += u64::from(node.optical_buffer_continuity_ppm);
        }

        let count = nodes.len() as u64;
        Ok(HaniValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_photonic_switch_fidelity_ppm: (sum_switch / count) as u32,
            mean_quantum_buffer_coherence_ppm: (sum_coherence / count) as u32,
            mean_all_optical_extinction_db_x100: (sum_extinction / count) as u32,
            mean_switch_reconfig_latency_ns: (sum_reconfig / count) as u32,
            mean_wavelength_routing_precision_ppm: (sum_routing / count) as u32,
            mean_optical_buffer_continuity_ppm: (sum_continuity / count) as u32,
            photonic_merkle_root: derive_merkle_root_hani(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HaniDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaniValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaniDescriptor, HaniError> {
        if execution_latency_ns > MAX_HANI_LATENCY_NS {
            return Err(HaniError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANI_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hani(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_photonic_switch_fidelity_ppm,
                batch.mean_quantum_buffer_coherence_ppm,
                batch.mean_all_optical_extinction_db_x100,
                batch.mean_switch_reconfig_latency_ns,
                batch.mean_wavelength_routing_precision_ppm,
                batch.mean_optical_buffer_continuity_ppm,
            ],
            execution_latency_ns,
            &batch.photonic_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hani(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.photonic_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaniDescriptor {
            magic: HANI_MAGIC,
            version: HANI_WIRE_VERSION,
            flags: HANI_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_photonic_switch_fidelity_ppm: batch.mean_photonic_switch_fidelity_ppm,
            mean_quantum_buffer_coherence_ppm: batch.mean_quantum_buffer_coherence_ppm,
            mean_all_optical_extinction_db_x100: batch.mean_all_optical_extinction_db_x100,
            mean_switch_reconfig_latency_ns: batch.mean_switch_reconfig_latency_ns,
            mean_wavelength_routing_precision_ppm: batch.mean_wavelength_routing_precision_ppm,
            mean_optical_buffer_continuity_ppm: batch.mean_optical_buffer_continuity_ppm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            photonic_merkle_root: batch.photonic_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hani_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HaniDescriptor,
        nodes: &[HaniPhotonicSwitchNode],
    ) -> Result<[u8; HANI_DESCRIPTOR_BYTES], HaniError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HaniError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HaniDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HaniPhotonicSwitchNode],
        execution_latency_ns: u64,
    ) -> Result<(HaniDescriptor, [u8; HANI_DESCRIPTOR_BYTES]), HaniError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a photonic switch node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hani_node(index: u32, epoch: u32) -> HaniPhotonicSwitchNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANINODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HaniPhotonicSwitchNode {
        photonic_node_id: index + 1,
        photonic_switch_fidelity_ppm: 997_700 + (index * 17 + epoch * 7) % 2_100,
        quantum_buffer_coherence_ppm: 997_200 + (index * 19 + epoch * 7) % 2_600,
        all_optical_extinction_db_x100: 2_580 + (index * 47 + epoch * 23) % 920,
        switch_reconfig_latency_ns: 85 + (index * 19 + epoch * 7) % 240,
        wavelength_routing_precision_ppm: 996_800 + (index * 23 + epoch * 9) % 2_900,
        optical_buffer_continuity_ppm: 998_400 + (index * 13 + epoch * 5) % 1_500,
        photonic_route_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaniPhotonicSwitchingEngine {
        HaniPhotonicSwitchingEngine::new(
            blake3_hash(b"HANI-UNIT-MAC-KEY"),
            blake3_hash(b"HANI-UNIT-TX-HGEI"),
            blake3_hash(b"HANI-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hani_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HaniDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_ALL_OPTICAL_PHOTONIC_CROSSCONNECT,
            PROFILE_QUANTUM_MEMORY_BUFFER_ARBITRATION,
            PROFILE_INTERPLANETARY_WAVELENGTH_BURST_MESH,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaniPhotonicSwitchNode> = (0..(3 + step as u32))
                .map(|idx| make_test_hani_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HANI_LATENCY_NS
            } else {
                320_000 + (step as u64) * 40_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 324 HANI latch must succeed");
            assert_eq!(desc.magic, HANI_MAGIC);
            assert_eq!(desc.version, HANI_WIRE_VERSION);
            assert_eq!(desc.flags, HANI_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HaniDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hani_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xBBBB, 1, &[make_test_hani_node(0, 1)]),
            Err(HaniError::UnknownProfile(0xBBBB))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ALL_OPTICAL_PHOTONIC_CROSSCONNECT, 1, &[]),
            Err(HaniError::EmptyPhotonicNodeSet)
        ));

        let mut low_sw = vec![make_test_hani_node(0, 1), make_test_hani_node(1, 1)];
        low_sw[1].photonic_switch_fidelity_ppm = MIN_HANI_SWITCH_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_QUANTUM_MEMORY_BUFFER_ARBITRATION,
                1,
                &low_sw,
                150_000
            ),
            Err(HaniError::ThresholdBelowMinimum {
                index: 1,
                field: "photonic_switch_fidelity_ppm",
                ..
            })
        ));

        let mut low_ext = vec![make_test_hani_node(0, 1)];
        low_ext[0].all_optical_extinction_db_x100 = MIN_HANI_OPTICAL_EXTINCTION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_INTERPLANETARY_WAVELENGTH_BURST_MESH,
                1,
                &low_ext,
                150_000
            ),
            Err(HaniError::ThresholdBelowMinimum {
                field: "all_optical_extinction_db_x100",
                ..
            })
        ));

        let mut high_lat = vec![make_test_hani_node(0, 1)];
        high_lat[0].switch_reconfig_latency_ns = 2_001;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_INTERPLANETARY_WAVELENGTH_BURST_MESH,
                1,
                &high_lat,
                150_000
            ),
            Err(HaniError::NodeOutOfBounds {
                field: "switch_reconfig_latency_ns",
                ..
            })
        ));

        let good = vec![make_test_hani_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ALL_OPTICAL_PHOTONIC_CROSSCONNECT,
                1,
                &good,
                MAX_HANI_LATENCY_NS + 1
            ),
            Err(HaniError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HaniDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HaniError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hani_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hani_node(0, 3)];
        assert_eq!(
            derive_merkle_root_hani(&single),
            derive_merkle_root_hani(&single)
        );
        let five: Vec<HaniPhotonicSwitchNode> =
            (0..5).map(|idx| make_test_hani_node(idx, 3)).collect();
        let eight: Vec<HaniPhotonicSwitchNode> =
            (0..8).map(|idx| make_test_hani_node(idx, 3)).collect();
        let r5 = derive_merkle_root_hani(&five);
        let r8 = derive_merkle_root_hani(&eight);
        assert_ne!(r5, derive_merkle_root_hani(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_hani(&reversed), r5);
        assert_eq!(
            derive_merkle_root_hani(&[]),
            blake3_hash(b"HANI-EMPTY-MERKLE")
        );
    }

    #[test]
    fn hani_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_hani_node(0, 1);
        n.photonic_switch_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ALL_OPTICAL_PHOTONIC_CROSSCONNECT, 1, &[n]),
            Err(HaniError::NodeOutOfBounds {
                field: "photonic_switch_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_hani_node(0, 1);
        n.quantum_buffer_coherence_ppm = MIN_HANI_BUFFER_COHERENCE_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ALL_OPTICAL_PHOTONIC_CROSSCONNECT,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaniError::ThresholdBelowMinimum {
                field: "quantum_buffer_coherence_ppm",
                ..
            })
        ));
        n.quantum_buffer_coherence_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ALL_OPTICAL_PHOTONIC_CROSSCONNECT,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaniError::NodeOutOfBounds {
                field: "quantum_buffer_coherence_ppm",
                ..
            })
        ));

        let mut n = make_test_hani_node(0, 1);
        n.all_optical_extinction_db_x100 = 5_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ALL_OPTICAL_PHOTONIC_CROSSCONNECT, 1, &[n]),
            Err(HaniError::NodeOutOfBounds {
                field: "all_optical_extinction_db_x100",
                ..
            })
        ));

        let mut n = make_test_hani_node(0, 1);
        n.switch_reconfig_latency_ns = 14;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ALL_OPTICAL_PHOTONIC_CROSSCONNECT, 1, &[n]),
            Err(HaniError::NodeOutOfBounds {
                field: "switch_reconfig_latency_ns",
                ..
            })
        ));

        let mut n = make_test_hani_node(0, 1);
        n.wavelength_routing_precision_ppm = MIN_HANI_ROUTING_PRECISION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ALL_OPTICAL_PHOTONIC_CROSSCONNECT,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaniError::ThresholdBelowMinimum {
                field: "wavelength_routing_precision_ppm",
                ..
            })
        ));
        n.wavelength_routing_precision_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ALL_OPTICAL_PHOTONIC_CROSSCONNECT,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaniError::NodeOutOfBounds {
                field: "wavelength_routing_precision_ppm",
                ..
            })
        ));

        let mut n = make_test_hani_node(0, 1);
        n.optical_buffer_continuity_ppm = MIN_HANI_BUFFER_CONTINUITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ALL_OPTICAL_PHOTONIC_CROSSCONNECT,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaniError::ThresholdBelowMinimum {
                field: "optical_buffer_continuity_ppm",
                ..
            })
        ));
        n.optical_buffer_continuity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ALL_OPTICAL_PHOTONIC_CROSSCONNECT,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaniError::NodeOutOfBounds {
                field: "optical_buffer_continuity_ppm",
                ..
            })
        ));

        let nodes = vec![make_test_hani_node(0, 1), make_test_hani_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_QUANTUM_MEMORY_BUFFER_ARBITRATION,
                1,
                &nodes,
                315_000,
            )
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HANI");
        assert_eq!(wire[4], HANI_WIRE_VERSION);
        assert_eq!(wire[5], HANI_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_QUANTUM_MEMORY_BUFFER_ARBITRATION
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
            315_000
        );
        assert_eq!(&wire[112..144], &desc.photonic_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HaniDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }
}
