#![forbid(unsafe_code)]

//! Stage 301 (`SNMV` — ADR-532 / CONF-283 / Chapter 285):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit
//! Non-Abelian Braiding Verified Quantum Error-Mitigation & Pauli-Frame Calibration Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across topological nanowire calibration nodes, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`SNMV`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-SNMV-PAULI-FRAME-CALIBRATION-V1`, and a 10.00 ms execution SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 301 (`SNMV`).
pub const SNMV_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4D, 0x56];
/// Wire protocol version for Stage 301 descriptors.
pub const SNMV_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnmvDescriptor`].
pub const SNMV_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 301 descriptors.
pub const SNMV_FLAG_PAULI_FRAME_TRACKED: u8 = 0x01;
pub const SNMV_FLAG_MITIGATION_ACTIVE: u8 = 0x02;
pub const SNMV_FLAG_CHERN_PARITY_VERIFIED: u8 = 0x04;
pub const SNMV_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNMV_DEFAULT_FLAGS: u8 = SNMV_FLAG_PAULI_FRAME_TRACKED
    | SNMV_FLAG_MITIGATION_ACTIVE
    | SNMV_FLAG_CHERN_PARITY_VERIFIED
    | SNMV_FLAG_PQ_AUTHENTICATED;

/// Supported calibration & error-mitigation profiles.
pub const PROFILE_MAJORANA_PAULI_FRAME_TRACKER: u16 = 0x0101;
pub const PROFILE_ZNE_DYNAMIC_DECOUPLING: u16 = 0x0102;
pub const PROFILE_CHERN_NONABELIAN_ERROR_MITIGATION: u16 = 0x0103;

/// Maximum permitted calibration execution latency (10.00 ms).
pub const MAX_SNMV_LATENCY_NS: u64 = 10_000_000;
/// Minimum required Chern parity fidelity (0.990000 = 990_000 ppm).
pub const MIN_SNMV_CHERN_FIDELITY_PPM: u32 = 990_000;
/// Minimum required readout assignment fidelity (0.985000 = 985_000 ppm).
pub const MIN_SNMV_READOUT_FIDELITY_PPM: u32 = 985_000;

/// Cryptographic domain separation string for Stage 301 keyed MACs.
pub const SNMV_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNMV-PAULI-FRAME-CALIBRATION-V1";

/// Error variants surfaced by Stage 301 calibration, serialization, and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmvError {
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
    EmptyCalibrationSet,
    CalibrationNodeOutOfBounds {
        index: usize,
        field: &'static str,
        value: u32,
    },
    FidelityBelowThreshold {
        index: usize,
        field: &'static str,
        fidelity_ppm: u32,
        minimum_ppm: u32,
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

impl fmt::Display for SnmvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(f, "invalid SNMV byte length: expected {expected}, got {actual}")
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNMV magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNMV wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNMV flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNMV calibration profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNMV epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyCalibrationSet => write!(f, "SNMV calibration node set cannot be empty"),
            Self::CalibrationNodeOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNMV node[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::FidelityBelowThreshold {
                index,
                field,
                fidelity_ppm,
                minimum_ppm,
            } => write!(
                f,
                "SNMV node[{index}] field '{field}' below threshold: {fidelity_ppm} < {minimum_ppm} ppm"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNMV execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNMV calibration Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNMV telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNMV latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNMV keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for SnmvError {}

/// Per-qubit / braiding junction calibration telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmvCalibrationNode {
    pub node_id: u32,
    pub pauli_x_correction_ppm: u32,
    pub pauli_z_correction_ppm: u32,
    pub chern_parity_fidelity_ppm: u32,
    pub zero_noise_extrapolation_factor_ppm: u32,
    pub readout_assignment_fidelity_ppm: u32,
    pub decoherence_suppression_db_x100: u32,
    pub node_measurement_digest: [u8; 32],
}

impl SnmvCalibrationNode {
    /// Deterministic BLAKE3 leaf hash representing this calibration node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNMVLEAF");
        buf[8..12].copy_from_slice(&self.node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.pauli_x_correction_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.pauli_z_correction_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.chern_parity_fidelity_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.zero_noise_extrapolation_factor_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.readout_assignment_fidelity_ppm.to_le_bytes());
        buf[32..36].copy_from_slice(&self.decoherence_suppression_db_x100.to_le_bytes());
        buf[36..68].copy_from_slice(&self.node_measurement_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 301 (`SNMV`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmvDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_pauli_x_correction_ppm: u32,
    pub mean_pauli_z_correction_ppm: u32,
    pub mean_chern_parity_fidelity_ppm: u32,
    pub mean_zero_noise_extrapolation_factor_ppm: u32,
    pub mean_readout_assignment_fidelity_ppm: u32,
    pub mean_decoherence_suppression_db_x100: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub calibration_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnmvDescriptor>() == SNMV_DESCRIPTOR_BYTES);

/// Validated calibration summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmvValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_pauli_x_correction_ppm: u32,
    pub mean_pauli_z_correction_ppm: u32,
    pub mean_chern_parity_fidelity_ppm: u32,
    pub mean_zero_noise_extrapolation_factor_ppm: u32,
    pub mean_readout_assignment_fidelity_ppm: u32,
    pub mean_decoherence_suppression_db_x100: u32,
    pub calibration_merkle_root: [u8; 32],
}

/// Validates whether a calibration profile identifier is supported.
#[must_use]
pub const fn is_valid_snmv_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_MAJORANA_PAULI_FRAME_TRACKER
            | PROFILE_ZNE_DYNAMIC_DECOUPLING
            | PROFILE_CHERN_NONABELIAN_ERROR_MITIGATION
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over node leaves.
#[must_use]
pub fn derive_merkle_root_snmv(nodes: &[SnmvCalibrationNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNMV-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SnmvCalibrationNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNMV");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over the calibration means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snmv(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    calibration_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNMV-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(calibration_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snmv(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    calibration_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNMV-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(calibration_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNMV_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snmv_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(SNMV_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(SNMV_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

impl SnmvDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNMV_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNMV_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_pauli_x_correction_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_pauli_z_correction_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_chern_parity_fidelity_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_zero_noise_extrapolation_factor_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_readout_assignment_fidelity_ppm.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_decoherence_suppression_db_x100.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.calibration_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnmvError> {
        if bytes.len() != SNMV_DESCRIPTOR_BYTES {
            return Err(SnmvError::InvalidLength {
                expected: SNMV_DESCRIPTOR_BYTES,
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
        let mean_pauli_x_correction_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_pauli_z_correction_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_chern_parity_fidelity_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_zero_noise_extrapolation_factor_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_readout_assignment_fidelity_ppm =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_decoherence_suppression_db_x100 =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut calibration_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        calibration_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_pauli_x_correction_ppm,
            mean_pauli_z_correction_ppm,
            mean_chern_parity_fidelity_ppm,
            mean_zero_noise_extrapolation_factor_ppm,
            mean_readout_assignment_fidelity_ppm,
            mean_decoherence_suppression_db_x100,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            calibration_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 301 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnmvCalibrationNode]>,
    ) -> Result<Self, SnmvError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNMV_MAGIC {
            return Err(SnmvError::InvalidMagic(desc.magic));
        }
        if desc.version != SNMV_WIRE_VERSION {
            return Err(SnmvError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNMV_DEFAULT_FLAGS {
            return Err(SnmvError::InvalidFlags(desc.flags));
        }
        if !is_valid_snmv_profile(desc.profile_id) {
            return Err(SnmvError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(SnmvError::EmptyCalibrationSet);
        }
        if desc.execution_latency_ns > MAX_SNMV_LATENCY_NS {
            return Err(SnmvError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNMV_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(SnmvError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snmv(nodes);
            if desc.calibration_merkle_root != expected_merkle {
                return Err(SnmvError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snmv(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_pauli_x_correction_ppm,
                desc.mean_pauli_z_correction_ppm,
                desc.mean_chern_parity_fidelity_ppm,
                desc.mean_zero_noise_extrapolation_factor_ppm,
                desc.mean_readout_assignment_fidelity_ppm,
                desc.mean_decoherence_suppression_db_x100,
            ],
            desc.execution_latency_ns,
            &desc.calibration_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnmvError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snmv(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.calibration_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnmvError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snmv_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnmvError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 301 Pauli-Frame Calibration & Quantum Error Mitigation.
#[derive(Debug, Clone)]
pub struct SnmvPauliCalibrationEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnmvPauliCalibrationEngine {
    /// Initializes a new calibration engine with genesis state root `SNMV-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNMV-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, node bounds/fidelities, and aggregates means.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnmvCalibrationNode],
    ) -> Result<SnmvValidatedBatch, SnmvError> {
        if !is_valid_snmv_profile(profile_id) {
            return Err(SnmvError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnmvError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnmvError::EmptyCalibrationSet);
        }

        let mut sum_x: u64 = 0;
        let mut sum_z: u64 = 0;
        let mut sum_chern: u64 = 0;
        let mut sum_zne: u64 = 0;
        let mut sum_readout: u64 = 0;
        let mut sum_suppression: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            if node.pauli_x_correction_ppm > 1_000_000 {
                return Err(SnmvError::CalibrationNodeOutOfBounds {
                    index,
                    field: "pauli_x_correction_ppm",
                    value: node.pauli_x_correction_ppm,
                });
            }
            if node.pauli_z_correction_ppm > 1_000_000 {
                return Err(SnmvError::CalibrationNodeOutOfBounds {
                    index,
                    field: "pauli_z_correction_ppm",
                    value: node.pauli_z_correction_ppm,
                });
            }
            if node.chern_parity_fidelity_ppm > 1_000_000 {
                return Err(SnmvError::CalibrationNodeOutOfBounds {
                    index,
                    field: "chern_parity_fidelity_ppm",
                    value: node.chern_parity_fidelity_ppm,
                });
            }
            if node.chern_parity_fidelity_ppm < MIN_SNMV_CHERN_FIDELITY_PPM {
                return Err(SnmvError::FidelityBelowThreshold {
                    index,
                    field: "chern_parity_fidelity_ppm",
                    fidelity_ppm: node.chern_parity_fidelity_ppm,
                    minimum_ppm: MIN_SNMV_CHERN_FIDELITY_PPM,
                });
            }
            if !(100_000..=2_000_000).contains(&node.zero_noise_extrapolation_factor_ppm) {
                return Err(SnmvError::CalibrationNodeOutOfBounds {
                    index,
                    field: "zero_noise_extrapolation_factor_ppm",
                    value: node.zero_noise_extrapolation_factor_ppm,
                });
            }
            if node.readout_assignment_fidelity_ppm > 1_000_000 {
                return Err(SnmvError::CalibrationNodeOutOfBounds {
                    index,
                    field: "readout_assignment_fidelity_ppm",
                    value: node.readout_assignment_fidelity_ppm,
                });
            }
            if node.readout_assignment_fidelity_ppm < MIN_SNMV_READOUT_FIDELITY_PPM {
                return Err(SnmvError::FidelityBelowThreshold {
                    index,
                    field: "readout_assignment_fidelity_ppm",
                    fidelity_ppm: node.readout_assignment_fidelity_ppm,
                    minimum_ppm: MIN_SNMV_READOUT_FIDELITY_PPM,
                });
            }
            if !(500..=12_000).contains(&node.decoherence_suppression_db_x100) {
                return Err(SnmvError::CalibrationNodeOutOfBounds {
                    index,
                    field: "decoherence_suppression_db_x100",
                    value: node.decoherence_suppression_db_x100,
                });
            }

            sum_x += u64::from(node.pauli_x_correction_ppm);
            sum_z += u64::from(node.pauli_z_correction_ppm);
            sum_chern += u64::from(node.chern_parity_fidelity_ppm);
            sum_zne += u64::from(node.zero_noise_extrapolation_factor_ppm);
            sum_readout += u64::from(node.readout_assignment_fidelity_ppm);
            sum_suppression += u64::from(node.decoherence_suppression_db_x100);
        }

        let count = nodes.len() as u64;
        Ok(SnmvValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_pauli_x_correction_ppm: (sum_x / count) as u32,
            mean_pauli_z_correction_ppm: (sum_z / count) as u32,
            mean_chern_parity_fidelity_ppm: (sum_chern / count) as u32,
            mean_zero_noise_extrapolation_factor_ppm: (sum_zne / count) as u32,
            mean_readout_assignment_fidelity_ppm: (sum_readout / count) as u32,
            mean_decoherence_suppression_db_x100: (sum_suppression / count) as u32,
            calibration_merkle_root: derive_merkle_root_snmv(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnmvDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnmvValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnmvDescriptor, SnmvError> {
        if execution_latency_ns > MAX_SNMV_LATENCY_NS {
            return Err(SnmvError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNMV_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snmv(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_pauli_x_correction_ppm,
                batch.mean_pauli_z_correction_ppm,
                batch.mean_chern_parity_fidelity_ppm,
                batch.mean_zero_noise_extrapolation_factor_ppm,
                batch.mean_readout_assignment_fidelity_ppm,
                batch.mean_decoherence_suppression_db_x100,
            ],
            execution_latency_ns,
            &batch.calibration_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snmv(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.calibration_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnmvDescriptor {
            magic: SNMV_MAGIC,
            version: SNMV_WIRE_VERSION,
            flags: SNMV_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_pauli_x_correction_ppm: batch.mean_pauli_x_correction_ppm,
            mean_pauli_z_correction_ppm: batch.mean_pauli_z_correction_ppm,
            mean_chern_parity_fidelity_ppm: batch.mean_chern_parity_fidelity_ppm,
            mean_zero_noise_extrapolation_factor_ppm: batch
                .mean_zero_noise_extrapolation_factor_ppm,
            mean_readout_assignment_fidelity_ppm: batch.mean_readout_assignment_fidelity_ppm,
            mean_decoherence_suppression_db_x100: batch.mean_decoherence_suppression_db_x100,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            calibration_merkle_root: batch.calibration_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snmv_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnmvDescriptor,
        nodes: &[SnmvCalibrationNode],
    ) -> Result<[u8; SNMV_DESCRIPTOR_BYTES], SnmvError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnmvError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnmvDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnmvCalibrationNode],
        execution_latency_ns: u64,
    ) -> Result<(SnmvDescriptor, [u8; SNMV_DESCRIPTOR_BYTES]), SnmvError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic test helper producing a realistic calibration node for unit, integration, chaos, and CLI sweeps.
#[must_use]
pub fn make_test_snmv_node(index: u32, epoch: u32) -> SnmvCalibrationNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNMVNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnmvCalibrationNode {
        node_id: index + 1,
        pauli_x_correction_ppm: 1_200 + (index * 17 + epoch * 3) % 450,
        pauli_z_correction_ppm: 980 + (index * 13 + epoch * 5) % 400,
        chern_parity_fidelity_ppm: 997_500 + (index * 7 + epoch) % 2_400,
        zero_noise_extrapolation_factor_ppm: 1_005_000 + (index * 19 + epoch * 11) % 8_000,
        readout_assignment_fidelity_ppm: 994_000 + (index * 23 + epoch * 3) % 5_500,
        decoherence_suppression_db_x100: 3_450 + (index * 29 + epoch * 7) % 1_200,
        node_measurement_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnmvPauliCalibrationEngine {
        SnmvPauliCalibrationEngine::new(
            blake3_hash(b"SNMV-UNIT-MAC-KEY"),
            blake3_hash(b"SNMV-UNIT-TX-HGEI"),
            blake3_hash(b"SNMV-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snmv_descriptor_layout_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnmvDescriptor>(), 240);
        let mut engine = test_engine();
        let genesis = engine.last_state_root();
        let nodes: Vec<SnmvCalibrationNode> =
            (0..5).map(|idx| make_test_snmv_node(idx, 1)).collect();

        let (desc, wire) = engine
            .execute_and_latch(PROFILE_MAJORANA_PAULI_FRAME_TRACKER, 1, &nodes, 412_500)
            .expect("valid Stage 301 SNMV latch must succeed");

        assert_eq!(desc.magic, SNMV_MAGIC);
        assert_eq!(desc.version, SNMV_WIRE_VERSION);
        assert_eq!(desc.flags, SNMV_DEFAULT_FLAGS);
        assert_eq!(desc.evaluated_nodes_count, 5);
        assert_eq!(engine.last_epoch(), 1);
        assert_eq!(engine.total_latched_operations(), 1);
        assert_ne!(engine.last_state_root(), genesis);

        let parsed = SnmvDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&nodes))
            .expect("wire descriptor must verify against genesis state root");
        assert_eq!(parsed, desc);
    }

    #[test]
    fn snmv_rejects_low_chern_fidelity_and_slo_violation() {
        let mut engine = test_engine();
        let mut bad_nodes = vec![make_test_snmv_node(0, 1), make_test_snmv_node(1, 1)];
        bad_nodes[1].chern_parity_fidelity_ppm = MIN_SNMV_CHERN_FIDELITY_PPM - 1;

        let err = engine
            .execute_and_latch(PROFILE_ZNE_DYNAMIC_DECOUPLING, 1, &bad_nodes, 250_000)
            .expect_err("fidelity below Chern threshold must fail");
        assert!(matches!(
            err,
            SnmvError::FidelityBelowThreshold {
                index: 1,
                field: "chern_parity_fidelity_ppm",
                ..
            }
        ));

        let good_nodes = vec![make_test_snmv_node(0, 1)];
        let err_slo = engine
            .execute_and_latch(
                PROFILE_CHERN_NONABELIAN_ERROR_MITIGATION,
                1,
                &good_nodes,
                MAX_SNMV_LATENCY_NS + 1,
            )
            .expect_err("latency exceeding 10 ms SLO must fail");
        assert!(matches!(err_slo, SnmvError::LatencySloExceeded { .. }));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snmv_merkle_tree_handles_odd_counts_deterministically() {
        let single = vec![make_test_snmv_node(0, 7)];
        let root_single_a = derive_merkle_root_snmv(&single);
        let root_single_b = derive_merkle_root_snmv(&single);
        assert_eq!(root_single_a, root_single_b);

        let three: Vec<SnmvCalibrationNode> =
            (0..3).map(|idx| make_test_snmv_node(idx, 7)).collect();
        let root_three = derive_merkle_root_snmv(&three);
        assert_ne!(root_single_a, root_three);
        assert_ne!(root_three, [0u8; 32]);
    }
}
