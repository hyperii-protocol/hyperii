#![forbid(unsafe_code)]

//! Stage 305 (`SNMY` — ADR-536 / CONF-287 / Chapter 289):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Cryogenic Dilutor Thermal-Crosstalk Isolation & Milli-Kelvin Stage
//! Stabilization Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across dilution refrigerator thermal guard stages, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`SNMY`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-SNMY-THERMAL-CROSSTALK-ISOLATION-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 305 (`SNMY`).
pub const SNMY_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4D, 0x59];
/// Wire protocol version for Stage 305 descriptors.
pub const SNMY_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnmyDescriptor`].
pub const SNMY_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 305 descriptors.
pub const SNMY_FLAG_THERMAL_ISOLATED: u8 = 0x01;
pub const SNMY_FLAG_MILLIKELVIN_LOCKED: u8 = 0x02;
pub const SNMY_FLAG_CROSSTALK_SUPPRESSED: u8 = 0x04;
pub const SNMY_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNMY_DEFAULT_FLAGS: u8 = SNMY_FLAG_THERMAL_ISOLATED
    | SNMY_FLAG_MILLIKELVIN_LOCKED
    | SNMY_FLAG_CROSSTALK_SUPPRESSED
    | SNMY_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic dilutor thermal-crosstalk isolation profiles.
pub const PROFILE_DILUTION_CHAMBER_PID_LOCK: u16 = 0x0101;
pub const PROFILE_SHIELD_THERMAL_CROSSTALK_GUARD: u16 = 0x0102;
pub const PROFILE_MILLIKELVIN_ENTHALPY_BALANCER: u16 = 0x0103;

/// Maximum permitted stabilization execution latency (10.00 ms).
pub const MAX_SNMY_LATENCY_NS: u64 = 10_000_000;
/// Maximum permitted mixing-chamber temperature (25,000 uK = 25 mK).
pub const MAX_SNMY_CHAMBER_TEMP_UK: u32 = 25_000;
/// Minimum required thermal crosstalk isolation (35.00 dB = 3,500 x100).
pub const MIN_SNMY_THERMAL_ISOLATION_DB_X100: u32 = 3_500;
/// Minimum required dilution cooling power reserve (150 uW).
pub const MIN_SNMY_COOLING_RESERVE_UW: u32 = 150;
/// Minimum required cryo-stage PID stability (0.992000 = 992,000 ppm).
pub const MIN_SNMY_PID_STABILITY_PPM: u32 = 992_000;
/// Minimum required braid coherence preservation (0.994000 = 994,000 ppm).
pub const MIN_SNMY_COHERENCE_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 305 keyed MACs.
pub const SNMY_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNMY-THERMAL-CROSSTALK-ISOLATION-V1";

/// Error variants surfaced by Stage 305 thermal isolation, serialization, and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmyError {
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
    EmptyThermalNodeSet,
    ThermalNodeOutOfBounds {
        index: usize,
        field: &'static str,
        value: u32,
    },
    IsolationBelowThreshold {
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

impl fmt::Display for SnmyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNMY byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNMY magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNMY wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNMY flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => {
                write!(f, "unknown SNMY thermal isolation profile: 0x{p:04x}")
            }
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNMY epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyThermalNodeSet => write!(f, "SNMY thermal node set cannot be empty"),
            Self::ThermalNodeOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNMY node[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::IsolationBelowThreshold {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNMY node[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNMY execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNMY thermal Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNMY telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNMY latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNMY keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for SnmyError {}

/// Per-stage cryogenic dilutor thermal-crosstalk telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmyThermalIsolationNode {
    pub node_id: u32,
    pub mixing_chamber_temp_uk: u32,
    pub thermal_crosstalk_isolation_db_x100: u32,
    pub cooling_power_reserve_uw: u32,
    pub phonon_radiative_leak_pw: u32,
    pub cryo_stage_pid_stability_ppm: u32,
    pub coherence_preservation_ppm: u32,
    pub node_thermal_digest: [u8; 32],
}

impl SnmyThermalIsolationNode {
    /// Deterministic BLAKE3 leaf hash representing this cryogenic thermal isolation node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNMYLEAF");
        buf[8..12].copy_from_slice(&self.node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.mixing_chamber_temp_uk.to_le_bytes());
        buf[16..20].copy_from_slice(&self.thermal_crosstalk_isolation_db_x100.to_le_bytes());
        buf[20..24].copy_from_slice(&self.cooling_power_reserve_uw.to_le_bytes());
        buf[24..28].copy_from_slice(&self.phonon_radiative_leak_pw.to_le_bytes());
        buf[28..32].copy_from_slice(&self.cryo_stage_pid_stability_ppm.to_le_bytes());
        buf[32..36].copy_from_slice(&self.coherence_preservation_ppm.to_le_bytes());
        buf[36..68].copy_from_slice(&self.node_thermal_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 305 (`SNMY`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmyDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_mixing_chamber_temp_uk: u32,
    pub mean_thermal_crosstalk_isolation_db_x100: u32,
    pub mean_cooling_power_reserve_uw: u32,
    pub mean_phonon_radiative_leak_pw: u32,
    pub mean_cryo_stage_pid_stability_ppm: u32,
    pub mean_coherence_preservation_ppm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub thermal_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnmyDescriptor>() == SNMY_DESCRIPTOR_BYTES);

/// Validated thermal isolation batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmyValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_mixing_chamber_temp_uk: u32,
    pub mean_thermal_crosstalk_isolation_db_x100: u32,
    pub mean_cooling_power_reserve_uw: u32,
    pub mean_phonon_radiative_leak_pw: u32,
    pub mean_cryo_stage_pid_stability_ppm: u32,
    pub mean_coherence_preservation_ppm: u32,
    pub thermal_merkle_root: [u8; 32],
}

/// Validates whether a thermal isolation profile identifier is supported.
#[must_use]
pub const fn is_valid_snmy_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_DILUTION_CHAMBER_PID_LOCK
            | PROFILE_SHIELD_THERMAL_CROSSTALK_GUARD
            | PROFILE_MILLIKELVIN_ENTHALPY_BALANCER
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over thermal leaves.
#[must_use]
pub fn derive_merkle_root_snmy(nodes: &[SnmyThermalIsolationNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNMY-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(SnmyThermalIsolationNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNMY");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over thermal isolation means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snmy(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    thermal_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNMY-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(thermal_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snmy(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    thermal_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNMY-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(thermal_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNMY_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snmy_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(SNMY_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(SNMY_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

impl SnmyDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNMY_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNMY_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_mixing_chamber_temp_uk.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_thermal_crosstalk_isolation_db_x100.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_cooling_power_reserve_uw.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_phonon_radiative_leak_pw.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_cryo_stage_pid_stability_ppm.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_coherence_preservation_ppm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.thermal_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnmyError> {
        if bytes.len() != SNMY_DESCRIPTOR_BYTES {
            return Err(SnmyError::InvalidLength {
                expected: SNMY_DESCRIPTOR_BYTES,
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
        let mean_mixing_chamber_temp_uk =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_thermal_crosstalk_isolation_db_x100 =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_cooling_power_reserve_uw =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_phonon_radiative_leak_pw =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_cryo_stage_pid_stability_ppm =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_coherence_preservation_ppm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut thermal_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        thermal_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_mixing_chamber_temp_uk,
            mean_thermal_crosstalk_isolation_db_x100,
            mean_cooling_power_reserve_uw,
            mean_phonon_radiative_leak_pw,
            mean_cryo_stage_pid_stability_ppm,
            mean_coherence_preservation_ppm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            thermal_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 305 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnmyThermalIsolationNode]>,
    ) -> Result<Self, SnmyError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNMY_MAGIC {
            return Err(SnmyError::InvalidMagic(desc.magic));
        }
        if desc.version != SNMY_WIRE_VERSION {
            return Err(SnmyError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNMY_DEFAULT_FLAGS {
            return Err(SnmyError::InvalidFlags(desc.flags));
        }
        if !is_valid_snmy_profile(desc.profile_id) {
            return Err(SnmyError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(SnmyError::EmptyThermalNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNMY_LATENCY_NS {
            return Err(SnmyError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNMY_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(SnmyError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snmy(nodes);
            if desc.thermal_merkle_root != expected_merkle {
                return Err(SnmyError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snmy(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_mixing_chamber_temp_uk,
                desc.mean_thermal_crosstalk_isolation_db_x100,
                desc.mean_cooling_power_reserve_uw,
                desc.mean_phonon_radiative_leak_pw,
                desc.mean_cryo_stage_pid_stability_ppm,
                desc.mean_coherence_preservation_ppm,
            ],
            desc.execution_latency_ns,
            &desc.thermal_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnmyError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snmy(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.thermal_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnmyError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snmy_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnmyError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 305 Cryogenic Dilutor Thermal-Crosstalk Isolation.
#[derive(Debug, Clone)]
pub struct SnmyThermalIsolationEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnmyThermalIsolationEngine {
    /// Initializes a new thermal isolation engine with genesis state root `SNMY-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNMY-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, thermal bounds, and aggregates means.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnmyThermalIsolationNode],
    ) -> Result<SnmyValidatedBatch, SnmyError> {
        if !is_valid_snmy_profile(profile_id) {
            return Err(SnmyError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnmyError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnmyError::EmptyThermalNodeSet);
        }

        let mut sum_temp: u64 = 0;
        let mut sum_iso: u64 = 0;
        let mut sum_cool: u64 = 0;
        let mut sum_leak: u64 = 0;
        let mut sum_pid: u64 = 0;
        let mut sum_coh: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            if !(5_000..=MAX_SNMY_CHAMBER_TEMP_UK).contains(&node.mixing_chamber_temp_uk) {
                return Err(SnmyError::ThermalNodeOutOfBounds {
                    index,
                    field: "mixing_chamber_temp_uk",
                    value: node.mixing_chamber_temp_uk,
                });
            }
            if node.thermal_crosstalk_isolation_db_x100 > 12_000 {
                return Err(SnmyError::ThermalNodeOutOfBounds {
                    index,
                    field: "thermal_crosstalk_isolation_db_x100",
                    value: node.thermal_crosstalk_isolation_db_x100,
                });
            }
            if node.thermal_crosstalk_isolation_db_x100 < MIN_SNMY_THERMAL_ISOLATION_DB_X100 {
                return Err(SnmyError::IsolationBelowThreshold {
                    index,
                    field: "thermal_crosstalk_isolation_db_x100",
                    value: node.thermal_crosstalk_isolation_db_x100,
                    minimum: MIN_SNMY_THERMAL_ISOLATION_DB_X100,
                });
            }
            if node.cooling_power_reserve_uw > 50_000 {
                return Err(SnmyError::ThermalNodeOutOfBounds {
                    index,
                    field: "cooling_power_reserve_uw",
                    value: node.cooling_power_reserve_uw,
                });
            }
            if node.cooling_power_reserve_uw < MIN_SNMY_COOLING_RESERVE_UW {
                return Err(SnmyError::IsolationBelowThreshold {
                    index,
                    field: "cooling_power_reserve_uw",
                    value: node.cooling_power_reserve_uw,
                    minimum: MIN_SNMY_COOLING_RESERVE_UW,
                });
            }
            if !(1..=5_000).contains(&node.phonon_radiative_leak_pw) {
                return Err(SnmyError::ThermalNodeOutOfBounds {
                    index,
                    field: "phonon_radiative_leak_pw",
                    value: node.phonon_radiative_leak_pw,
                });
            }
            if node.cryo_stage_pid_stability_ppm > 1_000_000 {
                return Err(SnmyError::ThermalNodeOutOfBounds {
                    index,
                    field: "cryo_stage_pid_stability_ppm",
                    value: node.cryo_stage_pid_stability_ppm,
                });
            }
            if node.cryo_stage_pid_stability_ppm < MIN_SNMY_PID_STABILITY_PPM {
                return Err(SnmyError::IsolationBelowThreshold {
                    index,
                    field: "cryo_stage_pid_stability_ppm",
                    value: node.cryo_stage_pid_stability_ppm,
                    minimum: MIN_SNMY_PID_STABILITY_PPM,
                });
            }
            if node.coherence_preservation_ppm > 1_000_000 {
                return Err(SnmyError::ThermalNodeOutOfBounds {
                    index,
                    field: "coherence_preservation_ppm",
                    value: node.coherence_preservation_ppm,
                });
            }
            if node.coherence_preservation_ppm < MIN_SNMY_COHERENCE_PPM {
                return Err(SnmyError::IsolationBelowThreshold {
                    index,
                    field: "coherence_preservation_ppm",
                    value: node.coherence_preservation_ppm,
                    minimum: MIN_SNMY_COHERENCE_PPM,
                });
            }

            sum_temp += u64::from(node.mixing_chamber_temp_uk);
            sum_iso += u64::from(node.thermal_crosstalk_isolation_db_x100);
            sum_cool += u64::from(node.cooling_power_reserve_uw);
            sum_leak += u64::from(node.phonon_radiative_leak_pw);
            sum_pid += u64::from(node.cryo_stage_pid_stability_ppm);
            sum_coh += u64::from(node.coherence_preservation_ppm);
        }

        let count = nodes.len() as u64;
        Ok(SnmyValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_mixing_chamber_temp_uk: (sum_temp / count) as u32,
            mean_thermal_crosstalk_isolation_db_x100: (sum_iso / count) as u32,
            mean_cooling_power_reserve_uw: (sum_cool / count) as u32,
            mean_phonon_radiative_leak_pw: (sum_leak / count) as u32,
            mean_cryo_stage_pid_stability_ppm: (sum_pid / count) as u32,
            mean_coherence_preservation_ppm: (sum_coh / count) as u32,
            thermal_merkle_root: derive_merkle_root_snmy(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnmyDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnmyValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnmyDescriptor, SnmyError> {
        if execution_latency_ns > MAX_SNMY_LATENCY_NS {
            return Err(SnmyError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNMY_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snmy(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_mixing_chamber_temp_uk,
                batch.mean_thermal_crosstalk_isolation_db_x100,
                batch.mean_cooling_power_reserve_uw,
                batch.mean_phonon_radiative_leak_pw,
                batch.mean_cryo_stage_pid_stability_ppm,
                batch.mean_coherence_preservation_ppm,
            ],
            execution_latency_ns,
            &batch.thermal_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snmy(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.thermal_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnmyDescriptor {
            magic: SNMY_MAGIC,
            version: SNMY_WIRE_VERSION,
            flags: SNMY_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_mixing_chamber_temp_uk: batch.mean_mixing_chamber_temp_uk,
            mean_thermal_crosstalk_isolation_db_x100: batch
                .mean_thermal_crosstalk_isolation_db_x100,
            mean_cooling_power_reserve_uw: batch.mean_cooling_power_reserve_uw,
            mean_phonon_radiative_leak_pw: batch.mean_phonon_radiative_leak_pw,
            mean_cryo_stage_pid_stability_ppm: batch.mean_cryo_stage_pid_stability_ppm,
            mean_coherence_preservation_ppm: batch.mean_coherence_preservation_ppm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            thermal_merkle_root: batch.thermal_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snmy_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnmyDescriptor,
        nodes: &[SnmyThermalIsolationNode],
    ) -> Result<[u8; SNMY_DESCRIPTOR_BYTES], SnmyError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnmyError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnmyDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnmyThermalIsolationNode],
        execution_latency_ns: u64,
    ) -> Result<(SnmyDescriptor, [u8; SNMY_DESCRIPTOR_BYTES]), SnmyError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a thermal isolation node for tests, chaos suites, and CLI sweeps.
#[must_use]
pub fn make_test_snmy_node(index: u32, epoch: u32) -> SnmyThermalIsolationNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNMYNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnmyThermalIsolationNode {
        node_id: index + 1,
        mixing_chamber_temp_uk: 10_800 + (index * 190 + epoch * 43) % 3_500,
        thermal_crosstalk_isolation_db_x100: 5_240 + (index * 31 + epoch * 13) % 1_200,
        cooling_power_reserve_uw: 480 + (index * 23 + epoch * 11) % 320,
        phonon_radiative_leak_pw: 24 + (index * 5 + epoch * 2) % 85,
        cryo_stage_pid_stability_ppm: 997_600 + (index * 17 + epoch * 7) % 2_100,
        coherence_preservation_ppm: 998_300 + (index * 11 + epoch * 5) % 1_500,
        node_thermal_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnmyThermalIsolationEngine {
        SnmyThermalIsolationEngine::new(
            blake3_hash(b"SNMY-UNIT-MAC-KEY"),
            blake3_hash(b"SNMY-UNIT-TX-HGEI"),
            blake3_hash(b"SNMY-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snmy_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnmyDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_DILUTION_CHAMBER_PID_LOCK,
            PROFILE_SHIELD_THERMAL_CROSSTALK_GUARD,
            PROFILE_MILLIKELVIN_ENTHALPY_BALANCER,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnmyThermalIsolationNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snmy_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNMY_LATENCY_NS
            } else {
                375_000 + (step as u64) * 45_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 305 SNMY latch must succeed");
            assert_eq!(desc.magic, SNMY_MAGIC);
            assert_eq!(desc.version, SNMY_WIRE_VERSION);
            assert_eq!(desc.flags, SNMY_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnmyDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snmy_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0x7777, 1, &[make_test_snmy_node(0, 1)]),
            Err(SnmyError::UnknownProfile(0x7777))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DILUTION_CHAMBER_PID_LOCK, 1, &[]),
            Err(SnmyError::EmptyThermalNodeSet)
        ));

        let mut high_temp = vec![make_test_snmy_node(0, 1), make_test_snmy_node(1, 1)];
        high_temp[1].mixing_chamber_temp_uk = MAX_SNMY_CHAMBER_TEMP_UK + 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SHIELD_THERMAL_CROSSTALK_GUARD,
                1,
                &high_temp,
                150_000
            ),
            Err(SnmyError::ThermalNodeOutOfBounds {
                index: 1,
                field: "mixing_chamber_temp_uk",
                ..
            })
        ));

        let mut low_iso = vec![make_test_snmy_node(0, 1)];
        low_iso[0].thermal_crosstalk_isolation_db_x100 = MIN_SNMY_THERMAL_ISOLATION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_SHIELD_THERMAL_CROSSTALK_GUARD, 1, &low_iso, 150_000),
            Err(SnmyError::IsolationBelowThreshold {
                field: "thermal_crosstalk_isolation_db_x100",
                ..
            })
        ));

        let mut low_coherence = vec![make_test_snmy_node(0, 1)];
        low_coherence[0].coherence_preservation_ppm = MIN_SNMY_COHERENCE_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_MILLIKELVIN_ENTHALPY_BALANCER,
                1,
                &low_coherence,
                150_000
            ),
            Err(SnmyError::IsolationBelowThreshold {
                field: "coherence_preservation_ppm",
                ..
            })
        ));

        let good_nodes = vec![make_test_snmy_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_MILLIKELVIN_ENTHALPY_BALANCER,
                1,
                &good_nodes,
                MAX_SNMY_LATENCY_NS + 1
            ),
            Err(SnmyError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnmyDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnmyError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snmy_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snmy_node(0, 2)];
        assert_eq!(
            derive_merkle_root_snmy(&single),
            derive_merkle_root_snmy(&single)
        );
        let five: Vec<SnmyThermalIsolationNode> =
            (0..5).map(|idx| make_test_snmy_node(idx, 2)).collect();
        let eight: Vec<SnmyThermalIsolationNode> =
            (0..8).map(|idx| make_test_snmy_node(idx, 2)).collect();
        let r5 = derive_merkle_root_snmy(&five);
        let r8 = derive_merkle_root_snmy(&eight);
        assert_ne!(r5, derive_merkle_root_snmy(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);
    }
}
