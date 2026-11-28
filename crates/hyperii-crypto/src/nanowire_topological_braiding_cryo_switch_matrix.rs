#![forbid(unsafe_code)]

//! Stage 323 (`SNSW` — ADR-554 / CONF-305 / Chapter 307):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Cryo-CMOS Crossbar Switch Matrix & Superconducting Signal Routing
//! Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across cryogenic crossbar switch ports, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`SNSW`), keyed BLAKE3 authentication bound to
//! `HYPERII-V3-SNSW-CRYO-SWITCH-MATRIX-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 323 (`SNSW`).
pub const SNSW_MAGIC: [u8; 4] = [0x53, 0x4E, 0x53, 0x57];
/// Wire protocol version for Stage 323 descriptors.
pub const SNSW_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnswDescriptor`].
pub const SNSW_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 323 descriptors.
pub const SNSW_FLAG_CROSSBAR_LOCKED: u8 = 0x01;
pub const SNSW_FLAG_PORT_ISOLATED: u8 = 0x02;
pub const SNSW_FLAG_FLUX_SHUTTLE_GUARDED: u8 = 0x04;
pub const SNSW_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNSW_DEFAULT_FLAGS: u8 = SNSW_FLAG_CROSSBAR_LOCKED
    | SNSW_FLAG_PORT_ISOLATED
    | SNSW_FLAG_FLUX_SHUTTLE_GUARDED
    | SNSW_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic crossbar switch matrix & signal routing profiles.
pub const PROFILE_CRYO_CROSSBAR_LINE_SWITCHING: u16 = 0x0101;
pub const PROFILE_SUPERCONDUCTING_ROUTER_MUX_FABRIC: u16 = 0x0102;
pub const PROFILE_LOW_DISSIPATION_CRYO_CMOS_ARBITER: u16 = 0x0103;

/// Maximum permitted cryo-switch matrix execution latency (10.00 ms).
pub const MAX_SNSW_LATENCY_NS: u64 = 10_000_000;
/// Minimum required crossbar signal path fidelity (0.995000 = 995,000 ppm).
pub const MIN_SNSW_PATH_FIDELITY_PPM: u32 = 995_000;
/// Minimum required port-to-port RF/flux isolation (32.00 dB = 3,200 x100).
pub const MIN_SNSW_PORT_ISOLATION_DB_X100: u32 = 3_200;
/// Minimum required cryo-CMOS switch yield (0.994000 = 994,000 ppm).
pub const MIN_SNSW_SWITCH_YIELD_PPM: u32 = 994_000;
/// Minimum required superconducting flux-shuttle isolation (28.00 dB = 2,800 x100).
pub const MIN_SNSW_FLUX_ISOLATION_DB_X100: u32 = 2_800;

/// Cryptographic domain separation string for Stage 323 keyed MACs.
pub const SNSW_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNSW-CRYO-SWITCH-MATRIX-V1";

/// Error variants surfaced by Stage 323 cryo-switch matrix synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnswError {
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
    EmptySwitchPortSet,
    PortOutOfBounds {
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

impl fmt::Display for SnswError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNSW byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNSW magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNSW wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNSW flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNSW switch matrix profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNSW epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptySwitchPortSet => write!(f, "SNSW switch port set cannot be empty"),
            Self::PortOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNSW port[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNSW port[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNSW execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNSW crossbar Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNSW telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNSW latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNSW keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for SnswError {}

/// Per-port cryo-CMOS crossbar switch matrix & flux-shuttle routing telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnswSwitchMatrixNode {
    pub switch_node_id: u32,
    pub crossbar_path_fidelity_ppm: u32,
    pub port_to_port_isolation_db_x100: u32,
    pub cryo_cmos_switch_yield_ppm: u32,
    pub flux_shuttle_isolation_db_x100: u32,
    pub crossbar_switching_bandwidth_mhz: u32,
    pub reconfiguration_settle_ns: u32,
    pub crossbar_route_digest: [u8; 32],
}

impl SnswSwitchMatrixNode {
    /// Deterministic BLAKE3 leaf hash representing this cryogenic switch port node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNSWLEAF");
        buf[8..12].copy_from_slice(&self.switch_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.crossbar_path_fidelity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.port_to_port_isolation_db_x100.to_le_bytes());
        buf[20..24].copy_from_slice(&self.cryo_cmos_switch_yield_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.flux_shuttle_isolation_db_x100.to_le_bytes());
        buf[28..32].copy_from_slice(&self.crossbar_switching_bandwidth_mhz.to_le_bytes());
        buf[32..36].copy_from_slice(&self.reconfiguration_settle_ns.to_le_bytes());
        buf[36..68].copy_from_slice(&self.crossbar_route_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 323 (`SNSW`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnswDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_ports_count: u32,
    pub mean_crossbar_path_fidelity_ppm: u32,
    pub mean_port_isolation_db_x100: u32,
    pub mean_cryo_cmos_switch_yield_ppm: u32,
    pub mean_flux_shuttle_isolation_db_x100: u32,
    pub mean_crossbar_switching_bandwidth_mhz: u32,
    pub mean_reconfiguration_settle_ns: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub crossbar_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnswDescriptor>() == SNSW_DESCRIPTOR_BYTES);

/// Validated switch port batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnswValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_ports_count: u32,
    pub mean_crossbar_path_fidelity_ppm: u32,
    pub mean_port_isolation_db_x100: u32,
    pub mean_cryo_cmos_switch_yield_ppm: u32,
    pub mean_flux_shuttle_isolation_db_x100: u32,
    pub mean_crossbar_switching_bandwidth_mhz: u32,
    pub mean_reconfiguration_settle_ns: u32,
    pub crossbar_merkle_root: [u8; 32],
}

/// Validates whether a Stage 323 switch matrix profile identifier is supported.
#[must_use]
pub const fn is_valid_snsw_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_CRYO_CROSSBAR_LINE_SWITCHING
            | PROFILE_SUPERCONDUCTING_ROUTER_MUX_FABRIC
            | PROFILE_LOW_DISSIPATION_CRYO_CMOS_ARBITER
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over crossbar switch ports.
#[must_use]
pub fn derive_merkle_root_snsw(ports: &[SnswSwitchMatrixNode]) -> [u8; 32] {
    if ports.is_empty() {
        return blake3_hash(b"SNSW-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = ports.iter().map(SnswSwitchMatrixNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNSW");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over crossbar switch port means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snsw(
    profile_id: u16,
    epoch: u32,
    evaluated_ports_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    crossbar_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNSW-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_ports_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(crossbar_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snsw(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    crossbar_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNSW-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(crossbar_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNSW_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snsw_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNSW_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snsw_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnswError> {
    if value > max_allowed {
        return Err(SnswError::PortOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnswError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnswDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNSW_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNSW_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_ports_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_crossbar_path_fidelity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_port_isolation_db_x100.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_cryo_cmos_switch_yield_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_flux_shuttle_isolation_db_x100.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_crossbar_switching_bandwidth_mhz.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_reconfiguration_settle_ns.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.crossbar_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnswError> {
        if bytes.len() != SNSW_DESCRIPTOR_BYTES {
            return Err(SnswError::InvalidLength {
                expected: SNSW_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_ports_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_crossbar_path_fidelity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_port_isolation_db_x100 =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_cryo_cmos_switch_yield_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_flux_shuttle_isolation_db_x100 =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_crossbar_switching_bandwidth_mhz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_reconfiguration_settle_ns =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut crossbar_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        crossbar_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_ports_count,
            mean_crossbar_path_fidelity_ppm,
            mean_port_isolation_db_x100,
            mean_cryo_cmos_switch_yield_ppm,
            mean_flux_shuttle_isolation_db_x100,
            mean_crossbar_switching_bandwidth_mhz,
            mean_reconfiguration_settle_ns,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            crossbar_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 323 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_ports: Option<&[SnswSwitchMatrixNode]>,
    ) -> Result<Self, SnswError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNSW_MAGIC {
            return Err(SnswError::InvalidMagic(desc.magic));
        }
        if desc.version != SNSW_WIRE_VERSION {
            return Err(SnswError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNSW_DEFAULT_FLAGS {
            return Err(SnswError::InvalidFlags(desc.flags));
        }
        if !is_valid_snsw_profile(desc.profile_id) {
            return Err(SnswError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_ports_count == 0 {
            return Err(SnswError::EmptySwitchPortSet);
        }
        if desc.execution_latency_ns > MAX_SNSW_LATENCY_NS {
            return Err(SnswError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNSW_LATENCY_NS,
            });
        }

        if let Some(ports) = expected_ports {
            if ports.len() != desc.evaluated_ports_count as usize {
                return Err(SnswError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snsw(ports);
            if desc.crossbar_merkle_root != expected_merkle {
                return Err(SnswError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snsw(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_ports_count,
            [
                desc.mean_crossbar_path_fidelity_ppm,
                desc.mean_port_isolation_db_x100,
                desc.mean_cryo_cmos_switch_yield_ppm,
                desc.mean_flux_shuttle_isolation_db_x100,
                desc.mean_crossbar_switching_bandwidth_mhz,
                desc.mean_reconfiguration_settle_ns,
            ],
            desc.execution_latency_ns,
            &desc.crossbar_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnswError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snsw(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.crossbar_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnswError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snsw_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnswError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 323 Cryo-CMOS Crossbar Switch Matrix.
#[derive(Debug, Clone)]
pub struct SnswCryoSwitchMatrixEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnswCryoSwitchMatrixEngine {
    /// Initializes a new cryo-switch matrix engine with genesis root `SNSW-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNSW-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, switch port bounds, and aggregates means.
    pub fn step1_validate_ports(
        &self,
        profile_id: u16,
        epoch: u32,
        ports: &[SnswSwitchMatrixNode],
    ) -> Result<SnswValidatedBatch, SnswError> {
        if !is_valid_snsw_profile(profile_id) {
            return Err(SnswError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnswError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if ports.is_empty() {
            return Err(SnswError::EmptySwitchPortSet);
        }

        let mut sum_fidelity: u64 = 0;
        let mut sum_port_iso: u64 = 0;
        let mut sum_yield: u64 = 0;
        let mut sum_flux_iso: u64 = 0;
        let mut sum_bw: u64 = 0;
        let mut sum_settle: u64 = 0;

        for (index, port) in ports.iter().enumerate() {
            check_snsw_min_bound(
                index,
                "crossbar_path_fidelity_ppm",
                port.crossbar_path_fidelity_ppm,
                MIN_SNSW_PATH_FIDELITY_PPM,
                1_000_000,
            )?;
            check_snsw_min_bound(
                index,
                "port_to_port_isolation_db_x100",
                port.port_to_port_isolation_db_x100,
                MIN_SNSW_PORT_ISOLATION_DB_X100,
                6_500,
            )?;
            check_snsw_min_bound(
                index,
                "cryo_cmos_switch_yield_ppm",
                port.cryo_cmos_switch_yield_ppm,
                MIN_SNSW_SWITCH_YIELD_PPM,
                1_000_000,
            )?;
            check_snsw_min_bound(
                index,
                "flux_shuttle_isolation_db_x100",
                port.flux_shuttle_isolation_db_x100,
                MIN_SNSW_FLUX_ISOLATION_DB_X100,
                6_000,
            )?;
            if !(2_000..=80_000).contains(&port.crossbar_switching_bandwidth_mhz) {
                return Err(SnswError::PortOutOfBounds {
                    index,
                    field: "crossbar_switching_bandwidth_mhz",
                    value: port.crossbar_switching_bandwidth_mhz,
                });
            }
            if !(15..=1_500).contains(&port.reconfiguration_settle_ns) {
                return Err(SnswError::PortOutOfBounds {
                    index,
                    field: "reconfiguration_settle_ns",
                    value: port.reconfiguration_settle_ns,
                });
            }

            sum_fidelity += u64::from(port.crossbar_path_fidelity_ppm);
            sum_port_iso += u64::from(port.port_to_port_isolation_db_x100);
            sum_yield += u64::from(port.cryo_cmos_switch_yield_ppm);
            sum_flux_iso += u64::from(port.flux_shuttle_isolation_db_x100);
            sum_bw += u64::from(port.crossbar_switching_bandwidth_mhz);
            sum_settle += u64::from(port.reconfiguration_settle_ns);
        }

        let count = ports.len() as u64;
        Ok(SnswValidatedBatch {
            profile_id,
            epoch,
            evaluated_ports_count: ports.len() as u32,
            mean_crossbar_path_fidelity_ppm: (sum_fidelity / count) as u32,
            mean_port_isolation_db_x100: (sum_port_iso / count) as u32,
            mean_cryo_cmos_switch_yield_ppm: (sum_yield / count) as u32,
            mean_flux_shuttle_isolation_db_x100: (sum_flux_iso / count) as u32,
            mean_crossbar_switching_bandwidth_mhz: (sum_bw / count) as u32,
            mean_reconfiguration_settle_ns: (sum_settle / count) as u32,
            crossbar_merkle_root: derive_merkle_root_snsw(ports),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnswDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnswValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnswDescriptor, SnswError> {
        if execution_latency_ns > MAX_SNSW_LATENCY_NS {
            return Err(SnswError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNSW_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snsw(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_ports_count,
            [
                batch.mean_crossbar_path_fidelity_ppm,
                batch.mean_port_isolation_db_x100,
                batch.mean_cryo_cmos_switch_yield_ppm,
                batch.mean_flux_shuttle_isolation_db_x100,
                batch.mean_crossbar_switching_bandwidth_mhz,
                batch.mean_reconfiguration_settle_ns,
            ],
            execution_latency_ns,
            &batch.crossbar_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snsw(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.crossbar_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnswDescriptor {
            magic: SNSW_MAGIC,
            version: SNSW_WIRE_VERSION,
            flags: SNSW_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_ports_count: batch.evaluated_ports_count,
            mean_crossbar_path_fidelity_ppm: batch.mean_crossbar_path_fidelity_ppm,
            mean_port_isolation_db_x100: batch.mean_port_isolation_db_x100,
            mean_cryo_cmos_switch_yield_ppm: batch.mean_cryo_cmos_switch_yield_ppm,
            mean_flux_shuttle_isolation_db_x100: batch.mean_flux_shuttle_isolation_db_x100,
            mean_crossbar_switching_bandwidth_mhz: batch.mean_crossbar_switching_bandwidth_mhz,
            mean_reconfiguration_settle_ns: batch.mean_reconfiguration_settle_ns,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            crossbar_merkle_root: batch.crossbar_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snsw_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnswDescriptor,
        ports: &[SnswSwitchMatrixNode],
    ) -> Result<[u8; SNSW_DESCRIPTOR_BYTES], SnswError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnswError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnswDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(ports))?;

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
        ports: &[SnswSwitchMatrixNode],
        execution_latency_ns: u64,
    ) -> Result<(SnswDescriptor, [u8; SNSW_DESCRIPTOR_BYTES]), SnswError> {
        let batch = self.step1_validate_ports(profile_id, epoch, ports)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, ports)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a switch matrix port node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snsw_node(index: u32, epoch: u32) -> SnswSwitchMatrixNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNSWNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnswSwitchMatrixNode {
        switch_node_id: index + 1,
        crossbar_path_fidelity_ppm: 997_600 + (index * 17 + epoch * 7) % 2_200,
        port_to_port_isolation_db_x100: 3_520 + (index * 47 + epoch * 19) % 980,
        cryo_cmos_switch_yield_ppm: 997_100 + (index * 19 + epoch * 7) % 2_700,
        flux_shuttle_isolation_db_x100: 3_180 + (index * 53 + epoch * 23) % 920,
        crossbar_switching_bandwidth_mhz: 18_000 + (index * 1_150 + epoch * 450) % 22_000,
        reconfiguration_settle_ns: 125 + (index * 29 + epoch * 13) % 340,
        crossbar_route_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnswCryoSwitchMatrixEngine {
        SnswCryoSwitchMatrixEngine::new(
            blake3_hash(b"SNSW-UNIT-MAC-KEY"),
            blake3_hash(b"SNSW-UNIT-TX-HGEI"),
            blake3_hash(b"SNSW-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snsw_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnswDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_CRYO_CROSSBAR_LINE_SWITCHING,
            PROFILE_SUPERCONDUCTING_ROUTER_MUX_FABRIC,
            PROFILE_LOW_DISSIPATION_CRYO_CMOS_ARBITER,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let ports: Vec<SnswSwitchMatrixNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snsw_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNSW_LATENCY_NS
            } else {
                275_000 + (step as u64) * 35_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &ports, latency)
                .expect("valid Stage 323 SNSW latch must succeed");
            assert_eq!(desc.magic, SNSW_MAGIC);
            assert_eq!(desc.version, SNSW_WIRE_VERSION);
            assert_eq!(desc.flags, SNSW_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnswDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&ports))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snsw_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_ports(0xAAAA, 1, &[make_test_snsw_node(0, 1)]),
            Err(SnswError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_ports(PROFILE_CRYO_CROSSBAR_LINE_SWITCHING, 1, &[]),
            Err(SnswError::EmptySwitchPortSet)
        ));

        let mut low_fid = vec![make_test_snsw_node(0, 1), make_test_snsw_node(1, 1)];
        low_fid[1].crossbar_path_fidelity_ppm = MIN_SNSW_PATH_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SUPERCONDUCTING_ROUTER_MUX_FABRIC,
                1,
                &low_fid,
                140_000
            ),
            Err(SnswError::ThresholdBelowMinimum {
                index: 1,
                field: "crossbar_path_fidelity_ppm",
                ..
            })
        ));

        let mut low_iso = vec![make_test_snsw_node(0, 1)];
        low_iso[0].port_to_port_isolation_db_x100 = MIN_SNSW_PORT_ISOLATION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_LOW_DISSIPATION_CRYO_CMOS_ARBITER,
                1,
                &low_iso,
                140_000
            ),
            Err(SnswError::ThresholdBelowMinimum {
                field: "port_to_port_isolation_db_x100",
                ..
            })
        ));

        let mut high_settle = vec![make_test_snsw_node(0, 1)];
        high_settle[0].reconfiguration_settle_ns = 1_501;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_LOW_DISSIPATION_CRYO_CMOS_ARBITER,
                1,
                &high_settle,
                140_000
            ),
            Err(SnswError::PortOutOfBounds {
                field: "reconfiguration_settle_ns",
                ..
            })
        ));

        let good = vec![make_test_snsw_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_CRYO_CROSSBAR_LINE_SWITCHING,
                1,
                &good,
                MAX_SNSW_LATENCY_NS + 1
            ),
            Err(SnswError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnswDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnswError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snsw_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snsw_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snsw(&single),
            derive_merkle_root_snsw(&single)
        );
        let five: Vec<SnswSwitchMatrixNode> =
            (0..5).map(|idx| make_test_snsw_node(idx, 3)).collect();
        let eight: Vec<SnswSwitchMatrixNode> =
            (0..8).map(|idx| make_test_snsw_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snsw(&five);
        let r8 = derive_merkle_root_snsw(&eight);
        assert_ne!(r5, derive_merkle_root_snsw(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snsw(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snsw(&[]),
            blake3_hash(b"SNSW-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snsw_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snsw_node(0, 1);
        n.crossbar_path_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_ports(PROFILE_CRYO_CROSSBAR_LINE_SWITCHING, 1, &[n]),
            Err(SnswError::PortOutOfBounds {
                field: "crossbar_path_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_snsw_node(0, 1);
        n.port_to_port_isolation_db_x100 = 6_501;
        assert!(matches!(
            engine.step1_validate_ports(PROFILE_CRYO_CROSSBAR_LINE_SWITCHING, 1, &[n]),
            Err(SnswError::PortOutOfBounds {
                field: "port_to_port_isolation_db_x100",
                ..
            })
        ));

        let mut n = make_test_snsw_node(0, 1);
        n.cryo_cmos_switch_yield_ppm = MIN_SNSW_SWITCH_YIELD_PPM - 1;
        assert!(matches!(
            engine.step1_validate_ports(
                PROFILE_CRYO_CROSSBAR_LINE_SWITCHING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnswError::ThresholdBelowMinimum {
                field: "cryo_cmos_switch_yield_ppm",
                ..
            })
        ));
        n.cryo_cmos_switch_yield_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_ports(
                PROFILE_CRYO_CROSSBAR_LINE_SWITCHING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnswError::PortOutOfBounds {
                field: "cryo_cmos_switch_yield_ppm",
                ..
            })
        ));

        let mut n = make_test_snsw_node(0, 1);
        n.flux_shuttle_isolation_db_x100 = MIN_SNSW_FLUX_ISOLATION_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_ports(
                PROFILE_CRYO_CROSSBAR_LINE_SWITCHING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnswError::ThresholdBelowMinimum {
                field: "flux_shuttle_isolation_db_x100",
                ..
            })
        ));
        n.flux_shuttle_isolation_db_x100 = 6_001;
        assert!(matches!(
            engine.step1_validate_ports(
                PROFILE_CRYO_CROSSBAR_LINE_SWITCHING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnswError::PortOutOfBounds {
                field: "flux_shuttle_isolation_db_x100",
                ..
            })
        ));

        let mut n = make_test_snsw_node(0, 1);
        n.crossbar_switching_bandwidth_mhz = 1_999;
        assert!(matches!(
            engine.step1_validate_ports(
                PROFILE_CRYO_CROSSBAR_LINE_SWITCHING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnswError::PortOutOfBounds {
                field: "crossbar_switching_bandwidth_mhz",
                ..
            })
        ));
        n.crossbar_switching_bandwidth_mhz = 80_001;
        assert!(matches!(
            engine.step1_validate_ports(
                PROFILE_CRYO_CROSSBAR_LINE_SWITCHING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnswError::PortOutOfBounds {
                field: "crossbar_switching_bandwidth_mhz",
                ..
            })
        ));

        let mut n = make_test_snsw_node(0, 1);
        n.reconfiguration_settle_ns = 14;
        assert!(matches!(
            engine.step1_validate_ports(PROFILE_CRYO_CROSSBAR_LINE_SWITCHING, 1, &[n]),
            Err(SnswError::PortOutOfBounds {
                field: "reconfiguration_settle_ns",
                ..
            })
        ));

        let ports = vec![make_test_snsw_node(0, 1), make_test_snsw_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_SUPERCONDUCTING_ROUTER_MUX_FABRIC,
                1,
                &ports,
                265_000,
            )
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNSW");
        assert_eq!(wire[4], SNSW_WIRE_VERSION);
        assert_eq!(wire[5], SNSW_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_SUPERCONDUCTING_ROUTER_MUX_FABRIC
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
            265_000
        );
        assert_eq!(&wire[112..144], &desc.crossbar_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnswDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_ports must succeed"),
            desc
        );
    }
}
