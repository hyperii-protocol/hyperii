#![forbid(unsafe_code)]

//! Stage 377 (`SNDC`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding Sub-Kelvin Traveling-Wave Directional Coupler & Reverse-Pump Load
//! Guard Engine (`ADR-608`, `CONF-359`, Chapter 361).
//!
//! Enforces coupler directivity attenuation, passband coupling flatness, through-line
//! VSWR impedance stability, reverse-pump isolation, thermalized termination temperature
//! and coupled-port ripple bounds, and `< 10.00 ms` SLO gates over canonical 240-byte
//! wire frames authenticated under `HYPERII-V3-SNDC-DIRECTIONAL-COUPLER-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 377 (`SNDC`).
pub const SNDC_MAGIC: [u8; 4] = [0x53, 0x4E, 0x44, 0x43];
/// Wire protocol version for Stage 377 descriptors.
pub const SNDC_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SndcDescriptor`].
pub const SNDC_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 377 descriptors.
pub const SNDC_FLAG_DIRECTIVITY_LOCKED: u8 = 0x01;
pub const SNDC_FLAG_TERMINATION_THERMALIZED: u8 = 0x02;
pub const SNDC_FLAG_REVERSE_PUMP_DAMPED: u8 = 0x04;
pub const SNDC_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNDC_DEFAULT_FLAGS: u8 = SNDC_FLAG_DIRECTIVITY_LOCKED
    | SNDC_FLAG_TERMINATION_THERMALIZED
    | SNDC_FLAG_REVERSE_PUMP_DAMPED
    | SNDC_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic traveling-wave directional coupler guard profiles.
pub const PROFILE_BROADSIDE_STRIPLINE_20DB: u16 = 0x0101;
pub const PROFILE_LANGE_QUADRATURE_HYBRID_90: u16 = 0x0102;
pub const PROFILE_CRYO_TERMINATED_PUMP_PORT: u16 = 0x0103;

/// Maximum permitted directional coupler guard execution latency (10.00 ms).
pub const MAX_SNDC_LATENCY_NS: u64 = 10_000_000;
/// Minimum required directional coupler directivity (37.00 dB = 3,700 x100).
pub const MIN_SNDC_DIRECTIVITY_DB_X100: u32 = 3_700;
/// Minimum required coupled-arm passband flatness (0.995000 = 995,000 ppm).
pub const MIN_SNDC_COUPLING_FLATNESS_PPM: u32 = 995_000;
/// Minimum required through-line VSWR stability (0.996000 = 996,000 ppm).
pub const MIN_SNDC_VSWR_STABILITY_PPM: u32 = 996_000;
/// Minimum required reverse-pump port isolation (0.994000 = 994,000 ppm).
pub const MIN_SNDC_REVERSE_PUMP_ISOLATION_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 377 keyed MACs.
pub const SNDC_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNDC-DIRECTIONAL-COUPLER-V1";

/// Error variants surfaced by Stage 377 directional coupler guard engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SndcError {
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
    EmptyCouplerNodeSet,
    CouplerOutOfBounds {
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

impl fmt::Display for SndcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNDC descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNDC magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNDC wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNDC flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNDC profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNDC non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyCouplerNodeSet => {
                write!(f, "SNDC directional coupler node slice must not be empty")
            }
            Self::CouplerOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNDC coupler node {index} field `{field}` out of bounds: {value}"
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
                    "SNDC coupler node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNDC latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNDC directional coupler Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNDC telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNDC latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNDC keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SndcError {}

/// Single cryogenic directional coupler & reverse-pump load telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SndcDirectionalCouplerNode {
    pub coupler_node_id: u32,
    pub coupler_directivity_db_x100: u32,
    pub coupling_flatness_ppm: u32,
    pub through_line_vswr_stability_ppm: u32,
    pub reverse_pump_isolation_ppm: u32,
    pub termination_load_temp_mk: u32,
    pub coupled_port_ripple_mdb: u32,
    pub coupler_telemetry_digest: [u8; 32],
}

impl SndcDirectionalCouplerNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNDCLEAF");
        buf[8..12].copy_from_slice(&self.coupler_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.coupler_directivity_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.coupling_flatness_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.through_line_vswr_stability_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.reverse_pump_isolation_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.termination_load_temp_mk.to_le_bytes());
        buf[32..36].copy_from_slice(&self.coupled_port_ripple_mdb.to_le_bytes());
        buf[36..68].copy_from_slice(&self.coupler_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 377 (`SNDC`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SndcDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_couplers_count: u32,
    pub mean_coupler_directivity_db_x100: u32,
    pub mean_coupling_flatness_ppm: u32,
    pub mean_through_line_vswr_stability_ppm: u32,
    pub mean_reverse_pump_isolation_ppm: u32,
    pub mean_termination_load_temp_mk: u32,
    pub mean_coupled_port_ripple_mdb: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub coupler_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SndcDescriptor>() == SNDC_DESCRIPTOR_BYTES);

/// Validated directional coupler guard batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SndcValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_couplers_count: u32,
    pub mean_coupler_directivity_db_x100: u32,
    pub mean_coupling_flatness_ppm: u32,
    pub mean_through_line_vswr_stability_ppm: u32,
    pub mean_reverse_pump_isolation_ppm: u32,
    pub mean_termination_load_temp_mk: u32,
    pub mean_coupled_port_ripple_mdb: u32,
    pub coupler_merkle_root: [u8; 32],
}

/// Validates whether a Stage 377 directional coupler profile identifier is supported.
#[must_use]
pub const fn is_valid_sndc_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_BROADSIDE_STRIPLINE_20DB
            | PROFILE_LANGE_QUADRATURE_HYBRID_90
            | PROFILE_CRYO_TERMINATED_PUMP_PORT
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over directional coupler nodes.
#[must_use]
pub fn derive_merkle_root_sndc(nodes: &[SndcDirectionalCouplerNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNDC-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(SndcDirectionalCouplerNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNDC");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over directional coupler means and metadata.
#[must_use]
pub fn derive_telemetry_digest_sndc(
    profile_id: u16,
    epoch: u32,
    evaluated_couplers_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    coupler_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNDC-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_couplers_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(coupler_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_sndc(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    coupler_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNDC-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(coupler_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNDC_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_sndc_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNDC_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_sndc_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SndcError> {
    if value > max_allowed {
        return Err(SndcError::CouplerOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SndcError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SndcDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNDC_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNDC_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_couplers_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_coupler_directivity_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_coupling_flatness_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_through_line_vswr_stability_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_reverse_pump_isolation_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_termination_load_temp_mk.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_coupled_port_ripple_mdb.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.coupler_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SndcError> {
        if bytes.len() != SNDC_DESCRIPTOR_BYTES {
            return Err(SndcError::InvalidLength {
                expected: SNDC_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_couplers_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_coupler_directivity_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_coupling_flatness_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_through_line_vswr_stability_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_reverse_pump_isolation_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_termination_load_temp_mk =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_coupled_port_ripple_mdb =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut coupler_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        coupler_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_couplers_count,
            mean_coupler_directivity_db_x100,
            mean_coupling_flatness_ppm,
            mean_through_line_vswr_stability_ppm,
            mean_reverse_pump_isolation_ppm,
            mean_termination_load_temp_mk,
            mean_coupled_port_ripple_mdb,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            coupler_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 377 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SndcDirectionalCouplerNode]>,
    ) -> Result<Self, SndcError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNDC_MAGIC {
            return Err(SndcError::InvalidMagic(desc.magic));
        }
        if desc.version != SNDC_WIRE_VERSION {
            return Err(SndcError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNDC_DEFAULT_FLAGS {
            return Err(SndcError::InvalidFlags(desc.flags));
        }
        if !is_valid_sndc_profile(desc.profile_id) {
            return Err(SndcError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_couplers_count == 0 {
            return Err(SndcError::EmptyCouplerNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNDC_LATENCY_NS {
            return Err(SndcError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNDC_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_couplers_count as usize {
                return Err(SndcError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_sndc(nodes);
            if desc.coupler_merkle_root != expected_merkle {
                return Err(SndcError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_sndc(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_couplers_count,
            [
                desc.mean_coupler_directivity_db_x100,
                desc.mean_coupling_flatness_ppm,
                desc.mean_through_line_vswr_stability_ppm,
                desc.mean_reverse_pump_isolation_ppm,
                desc.mean_termination_load_temp_mk,
                desc.mean_coupled_port_ripple_mdb,
            ],
            desc.execution_latency_ns,
            &desc.coupler_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SndcError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_sndc(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.coupler_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SndcError::InvalidPostStateRoot);
        }

        let expected_mac = compute_sndc_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SndcError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 377 Directional Coupler & Reverse-Pump Guard.
#[derive(Debug, Clone)]
pub struct SndcDirectionalCouplerEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SndcDirectionalCouplerEngine {
    /// Initializes a new directional coupler guard engine with genesis root `SNDC-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNDC-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, directional coupler bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SndcDirectionalCouplerNode],
    ) -> Result<SndcValidatedBatch, SndcError> {
        if !is_valid_sndc_profile(profile_id) {
            return Err(SndcError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SndcError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SndcError::EmptyCouplerNodeSet);
        }

        let mut sum_dir: u64 = 0;
        let mut sum_flat: u64 = 0;
        let mut sum_vswr: u64 = 0;
        let mut sum_iso: u64 = 0;
        let mut sum_temp: u64 = 0;
        let mut sum_rip: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_sndc_min_bound(
                index,
                "coupler_directivity_db_x100",
                node.coupler_directivity_db_x100,
                MIN_SNDC_DIRECTIVITY_DB_X100,
                7_600,
            )?;
            check_sndc_min_bound(
                index,
                "coupling_flatness_ppm",
                node.coupling_flatness_ppm,
                MIN_SNDC_COUPLING_FLATNESS_PPM,
                1_000_000,
            )?;
            check_sndc_min_bound(
                index,
                "through_line_vswr_stability_ppm",
                node.through_line_vswr_stability_ppm,
                MIN_SNDC_VSWR_STABILITY_PPM,
                1_000_000,
            )?;
            check_sndc_min_bound(
                index,
                "reverse_pump_isolation_ppm",
                node.reverse_pump_isolation_ppm,
                MIN_SNDC_REVERSE_PUMP_ISOLATION_PPM,
                1_000_000,
            )?;
            if !(8..=85).contains(&node.termination_load_temp_mk) {
                return Err(SndcError::CouplerOutOfBounds {
                    index,
                    field: "termination_load_temp_mk",
                    value: node.termination_load_temp_mk,
                });
            }
            if !(1..=220).contains(&node.coupled_port_ripple_mdb) {
                return Err(SndcError::CouplerOutOfBounds {
                    index,
                    field: "coupled_port_ripple_mdb",
                    value: node.coupled_port_ripple_mdb,
                });
            }

            sum_dir += u64::from(node.coupler_directivity_db_x100);
            sum_flat += u64::from(node.coupling_flatness_ppm);
            sum_vswr += u64::from(node.through_line_vswr_stability_ppm);
            sum_iso += u64::from(node.reverse_pump_isolation_ppm);
            sum_temp += u64::from(node.termination_load_temp_mk);
            sum_rip += u64::from(node.coupled_port_ripple_mdb);
        }

        let count = nodes.len() as u64;
        Ok(SndcValidatedBatch {
            profile_id,
            epoch,
            evaluated_couplers_count: nodes.len() as u32,
            mean_coupler_directivity_db_x100: (sum_dir / count) as u32,
            mean_coupling_flatness_ppm: (sum_flat / count) as u32,
            mean_through_line_vswr_stability_ppm: (sum_vswr / count) as u32,
            mean_reverse_pump_isolation_ppm: (sum_iso / count) as u32,
            mean_termination_load_temp_mk: (sum_temp / count) as u32,
            mean_coupled_port_ripple_mdb: (sum_rip / count) as u32,
            coupler_merkle_root: derive_merkle_root_sndc(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SndcDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SndcValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SndcDescriptor, SndcError> {
        if execution_latency_ns > MAX_SNDC_LATENCY_NS {
            return Err(SndcError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNDC_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_sndc(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_couplers_count,
            [
                batch.mean_coupler_directivity_db_x100,
                batch.mean_coupling_flatness_ppm,
                batch.mean_through_line_vswr_stability_ppm,
                batch.mean_reverse_pump_isolation_ppm,
                batch.mean_termination_load_temp_mk,
                batch.mean_coupled_port_ripple_mdb,
            ],
            execution_latency_ns,
            &batch.coupler_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_sndc(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.coupler_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SndcDescriptor {
            magic: SNDC_MAGIC,
            version: SNDC_WIRE_VERSION,
            flags: SNDC_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_couplers_count: batch.evaluated_couplers_count,
            mean_coupler_directivity_db_x100: batch.mean_coupler_directivity_db_x100,
            mean_coupling_flatness_ppm: batch.mean_coupling_flatness_ppm,
            mean_through_line_vswr_stability_ppm: batch.mean_through_line_vswr_stability_ppm,
            mean_reverse_pump_isolation_ppm: batch.mean_reverse_pump_isolation_ppm,
            mean_termination_load_temp_mk: batch.mean_termination_load_temp_mk,
            mean_coupled_port_ripple_mdb: batch.mean_coupled_port_ripple_mdb,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            coupler_merkle_root: batch.coupler_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_sndc_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SndcDescriptor,
        nodes: &[SndcDirectionalCouplerNode],
    ) -> Result<[u8; SNDC_DESCRIPTOR_BYTES], SndcError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SndcError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SndcDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SndcDirectionalCouplerNode],
        execution_latency_ns: u64,
    ) -> Result<(SndcDescriptor, [u8; SNDC_DESCRIPTOR_BYTES]), SndcError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a cryogenic directional coupler node for tests and CLI sweeps.
#[must_use]
pub fn make_test_sndc_node(index: u32, epoch: u32) -> SndcDirectionalCouplerNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNDCNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SndcDirectionalCouplerNode {
        coupler_node_id: index + 1,
        coupler_directivity_db_x100: 4_540 + (index * 53 + epoch * 17) % 1_560,
        coupling_flatness_ppm: 997_640 + (index * 21 + epoch * 9) % 2_060,
        through_line_vswr_stability_ppm: 998_390 + (index * 19 + epoch * 7) % 1_430,
        reverse_pump_isolation_ppm: 996_890 + (index * 23 + epoch * 11) % 2_810,
        termination_load_temp_mk: 12 + (index * 5 + epoch * 3) % 36,
        coupled_port_ripple_mdb: 14 + (index * 11 + epoch * 7) % 110,
        coupler_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SndcDirectionalCouplerEngine {
        SndcDirectionalCouplerEngine::new(
            blake3_hash(b"SNDC-UNIT-MAC-KEY"),
            blake3_hash(b"SNDC-UNIT-TX-HGEI"),
            blake3_hash(b"SNDC-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn sndc_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SndcDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_BROADSIDE_STRIPLINE_20DB,
            PROFILE_LANGE_QUADRATURE_HYBRID_90,
            PROFILE_CRYO_TERMINATED_PUMP_PORT,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SndcDirectionalCouplerNode> = (0..(3 + step as u32))
                .map(|idx| make_test_sndc_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNDC_LATENCY_NS
            } else {
                185_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 377 SNDC latch must succeed");
            assert_eq!(desc.magic, SNDC_MAGIC);
            assert_eq!(desc.version, SNDC_WIRE_VERSION);
            assert_eq!(desc.flags, SNDC_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SndcDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn sndc_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_sndc_node(0, 1)]),
            Err(SndcError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_BROADSIDE_STRIPLINE_20DB, 1, &[]),
            Err(SndcError::EmptyCouplerNodeSet)
        ));

        let mut low_dir = vec![make_test_sndc_node(0, 1), make_test_sndc_node(1, 1)];
        low_dir[1].coupler_directivity_db_x100 = MIN_SNDC_DIRECTIVITY_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_LANGE_QUADRATURE_HYBRID_90, 1, &low_dir, 140_000),
            Err(SndcError::ThresholdBelowMinimum {
                index: 1,
                field: "coupler_directivity_db_x100",
                ..
            })
        ));

        let mut low_vswr = vec![make_test_sndc_node(0, 1)];
        low_vswr[0].through_line_vswr_stability_ppm = MIN_SNDC_VSWR_STABILITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_CRYO_TERMINATED_PUMP_PORT, 1, &low_vswr, 140_000),
            Err(SndcError::ThresholdBelowMinimum {
                field: "through_line_vswr_stability_ppm",
                ..
            })
        ));

        let mut high_rip = vec![make_test_sndc_node(0, 1)];
        high_rip[0].coupled_port_ripple_mdb = 221;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_CRYO_TERMINATED_PUMP_PORT, 1, &high_rip, 140_000),
            Err(SndcError::CouplerOutOfBounds {
                field: "coupled_port_ripple_mdb",
                ..
            })
        ));

        let good = vec![make_test_sndc_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_BROADSIDE_STRIPLINE_20DB,
                1,
                &good,
                MAX_SNDC_LATENCY_NS + 1
            ),
            Err(SndcError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SndcDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SndcError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn sndc_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_sndc_node(0, 3)];
        assert_eq!(
            derive_merkle_root_sndc(&single),
            derive_merkle_root_sndc(&single)
        );
        let five: Vec<SndcDirectionalCouplerNode> =
            (0..5).map(|idx| make_test_sndc_node(idx, 3)).collect();
        let eight: Vec<SndcDirectionalCouplerNode> =
            (0..8).map(|idx| make_test_sndc_node(idx, 3)).collect();
        let r5 = derive_merkle_root_sndc(&five);
        let r8 = derive_merkle_root_sndc(&eight);
        assert_ne!(r5, derive_merkle_root_sndc(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_sndc(&reversed), r5);
        assert_eq!(
            derive_merkle_root_sndc(&[]),
            blake3_hash(b"SNDC-EMPTY-MERKLE")
        );
    }

    #[test]
    fn sndc_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_sndc_node(0, 1);
        n.coupler_directivity_db_x100 = 7_601;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_BROADSIDE_STRIPLINE_20DB, 1, &[n]),
            Err(SndcError::CouplerOutOfBounds {
                field: "coupler_directivity_db_x100",
                ..
            })
        ));

        let mut n = make_test_sndc_node(0, 1);
        n.coupling_flatness_ppm = MIN_SNDC_COUPLING_FLATNESS_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_BROADSIDE_STRIPLINE_20DB,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SndcError::ThresholdBelowMinimum {
                field: "coupling_flatness_ppm",
                ..
            })
        ));
        n.coupling_flatness_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_BROADSIDE_STRIPLINE_20DB, 1, &[n]),
            Err(SndcError::CouplerOutOfBounds {
                field: "coupling_flatness_ppm",
                ..
            })
        ));

        let mut n = make_test_sndc_node(0, 1);
        n.through_line_vswr_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_BROADSIDE_STRIPLINE_20DB, 1, &[n]),
            Err(SndcError::CouplerOutOfBounds {
                field: "through_line_vswr_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_sndc_node(0, 1);
        n.reverse_pump_isolation_ppm = MIN_SNDC_REVERSE_PUMP_ISOLATION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_BROADSIDE_STRIPLINE_20DB,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SndcError::ThresholdBelowMinimum {
                field: "reverse_pump_isolation_ppm",
                ..
            })
        ));
        n.reverse_pump_isolation_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_BROADSIDE_STRIPLINE_20DB, 1, &[n]),
            Err(SndcError::CouplerOutOfBounds {
                field: "reverse_pump_isolation_ppm",
                ..
            })
        ));

        let mut n = make_test_sndc_node(0, 1);
        n.termination_load_temp_mk = 7;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_BROADSIDE_STRIPLINE_20DB,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SndcError::CouplerOutOfBounds {
                field: "termination_load_temp_mk",
                ..
            })
        ));
        n.termination_load_temp_mk = 86;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_BROADSIDE_STRIPLINE_20DB, 1, &[n]),
            Err(SndcError::CouplerOutOfBounds {
                field: "termination_load_temp_mk",
                ..
            })
        ));

        let mut n = make_test_sndc_node(0, 1);
        n.coupled_port_ripple_mdb = 0;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_BROADSIDE_STRIPLINE_20DB, 1, &[n]),
            Err(SndcError::CouplerOutOfBounds {
                field: "coupled_port_ripple_mdb",
                ..
            })
        ));

        let nodes = vec![make_test_sndc_node(0, 1), make_test_sndc_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_LANGE_QUADRATURE_HYBRID_90, 1, &nodes, 200_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNDC");
        assert_eq!(wire[4], SNDC_WIRE_VERSION);
        assert_eq!(wire[5], SNDC_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_LANGE_QUADRATURE_HYBRID_90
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
            200_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.coupler_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SndcDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn sndc_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SndcDirectionalCouplerNode {
            coupler_node_id: 1,
            coupler_directivity_db_x100: MIN_SNDC_DIRECTIVITY_DB_X100,
            coupling_flatness_ppm: MIN_SNDC_COUPLING_FLATNESS_PPM,
            through_line_vswr_stability_ppm: MIN_SNDC_VSWR_STABILITY_PPM,
            reverse_pump_isolation_ppm: MIN_SNDC_REVERSE_PUMP_ISOLATION_PPM,
            termination_load_temp_mk: 8,
            coupled_port_ripple_mdb: 1,
            coupler_telemetry_digest: blake3_hash(b"MIN-COUPLER"),
        };
        let max_node = SndcDirectionalCouplerNode {
            coupler_node_id: 2,
            coupler_directivity_db_x100: 7_600,
            coupling_flatness_ppm: 1_000_000,
            through_line_vswr_stability_ppm: 1_000_000,
            reverse_pump_isolation_ppm: 1_000_000,
            termination_load_temp_mk: 85,
            coupled_port_ripple_mdb: 220,
            coupler_telemetry_digest: blake3_hash(b"MAX-COUPLER"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_CRYO_TERMINATED_PUMP_PORT,
                1,
                &[min_node, max_node],
                MAX_SNDC_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_coupler_directivity_db_x100, 5_650);
        assert_eq!(desc.mean_coupling_flatness_ppm, 997_500);
        assert_eq!(desc.mean_through_line_vswr_stability_ppm, 998_000);
        assert_eq!(desc.mean_reverse_pump_isolation_ppm, 997_000);
        assert_eq!(desc.mean_termination_load_temp_mk, 46);
        assert_eq!(desc.mean_coupled_port_ripple_mdb, 110);
        assert_eq!(desc.execution_latency_ns, MAX_SNDC_LATENCY_NS);
    }
}
