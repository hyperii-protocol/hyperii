#![forbid(unsafe_code)]

//! Stage 345 (`SNBT` — ADR-576 / CONF-327 / Chapter 329):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Sub-Kelvin Bias-Tee Reactive Diplexer & DC/RF Isolation Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across sub-kelvin bias-tee reactive diplexer nodes, a fixed
//! 240-byte zero-padding `#[repr(C)]` wire descriptor (`SNBT`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-SNBT-BIAS-TEE-DIPLEXER-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 345 (`SNBT`).
pub const SNBT_MAGIC: [u8; 4] = [0x53, 0x4E, 0x42, 0x54];
/// Wire protocol version for Stage 345 descriptors.
pub const SNBT_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnbtDescriptor`].
pub const SNBT_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 345 descriptors.
pub const SNBT_FLAG_DC_RF_ISOLATED: u8 = 0x01;
pub const SNBT_FLAG_REACTIVE_MATCH_LOCKED: u8 = 0x02;
pub const SNBT_FLAG_PULSE_DISTORTION_SUPPRESSED: u8 = 0x04;
pub const SNBT_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNBT_DEFAULT_FLAGS: u8 = SNBT_FLAG_DC_RF_ISOLATED
    | SNBT_FLAG_REACTIVE_MATCH_LOCKED
    | SNBT_FLAG_PULSE_DISTORTION_SUPPRESSED
    | SNBT_FLAG_PQ_AUTHENTICATED;

/// Supported sub-kelvin bias-tee reactive diplexer & DC/RF isolation profiles.
pub const PROFILE_SUPERCONDUCTING_COPLANAR_BIAS_TEE: u16 = 0x0101;
pub const PROFILE_NON_DISSIPATIVE_LC_DIPLEXER_BANK: u16 = 0x0102;
pub const PROFILE_WIDEBAND_FAST_FLUX_PULSE_COMBINE: u16 = 0x0103;

/// Maximum permitted bias-tee diplexer execution latency (10.00 ms).
pub const MAX_SNBT_LATENCY_NS: u64 = 10_000_000;
/// Minimum required DC-to-RF port isolation (36.00 dB = 3,600 x100).
pub const MIN_SNBT_DC_RF_ISOLATION_DB_X100: u32 = 3_600;
/// Minimum required RF transmission path insertion fidelity (0.995000 = 995,000 ppm).
pub const MIN_SNBT_RF_INSERTION_FIDELITY_PPM: u32 = 995_000;
/// Minimum required fast flux-pulse step response fidelity (0.996000 = 996,000 ppm).
pub const MIN_SNBT_STEP_RESPONSE_FIDELITY_PPM: u32 = 996_000;
/// Minimum required reactive diplexer 50-ohm impedance balance (0.994000 = 994,000 ppm).
pub const MIN_SNBT_IMPEDANCE_BALANCE_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 345 keyed MACs.
pub const SNBT_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNBT-BIAS-TEE-DIPLEXER-V1";

/// Error variants surfaced by Stage 345 bias-tee diplexer synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnbtError {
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
    EmptyBiasTeeSet,
    DiplexerOutOfBounds {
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

impl fmt::Display for SnbtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNBT byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNBT magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNBT wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNBT flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNBT bias-tee profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNBT epoch {provided_epoch} (last latched: {last_epoch})"
            ),
            Self::EmptyBiasTeeSet => write!(f, "empty SNBT bias-tee diplexer node set"),
            Self::DiplexerOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNBT bias-tee node {index} field `{field}` out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNBT bias-tee node {index} field `{field}` = {value} below minimum {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNBT latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "invalid SNBT bias-tee Merkle root"),
            Self::InvalidTelemetryDigest => write!(f, "invalid SNBT telemetry digest"),
            Self::InvalidPostStateRoot => write!(f, "invalid SNBT latched post-state root"),
            Self::InvalidMac => write!(f, "invalid SNBT keyed BLAKE3 MAC"),
        }
    }
}

impl std::error::Error for SnbtError {}

/// Per-node bias-tee reactive diplexer & DC/RF isolation telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnbtBiasTeeNode {
    pub diplexer_node_id: u32,
    pub dc_rf_port_isolation_db_x100: u32,
    pub rf_insertion_fidelity_ppm: u32,
    pub pulse_step_response_fidelity_ppm: u32,
    pub reactive_impedance_balance_ppm: u32,
    pub corner_crossover_freq_mhz: u32,
    pub leakage_current_na: u32,
    pub diplexer_telemetry_digest: [u8; 32],
}

impl SnbtBiasTeeNode {
    /// Deterministic BLAKE3 leaf hash representing this bias-tee diplexer node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNBTLEAF");
        buf[8..12].copy_from_slice(&self.diplexer_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.dc_rf_port_isolation_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.rf_insertion_fidelity_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.pulse_step_response_fidelity_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.reactive_impedance_balance_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.corner_crossover_freq_mhz.to_le_bytes());
        buf[32..36].copy_from_slice(&self.leakage_current_na.to_le_bytes());
        buf[36..68].copy_from_slice(&self.diplexer_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 345 (`SNBT`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnbtDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_diplexers_count: u32,
    pub mean_dc_rf_port_isolation_db_x100: u32,
    pub mean_rf_insertion_fidelity_ppm: u32,
    pub mean_pulse_step_response_fidelity_ppm: u32,
    pub mean_reactive_impedance_balance_ppm: u32,
    pub mean_corner_crossover_freq_mhz: u32,
    pub mean_leakage_current_na: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub diplexer_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnbtDescriptor>() == SNBT_DESCRIPTOR_BYTES);

/// Validated bias-tee batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnbtValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_diplexers_count: u32,
    pub mean_dc_rf_port_isolation_db_x100: u32,
    pub mean_rf_insertion_fidelity_ppm: u32,
    pub mean_pulse_step_response_fidelity_ppm: u32,
    pub mean_reactive_impedance_balance_ppm: u32,
    pub mean_corner_crossover_freq_mhz: u32,
    pub mean_leakage_current_na: u32,
    pub diplexer_merkle_root: [u8; 32],
}

/// Validates whether a Stage 345 bias-tee profile identifier is supported.
#[must_use]
pub const fn is_valid_snbt_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_SUPERCONDUCTING_COPLANAR_BIAS_TEE
            | PROFILE_NON_DISSIPATIVE_LC_DIPLEXER_BANK
            | PROFILE_WIDEBAND_FAST_FLUX_PULSE_COMBINE
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over bias-tee nodes.
#[must_use]
pub fn derive_merkle_root_snbt(nodes: &[SnbtBiasTeeNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNBT-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SnbtBiasTeeNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNBT");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over bias-tee means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snbt(
    profile_id: u16,
    epoch: u32,
    evaluated_diplexers_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    diplexer_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNBT-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_diplexers_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(diplexer_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snbt(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    diplexer_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNBT-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(diplexer_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNBT_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snbt_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNBT_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snbt_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnbtError> {
    if value > max_allowed {
        return Err(SnbtError::DiplexerOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnbtError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnbtDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNBT_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNBT_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_diplexers_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_dc_rf_port_isolation_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_rf_insertion_fidelity_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_pulse_step_response_fidelity_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_reactive_impedance_balance_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_corner_crossover_freq_mhz.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_leakage_current_na.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.diplexer_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnbtError> {
        if bytes.len() != SNBT_DESCRIPTOR_BYTES {
            return Err(SnbtError::InvalidLength {
                expected: SNBT_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_diplexers_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_dc_rf_port_isolation_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_rf_insertion_fidelity_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_pulse_step_response_fidelity_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_reactive_impedance_balance_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_corner_crossover_freq_mhz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_leakage_current_na =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut diplexer_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        diplexer_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_diplexers_count,
            mean_dc_rf_port_isolation_db_x100,
            mean_rf_insertion_fidelity_ppm,
            mean_pulse_step_response_fidelity_ppm,
            mean_reactive_impedance_balance_ppm,
            mean_corner_crossover_freq_mhz,
            mean_leakage_current_na,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            diplexer_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 345 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnbtBiasTeeNode]>,
    ) -> Result<Self, SnbtError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNBT_MAGIC {
            return Err(SnbtError::InvalidMagic(desc.magic));
        }
        if desc.version != SNBT_WIRE_VERSION {
            return Err(SnbtError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNBT_DEFAULT_FLAGS {
            return Err(SnbtError::InvalidFlags(desc.flags));
        }
        if !is_valid_snbt_profile(desc.profile_id) {
            return Err(SnbtError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_diplexers_count == 0 {
            return Err(SnbtError::EmptyBiasTeeSet);
        }
        if desc.execution_latency_ns > MAX_SNBT_LATENCY_NS {
            return Err(SnbtError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNBT_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_diplexers_count as usize {
                return Err(SnbtError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snbt(nodes);
            if desc.diplexer_merkle_root != expected_merkle {
                return Err(SnbtError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snbt(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_diplexers_count,
            [
                desc.mean_dc_rf_port_isolation_db_x100,
                desc.mean_rf_insertion_fidelity_ppm,
                desc.mean_pulse_step_response_fidelity_ppm,
                desc.mean_reactive_impedance_balance_ppm,
                desc.mean_corner_crossover_freq_mhz,
                desc.mean_leakage_current_na,
            ],
            desc.execution_latency_ns,
            &desc.diplexer_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnbtError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snbt(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.diplexer_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnbtError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snbt_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnbtError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 345 Bias-Tee Reactive Diplexer & DC/RF Isolation.
#[derive(Debug, Clone)]
pub struct SnbtBiasTeeDiplexerEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnbtBiasTeeDiplexerEngine {
    /// Initializes a new bias-tee diplexer engine with genesis root `SNBT-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNBT-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, bias-tee bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnbtBiasTeeNode],
    ) -> Result<SnbtValidatedBatch, SnbtError> {
        if !is_valid_snbt_profile(profile_id) {
            return Err(SnbtError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnbtError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnbtError::EmptyBiasTeeSet);
        }

        let mut sum_iso: u64 = 0;
        let mut sum_rf: u64 = 0;
        let mut sum_step: u64 = 0;
        let mut sum_bal: u64 = 0;
        let mut sum_freq: u64 = 0;
        let mut sum_leak: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snbt_min_bound(
                index,
                "dc_rf_port_isolation_db_x100",
                node.dc_rf_port_isolation_db_x100,
                MIN_SNBT_DC_RF_ISOLATION_DB_X100,
                8_000,
            )?;
            check_snbt_min_bound(
                index,
                "rf_insertion_fidelity_ppm",
                node.rf_insertion_fidelity_ppm,
                MIN_SNBT_RF_INSERTION_FIDELITY_PPM,
                1_000_000,
            )?;
            check_snbt_min_bound(
                index,
                "pulse_step_response_fidelity_ppm",
                node.pulse_step_response_fidelity_ppm,
                MIN_SNBT_STEP_RESPONSE_FIDELITY_PPM,
                1_000_000,
            )?;
            check_snbt_min_bound(
                index,
                "reactive_impedance_balance_ppm",
                node.reactive_impedance_balance_ppm,
                MIN_SNBT_IMPEDANCE_BALANCE_PPM,
                1_000_000,
            )?;
            if !(10..=2_500).contains(&node.corner_crossover_freq_mhz) {
                return Err(SnbtError::DiplexerOutOfBounds {
                    index,
                    field: "corner_crossover_freq_mhz",
                    value: node.corner_crossover_freq_mhz,
                });
            }
            if !(1..=450).contains(&node.leakage_current_na) {
                return Err(SnbtError::DiplexerOutOfBounds {
                    index,
                    field: "leakage_current_na",
                    value: node.leakage_current_na,
                });
            }

            sum_iso += u64::from(node.dc_rf_port_isolation_db_x100);
            sum_rf += u64::from(node.rf_insertion_fidelity_ppm);
            sum_step += u64::from(node.pulse_step_response_fidelity_ppm);
            sum_bal += u64::from(node.reactive_impedance_balance_ppm);
            sum_freq += u64::from(node.corner_crossover_freq_mhz);
            sum_leak += u64::from(node.leakage_current_na);
        }

        let count = nodes.len() as u64;
        Ok(SnbtValidatedBatch {
            profile_id,
            epoch,
            evaluated_diplexers_count: nodes.len() as u32,
            mean_dc_rf_port_isolation_db_x100: (sum_iso / count) as u32,
            mean_rf_insertion_fidelity_ppm: (sum_rf / count) as u32,
            mean_pulse_step_response_fidelity_ppm: (sum_step / count) as u32,
            mean_reactive_impedance_balance_ppm: (sum_bal / count) as u32,
            mean_corner_crossover_freq_mhz: (sum_freq / count) as u32,
            mean_leakage_current_na: (sum_leak / count) as u32,
            diplexer_merkle_root: derive_merkle_root_snbt(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnbtDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnbtValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnbtDescriptor, SnbtError> {
        if execution_latency_ns > MAX_SNBT_LATENCY_NS {
            return Err(SnbtError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNBT_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snbt(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_diplexers_count,
            [
                batch.mean_dc_rf_port_isolation_db_x100,
                batch.mean_rf_insertion_fidelity_ppm,
                batch.mean_pulse_step_response_fidelity_ppm,
                batch.mean_reactive_impedance_balance_ppm,
                batch.mean_corner_crossover_freq_mhz,
                batch.mean_leakage_current_na,
            ],
            execution_latency_ns,
            &batch.diplexer_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snbt(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.diplexer_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnbtDescriptor {
            magic: SNBT_MAGIC,
            version: SNBT_WIRE_VERSION,
            flags: SNBT_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_diplexers_count: batch.evaluated_diplexers_count,
            mean_dc_rf_port_isolation_db_x100: batch.mean_dc_rf_port_isolation_db_x100,
            mean_rf_insertion_fidelity_ppm: batch.mean_rf_insertion_fidelity_ppm,
            mean_pulse_step_response_fidelity_ppm: batch.mean_pulse_step_response_fidelity_ppm,
            mean_reactive_impedance_balance_ppm: batch.mean_reactive_impedance_balance_ppm,
            mean_corner_crossover_freq_mhz: batch.mean_corner_crossover_freq_mhz,
            mean_leakage_current_na: batch.mean_leakage_current_na,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            diplexer_merkle_root: batch.diplexer_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snbt_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnbtDescriptor,
        nodes: &[SnbtBiasTeeNode],
    ) -> Result<[u8; SNBT_DESCRIPTOR_BYTES], SnbtError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnbtError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnbtDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnbtBiasTeeNode],
        execution_latency_ns: u64,
    ) -> Result<(SnbtDescriptor, [u8; SNBT_DESCRIPTOR_BYTES]), SnbtError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a bias-tee node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snbt_node(index: u32, epoch: u32) -> SnbtBiasTeeNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNBTNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnbtBiasTeeNode {
        diplexer_node_id: index + 1,
        dc_rf_port_isolation_db_x100: 4_380 + (index * 53 + epoch * 23) % 2_200,
        rf_insertion_fidelity_ppm: 997_600 + (index * 19 + epoch * 7) % 2_150,
        pulse_step_response_fidelity_ppm: 998_200 + (index * 17 + epoch * 5) % 1_650,
        reactive_impedance_balance_ppm: 996_900 + (index * 23 + epoch * 11) % 2_850,
        corner_crossover_freq_mhz: 180 + (index * 55 + epoch * 21) % 950,
        leakage_current_na: 18 + (index * 11 + epoch * 5) % 160,
        diplexer_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnbtBiasTeeDiplexerEngine {
        SnbtBiasTeeDiplexerEngine::new(
            blake3_hash(b"SNBT-UNIT-MAC-KEY"),
            blake3_hash(b"SNBT-UNIT-TX-HGEI"),
            blake3_hash(b"SNBT-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snbt_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnbtDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_SUPERCONDUCTING_COPLANAR_BIAS_TEE,
            PROFILE_NON_DISSIPATIVE_LC_DIPLEXER_BANK,
            PROFILE_WIDEBAND_FAST_FLUX_PULSE_COMBINE,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnbtBiasTeeNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snbt_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNBT_LATENCY_NS
            } else {
                235_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 345 SNBT latch must succeed");
            assert_eq!(desc.magic, SNBT_MAGIC);
            assert_eq!(desc.version, SNBT_WIRE_VERSION);
            assert_eq!(desc.flags, SNBT_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnbtDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snbt_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snbt_node(0, 1)]),
            Err(SnbtError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUPERCONDUCTING_COPLANAR_BIAS_TEE, 1, &[]),
            Err(SnbtError::EmptyBiasTeeSet)
        ));

        let mut low_iso = vec![make_test_snbt_node(0, 1), make_test_snbt_node(1, 1)];
        low_iso[1].dc_rf_port_isolation_db_x100 = MIN_SNBT_DC_RF_ISOLATION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_NON_DISSIPATIVE_LC_DIPLEXER_BANK,
                1,
                &low_iso,
                140_000
            ),
            Err(SnbtError::ThresholdBelowMinimum {
                index: 1,
                field: "dc_rf_port_isolation_db_x100",
                ..
            })
        ));

        let mut low_rf = vec![make_test_snbt_node(0, 1)];
        low_rf[0].rf_insertion_fidelity_ppm = MIN_SNBT_RF_INSERTION_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_WIDEBAND_FAST_FLUX_PULSE_COMBINE,
                1,
                &low_rf,
                140_000
            ),
            Err(SnbtError::ThresholdBelowMinimum {
                field: "rf_insertion_fidelity_ppm",
                ..
            })
        ));

        let mut high_leak = vec![make_test_snbt_node(0, 1)];
        high_leak[0].leakage_current_na = 451;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_WIDEBAND_FAST_FLUX_PULSE_COMBINE,
                1,
                &high_leak,
                140_000
            ),
            Err(SnbtError::DiplexerOutOfBounds {
                field: "leakage_current_na",
                ..
            })
        ));

        let good = vec![make_test_snbt_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SUPERCONDUCTING_COPLANAR_BIAS_TEE,
                1,
                &good,
                MAX_SNBT_LATENCY_NS + 1
            ),
            Err(SnbtError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnbtDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnbtError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snbt_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snbt_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snbt(&single),
            derive_merkle_root_snbt(&single)
        );
        let five: Vec<SnbtBiasTeeNode> = (0..5).map(|idx| make_test_snbt_node(idx, 3)).collect();
        let eight: Vec<SnbtBiasTeeNode> = (0..8).map(|idx| make_test_snbt_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snbt(&five);
        let r8 = derive_merkle_root_snbt(&eight);
        assert_ne!(r5, derive_merkle_root_snbt(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snbt(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snbt(&[]),
            blake3_hash(b"SNBT-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snbt_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snbt_node(0, 1);
        n.dc_rf_port_isolation_db_x100 = 8_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUPERCONDUCTING_COPLANAR_BIAS_TEE, 1, &[n]),
            Err(SnbtError::DiplexerOutOfBounds {
                field: "dc_rf_port_isolation_db_x100",
                ..
            })
        ));

        let mut n = make_test_snbt_node(0, 1);
        n.rf_insertion_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUPERCONDUCTING_COPLANAR_BIAS_TEE, 1, &[n]),
            Err(SnbtError::DiplexerOutOfBounds {
                field: "rf_insertion_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_snbt_node(0, 1);
        n.pulse_step_response_fidelity_ppm = MIN_SNBT_STEP_RESPONSE_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUPERCONDUCTING_COPLANAR_BIAS_TEE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnbtError::ThresholdBelowMinimum {
                field: "pulse_step_response_fidelity_ppm",
                ..
            })
        ));
        n.pulse_step_response_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUPERCONDUCTING_COPLANAR_BIAS_TEE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnbtError::DiplexerOutOfBounds {
                field: "pulse_step_response_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_snbt_node(0, 1);
        n.reactive_impedance_balance_ppm = MIN_SNBT_IMPEDANCE_BALANCE_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUPERCONDUCTING_COPLANAR_BIAS_TEE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnbtError::ThresholdBelowMinimum {
                field: "reactive_impedance_balance_ppm",
                ..
            })
        ));
        n.reactive_impedance_balance_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUPERCONDUCTING_COPLANAR_BIAS_TEE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnbtError::DiplexerOutOfBounds {
                field: "reactive_impedance_balance_ppm",
                ..
            })
        ));

        let mut n = make_test_snbt_node(0, 1);
        n.corner_crossover_freq_mhz = 9;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUPERCONDUCTING_COPLANAR_BIAS_TEE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnbtError::DiplexerOutOfBounds {
                field: "corner_crossover_freq_mhz",
                ..
            })
        ));
        n.corner_crossover_freq_mhz = 2_501;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUPERCONDUCTING_COPLANAR_BIAS_TEE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnbtError::DiplexerOutOfBounds {
                field: "corner_crossover_freq_mhz",
                ..
            })
        ));

        let mut n = make_test_snbt_node(0, 1);
        n.leakage_current_na = 0;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUPERCONDUCTING_COPLANAR_BIAS_TEE, 1, &[n]),
            Err(SnbtError::DiplexerOutOfBounds {
                field: "leakage_current_na",
                ..
            })
        ));

        let nodes = vec![make_test_snbt_node(0, 1), make_test_snbt_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_NON_DISSIPATIVE_LC_DIPLEXER_BANK, 1, &nodes, 235_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNBT");
        assert_eq!(wire[4], SNBT_WIRE_VERSION);
        assert_eq!(wire[5], SNBT_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_NON_DISSIPATIVE_LC_DIPLEXER_BANK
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
            235_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.diplexer_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnbtDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn snbt_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnbtBiasTeeNode {
            diplexer_node_id: 1,
            dc_rf_port_isolation_db_x100: MIN_SNBT_DC_RF_ISOLATION_DB_X100,
            rf_insertion_fidelity_ppm: MIN_SNBT_RF_INSERTION_FIDELITY_PPM,
            pulse_step_response_fidelity_ppm: MIN_SNBT_STEP_RESPONSE_FIDELITY_PPM,
            reactive_impedance_balance_ppm: MIN_SNBT_IMPEDANCE_BALANCE_PPM,
            corner_crossover_freq_mhz: 10,
            leakage_current_na: 1,
            diplexer_telemetry_digest: blake3_hash(b"MIN-BIAS-TEE"),
        };
        let max_node = SnbtBiasTeeNode {
            diplexer_node_id: 2,
            dc_rf_port_isolation_db_x100: 8_000,
            rf_insertion_fidelity_ppm: 1_000_000,
            pulse_step_response_fidelity_ppm: 1_000_000,
            reactive_impedance_balance_ppm: 1_000_000,
            corner_crossover_freq_mhz: 2_500,
            leakage_current_na: 450,
            diplexer_telemetry_digest: blake3_hash(b"MAX-BIAS-TEE"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_WIDEBAND_FAST_FLUX_PULSE_COMBINE,
                1,
                &[min_node, max_node],
                MAX_SNBT_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_dc_rf_port_isolation_db_x100, 5_800);
        assert_eq!(desc.mean_rf_insertion_fidelity_ppm, 997_500);
        assert_eq!(desc.mean_pulse_step_response_fidelity_ppm, 998_000);
        assert_eq!(desc.mean_reactive_impedance_balance_ppm, 997_000);
        assert_eq!(desc.mean_corner_crossover_freq_mhz, 1_255);
        assert_eq!(desc.mean_leakage_current_na, 225);
        assert_eq!(desc.execution_latency_ns, MAX_SNBT_LATENCY_NS);
    }
}
