#![forbid(unsafe_code)]

//! Stage 303 (`SNMX` — ADR-534 / CONF-285 / Chapter 287):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit
//! Non-Abelian Braiding Quasiparticle-Poisoning Suppression, Parity-Lifetime
//! Watchdog & Dynamic Flux-Bias Stabilization Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across cryogenic nanowire quasiparticle traps, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`SNMX`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-SNMX-QUASIPARTICLE-POISONING-SUPPRESSION-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 303 (`SNMX`).
pub const SNMX_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4D, 0x58];
/// Wire protocol version for Stage 303 descriptors.
pub const SNMX_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnmxDescriptor`].
pub const SNMX_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 303 descriptors.
pub const SNMX_FLAG_QUASIPARTICLE_SHIELDED: u8 = 0x01;
pub const SNMX_FLAG_PARITY_WATCHDOG_ACTIVE: u8 = 0x02;
pub const SNMX_FLAG_FLUX_BIAS_LOCKED: u8 = 0x04;
pub const SNMX_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNMX_DEFAULT_FLAGS: u8 = SNMX_FLAG_QUASIPARTICLE_SHIELDED
    | SNMX_FLAG_PARITY_WATCHDOG_ACTIVE
    | SNMX_FLAG_FLUX_BIAS_LOCKED
    | SNMX_FLAG_PQ_AUTHENTICATED;

/// Supported quasiparticle-poisoning suppression profiles.
pub const PROFILE_QUASIPARTICLE_PHONON_TRAP_SHIELD: u16 = 0x0101;
pub const PROFILE_PARITY_LIFETIME_FLUX_LOCK: u16 = 0x0102;
pub const PROFILE_SUBGAP_CONDUCTION_SUPPRESSION: u16 = 0x0103;

/// Maximum permitted stabilization execution latency (10.00 ms).
pub const MAX_SNMX_LATENCY_NS: u64 = 10_000_000;
/// Minimum required parity lifetime (1,000 us = 1.0 ms).
pub const MIN_SNMX_PARITY_LIFETIME_US: u32 = 1_000;
/// Minimum required flux-bias stability (0.990000 = 990,000 ppm).
pub const MIN_SNMX_FLUX_STABILITY_PPM: u32 = 990_000;
/// Minimum required braid retention fidelity (0.992000 = 992,000 ppm).
pub const MIN_SNMX_RETENTION_FIDELITY_PPM: u32 = 992_000;

/// Cryptographic domain separation string for Stage 303 keyed MACs.
pub const SNMX_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNMX-QUASIPARTICLE-POISONING-SUPPRESSION-V1";

/// Error variants surfaced by Stage 303 stabilization, serialization, and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmxError {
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
    EmptyWatchdogSet,
    WatchdogNodeOutOfBounds {
        index: usize,
        field: &'static str,
        value: u32,
    },
    StabilityBelowThreshold {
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

impl fmt::Display for SnmxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNMX byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNMX magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNMX wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNMX flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNMX suppression profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNMX epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyWatchdogSet => write!(f, "SNMX watchdog node set cannot be empty"),
            Self::WatchdogNodeOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNMX node[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::StabilityBelowThreshold {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNMX node[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNMX execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNMX watchdog Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNMX telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNMX latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNMX keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for SnmxError {}

/// Per-junction cryogenic quasiparticle-poisoning & flux-bias stabilization telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmxPoisoningGuardNode {
    pub node_id: u32,
    pub poisoning_rate_hz: u32,
    pub parity_lifetime_us: u32,
    pub flux_bias_stability_ppm: u32,
    pub phonon_trap_attenuation_db_x100: u32,
    pub subgap_conductance_suppression_db_x100: u32,
    pub braid_retention_fidelity_ppm: u32,
    pub node_watchdog_digest: [u8; 32],
}

impl SnmxPoisoningGuardNode {
    /// Deterministic BLAKE3 leaf hash representing this quasiparticle watchdog node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNMXLEAF");
        buf[8..12].copy_from_slice(&self.node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.poisoning_rate_hz.to_le_bytes());
        buf[16..20].copy_from_slice(&self.parity_lifetime_us.to_le_bytes());
        buf[20..24].copy_from_slice(&self.flux_bias_stability_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.phonon_trap_attenuation_db_x100.to_le_bytes());
        buf[28..32].copy_from_slice(&self.subgap_conductance_suppression_db_x100.to_le_bytes());
        buf[32..36].copy_from_slice(&self.braid_retention_fidelity_ppm.to_le_bytes());
        buf[36..68].copy_from_slice(&self.node_watchdog_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 303 (`SNMX`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmxDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_poisoning_rate_hz: u32,
    pub mean_parity_lifetime_us: u32,
    pub mean_flux_bias_stability_ppm: u32,
    pub mean_phonon_trap_attenuation_db_x100: u32,
    pub mean_subgap_conductance_suppression_db_x100: u32,
    pub mean_braid_retention_fidelity_ppm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub watchdog_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnmxDescriptor>() == SNMX_DESCRIPTOR_BYTES);

/// Validated suppression batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmxValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_poisoning_rate_hz: u32,
    pub mean_parity_lifetime_us: u32,
    pub mean_flux_bias_stability_ppm: u32,
    pub mean_phonon_trap_attenuation_db_x100: u32,
    pub mean_subgap_conductance_suppression_db_x100: u32,
    pub mean_braid_retention_fidelity_ppm: u32,
    pub watchdog_merkle_root: [u8; 32],
}

/// Validates whether a quasiparticle-poisoning suppression profile identifier is supported.
#[must_use]
pub const fn is_valid_snmx_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_QUASIPARTICLE_PHONON_TRAP_SHIELD
            | PROFILE_PARITY_LIFETIME_FLUX_LOCK
            | PROFILE_SUBGAP_CONDUCTION_SUPPRESSION
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over watchdog leaves.
#[must_use]
pub fn derive_merkle_root_snmx(nodes: &[SnmxPoisoningGuardNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNMX-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(SnmxPoisoningGuardNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNMX");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over suppression means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snmx(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    watchdog_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNMX-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(watchdog_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snmx(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    watchdog_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNMX-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(watchdog_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNMX_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snmx_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(SNMX_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(SNMX_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

impl SnmxDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNMX_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNMX_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_poisoning_rate_hz.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_parity_lifetime_us.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_flux_bias_stability_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_phonon_trap_attenuation_db_x100.to_le_bytes());
        out[32..36].copy_from_slice(
            &self
                .mean_subgap_conductance_suppression_db_x100
                .to_le_bytes(),
        );
        out[36..40].copy_from_slice(&self.mean_braid_retention_fidelity_ppm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.watchdog_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnmxError> {
        if bytes.len() != SNMX_DESCRIPTOR_BYTES {
            return Err(SnmxError::InvalidLength {
                expected: SNMX_DESCRIPTOR_BYTES,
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
        let mean_poisoning_rate_hz =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_parity_lifetime_us =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_flux_bias_stability_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_phonon_trap_attenuation_db_x100 =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_subgap_conductance_suppression_db_x100 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_braid_retention_fidelity_ppm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut watchdog_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        watchdog_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_poisoning_rate_hz,
            mean_parity_lifetime_us,
            mean_flux_bias_stability_ppm,
            mean_phonon_trap_attenuation_db_x100,
            mean_subgap_conductance_suppression_db_x100,
            mean_braid_retention_fidelity_ppm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            watchdog_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 303 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnmxPoisoningGuardNode]>,
    ) -> Result<Self, SnmxError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNMX_MAGIC {
            return Err(SnmxError::InvalidMagic(desc.magic));
        }
        if desc.version != SNMX_WIRE_VERSION {
            return Err(SnmxError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNMX_DEFAULT_FLAGS {
            return Err(SnmxError::InvalidFlags(desc.flags));
        }
        if !is_valid_snmx_profile(desc.profile_id) {
            return Err(SnmxError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(SnmxError::EmptyWatchdogSet);
        }
        if desc.execution_latency_ns > MAX_SNMX_LATENCY_NS {
            return Err(SnmxError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNMX_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(SnmxError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snmx(nodes);
            if desc.watchdog_merkle_root != expected_merkle {
                return Err(SnmxError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snmx(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_poisoning_rate_hz,
                desc.mean_parity_lifetime_us,
                desc.mean_flux_bias_stability_ppm,
                desc.mean_phonon_trap_attenuation_db_x100,
                desc.mean_subgap_conductance_suppression_db_x100,
                desc.mean_braid_retention_fidelity_ppm,
            ],
            desc.execution_latency_ns,
            &desc.watchdog_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnmxError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snmx(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.watchdog_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnmxError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snmx_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnmxError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 303 Quasiparticle-Poisoning Suppression & Flux Stabilization.
#[derive(Debug, Clone)]
pub struct SnmxPoisoningSuppressionEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnmxPoisoningSuppressionEngine {
    /// Initializes a new engine with genesis state root `SNMX-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNMX-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, poisoning/parity/flux thresholds, and aggregates means.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnmxPoisoningGuardNode],
    ) -> Result<SnmxValidatedBatch, SnmxError> {
        if !is_valid_snmx_profile(profile_id) {
            return Err(SnmxError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnmxError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnmxError::EmptyWatchdogSet);
        }

        let mut sum_rate: u64 = 0;
        let mut sum_lifetime: u64 = 0;
        let mut sum_flux: u64 = 0;
        let mut sum_phonon: u64 = 0;
        let mut sum_subgap: u64 = 0;
        let mut sum_retention: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            if !(1..=5_000).contains(&node.poisoning_rate_hz) {
                return Err(SnmxError::WatchdogNodeOutOfBounds {
                    index,
                    field: "poisoning_rate_hz",
                    value: node.poisoning_rate_hz,
                });
            }
            if node.parity_lifetime_us > 1_000_000 {
                return Err(SnmxError::WatchdogNodeOutOfBounds {
                    index,
                    field: "parity_lifetime_us",
                    value: node.parity_lifetime_us,
                });
            }
            if node.parity_lifetime_us < MIN_SNMX_PARITY_LIFETIME_US {
                return Err(SnmxError::StabilityBelowThreshold {
                    index,
                    field: "parity_lifetime_us",
                    value: node.parity_lifetime_us,
                    minimum: MIN_SNMX_PARITY_LIFETIME_US,
                });
            }
            if node.flux_bias_stability_ppm > 1_000_000 {
                return Err(SnmxError::WatchdogNodeOutOfBounds {
                    index,
                    field: "flux_bias_stability_ppm",
                    value: node.flux_bias_stability_ppm,
                });
            }
            if node.flux_bias_stability_ppm < MIN_SNMX_FLUX_STABILITY_PPM {
                return Err(SnmxError::StabilityBelowThreshold {
                    index,
                    field: "flux_bias_stability_ppm",
                    value: node.flux_bias_stability_ppm,
                    minimum: MIN_SNMX_FLUX_STABILITY_PPM,
                });
            }
            if !(1_200..=12_000).contains(&node.phonon_trap_attenuation_db_x100) {
                return Err(SnmxError::WatchdogNodeOutOfBounds {
                    index,
                    field: "phonon_trap_attenuation_db_x100",
                    value: node.phonon_trap_attenuation_db_x100,
                });
            }
            if !(1_500..=12_000).contains(&node.subgap_conductance_suppression_db_x100) {
                return Err(SnmxError::WatchdogNodeOutOfBounds {
                    index,
                    field: "subgap_conductance_suppression_db_x100",
                    value: node.subgap_conductance_suppression_db_x100,
                });
            }
            if node.braid_retention_fidelity_ppm > 1_000_000 {
                return Err(SnmxError::WatchdogNodeOutOfBounds {
                    index,
                    field: "braid_retention_fidelity_ppm",
                    value: node.braid_retention_fidelity_ppm,
                });
            }
            if node.braid_retention_fidelity_ppm < MIN_SNMX_RETENTION_FIDELITY_PPM {
                return Err(SnmxError::StabilityBelowThreshold {
                    index,
                    field: "braid_retention_fidelity_ppm",
                    value: node.braid_retention_fidelity_ppm,
                    minimum: MIN_SNMX_RETENTION_FIDELITY_PPM,
                });
            }

            sum_rate += u64::from(node.poisoning_rate_hz);
            sum_lifetime += u64::from(node.parity_lifetime_us);
            sum_flux += u64::from(node.flux_bias_stability_ppm);
            sum_phonon += u64::from(node.phonon_trap_attenuation_db_x100);
            sum_subgap += u64::from(node.subgap_conductance_suppression_db_x100);
            sum_retention += u64::from(node.braid_retention_fidelity_ppm);
        }

        let count = nodes.len() as u64;
        Ok(SnmxValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_poisoning_rate_hz: (sum_rate / count) as u32,
            mean_parity_lifetime_us: (sum_lifetime / count) as u32,
            mean_flux_bias_stability_ppm: (sum_flux / count) as u32,
            mean_phonon_trap_attenuation_db_x100: (sum_phonon / count) as u32,
            mean_subgap_conductance_suppression_db_x100: (sum_subgap / count) as u32,
            mean_braid_retention_fidelity_ppm: (sum_retention / count) as u32,
            watchdog_merkle_root: derive_merkle_root_snmx(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnmxDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnmxValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnmxDescriptor, SnmxError> {
        if execution_latency_ns > MAX_SNMX_LATENCY_NS {
            return Err(SnmxError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNMX_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snmx(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_poisoning_rate_hz,
                batch.mean_parity_lifetime_us,
                batch.mean_flux_bias_stability_ppm,
                batch.mean_phonon_trap_attenuation_db_x100,
                batch.mean_subgap_conductance_suppression_db_x100,
                batch.mean_braid_retention_fidelity_ppm,
            ],
            execution_latency_ns,
            &batch.watchdog_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snmx(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.watchdog_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnmxDescriptor {
            magic: SNMX_MAGIC,
            version: SNMX_WIRE_VERSION,
            flags: SNMX_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_poisoning_rate_hz: batch.mean_poisoning_rate_hz,
            mean_parity_lifetime_us: batch.mean_parity_lifetime_us,
            mean_flux_bias_stability_ppm: batch.mean_flux_bias_stability_ppm,
            mean_phonon_trap_attenuation_db_x100: batch.mean_phonon_trap_attenuation_db_x100,
            mean_subgap_conductance_suppression_db_x100: batch
                .mean_subgap_conductance_suppression_db_x100,
            mean_braid_retention_fidelity_ppm: batch.mean_braid_retention_fidelity_ppm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            watchdog_merkle_root: batch.watchdog_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snmx_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnmxDescriptor,
        nodes: &[SnmxPoisoningGuardNode],
    ) -> Result<[u8; SNMX_DESCRIPTOR_BYTES], SnmxError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnmxError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnmxDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnmxPoisoningGuardNode],
        execution_latency_ns: u64,
    ) -> Result<(SnmxDescriptor, [u8; SNMX_DESCRIPTOR_BYTES]), SnmxError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a quasiparticle guard node for tests, chaos suites, and CLI sweeps.
#[must_use]
pub fn make_test_snmx_node(index: u32, epoch: u32) -> SnmxPoisoningGuardNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNMXNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnmxPoisoningGuardNode {
        node_id: index + 1,
        poisoning_rate_hz: 18 + (index * 7 + epoch * 3) % 60,
        parity_lifetime_us: 42_000 + (index * 310 + epoch * 97) % 12_000,
        flux_bias_stability_ppm: 997_800 + (index * 19 + epoch * 11) % 2_100,
        phonon_trap_attenuation_db_x100: 4_150 + (index * 27 + epoch * 13) % 1_400,
        subgap_conductance_suppression_db_x100: 4_850 + (index * 33 + epoch * 17) % 1_200,
        braid_retention_fidelity_ppm: 998_100 + (index * 13 + epoch * 5) % 1_800,
        node_watchdog_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnmxPoisoningSuppressionEngine {
        SnmxPoisoningSuppressionEngine::new(
            blake3_hash(b"SNMX-UNIT-MAC-KEY"),
            blake3_hash(b"SNMX-UNIT-TX-HGEI"),
            blake3_hash(b"SNMX-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snmx_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnmxDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_QUASIPARTICLE_PHONON_TRAP_SHIELD,
            PROFILE_PARITY_LIFETIME_FLUX_LOCK,
            PROFILE_SUBGAP_CONDUCTION_SUPPRESSION,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnmxPoisoningGuardNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snmx_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNMX_LATENCY_NS
            } else {
                380_000 + (step as u64) * 50_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 303 SNMX latch must succeed");
            assert_eq!(desc.magic, SNMX_MAGIC);
            assert_eq!(desc.version, SNMX_WIRE_VERSION);
            assert_eq!(desc.flags, SNMX_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnmxDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snmx_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0x9999, 1, &[make_test_snmx_node(0, 1)]),
            Err(SnmxError::UnknownProfile(0x9999))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_QUASIPARTICLE_PHONON_TRAP_SHIELD, 1, &[]),
            Err(SnmxError::EmptyWatchdogSet)
        ));

        let mut low_parity = vec![make_test_snmx_node(0, 1), make_test_snmx_node(1, 1)];
        low_parity[1].parity_lifetime_us = MIN_SNMX_PARITY_LIFETIME_US - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_PARITY_LIFETIME_FLUX_LOCK, 1, &low_parity, 120_000),
            Err(SnmxError::StabilityBelowThreshold {
                index: 1,
                field: "parity_lifetime_us",
                ..
            })
        ));

        let mut low_flux = vec![make_test_snmx_node(0, 1)];
        low_flux[0].flux_bias_stability_ppm = MIN_SNMX_FLUX_STABILITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_PARITY_LIFETIME_FLUX_LOCK, 1, &low_flux, 120_000),
            Err(SnmxError::StabilityBelowThreshold {
                field: "flux_bias_stability_ppm",
                ..
            })
        ));

        let mut high_rate = vec![make_test_snmx_node(0, 1)];
        high_rate[0].poisoning_rate_hz = 5_001;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SUBGAP_CONDUCTION_SUPPRESSION,
                1,
                &high_rate,
                120_000
            ),
            Err(SnmxError::WatchdogNodeOutOfBounds {
                field: "poisoning_rate_hz",
                ..
            })
        ));

        let good_nodes = vec![make_test_snmx_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SUBGAP_CONDUCTION_SUPPRESSION,
                1,
                &good_nodes,
                MAX_SNMX_LATENCY_NS + 1
            ),
            Err(SnmxError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnmxDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnmxError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snmx_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snmx_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snmx(&single),
            derive_merkle_root_snmx(&single)
        );
        let five: Vec<SnmxPoisoningGuardNode> =
            (0..5).map(|idx| make_test_snmx_node(idx, 3)).collect();
        let eight: Vec<SnmxPoisoningGuardNode> =
            (0..8).map(|idx| make_test_snmx_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snmx(&five);
        let r8 = derive_merkle_root_snmx(&eight);
        assert_ne!(r5, derive_merkle_root_snmx(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);
    }
}
