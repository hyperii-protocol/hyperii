#![forbid(unsafe_code)]

//! Stage 317 (`SNQC` — ADR-548 / CONF-299 / Chapter 301):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Fault-Tolerant Cryo-Controller Quantum-Classical Error-Budget Governor
//! & Telemetry Co-Processor Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across governor domains, a fixed 240-byte zero-padding
//! `#[repr(C)]` wire descriptor (`SNQC`), keyed BLAKE3 authentication bound to
//! `HYPERII-V3-SNQC-ERROR-BUDGET-GOVERNOR-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 317 (`SNQC`).
pub const SNQC_MAGIC: [u8; 4] = [0x53, 0x4E, 0x51, 0x43];
/// Wire protocol version for Stage 317 descriptors.
pub const SNQC_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnqcDescriptor`].
pub const SNQC_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 317 descriptors.
pub const SNQC_FLAG_BUDGET_ALLOCATED: u8 = 0x01;
pub const SNQC_FLAG_DMA_TELEMETRY_SYNCED: u8 = 0x02;
pub const SNQC_FLAG_THERMAL_SLO_VERIFIED: u8 = 0x04;
pub const SNQC_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNQC_DEFAULT_FLAGS: u8 = SNQC_FLAG_BUDGET_ALLOCATED
    | SNQC_FLAG_DMA_TELEMETRY_SYNCED
    | SNQC_FLAG_THERMAL_SLO_VERIFIED
    | SNQC_FLAG_PQ_AUTHENTICATED;

/// Supported cryo-controller error-budget governor & telemetry co-processor profiles.
pub const PROFILE_CRYO_ERROR_BUDGET_ARBITRATION: u16 = 0x0101;
pub const PROFILE_DMA_SYNDROME_TELEMETRY_COPROCESSOR: u16 = 0x0102;
pub const PROFILE_ADAPTIVE_FIDELITY_THERMAL_GOVERNOR: u16 = 0x0103;

/// Maximum permitted error-budget governor execution latency (10.00 ms).
pub const MAX_SNQC_LATENCY_NS: u64 = 10_000_000;
/// Minimum required logical error-budget headroom (0.994000 = 994,000 ppm).
pub const MIN_SNQC_BUDGET_HEADROOM_PPM: u32 = 994_000;
/// Minimum required syndrome queue depth safety margin (0.993000 = 993,000 ppm).
pub const MIN_SNQC_QUEUE_SAFETY_PPM: u32 = 993_000;
/// Minimum required logical fidelity SLO compliance (0.995000 = 995,000 ppm).
pub const MIN_SNQC_FIDELITY_COMPLIANCE_PPM: u32 = 995_000;
/// Minimum required cryogenic thermal margin (24.00 dB = 2,400 x100).
pub const MIN_SNQC_THERMAL_MARGIN_DB_X100: u32 = 2_400;

/// Cryptographic domain separation string for Stage 317 keyed MACs.
pub const SNQC_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNQC-ERROR-BUDGET-GOVERNOR-V1";

/// Error variants surfaced by Stage 317 error-budget governor synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnqcError {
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
    EmptyGovernorDomainSet,
    DomainOutOfBounds {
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

impl fmt::Display for SnqcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNQC byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNQC magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNQC wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNQC flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNQC governor profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNQC epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyGovernorDomainSet => write!(f, "SNQC governor domain set cannot be empty"),
            Self::DomainOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNQC domain[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNQC domain[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNQC execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNQC governor Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNQC telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNQC latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNQC keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for SnqcError {}

/// Per-domain cryo-controller error-budget governor & DMA telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnqcGovernorDomainNode {
    pub governor_domain_id: u32,
    pub error_budget_headroom_ppm: u32,
    pub dma_telemetry_throughput_mbps: u32,
    pub syndrome_queue_depth_ratio_ppm: u32,
    pub logical_fidelity_compliance_ppm: u32,
    pub cryo_thermal_margin_db_x100: u32,
    pub arbitration_jitter_ns: u32,
    pub governor_schedule_digest: [u8; 32],
}

impl SnqcGovernorDomainNode {
    /// Deterministic BLAKE3 leaf hash representing this error-budget governor domain.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNQCLEAF");
        buf[8..12].copy_from_slice(&self.governor_domain_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.error_budget_headroom_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.dma_telemetry_throughput_mbps.to_le_bytes());
        buf[20..24].copy_from_slice(&self.syndrome_queue_depth_ratio_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.logical_fidelity_compliance_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.cryo_thermal_margin_db_x100.to_le_bytes());
        buf[32..36].copy_from_slice(&self.arbitration_jitter_ns.to_le_bytes());
        buf[36..68].copy_from_slice(&self.governor_schedule_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 317 (`SNQC`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnqcDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_domains_count: u32,
    pub mean_error_budget_headroom_ppm: u32,
    pub mean_dma_telemetry_throughput_mbps: u32,
    pub mean_syndrome_queue_depth_ratio_ppm: u32,
    pub mean_logical_fidelity_compliance_ppm: u32,
    pub mean_cryo_thermal_margin_db_x100: u32,
    pub mean_arbitration_jitter_ns: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub governor_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnqcDescriptor>() == SNQC_DESCRIPTOR_BYTES);

/// Validated governor domain batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnqcValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_domains_count: u32,
    pub mean_error_budget_headroom_ppm: u32,
    pub mean_dma_telemetry_throughput_mbps: u32,
    pub mean_syndrome_queue_depth_ratio_ppm: u32,
    pub mean_logical_fidelity_compliance_ppm: u32,
    pub mean_cryo_thermal_margin_db_x100: u32,
    pub mean_arbitration_jitter_ns: u32,
    pub governor_merkle_root: [u8; 32],
}

/// Validates whether a Stage 317 error-budget governor profile identifier is supported.
#[must_use]
pub const fn is_valid_snqc_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_CRYO_ERROR_BUDGET_ARBITRATION
            | PROFILE_DMA_SYNDROME_TELEMETRY_COPROCESSOR
            | PROFILE_ADAPTIVE_FIDELITY_THERMAL_GOVERNOR
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over governor domains.
#[must_use]
pub fn derive_merkle_root_snqc(domains: &[SnqcGovernorDomainNode]) -> [u8; 32] {
    if domains.is_empty() {
        return blake3_hash(b"SNQC-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = domains
        .iter()
        .map(SnqcGovernorDomainNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNQC");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over governor domain means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snqc(
    profile_id: u16,
    epoch: u32,
    evaluated_domains_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    governor_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNQC-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_domains_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(governor_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snqc(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    governor_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNQC-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(governor_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNQC_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snqc_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(SNQC_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(SNQC_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

fn check_snqc_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_bound: u32,
) -> Result<(), SnqcError> {
    if value > max_bound {
        return Err(SnqcError::DomainOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnqcError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnqcDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNQC_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNQC_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_domains_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_error_budget_headroom_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_dma_telemetry_throughput_mbps.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_syndrome_queue_depth_ratio_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_logical_fidelity_compliance_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_cryo_thermal_margin_db_x100.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_arbitration_jitter_ns.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.governor_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnqcError> {
        if bytes.len() != SNQC_DESCRIPTOR_BYTES {
            return Err(SnqcError::InvalidLength {
                expected: SNQC_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_domains_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_error_budget_headroom_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_dma_telemetry_throughput_mbps =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_syndrome_queue_depth_ratio_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_logical_fidelity_compliance_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_cryo_thermal_margin_db_x100 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_arbitration_jitter_ns =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut governor_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        governor_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_domains_count,
            mean_error_budget_headroom_ppm,
            mean_dma_telemetry_throughput_mbps,
            mean_syndrome_queue_depth_ratio_ppm,
            mean_logical_fidelity_compliance_ppm,
            mean_cryo_thermal_margin_db_x100,
            mean_arbitration_jitter_ns,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            governor_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 317 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_domains: Option<&[SnqcGovernorDomainNode]>,
    ) -> Result<Self, SnqcError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNQC_MAGIC {
            return Err(SnqcError::InvalidMagic(desc.magic));
        }
        if desc.version != SNQC_WIRE_VERSION {
            return Err(SnqcError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNQC_DEFAULT_FLAGS {
            return Err(SnqcError::InvalidFlags(desc.flags));
        }
        if !is_valid_snqc_profile(desc.profile_id) {
            return Err(SnqcError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_domains_count == 0 {
            return Err(SnqcError::EmptyGovernorDomainSet);
        }
        if desc.execution_latency_ns > MAX_SNQC_LATENCY_NS {
            return Err(SnqcError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNQC_LATENCY_NS,
            });
        }

        if let Some(domains) = expected_domains {
            if domains.len() != desc.evaluated_domains_count as usize {
                return Err(SnqcError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snqc(domains);
            if desc.governor_merkle_root != expected_merkle {
                return Err(SnqcError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snqc(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_domains_count,
            [
                desc.mean_error_budget_headroom_ppm,
                desc.mean_dma_telemetry_throughput_mbps,
                desc.mean_syndrome_queue_depth_ratio_ppm,
                desc.mean_logical_fidelity_compliance_ppm,
                desc.mean_cryo_thermal_margin_db_x100,
                desc.mean_arbitration_jitter_ns,
            ],
            desc.execution_latency_ns,
            &desc.governor_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnqcError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snqc(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.governor_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnqcError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snqc_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnqcError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 317 Error-Budget Governor & Telemetry Co-Processor.
#[derive(Debug, Clone)]
pub struct SnqcErrorBudgetGovernorEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnqcErrorBudgetGovernorEngine {
    /// Initializes a new error-budget governor engine with genesis root `SNQC-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNQC-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, governor bounds, and aggregates means.
    pub fn step1_validate_domains(
        &self,
        profile_id: u16,
        epoch: u32,
        domains: &[SnqcGovernorDomainNode],
    ) -> Result<SnqcValidatedBatch, SnqcError> {
        if !is_valid_snqc_profile(profile_id) {
            return Err(SnqcError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnqcError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if domains.is_empty() {
            return Err(SnqcError::EmptyGovernorDomainSet);
        }

        let mut sum_budget: u64 = 0;
        let mut sum_dma: u64 = 0;
        let mut sum_queue: u64 = 0;
        let mut sum_fidelity: u64 = 0;
        let mut sum_thermal: u64 = 0;
        let mut sum_jitter: u64 = 0;

        for (index, dom) in domains.iter().enumerate() {
            check_snqc_min_bound(
                index,
                "error_budget_headroom_ppm",
                dom.error_budget_headroom_ppm,
                MIN_SNQC_BUDGET_HEADROOM_PPM,
                1_000_000,
            )?;
            if !(500..=100_000).contains(&dom.dma_telemetry_throughput_mbps) {
                return Err(SnqcError::DomainOutOfBounds {
                    index,
                    field: "dma_telemetry_throughput_mbps",
                    value: dom.dma_telemetry_throughput_mbps,
                });
            }
            check_snqc_min_bound(
                index,
                "syndrome_queue_depth_ratio_ppm",
                dom.syndrome_queue_depth_ratio_ppm,
                MIN_SNQC_QUEUE_SAFETY_PPM,
                1_000_000,
            )?;
            check_snqc_min_bound(
                index,
                "logical_fidelity_compliance_ppm",
                dom.logical_fidelity_compliance_ppm,
                MIN_SNQC_FIDELITY_COMPLIANCE_PPM,
                1_000_000,
            )?;
            check_snqc_min_bound(
                index,
                "cryo_thermal_margin_db_x100",
                dom.cryo_thermal_margin_db_x100,
                MIN_SNQC_THERMAL_MARGIN_DB_X100,
                7_500,
            )?;
            if !(20..=2_000).contains(&dom.arbitration_jitter_ns) {
                return Err(SnqcError::DomainOutOfBounds {
                    index,
                    field: "arbitration_jitter_ns",
                    value: dom.arbitration_jitter_ns,
                });
            }

            sum_budget += u64::from(dom.error_budget_headroom_ppm);
            sum_dma += u64::from(dom.dma_telemetry_throughput_mbps);
            sum_queue += u64::from(dom.syndrome_queue_depth_ratio_ppm);
            sum_fidelity += u64::from(dom.logical_fidelity_compliance_ppm);
            sum_thermal += u64::from(dom.cryo_thermal_margin_db_x100);
            sum_jitter += u64::from(dom.arbitration_jitter_ns);
        }

        let count = domains.len() as u64;
        Ok(SnqcValidatedBatch {
            profile_id,
            epoch,
            evaluated_domains_count: domains.len() as u32,
            mean_error_budget_headroom_ppm: (sum_budget / count) as u32,
            mean_dma_telemetry_throughput_mbps: (sum_dma / count) as u32,
            mean_syndrome_queue_depth_ratio_ppm: (sum_queue / count) as u32,
            mean_logical_fidelity_compliance_ppm: (sum_fidelity / count) as u32,
            mean_cryo_thermal_margin_db_x100: (sum_thermal / count) as u32,
            mean_arbitration_jitter_ns: (sum_jitter / count) as u32,
            governor_merkle_root: derive_merkle_root_snqc(domains),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnqcDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnqcValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnqcDescriptor, SnqcError> {
        if execution_latency_ns > MAX_SNQC_LATENCY_NS {
            return Err(SnqcError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNQC_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snqc(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_domains_count,
            [
                batch.mean_error_budget_headroom_ppm,
                batch.mean_dma_telemetry_throughput_mbps,
                batch.mean_syndrome_queue_depth_ratio_ppm,
                batch.mean_logical_fidelity_compliance_ppm,
                batch.mean_cryo_thermal_margin_db_x100,
                batch.mean_arbitration_jitter_ns,
            ],
            execution_latency_ns,
            &batch.governor_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snqc(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.governor_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnqcDescriptor {
            magic: SNQC_MAGIC,
            version: SNQC_WIRE_VERSION,
            flags: SNQC_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_domains_count: batch.evaluated_domains_count,
            mean_error_budget_headroom_ppm: batch.mean_error_budget_headroom_ppm,
            mean_dma_telemetry_throughput_mbps: batch.mean_dma_telemetry_throughput_mbps,
            mean_syndrome_queue_depth_ratio_ppm: batch.mean_syndrome_queue_depth_ratio_ppm,
            mean_logical_fidelity_compliance_ppm: batch.mean_logical_fidelity_compliance_ppm,
            mean_cryo_thermal_margin_db_x100: batch.mean_cryo_thermal_margin_db_x100,
            mean_arbitration_jitter_ns: batch.mean_arbitration_jitter_ns,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            governor_merkle_root: batch.governor_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snqc_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnqcDescriptor,
        domains: &[SnqcGovernorDomainNode],
    ) -> Result<[u8; SNQC_DESCRIPTOR_BYTES], SnqcError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnqcError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified = SnqcDescriptor::verify_bytes(
            &wire,
            &self.mac_key,
            &self.last_state_root,
            Some(domains),
        )?;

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
        domains: &[SnqcGovernorDomainNode],
        execution_latency_ns: u64,
    ) -> Result<(SnqcDescriptor, [u8; SNQC_DESCRIPTOR_BYTES]), SnqcError> {
        let batch = self.step1_validate_domains(profile_id, epoch, domains)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, domains)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a governor domain node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snqc_node(index: u32, epoch: u32) -> SnqcGovernorDomainNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNQCNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnqcGovernorDomainNode {
        governor_domain_id: index + 1,
        error_budget_headroom_ppm: 997_600 + (index * 17 + epoch * 7) % 2_200,
        dma_telemetry_throughput_mbps: 12_400 + (index * 310 + epoch * 130) % 6_400,
        syndrome_queue_depth_ratio_ppm: 996_800 + (index * 19 + epoch * 7) % 2_900,
        logical_fidelity_compliance_ppm: 998_100 + (index * 13 + epoch * 5) % 1_800,
        cryo_thermal_margin_db_x100: 3_250 + (index * 47 + epoch * 19) % 850,
        arbitration_jitter_ns: 165 + (index * 23 + epoch * 9) % 220,
        governor_schedule_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnqcErrorBudgetGovernorEngine {
        SnqcErrorBudgetGovernorEngine::new(
            blake3_hash(b"SNQC-UNIT-MAC-KEY"),
            blake3_hash(b"SNQC-UNIT-TX-HGEI"),
            blake3_hash(b"SNQC-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snqc_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnqcDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_CRYO_ERROR_BUDGET_ARBITRATION,
            PROFILE_DMA_SYNDROME_TELEMETRY_COPROCESSOR,
            PROFILE_ADAPTIVE_FIDELITY_THERMAL_GOVERNOR,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let domains: Vec<SnqcGovernorDomainNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snqc_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNQC_LATENCY_NS
            } else {
                320_000 + (step as u64) * 35_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &domains, latency)
                .expect("valid Stage 317 SNQC latch must succeed");
            assert_eq!(desc.magic, SNQC_MAGIC);
            assert_eq!(desc.version, SNQC_WIRE_VERSION);
            assert_eq!(desc.flags, SNQC_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnqcDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&domains))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snqc_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_domains(0xAAAA, 1, &[make_test_snqc_node(0, 1)]),
            Err(SnqcError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_domains(PROFILE_CRYO_ERROR_BUDGET_ARBITRATION, 1, &[]),
            Err(SnqcError::EmptyGovernorDomainSet)
        ));

        let mut low_budget = vec![make_test_snqc_node(0, 1), make_test_snqc_node(1, 1)];
        low_budget[1].error_budget_headroom_ppm = MIN_SNQC_BUDGET_HEADROOM_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_DMA_SYNDROME_TELEMETRY_COPROCESSOR,
                1,
                &low_budget,
                140_000
            ),
            Err(SnqcError::ThresholdBelowMinimum {
                index: 1,
                field: "error_budget_headroom_ppm",
                ..
            })
        ));

        let mut low_therm = vec![make_test_snqc_node(0, 1)];
        low_therm[0].cryo_thermal_margin_db_x100 = MIN_SNQC_THERMAL_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ADAPTIVE_FIDELITY_THERMAL_GOVERNOR,
                1,
                &low_therm,
                140_000
            ),
            Err(SnqcError::ThresholdBelowMinimum {
                field: "cryo_thermal_margin_db_x100",
                ..
            })
        ));

        let mut high_jitter = vec![make_test_snqc_node(0, 1)];
        high_jitter[0].arbitration_jitter_ns = 2_001;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ADAPTIVE_FIDELITY_THERMAL_GOVERNOR,
                1,
                &high_jitter,
                140_000
            ),
            Err(SnqcError::DomainOutOfBounds {
                field: "arbitration_jitter_ns",
                ..
            })
        ));

        let good = vec![make_test_snqc_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_CRYO_ERROR_BUDGET_ARBITRATION,
                1,
                &good,
                MAX_SNQC_LATENCY_NS + 1
            ),
            Err(SnqcError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnqcDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnqcError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snqc_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snqc_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snqc(&single),
            derive_merkle_root_snqc(&single)
        );
        let five: Vec<SnqcGovernorDomainNode> =
            (0..5).map(|idx| make_test_snqc_node(idx, 3)).collect();
        let eight: Vec<SnqcGovernorDomainNode> =
            (0..8).map(|idx| make_test_snqc_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snqc(&five);
        let r8 = derive_merkle_root_snqc(&eight);
        assert_ne!(r5, derive_merkle_root_snqc(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);
    }
}
