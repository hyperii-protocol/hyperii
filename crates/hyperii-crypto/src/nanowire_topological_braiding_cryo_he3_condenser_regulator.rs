#![forbid(unsafe_code)]

//! Stage 335 (`SNDR` — ADR-566 / CONF-317 / Chapter 319):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Closed-Cycle Helium-3 Dilution Condenser & Loop Pressure Regulator Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across Helium-3 condenser regulators, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`SNDR`), keyed BLAKE3 authentication bound
//! to `HYPERII-V3-SNDR-HE3-CONDENSER-REGULATOR-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 335 (`SNDR`).
pub const SNDR_MAGIC: [u8; 4] = [0x53, 0x4E, 0x44, 0x52];
/// Wire protocol version for Stage 335 descriptors.
pub const SNDR_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SndrDescriptor`].
pub const SNDR_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 335 descriptors.
pub const SNDR_FLAG_CONDENSER_STAGE_LOCKED: u8 = 0x01;
pub const SNDR_FLAG_HE3_LOOP_REGULATED: u8 = 0x02;
pub const SNDR_FLAG_COLD_TRAP_PURIFIED: u8 = 0x04;
pub const SNDR_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNDR_DEFAULT_FLAGS: u8 = SNDR_FLAG_CONDENSER_STAGE_LOCKED
    | SNDR_FLAG_HE3_LOOP_REGULATED
    | SNDR_FLAG_COLD_TRAP_PURIFIED
    | SNDR_FLAG_PQ_AUTHENTICATED;

/// Supported closed-cycle Helium-3 dilution condenser & loop pressure regulator profiles.
pub const PROFILE_HE3_1K_POT_CONDENSER_LOOP: u16 = 0x0101;
pub const PROFILE_DRY_PULSE_TUBE_PRECOOL_REGULATOR: u16 = 0x0102;
pub const PROFILE_CLOSED_CYCLE_MASH_ISOTOPE_RECOVERY: u16 = 0x0103;

/// Maximum permitted Helium-3 condenser regulator latency (10.00 ms).
pub const MAX_SNDR_LATENCY_NS: u64 = 10_000_000;
/// Minimum required condenser pressure-loop stability (0.995000 = 995,000 ppm).
pub const MIN_SNDR_CONDENSER_STABILITY_PPM: u32 = 995_000;
/// Minimum required closed-cycle Helium-3 loop purity (0.996000 = 996,000 ppm).
pub const MIN_SNDR_HE3_LOOP_PURITY_PPM: u32 = 996_000;
/// Minimum required backstream acoustic/pressure isolation (38.00 dB = 3,800 x100).
pub const MIN_SNDR_BACKSTREAM_ISOLATION_DB_X100: u32 = 3_800;
/// Minimum required He-3/He-4 mash isotope ratio regulation (0.994000 = 994,000 ppm).
pub const MIN_SNDR_MASH_RATIO_REGULATION_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 335 keyed MACs.
pub const SNDR_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNDR-HE3-CONDENSER-REGULATOR-V1";

/// Error variants surfaced by Stage 335 Helium-3 condenser synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SndrError {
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
    EmptyCondenserRegulatorSet,
    RegulatorOutOfBounds {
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

impl fmt::Display for SndrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNDR byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNDR magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNDR wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNDR header flags: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNDR condenser profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNDR epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyCondenserRegulatorSet => {
                write!(f, "empty SNDR Helium-3 condenser regulator set")
            }
            Self::RegulatorOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNDR regulator {index} field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNDR regulator {index} field '{field}' below minimum: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNDR latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNDR Merkle root verification failed"),
            Self::InvalidTelemetryDigest => {
                write!(f, "SNDR telemetry digest verification failed")
            }
            Self::InvalidPostStateRoot => {
                write!(f, "SNDR post-state root verification failed")
            }
            Self::InvalidMac => write!(f, "SNDR keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for SndrError {}

/// Per-regulator closed-cycle Helium-3 dilution condenser telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SndrHe3CondenserNode {
    pub regulator_id: u32,
    pub condenser_stability_ppm: u32,
    pub he3_loop_purity_ppm: u32,
    pub backstream_isolation_db_x100: u32,
    pub mash_ratio_regulation_ppm: u32,
    pub still_condenser_pressure_pa: u32,
    pub he3_circulation_skew_umol_s: u32,
    pub condenser_telemetry_digest: [u8; 32],
}

impl SndrHe3CondenserNode {
    /// Deterministic BLAKE3 leaf hash representing this Helium-3 condenser channel.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNDRLEAF");
        buf[8..12].copy_from_slice(&self.regulator_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.condenser_stability_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.he3_loop_purity_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.backstream_isolation_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.mash_ratio_regulation_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.still_condenser_pressure_pa.to_le_bytes());
        buf[32..36].copy_from_slice(&self.he3_circulation_skew_umol_s.to_le_bytes());
        buf[36..68].copy_from_slice(&self.condenser_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 335 (`SNDR`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SndrDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_regulators_count: u32,
    pub mean_condenser_stability_ppm: u32,
    pub mean_he3_loop_purity_ppm: u32,
    pub mean_backstream_isolation_db_x100: u32,
    pub mean_mash_ratio_regulation_ppm: u32,
    pub mean_still_condenser_pressure_pa: u32,
    pub mean_he3_circulation_skew_umol_s: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub regulator_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SndrDescriptor>() == SNDR_DESCRIPTOR_BYTES);

/// Validated Helium-3 condenser batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SndrValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_regulators_count: u32,
    pub mean_condenser_stability_ppm: u32,
    pub mean_he3_loop_purity_ppm: u32,
    pub mean_backstream_isolation_db_x100: u32,
    pub mean_mash_ratio_regulation_ppm: u32,
    pub mean_still_condenser_pressure_pa: u32,
    pub mean_he3_circulation_skew_umol_s: u32,
    pub regulator_merkle_root: [u8; 32],
}

/// Validates whether a Stage 335 Helium-3 condenser profile identifier is supported.
#[must_use]
pub const fn is_valid_sndr_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_HE3_1K_POT_CONDENSER_LOOP
            | PROFILE_DRY_PULSE_TUBE_PRECOOL_REGULATOR
            | PROFILE_CLOSED_CYCLE_MASH_ISOTOPE_RECOVERY
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over condenser regulators.
#[must_use]
pub fn derive_merkle_root_sndr(regulators: &[SndrHe3CondenserNode]) -> [u8; 32] {
    if regulators.is_empty() {
        return blake3_hash(b"SNDR-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = regulators
        .iter()
        .map(SndrHe3CondenserNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut msg = [0u8; 72];
            msg[0..8].copy_from_slice(b"SNDRNODE");
            msg[8..40].copy_from_slice(&left);
            msg[40..72].copy_from_slice(&right);
            next_level.push(blake3_hash(&msg));
        }
        level = next_level;
    }
    level[0]
}

/// Derives the domain-separated BLAKE3 telemetry digest over aggregated condenser metrics.
#[must_use]
pub fn derive_telemetry_digest_sndr(
    profile_id: u16,
    epoch: u32,
    evaluated_regulators_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    regulator_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 86];
    buf[0..12].copy_from_slice(b"SNDR-TELEM01");
    buf[12..14].copy_from_slice(&profile_id.to_le_bytes());
    buf[14..18].copy_from_slice(&epoch.to_le_bytes());
    buf[18..22].copy_from_slice(&evaluated_regulators_count.to_le_bytes());
    for (idx, val) in means.iter().enumerate() {
        let start = 22 + idx * 4;
        buf[start..start + 4].copy_from_slice(&val.to_le_bytes());
    }
    buf[46..54].copy_from_slice(&execution_latency_ns.to_le_bytes());
    buf[54..86].copy_from_slice(regulator_merkle_root);
    blake3_hash(&buf)
}

/// Derives the chained latched post-state BLAKE3 root for Stage 335 epochs.
#[must_use]
pub fn derive_post_state_root_sndr(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    regulator_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 176];
    buf[0..12].copy_from_slice(b"SNDR-STATE01");
    buf[12..44].copy_from_slice(prev_state_root);
    buf[44..76].copy_from_slice(tx_master_hgei);
    buf[76..108].copy_from_slice(rx_target_hgei);
    buf[108..112].copy_from_slice(&epoch.to_le_bytes());
    buf[112..144].copy_from_slice(regulator_merkle_root);
    buf[144..176].copy_from_slice(telemetry_digest);
    blake3_hash(&buf)
}

/// Computes the Stage 335 keyed BLAKE3 MAC over header+body bytes (`[0..208]`).
#[must_use]
pub fn compute_sndr_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(SNDR_DOMAIN_CONTEXT.len() + 1 + payload_0_to_208.len());
    msg.extend_from_slice(SNDR_DOMAIN_CONTEXT.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &msg)
}

impl SndrDescriptor {
    /// Serializes the Stage 335 descriptor into its canonical 240-byte little-endian frame.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNDR_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNDR_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_regulators_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_condenser_stability_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_he3_loop_purity_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_backstream_isolation_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_mash_ratio_regulation_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_still_condenser_pressure_pa.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_he3_circulation_skew_umol_s.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.regulator_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a raw 240-byte slice without verifying cryptographic tags.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SndrError> {
        if bytes.len() != SNDR_DESCRIPTOR_BYTES {
            return Err(SndrError::InvalidLength {
                expected: SNDR_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_regulators_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_condenser_stability_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_he3_loop_purity_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_backstream_isolation_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_mash_ratio_regulation_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_still_condenser_pressure_pa =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_he3_circulation_skew_umol_s =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        let mut regulator_merkle_root = [0u8; 32];
        regulator_merkle_root.copy_from_slice(&bytes[112..144]);
        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_regulators_count,
            mean_condenser_stability_ppm,
            mean_he3_loop_purity_ppm,
            mean_backstream_isolation_db_x100,
            mean_mash_ratio_regulation_ppm,
            mean_still_condenser_pressure_pa,
            mean_he3_circulation_skew_umol_s,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            regulator_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 335 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_regulators: Option<&[SndrHe3CondenserNode]>,
    ) -> Result<Self, SndrError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNDR_MAGIC {
            return Err(SndrError::InvalidMagic(desc.magic));
        }
        if desc.version != SNDR_WIRE_VERSION {
            return Err(SndrError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNDR_DEFAULT_FLAGS {
            return Err(SndrError::InvalidFlags(desc.flags));
        }
        if !is_valid_sndr_profile(desc.profile_id) {
            return Err(SndrError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_regulators_count == 0 {
            return Err(SndrError::EmptyCondenserRegulatorSet);
        }
        if desc.execution_latency_ns > MAX_SNDR_LATENCY_NS {
            return Err(SndrError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNDR_LATENCY_NS,
            });
        }

        if let Some(regulators) = expected_regulators {
            if regulators.len() != desc.evaluated_regulators_count as usize {
                return Err(SndrError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_sndr(regulators);
            if desc.regulator_merkle_root != expected_merkle {
                return Err(SndrError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_sndr(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_regulators_count,
            [
                desc.mean_condenser_stability_ppm,
                desc.mean_he3_loop_purity_ppm,
                desc.mean_backstream_isolation_db_x100,
                desc.mean_mash_ratio_regulation_ppm,
                desc.mean_still_condenser_pressure_pa,
                desc.mean_he3_circulation_skew_umol_s,
            ],
            desc.execution_latency_ns,
            &desc.regulator_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SndrError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_sndr(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.regulator_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SndrError::InvalidPostStateRoot);
        }

        let expected_mac = compute_sndr_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SndrError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Canonical 3-step state machine for Stage 335 (`SNDR`).
#[derive(Debug, Clone)]
pub struct SndrHe3CondenserRegulatorEngine {
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
}

impl SndrHe3CondenserRegulatorEngine {
    /// Creates a new Stage 335 engine initialized at genesis epoch 0.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        let mut init_buf = [0u8; 76];
        init_buf[0..12].copy_from_slice(b"SNDR-GENESIS");
        init_buf[12..44].copy_from_slice(&tx_master_hgei);
        init_buf[44..76].copy_from_slice(&rx_target_hgei);
        Self {
            mac_key,
            tx_master_hgei,
            rx_target_hgei,
            last_epoch: 0,
            last_state_root: blake3_hash(&init_buf),
            total_latched_operations: 0,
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

    /// Step 1: Validate profile, monotonic epoch, and Helium-3 condenser regulator thresholds.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        regulators: &[SndrHe3CondenserNode],
    ) -> Result<SndrValidatedBatch, SndrError> {
        if !is_valid_sndr_profile(profile_id) {
            return Err(SndrError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SndrError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if regulators.is_empty() {
            return Err(SndrError::EmptyCondenserRegulatorSet);
        }

        let mut sum_stab: u64 = 0;
        let mut sum_purity: u64 = 0;
        let mut sum_back: u64 = 0;
        let mut sum_mash: u64 = 0;
        let mut sum_press: u64 = 0;
        let mut sum_skew: u64 = 0;

        for (index, reg) in regulators.iter().enumerate() {
            check_sndr_bound(
                index,
                "condenser_stability_ppm",
                reg.condenser_stability_ppm,
                MIN_SNDR_CONDENSER_STABILITY_PPM,
                1_000_000,
            )?;
            check_sndr_bound(
                index,
                "he3_loop_purity_ppm",
                reg.he3_loop_purity_ppm,
                MIN_SNDR_HE3_LOOP_PURITY_PPM,
                1_000_000,
            )?;
            check_sndr_bound(
                index,
                "backstream_isolation_db_x100",
                reg.backstream_isolation_db_x100,
                MIN_SNDR_BACKSTREAM_ISOLATION_DB_X100,
                8_500,
            )?;
            check_sndr_bound(
                index,
                "mash_ratio_regulation_ppm",
                reg.mash_ratio_regulation_ppm,
                MIN_SNDR_MASH_RATIO_REGULATION_PPM,
                1_000_000,
            )?;
            if !(5..=1_400).contains(&reg.still_condenser_pressure_pa) {
                return Err(SndrError::RegulatorOutOfBounds {
                    index,
                    field: "still_condenser_pressure_pa",
                    value: reg.still_condenser_pressure_pa,
                });
            }
            if !(2..=600).contains(&reg.he3_circulation_skew_umol_s) {
                return Err(SndrError::RegulatorOutOfBounds {
                    index,
                    field: "he3_circulation_skew_umol_s",
                    value: reg.he3_circulation_skew_umol_s,
                });
            }

            sum_stab += u64::from(reg.condenser_stability_ppm);
            sum_purity += u64::from(reg.he3_loop_purity_ppm);
            sum_back += u64::from(reg.backstream_isolation_db_x100);
            sum_mash += u64::from(reg.mash_ratio_regulation_ppm);
            sum_press += u64::from(reg.still_condenser_pressure_pa);
            sum_skew += u64::from(reg.he3_circulation_skew_umol_s);
        }

        let count = regulators.len() as u64;
        Ok(SndrValidatedBatch {
            profile_id,
            epoch,
            evaluated_regulators_count: regulators.len() as u32,
            mean_condenser_stability_ppm: (sum_stab / count) as u32,
            mean_he3_loop_purity_ppm: (sum_purity / count) as u32,
            mean_backstream_isolation_db_x100: (sum_back / count) as u32,
            mean_mash_ratio_regulation_ppm: (sum_mash / count) as u32,
            mean_still_condenser_pressure_pa: (sum_press / count) as u32,
            mean_he3_circulation_skew_umol_s: (sum_skew / count) as u32,
            regulator_merkle_root: derive_merkle_root_sndr(regulators),
        })
    }

    /// Step 2: Enforce 10 ms latency SLO and synthesize a MAC-signed 240B descriptor.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SndrValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SndrDescriptor, SndrError> {
        if execution_latency_ns > MAX_SNDR_LATENCY_NS {
            return Err(SndrError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNDR_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_sndr(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_regulators_count,
            [
                batch.mean_condenser_stability_ppm,
                batch.mean_he3_loop_purity_ppm,
                batch.mean_backstream_isolation_db_x100,
                batch.mean_mash_ratio_regulation_ppm,
                batch.mean_still_condenser_pressure_pa,
                batch.mean_he3_circulation_skew_umol_s,
            ],
            execution_latency_ns,
            &batch.regulator_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_sndr(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.regulator_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SndrDescriptor {
            magic: SNDR_MAGIC,
            version: SNDR_WIRE_VERSION,
            flags: SNDR_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_regulators_count: batch.evaluated_regulators_count,
            mean_condenser_stability_ppm: batch.mean_condenser_stability_ppm,
            mean_he3_loop_purity_ppm: batch.mean_he3_loop_purity_ppm,
            mean_backstream_isolation_db_x100: batch.mean_backstream_isolation_db_x100,
            mean_mash_ratio_regulation_ppm: batch.mean_mash_ratio_regulation_ppm,
            mean_still_condenser_pressure_pa: batch.mean_still_condenser_pressure_pa,
            mean_he3_circulation_skew_umol_s: batch.mean_he3_circulation_skew_umol_s,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            regulator_merkle_root: batch.regulator_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let raw_before_mac = desc.to_bytes();
        desc.keyed_blake3_mac = compute_sndr_mac(&self.mac_key, &raw_before_mac[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verify serialized frame and commit atomic monotonic epoch state latch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SndrDescriptor,
        regulators: &[SndrHe3CondenserNode],
    ) -> Result<[u8; SNDR_DESCRIPTOR_BYTES], SndrError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SndrError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified = SndrDescriptor::verify_bytes(
            &wire,
            &self.mac_key,
            &self.last_state_root,
            Some(regulators),
        )?;

        self.last_epoch = verified.epoch;
        self.last_state_root = verified.latched_post_state_root;
        self.total_latched_operations = self.total_latched_operations.saturating_add(1);
        Ok(wire)
    }

    /// Executes the full 3-step pipeline atomically.
    pub fn execute_and_latch(
        &mut self,
        profile_id: u16,
        epoch: u32,
        regulators: &[SndrHe3CondenserNode],
        execution_latency_ns: u64,
    ) -> Result<(SndrDescriptor, [u8; SNDR_DESCRIPTOR_BYTES]), SndrError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, regulators)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, regulators)?;
        Ok((desc, wire))
    }
}

fn check_sndr_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    maximum: u32,
) -> Result<(), SndrError> {
    if value < minimum {
        return Err(SndrError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    if value > maximum {
        return Err(SndrError::RegulatorOutOfBounds {
            index,
            field,
            value,
        });
    }
    Ok(())
}

/// Deterministic Stage 335 Helium-3 condenser regulator fixture for tests and CLI certification.
#[must_use]
pub fn make_test_sndr_node(index: u32, epoch: u32) -> SndrHe3CondenserNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNDRNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SndrHe3CondenserNode {
        regulator_id: 30_000 + index,
        condenser_stability_ppm: 997_500 + (index % 5) * 370,
        he3_loop_purity_ppm: 998_100 + (index % 4) * 340,
        backstream_isolation_db_x100: 5_100 + (index % 7) * 230,
        mash_ratio_regulation_ppm: 996_700 + (index % 6) * 400,
        still_condenser_pressure_pa: 95 + (index % 6) * 35,
        he3_circulation_skew_umol_s: 36 + (index % 7) * 22,
        condenser_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SndrHe3CondenserRegulatorEngine {
        SndrHe3CondenserRegulatorEngine::new(
            blake3_hash(b"SNDR-UNIT-MAC-KEY"),
            blake3_hash(b"SNDR-UNIT-TX-HGEI"),
            blake3_hash(b"SNDR-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn sndr_three_step_lifecycle_and_epoch_chain() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();
        let profiles = [
            PROFILE_HE3_1K_POT_CONDENSER_LOOP,
            PROFILE_DRY_PULSE_TUBE_PRECOOL_REGULATOR,
            PROFILE_CLOSED_CYCLE_MASH_ISOTOPE_RECOVERY,
        ];

        for (i, profile) in profiles.iter().enumerate() {
            let epoch = (i + 1) as u32;
            let prev_root = engine.last_state_root();
            let regulators: Vec<SndrHe3CondenserNode> =
                (0..4).map(|idx| make_test_sndr_node(idx, epoch)).collect();
            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &regulators, 215_000)
                .expect("SNDR lifecycle must succeed");
            assert_eq!(desc.magic, SNDR_MAGIC);
            assert_eq!(desc.version, SNDR_WIRE_VERSION);
            assert_eq!(desc.flags, SNDR_DEFAULT_FLAGS);
            assert_eq!(desc.epoch, epoch);
            assert_ne!(desc.latched_post_state_root, genesis);
            assert!(desc.execution_latency_ns <= MAX_SNDR_LATENCY_NS);

            let verified = SndrDescriptor::verify_bytes(
                &wire,
                &engine.mac_key(),
                &prev_root,
                Some(&regulators),
            )
            .expect("SNDR verify_bytes must succeed");
            assert_eq!(verified, desc);
            assert_eq!(engine.last_epoch(), epoch);
        }
        assert_eq!(engine.total_latched_operations(), 3);
    }

    #[test]
    fn sndr_rejects_invalid_profile_epochs_thresholds_and_latency_slo() {
        let mut engine = test_engine();
        assert_eq!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_sndr_node(0, 1)]),
            Err(SndrError::UnknownProfile(0xAAAA))
        );
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_HE3_1K_POT_CONDENSER_LOOP, 1, &[]),
            Err(SndrError::EmptyCondenserRegulatorSet)
        );

        let mut low_stab = vec![make_test_sndr_node(0, 1), make_test_sndr_node(1, 1)];
        low_stab[1].condenser_stability_ppm = MIN_SNDR_CONDENSER_STABILITY_PPM - 1;
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_HE3_1K_POT_CONDENSER_LOOP, 1, &low_stab),
            Err(SndrError::ThresholdBelowMinimum {
                index: 1,
                field: "condenser_stability_ppm",
                value: MIN_SNDR_CONDENSER_STABILITY_PPM - 1,
                minimum: MIN_SNDR_CONDENSER_STABILITY_PPM,
            })
        );

        let mut high_press = vec![make_test_sndr_node(0, 1)];
        high_press[0].still_condenser_pressure_pa = 1_401;
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_HE3_1K_POT_CONDENSER_LOOP, 1, &high_press),
            Err(SndrError::RegulatorOutOfBounds {
                index: 0,
                field: "still_condenser_pressure_pa",
                value: 1_401,
            })
        );

        let good = vec![make_test_sndr_node(0, 1)];
        let batch = engine
            .step1_validate_nodes(PROFILE_HE3_1K_POT_CONDENSER_LOOP, 1, &good)
            .expect("valid step1 batch");
        assert_eq!(
            engine.step2_synthesize_descriptor(&batch, MAX_SNDR_LATENCY_NS + 1),
            Err(SndrError::LatencySloExceeded {
                latency_ns: MAX_SNDR_LATENCY_NS + 1,
                max_ns: MAX_SNDR_LATENCY_NS,
            })
        );

        engine
            .execute_and_latch(PROFILE_HE3_1K_POT_CONDENSER_LOOP, 2, &good, 195_000)
            .expect("epoch 2 latch succeeds");
        assert_eq!(
            engine.execute_and_latch(PROFILE_HE3_1K_POT_CONDENSER_LOOP, 2, &good, 195_000),
            Err(SndrError::NonMonotonicEpoch {
                last_epoch: 2,
                provided_epoch: 2,
            })
        );
    }

    #[test]
    fn sndr_merkle_root_handles_single_odd_even_empty_and_order() {
        assert_eq!(
            derive_merkle_root_sndr(&[]),
            blake3_hash(b"SNDR-EMPTY-MERKLE")
        );
        let single = vec![make_test_sndr_node(0, 3)];
        let single_root = derive_merkle_root_sndr(&single);
        assert_eq!(single_root, single[0].leaf_hash());

        let odd3: Vec<SndrHe3CondenserNode> =
            (0..3).map(|idx| make_test_sndr_node(idx, 3)).collect();
        let odd5: Vec<SndrHe3CondenserNode> =
            (0..5).map(|idx| make_test_sndr_node(idx, 3)).collect();
        let even8: Vec<SndrHe3CondenserNode> =
            (0..8).map(|idx| make_test_sndr_node(idx, 3)).collect();
        let r_odd_1 = derive_merkle_root_sndr(&odd5);
        let r_odd_2 = derive_merkle_root_sndr(&odd5);
        assert_eq!(r_odd_1, r_odd_2);
        assert_ne!(derive_merkle_root_sndr(&odd3), r_odd_1);
        assert_ne!(r_odd_1, derive_merkle_root_sndr(&even8));

        let mut swapped = vec![make_test_sndr_node(0, 3), make_test_sndr_node(1, 3)];
        let r_orig = derive_merkle_root_sndr(&swapped);
        swapped.swap(0, 1);
        assert_ne!(r_orig, derive_merkle_root_sndr(&swapped));
    }

    #[test]
    fn sndr_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_sndr_node(0, 1);
        n.condenser_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_HE3_1K_POT_CONDENSER_LOOP, 1, &[n]),
            Err(SndrError::RegulatorOutOfBounds {
                field: "condenser_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_sndr_node(0, 1);
        n.he3_loop_purity_ppm = MIN_SNDR_HE3_LOOP_PURITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_HE3_1K_POT_CONDENSER_LOOP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SndrError::ThresholdBelowMinimum {
                field: "he3_loop_purity_ppm",
                ..
            })
        ));
        n.he3_loop_purity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_HE3_1K_POT_CONDENSER_LOOP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SndrError::RegulatorOutOfBounds {
                field: "he3_loop_purity_ppm",
                ..
            })
        ));

        let mut n = make_test_sndr_node(0, 1);
        n.backstream_isolation_db_x100 = MIN_SNDR_BACKSTREAM_ISOLATION_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_HE3_1K_POT_CONDENSER_LOOP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SndrError::ThresholdBelowMinimum {
                field: "backstream_isolation_db_x100",
                ..
            })
        ));
        n.backstream_isolation_db_x100 = 8_501;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_HE3_1K_POT_CONDENSER_LOOP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SndrError::RegulatorOutOfBounds {
                field: "backstream_isolation_db_x100",
                ..
            })
        ));

        let mut n = make_test_sndr_node(0, 1);
        n.mash_ratio_regulation_ppm = MIN_SNDR_MASH_RATIO_REGULATION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_HE3_1K_POT_CONDENSER_LOOP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SndrError::ThresholdBelowMinimum {
                field: "mash_ratio_regulation_ppm",
                ..
            })
        ));
        n.mash_ratio_regulation_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_HE3_1K_POT_CONDENSER_LOOP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SndrError::RegulatorOutOfBounds {
                field: "mash_ratio_regulation_ppm",
                ..
            })
        ));

        let mut n = make_test_sndr_node(0, 1);
        n.still_condenser_pressure_pa = 4;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_HE3_1K_POT_CONDENSER_LOOP, 1, &[n]),
            Err(SndrError::RegulatorOutOfBounds {
                field: "still_condenser_pressure_pa",
                ..
            })
        ));

        let mut n = make_test_sndr_node(0, 1);
        n.he3_circulation_skew_umol_s = 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_HE3_1K_POT_CONDENSER_LOOP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SndrError::RegulatorOutOfBounds {
                field: "he3_circulation_skew_umol_s",
                ..
            })
        ));
        n.he3_circulation_skew_umol_s = 601;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_HE3_1K_POT_CONDENSER_LOOP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SndrError::RegulatorOutOfBounds {
                field: "he3_circulation_skew_umol_s",
                ..
            })
        ));

        let regulators = vec![make_test_sndr_node(0, 1), make_test_sndr_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_DRY_PULSE_TUBE_PRECOOL_REGULATOR,
                1,
                &regulators,
                210_000,
            )
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNDR");
        assert_eq!(wire[4], SNDR_WIRE_VERSION);
        assert_eq!(wire[5], SNDR_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_DRY_PULSE_TUBE_PRECOOL_REGULATOR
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
            210_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.regulator_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SndrDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_regulators must succeed"),
            desc
        );
    }

    #[test]
    fn sndr_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SndrHe3CondenserNode {
            regulator_id: 1,
            condenser_stability_ppm: MIN_SNDR_CONDENSER_STABILITY_PPM,
            he3_loop_purity_ppm: MIN_SNDR_HE3_LOOP_PURITY_PPM,
            backstream_isolation_db_x100: MIN_SNDR_BACKSTREAM_ISOLATION_DB_X100,
            mash_ratio_regulation_ppm: MIN_SNDR_MASH_RATIO_REGULATION_PPM,
            still_condenser_pressure_pa: 5,
            he3_circulation_skew_umol_s: 2,
            condenser_telemetry_digest: blake3_hash(b"MIN-CONDENSER"),
        };
        let max_node = SndrHe3CondenserNode {
            regulator_id: 2,
            condenser_stability_ppm: 1_000_000,
            he3_loop_purity_ppm: 1_000_000,
            backstream_isolation_db_x100: 8_500,
            mash_ratio_regulation_ppm: 1_000_000,
            still_condenser_pressure_pa: 1_400,
            he3_circulation_skew_umol_s: 600,
            condenser_telemetry_digest: blake3_hash(b"MAX-CONDENSER"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_CLOSED_CYCLE_MASH_ISOTOPE_RECOVERY,
                1,
                &[min_node, max_node],
                MAX_SNDR_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_condenser_stability_ppm, 997_500);
        assert_eq!(desc.mean_he3_loop_purity_ppm, 998_000);
        assert_eq!(desc.mean_backstream_isolation_db_x100, 6_150);
        assert_eq!(desc.mean_mash_ratio_regulation_ppm, 997_000);
        assert_eq!(desc.mean_still_condenser_pressure_pa, 702);
        assert_eq!(desc.mean_he3_circulation_skew_umol_s, 301);
        assert_eq!(desc.execution_latency_ns, MAX_SNDR_LATENCY_NS);
    }
}
