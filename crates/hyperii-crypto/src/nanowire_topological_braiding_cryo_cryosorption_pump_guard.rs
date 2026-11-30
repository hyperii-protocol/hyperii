#![forbid(unsafe_code)]

//! Stage 395 (`SNCS`): Cryogenic Multi-Channel Superconducting Nanowire Topological Anyonic
//! Braiding Sub-Kelvin Activated-Charcoal Cryosorption Pump & Residual Exchange-Gas Outgassing
//! Guard Engine (`ADR-626`, `CONF-377`, Chapter 379).
//!
//! Enforces activated-charcoal sorption-bed efficiency, residual exchange-gas evacuation fidelity,
//! thermal-shunt isolation margin, mixing-chamber vacuum stability, residual He exchange pressure
//! and sorption-bed temperature bounds, and `< 10.00 ms` SLO gates over canonical 240-byte wire
//! frames authenticated under `HYPERII-V3-SNCS-CRYOSORPTION-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 395 (`SNCS`).
pub const SNCS_MAGIC: [u8; 4] = [0x53, 0x4E, 0x43, 0x53];
/// Wire protocol version for Stage 395 descriptors.
pub const SNCS_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SncsDescriptor`].
pub const SNCS_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 395 descriptors.
pub const SNCS_FLAG_SORB_BED_COOLED: u8 = 0x01;
pub const SNCS_FLAG_EXCHANGE_GAS_PURGED: u8 = 0x02;
pub const SNCS_FLAG_OVC_VACUUM_LOCKED: u8 = 0x04;
pub const SNCS_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNCS_DEFAULT_FLAGS: u8 = SNCS_FLAG_SORB_BED_COOLED
    | SNCS_FLAG_EXCHANGE_GAS_PURGED
    | SNCS_FLAG_OVC_VACUUM_LOCKED
    | SNCS_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic cryosorption pump & exchange-gas outgassing profiles.
pub const PROFILE_CHARCOAL_4K_SORPTION_BED: u16 = 0x0101;
pub const PROFILE_TURBO_ROUGH_EXCHANGE_PURGE: u16 = 0x0102;
pub const PROFILE_REGEN_HEAT_PULSE_BAKEOUT: u16 = 0x0103;

/// Maximum permitted cryosorption guard execution latency (10.00 ms).
pub const MAX_SNCS_LATENCY_NS: u64 = 10_000_000;
/// Minimum required activated-charcoal sorption-bed efficiency (0.996000 = 996,000 ppm).
pub const MIN_SNCS_CRYOSORB_BED_EFFICIENCY_PPM: u32 = 996_000;
/// Minimum required residual exchange-gas evacuation fidelity (0.995000 = 995,000 ppm).
pub const MIN_SNCS_EXCHANGE_GAS_EVACUATION_PPM: u32 = 995_000;
/// Minimum required thermal-shunt isolation margin (40.00 dB = 4,000 x100).
pub const MIN_SNCS_THERMAL_SHUNT_ISOLATION_DB_X100: u32 = 4_000;
/// Minimum required mixing-chamber vacuum stability (0.994000 = 994,000 ppm).
pub const MIN_SNCS_MC_VACUUM_STABILITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 395 keyed MACs.
pub const SNCS_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNCS-CRYOSORPTION-V1";

/// Error variants surfaced by Stage 395 cryosorption pump & exchange-gas guard engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SncsError {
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
    EmptyCryosorbNodeSet,
    CryosorbOutOfBounds {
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

impl fmt::Display for SncsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNCS descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNCS magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNCS wire version: {v}"),
            Self::InvalidFlags(flags) => write!(f, "invalid SNCS descriptor flags: 0x{flags:02x}"),
            Self::UnknownProfile(id) => write!(f, "unknown SNCS cryosorption profile: 0x{id:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNCS epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyCryosorbNodeSet => {
                write!(f, "SNCS cryosorption pump node batch cannot be empty")
            }
            Self::CryosorbOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNCS node[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNCS node[{index}] field '{field}' below minimum: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNCS latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNCS cryosorption Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNCS telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNCS latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNCS keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SncsError {}

/// Single cryogenic activated-charcoal cryosorption pump & exchange-gas telemetry record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SncsCryosorptionNode {
    pub pump_node_id: u32,
    pub cryosorb_bed_efficiency_ppm: u32,
    pub exchange_gas_evacuation_ppm: u32,
    pub thermal_shunt_isolation_db_x100: u32,
    pub mc_vacuum_stability_ppm: u32,
    pub residual_he_pressure_ntorr: u32,
    pub sorption_bed_temp_mk: u32,
    pub cryosorb_telemetry_digest: [u8; 32],
}

impl SncsCryosorptionNode {
    /// Computes the canonical 68-byte domain-separated BLAKE3 Merkle leaf digest.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNCSLEAF");
        buf[8..12].copy_from_slice(&self.pump_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.cryosorb_bed_efficiency_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.exchange_gas_evacuation_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.thermal_shunt_isolation_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.mc_vacuum_stability_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.residual_he_pressure_ntorr.to_le_bytes());
        buf[32..36].copy_from_slice(&self.sorption_bed_temp_mk.to_le_bytes());
        buf[36..68].copy_from_slice(&self.cryosorb_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 395 (`SNCS`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SncsDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_pumps_count: u32,
    pub mean_cryosorb_bed_efficiency_ppm: u32,
    pub mean_exchange_gas_evacuation_ppm: u32,
    pub mean_thermal_shunt_isolation_db_x100: u32,
    pub mean_mc_vacuum_stability_ppm: u32,
    pub mean_residual_he_pressure_ntorr: u32,
    pub mean_sorption_bed_temp_mk: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub cryosorb_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SncsDescriptor>() == SNCS_DESCRIPTOR_BYTES);

/// Validated cryosorption pump & exchange-gas guard batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SncsValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_pumps_count: u32,
    pub mean_cryosorb_bed_efficiency_ppm: u32,
    pub mean_exchange_gas_evacuation_ppm: u32,
    pub mean_thermal_shunt_isolation_db_x100: u32,
    pub mean_mc_vacuum_stability_ppm: u32,
    pub mean_residual_he_pressure_ntorr: u32,
    pub mean_sorption_bed_temp_mk: u32,
    pub cryosorb_merkle_root: [u8; 32],
}

/// Validates whether a Stage 395 cryosorption pump profile identifier is supported.
#[must_use]
pub const fn is_valid_sncs_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_CHARCOAL_4K_SORPTION_BED
            | PROFILE_TURBO_ROUGH_EXCHANGE_PURGE
            | PROFILE_REGEN_HEAT_PULSE_BAKEOUT
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over cryosorption nodes.
#[must_use]
pub fn derive_merkle_root_sncs(nodes: &[SncsCryosorptionNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNCS-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SncsCryosorptionNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNCS");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over cryosorption means and metadata.
#[must_use]
pub fn derive_telemetry_digest_sncs(
    profile_id: u16,
    epoch: u32,
    evaluated_pumps_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    cryosorb_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNCS-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_pumps_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(cryosorb_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_sncs(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    cryosorb_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNCS-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(cryosorb_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNCS_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_sncs_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNCS_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_sncs_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SncsError> {
    if value > max_allowed {
        return Err(SncsError::CryosorbOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SncsError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

fn check_sncs_range_bound(
    index: usize,
    field: &'static str,
    value: u32,
    min_allowed: u32,
    max_allowed: u32,
) -> Result<(), SncsError> {
    if !(min_allowed..=max_allowed).contains(&value) {
        return Err(SncsError::CryosorbOutOfBounds {
            index,
            field,
            value,
        });
    }
    Ok(())
}

impl SncsDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNCS_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNCS_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_pumps_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_cryosorb_bed_efficiency_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_exchange_gas_evacuation_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_thermal_shunt_isolation_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_mc_vacuum_stability_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_residual_he_pressure_ntorr.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_sorption_bed_temp_mk.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.cryosorb_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses and cryptographically verifies a serialized 240-byte Stage 395 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SncsCryosorptionNode]>,
    ) -> Result<Self, SncsError> {
        if bytes.len() != SNCS_DESCRIPTOR_BYTES {
            return Err(SncsError::InvalidLength {
                expected: SNCS_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SNCS_MAGIC {
            return Err(SncsError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != SNCS_WIRE_VERSION {
            return Err(SncsError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != SNCS_DEFAULT_FLAGS {
            return Err(SncsError::InvalidFlags(flags));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !is_valid_sncs_profile(profile_id) {
            return Err(SncsError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_pumps_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if evaluated_pumps_count == 0 {
            return Err(SncsError::EmptyCryosorbNodeSet);
        }

        let mean_cryosorb_bed_efficiency_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_exchange_gas_evacuation_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_thermal_shunt_isolation_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_mc_vacuum_stability_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_residual_he_pressure_ntorr =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_sorption_bed_temp_mk =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_SNCS_LATENCY_NS {
            return Err(SncsError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNCS_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        let mut cryosorb_merkle_root = [0u8; 32];
        cryosorb_merkle_root.copy_from_slice(&bytes[112..144]);
        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_pumps_count,
            mean_cryosorb_bed_efficiency_ppm,
            mean_exchange_gas_evacuation_ppm,
            mean_thermal_shunt_isolation_db_x100,
            mean_mc_vacuum_stability_ppm,
            mean_residual_he_pressure_ntorr,
            mean_sorption_bed_temp_mk,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            cryosorb_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if let Some(nodes) = expected_nodes {
            if nodes.len() != evaluated_pumps_count as usize {
                return Err(SncsError::InvalidMerkleRoot);
            }
            if derive_merkle_root_sncs(nodes) != desc.cryosorb_merkle_root {
                return Err(SncsError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_sncs(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_pumps_count,
            [
                desc.mean_cryosorb_bed_efficiency_ppm,
                desc.mean_exchange_gas_evacuation_ppm,
                desc.mean_thermal_shunt_isolation_db_x100,
                desc.mean_mc_vacuum_stability_ppm,
                desc.mean_residual_he_pressure_ntorr,
                desc.mean_sorption_bed_temp_mk,
            ],
            desc.execution_latency_ns,
            &desc.cryosorb_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SncsError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_sncs(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.cryosorb_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SncsError::InvalidPostStateRoot);
        }

        let expected_mac = compute_sncs_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SncsError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 395 Activated-Charcoal Cryosorption Pump Guard.
#[derive(Debug, Clone)]
pub struct SncsCryosorptionEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SncsCryosorptionEngine {
    /// Initializes a new cryosorption pump guard engine with genesis root `SNCS-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNCS-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, cryosorption bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SncsCryosorptionNode],
    ) -> Result<SncsValidatedBatch, SncsError> {
        if !is_valid_sncs_profile(profile_id) {
            return Err(SncsError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SncsError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SncsError::EmptyCryosorbNodeSet);
        }

        let mut sum_eff: u64 = 0;
        let mut sum_evac: u64 = 0;
        let mut sum_iso: u64 = 0;
        let mut sum_stab: u64 = 0;
        let mut sum_press: u64 = 0;
        let mut sum_temp: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_sncs_min_bound(
                index,
                "cryosorb_bed_efficiency_ppm",
                node.cryosorb_bed_efficiency_ppm,
                MIN_SNCS_CRYOSORB_BED_EFFICIENCY_PPM,
                1_000_000,
            )?;
            check_sncs_min_bound(
                index,
                "exchange_gas_evacuation_ppm",
                node.exchange_gas_evacuation_ppm,
                MIN_SNCS_EXCHANGE_GAS_EVACUATION_PPM,
                1_000_000,
            )?;
            check_sncs_min_bound(
                index,
                "thermal_shunt_isolation_db_x100",
                node.thermal_shunt_isolation_db_x100,
                MIN_SNCS_THERMAL_SHUNT_ISOLATION_DB_X100,
                8_500,
            )?;
            check_sncs_min_bound(
                index,
                "mc_vacuum_stability_ppm",
                node.mc_vacuum_stability_ppm,
                MIN_SNCS_MC_VACUUM_STABILITY_PPM,
                1_000_000,
            )?;
            check_sncs_range_bound(
                index,
                "residual_he_pressure_ntorr",
                node.residual_he_pressure_ntorr,
                4,
                680,
            )?;
            check_sncs_range_bound(
                index,
                "sorption_bed_temp_mk",
                node.sorption_bed_temp_mk,
                3_200,
                7_800,
            )?;

            sum_eff += u64::from(node.cryosorb_bed_efficiency_ppm);
            sum_evac += u64::from(node.exchange_gas_evacuation_ppm);
            sum_iso += u64::from(node.thermal_shunt_isolation_db_x100);
            sum_stab += u64::from(node.mc_vacuum_stability_ppm);
            sum_press += u64::from(node.residual_he_pressure_ntorr);
            sum_temp += u64::from(node.sorption_bed_temp_mk);
        }

        let count_u64 = nodes.len() as u64;
        let evaluated_pumps_count = u32::try_from(nodes.len()).unwrap_or(u32::MAX);
        let cryosorb_merkle_root = derive_merkle_root_sncs(nodes);

        Ok(SncsValidatedBatch {
            profile_id,
            epoch,
            evaluated_pumps_count,
            mean_cryosorb_bed_efficiency_ppm: (sum_eff / count_u64) as u32,
            mean_exchange_gas_evacuation_ppm: (sum_evac / count_u64) as u32,
            mean_thermal_shunt_isolation_db_x100: (sum_iso / count_u64) as u32,
            mean_mc_vacuum_stability_ppm: (sum_stab / count_u64) as u32,
            mean_residual_he_pressure_ntorr: (sum_press / count_u64) as u32,
            mean_sorption_bed_temp_mk: (sum_temp / count_u64) as u32,
            cryosorb_merkle_root,
        })
    }

    /// Step 2: Synthesizes and authenticates a 240-byte descriptor after checking the SLO gate.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SncsValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SncsDescriptor, SncsError> {
        if execution_latency_ns > MAX_SNCS_LATENCY_NS {
            return Err(SncsError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNCS_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_sncs(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_pumps_count,
            [
                batch.mean_cryosorb_bed_efficiency_ppm,
                batch.mean_exchange_gas_evacuation_ppm,
                batch.mean_thermal_shunt_isolation_db_x100,
                batch.mean_mc_vacuum_stability_ppm,
                batch.mean_residual_he_pressure_ntorr,
                batch.mean_sorption_bed_temp_mk,
            ],
            execution_latency_ns,
            &batch.cryosorb_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_sncs(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.cryosorb_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SncsDescriptor {
            magic: SNCS_MAGIC,
            version: SNCS_WIRE_VERSION,
            flags: SNCS_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_pumps_count: batch.evaluated_pumps_count,
            mean_cryosorb_bed_efficiency_ppm: batch.mean_cryosorb_bed_efficiency_ppm,
            mean_exchange_gas_evacuation_ppm: batch.mean_exchange_gas_evacuation_ppm,
            mean_thermal_shunt_isolation_db_x100: batch.mean_thermal_shunt_isolation_db_x100,
            mean_mc_vacuum_stability_ppm: batch.mean_mc_vacuum_stability_ppm,
            mean_residual_he_pressure_ntorr: batch.mean_residual_he_pressure_ntorr,
            mean_sorption_bed_temp_mk: batch.mean_sorption_bed_temp_mk,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            cryosorb_merkle_root: batch.cryosorb_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let wire = desc.to_bytes();
        desc.keyed_blake3_mac = compute_sncs_mac(&self.mac_key, &wire[0..208]);
        Ok(desc)
    }

    /// Step 3: Verifies all cryptographic invariants and latches state monotonically.
    pub fn step3_verify_and_latch(
        &mut self,
        desc: &SncsDescriptor,
        nodes: &[SncsCryosorptionNode],
    ) -> Result<[u8; SNCS_DESCRIPTOR_BYTES], SncsError> {
        if desc.epoch <= self.last_epoch {
            return Err(SncsError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: desc.epoch,
            });
        }
        if desc.tx_master_hgei != self.tx_master_hgei || desc.rx_target_hgei != self.rx_target_hgei
        {
            return Err(SncsError::InvalidPostStateRoot);
        }

        let wire = desc.to_bytes();
        let verified =
            SncsDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

        self.last_epoch = verified.epoch;
        self.last_state_root = verified.latched_post_state_root;
        self.total_latched_operations += 1;
        Ok(wire)
    }

    /// Executes the full 3-step pipeline atomically and returns the descriptor and wire frame.
    pub fn execute_and_latch(
        &mut self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SncsCryosorptionNode],
        execution_latency_ns: u64,
    ) -> Result<(SncsDescriptor, [u8; SNCS_DESCRIPTOR_BYTES]), SncsError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Constructs a deterministic compliant [`SncsCryosorptionNode`] fixture for tests and CLI demos.
#[must_use]
pub fn make_test_sncs_node(index: u32, epoch: u32) -> SncsCryosorptionNode {
    let i = index;
    let e = epoch;
    let mut seed = Vec::with_capacity(24);
    seed.extend_from_slice(b"SNCS-NODE-TELEMETRY-V1");
    seed.extend_from_slice(&i.to_le_bytes());
    seed.extend_from_slice(&e.to_le_bytes());

    SncsCryosorptionNode {
        pump_node_id: 39_500 + i,
        cryosorb_bed_efficiency_ppm: 997_410 + (i * 19 + e * 7) % 2_380,
        exchange_gas_evacuation_ppm: 996_820 + (i * 17 + e * 5) % 2_980,
        thermal_shunt_isolation_db_x100: 4_720 + (i * 47 + e * 23) % 2_180,
        mc_vacuum_stability_ppm: 995_910 + (i * 29 + e * 11) % 3_790,
        residual_he_pressure_ntorr: 22 + (i * 37 + e * 13) % 360,
        sorption_bed_temp_mk: 3_650 + (i * 41 + e * 19) % 2_400,
        cryosorb_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SncsCryosorptionEngine {
        SncsCryosorptionEngine::new(
            blake3_hash(b"SNCS-UNIT-MAC-KEY"),
            blake3_hash(b"SNCS-UNIT-TX-HGEI"),
            blake3_hash(b"SNCS-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn sncs_descriptor_size_profiles_and_roundtrip_latch() {
        assert_eq!(core::mem::size_of::<SncsDescriptor>(), 240);
        assert!(is_valid_sncs_profile(PROFILE_CHARCOAL_4K_SORPTION_BED));
        assert!(is_valid_sncs_profile(PROFILE_TURBO_ROUGH_EXCHANGE_PURGE));
        assert!(is_valid_sncs_profile(PROFILE_REGEN_HEAT_PULSE_BAKEOUT));
        assert!(!is_valid_sncs_profile(0x0199));

        let mut engine = test_engine();
        let genesis = engine.last_state_root();
        let profiles = [
            PROFILE_CHARCOAL_4K_SORPTION_BED,
            PROFILE_TURBO_ROUGH_EXCHANGE_PURGE,
            PROFILE_REGEN_HEAT_PULSE_BAKEOUT,
        ];

        for (idx, profile) in profiles.iter().enumerate() {
            let epoch = (idx + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SncsCryosorptionNode> =
                (0..6).map(|i| make_test_sncs_node(i, epoch)).collect();
            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, 225_000 + (idx as u64 * 10_000))
                .expect("valid SNCS profile latch must succeed");
            assert_eq!(wire.len(), SNCS_DESCRIPTOR_BYTES);
            assert_eq!(desc.magic, SNCS_MAGIC);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(desc.epoch, epoch);
            assert_ne!(desc.latched_post_state_root, genesis);

            let parsed =
                SncsDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("serialized SNCS descriptor must verify");
            assert_eq!(parsed, desc);
        }
        assert_eq!(engine.last_epoch(), 3);
        assert_eq!(engine.total_latched_operations(), 3);
    }

    #[test]
    fn sncs_rejects_thresholds_bounds_and_slo_without_mutation() {
        let mut engine = test_engine();
        let base_root = engine.last_state_root();
        let valid_nodes: Vec<SncsCryosorptionNode> =
            (0..4).map(|i| make_test_sncs_node(i, 1)).collect();

        assert_eq!(
            engine.execute_and_latch(0x01FF, 1, &valid_nodes, 160_000),
            Err(SncsError::UnknownProfile(0x01FF))
        );
        assert_eq!(
            engine.execute_and_latch(PROFILE_CHARCOAL_4K_SORPTION_BED, 1, &[], 160_000),
            Err(SncsError::EmptyCryosorbNodeSet)
        );
        assert_eq!(
            engine.execute_and_latch(
                PROFILE_CHARCOAL_4K_SORPTION_BED,
                1,
                &valid_nodes,
                MAX_SNCS_LATENCY_NS + 1,
            ),
            Err(SncsError::LatencySloExceeded {
                latency_ns: MAX_SNCS_LATENCY_NS + 1,
                max_ns: MAX_SNCS_LATENCY_NS,
            })
        );

        let mut low_eff = valid_nodes.clone();
        low_eff[1].cryosorb_bed_efficiency_ppm = MIN_SNCS_CRYOSORB_BED_EFFICIENCY_PPM - 1;
        assert_eq!(
            engine.execute_and_latch(PROFILE_CHARCOAL_4K_SORPTION_BED, 1, &low_eff, 160_000),
            Err(SncsError::ThresholdBelowMinimum {
                index: 1,
                field: "cryosorb_bed_efficiency_ppm",
                value: MIN_SNCS_CRYOSORB_BED_EFFICIENCY_PPM - 1,
                minimum: MIN_SNCS_CRYOSORB_BED_EFFICIENCY_PPM,
            })
        );

        let mut high_press = valid_nodes.clone();
        high_press[2].residual_he_pressure_ntorr = 681;
        assert_eq!(
            engine.execute_and_latch(PROFILE_TURBO_ROUGH_EXCHANGE_PURGE, 1, &high_press, 160_000),
            Err(SncsError::CryosorbOutOfBounds {
                index: 2,
                field: "residual_he_pressure_ntorr",
                value: 681,
            })
        );

        let mut low_temp = valid_nodes;
        low_temp[0].sorption_bed_temp_mk = 3_199;
        assert_eq!(
            engine.execute_and_latch(PROFILE_REGEN_HEAT_PULSE_BAKEOUT, 1, &low_temp, 160_000),
            Err(SncsError::CryosorbOutOfBounds {
                index: 0,
                field: "sorption_bed_temp_mk",
                value: 3_199,
            })
        );

        assert_eq!(engine.last_epoch(), 0);
        assert_eq!(engine.last_state_root(), base_root);
        assert_eq!(engine.total_latched_operations(), 0);
    }

    #[test]
    fn sncs_merkle_root_deterministic_for_empty_single_odd_even_and_order() {
        let empty_root = derive_merkle_root_sncs(&[]);
        assert_eq!(empty_root, blake3_hash(b"SNCS-EMPTY-MERKLE"));

        let single: Vec<SncsCryosorptionNode> = vec![make_test_sncs_node(0, 1)];
        let single_root = derive_merkle_root_sncs(&single);
        assert_eq!(single_root, single[0].leaf_hash());
        assert_ne!(single_root, empty_root);

        let odd5: Vec<SncsCryosorptionNode> = (0..5).map(|i| make_test_sncs_node(i, 2)).collect();
        let odd5_root = derive_merkle_root_sncs(&odd5);
        assert_eq!(odd5_root, derive_merkle_root_sncs(&odd5));
        let mut odd5_rev = odd5;
        odd5_rev.reverse();
        assert_ne!(odd5_root, derive_merkle_root_sncs(&odd5_rev));

        let even8: Vec<SncsCryosorptionNode> = (0..8).map(|i| make_test_sncs_node(i, 3)).collect();
        let even8_root = derive_merkle_root_sncs(&even8);
        assert_eq!(even8_root, derive_merkle_root_sncs(&even8));
        assert_ne!(even8_root, odd5_root);
    }

    #[test]
    fn sncs_exhaustive_bounds_byte_offsets_and_stateless_verify() {
        let mut engine = test_engine();
        let valid: Vec<SncsCryosorptionNode> = (0..3).map(|i| make_test_sncs_node(i, 1)).collect();

        let mut bad = valid.clone();
        bad[0].cryosorb_bed_efficiency_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CHARCOAL_4K_SORPTION_BED, 1, &bad),
            Err(SncsError::CryosorbOutOfBounds {
                field: "cryosorb_bed_efficiency_ppm",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].exchange_gas_evacuation_ppm = MIN_SNCS_EXCHANGE_GAS_EVACUATION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CHARCOAL_4K_SORPTION_BED, 1, &bad),
            Err(SncsError::ThresholdBelowMinimum {
                field: "exchange_gas_evacuation_ppm",
                ..
            })
        ));
        bad[0].exchange_gas_evacuation_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CHARCOAL_4K_SORPTION_BED, 1, &bad),
            Err(SncsError::CryosorbOutOfBounds {
                field: "exchange_gas_evacuation_ppm",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].thermal_shunt_isolation_db_x100 = MIN_SNCS_THERMAL_SHUNT_ISOLATION_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CHARCOAL_4K_SORPTION_BED, 1, &bad),
            Err(SncsError::ThresholdBelowMinimum {
                field: "thermal_shunt_isolation_db_x100",
                ..
            })
        ));
        bad[0].thermal_shunt_isolation_db_x100 = 8_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CHARCOAL_4K_SORPTION_BED, 1, &bad),
            Err(SncsError::CryosorbOutOfBounds {
                field: "thermal_shunt_isolation_db_x100",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].mc_vacuum_stability_ppm = MIN_SNCS_MC_VACUUM_STABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CHARCOAL_4K_SORPTION_BED, 1, &bad),
            Err(SncsError::ThresholdBelowMinimum {
                field: "mc_vacuum_stability_ppm",
                ..
            })
        ));
        bad[0].mc_vacuum_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CHARCOAL_4K_SORPTION_BED, 1, &bad),
            Err(SncsError::CryosorbOutOfBounds {
                field: "mc_vacuum_stability_ppm",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].residual_he_pressure_ntorr = 3;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CHARCOAL_4K_SORPTION_BED, 1, &bad),
            Err(SncsError::CryosorbOutOfBounds {
                field: "residual_he_pressure_ntorr",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].sorption_bed_temp_mk = 7_801;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CHARCOAL_4K_SORPTION_BED, 1, &bad),
            Err(SncsError::CryosorbOutOfBounds {
                field: "sorption_bed_temp_mk",
                ..
            })
        ));

        let genesis = engine.last_state_root();
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_REGEN_HEAT_PULSE_BAKEOUT, 4, &valid, 245_000)
            .expect("valid latch must succeed");

        assert_eq!(&wire[0..4], &SNCS_MAGIC);
        assert_eq!(wire[4], SNCS_WIRE_VERSION);
        assert_eq!(wire[5], SNCS_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_REGEN_HEAT_PULSE_BAKEOUT
        );
        assert_eq!(
            u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]),
            4
        );
        assert_eq!(
            u64::from_le_bytes(wire[40..48].try_into().expect("8-byte latency")),
            desc.execution_latency_ns
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.cryosorb_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);

        assert_eq!(
            SncsDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("stateless verify without node slice must pass"),
            desc
        );
    }

    #[test]
    fn sncs_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let min_node = SncsCryosorptionNode {
            pump_node_id: 1,
            cryosorb_bed_efficiency_ppm: MIN_SNCS_CRYOSORB_BED_EFFICIENCY_PPM,
            exchange_gas_evacuation_ppm: MIN_SNCS_EXCHANGE_GAS_EVACUATION_PPM,
            thermal_shunt_isolation_db_x100: MIN_SNCS_THERMAL_SHUNT_ISOLATION_DB_X100,
            mc_vacuum_stability_ppm: MIN_SNCS_MC_VACUUM_STABILITY_PPM,
            residual_he_pressure_ntorr: 4,
            sorption_bed_temp_mk: 3_200,
            cryosorb_telemetry_digest: blake3_hash(b"SNCS-MIN-BOUNDARY"),
        };
        let max_node = SncsCryosorptionNode {
            pump_node_id: 2,
            cryosorb_bed_efficiency_ppm: 1_000_000,
            exchange_gas_evacuation_ppm: 1_000_000,
            thermal_shunt_isolation_db_x100: 8_500,
            mc_vacuum_stability_ppm: 1_000_000,
            residual_he_pressure_ntorr: 680,
            sorption_bed_temp_mk: 7_800,
            cryosorb_telemetry_digest: blake3_hash(b"SNCS-MAX-BOUNDARY"),
        };
        let nodes = [min_node, max_node];

        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_TURBO_ROUGH_EXCHANGE_PURGE,
                1,
                &nodes,
                MAX_SNCS_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.evaluated_pumps_count, 2);
        assert_eq!(desc.mean_cryosorb_bed_efficiency_ppm, 998_000);
        assert_eq!(desc.mean_exchange_gas_evacuation_ppm, 997_500);
        assert_eq!(desc.mean_thermal_shunt_isolation_db_x100, 6_250);
        assert_eq!(desc.mean_mc_vacuum_stability_ppm, 997_000);
        assert_eq!(desc.mean_residual_he_pressure_ntorr, 342);
        assert_eq!(desc.mean_sorption_bed_temp_mk, 5_500);
        assert_eq!(desc.execution_latency_ns, MAX_SNCS_LATENCY_NS);

        assert_eq!(
            SncsDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&nodes))
                .expect("boundary wire must verify"),
            desc
        );
    }
}
