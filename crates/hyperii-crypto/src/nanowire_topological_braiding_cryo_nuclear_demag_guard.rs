#![forbid(unsafe_code)]

//! Stage 397 (`SNND`): Cryogenic Multi-Channel Superconducting Nanowire Topological Anyonic
//! Braiding Sub-Kelvin Adiabatic Nuclear-Demagnetization CuNi5 Salt-Pill & Eddy-Current
//! Remanence Guard Engine (`ADR-628`, `CONF-379`, Chapter 381).
//!
//! Enforces adiabatic demagnetization ramp fidelity, eddy-current remanence suppression,
//! magnetic-shield isolation margin, sub-millikelvin stage stability, remanent stray field
//! and nuclear stage temperature bounds, and `< 10.00 ms` SLO gates over canonical 240-byte
//! wire frames authenticated under `HYPERII-V3-SNND-NUCLEAR-DEMAG-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 397 (`SNND`).
pub const SNND_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4E, 0x44];
/// Wire protocol version for Stage 397 descriptors.
pub const SNND_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnndDescriptor`].
pub const SNND_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 397 descriptors.
pub const SNND_FLAG_DEMAG_RAMP_LOCKED: u8 = 0x01;
pub const SNND_FLAG_EDDY_SHIELD_ACTIVE: u8 = 0x02;
pub const SNND_FLAG_SALT_PILL_ANCHORED: u8 = 0x04;
pub const SNND_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNND_DEFAULT_FLAGS: u8 = SNND_FLAG_DEMAG_RAMP_LOCKED
    | SNND_FLAG_EDDY_SHIELD_ACTIVE
    | SNND_FLAG_SALT_PILL_ANCHORED
    | SNND_FLAG_PQ_AUTHENTICATED;

/// Supported adiabatic nuclear-demagnetization salt-pill & eddy-remanence profiles.
pub const PROFILE_CUNI5_ADIABATIC_RAMP: u16 = 0x0101;
pub const PROFILE_PRNI5_EDDY_BAFFLE_SLOTTED: u16 = 0x0102;
pub const PROFILE_HEAT_SWITCH_SUPERCOND_OPEN: u16 = 0x0103;

/// Maximum permitted nuclear-demag guard execution latency (10.00 ms).
pub const MAX_SNND_LATENCY_NS: u64 = 10_000_000;
/// Minimum required adiabatic demagnetization ramp fidelity (0.996000 = 996,000 ppm).
pub const MIN_SNND_ADIABATIC_RAMP_FIDELITY_PPM: u32 = 996_000;
/// Minimum required eddy-current remanence suppression (0.995000 = 995,000 ppm).
pub const MIN_SNND_EDDY_REMANENCE_SUPPRESSION_PPM: u32 = 995_000;
/// Minimum required magnetic-shield isolation margin (40.50 dB = 4,050 x100).
pub const MIN_SNND_MAGNETIC_SHIELD_ISOLATION_DB_X100: u32 = 4_050;
/// Minimum required sub-millikelvin nuclear stage stability (0.994000 = 994,000 ppm).
pub const MIN_SNND_SUB_MK_STAGE_STABILITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 397 keyed MACs.
pub const SNND_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNND-NUCLEAR-DEMAG-V1";

/// Error variants surfaced by Stage 397 nuclear-demagnetization salt-pill guard engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnndError {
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
    EmptyDemagNodeSet,
    DemagOutOfBounds {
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

impl fmt::Display for SnndError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNND descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNND magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNND wire version: {v}"),
            Self::InvalidFlags(flags) => write!(f, "invalid SNND descriptor flags: 0x{flags:02x}"),
            Self::UnknownProfile(id) => write!(f, "unknown SNND nuclear-demag profile: 0x{id:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNND epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyDemagNodeSet => write!(f, "SNND nuclear-demag node batch cannot be empty"),
            Self::DemagOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNND node[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNND node[{index}] field '{field}' below minimum: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNND latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNND nuclear-demag Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNND telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNND latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNND keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SnndError {}

/// Single cryogenic adiabatic nuclear-demagnetization salt-pill telemetry record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnndNuclearDemagNode {
    pub stage_node_id: u32,
    pub adiabatic_ramp_fidelity_ppm: u32,
    pub eddy_remanence_suppression_ppm: u32,
    pub magnetic_shield_isolation_db_x100: u32,
    pub sub_mk_stage_stability_ppm: u32,
    pub remanent_stray_field_nt: u32,
    pub nuclear_stage_temp_uk: u32,
    pub demag_telemetry_digest: [u8; 32],
}

impl SnndNuclearDemagNode {
    /// Computes the canonical 68-byte domain-separated BLAKE3 Merkle leaf digest.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNNDLEAF");
        buf[8..12].copy_from_slice(&self.stage_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.adiabatic_ramp_fidelity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.eddy_remanence_suppression_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.magnetic_shield_isolation_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.sub_mk_stage_stability_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.remanent_stray_field_nt.to_le_bytes());
        buf[32..36].copy_from_slice(&self.nuclear_stage_temp_uk.to_le_bytes());
        buf[36..68].copy_from_slice(&self.demag_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 397 (`SNND`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnndDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_stages_count: u32,
    pub mean_adiabatic_ramp_fidelity_ppm: u32,
    pub mean_eddy_remanence_suppression_ppm: u32,
    pub mean_magnetic_shield_isolation_db_x100: u32,
    pub mean_sub_mk_stage_stability_ppm: u32,
    pub mean_remanent_stray_field_nt: u32,
    pub mean_nuclear_stage_temp_uk: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub demag_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnndDescriptor>() == SNND_DESCRIPTOR_BYTES);

/// Validated nuclear-demagnetization salt-pill batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnndValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_stages_count: u32,
    pub mean_adiabatic_ramp_fidelity_ppm: u32,
    pub mean_eddy_remanence_suppression_ppm: u32,
    pub mean_magnetic_shield_isolation_db_x100: u32,
    pub mean_sub_mk_stage_stability_ppm: u32,
    pub mean_remanent_stray_field_nt: u32,
    pub mean_nuclear_stage_temp_uk: u32,
    pub demag_merkle_root: [u8; 32],
}

/// Validates whether a Stage 397 nuclear-demagnetization profile identifier is supported.
#[must_use]
pub const fn is_valid_snnd_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_CUNI5_ADIABATIC_RAMP
            | PROFILE_PRNI5_EDDY_BAFFLE_SLOTTED
            | PROFILE_HEAT_SWITCH_SUPERCOND_OPEN
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over demag stage nodes.
#[must_use]
pub fn derive_merkle_root_snnd(nodes: &[SnndNuclearDemagNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNND-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SnndNuclearDemagNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNND");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over demag stage means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snnd(
    profile_id: u16,
    epoch: u32,
    evaluated_stages_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    demag_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNND-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_stages_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(demag_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snnd(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    demag_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNND-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(demag_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNND_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snnd_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNND_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snnd_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnndError> {
    if value > max_allowed {
        return Err(SnndError::DemagOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnndError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

fn check_snnd_range_bound(
    index: usize,
    field: &'static str,
    value: u32,
    min_allowed: u32,
    max_allowed: u32,
) -> Result<(), SnndError> {
    if !(min_allowed..=max_allowed).contains(&value) {
        return Err(SnndError::DemagOutOfBounds {
            index,
            field,
            value,
        });
    }
    Ok(())
}

impl SnndDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNND_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNND_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_stages_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_adiabatic_ramp_fidelity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_eddy_remanence_suppression_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_magnetic_shield_isolation_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_sub_mk_stage_stability_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_remanent_stray_field_nt.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_nuclear_stage_temp_uk.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.demag_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses and cryptographically verifies a serialized 240-byte Stage 397 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnndNuclearDemagNode]>,
    ) -> Result<Self, SnndError> {
        if bytes.len() != SNND_DESCRIPTOR_BYTES {
            return Err(SnndError::InvalidLength {
                expected: SNND_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SNND_MAGIC {
            return Err(SnndError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != SNND_WIRE_VERSION {
            return Err(SnndError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != SNND_DEFAULT_FLAGS {
            return Err(SnndError::InvalidFlags(flags));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !is_valid_snnd_profile(profile_id) {
            return Err(SnndError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_stages_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if evaluated_stages_count == 0 {
            return Err(SnndError::EmptyDemagNodeSet);
        }

        let mean_adiabatic_ramp_fidelity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_eddy_remanence_suppression_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_magnetic_shield_isolation_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_sub_mk_stage_stability_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_remanent_stray_field_nt =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_nuclear_stage_temp_uk =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_SNND_LATENCY_NS {
            return Err(SnndError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNND_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        let mut demag_merkle_root = [0u8; 32];
        demag_merkle_root.copy_from_slice(&bytes[112..144]);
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
            evaluated_stages_count,
            mean_adiabatic_ramp_fidelity_ppm,
            mean_eddy_remanence_suppression_ppm,
            mean_magnetic_shield_isolation_db_x100,
            mean_sub_mk_stage_stability_ppm,
            mean_remanent_stray_field_nt,
            mean_nuclear_stage_temp_uk,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            demag_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if let Some(nodes) = expected_nodes {
            if nodes.len() != evaluated_stages_count as usize {
                return Err(SnndError::InvalidMerkleRoot);
            }
            if derive_merkle_root_snnd(nodes) != desc.demag_merkle_root {
                return Err(SnndError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snnd(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_stages_count,
            [
                desc.mean_adiabatic_ramp_fidelity_ppm,
                desc.mean_eddy_remanence_suppression_ppm,
                desc.mean_magnetic_shield_isolation_db_x100,
                desc.mean_sub_mk_stage_stability_ppm,
                desc.mean_remanent_stray_field_nt,
                desc.mean_nuclear_stage_temp_uk,
            ],
            desc.execution_latency_ns,
            &desc.demag_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnndError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snnd(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.demag_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnndError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snnd_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnndError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 397 Adiabatic Nuclear-Demagnetization Salt-Pill Guard.
#[derive(Debug, Clone)]
pub struct SnndNuclearDemagEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnndNuclearDemagEngine {
    /// Initializes a new nuclear-demag guard engine with genesis root `SNND-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNND-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, demag bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnndNuclearDemagNode],
    ) -> Result<SnndValidatedBatch, SnndError> {
        if !is_valid_snnd_profile(profile_id) {
            return Err(SnndError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnndError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnndError::EmptyDemagNodeSet);
        }

        let mut sum_ramp: u64 = 0;
        let mut sum_eddy: u64 = 0;
        let mut sum_iso: u64 = 0;
        let mut sum_stab: u64 = 0;
        let mut sum_field: u64 = 0;
        let mut sum_temp: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snnd_min_bound(
                index,
                "adiabatic_ramp_fidelity_ppm",
                node.adiabatic_ramp_fidelity_ppm,
                MIN_SNND_ADIABATIC_RAMP_FIDELITY_PPM,
                1_000_000,
            )?;
            check_snnd_min_bound(
                index,
                "eddy_remanence_suppression_ppm",
                node.eddy_remanence_suppression_ppm,
                MIN_SNND_EDDY_REMANENCE_SUPPRESSION_PPM,
                1_000_000,
            )?;
            check_snnd_min_bound(
                index,
                "magnetic_shield_isolation_db_x100",
                node.magnetic_shield_isolation_db_x100,
                MIN_SNND_MAGNETIC_SHIELD_ISOLATION_DB_X100,
                8_600,
            )?;
            check_snnd_min_bound(
                index,
                "sub_mk_stage_stability_ppm",
                node.sub_mk_stage_stability_ppm,
                MIN_SNND_SUB_MK_STAGE_STABILITY_PPM,
                1_000_000,
            )?;
            check_snnd_range_bound(
                index,
                "remanent_stray_field_nt",
                node.remanent_stray_field_nt,
                5,
                720,
            )?;
            check_snnd_range_bound(
                index,
                "nuclear_stage_temp_uk",
                node.nuclear_stage_temp_uk,
                180,
                4_800,
            )?;

            sum_ramp += u64::from(node.adiabatic_ramp_fidelity_ppm);
            sum_eddy += u64::from(node.eddy_remanence_suppression_ppm);
            sum_iso += u64::from(node.magnetic_shield_isolation_db_x100);
            sum_stab += u64::from(node.sub_mk_stage_stability_ppm);
            sum_field += u64::from(node.remanent_stray_field_nt);
            sum_temp += u64::from(node.nuclear_stage_temp_uk);
        }

        let count_u64 = nodes.len() as u64;
        let evaluated_stages_count = u32::try_from(nodes.len()).unwrap_or(u32::MAX);
        let demag_merkle_root = derive_merkle_root_snnd(nodes);

        Ok(SnndValidatedBatch {
            profile_id,
            epoch,
            evaluated_stages_count,
            mean_adiabatic_ramp_fidelity_ppm: (sum_ramp / count_u64) as u32,
            mean_eddy_remanence_suppression_ppm: (sum_eddy / count_u64) as u32,
            mean_magnetic_shield_isolation_db_x100: (sum_iso / count_u64) as u32,
            mean_sub_mk_stage_stability_ppm: (sum_stab / count_u64) as u32,
            mean_remanent_stray_field_nt: (sum_field / count_u64) as u32,
            mean_nuclear_stage_temp_uk: (sum_temp / count_u64) as u32,
            demag_merkle_root,
        })
    }

    /// Step 2: Synthesizes and authenticates a 240-byte descriptor after checking the SLO gate.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnndValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnndDescriptor, SnndError> {
        if execution_latency_ns > MAX_SNND_LATENCY_NS {
            return Err(SnndError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNND_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snnd(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_stages_count,
            [
                batch.mean_adiabatic_ramp_fidelity_ppm,
                batch.mean_eddy_remanence_suppression_ppm,
                batch.mean_magnetic_shield_isolation_db_x100,
                batch.mean_sub_mk_stage_stability_ppm,
                batch.mean_remanent_stray_field_nt,
                batch.mean_nuclear_stage_temp_uk,
            ],
            execution_latency_ns,
            &batch.demag_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snnd(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.demag_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnndDescriptor {
            magic: SNND_MAGIC,
            version: SNND_WIRE_VERSION,
            flags: SNND_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_stages_count: batch.evaluated_stages_count,
            mean_adiabatic_ramp_fidelity_ppm: batch.mean_adiabatic_ramp_fidelity_ppm,
            mean_eddy_remanence_suppression_ppm: batch.mean_eddy_remanence_suppression_ppm,
            mean_magnetic_shield_isolation_db_x100: batch.mean_magnetic_shield_isolation_db_x100,
            mean_sub_mk_stage_stability_ppm: batch.mean_sub_mk_stage_stability_ppm,
            mean_remanent_stray_field_nt: batch.mean_remanent_stray_field_nt,
            mean_nuclear_stage_temp_uk: batch.mean_nuclear_stage_temp_uk,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            demag_merkle_root: batch.demag_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let wire = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snnd_mac(&self.mac_key, &wire[0..208]);
        Ok(desc)
    }

    /// Step 3: Verifies all cryptographic invariants and latches state monotonically.
    pub fn step3_verify_and_latch(
        &mut self,
        desc: &SnndDescriptor,
        nodes: &[SnndNuclearDemagNode],
    ) -> Result<[u8; SNND_DESCRIPTOR_BYTES], SnndError> {
        if desc.epoch <= self.last_epoch {
            return Err(SnndError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: desc.epoch,
            });
        }
        if desc.tx_master_hgei != self.tx_master_hgei || desc.rx_target_hgei != self.rx_target_hgei
        {
            return Err(SnndError::InvalidPostStateRoot);
        }

        let wire = desc.to_bytes();
        let verified =
            SnndDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnndNuclearDemagNode],
        execution_latency_ns: u64,
    ) -> Result<(SnndDescriptor, [u8; SNND_DESCRIPTOR_BYTES]), SnndError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Constructs a deterministic compliant [`SnndNuclearDemagNode`] fixture for tests and CLI demos.
#[must_use]
pub fn make_test_snnd_node(index: u32, epoch: u32) -> SnndNuclearDemagNode {
    let i = index;
    let e = epoch;
    let mut seed = Vec::with_capacity(24);
    seed.extend_from_slice(b"SNND-NODE-TELEMETRY-V1");
    seed.extend_from_slice(&i.to_le_bytes());
    seed.extend_from_slice(&e.to_le_bytes());

    SnndNuclearDemagNode {
        stage_node_id: 39_700 + i,
        adiabatic_ramp_fidelity_ppm: 997_450 + (i * 19 + e * 7) % 2_340,
        eddy_remanence_suppression_ppm: 996_880 + (i * 17 + e * 5) % 2_920,
        magnetic_shield_isolation_db_x100: 4_790 + (i * 47 + e * 23) % 2_210,
        sub_mk_stage_stability_ppm: 995_890 + (i * 29 + e * 11) % 3_810,
        remanent_stray_field_nt: 24 + (i * 37 + e * 13) % 380,
        nuclear_stage_temp_uk: 320 + (i * 53 + e * 19) % 2_100,
        demag_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnndNuclearDemagEngine {
        SnndNuclearDemagEngine::new(
            blake3_hash(b"SNND-UNIT-MAC-KEY"),
            blake3_hash(b"SNND-UNIT-TX-HGEI"),
            blake3_hash(b"SNND-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snnd_descriptor_size_profiles_and_roundtrip_latch() {
        assert_eq!(core::mem::size_of::<SnndDescriptor>(), 240);
        assert!(is_valid_snnd_profile(PROFILE_CUNI5_ADIABATIC_RAMP));
        assert!(is_valid_snnd_profile(PROFILE_PRNI5_EDDY_BAFFLE_SLOTTED));
        assert!(is_valid_snnd_profile(PROFILE_HEAT_SWITCH_SUPERCOND_OPEN));
        assert!(!is_valid_snnd_profile(0x0199));

        let mut engine = test_engine();
        let genesis = engine.last_state_root();
        let profiles = [
            PROFILE_CUNI5_ADIABATIC_RAMP,
            PROFILE_PRNI5_EDDY_BAFFLE_SLOTTED,
            PROFILE_HEAT_SWITCH_SUPERCOND_OPEN,
        ];

        for (idx, profile) in profiles.iter().enumerate() {
            let epoch = (idx + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnndNuclearDemagNode> =
                (0..6).map(|i| make_test_snnd_node(i, epoch)).collect();
            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, 230_000 + (idx as u64 * 10_000))
                .expect("valid SNND profile latch must succeed");
            assert_eq!(wire.len(), SNND_DESCRIPTOR_BYTES);
            assert_eq!(desc.magic, SNND_MAGIC);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(desc.epoch, epoch);
            assert_ne!(desc.latched_post_state_root, genesis);

            let parsed =
                SnndDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("serialized SNND descriptor must verify");
            assert_eq!(parsed, desc);
        }
        assert_eq!(engine.last_epoch(), 3);
        assert_eq!(engine.total_latched_operations(), 3);
    }

    #[test]
    fn snnd_rejects_thresholds_bounds_and_slo_without_mutation() {
        let mut engine = test_engine();
        let base_root = engine.last_state_root();
        let valid_nodes: Vec<SnndNuclearDemagNode> =
            (0..4).map(|i| make_test_snnd_node(i, 1)).collect();

        assert_eq!(
            engine.execute_and_latch(0x01FF, 1, &valid_nodes, 160_000),
            Err(SnndError::UnknownProfile(0x01FF))
        );
        assert_eq!(
            engine.execute_and_latch(PROFILE_CUNI5_ADIABATIC_RAMP, 1, &[], 160_000),
            Err(SnndError::EmptyDemagNodeSet)
        );
        assert_eq!(
            engine.execute_and_latch(
                PROFILE_CUNI5_ADIABATIC_RAMP,
                1,
                &valid_nodes,
                MAX_SNND_LATENCY_NS + 1,
            ),
            Err(SnndError::LatencySloExceeded {
                latency_ns: MAX_SNND_LATENCY_NS + 1,
                max_ns: MAX_SNND_LATENCY_NS,
            })
        );

        let mut low_ramp = valid_nodes.clone();
        low_ramp[1].adiabatic_ramp_fidelity_ppm = MIN_SNND_ADIABATIC_RAMP_FIDELITY_PPM - 1;
        assert_eq!(
            engine.execute_and_latch(PROFILE_CUNI5_ADIABATIC_RAMP, 1, &low_ramp, 160_000),
            Err(SnndError::ThresholdBelowMinimum {
                index: 1,
                field: "adiabatic_ramp_fidelity_ppm",
                value: MIN_SNND_ADIABATIC_RAMP_FIDELITY_PPM - 1,
                minimum: MIN_SNND_ADIABATIC_RAMP_FIDELITY_PPM,
            })
        );

        let mut high_field = valid_nodes.clone();
        high_field[2].remanent_stray_field_nt = 721;
        assert_eq!(
            engine.execute_and_latch(PROFILE_PRNI5_EDDY_BAFFLE_SLOTTED, 1, &high_field, 160_000),
            Err(SnndError::DemagOutOfBounds {
                index: 2,
                field: "remanent_stray_field_nt",
                value: 721,
            })
        );

        let mut low_temp = valid_nodes;
        low_temp[0].nuclear_stage_temp_uk = 179;
        assert_eq!(
            engine.execute_and_latch(PROFILE_HEAT_SWITCH_SUPERCOND_OPEN, 1, &low_temp, 160_000),
            Err(SnndError::DemagOutOfBounds {
                index: 0,
                field: "nuclear_stage_temp_uk",
                value: 179,
            })
        );

        assert_eq!(engine.last_epoch(), 0);
        assert_eq!(engine.last_state_root(), base_root);
        assert_eq!(engine.total_latched_operations(), 0);
    }

    #[test]
    fn snnd_merkle_root_deterministic_for_empty_single_odd_even_and_order() {
        let empty_root = derive_merkle_root_snnd(&[]);
        assert_eq!(empty_root, blake3_hash(b"SNND-EMPTY-MERKLE"));

        let single: Vec<SnndNuclearDemagNode> = vec![make_test_snnd_node(0, 1)];
        let single_root = derive_merkle_root_snnd(&single);
        assert_eq!(single_root, single[0].leaf_hash());
        assert_ne!(single_root, empty_root);

        let odd5: Vec<SnndNuclearDemagNode> = (0..5).map(|i| make_test_snnd_node(i, 2)).collect();
        let odd5_root = derive_merkle_root_snnd(&odd5);
        assert_eq!(odd5_root, derive_merkle_root_snnd(&odd5));
        let mut odd5_rev = odd5;
        odd5_rev.reverse();
        assert_ne!(odd5_root, derive_merkle_root_snnd(&odd5_rev));

        let even8: Vec<SnndNuclearDemagNode> = (0..8).map(|i| make_test_snnd_node(i, 3)).collect();
        let even8_root = derive_merkle_root_snnd(&even8);
        assert_eq!(even8_root, derive_merkle_root_snnd(&even8));
        assert_ne!(even8_root, odd5_root);
    }

    #[test]
    fn snnd_exhaustive_bounds_byte_offsets_and_stateless_verify() {
        let mut engine = test_engine();
        let valid: Vec<SnndNuclearDemagNode> = (0..3).map(|i| make_test_snnd_node(i, 1)).collect();

        let mut bad = valid.clone();
        bad[0].adiabatic_ramp_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CUNI5_ADIABATIC_RAMP, 1, &bad),
            Err(SnndError::DemagOutOfBounds {
                field: "adiabatic_ramp_fidelity_ppm",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].eddy_remanence_suppression_ppm = MIN_SNND_EDDY_REMANENCE_SUPPRESSION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CUNI5_ADIABATIC_RAMP, 1, &bad),
            Err(SnndError::ThresholdBelowMinimum {
                field: "eddy_remanence_suppression_ppm",
                ..
            })
        ));
        bad[0].eddy_remanence_suppression_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CUNI5_ADIABATIC_RAMP, 1, &bad),
            Err(SnndError::DemagOutOfBounds {
                field: "eddy_remanence_suppression_ppm",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].magnetic_shield_isolation_db_x100 = MIN_SNND_MAGNETIC_SHIELD_ISOLATION_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CUNI5_ADIABATIC_RAMP, 1, &bad),
            Err(SnndError::ThresholdBelowMinimum {
                field: "magnetic_shield_isolation_db_x100",
                ..
            })
        ));
        bad[0].magnetic_shield_isolation_db_x100 = 8_601;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CUNI5_ADIABATIC_RAMP, 1, &bad),
            Err(SnndError::DemagOutOfBounds {
                field: "magnetic_shield_isolation_db_x100",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].sub_mk_stage_stability_ppm = MIN_SNND_SUB_MK_STAGE_STABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CUNI5_ADIABATIC_RAMP, 1, &bad),
            Err(SnndError::ThresholdBelowMinimum {
                field: "sub_mk_stage_stability_ppm",
                ..
            })
        ));
        bad[0].sub_mk_stage_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CUNI5_ADIABATIC_RAMP, 1, &bad),
            Err(SnndError::DemagOutOfBounds {
                field: "sub_mk_stage_stability_ppm",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].remanent_stray_field_nt = 4;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CUNI5_ADIABATIC_RAMP, 1, &bad),
            Err(SnndError::DemagOutOfBounds {
                field: "remanent_stray_field_nt",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].nuclear_stage_temp_uk = 4_801;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CUNI5_ADIABATIC_RAMP, 1, &bad),
            Err(SnndError::DemagOutOfBounds {
                field: "nuclear_stage_temp_uk",
                ..
            })
        ));

        let genesis = engine.last_state_root();
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_HEAT_SWITCH_SUPERCOND_OPEN, 4, &valid, 250_000)
            .expect("valid latch must succeed");

        assert_eq!(&wire[0..4], &SNND_MAGIC);
        assert_eq!(wire[4], SNND_WIRE_VERSION);
        assert_eq!(wire[5], SNND_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_HEAT_SWITCH_SUPERCOND_OPEN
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
        assert_eq!(&wire[112..144], &desc.demag_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);

        assert_eq!(
            SnndDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("stateless verify without node slice must pass"),
            desc
        );
    }

    #[test]
    fn snnd_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let min_node = SnndNuclearDemagNode {
            stage_node_id: 1,
            adiabatic_ramp_fidelity_ppm: MIN_SNND_ADIABATIC_RAMP_FIDELITY_PPM,
            eddy_remanence_suppression_ppm: MIN_SNND_EDDY_REMANENCE_SUPPRESSION_PPM,
            magnetic_shield_isolation_db_x100: MIN_SNND_MAGNETIC_SHIELD_ISOLATION_DB_X100,
            sub_mk_stage_stability_ppm: MIN_SNND_SUB_MK_STAGE_STABILITY_PPM,
            remanent_stray_field_nt: 5,
            nuclear_stage_temp_uk: 180,
            demag_telemetry_digest: blake3_hash(b"SNND-MIN-BOUNDARY"),
        };
        let max_node = SnndNuclearDemagNode {
            stage_node_id: 2,
            adiabatic_ramp_fidelity_ppm: 1_000_000,
            eddy_remanence_suppression_ppm: 1_000_000,
            magnetic_shield_isolation_db_x100: 8_600,
            sub_mk_stage_stability_ppm: 1_000_000,
            remanent_stray_field_nt: 720,
            nuclear_stage_temp_uk: 4_800,
            demag_telemetry_digest: blake3_hash(b"SNND-MAX-BOUNDARY"),
        };
        let nodes = [min_node, max_node];

        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_PRNI5_EDDY_BAFFLE_SLOTTED,
                1,
                &nodes,
                MAX_SNND_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.evaluated_stages_count, 2);
        assert_eq!(desc.mean_adiabatic_ramp_fidelity_ppm, 998_000);
        assert_eq!(desc.mean_eddy_remanence_suppression_ppm, 997_500);
        assert_eq!(desc.mean_magnetic_shield_isolation_db_x100, 6_325);
        assert_eq!(desc.mean_sub_mk_stage_stability_ppm, 997_000);
        assert_eq!(desc.mean_remanent_stray_field_nt, 362);
        assert_eq!(desc.mean_nuclear_stage_temp_uk, 2_490);
        assert_eq!(desc.execution_latency_ns, MAX_SNND_LATENCY_NS);

        assert_eq!(
            SnndDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&nodes))
                .expect("boundary wire must verify"),
            desc
        );
    }
}
