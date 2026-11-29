#![forbid(unsafe_code)]

//! Stage 341 (`SNIR` — ADR-572 / CONF-323 / Chapter 325):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Sub-Kelvin Light-Tight Infrared-Absorber Baffle & Blackbody Cavity-Shielding Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across sub-kelvin light-tight infrared baffle tiers, a fixed
//! 240-byte zero-padding `#[repr(C)]` wire descriptor (`SNIR`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-SNIR-CRYO-IR-BAFFLE-SHIELD-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 341 (`SNIR`).
pub const SNIR_MAGIC: [u8; 4] = [0x53, 0x4E, 0x49, 0x52];
/// Wire protocol version for Stage 341 descriptors.
pub const SNIR_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnirDescriptor`].
pub const SNIR_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 341 descriptors.
pub const SNIR_FLAG_BAFFLE_LIGHT_TIGHT: u8 = 0x01;
pub const SNIR_FLAG_BLACKBODY_ABSORBER_ACTIVE: u8 = 0x02;
pub const SNIR_FLAG_PHOTON_LEAK_SUPPRESSED: u8 = 0x04;
pub const SNIR_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNIR_DEFAULT_FLAGS: u8 = SNIR_FLAG_BAFFLE_LIGHT_TIGHT
    | SNIR_FLAG_BLACKBODY_ABSORBER_ACTIVE
    | SNIR_FLAG_PHOTON_LEAK_SUPPRESSED
    | SNIR_FLAG_PQ_AUTHENTICATED;

/// Supported sub-kelvin IR-absorber baffle & blackbody cavity-shielding profiles.
pub const PROFILE_MULTI_TIER_BLACKBODY_IR_BAFFLE: u16 = 0x0101;
pub const PROFILE_SILICON_CARBIDE_ABSORBER_SHROUD: u16 = 0x0102;
pub const PROFILE_LIGHT_TIGHT_INDIUM_SEAL_CAVITY: u16 = 0x0103;

/// Maximum permitted IR-baffle engine execution latency (10.00 ms).
pub const MAX_SNIR_LATENCY_NS: u64 = 10_000_000;
/// Minimum required stray IR photon rejection (45.00 dB = 4,500 x100).
pub const MIN_SNIR_IR_REJECTION_DB_X100: u32 = 4_500;
/// Minimum required blackbody cavity absorptivity (0.995000 = 995,000 ppm).
pub const MIN_SNIR_BLACKBODY_ABSORPTIVITY_PPM: u32 = 995_000;
/// Minimum required indium-seal enclosure light-tightness (0.996000 = 996,000 ppm).
pub const MIN_SNIR_LIGHT_TIGHTNESS_PPM: u32 = 996_000;
/// Minimum required stray-photon quasiparticle suppression (0.994000 = 994,000 ppm).
pub const MIN_SNIR_QUASIPARTICLE_SUPPRESSION_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 341 keyed MACs.
pub const SNIR_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNIR-CRYO-IR-BAFFLE-SHIELD-V1";

/// Error variants surfaced by Stage 341 IR-baffle synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnirError {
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
    EmptyIrBaffleSet,
    BaffleOutOfBounds {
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

impl fmt::Display for SnirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNIR byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNIR magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNIR wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNIR flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNIR IR-baffle profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNIR epoch {provided_epoch} (last latched: {last_epoch})"
            ),
            Self::EmptyIrBaffleSet => write!(f, "empty SNIR IR-baffle node set"),
            Self::BaffleOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNIR IR-baffle node {index} field `{field}` out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNIR IR-baffle node {index} field `{field}` = {value} below minimum {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNIR latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "invalid SNIR IR-baffle Merkle root"),
            Self::InvalidTelemetryDigest => write!(f, "invalid SNIR telemetry digest"),
            Self::InvalidPostStateRoot => write!(f, "invalid SNIR latched post-state root"),
            Self::InvalidMac => write!(f, "invalid SNIR keyed BLAKE3 MAC"),
        }
    }
}

impl std::error::Error for SnirError {}

/// Per-node light-tight infrared-absorber baffle & blackbody cavity telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnirIrBaffleNode {
    pub baffle_node_id: u32,
    pub ir_photon_rejection_db_x100: u32,
    pub blackbody_absorptivity_ppm: u32,
    pub indium_seal_light_tightness_ppm: u32,
    pub stray_quasiparticle_suppression_ppm: u32,
    pub cutout_cutoff_wavelength_um: u32,
    pub baffle_stage_temp_mk: u32,
    pub baffle_telemetry_digest: [u8; 32],
}

impl SnirIrBaffleNode {
    /// Deterministic BLAKE3 leaf hash representing this sub-kelvin IR-baffle node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNIRLEAF");
        buf[8..12].copy_from_slice(&self.baffle_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.ir_photon_rejection_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.blackbody_absorptivity_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.indium_seal_light_tightness_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.stray_quasiparticle_suppression_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.cutout_cutoff_wavelength_um.to_le_bytes());
        buf[32..36].copy_from_slice(&self.baffle_stage_temp_mk.to_le_bytes());
        buf[36..68].copy_from_slice(&self.baffle_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 341 (`SNIR`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnirDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_baffles_count: u32,
    pub mean_ir_photon_rejection_db_x100: u32,
    pub mean_blackbody_absorptivity_ppm: u32,
    pub mean_indium_seal_light_tightness_ppm: u32,
    pub mean_stray_quasiparticle_suppression_ppm: u32,
    pub mean_cutout_cutoff_wavelength_um: u32,
    pub mean_baffle_stage_temp_mk: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub baffle_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnirDescriptor>() == SNIR_DESCRIPTOR_BYTES);

/// Validated IR-baffle batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnirValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_baffles_count: u32,
    pub mean_ir_photon_rejection_db_x100: u32,
    pub mean_blackbody_absorptivity_ppm: u32,
    pub mean_indium_seal_light_tightness_ppm: u32,
    pub mean_stray_quasiparticle_suppression_ppm: u32,
    pub mean_cutout_cutoff_wavelength_um: u32,
    pub mean_baffle_stage_temp_mk: u32,
    pub baffle_merkle_root: [u8; 32],
}

/// Validates whether a Stage 341 IR-baffle profile identifier is supported.
#[must_use]
pub const fn is_valid_snir_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_MULTI_TIER_BLACKBODY_IR_BAFFLE
            | PROFILE_SILICON_CARBIDE_ABSORBER_SHROUD
            | PROFILE_LIGHT_TIGHT_INDIUM_SEAL_CAVITY
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over IR-baffle nodes.
#[must_use]
pub fn derive_merkle_root_snir(nodes: &[SnirIrBaffleNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNIR-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SnirIrBaffleNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNIR");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over IR-baffle means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snir(
    profile_id: u16,
    epoch: u32,
    evaluated_baffles_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    baffle_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNIR-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_baffles_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(baffle_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snir(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    baffle_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNIR-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(baffle_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNIR_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snir_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNIR_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snir_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnirError> {
    if value > max_allowed {
        return Err(SnirError::BaffleOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnirError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnirDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNIR_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNIR_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_baffles_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_ir_photon_rejection_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_blackbody_absorptivity_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_indium_seal_light_tightness_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_stray_quasiparticle_suppression_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_cutout_cutoff_wavelength_um.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_baffle_stage_temp_mk.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.baffle_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnirError> {
        if bytes.len() != SNIR_DESCRIPTOR_BYTES {
            return Err(SnirError::InvalidLength {
                expected: SNIR_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_baffles_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_ir_photon_rejection_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_blackbody_absorptivity_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_indium_seal_light_tightness_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_stray_quasiparticle_suppression_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_cutout_cutoff_wavelength_um =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_baffle_stage_temp_mk =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut baffle_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        baffle_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_baffles_count,
            mean_ir_photon_rejection_db_x100,
            mean_blackbody_absorptivity_ppm,
            mean_indium_seal_light_tightness_ppm,
            mean_stray_quasiparticle_suppression_ppm,
            mean_cutout_cutoff_wavelength_um,
            mean_baffle_stage_temp_mk,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            baffle_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 341 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnirIrBaffleNode]>,
    ) -> Result<Self, SnirError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNIR_MAGIC {
            return Err(SnirError::InvalidMagic(desc.magic));
        }
        if desc.version != SNIR_WIRE_VERSION {
            return Err(SnirError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNIR_DEFAULT_FLAGS {
            return Err(SnirError::InvalidFlags(desc.flags));
        }
        if !is_valid_snir_profile(desc.profile_id) {
            return Err(SnirError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_baffles_count == 0 {
            return Err(SnirError::EmptyIrBaffleSet);
        }
        if desc.execution_latency_ns > MAX_SNIR_LATENCY_NS {
            return Err(SnirError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNIR_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_baffles_count as usize {
                return Err(SnirError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snir(nodes);
            if desc.baffle_merkle_root != expected_merkle {
                return Err(SnirError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snir(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_baffles_count,
            [
                desc.mean_ir_photon_rejection_db_x100,
                desc.mean_blackbody_absorptivity_ppm,
                desc.mean_indium_seal_light_tightness_ppm,
                desc.mean_stray_quasiparticle_suppression_ppm,
                desc.mean_cutout_cutoff_wavelength_um,
                desc.mean_baffle_stage_temp_mk,
            ],
            desc.execution_latency_ns,
            &desc.baffle_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnirError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snir(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.baffle_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnirError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snir_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnirError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 341 IR-Absorber Baffle & Blackbody Cavity Shielding.
#[derive(Debug, Clone)]
pub struct SnirIrBaffleShieldEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnirIrBaffleShieldEngine {
    /// Initializes a new IR-baffle engine with genesis root `SNIR-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNIR-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, IR-baffle bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnirIrBaffleNode],
    ) -> Result<SnirValidatedBatch, SnirError> {
        if !is_valid_snir_profile(profile_id) {
            return Err(SnirError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnirError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnirError::EmptyIrBaffleSet);
        }

        let mut sum_rej: u64 = 0;
        let mut sum_abs: u64 = 0;
        let mut sum_tight: u64 = 0;
        let mut sum_qp: u64 = 0;
        let mut sum_wave: u64 = 0;
        let mut sum_temp: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snir_min_bound(
                index,
                "ir_photon_rejection_db_x100",
                node.ir_photon_rejection_db_x100,
                MIN_SNIR_IR_REJECTION_DB_X100,
                9_000,
            )?;
            check_snir_min_bound(
                index,
                "blackbody_absorptivity_ppm",
                node.blackbody_absorptivity_ppm,
                MIN_SNIR_BLACKBODY_ABSORPTIVITY_PPM,
                1_000_000,
            )?;
            check_snir_min_bound(
                index,
                "indium_seal_light_tightness_ppm",
                node.indium_seal_light_tightness_ppm,
                MIN_SNIR_LIGHT_TIGHTNESS_PPM,
                1_000_000,
            )?;
            check_snir_min_bound(
                index,
                "stray_quasiparticle_suppression_ppm",
                node.stray_quasiparticle_suppression_ppm,
                MIN_SNIR_QUASIPARTICLE_SUPPRESSION_PPM,
                1_000_000,
            )?;
            if !(5..=250).contains(&node.cutout_cutoff_wavelength_um) {
                return Err(SnirError::BaffleOutOfBounds {
                    index,
                    field: "cutout_cutoff_wavelength_um",
                    value: node.cutout_cutoff_wavelength_um,
                });
            }
            if !(5..=120).contains(&node.baffle_stage_temp_mk) {
                return Err(SnirError::BaffleOutOfBounds {
                    index,
                    field: "baffle_stage_temp_mk",
                    value: node.baffle_stage_temp_mk,
                });
            }

            sum_rej += u64::from(node.ir_photon_rejection_db_x100);
            sum_abs += u64::from(node.blackbody_absorptivity_ppm);
            sum_tight += u64::from(node.indium_seal_light_tightness_ppm);
            sum_qp += u64::from(node.stray_quasiparticle_suppression_ppm);
            sum_wave += u64::from(node.cutout_cutoff_wavelength_um);
            sum_temp += u64::from(node.baffle_stage_temp_mk);
        }

        let count = nodes.len() as u64;
        Ok(SnirValidatedBatch {
            profile_id,
            epoch,
            evaluated_baffles_count: nodes.len() as u32,
            mean_ir_photon_rejection_db_x100: (sum_rej / count) as u32,
            mean_blackbody_absorptivity_ppm: (sum_abs / count) as u32,
            mean_indium_seal_light_tightness_ppm: (sum_tight / count) as u32,
            mean_stray_quasiparticle_suppression_ppm: (sum_qp / count) as u32,
            mean_cutout_cutoff_wavelength_um: (sum_wave / count) as u32,
            mean_baffle_stage_temp_mk: (sum_temp / count) as u32,
            baffle_merkle_root: derive_merkle_root_snir(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnirDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnirValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnirDescriptor, SnirError> {
        if execution_latency_ns > MAX_SNIR_LATENCY_NS {
            return Err(SnirError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNIR_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snir(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_baffles_count,
            [
                batch.mean_ir_photon_rejection_db_x100,
                batch.mean_blackbody_absorptivity_ppm,
                batch.mean_indium_seal_light_tightness_ppm,
                batch.mean_stray_quasiparticle_suppression_ppm,
                batch.mean_cutout_cutoff_wavelength_um,
                batch.mean_baffle_stage_temp_mk,
            ],
            execution_latency_ns,
            &batch.baffle_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snir(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.baffle_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnirDescriptor {
            magic: SNIR_MAGIC,
            version: SNIR_WIRE_VERSION,
            flags: SNIR_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_baffles_count: batch.evaluated_baffles_count,
            mean_ir_photon_rejection_db_x100: batch.mean_ir_photon_rejection_db_x100,
            mean_blackbody_absorptivity_ppm: batch.mean_blackbody_absorptivity_ppm,
            mean_indium_seal_light_tightness_ppm: batch.mean_indium_seal_light_tightness_ppm,
            mean_stray_quasiparticle_suppression_ppm: batch
                .mean_stray_quasiparticle_suppression_ppm,
            mean_cutout_cutoff_wavelength_um: batch.mean_cutout_cutoff_wavelength_um,
            mean_baffle_stage_temp_mk: batch.mean_baffle_stage_temp_mk,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            baffle_merkle_root: batch.baffle_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snir_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnirDescriptor,
        nodes: &[SnirIrBaffleNode],
    ) -> Result<[u8; SNIR_DESCRIPTOR_BYTES], SnirError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnirError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnirDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnirIrBaffleNode],
        execution_latency_ns: u64,
    ) -> Result<(SnirDescriptor, [u8; SNIR_DESCRIPTOR_BYTES]), SnirError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing an IR-baffle node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snir_node(index: u32, epoch: u32) -> SnirIrBaffleNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNIRNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnirIrBaffleNode {
        baffle_node_id: index + 1,
        ir_photon_rejection_db_x100: 5_240 + (index * 63 + epoch * 29) % 2_400,
        blackbody_absorptivity_ppm: 997_600 + (index * 19 + epoch * 7) % 2_200,
        indium_seal_light_tightness_ppm: 998_300 + (index * 17 + epoch * 5) % 1_600,
        stray_quasiparticle_suppression_ppm: 996_900 + (index * 23 + epoch * 11) % 2_900,
        cutout_cutoff_wavelength_um: 32 + (index * 19 + epoch * 7) % 140,
        baffle_stage_temp_mk: 14 + (index * 9 + epoch * 3) % 48,
        baffle_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnirIrBaffleShieldEngine {
        SnirIrBaffleShieldEngine::new(
            blake3_hash(b"SNIR-UNIT-MAC-KEY"),
            blake3_hash(b"SNIR-UNIT-TX-HGEI"),
            blake3_hash(b"SNIR-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snir_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnirDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_MULTI_TIER_BLACKBODY_IR_BAFFLE,
            PROFILE_SILICON_CARBIDE_ABSORBER_SHROUD,
            PROFILE_LIGHT_TIGHT_INDIUM_SEAL_CAVITY,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnirIrBaffleNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snir_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNIR_LATENCY_NS
            } else {
                235_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 341 SNIR latch must succeed");
            assert_eq!(desc.magic, SNIR_MAGIC);
            assert_eq!(desc.version, SNIR_WIRE_VERSION);
            assert_eq!(desc.flags, SNIR_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnirDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snir_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snir_node(0, 1)]),
            Err(SnirError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_MULTI_TIER_BLACKBODY_IR_BAFFLE, 1, &[]),
            Err(SnirError::EmptyIrBaffleSet)
        ));

        let mut low_rej = vec![make_test_snir_node(0, 1), make_test_snir_node(1, 1)];
        low_rej[1].ir_photon_rejection_db_x100 = MIN_SNIR_IR_REJECTION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SILICON_CARBIDE_ABSORBER_SHROUD,
                1,
                &low_rej,
                140_000
            ),
            Err(SnirError::ThresholdBelowMinimum {
                index: 1,
                field: "ir_photon_rejection_db_x100",
                ..
            })
        ));

        let mut low_abs = vec![make_test_snir_node(0, 1)];
        low_abs[0].blackbody_absorptivity_ppm = MIN_SNIR_BLACKBODY_ABSORPTIVITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_LIGHT_TIGHT_INDIUM_SEAL_CAVITY, 1, &low_abs, 140_000),
            Err(SnirError::ThresholdBelowMinimum {
                field: "blackbody_absorptivity_ppm",
                ..
            })
        ));

        let mut high_temp = vec![make_test_snir_node(0, 1)];
        high_temp[0].baffle_stage_temp_mk = 121;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_LIGHT_TIGHT_INDIUM_SEAL_CAVITY,
                1,
                &high_temp,
                140_000
            ),
            Err(SnirError::BaffleOutOfBounds {
                field: "baffle_stage_temp_mk",
                ..
            })
        ));

        let good = vec![make_test_snir_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_MULTI_TIER_BLACKBODY_IR_BAFFLE,
                1,
                &good,
                MAX_SNIR_LATENCY_NS + 1
            ),
            Err(SnirError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnirDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnirError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snir_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snir_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snir(&single),
            derive_merkle_root_snir(&single)
        );
        let five: Vec<SnirIrBaffleNode> = (0..5).map(|idx| make_test_snir_node(idx, 3)).collect();
        let eight: Vec<SnirIrBaffleNode> = (0..8).map(|idx| make_test_snir_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snir(&five);
        let r8 = derive_merkle_root_snir(&eight);
        assert_ne!(r5, derive_merkle_root_snir(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snir(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snir(&[]),
            blake3_hash(b"SNIR-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snir_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snir_node(0, 1);
        n.ir_photon_rejection_db_x100 = 9_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_MULTI_TIER_BLACKBODY_IR_BAFFLE, 1, &[n]),
            Err(SnirError::BaffleOutOfBounds {
                field: "ir_photon_rejection_db_x100",
                ..
            })
        ));

        let mut n = make_test_snir_node(0, 1);
        n.blackbody_absorptivity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_MULTI_TIER_BLACKBODY_IR_BAFFLE, 1, &[n]),
            Err(SnirError::BaffleOutOfBounds {
                field: "blackbody_absorptivity_ppm",
                ..
            })
        ));

        let mut n = make_test_snir_node(0, 1);
        n.indium_seal_light_tightness_ppm = MIN_SNIR_LIGHT_TIGHTNESS_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_MULTI_TIER_BLACKBODY_IR_BAFFLE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnirError::ThresholdBelowMinimum {
                field: "indium_seal_light_tightness_ppm",
                ..
            })
        ));
        n.indium_seal_light_tightness_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_MULTI_TIER_BLACKBODY_IR_BAFFLE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnirError::BaffleOutOfBounds {
                field: "indium_seal_light_tightness_ppm",
                ..
            })
        ));

        let mut n = make_test_snir_node(0, 1);
        n.stray_quasiparticle_suppression_ppm = MIN_SNIR_QUASIPARTICLE_SUPPRESSION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_MULTI_TIER_BLACKBODY_IR_BAFFLE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnirError::ThresholdBelowMinimum {
                field: "stray_quasiparticle_suppression_ppm",
                ..
            })
        ));
        n.stray_quasiparticle_suppression_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_MULTI_TIER_BLACKBODY_IR_BAFFLE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnirError::BaffleOutOfBounds {
                field: "stray_quasiparticle_suppression_ppm",
                ..
            })
        ));

        let mut n = make_test_snir_node(0, 1);
        n.cutout_cutoff_wavelength_um = 4;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_MULTI_TIER_BLACKBODY_IR_BAFFLE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnirError::BaffleOutOfBounds {
                field: "cutout_cutoff_wavelength_um",
                ..
            })
        ));
        n.cutout_cutoff_wavelength_um = 251;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_MULTI_TIER_BLACKBODY_IR_BAFFLE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnirError::BaffleOutOfBounds {
                field: "cutout_cutoff_wavelength_um",
                ..
            })
        ));

        let mut n = make_test_snir_node(0, 1);
        n.baffle_stage_temp_mk = 4;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_MULTI_TIER_BLACKBODY_IR_BAFFLE, 1, &[n]),
            Err(SnirError::BaffleOutOfBounds {
                field: "baffle_stage_temp_mk",
                ..
            })
        ));

        let nodes = vec![make_test_snir_node(0, 1), make_test_snir_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_SILICON_CARBIDE_ABSORBER_SHROUD, 1, &nodes, 225_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNIR");
        assert_eq!(wire[4], SNIR_WIRE_VERSION);
        assert_eq!(wire[5], SNIR_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_SILICON_CARBIDE_ABSORBER_SHROUD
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
            225_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.baffle_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnirDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn snir_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnirIrBaffleNode {
            baffle_node_id: 1,
            ir_photon_rejection_db_x100: MIN_SNIR_IR_REJECTION_DB_X100,
            blackbody_absorptivity_ppm: MIN_SNIR_BLACKBODY_ABSORPTIVITY_PPM,
            indium_seal_light_tightness_ppm: MIN_SNIR_LIGHT_TIGHTNESS_PPM,
            stray_quasiparticle_suppression_ppm: MIN_SNIR_QUASIPARTICLE_SUPPRESSION_PPM,
            cutout_cutoff_wavelength_um: 5,
            baffle_stage_temp_mk: 5,
            baffle_telemetry_digest: blake3_hash(b"MIN-IR-BAFFLE"),
        };
        let max_node = SnirIrBaffleNode {
            baffle_node_id: 2,
            ir_photon_rejection_db_x100: 9_000,
            blackbody_absorptivity_ppm: 1_000_000,
            indium_seal_light_tightness_ppm: 1_000_000,
            stray_quasiparticle_suppression_ppm: 1_000_000,
            cutout_cutoff_wavelength_um: 250,
            baffle_stage_temp_mk: 120,
            baffle_telemetry_digest: blake3_hash(b"MAX-IR-BAFFLE"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_LIGHT_TIGHT_INDIUM_SEAL_CAVITY,
                1,
                &[min_node, max_node],
                MAX_SNIR_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_ir_photon_rejection_db_x100, 6_750);
        assert_eq!(desc.mean_blackbody_absorptivity_ppm, 997_500);
        assert_eq!(desc.mean_indium_seal_light_tightness_ppm, 998_000);
        assert_eq!(desc.mean_stray_quasiparticle_suppression_ppm, 997_000);
        assert_eq!(desc.mean_cutout_cutoff_wavelength_um, 127);
        assert_eq!(desc.mean_baffle_stage_temp_mk, 62);
        assert_eq!(desc.execution_latency_ns, MAX_SNIR_LATENCY_NS);
    }
}
