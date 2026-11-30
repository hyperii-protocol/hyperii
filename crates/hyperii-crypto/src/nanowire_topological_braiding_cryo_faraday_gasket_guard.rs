#![forbid(unsafe_code)]

//! Stage 383 (`SNFG`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding Sub-Kelvin Beryllium-Copper RF-Gasket & Faraday Box-Lid Seam
//! Integrity Guard Engine (`ADR-614`, `CONF-365`, Chapter 367).
//!
//! Enforces enclosure seam RF attenuation, fingerstock contact uniformity, photon
//! lighttight sealing, perimeter ground continuity, gasket compression and slot-mode
//! cutoff bounds, and `< 10.00 ms` SLO gates over canonical 240-byte wire frames
//! authenticated under `HYPERII-V3-SNFG-FARADAY-GASKET-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 383 (`SNFG`).
pub const SNFG_MAGIC: [u8; 4] = [0x53, 0x4E, 0x46, 0x47];
/// Wire protocol version for Stage 383 descriptors.
pub const SNFG_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnfgDescriptor`].
pub const SNFG_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 383 descriptors.
pub const SNFG_FLAG_SEAM_GASKET_COMPRESSED: u8 = 0x01;
pub const SNFG_FLAG_FINGERSTOCK_GROUNDED: u8 = 0x02;
pub const SNFG_FLAG_ECCOSORB_LIP_SEALED: u8 = 0x04;
pub const SNFG_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNFG_DEFAULT_FLAGS: u8 = SNFG_FLAG_SEAM_GASKET_COMPRESSED
    | SNFG_FLAG_FINGERSTOCK_GROUNDED
    | SNFG_FLAG_ECCOSORB_LIP_SEALED
    | SNFG_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic Faraday box-lid gasket & seam shield profiles.
pub const PROFILE_GOLD_BECU_FINGERSTOCK_LID: u16 = 0x0101;
pub const PROFILE_INDIUM_WIRE_CRUSH_FLANGE_SEAL: u16 = 0x0102;
pub const PROFILE_LABYRINTH_ECCOSORB_TRAP_SEAM: u16 = 0x0103;

/// Maximum permitted Faraday gasket guard execution latency (10.00 ms).
pub const MAX_SNFG_LATENCY_NS: u64 = 10_000_000;
/// Minimum required seam RF attenuation (39.50 dB = 3,950 x100).
pub const MIN_SNFG_SEAM_ATTENUATION_DB_X100: u32 = 3_950;
/// Minimum required fingerstock contact uniformity (0.996000 = 996,000 ppm).
pub const MIN_SNFG_CONTACT_UNIFORMITY_PPM: u32 = 996_000;
/// Minimum required photon lighttight sealing (0.995000 = 995,000 ppm).
pub const MIN_SNFG_PHOTON_LIGHTTIGHT_PPM: u32 = 995_000;
/// Minimum required perimeter ground continuity (0.994000 = 994,000 ppm).
pub const MIN_SNFG_SEAM_GROUND_CONTINUITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 383 keyed MACs.
pub const SNFG_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNFG-FARADAY-GASKET-V1";

/// Error variants surfaced by Stage 383 Faraday gasket guard engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnfgError {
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
    EmptyGasketNodeSet,
    GasketOutOfBounds {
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

impl fmt::Display for SnfgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNFG descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNFG magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNFG wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNFG flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNFG profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNFG non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyGasketNodeSet => {
                write!(f, "SNFG Faraday gasket node slice must not be empty")
            }
            Self::GasketOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNFG gasket node {index} field `{field}` out of bounds: {value}"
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
                    "SNFG gasket node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNFG latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNFG gasket Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNFG telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNFG latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNFG keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SnfgError {}

/// Single cryogenic Faraday box-lid gasket & seam telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnfgFaradayGasketNode {
    pub gasket_node_id: u32,
    pub seam_attenuation_db_x100: u32,
    pub contact_uniformity_ppm: u32,
    pub photon_lighttight_ppm: u32,
    pub seam_ground_continuity_ppm: u32,
    pub gasket_compression_um: u32,
    pub seam_slot_cutoff_ghz: u32,
    pub gasket_telemetry_digest: [u8; 32],
}

impl SnfgFaradayGasketNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNFGLEAF");
        buf[8..12].copy_from_slice(&self.gasket_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.seam_attenuation_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.contact_uniformity_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.photon_lighttight_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.seam_ground_continuity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.gasket_compression_um.to_le_bytes());
        buf[32..36].copy_from_slice(&self.seam_slot_cutoff_ghz.to_le_bytes());
        buf[36..68].copy_from_slice(&self.gasket_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 383 (`SNFG`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnfgDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_gaskets_count: u32,
    pub mean_seam_attenuation_db_x100: u32,
    pub mean_contact_uniformity_ppm: u32,
    pub mean_photon_lighttight_ppm: u32,
    pub mean_seam_ground_continuity_ppm: u32,
    pub mean_gasket_compression_um: u32,
    pub mean_seam_slot_cutoff_ghz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub gasket_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnfgDescriptor>() == SNFG_DESCRIPTOR_BYTES);

/// Validated Faraday gasket batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnfgValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_gaskets_count: u32,
    pub mean_seam_attenuation_db_x100: u32,
    pub mean_contact_uniformity_ppm: u32,
    pub mean_photon_lighttight_ppm: u32,
    pub mean_seam_ground_continuity_ppm: u32,
    pub mean_gasket_compression_um: u32,
    pub mean_seam_slot_cutoff_ghz: u32,
    pub gasket_merkle_root: [u8; 32],
}

/// Validates whether a Stage 383 Faraday gasket profile identifier is supported.
#[must_use]
pub const fn is_valid_snfg_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_GOLD_BECU_FINGERSTOCK_LID
            | PROFILE_INDIUM_WIRE_CRUSH_FLANGE_SEAL
            | PROFILE_LABYRINTH_ECCOSORB_TRAP_SEAM
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over gasket nodes.
#[must_use]
pub fn derive_merkle_root_snfg(nodes: &[SnfgFaradayGasketNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNFG-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SnfgFaradayGasketNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNFG");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over gasket means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snfg(
    profile_id: u16,
    epoch: u32,
    evaluated_gaskets_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    gasket_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNFG-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_gaskets_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(gasket_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snfg(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    gasket_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNFG-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(gasket_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNFG_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snfg_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNFG_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snfg_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnfgError> {
    if value > max_allowed {
        return Err(SnfgError::GasketOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnfgError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnfgDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNFG_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNFG_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_gaskets_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_seam_attenuation_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_contact_uniformity_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_photon_lighttight_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_seam_ground_continuity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_gasket_compression_um.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_seam_slot_cutoff_ghz.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.gasket_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnfgError> {
        if bytes.len() != SNFG_DESCRIPTOR_BYTES {
            return Err(SnfgError::InvalidLength {
                expected: SNFG_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_gaskets_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_seam_attenuation_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_contact_uniformity_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_photon_lighttight_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_seam_ground_continuity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_gasket_compression_um =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_seam_slot_cutoff_ghz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut gasket_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        gasket_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_gaskets_count,
            mean_seam_attenuation_db_x100,
            mean_contact_uniformity_ppm,
            mean_photon_lighttight_ppm,
            mean_seam_ground_continuity_ppm,
            mean_gasket_compression_um,
            mean_seam_slot_cutoff_ghz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            gasket_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 383 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnfgFaradayGasketNode]>,
    ) -> Result<Self, SnfgError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNFG_MAGIC {
            return Err(SnfgError::InvalidMagic(desc.magic));
        }
        if desc.version != SNFG_WIRE_VERSION {
            return Err(SnfgError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNFG_DEFAULT_FLAGS {
            return Err(SnfgError::InvalidFlags(desc.flags));
        }
        if !is_valid_snfg_profile(desc.profile_id) {
            return Err(SnfgError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_gaskets_count == 0 {
            return Err(SnfgError::EmptyGasketNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNFG_LATENCY_NS {
            return Err(SnfgError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNFG_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_gaskets_count as usize {
                return Err(SnfgError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snfg(nodes);
            if desc.gasket_merkle_root != expected_merkle {
                return Err(SnfgError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snfg(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_gaskets_count,
            [
                desc.mean_seam_attenuation_db_x100,
                desc.mean_contact_uniformity_ppm,
                desc.mean_photon_lighttight_ppm,
                desc.mean_seam_ground_continuity_ppm,
                desc.mean_gasket_compression_um,
                desc.mean_seam_slot_cutoff_ghz,
            ],
            desc.execution_latency_ns,
            &desc.gasket_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnfgError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snfg(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.gasket_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnfgError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snfg_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnfgError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 383 Faraday Gasket & Seam Integrity Guard.
#[derive(Debug, Clone)]
pub struct SnfgFaradayGasketEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnfgFaradayGasketEngine {
    /// Initializes a new Faraday gasket guard engine with genesis root `SNFG-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNFG-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, gasket bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnfgFaradayGasketNode],
    ) -> Result<SnfgValidatedBatch, SnfgError> {
        if !is_valid_snfg_profile(profile_id) {
            return Err(SnfgError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnfgError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnfgError::EmptyGasketNodeSet);
        }

        let mut sum_att: u64 = 0;
        let mut sum_unif: u64 = 0;
        let mut sum_phot: u64 = 0;
        let mut sum_gnd: u64 = 0;
        let mut sum_comp: u64 = 0;
        let mut sum_slot: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snfg_min_bound(
                index,
                "seam_attenuation_db_x100",
                node.seam_attenuation_db_x100,
                MIN_SNFG_SEAM_ATTENUATION_DB_X100,
                7_800,
            )?;
            check_snfg_min_bound(
                index,
                "contact_uniformity_ppm",
                node.contact_uniformity_ppm,
                MIN_SNFG_CONTACT_UNIFORMITY_PPM,
                1_000_000,
            )?;
            check_snfg_min_bound(
                index,
                "photon_lighttight_ppm",
                node.photon_lighttight_ppm,
                MIN_SNFG_PHOTON_LIGHTTIGHT_PPM,
                1_000_000,
            )?;
            check_snfg_min_bound(
                index,
                "seam_ground_continuity_ppm",
                node.seam_ground_continuity_ppm,
                MIN_SNFG_SEAM_GROUND_CONTINUITY_PPM,
                1_000_000,
            )?;
            if !(40..=950).contains(&node.gasket_compression_um) {
                return Err(SnfgError::GasketOutOfBounds {
                    index,
                    field: "gasket_compression_um",
                    value: node.gasket_compression_um,
                });
            }
            if !(12..=320).contains(&node.seam_slot_cutoff_ghz) {
                return Err(SnfgError::GasketOutOfBounds {
                    index,
                    field: "seam_slot_cutoff_ghz",
                    value: node.seam_slot_cutoff_ghz,
                });
            }

            sum_att += u64::from(node.seam_attenuation_db_x100);
            sum_unif += u64::from(node.contact_uniformity_ppm);
            sum_phot += u64::from(node.photon_lighttight_ppm);
            sum_gnd += u64::from(node.seam_ground_continuity_ppm);
            sum_comp += u64::from(node.gasket_compression_um);
            sum_slot += u64::from(node.seam_slot_cutoff_ghz);
        }

        let count = nodes.len() as u64;
        Ok(SnfgValidatedBatch {
            profile_id,
            epoch,
            evaluated_gaskets_count: nodes.len() as u32,
            mean_seam_attenuation_db_x100: (sum_att / count) as u32,
            mean_contact_uniformity_ppm: (sum_unif / count) as u32,
            mean_photon_lighttight_ppm: (sum_phot / count) as u32,
            mean_seam_ground_continuity_ppm: (sum_gnd / count) as u32,
            mean_gasket_compression_um: (sum_comp / count) as u32,
            mean_seam_slot_cutoff_ghz: (sum_slot / count) as u32,
            gasket_merkle_root: derive_merkle_root_snfg(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnfgDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnfgValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnfgDescriptor, SnfgError> {
        if execution_latency_ns > MAX_SNFG_LATENCY_NS {
            return Err(SnfgError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNFG_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snfg(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_gaskets_count,
            [
                batch.mean_seam_attenuation_db_x100,
                batch.mean_contact_uniformity_ppm,
                batch.mean_photon_lighttight_ppm,
                batch.mean_seam_ground_continuity_ppm,
                batch.mean_gasket_compression_um,
                batch.mean_seam_slot_cutoff_ghz,
            ],
            execution_latency_ns,
            &batch.gasket_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snfg(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.gasket_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnfgDescriptor {
            magic: SNFG_MAGIC,
            version: SNFG_WIRE_VERSION,
            flags: SNFG_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_gaskets_count: batch.evaluated_gaskets_count,
            mean_seam_attenuation_db_x100: batch.mean_seam_attenuation_db_x100,
            mean_contact_uniformity_ppm: batch.mean_contact_uniformity_ppm,
            mean_photon_lighttight_ppm: batch.mean_photon_lighttight_ppm,
            mean_seam_ground_continuity_ppm: batch.mean_seam_ground_continuity_ppm,
            mean_gasket_compression_um: batch.mean_gasket_compression_um,
            mean_seam_slot_cutoff_ghz: batch.mean_seam_slot_cutoff_ghz,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            gasket_merkle_root: batch.gasket_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snfg_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnfgDescriptor,
        nodes: &[SnfgFaradayGasketNode],
    ) -> Result<[u8; SNFG_DESCRIPTOR_BYTES], SnfgError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnfgError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnfgDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnfgFaradayGasketNode],
        execution_latency_ns: u64,
    ) -> Result<(SnfgDescriptor, [u8; SNFG_DESCRIPTOR_BYTES]), SnfgError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a cryogenic Faraday gasket node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snfg_node(index: u32, epoch: u32) -> SnfgFaradayGasketNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNFGNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnfgFaradayGasketNode {
        gasket_node_id: index + 1,
        seam_attenuation_db_x100: 4_810 + (index * 53 + epoch * 17) % 1_620,
        contact_uniformity_ppm: 998_390 + (index * 19 + epoch * 7) % 1_410,
        photon_lighttight_ppm: 997_670 + (index * 21 + epoch * 9) % 2_030,
        seam_ground_continuity_ppm: 996_940 + (index * 23 + epoch * 11) % 2_760,
        gasket_compression_um: 165 + (index * 29 + epoch * 11) % 420,
        seam_slot_cutoff_ghz: 58 + (index * 17 + epoch * 7) % 140,
        gasket_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnfgFaradayGasketEngine {
        SnfgFaradayGasketEngine::new(
            blake3_hash(b"SNFG-UNIT-MAC-KEY"),
            blake3_hash(b"SNFG-UNIT-TX-HGEI"),
            blake3_hash(b"SNFG-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snfg_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnfgDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_GOLD_BECU_FINGERSTOCK_LID,
            PROFILE_INDIUM_WIRE_CRUSH_FLANGE_SEAL,
            PROFILE_LABYRINTH_ECCOSORB_TRAP_SEAM,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnfgFaradayGasketNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snfg_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNFG_LATENCY_NS
            } else {
                180_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 383 SNFG latch must succeed");
            assert_eq!(desc.magic, SNFG_MAGIC);
            assert_eq!(desc.version, SNFG_WIRE_VERSION);
            assert_eq!(desc.flags, SNFG_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnfgDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snfg_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snfg_node(0, 1)]),
            Err(SnfgError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GOLD_BECU_FINGERSTOCK_LID, 1, &[]),
            Err(SnfgError::EmptyGasketNodeSet)
        ));

        let mut low_att = vec![make_test_snfg_node(0, 1), make_test_snfg_node(1, 1)];
        low_att[1].seam_attenuation_db_x100 = MIN_SNFG_SEAM_ATTENUATION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_INDIUM_WIRE_CRUSH_FLANGE_SEAL, 1, &low_att, 140_000),
            Err(SnfgError::ThresholdBelowMinimum {
                index: 1,
                field: "seam_attenuation_db_x100",
                ..
            })
        ));

        let mut low_unif = vec![make_test_snfg_node(0, 1)];
        low_unif[0].contact_uniformity_ppm = MIN_SNFG_CONTACT_UNIFORMITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_LABYRINTH_ECCOSORB_TRAP_SEAM, 1, &low_unif, 140_000),
            Err(SnfgError::ThresholdBelowMinimum {
                field: "contact_uniformity_ppm",
                ..
            })
        ));

        let mut high_slot = vec![make_test_snfg_node(0, 1)];
        high_slot[0].seam_slot_cutoff_ghz = 321;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_LABYRINTH_ECCOSORB_TRAP_SEAM, 1, &high_slot, 140_000),
            Err(SnfgError::GasketOutOfBounds {
                field: "seam_slot_cutoff_ghz",
                ..
            })
        ));

        let good = vec![make_test_snfg_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_GOLD_BECU_FINGERSTOCK_LID,
                1,
                &good,
                MAX_SNFG_LATENCY_NS + 1
            ),
            Err(SnfgError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnfgDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnfgError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snfg_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snfg_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snfg(&single),
            derive_merkle_root_snfg(&single)
        );
        let five: Vec<SnfgFaradayGasketNode> =
            (0..5).map(|idx| make_test_snfg_node(idx, 3)).collect();
        let eight: Vec<SnfgFaradayGasketNode> =
            (0..8).map(|idx| make_test_snfg_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snfg(&five);
        let r8 = derive_merkle_root_snfg(&eight);
        assert_ne!(r5, derive_merkle_root_snfg(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snfg(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snfg(&[]),
            blake3_hash(b"SNFG-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snfg_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snfg_node(0, 1);
        n.seam_attenuation_db_x100 = 7_801;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GOLD_BECU_FINGERSTOCK_LID, 1, &[n]),
            Err(SnfgError::GasketOutOfBounds {
                field: "seam_attenuation_db_x100",
                ..
            })
        ));

        let mut n = make_test_snfg_node(0, 1);
        n.contact_uniformity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GOLD_BECU_FINGERSTOCK_LID, 1, &[n]),
            Err(SnfgError::GasketOutOfBounds {
                field: "contact_uniformity_ppm",
                ..
            })
        ));

        let mut n = make_test_snfg_node(0, 1);
        n.photon_lighttight_ppm = MIN_SNFG_PHOTON_LIGHTTIGHT_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_GOLD_BECU_FINGERSTOCK_LID,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnfgError::ThresholdBelowMinimum {
                field: "photon_lighttight_ppm",
                ..
            })
        ));
        n.photon_lighttight_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GOLD_BECU_FINGERSTOCK_LID, 1, &[n]),
            Err(SnfgError::GasketOutOfBounds {
                field: "photon_lighttight_ppm",
                ..
            })
        ));

        let mut n = make_test_snfg_node(0, 1);
        n.seam_ground_continuity_ppm = MIN_SNFG_SEAM_GROUND_CONTINUITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_GOLD_BECU_FINGERSTOCK_LID,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnfgError::ThresholdBelowMinimum {
                field: "seam_ground_continuity_ppm",
                ..
            })
        ));
        n.seam_ground_continuity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GOLD_BECU_FINGERSTOCK_LID, 1, &[n]),
            Err(SnfgError::GasketOutOfBounds {
                field: "seam_ground_continuity_ppm",
                ..
            })
        ));

        let mut n = make_test_snfg_node(0, 1);
        n.gasket_compression_um = 39;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_GOLD_BECU_FINGERSTOCK_LID,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnfgError::GasketOutOfBounds {
                field: "gasket_compression_um",
                ..
            })
        ));
        n.gasket_compression_um = 951;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GOLD_BECU_FINGERSTOCK_LID, 1, &[n]),
            Err(SnfgError::GasketOutOfBounds {
                field: "gasket_compression_um",
                ..
            })
        ));

        let mut n = make_test_snfg_node(0, 1);
        n.seam_slot_cutoff_ghz = 11;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GOLD_BECU_FINGERSTOCK_LID, 1, &[n]),
            Err(SnfgError::GasketOutOfBounds {
                field: "seam_slot_cutoff_ghz",
                ..
            })
        ));

        let nodes = vec![make_test_snfg_node(0, 1), make_test_snfg_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_INDIUM_WIRE_CRUSH_FLANGE_SEAL, 1, &nodes, 200_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNFG");
        assert_eq!(wire[4], SNFG_WIRE_VERSION);
        assert_eq!(wire[5], SNFG_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_INDIUM_WIRE_CRUSH_FLANGE_SEAL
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
        assert_eq!(&wire[112..144], &desc.gasket_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnfgDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn snfg_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnfgFaradayGasketNode {
            gasket_node_id: 1,
            seam_attenuation_db_x100: MIN_SNFG_SEAM_ATTENUATION_DB_X100,
            contact_uniformity_ppm: MIN_SNFG_CONTACT_UNIFORMITY_PPM,
            photon_lighttight_ppm: MIN_SNFG_PHOTON_LIGHTTIGHT_PPM,
            seam_ground_continuity_ppm: MIN_SNFG_SEAM_GROUND_CONTINUITY_PPM,
            gasket_compression_um: 40,
            seam_slot_cutoff_ghz: 12,
            gasket_telemetry_digest: blake3_hash(b"MIN-GASKET"),
        };
        let max_node = SnfgFaradayGasketNode {
            gasket_node_id: 2,
            seam_attenuation_db_x100: 7_800,
            contact_uniformity_ppm: 1_000_000,
            photon_lighttight_ppm: 1_000_000,
            seam_ground_continuity_ppm: 1_000_000,
            gasket_compression_um: 950,
            seam_slot_cutoff_ghz: 320,
            gasket_telemetry_digest: blake3_hash(b"MAX-GASKET"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_LABYRINTH_ECCOSORB_TRAP_SEAM,
                1,
                &[min_node, max_node],
                MAX_SNFG_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_seam_attenuation_db_x100, 5_875);
        assert_eq!(desc.mean_contact_uniformity_ppm, 998_000);
        assert_eq!(desc.mean_photon_lighttight_ppm, 997_500);
        assert_eq!(desc.mean_seam_ground_continuity_ppm, 997_000);
        assert_eq!(desc.mean_gasket_compression_um, 495);
        assert_eq!(desc.mean_seam_slot_cutoff_ghz, 166);
        assert_eq!(desc.execution_latency_ns, MAX_SNFG_LATENCY_NS);
    }
}
