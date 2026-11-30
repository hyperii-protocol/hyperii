#![forbid(unsafe_code)]

//! Stage 390 (`HAOQ`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Stratospheric Lightning-Sprite,
//! Blue-Jet & Mesospheric Transient-Luminous-Event (TLE) Optical Surge Blanking
//! Mesh Fabric (`ADR-621`, `CONF-372`, Chapter 374).
//!
//! Enforces TLE surge suppression, APD desaturation recovery, storm-bypass optical
//! link margins, spectral notch isolation, sprite optical flux and clamp holdoff
//! bounds, and `< 10.00 ms` SLO gates over canonical 240-byte wire frames authenticated
//! with keyed BLAKE3 MACs under `HYPERII-V3-HAOQ-TLE-SPRITE-BLANKING-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 390 (`HAOQ`).
pub const HAOQ_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x51];
/// Wire protocol version for Stage 390 descriptors.
pub const HAOQ_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaoqDescriptor`].
pub const HAOQ_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 390 descriptors.
pub const HAOQ_FLAG_SPRITE_NOTCH_FILTERED: u8 = 0x01;
pub const HAOQ_FLAG_APD_CLAMP_PROTECTED: u8 = 0x02;
pub const HAOQ_FLAG_TLE_PREDICTION_GATED: u8 = 0x04;
pub const HAOQ_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAOQ_DEFAULT_FLAGS: u8 = HAOQ_FLAG_SPRITE_NOTCH_FILTERED
    | HAOQ_FLAG_APD_CLAMP_PROTECTED
    | HAOQ_FLAG_TLE_PREDICTION_GATED
    | HAOQ_FLAG_PQ_AUTHENTICATED;

/// Supported stratospheric lightning-sprite & mesospheric TLE blanking profiles.
pub const PROFILE_MESO_SPRITE_RF_VETO_GATE: u16 = 0x0201;
pub const PROFILE_BLUE_JET_NITROGEN_NOTCH: u16 = 0x0202;
pub const PROFILE_APD_SURGE_HYSTERESIS_CLAMP: u16 = 0x0203;

/// Maximum permitted TLE sprite blanking fabric execution latency (10.00 ms).
pub const MAX_HAOQ_LATENCY_NS: u64 = 10_000_000;
/// Minimum required TLE optical surge suppression (0.995000 = 995,000 ppm).
pub const MIN_HAOQ_TLE_SURGE_SUPPRESSION_PPM: u32 = 995_000;
/// Minimum required APD desaturation recovery fidelity (0.996000 = 996,000 ppm).
pub const MIN_HAOQ_APD_DESATURATION_RECOVERY_PPM: u32 = 996_000;
/// Minimum required storm-bypass optical link margin (32.00 dB = 3,200 x100).
pub const MIN_HAOQ_STORM_BYPASS_LINK_MARGIN_DB_X100: u32 = 3_200;
/// Minimum required nitrogen-emission spectral notch isolation (0.994000 = 994,000 ppm).
pub const MIN_HAOQ_SPECTRAL_NOTCH_ISOLATION_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 390 keyed MACs.
pub const HAOQ_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAOQ-TLE-SPRITE-BLANKING-V1";

/// Error variants surfaced by Stage 390 TLE sprite optical blanking engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaoqError {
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
    EmptyTleNodeSet,
    TleOutOfBounds {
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

impl fmt::Display for HaoqError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAOQ descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAOQ magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAOQ wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAOQ flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HAOQ profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HAOQ non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyTleNodeSet => {
                write!(f, "HAOQ TLE sprite blanking node slice must not be empty")
            }
            Self::TleOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HAOQ TLE node {index} field `{field}` out of bounds: {value}"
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
                    "HAOQ TLE node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAOQ latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAOQ TLE sprite Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAOQ telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAOQ latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAOQ keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HaoqError {}

/// Single stratospheric lightning-sprite & mesospheric TLE optical blanking sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaoqTleSpriteNode {
    pub terminal_node_id: u32,
    pub tle_surge_suppression_ppm: u32,
    pub apd_desaturation_recovery_ppm: u32,
    pub storm_bypass_link_margin_db_x100: u32,
    pub spectral_notch_isolation_ppm: u32,
    pub sprite_optical_flux_kw_sr_m2: u32,
    pub tle_clamp_holdoff_us: u32,
    pub tle_telemetry_digest: [u8; 32],
}

impl HaoqTleSpriteNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAOQLEAF");
        buf[8..12].copy_from_slice(&self.terminal_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.tle_surge_suppression_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.apd_desaturation_recovery_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.storm_bypass_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.spectral_notch_isolation_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.sprite_optical_flux_kw_sr_m2.to_le_bytes());
        buf[32..36].copy_from_slice(&self.tle_clamp_holdoff_us.to_le_bytes());
        buf[36..68].copy_from_slice(&self.tle_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 390 (`HAOQ`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaoqDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_tle_surge_suppression_ppm: u32,
    pub mean_apd_desaturation_recovery_ppm: u32,
    pub mean_storm_bypass_link_margin_db_x100: u32,
    pub mean_spectral_notch_isolation_ppm: u32,
    pub mean_sprite_optical_flux_kw_sr_m2: u32,
    pub mean_tle_clamp_holdoff_us: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub tle_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaoqDescriptor>() == HAOQ_DESCRIPTOR_BYTES);

/// Validated TLE sprite blanking batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaoqValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_tle_surge_suppression_ppm: u32,
    pub mean_apd_desaturation_recovery_ppm: u32,
    pub mean_storm_bypass_link_margin_db_x100: u32,
    pub mean_spectral_notch_isolation_ppm: u32,
    pub mean_sprite_optical_flux_kw_sr_m2: u32,
    pub mean_tle_clamp_holdoff_us: u32,
    pub tle_merkle_root: [u8; 32],
}

/// Validates whether a Stage 390 TLE sprite blanking profile identifier is supported.
#[must_use]
pub const fn is_valid_haoq_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_MESO_SPRITE_RF_VETO_GATE
            | PROFILE_BLUE_JET_NITROGEN_NOTCH
            | PROFILE_APD_SURGE_HYSTERESIS_CLAMP
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over TLE sprite nodes.
#[must_use]
pub fn derive_merkle_root_haoq(nodes: &[HaoqTleSpriteNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAOQ-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(HaoqTleSpriteNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAOQ");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over TLE sprite means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haoq(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    tle_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAOQ-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(tle_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haoq(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    tle_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAOQ-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(tle_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAOQ_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haoq_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAOQ_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haoq_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaoqError> {
    if value > max_allowed {
        return Err(HaoqError::TleOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaoqError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HaoqDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAOQ_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAOQ_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_tle_surge_suppression_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_apd_desaturation_recovery_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_storm_bypass_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_spectral_notch_isolation_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_sprite_optical_flux_kw_sr_m2.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_tle_clamp_holdoff_us.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.tle_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HaoqError> {
        if bytes.len() != HAOQ_DESCRIPTOR_BYTES {
            return Err(HaoqError::InvalidLength {
                expected: HAOQ_DESCRIPTOR_BYTES,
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
        let mean_tle_surge_suppression_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_apd_desaturation_recovery_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_storm_bypass_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_spectral_notch_isolation_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_sprite_optical_flux_kw_sr_m2 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_tle_clamp_holdoff_us =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut tle_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        tle_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_tle_surge_suppression_ppm,
            mean_apd_desaturation_recovery_ppm,
            mean_storm_bypass_link_margin_db_x100,
            mean_spectral_notch_isolation_ppm,
            mean_sprite_optical_flux_kw_sr_m2,
            mean_tle_clamp_holdoff_us,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            tle_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 390 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaoqTleSpriteNode]>,
    ) -> Result<Self, HaoqError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAOQ_MAGIC {
            return Err(HaoqError::InvalidMagic(desc.magic));
        }
        if desc.version != HAOQ_WIRE_VERSION {
            return Err(HaoqError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAOQ_DEFAULT_FLAGS {
            return Err(HaoqError::InvalidFlags(desc.flags));
        }
        if !is_valid_haoq_profile(desc.profile_id) {
            return Err(HaoqError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HaoqError::EmptyTleNodeSet);
        }
        if desc.execution_latency_ns > MAX_HAOQ_LATENCY_NS {
            return Err(HaoqError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAOQ_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HaoqError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_haoq(nodes);
            if desc.tle_merkle_root != expected_merkle {
                return Err(HaoqError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haoq(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_tle_surge_suppression_ppm,
                desc.mean_apd_desaturation_recovery_ppm,
                desc.mean_storm_bypass_link_margin_db_x100,
                desc.mean_spectral_notch_isolation_ppm,
                desc.mean_sprite_optical_flux_kw_sr_m2,
                desc.mean_tle_clamp_holdoff_us,
            ],
            desc.execution_latency_ns,
            &desc.tle_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaoqError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haoq(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.tle_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaoqError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haoq_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaoqError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 390 TLE Lightning-Sprite Optical Blanking Fabric.
#[derive(Debug, Clone)]
pub struct HaoqTleSpriteEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaoqTleSpriteEngine {
    /// Initializes a new TLE sprite blanking engine with genesis root `HAOQ-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAOQ-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, TLE bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaoqTleSpriteNode],
    ) -> Result<HaoqValidatedBatch, HaoqError> {
        if !is_valid_haoq_profile(profile_id) {
            return Err(HaoqError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaoqError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaoqError::EmptyTleNodeSet);
        }

        let mut sum_sup: u64 = 0;
        let mut sum_apd: u64 = 0;
        let mut sum_mrg: u64 = 0;
        let mut sum_not: u64 = 0;
        let mut sum_flx: u64 = 0;
        let mut sum_hld: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haoq_min_bound(
                index,
                "tle_surge_suppression_ppm",
                node.tle_surge_suppression_ppm,
                MIN_HAOQ_TLE_SURGE_SUPPRESSION_PPM,
                1_000_000,
            )?;
            check_haoq_min_bound(
                index,
                "apd_desaturation_recovery_ppm",
                node.apd_desaturation_recovery_ppm,
                MIN_HAOQ_APD_DESATURATION_RECOVERY_PPM,
                1_000_000,
            )?;
            check_haoq_min_bound(
                index,
                "storm_bypass_link_margin_db_x100",
                node.storm_bypass_link_margin_db_x100,
                MIN_HAOQ_STORM_BYPASS_LINK_MARGIN_DB_X100,
                7_700,
            )?;
            check_haoq_min_bound(
                index,
                "spectral_notch_isolation_ppm",
                node.spectral_notch_isolation_ppm,
                MIN_HAOQ_SPECTRAL_NOTCH_ISOLATION_PPM,
                1_000_000,
            )?;
            if !(5..=650).contains(&node.sprite_optical_flux_kw_sr_m2) {
                return Err(HaoqError::TleOutOfBounds {
                    index,
                    field: "sprite_optical_flux_kw_sr_m2",
                    value: node.sprite_optical_flux_kw_sr_m2,
                });
            }
            if !(12..=1_400).contains(&node.tle_clamp_holdoff_us) {
                return Err(HaoqError::TleOutOfBounds {
                    index,
                    field: "tle_clamp_holdoff_us",
                    value: node.tle_clamp_holdoff_us,
                });
            }

            sum_sup += u64::from(node.tle_surge_suppression_ppm);
            sum_apd += u64::from(node.apd_desaturation_recovery_ppm);
            sum_mrg += u64::from(node.storm_bypass_link_margin_db_x100);
            sum_not += u64::from(node.spectral_notch_isolation_ppm);
            sum_flx += u64::from(node.sprite_optical_flux_kw_sr_m2);
            sum_hld += u64::from(node.tle_clamp_holdoff_us);
        }

        let count = nodes.len() as u64;
        Ok(HaoqValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_tle_surge_suppression_ppm: (sum_sup / count) as u32,
            mean_apd_desaturation_recovery_ppm: (sum_apd / count) as u32,
            mean_storm_bypass_link_margin_db_x100: (sum_mrg / count) as u32,
            mean_spectral_notch_isolation_ppm: (sum_not / count) as u32,
            mean_sprite_optical_flux_kw_sr_m2: (sum_flx / count) as u32,
            mean_tle_clamp_holdoff_us: (sum_hld / count) as u32,
            tle_merkle_root: derive_merkle_root_haoq(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HaoqDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaoqValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaoqDescriptor, HaoqError> {
        if execution_latency_ns > MAX_HAOQ_LATENCY_NS {
            return Err(HaoqError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOQ_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haoq(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_tle_surge_suppression_ppm,
                batch.mean_apd_desaturation_recovery_ppm,
                batch.mean_storm_bypass_link_margin_db_x100,
                batch.mean_spectral_notch_isolation_ppm,
                batch.mean_sprite_optical_flux_kw_sr_m2,
                batch.mean_tle_clamp_holdoff_us,
            ],
            execution_latency_ns,
            &batch.tle_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haoq(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.tle_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaoqDescriptor {
            magic: HAOQ_MAGIC,
            version: HAOQ_WIRE_VERSION,
            flags: HAOQ_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_tle_surge_suppression_ppm: batch.mean_tle_surge_suppression_ppm,
            mean_apd_desaturation_recovery_ppm: batch.mean_apd_desaturation_recovery_ppm,
            mean_storm_bypass_link_margin_db_x100: batch.mean_storm_bypass_link_margin_db_x100,
            mean_spectral_notch_isolation_ppm: batch.mean_spectral_notch_isolation_ppm,
            mean_sprite_optical_flux_kw_sr_m2: batch.mean_sprite_optical_flux_kw_sr_m2,
            mean_tle_clamp_holdoff_us: batch.mean_tle_clamp_holdoff_us,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            tle_merkle_root: batch.tle_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haoq_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HaoqDescriptor,
        nodes: &[HaoqTleSpriteNode],
    ) -> Result<[u8; HAOQ_DESCRIPTOR_BYTES], HaoqError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HaoqError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HaoqDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HaoqTleSpriteNode],
        execution_latency_ns: u64,
    ) -> Result<(HaoqDescriptor, [u8; HAOQ_DESCRIPTOR_BYTES]), HaoqError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a TLE sprite blanking optical node for tests and CLI sweeps.
#[must_use]
pub fn make_test_haoq_node(index: u32, epoch: u32) -> HaoqTleSpriteNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HAOQNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HaoqTleSpriteNode {
        terminal_node_id: index + 1,
        tle_surge_suppression_ppm: 997_590 + (index * 19 + epoch * 7) % 2_210,
        apd_desaturation_recovery_ppm: 998_290 + (index * 17 + epoch * 5) % 1_510,
        storm_bypass_link_margin_db_x100: 4_180 + (index * 49 + epoch * 23) % 1_820,
        spectral_notch_isolation_ppm: 996_790 + (index * 23 + epoch * 11) % 2_910,
        sprite_optical_flux_kw_sr_m2: 22 + (index * 29 + epoch * 13) % 310,
        tle_clamp_holdoff_us: 35 + (index * 41 + epoch * 19) % 520,
        tle_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaoqTleSpriteEngine {
        HaoqTleSpriteEngine::new(
            blake3_hash(b"HAOQ-UNIT-MAC-KEY"),
            blake3_hash(b"HAOQ-UNIT-TX-HGEI"),
            blake3_hash(b"HAOQ-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haoq_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HaoqDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_MESO_SPRITE_RF_VETO_GATE,
            PROFILE_BLUE_JET_NITROGEN_NOTCH,
            PROFILE_APD_SURGE_HYSTERESIS_CLAMP,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaoqTleSpriteNode> = (0..(3 + step as u32))
                .map(|idx| make_test_haoq_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HAOQ_LATENCY_NS
            } else {
                200_000 + (step as u64) * 30_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 390 HAOQ latch must succeed");
            assert_eq!(desc.magic, HAOQ_MAGIC);
            assert_eq!(desc.version, HAOQ_WIRE_VERSION);
            assert_eq!(desc.flags, HAOQ_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HaoqDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn haoq_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xBBBB, 1, &[make_test_haoq_node(0, 1)]),
            Err(HaoqError::UnknownProfile(0xBBBB))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_MESO_SPRITE_RF_VETO_GATE, 1, &[]),
            Err(HaoqError::EmptyTleNodeSet)
        ));

        let mut low_sup = vec![make_test_haoq_node(0, 1), make_test_haoq_node(1, 1)];
        low_sup[1].tle_surge_suppression_ppm = MIN_HAOQ_TLE_SURGE_SUPPRESSION_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_BLUE_JET_NITROGEN_NOTCH, 1, &low_sup, 160_000),
            Err(HaoqError::ThresholdBelowMinimum {
                index: 1,
                field: "tle_surge_suppression_ppm",
                ..
            })
        ));

        let mut low_apd = vec![make_test_haoq_node(0, 1)];
        low_apd[0].apd_desaturation_recovery_ppm = MIN_HAOQ_APD_DESATURATION_RECOVERY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_APD_SURGE_HYSTERESIS_CLAMP, 1, &low_apd, 160_000),
            Err(HaoqError::ThresholdBelowMinimum {
                field: "apd_desaturation_recovery_ppm",
                ..
            })
        ));

        let mut high_hld = vec![make_test_haoq_node(0, 1)];
        high_hld[0].tle_clamp_holdoff_us = 1_401;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_APD_SURGE_HYSTERESIS_CLAMP, 1, &high_hld, 160_000),
            Err(HaoqError::TleOutOfBounds {
                field: "tle_clamp_holdoff_us",
                ..
            })
        ));

        let good = vec![make_test_haoq_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_MESO_SPRITE_RF_VETO_GATE,
                1,
                &good,
                MAX_HAOQ_LATENCY_NS + 1
            ),
            Err(HaoqError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HaoqDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HaoqError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn haoq_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_haoq_node(0, 3)];
        assert_eq!(
            derive_merkle_root_haoq(&single),
            derive_merkle_root_haoq(&single)
        );
        let five: Vec<HaoqTleSpriteNode> = (0..5).map(|idx| make_test_haoq_node(idx, 3)).collect();
        let eight: Vec<HaoqTleSpriteNode> = (0..8).map(|idx| make_test_haoq_node(idx, 3)).collect();
        let r5 = derive_merkle_root_haoq(&five);
        let r8 = derive_merkle_root_haoq(&eight);
        assert_ne!(r5, derive_merkle_root_haoq(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_haoq(&reversed), r5);
        assert_eq!(
            derive_merkle_root_haoq(&[]),
            blake3_hash(b"HAOQ-EMPTY-MERKLE")
        );
    }

    #[test]
    fn haoq_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_haoq_node(0, 1);
        n.tle_surge_suppression_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_MESO_SPRITE_RF_VETO_GATE, 1, &[n]),
            Err(HaoqError::TleOutOfBounds {
                field: "tle_surge_suppression_ppm",
                ..
            })
        ));

        let mut n = make_test_haoq_node(0, 1);
        n.apd_desaturation_recovery_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_MESO_SPRITE_RF_VETO_GATE, 1, &[n]),
            Err(HaoqError::TleOutOfBounds {
                field: "apd_desaturation_recovery_ppm",
                ..
            })
        ));

        let mut n = make_test_haoq_node(0, 1);
        n.storm_bypass_link_margin_db_x100 = MIN_HAOQ_STORM_BYPASS_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_MESO_SPRITE_RF_VETO_GATE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaoqError::ThresholdBelowMinimum {
                field: "storm_bypass_link_margin_db_x100",
                ..
            })
        ));
        n.storm_bypass_link_margin_db_x100 = 7_701;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_MESO_SPRITE_RF_VETO_GATE, 1, &[n]),
            Err(HaoqError::TleOutOfBounds {
                field: "storm_bypass_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_haoq_node(0, 1);
        n.spectral_notch_isolation_ppm = MIN_HAOQ_SPECTRAL_NOTCH_ISOLATION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_MESO_SPRITE_RF_VETO_GATE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaoqError::ThresholdBelowMinimum {
                field: "spectral_notch_isolation_ppm",
                ..
            })
        ));
        n.spectral_notch_isolation_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_MESO_SPRITE_RF_VETO_GATE, 1, &[n]),
            Err(HaoqError::TleOutOfBounds {
                field: "spectral_notch_isolation_ppm",
                ..
            })
        ));

        let mut n = make_test_haoq_node(0, 1);
        n.sprite_optical_flux_kw_sr_m2 = 4;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_MESO_SPRITE_RF_VETO_GATE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaoqError::TleOutOfBounds {
                field: "sprite_optical_flux_kw_sr_m2",
                ..
            })
        ));
        n.sprite_optical_flux_kw_sr_m2 = 651;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_MESO_SPRITE_RF_VETO_GATE, 1, &[n]),
            Err(HaoqError::TleOutOfBounds {
                field: "sprite_optical_flux_kw_sr_m2",
                ..
            })
        ));

        let mut n = make_test_haoq_node(0, 1);
        n.tle_clamp_holdoff_us = 11;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_MESO_SPRITE_RF_VETO_GATE, 1, &[n]),
            Err(HaoqError::TleOutOfBounds {
                field: "tle_clamp_holdoff_us",
                ..
            })
        ));

        let nodes = vec![make_test_haoq_node(0, 1), make_test_haoq_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_BLUE_JET_NITROGEN_NOTCH, 1, &nodes, 230_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HAOQ");
        assert_eq!(wire[4], HAOQ_WIRE_VERSION);
        assert_eq!(wire[5], HAOQ_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_BLUE_JET_NITROGEN_NOTCH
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
            230_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.tle_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HaoqDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn haoq_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HaoqTleSpriteNode {
            terminal_node_id: 1,
            tle_surge_suppression_ppm: MIN_HAOQ_TLE_SURGE_SUPPRESSION_PPM,
            apd_desaturation_recovery_ppm: MIN_HAOQ_APD_DESATURATION_RECOVERY_PPM,
            storm_bypass_link_margin_db_x100: MIN_HAOQ_STORM_BYPASS_LINK_MARGIN_DB_X100,
            spectral_notch_isolation_ppm: MIN_HAOQ_SPECTRAL_NOTCH_ISOLATION_PPM,
            sprite_optical_flux_kw_sr_m2: 5,
            tle_clamp_holdoff_us: 12,
            tle_telemetry_digest: blake3_hash(b"MIN-TLE"),
        };
        let max_node = HaoqTleSpriteNode {
            terminal_node_id: 2,
            tle_surge_suppression_ppm: 1_000_000,
            apd_desaturation_recovery_ppm: 1_000_000,
            storm_bypass_link_margin_db_x100: 7_700,
            spectral_notch_isolation_ppm: 1_000_000,
            sprite_optical_flux_kw_sr_m2: 650,
            tle_clamp_holdoff_us: 1_400,
            tle_telemetry_digest: blake3_hash(b"MAX-TLE"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_APD_SURGE_HYSTERESIS_CLAMP,
                1,
                &[min_node, max_node],
                MAX_HAOQ_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_tle_surge_suppression_ppm, 997_500);
        assert_eq!(desc.mean_apd_desaturation_recovery_ppm, 998_000);
        assert_eq!(desc.mean_storm_bypass_link_margin_db_x100, 5_450);
        assert_eq!(desc.mean_spectral_notch_isolation_ppm, 997_000);
        assert_eq!(desc.mean_sprite_optical_flux_kw_sr_m2, 327);
        assert_eq!(desc.mean_tle_clamp_holdoff_us, 706);
    }
}
