#![forbid(unsafe_code)]

//! Stage 333 (`SNFT` — ADR-564 / CONF-315 / Chapter 317):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Cryopump Vacuum Adsorption & Flux-Trapping Cryo-Shielding Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across cryogenic magnetic shields, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`SNFT`), keyed BLAKE3 authentication bound
//! to `HYPERII-V3-SNFT-CRYO-FLUX-TRAPPING-SHIELD-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 333 (`SNFT`).
pub const SNFT_MAGIC: [u8; 4] = [0x53, 0x4E, 0x46, 0x54];
/// Wire protocol version for Stage 333 descriptors.
pub const SNFT_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnftDescriptor`].
pub const SNFT_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 333 descriptors.
pub const SNFT_FLAG_CRYO_VACUUM_SEALED: u8 = 0x01;
pub const SNFT_FLAG_MEISSNER_SHIELD_LOCKED: u8 = 0x02;
pub const SNFT_FLAG_VORTEX_PINNING_ACTIVE: u8 = 0x04;
pub const SNFT_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNFT_DEFAULT_FLAGS: u8 = SNFT_FLAG_CRYO_VACUUM_SEALED
    | SNFT_FLAG_MEISSNER_SHIELD_LOCKED
    | SNFT_FLAG_VORTEX_PINNING_ACTIVE
    | SNFT_FLAG_PQ_AUTHENTICATED;

/// Supported cryopump vacuum adsorption & flux-trapping cryo-shielding profiles.
pub const PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK: u16 = 0x0101;
pub const PROFILE_MUMETAL_MEISSNER_FLUX_SHIELD: u16 = 0x0102;
pub const PROFILE_ABRIKOSOV_MOAT_VORTEX_PINNING: u16 = 0x0103;

/// Maximum permitted cryo flux-trapping shield latency (10.00 ms).
pub const MAX_SNFT_LATENCY_NS: u64 = 10_000_000;
/// Minimum required cryogenic magnetic shield attenuation (42.00 dB = 4,200 x100).
pub const MIN_SNFT_MAGNETIC_SHIELD_ATTENUATION_DB_X100: u32 = 4_200;
/// Minimum required superconducting flux-pinning stability (0.995000 = 995,000 ppm).
pub const MIN_SNFT_FLUX_PINNING_STABILITY_PPM: u32 = 995_000;
/// Minimum required cryopump sorption adsorption efficiency (0.996000 = 996,000 ppm).
pub const MIN_SNFT_CRYOPUMP_ADSORPTION_EFFICIENCY_PPM: u32 = 996_000;
/// Minimum required vortex-moat exclusion margin (0.994000 = 994,000 ppm).
pub const MIN_SNFT_VORTEX_EXCLUSION_MARGIN_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 333 keyed MACs.
pub const SNFT_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNFT-CRYO-FLUX-TRAPPING-SHIELD-V1";

/// Error variants surfaced by Stage 333 cryo flux-trapping shield synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnftError {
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
    EmptyFluxShieldSet,
    ShieldOutOfBounds {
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

impl fmt::Display for SnftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNFT byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNFT magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNFT wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNFT header flags: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNFT cryo-shield profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNFT epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyFluxShieldSet => write!(f, "empty SNFT flux-trapping shield node set"),
            Self::ShieldOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNFT shield {index} field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNFT shield {index} field '{field}' below minimum: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNFT latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNFT Merkle root verification failed"),
            Self::InvalidTelemetryDigest => {
                write!(f, "SNFT telemetry digest verification failed")
            }
            Self::InvalidPostStateRoot => {
                write!(f, "SNFT post-state root verification failed")
            }
            Self::InvalidMac => write!(f, "SNFT keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for SnftError {}

/// Per-shield cryopump vacuum adsorption & magnetic flux-trapping telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnftFluxShieldNode {
    pub shield_id: u32,
    pub magnetic_shield_attenuation_db_x100: u32,
    pub flux_pinning_stability_ppm: u32,
    pub cryopump_adsorption_efficiency_ppm: u32,
    pub vortex_exclusion_margin_ppm: u32,
    pub residual_flux_density_pt: u32,
    pub cryo_chamber_pressure_upascal: u32,
    pub squid_magnetometer_digest: [u8; 32],
}

impl SnftFluxShieldNode {
    /// Deterministic BLAKE3 leaf hash representing this cryo flux-trapping shield channel.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNFTLEAF");
        buf[8..12].copy_from_slice(&self.shield_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.magnetic_shield_attenuation_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.flux_pinning_stability_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.cryopump_adsorption_efficiency_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.vortex_exclusion_margin_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.residual_flux_density_pt.to_le_bytes());
        buf[32..36].copy_from_slice(&self.cryo_chamber_pressure_upascal.to_le_bytes());
        buf[36..68].copy_from_slice(&self.squid_magnetometer_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 333 (`SNFT`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnftDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_shields_count: u32,
    pub mean_magnetic_shield_attenuation_db_x100: u32,
    pub mean_flux_pinning_stability_ppm: u32,
    pub mean_cryopump_adsorption_efficiency_ppm: u32,
    pub mean_vortex_exclusion_margin_ppm: u32,
    pub mean_residual_flux_density_pt: u32,
    pub mean_cryo_chamber_pressure_upascal: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub shield_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnftDescriptor>() == SNFT_DESCRIPTOR_BYTES);

/// Validated flux-trapping cryo-shield batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnftValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_shields_count: u32,
    pub mean_magnetic_shield_attenuation_db_x100: u32,
    pub mean_flux_pinning_stability_ppm: u32,
    pub mean_cryopump_adsorption_efficiency_ppm: u32,
    pub mean_vortex_exclusion_margin_ppm: u32,
    pub mean_residual_flux_density_pt: u32,
    pub mean_cryo_chamber_pressure_upascal: u32,
    pub shield_merkle_root: [u8; 32],
}

/// Validates whether a Stage 333 cryo flux-trapping shield profile identifier is supported.
#[must_use]
pub const fn is_valid_snft_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK
            | PROFILE_MUMETAL_MEISSNER_FLUX_SHIELD
            | PROFILE_ABRIKOSOV_MOAT_VORTEX_PINNING
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over cryo shields.
#[must_use]
pub fn derive_merkle_root_snft(shields: &[SnftFluxShieldNode]) -> [u8; 32] {
    if shields.is_empty() {
        return blake3_hash(b"SNFT-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = shields.iter().map(SnftFluxShieldNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut msg = [0u8; 72];
            msg[0..8].copy_from_slice(b"SNFTNODE");
            msg[8..40].copy_from_slice(&left);
            msg[40..72].copy_from_slice(&right);
            next_level.push(blake3_hash(&msg));
        }
        level = next_level;
    }
    level[0]
}

/// Derives the domain-separated BLAKE3 telemetry digest over aggregated cryo-shield metrics.
#[must_use]
pub fn derive_telemetry_digest_snft(
    profile_id: u16,
    epoch: u32,
    evaluated_shields_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    shield_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 86];
    buf[0..12].copy_from_slice(b"SNFT-TELEM01");
    buf[12..14].copy_from_slice(&profile_id.to_le_bytes());
    buf[14..18].copy_from_slice(&epoch.to_le_bytes());
    buf[18..22].copy_from_slice(&evaluated_shields_count.to_le_bytes());
    for (idx, val) in means.iter().enumerate() {
        let start = 22 + idx * 4;
        buf[start..start + 4].copy_from_slice(&val.to_le_bytes());
    }
    buf[46..54].copy_from_slice(&execution_latency_ns.to_le_bytes());
    buf[54..86].copy_from_slice(shield_merkle_root);
    blake3_hash(&buf)
}

/// Derives the chained latched post-state BLAKE3 root for Stage 333 epochs.
#[must_use]
pub fn derive_post_state_root_snft(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    shield_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 176];
    buf[0..12].copy_from_slice(b"SNFT-STATE01");
    buf[12..44].copy_from_slice(prev_state_root);
    buf[44..76].copy_from_slice(tx_master_hgei);
    buf[76..108].copy_from_slice(rx_target_hgei);
    buf[108..112].copy_from_slice(&epoch.to_le_bytes());
    buf[112..144].copy_from_slice(shield_merkle_root);
    buf[144..176].copy_from_slice(telemetry_digest);
    blake3_hash(&buf)
}

/// Computes the Stage 333 keyed BLAKE3 MAC over header+body bytes (`[0..208]`).
#[must_use]
pub fn compute_snft_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(SNFT_DOMAIN_CONTEXT.len() + 1 + payload_0_to_208.len());
    msg.extend_from_slice(SNFT_DOMAIN_CONTEXT.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &msg)
}

impl SnftDescriptor {
    /// Serializes the Stage 333 descriptor into its canonical 240-byte little-endian frame.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNFT_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNFT_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_shields_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_magnetic_shield_attenuation_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_flux_pinning_stability_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_cryopump_adsorption_efficiency_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_vortex_exclusion_margin_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_residual_flux_density_pt.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_cryo_chamber_pressure_upascal.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.shield_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a raw 240-byte slice without verifying cryptographic tags.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnftError> {
        if bytes.len() != SNFT_DESCRIPTOR_BYTES {
            return Err(SnftError::InvalidLength {
                expected: SNFT_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_shields_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_magnetic_shield_attenuation_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_flux_pinning_stability_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_cryopump_adsorption_efficiency_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_vortex_exclusion_margin_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_residual_flux_density_pt =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_cryo_chamber_pressure_upascal =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        let mut shield_merkle_root = [0u8; 32];
        shield_merkle_root.copy_from_slice(&bytes[112..144]);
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
            evaluated_shields_count,
            mean_magnetic_shield_attenuation_db_x100,
            mean_flux_pinning_stability_ppm,
            mean_cryopump_adsorption_efficiency_ppm,
            mean_vortex_exclusion_margin_ppm,
            mean_residual_flux_density_pt,
            mean_cryo_chamber_pressure_upascal,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            shield_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 333 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_shields: Option<&[SnftFluxShieldNode]>,
    ) -> Result<Self, SnftError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNFT_MAGIC {
            return Err(SnftError::InvalidMagic(desc.magic));
        }
        if desc.version != SNFT_WIRE_VERSION {
            return Err(SnftError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNFT_DEFAULT_FLAGS {
            return Err(SnftError::InvalidFlags(desc.flags));
        }
        if !is_valid_snft_profile(desc.profile_id) {
            return Err(SnftError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_shields_count == 0 {
            return Err(SnftError::EmptyFluxShieldSet);
        }
        if desc.execution_latency_ns > MAX_SNFT_LATENCY_NS {
            return Err(SnftError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNFT_LATENCY_NS,
            });
        }

        if let Some(shields) = expected_shields {
            if shields.len() != desc.evaluated_shields_count as usize {
                return Err(SnftError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snft(shields);
            if desc.shield_merkle_root != expected_merkle {
                return Err(SnftError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snft(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_shields_count,
            [
                desc.mean_magnetic_shield_attenuation_db_x100,
                desc.mean_flux_pinning_stability_ppm,
                desc.mean_cryopump_adsorption_efficiency_ppm,
                desc.mean_vortex_exclusion_margin_ppm,
                desc.mean_residual_flux_density_pt,
                desc.mean_cryo_chamber_pressure_upascal,
            ],
            desc.execution_latency_ns,
            &desc.shield_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnftError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snft(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.shield_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnftError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snft_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnftError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Canonical 3-step state machine for Stage 333 (`SNFT`).
#[derive(Debug, Clone)]
pub struct SnftCryoFluxTrappingShieldEngine {
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
}

impl SnftCryoFluxTrappingShieldEngine {
    /// Creates a new Stage 333 engine initialized at genesis epoch 0.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        let mut init_buf = [0u8; 76];
        init_buf[0..12].copy_from_slice(b"SNFT-GENESIS");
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

    /// Step 1: Validate profile, monotonic epoch, and cryo flux-trapping shield thresholds.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        shields: &[SnftFluxShieldNode],
    ) -> Result<SnftValidatedBatch, SnftError> {
        if !is_valid_snft_profile(profile_id) {
            return Err(SnftError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnftError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if shields.is_empty() {
            return Err(SnftError::EmptyFluxShieldSet);
        }

        let mut sum_atten: u64 = 0;
        let mut sum_pin: u64 = 0;
        let mut sum_sorp: u64 = 0;
        let mut sum_vortex: u64 = 0;
        let mut sum_flux: u64 = 0;
        let mut sum_press: u64 = 0;

        for (index, shield) in shields.iter().enumerate() {
            check_snft_bound(
                index,
                "magnetic_shield_attenuation_db_x100",
                shield.magnetic_shield_attenuation_db_x100,
                MIN_SNFT_MAGNETIC_SHIELD_ATTENUATION_DB_X100,
                9_500,
            )?;
            check_snft_bound(
                index,
                "flux_pinning_stability_ppm",
                shield.flux_pinning_stability_ppm,
                MIN_SNFT_FLUX_PINNING_STABILITY_PPM,
                1_000_000,
            )?;
            check_snft_bound(
                index,
                "cryopump_adsorption_efficiency_ppm",
                shield.cryopump_adsorption_efficiency_ppm,
                MIN_SNFT_CRYOPUMP_ADSORPTION_EFFICIENCY_PPM,
                1_000_000,
            )?;
            check_snft_bound(
                index,
                "vortex_exclusion_margin_ppm",
                shield.vortex_exclusion_margin_ppm,
                MIN_SNFT_VORTEX_EXCLUSION_MARGIN_PPM,
                1_000_000,
            )?;
            if !(5..=1_800).contains(&shield.residual_flux_density_pt) {
                return Err(SnftError::ShieldOutOfBounds {
                    index,
                    field: "residual_flux_density_pt",
                    value: shield.residual_flux_density_pt,
                });
            }
            if !(1..=500).contains(&shield.cryo_chamber_pressure_upascal) {
                return Err(SnftError::ShieldOutOfBounds {
                    index,
                    field: "cryo_chamber_pressure_upascal",
                    value: shield.cryo_chamber_pressure_upascal,
                });
            }

            sum_atten += u64::from(shield.magnetic_shield_attenuation_db_x100);
            sum_pin += u64::from(shield.flux_pinning_stability_ppm);
            sum_sorp += u64::from(shield.cryopump_adsorption_efficiency_ppm);
            sum_vortex += u64::from(shield.vortex_exclusion_margin_ppm);
            sum_flux += u64::from(shield.residual_flux_density_pt);
            sum_press += u64::from(shield.cryo_chamber_pressure_upascal);
        }

        let count = shields.len() as u64;
        Ok(SnftValidatedBatch {
            profile_id,
            epoch,
            evaluated_shields_count: shields.len() as u32,
            mean_magnetic_shield_attenuation_db_x100: (sum_atten / count) as u32,
            mean_flux_pinning_stability_ppm: (sum_pin / count) as u32,
            mean_cryopump_adsorption_efficiency_ppm: (sum_sorp / count) as u32,
            mean_vortex_exclusion_margin_ppm: (sum_vortex / count) as u32,
            mean_residual_flux_density_pt: (sum_flux / count) as u32,
            mean_cryo_chamber_pressure_upascal: (sum_press / count) as u32,
            shield_merkle_root: derive_merkle_root_snft(shields),
        })
    }

    /// Step 2: Enforce 10 ms latency SLO and synthesize a MAC-signed 240B descriptor.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnftValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnftDescriptor, SnftError> {
        if execution_latency_ns > MAX_SNFT_LATENCY_NS {
            return Err(SnftError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNFT_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snft(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_shields_count,
            [
                batch.mean_magnetic_shield_attenuation_db_x100,
                batch.mean_flux_pinning_stability_ppm,
                batch.mean_cryopump_adsorption_efficiency_ppm,
                batch.mean_vortex_exclusion_margin_ppm,
                batch.mean_residual_flux_density_pt,
                batch.mean_cryo_chamber_pressure_upascal,
            ],
            execution_latency_ns,
            &batch.shield_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snft(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.shield_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnftDescriptor {
            magic: SNFT_MAGIC,
            version: SNFT_WIRE_VERSION,
            flags: SNFT_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_shields_count: batch.evaluated_shields_count,
            mean_magnetic_shield_attenuation_db_x100: batch
                .mean_magnetic_shield_attenuation_db_x100,
            mean_flux_pinning_stability_ppm: batch.mean_flux_pinning_stability_ppm,
            mean_cryopump_adsorption_efficiency_ppm: batch.mean_cryopump_adsorption_efficiency_ppm,
            mean_vortex_exclusion_margin_ppm: batch.mean_vortex_exclusion_margin_ppm,
            mean_residual_flux_density_pt: batch.mean_residual_flux_density_pt,
            mean_cryo_chamber_pressure_upascal: batch.mean_cryo_chamber_pressure_upascal,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            shield_merkle_root: batch.shield_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let raw_before_mac = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snft_mac(&self.mac_key, &raw_before_mac[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verify serialized frame and commit atomic monotonic epoch state latch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnftDescriptor,
        shields: &[SnftFluxShieldNode],
    ) -> Result<[u8; SNFT_DESCRIPTOR_BYTES], SnftError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnftError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified = SnftDescriptor::verify_bytes(
            &wire,
            &self.mac_key,
            &self.last_state_root,
            Some(shields),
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
        shields: &[SnftFluxShieldNode],
        execution_latency_ns: u64,
    ) -> Result<(SnftDescriptor, [u8; SNFT_DESCRIPTOR_BYTES]), SnftError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, shields)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, shields)?;
        Ok((desc, wire))
    }
}

fn check_snft_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    maximum: u32,
) -> Result<(), SnftError> {
    if value < minimum {
        return Err(SnftError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    if value > maximum {
        return Err(SnftError::ShieldOutOfBounds {
            index,
            field,
            value,
        });
    }
    Ok(())
}

/// Deterministic Stage 333 cryo flux-trapping shield fixture for tests and CLI certification.
#[must_use]
pub fn make_test_snft_node(index: u32, epoch: u32) -> SnftFluxShieldNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNFTNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnftFluxShieldNode {
        shield_id: 28_000 + index,
        magnetic_shield_attenuation_db_x100: 5_600 + (index % 7) * 260,
        flux_pinning_stability_ppm: 997_400 + (index % 5) * 380,
        cryopump_adsorption_efficiency_ppm: 998_100 + (index % 4) * 340,
        vortex_exclusion_margin_ppm: 996_800 + (index % 6) * 410,
        residual_flux_density_pt: 85 + (index % 6) * 45,
        cryo_chamber_pressure_upascal: 24 + (index % 7) * 14,
        squid_magnetometer_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnftCryoFluxTrappingShieldEngine {
        SnftCryoFluxTrappingShieldEngine::new(
            blake3_hash(b"SNFT-UNIT-MAC-KEY"),
            blake3_hash(b"SNFT-UNIT-TX-HGEI"),
            blake3_hash(b"SNFT-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snft_three_step_lifecycle_and_epoch_chain() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();
        let profiles = [
            PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK,
            PROFILE_MUMETAL_MEISSNER_FLUX_SHIELD,
            PROFILE_ABRIKOSOV_MOAT_VORTEX_PINNING,
        ];

        for (i, profile) in profiles.iter().enumerate() {
            let epoch = (i + 1) as u32;
            let prev_root = engine.last_state_root();
            let shields: Vec<SnftFluxShieldNode> =
                (0..4).map(|idx| make_test_snft_node(idx, epoch)).collect();
            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &shields, 215_000)
                .expect("SNFT lifecycle must succeed");
            assert_eq!(desc.magic, SNFT_MAGIC);
            assert_eq!(desc.version, SNFT_WIRE_VERSION);
            assert_eq!(desc.flags, SNFT_DEFAULT_FLAGS);
            assert_eq!(desc.epoch, epoch);
            assert_ne!(desc.latched_post_state_root, genesis);
            assert!(desc.execution_latency_ns <= MAX_SNFT_LATENCY_NS);

            let verified =
                SnftDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&shields))
                    .expect("SNFT verify_bytes must succeed");
            assert_eq!(verified, desc);
            assert_eq!(engine.last_epoch(), epoch);
        }
        assert_eq!(engine.total_latched_operations(), 3);
    }

    #[test]
    fn snft_rejects_invalid_profile_epochs_thresholds_and_latency_slo() {
        let mut engine = test_engine();
        assert_eq!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snft_node(0, 1)]),
            Err(SnftError::UnknownProfile(0xAAAA))
        );
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK, 1, &[]),
            Err(SnftError::EmptyFluxShieldSet)
        );

        let mut low_atten = vec![make_test_snft_node(0, 1), make_test_snft_node(1, 1)];
        low_atten[1].magnetic_shield_attenuation_db_x100 =
            MIN_SNFT_MAGNETIC_SHIELD_ATTENUATION_DB_X100 - 1;
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK, 1, &low_atten),
            Err(SnftError::ThresholdBelowMinimum {
                index: 1,
                field: "magnetic_shield_attenuation_db_x100",
                value: MIN_SNFT_MAGNETIC_SHIELD_ATTENUATION_DB_X100 - 1,
                minimum: MIN_SNFT_MAGNETIC_SHIELD_ATTENUATION_DB_X100,
            })
        );

        let mut high_flux = vec![make_test_snft_node(0, 1)];
        high_flux[0].residual_flux_density_pt = 1_801;
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK, 1, &high_flux),
            Err(SnftError::ShieldOutOfBounds {
                index: 0,
                field: "residual_flux_density_pt",
                value: 1_801,
            })
        );

        let good = vec![make_test_snft_node(0, 1)];
        let batch = engine
            .step1_validate_nodes(PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK, 1, &good)
            .expect("valid step1 batch");
        assert_eq!(
            engine.step2_synthesize_descriptor(&batch, MAX_SNFT_LATENCY_NS + 1),
            Err(SnftError::LatencySloExceeded {
                latency_ns: MAX_SNFT_LATENCY_NS + 1,
                max_ns: MAX_SNFT_LATENCY_NS,
            })
        );

        engine
            .execute_and_latch(PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK, 2, &good, 195_000)
            .expect("epoch 2 latch succeeds");
        assert_eq!(
            engine.execute_and_latch(PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK, 2, &good, 195_000),
            Err(SnftError::NonMonotonicEpoch {
                last_epoch: 2,
                provided_epoch: 2,
            })
        );
    }

    #[test]
    fn snft_merkle_root_handles_single_odd_even_empty_and_order() {
        assert_eq!(
            derive_merkle_root_snft(&[]),
            blake3_hash(b"SNFT-EMPTY-MERKLE")
        );
        let single = vec![make_test_snft_node(0, 3)];
        let single_root = derive_merkle_root_snft(&single);
        assert_eq!(single_root, single[0].leaf_hash());

        let odd3: Vec<SnftFluxShieldNode> = (0..3).map(|idx| make_test_snft_node(idx, 3)).collect();
        let odd5: Vec<SnftFluxShieldNode> = (0..5).map(|idx| make_test_snft_node(idx, 3)).collect();
        let even8: Vec<SnftFluxShieldNode> =
            (0..8).map(|idx| make_test_snft_node(idx, 3)).collect();
        let r_odd_1 = derive_merkle_root_snft(&odd5);
        let r_odd_2 = derive_merkle_root_snft(&odd5);
        assert_eq!(r_odd_1, r_odd_2);
        assert_ne!(derive_merkle_root_snft(&odd3), r_odd_1);
        assert_ne!(r_odd_1, derive_merkle_root_snft(&even8));

        let mut swapped = vec![make_test_snft_node(0, 3), make_test_snft_node(1, 3)];
        let r_orig = derive_merkle_root_snft(&swapped);
        swapped.swap(0, 1);
        assert_ne!(r_orig, derive_merkle_root_snft(&swapped));
    }

    #[test]
    fn snft_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snft_node(0, 1);
        n.magnetic_shield_attenuation_db_x100 = 9_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK, 1, &[n]),
            Err(SnftError::ShieldOutOfBounds {
                field: "magnetic_shield_attenuation_db_x100",
                ..
            })
        ));

        let mut n = make_test_snft_node(0, 1);
        n.flux_pinning_stability_ppm = MIN_SNFT_FLUX_PINNING_STABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnftError::ThresholdBelowMinimum {
                field: "flux_pinning_stability_ppm",
                ..
            })
        ));
        n.flux_pinning_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnftError::ShieldOutOfBounds {
                field: "flux_pinning_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_snft_node(0, 1);
        n.cryopump_adsorption_efficiency_ppm = MIN_SNFT_CRYOPUMP_ADSORPTION_EFFICIENCY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnftError::ThresholdBelowMinimum {
                field: "cryopump_adsorption_efficiency_ppm",
                ..
            })
        ));
        n.cryopump_adsorption_efficiency_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnftError::ShieldOutOfBounds {
                field: "cryopump_adsorption_efficiency_ppm",
                ..
            })
        ));

        let mut n = make_test_snft_node(0, 1);
        n.vortex_exclusion_margin_ppm = MIN_SNFT_VORTEX_EXCLUSION_MARGIN_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnftError::ThresholdBelowMinimum {
                field: "vortex_exclusion_margin_ppm",
                ..
            })
        ));
        n.vortex_exclusion_margin_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnftError::ShieldOutOfBounds {
                field: "vortex_exclusion_margin_ppm",
                ..
            })
        ));

        let mut n = make_test_snft_node(0, 1);
        n.residual_flux_density_pt = 4;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK, 1, &[n]),
            Err(SnftError::ShieldOutOfBounds {
                field: "residual_flux_density_pt",
                ..
            })
        ));

        let mut n = make_test_snft_node(0, 1);
        n.cryo_chamber_pressure_upascal = 0;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnftError::ShieldOutOfBounds {
                field: "cryo_chamber_pressure_upascal",
                ..
            })
        ));
        n.cryo_chamber_pressure_upascal = 501;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnftError::ShieldOutOfBounds {
                field: "cryo_chamber_pressure_upascal",
                ..
            })
        ));

        let shields = vec![make_test_snft_node(0, 1), make_test_snft_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_MUMETAL_MEISSNER_FLUX_SHIELD, 1, &shields, 210_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNFT");
        assert_eq!(wire[4], SNFT_WIRE_VERSION);
        assert_eq!(wire[5], SNFT_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_MUMETAL_MEISSNER_FLUX_SHIELD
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
        assert_eq!(&wire[112..144], &desc.shield_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnftDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_shields must succeed"),
            desc
        );
    }

    #[test]
    fn snft_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnftFluxShieldNode {
            shield_id: 1,
            magnetic_shield_attenuation_db_x100: MIN_SNFT_MAGNETIC_SHIELD_ATTENUATION_DB_X100,
            flux_pinning_stability_ppm: MIN_SNFT_FLUX_PINNING_STABILITY_PPM,
            cryopump_adsorption_efficiency_ppm: MIN_SNFT_CRYOPUMP_ADSORPTION_EFFICIENCY_PPM,
            vortex_exclusion_margin_ppm: MIN_SNFT_VORTEX_EXCLUSION_MARGIN_PPM,
            residual_flux_density_pt: 5,
            cryo_chamber_pressure_upascal: 1,
            squid_magnetometer_digest: blake3_hash(b"MIN-SHIELD"),
        };
        let max_node = SnftFluxShieldNode {
            shield_id: 2,
            magnetic_shield_attenuation_db_x100: 9_500,
            flux_pinning_stability_ppm: 1_000_000,
            cryopump_adsorption_efficiency_ppm: 1_000_000,
            vortex_exclusion_margin_ppm: 1_000_000,
            residual_flux_density_pt: 1_800,
            cryo_chamber_pressure_upascal: 500,
            squid_magnetometer_digest: blake3_hash(b"MAX-SHIELD"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_ABRIKOSOV_MOAT_VORTEX_PINNING,
                1,
                &[min_node, max_node],
                MAX_SNFT_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_magnetic_shield_attenuation_db_x100, 6_850);
        assert_eq!(desc.mean_flux_pinning_stability_ppm, 997_500);
        assert_eq!(desc.mean_cryopump_adsorption_efficiency_ppm, 998_000);
        assert_eq!(desc.mean_vortex_exclusion_margin_ppm, 997_000);
        assert_eq!(desc.mean_residual_flux_density_pt, 902);
        assert_eq!(desc.mean_cryo_chamber_pressure_upascal, 250);
        assert_eq!(desc.execution_latency_ns, MAX_SNFT_LATENCY_NS);
    }
}
