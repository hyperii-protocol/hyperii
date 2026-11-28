#![forbid(unsafe_code)]

//! Stage 318 (`HANF` — ADR-549 / CONF-300 / Chapter 302):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Autonomous Heliocentric Deep-Space QKD Key-Relay & Adaptive
//! Polarization Tracking Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across deep-space QKD relay links, a fixed 240-byte zero-padding
//! `#[repr(C)]` wire descriptor (`HANF`), keyed BLAKE3 authentication bound to
//! `HYPERII-V3-HANF-POLARIZATION-QKD-RELAY-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 318 (`HANF`).
pub const HANF_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x46];
/// Wire protocol version for Stage 318 descriptors.
pub const HANF_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HanfDescriptor`].
pub const HANF_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 318 descriptors.
pub const HANF_FLAG_POLARIZATION_TRACKED: u8 = 0x01;
pub const HANF_FLAG_QBER_SUPPRESSED: u8 = 0x02;
pub const HANF_FLAG_KEY_DISTILLED: u8 = 0x04;
pub const HANF_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANF_DEFAULT_FLAGS: u8 = HANF_FLAG_POLARIZATION_TRACKED
    | HANF_FLAG_QBER_SUPPRESSED
    | HANF_FLAG_KEY_DISTILLED
    | HANF_FLAG_PQ_AUTHENTICATED;

/// Supported heliocentric deep-space QKD key-relay & polarization tracking profiles.
pub const PROFILE_HELIOCENTRIC_POLARIZATION_BASIS_LOCK: u16 = 0x0201;
pub const PROFILE_DECOY_STATE_QBER_DISTILLATION: u16 = 0x0202;
pub const PROFILE_PQ_HYBRID_QKD_KEY_RELAY_MESH: u16 = 0x0203;

/// Maximum permitted QKD polarization relay execution latency (10.00 ms).
pub const MAX_HANF_LATENCY_NS: u64 = 10_000_000;
/// Minimum required polarization basis stabilization fidelity (0.995000 = 995,000 ppm).
pub const MIN_HANF_POLARIZATION_STABILITY_PPM: u32 = 995_000;
/// Minimum required solar-flux QBER suppression ratio (0.994000 = 994,000 ppm).
pub const MIN_HANF_QBER_SUPPRESSION_PPM: u32 = 994_000;
/// Minimum required polarization extinction ratio margin (20.00 dB = 2,000 x100).
pub const MIN_HANF_EXTINCTION_MARGIN_DB_X100: u32 = 2_000;
/// Minimum required relativistic aberration compensation fidelity (0.993000 = 993,000 ppm).
pub const MIN_HANF_ABERRATION_COMP_PPM: u32 = 993_000;
/// Minimum required PQ-hybrid key-relay continuity (0.996000 = 996,000 ppm).
pub const MIN_HANF_RELAY_CONTINUITY_PPM: u32 = 996_000;

/// Cryptographic domain separation string for Stage 318 keyed MACs.
pub const HANF_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANF-POLARIZATION-QKD-RELAY-V1";

/// Error variants surfaced by Stage 318 polarization QKD relay routing and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HanfError {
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
    EmptyQkdLinkSet,
    LinkOutOfBounds {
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

impl fmt::Display for HanfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANF byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HANF magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANF wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANF flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HANF QKD relay profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HANF epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyQkdLinkSet => write!(f, "HANF QKD link set cannot be empty"),
            Self::LinkOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HANF link[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HANF link[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANF execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HANF QKD relay Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HANF telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HANF latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HANF keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for HanfError {}

/// Per-link heliocentric QKD polarization tracking & decoy-state key relay sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanfPolarizationQkdNode {
    pub qkd_link_id: u32,
    pub polarization_basis_stability_ppm: u32,
    pub solar_flux_qber_suppression_ppm: u32,
    pub distilled_secret_key_rate_bps: u32,
    pub extinction_ratio_margin_db_x100: u32,
    pub relativistic_aberration_comp_ppm: u32,
    pub hybrid_key_relay_continuity_ppm: u32,
    pub qkd_basis_digest: [u8; 32],
}

impl HanfPolarizationQkdNode {
    /// Deterministic BLAKE3 leaf hash representing this QKD relay link node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANFLEAF");
        buf[8..12].copy_from_slice(&self.qkd_link_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.polarization_basis_stability_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.solar_flux_qber_suppression_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.distilled_secret_key_rate_bps.to_le_bytes());
        buf[24..28].copy_from_slice(&self.extinction_ratio_margin_db_x100.to_le_bytes());
        buf[28..32].copy_from_slice(&self.relativistic_aberration_comp_ppm.to_le_bytes());
        buf[32..36].copy_from_slice(&self.hybrid_key_relay_continuity_ppm.to_le_bytes());
        buf[36..68].copy_from_slice(&self.qkd_basis_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 318 (`HANF`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HanfDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_links_count: u32,
    pub mean_polarization_basis_stability_ppm: u32,
    pub mean_solar_flux_qber_suppression_ppm: u32,
    pub mean_distilled_secret_key_rate_bps: u32,
    pub mean_extinction_ratio_margin_db_x100: u32,
    pub mean_relativistic_aberration_comp_ppm: u32,
    pub mean_hybrid_key_relay_continuity_ppm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub qkd_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HanfDescriptor>() == HANF_DESCRIPTOR_BYTES);

/// Validated QKD polarization relay batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanfValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_links_count: u32,
    pub mean_polarization_basis_stability_ppm: u32,
    pub mean_solar_flux_qber_suppression_ppm: u32,
    pub mean_distilled_secret_key_rate_bps: u32,
    pub mean_extinction_ratio_margin_db_x100: u32,
    pub mean_relativistic_aberration_comp_ppm: u32,
    pub mean_hybrid_key_relay_continuity_ppm: u32,
    pub qkd_merkle_root: [u8; 32],
}

/// Validates whether a Stage 318 QKD polarization relay profile identifier is supported.
#[must_use]
pub const fn is_valid_hanf_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_HELIOCENTRIC_POLARIZATION_BASIS_LOCK
            | PROFILE_DECOY_STATE_QBER_DISTILLATION
            | PROFILE_PQ_HYBRID_QKD_KEY_RELAY_MESH
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over QKD relay links.
#[must_use]
pub fn derive_merkle_root_hanf(links: &[HanfPolarizationQkdNode]) -> [u8; 32] {
    if links.is_empty() {
        return blake3_hash(b"HANF-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = links
        .iter()
        .map(HanfPolarizationQkdNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HANF");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over QKD polarization relay means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hanf(
    profile_id: u16,
    epoch: u32,
    evaluated_links_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    qkd_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HANF-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_links_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(qkd_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hanf(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    qkd_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HANF-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(qkd_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HANF_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hanf_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(HANF_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(HANF_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

fn check_hanf_threshold_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_bound: u32,
) -> Result<(), HanfError> {
    if value > max_bound {
        return Err(HanfError::LinkOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HanfError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HanfDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANF_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANF_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_links_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_polarization_basis_stability_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_solar_flux_qber_suppression_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_distilled_secret_key_rate_bps.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_extinction_ratio_margin_db_x100.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_relativistic_aberration_comp_ppm.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_hybrid_key_relay_continuity_ppm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.qkd_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HanfError> {
        if bytes.len() != HANF_DESCRIPTOR_BYTES {
            return Err(HanfError::InvalidLength {
                expected: HANF_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_links_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_polarization_basis_stability_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_solar_flux_qber_suppression_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_distilled_secret_key_rate_bps =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_extinction_ratio_margin_db_x100 =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_relativistic_aberration_comp_ppm =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_hybrid_key_relay_continuity_ppm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut qkd_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        qkd_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_links_count,
            mean_polarization_basis_stability_ppm,
            mean_solar_flux_qber_suppression_ppm,
            mean_distilled_secret_key_rate_bps,
            mean_extinction_ratio_margin_db_x100,
            mean_relativistic_aberration_comp_ppm,
            mean_hybrid_key_relay_continuity_ppm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            qkd_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 318 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_links: Option<&[HanfPolarizationQkdNode]>,
    ) -> Result<Self, HanfError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANF_MAGIC {
            return Err(HanfError::InvalidMagic(desc.magic));
        }
        if desc.version != HANF_WIRE_VERSION {
            return Err(HanfError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANF_DEFAULT_FLAGS {
            return Err(HanfError::InvalidFlags(desc.flags));
        }
        if !is_valid_hanf_profile(desc.profile_id) {
            return Err(HanfError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_links_count == 0 {
            return Err(HanfError::EmptyQkdLinkSet);
        }
        if desc.execution_latency_ns > MAX_HANF_LATENCY_NS {
            return Err(HanfError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANF_LATENCY_NS,
            });
        }

        if let Some(links) = expected_links {
            if links.len() != desc.evaluated_links_count as usize {
                return Err(HanfError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hanf(links);
            if desc.qkd_merkle_root != expected_merkle {
                return Err(HanfError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hanf(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_links_count,
            [
                desc.mean_polarization_basis_stability_ppm,
                desc.mean_solar_flux_qber_suppression_ppm,
                desc.mean_distilled_secret_key_rate_bps,
                desc.mean_extinction_ratio_margin_db_x100,
                desc.mean_relativistic_aberration_comp_ppm,
                desc.mean_hybrid_key_relay_continuity_ppm,
            ],
            desc.execution_latency_ns,
            &desc.qkd_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HanfError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hanf(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.qkd_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HanfError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hanf_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HanfError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 318 Heliocentric QKD & Polarization Tracking Fabric.
#[derive(Debug, Clone)]
pub struct HanfPolarizationQkdEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HanfPolarizationQkdEngine {
    /// Initializes a new polarization QKD relay engine with genesis root `HANF-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HANF-GENESIS-ROOT-V1"),
            total_latched_frames: 0,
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
    pub const fn total_latched_frames(&self) -> u64 {
        self.total_latched_frames
    }

    #[must_use]
    pub const fn mac_key(&self) -> [u8; 32] {
        self.mac_key
    }

    /// Step 1: Validates profile, strict monotonic epoch, QKD polarization thresholds, and aggregates means.
    pub fn step1_validate_links(
        &self,
        profile_id: u16,
        epoch: u32,
        links: &[HanfPolarizationQkdNode],
    ) -> Result<HanfValidatedBatch, HanfError> {
        if !is_valid_hanf_profile(profile_id) {
            return Err(HanfError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HanfError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if links.is_empty() {
            return Err(HanfError::EmptyQkdLinkSet);
        }

        let mut sum_pol: u64 = 0;
        let mut sum_qber: u64 = 0;
        let mut sum_rate: u64 = 0;
        let mut sum_ext: u64 = 0;
        let mut sum_aberr: u64 = 0;
        let mut sum_cont: u64 = 0;

        for (index, link) in links.iter().enumerate() {
            check_hanf_threshold_bound(
                index,
                "polarization_basis_stability_ppm",
                link.polarization_basis_stability_ppm,
                MIN_HANF_POLARIZATION_STABILITY_PPM,
                1_000_000,
            )?;
            check_hanf_threshold_bound(
                index,
                "solar_flux_qber_suppression_ppm",
                link.solar_flux_qber_suppression_ppm,
                MIN_HANF_QBER_SUPPRESSION_PPM,
                1_000_000,
            )?;
            if !(1_000..=2_500_000).contains(&link.distilled_secret_key_rate_bps) {
                return Err(HanfError::LinkOutOfBounds {
                    index,
                    field: "distilled_secret_key_rate_bps",
                    value: link.distilled_secret_key_rate_bps,
                });
            }
            check_hanf_threshold_bound(
                index,
                "extinction_ratio_margin_db_x100",
                link.extinction_ratio_margin_db_x100,
                MIN_HANF_EXTINCTION_MARGIN_DB_X100,
                6_500,
            )?;
            check_hanf_threshold_bound(
                index,
                "relativistic_aberration_comp_ppm",
                link.relativistic_aberration_comp_ppm,
                MIN_HANF_ABERRATION_COMP_PPM,
                1_000_000,
            )?;
            check_hanf_threshold_bound(
                index,
                "hybrid_key_relay_continuity_ppm",
                link.hybrid_key_relay_continuity_ppm,
                MIN_HANF_RELAY_CONTINUITY_PPM,
                1_000_000,
            )?;

            sum_pol += u64::from(link.polarization_basis_stability_ppm);
            sum_qber += u64::from(link.solar_flux_qber_suppression_ppm);
            sum_rate += u64::from(link.distilled_secret_key_rate_bps);
            sum_ext += u64::from(link.extinction_ratio_margin_db_x100);
            sum_aberr += u64::from(link.relativistic_aberration_comp_ppm);
            sum_cont += u64::from(link.hybrid_key_relay_continuity_ppm);
        }

        let count = links.len() as u64;
        Ok(HanfValidatedBatch {
            profile_id,
            epoch,
            evaluated_links_count: links.len() as u32,
            mean_polarization_basis_stability_ppm: (sum_pol / count) as u32,
            mean_solar_flux_qber_suppression_ppm: (sum_qber / count) as u32,
            mean_distilled_secret_key_rate_bps: (sum_rate / count) as u32,
            mean_extinction_ratio_margin_db_x100: (sum_ext / count) as u32,
            mean_relativistic_aberration_comp_ppm: (sum_aberr / count) as u32,
            mean_hybrid_key_relay_continuity_ppm: (sum_cont / count) as u32,
            qkd_merkle_root: derive_merkle_root_hanf(links),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HanfDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HanfValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HanfDescriptor, HanfError> {
        if execution_latency_ns > MAX_HANF_LATENCY_NS {
            return Err(HanfError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANF_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hanf(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_links_count,
            [
                batch.mean_polarization_basis_stability_ppm,
                batch.mean_solar_flux_qber_suppression_ppm,
                batch.mean_distilled_secret_key_rate_bps,
                batch.mean_extinction_ratio_margin_db_x100,
                batch.mean_relativistic_aberration_comp_ppm,
                batch.mean_hybrid_key_relay_continuity_ppm,
            ],
            execution_latency_ns,
            &batch.qkd_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hanf(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.qkd_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HanfDescriptor {
            magic: HANF_MAGIC,
            version: HANF_WIRE_VERSION,
            flags: HANF_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_links_count: batch.evaluated_links_count,
            mean_polarization_basis_stability_ppm: batch.mean_polarization_basis_stability_ppm,
            mean_solar_flux_qber_suppression_ppm: batch.mean_solar_flux_qber_suppression_ppm,
            mean_distilled_secret_key_rate_bps: batch.mean_distilled_secret_key_rate_bps,
            mean_extinction_ratio_margin_db_x100: batch.mean_extinction_ratio_margin_db_x100,
            mean_relativistic_aberration_comp_ppm: batch.mean_relativistic_aberration_comp_ppm,
            mean_hybrid_key_relay_continuity_ppm: batch.mean_hybrid_key_relay_continuity_ppm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            qkd_merkle_root: batch.qkd_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hanf_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HanfDescriptor,
        links: &[HanfPolarizationQkdNode],
    ) -> Result<[u8; HANF_DESCRIPTOR_BYTES], HanfError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HanfError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HanfDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(links))?;

        self.last_epoch = verified.epoch;
        self.last_state_root = verified.latched_post_state_root;
        self.total_latched_frames += 1;
        Ok(wire)
    }

    /// Executes the full 3-step pipeline (validate -> synthesize -> verify & latch).
    pub fn execute_and_latch(
        &mut self,
        profile_id: u16,
        epoch: u32,
        links: &[HanfPolarizationQkdNode],
        execution_latency_ns: u64,
    ) -> Result<(HanfDescriptor, [u8; HANF_DESCRIPTOR_BYTES]), HanfError> {
        let batch = self.step1_validate_links(profile_id, epoch, links)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, links)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a QKD polarization relay link node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hanf_node(index: u32, epoch: u32) -> HanfPolarizationQkdNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANFNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HanfPolarizationQkdNode {
        qkd_link_id: index + 1,
        polarization_basis_stability_ppm: 997_900 + (index * 17 + epoch * 7) % 1_900,
        solar_flux_qber_suppression_ppm: 997_400 + (index * 19 + epoch * 7) % 2_400,
        distilled_secret_key_rate_bps: 148_000 + (index * 4_250 + epoch * 1_900) % 62_000,
        extinction_ratio_margin_db_x100: 2_650 + (index * 53 + epoch * 23) % 900,
        relativistic_aberration_comp_ppm: 996_900 + (index * 23 + epoch * 9) % 2_900,
        hybrid_key_relay_continuity_ppm: 998_300 + (index * 13 + epoch * 5) % 1_600,
        qkd_basis_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HanfPolarizationQkdEngine {
        HanfPolarizationQkdEngine::new(
            blake3_hash(b"HANF-UNIT-MAC-KEY"),
            blake3_hash(b"HANF-UNIT-TX-HGEI"),
            blake3_hash(b"HANF-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hanf_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HanfDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_HELIOCENTRIC_POLARIZATION_BASIS_LOCK,
            PROFILE_DECOY_STATE_QBER_DISTILLATION,
            PROFILE_PQ_HYBRID_QKD_KEY_RELAY_MESH,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let links: Vec<HanfPolarizationQkdNode> = (0..(3 + step as u32))
                .map(|idx| make_test_hanf_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HANF_LATENCY_NS
            } else {
                370_000 + (step as u64) * 45_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &links, latency)
                .expect("valid Stage 318 HANF latch must succeed");
            assert_eq!(desc.magic, HANF_MAGIC);
            assert_eq!(desc.version, HANF_WIRE_VERSION);
            assert_eq!(desc.flags, HANF_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HanfDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&links))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hanf_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_links(0xBBBB, 1, &[make_test_hanf_node(0, 1)]),
            Err(HanfError::UnknownProfile(0xBBBB))
        ));
        assert!(matches!(
            engine.step1_validate_links(PROFILE_HELIOCENTRIC_POLARIZATION_BASIS_LOCK, 1, &[]),
            Err(HanfError::EmptyQkdLinkSet)
        ));

        let mut low_pol = vec![make_test_hanf_node(0, 1), make_test_hanf_node(1, 1)];
        low_pol[1].polarization_basis_stability_ppm = MIN_HANF_POLARIZATION_STABILITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_DECOY_STATE_QBER_DISTILLATION, 1, &low_pol, 150_000),
            Err(HanfError::ThresholdBelowMinimum {
                index: 1,
                field: "polarization_basis_stability_ppm",
                ..
            })
        ));

        let mut low_ext = vec![make_test_hanf_node(0, 1)];
        low_ext[0].extinction_ratio_margin_db_x100 = MIN_HANF_EXTINCTION_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_PQ_HYBRID_QKD_KEY_RELAY_MESH, 1, &low_ext, 150_000),
            Err(HanfError::ThresholdBelowMinimum {
                field: "extinction_ratio_margin_db_x100",
                ..
            })
        ));

        let mut high_rate = vec![make_test_hanf_node(0, 1)];
        high_rate[0].distilled_secret_key_rate_bps = 2_500_001;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_PQ_HYBRID_QKD_KEY_RELAY_MESH, 1, &high_rate, 150_000),
            Err(HanfError::LinkOutOfBounds {
                field: "distilled_secret_key_rate_bps",
                ..
            })
        ));

        let good = vec![make_test_hanf_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_HELIOCENTRIC_POLARIZATION_BASIS_LOCK,
                1,
                &good,
                MAX_HANF_LATENCY_NS + 1
            ),
            Err(HanfError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HanfDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HanfError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hanf_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hanf_node(0, 3)];
        assert_eq!(
            derive_merkle_root_hanf(&single),
            derive_merkle_root_hanf(&single)
        );
        let five: Vec<HanfPolarizationQkdNode> =
            (0..5).map(|idx| make_test_hanf_node(idx, 3)).collect();
        let eight: Vec<HanfPolarizationQkdNode> =
            (0..8).map(|idx| make_test_hanf_node(idx, 3)).collect();
        let r5 = derive_merkle_root_hanf(&five);
        let r8 = derive_merkle_root_hanf(&eight);
        assert_ne!(r5, derive_merkle_root_hanf(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);
    }
}
