#![forbid(unsafe_code)]

//! Stage 302 (`HAMV` — ADR-533 / CONF-284 / Chapter 286):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Deep-Space Frequency Comb Coherent Heterodyne Carrier-Recovery
//! & Polarization-Tracking Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across deep-space optical heterodyne links, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`HAMV`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-HAMV-HETERODYNE-CARRIER-RECOVERY-V1`, and a 10.00 ms execution SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 302 (`HAMV`).
pub const HAMV_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x56];
/// Wire protocol version for Stage 302 descriptors.
pub const HAMV_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HamvDescriptor`].
pub const HAMV_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 302 descriptors.
pub const HAMV_FLAG_CARRIER_LOCKED: u8 = 0x01;
pub const HAMV_FLAG_POLARIZATION_TRACKED: u8 = 0x02;
pub const HAMV_FLAG_DOPPLER_COMPENSATED: u8 = 0x04;
pub const HAMV_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAMV_DEFAULT_FLAGS: u8 = HAMV_FLAG_CARRIER_LOCKED
    | HAMV_FLAG_POLARIZATION_TRACKED
    | HAMV_FLAG_DOPPLER_COMPENSATED
    | HAMV_FLAG_PQ_AUTHENTICATED;

/// Supported coherent heterodyne carrier-recovery profiles.
pub const PROFILE_OPTICAL_COHERENT_COSTAS_LOOP: u16 = 0x0201;
pub const PROFILE_INTERPLANETARY_DOPPLER_PILOT_AIDED: u16 = 0x0202;
pub const PROFILE_STOKES_DUAL_POLARIZATION_DEMUX: u16 = 0x0203;

/// Maximum permitted carrier-recovery execution latency (10.00 ms).
pub const MAX_HAMV_LATENCY_NS: u64 = 10_000_000;
/// Minimum required polarization extinction ratio (18.00 dB = 1_800 x100).
pub const MIN_HAMV_POLARIZATION_DB_X100: u32 = 1_800;
/// Minimum required optical SNR margin (6.00 dB = 600 x100).
pub const MIN_HAMV_SNR_MARGIN_DB_X100: u32 = 600;
/// Minimum required heterodyne phase-lock fidelity (0.990000 = 990_000 ppm).
pub const MIN_HAMV_LOCK_FIDELITY_PPM: u32 = 990_000;

/// Cryptographic domain separation string for Stage 302 keyed MACs.
pub const HAMV_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAMV-HETERODYNE-CARRIER-RECOVERY-V1";

/// Error variants surfaced by Stage 302 carrier recovery, serialization, and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HamvError {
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
    EmptyCarrierLinkSet,
    CarrierLinkOutOfBounds {
        index: usize,
        field: &'static str,
        value: u32,
    },
    LockFidelityBelowThreshold {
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

impl fmt::Display for HamvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAMV byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HAMV magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAMV wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAMV flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HAMV carrier profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HAMV epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyCarrierLinkSet => write!(f, "HAMV carrier link set cannot be empty"),
            Self::CarrierLinkOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HAMV link[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::LockFidelityBelowThreshold {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HAMV link[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAMV execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAMV carrier Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAMV telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAMV latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAMV keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for HamvError {}

/// Per-link coherent optical heterodyne carrier & polarization telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HamvCarrierLinkNode {
    pub link_id: u32,
    pub carrier_linewidth_tolerance_khz: u32,
    pub phase_error_variance_mrad2: u32,
    pub polarization_extinction_db_x100: u32,
    pub doppler_tracking_residual_hz: u32,
    pub optical_snr_margin_db_x100: u32,
    pub heterodyne_lock_fidelity_ppm: u32,
    pub link_spectrum_digest: [u8; 32],
}

impl HamvCarrierLinkNode {
    /// Deterministic BLAKE3 leaf hash representing this optical carrier link.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAMVLEAF");
        buf[8..12].copy_from_slice(&self.link_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.carrier_linewidth_tolerance_khz.to_le_bytes());
        buf[16..20].copy_from_slice(&self.phase_error_variance_mrad2.to_le_bytes());
        buf[20..24].copy_from_slice(&self.polarization_extinction_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.doppler_tracking_residual_hz.to_le_bytes());
        buf[28..32].copy_from_slice(&self.optical_snr_margin_db_x100.to_le_bytes());
        buf[32..36].copy_from_slice(&self.heterodyne_lock_fidelity_ppm.to_le_bytes());
        buf[36..68].copy_from_slice(&self.link_spectrum_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 302 (`HAMV`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamvDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_links_count: u32,
    pub mean_carrier_linewidth_tolerance_khz: u32,
    pub mean_phase_error_variance_mrad2: u32,
    pub mean_polarization_extinction_db_x100: u32,
    pub mean_doppler_tracking_residual_hz: u32,
    pub mean_optical_snr_margin_db_x100: u32,
    pub mean_heterodyne_lock_fidelity_ppm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub carrier_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HamvDescriptor>() == HAMV_DESCRIPTOR_BYTES);

/// Validated carrier-recovery summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HamvValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_links_count: u32,
    pub mean_carrier_linewidth_tolerance_khz: u32,
    pub mean_phase_error_variance_mrad2: u32,
    pub mean_polarization_extinction_db_x100: u32,
    pub mean_doppler_tracking_residual_hz: u32,
    pub mean_optical_snr_margin_db_x100: u32,
    pub mean_heterodyne_lock_fidelity_ppm: u32,
    pub carrier_merkle_root: [u8; 32],
}

/// Validates whether a heterodyne carrier-recovery profile identifier is supported.
#[must_use]
pub const fn is_valid_hamv_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_OPTICAL_COHERENT_COSTAS_LOOP
            | PROFILE_INTERPLANETARY_DOPPLER_PILOT_AIDED
            | PROFILE_STOKES_DUAL_POLARIZATION_DEMUX
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over carrier link leaves.
#[must_use]
pub fn derive_merkle_root_hamv(links: &[HamvCarrierLinkNode]) -> [u8; 32] {
    if links.is_empty() {
        return blake3_hash(b"HAMV-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = links.iter().map(HamvCarrierLinkNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAMV");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over carrier recovery means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hamv(
    profile_id: u16,
    epoch: u32,
    evaluated_links_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    carrier_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAMV-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_links_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(carrier_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hamv(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    carrier_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAMV-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(carrier_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAMV_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hamv_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(HAMV_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(HAMV_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

impl HamvDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAMV_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAMV_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_links_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_carrier_linewidth_tolerance_khz.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_phase_error_variance_mrad2.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_polarization_extinction_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_doppler_tracking_residual_hz.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_optical_snr_margin_db_x100.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_heterodyne_lock_fidelity_ppm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.carrier_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HamvError> {
        if bytes.len() != HAMV_DESCRIPTOR_BYTES {
            return Err(HamvError::InvalidLength {
                expected: HAMV_DESCRIPTOR_BYTES,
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
        let mean_carrier_linewidth_tolerance_khz =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_phase_error_variance_mrad2 =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_polarization_extinction_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_doppler_tracking_residual_hz =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_optical_snr_margin_db_x100 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_heterodyne_lock_fidelity_ppm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut carrier_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        carrier_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_carrier_linewidth_tolerance_khz,
            mean_phase_error_variance_mrad2,
            mean_polarization_extinction_db_x100,
            mean_doppler_tracking_residual_hz,
            mean_optical_snr_margin_db_x100,
            mean_heterodyne_lock_fidelity_ppm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            carrier_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 302 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_links: Option<&[HamvCarrierLinkNode]>,
    ) -> Result<Self, HamvError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAMV_MAGIC {
            return Err(HamvError::InvalidMagic(desc.magic));
        }
        if desc.version != HAMV_WIRE_VERSION {
            return Err(HamvError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAMV_DEFAULT_FLAGS {
            return Err(HamvError::InvalidFlags(desc.flags));
        }
        if !is_valid_hamv_profile(desc.profile_id) {
            return Err(HamvError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_links_count == 0 {
            return Err(HamvError::EmptyCarrierLinkSet);
        }
        if desc.execution_latency_ns > MAX_HAMV_LATENCY_NS {
            return Err(HamvError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAMV_LATENCY_NS,
            });
        }

        if let Some(links) = expected_links {
            if links.len() != desc.evaluated_links_count as usize {
                return Err(HamvError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hamv(links);
            if desc.carrier_merkle_root != expected_merkle {
                return Err(HamvError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hamv(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_links_count,
            [
                desc.mean_carrier_linewidth_tolerance_khz,
                desc.mean_phase_error_variance_mrad2,
                desc.mean_polarization_extinction_db_x100,
                desc.mean_doppler_tracking_residual_hz,
                desc.mean_optical_snr_margin_db_x100,
                desc.mean_heterodyne_lock_fidelity_ppm,
            ],
            desc.execution_latency_ns,
            &desc.carrier_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HamvError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hamv(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.carrier_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HamvError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hamv_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HamvError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 302 Heterodyne Carrier-Recovery & Polarization Tracking.
#[derive(Debug, Clone)]
pub struct HamvCarrierRecoveryEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HamvCarrierRecoveryEngine {
    /// Initializes a new carrier-recovery engine with genesis state root `HAMV-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAMV-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, link metrics, and aggregates means.
    pub fn step1_validate_links(
        &self,
        profile_id: u16,
        epoch: u32,
        links: &[HamvCarrierLinkNode],
    ) -> Result<HamvValidatedBatch, HamvError> {
        if !is_valid_hamv_profile(profile_id) {
            return Err(HamvError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HamvError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if links.is_empty() {
            return Err(HamvError::EmptyCarrierLinkSet);
        }

        let mut sum_lw: u64 = 0;
        let mut sum_phase_var: u64 = 0;
        let mut sum_pol_ext: u64 = 0;
        let mut sum_doppler: u64 = 0;
        let mut sum_snr: u64 = 0;
        let mut sum_lock: u64 = 0;

        for (index, link) in links.iter().enumerate() {
            if !(1..=50_000).contains(&link.carrier_linewidth_tolerance_khz) {
                return Err(HamvError::CarrierLinkOutOfBounds {
                    index,
                    field: "carrier_linewidth_tolerance_khz",
                    value: link.carrier_linewidth_tolerance_khz,
                });
            }
            if !(1..=25_000).contains(&link.phase_error_variance_mrad2) {
                return Err(HamvError::CarrierLinkOutOfBounds {
                    index,
                    field: "phase_error_variance_mrad2",
                    value: link.phase_error_variance_mrad2,
                });
            }
            if link.polarization_extinction_db_x100 > 6_000 {
                return Err(HamvError::CarrierLinkOutOfBounds {
                    index,
                    field: "polarization_extinction_db_x100",
                    value: link.polarization_extinction_db_x100,
                });
            }
            if link.polarization_extinction_db_x100 < MIN_HAMV_POLARIZATION_DB_X100 {
                return Err(HamvError::LockFidelityBelowThreshold {
                    index,
                    field: "polarization_extinction_db_x100",
                    value: link.polarization_extinction_db_x100,
                    minimum: MIN_HAMV_POLARIZATION_DB_X100,
                });
            }
            if link.doppler_tracking_residual_hz > 5_000 {
                return Err(HamvError::CarrierLinkOutOfBounds {
                    index,
                    field: "doppler_tracking_residual_hz",
                    value: link.doppler_tracking_residual_hz,
                });
            }
            if link.optical_snr_margin_db_x100 > 5_000 {
                return Err(HamvError::CarrierLinkOutOfBounds {
                    index,
                    field: "optical_snr_margin_db_x100",
                    value: link.optical_snr_margin_db_x100,
                });
            }
            if link.optical_snr_margin_db_x100 < MIN_HAMV_SNR_MARGIN_DB_X100 {
                return Err(HamvError::LockFidelityBelowThreshold {
                    index,
                    field: "optical_snr_margin_db_x100",
                    value: link.optical_snr_margin_db_x100,
                    minimum: MIN_HAMV_SNR_MARGIN_DB_X100,
                });
            }
            if link.heterodyne_lock_fidelity_ppm > 1_000_000 {
                return Err(HamvError::CarrierLinkOutOfBounds {
                    index,
                    field: "heterodyne_lock_fidelity_ppm",
                    value: link.heterodyne_lock_fidelity_ppm,
                });
            }
            if link.heterodyne_lock_fidelity_ppm < MIN_HAMV_LOCK_FIDELITY_PPM {
                return Err(HamvError::LockFidelityBelowThreshold {
                    index,
                    field: "heterodyne_lock_fidelity_ppm",
                    value: link.heterodyne_lock_fidelity_ppm,
                    minimum: MIN_HAMV_LOCK_FIDELITY_PPM,
                });
            }

            sum_lw += u64::from(link.carrier_linewidth_tolerance_khz);
            sum_phase_var += u64::from(link.phase_error_variance_mrad2);
            sum_pol_ext += u64::from(link.polarization_extinction_db_x100);
            sum_doppler += u64::from(link.doppler_tracking_residual_hz);
            sum_snr += u64::from(link.optical_snr_margin_db_x100);
            sum_lock += u64::from(link.heterodyne_lock_fidelity_ppm);
        }

        let count = links.len() as u64;
        Ok(HamvValidatedBatch {
            profile_id,
            epoch,
            evaluated_links_count: links.len() as u32,
            mean_carrier_linewidth_tolerance_khz: (sum_lw / count) as u32,
            mean_phase_error_variance_mrad2: (sum_phase_var / count) as u32,
            mean_polarization_extinction_db_x100: (sum_pol_ext / count) as u32,
            mean_doppler_tracking_residual_hz: (sum_doppler / count) as u32,
            mean_optical_snr_margin_db_x100: (sum_snr / count) as u32,
            mean_heterodyne_lock_fidelity_ppm: (sum_lock / count) as u32,
            carrier_merkle_root: derive_merkle_root_hamv(links),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HamvDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HamvValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HamvDescriptor, HamvError> {
        if execution_latency_ns > MAX_HAMV_LATENCY_NS {
            return Err(HamvError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAMV_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hamv(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_links_count,
            [
                batch.mean_carrier_linewidth_tolerance_khz,
                batch.mean_phase_error_variance_mrad2,
                batch.mean_polarization_extinction_db_x100,
                batch.mean_doppler_tracking_residual_hz,
                batch.mean_optical_snr_margin_db_x100,
                batch.mean_heterodyne_lock_fidelity_ppm,
            ],
            execution_latency_ns,
            &batch.carrier_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hamv(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.carrier_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HamvDescriptor {
            magic: HAMV_MAGIC,
            version: HAMV_WIRE_VERSION,
            flags: HAMV_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_links_count: batch.evaluated_links_count,
            mean_carrier_linewidth_tolerance_khz: batch.mean_carrier_linewidth_tolerance_khz,
            mean_phase_error_variance_mrad2: batch.mean_phase_error_variance_mrad2,
            mean_polarization_extinction_db_x100: batch.mean_polarization_extinction_db_x100,
            mean_doppler_tracking_residual_hz: batch.mean_doppler_tracking_residual_hz,
            mean_optical_snr_margin_db_x100: batch.mean_optical_snr_margin_db_x100,
            mean_heterodyne_lock_fidelity_ppm: batch.mean_heterodyne_lock_fidelity_ppm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            carrier_merkle_root: batch.carrier_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hamv_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HamvDescriptor,
        links: &[HamvCarrierLinkNode],
    ) -> Result<[u8; HAMV_DESCRIPTOR_BYTES], HamvError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HamvError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HamvDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(links))?;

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
        links: &[HamvCarrierLinkNode],
        execution_latency_ns: u64,
    ) -> Result<(HamvDescriptor, [u8; HAMV_DESCRIPTOR_BYTES]), HamvError> {
        let batch = self.step1_validate_links(profile_id, epoch, links)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, links)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a carrier-link node for unit, integration, chaos, and CLI tests.
#[must_use]
pub fn make_test_hamv_node(index: u32, epoch: u32) -> HamvCarrierLinkNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HAMVNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HamvCarrierLinkNode {
        link_id: index + 1,
        carrier_linewidth_tolerance_khz: 180 + (index * 19 + epoch * 7) % 120,
        phase_error_variance_mrad2: 45 + (index * 11 + epoch * 3) % 60,
        polarization_extinction_db_x100: 2_850 + (index * 31 + epoch * 13) % 900,
        doppler_tracking_residual_hz: 12 + (index * 5 + epoch * 2) % 40,
        optical_snr_margin_db_x100: 1_450 + (index * 23 + epoch * 17) % 600,
        heterodyne_lock_fidelity_ppm: 996_500 + (index * 17 + epoch * 5) % 3_300,
        link_spectrum_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HamvCarrierRecoveryEngine {
        HamvCarrierRecoveryEngine::new(
            blake3_hash(b"HAMV-UNIT-MAC-KEY"),
            blake3_hash(b"HAMV-UNIT-TX-HGEI"),
            blake3_hash(b"HAMV-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hamv_descriptor_layout_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HamvDescriptor>(), 240);
        let mut engine = test_engine();
        let genesis = engine.last_state_root();
        let links: Vec<HamvCarrierLinkNode> =
            (0..4).map(|idx| make_test_hamv_node(idx, 1)).collect();

        let (desc, wire) = engine
            .execute_and_latch(PROFILE_OPTICAL_COHERENT_COSTAS_LOOP, 1, &links, 518_000)
            .expect("valid Stage 302 HAMV latch must succeed");

        assert_eq!(desc.magic, HAMV_MAGIC);
        assert_eq!(desc.version, HAMV_WIRE_VERSION);
        assert_eq!(desc.flags, HAMV_DEFAULT_FLAGS);
        assert_eq!(desc.evaluated_links_count, 4);
        assert_eq!(engine.last_epoch(), 1);
        assert_eq!(engine.total_latched_frames(), 1);
        assert_ne!(engine.last_state_root(), genesis);

        let parsed = HamvDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&links))
            .expect("wire descriptor must verify against genesis state root");
        assert_eq!(parsed, desc);
    }

    #[test]
    fn hamv_rejects_low_polarization_extinction_and_slo_violation() {
        let mut engine = test_engine();
        let mut bad_links = vec![make_test_hamv_node(0, 1), make_test_hamv_node(1, 1)];
        bad_links[1].polarization_extinction_db_x100 = MIN_HAMV_POLARIZATION_DB_X100 - 1;

        let err = engine
            .execute_and_latch(
                PROFILE_STOKES_DUAL_POLARIZATION_DEMUX,
                1,
                &bad_links,
                300_000,
            )
            .expect_err("polarization extinction below threshold must fail");
        assert!(matches!(
            err,
            HamvError::LockFidelityBelowThreshold {
                index: 1,
                field: "polarization_extinction_db_x100",
                ..
            }
        ));

        let good_links = vec![make_test_hamv_node(0, 1)];
        let err_slo = engine
            .execute_and_latch(
                PROFILE_INTERPLANETARY_DOPPLER_PILOT_AIDED,
                1,
                &good_links,
                MAX_HAMV_LATENCY_NS + 1,
            )
            .expect_err("latency exceeding 10 ms SLO must fail");
        assert!(matches!(err_slo, HamvError::LatencySloExceeded { .. }));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hamv_merkle_tree_handles_odd_counts_deterministically() {
        let single = vec![make_test_hamv_node(0, 9)];
        let root_single_a = derive_merkle_root_hamv(&single);
        let root_single_b = derive_merkle_root_hamv(&single);
        assert_eq!(root_single_a, root_single_b);

        let five: Vec<HamvCarrierLinkNode> =
            (0..5).map(|idx| make_test_hamv_node(idx, 9)).collect();
        let root_five = derive_merkle_root_hamv(&five);
        assert_ne!(root_single_a, root_five);
        assert_ne!(root_five, [0u8; 32]);
    }
}
