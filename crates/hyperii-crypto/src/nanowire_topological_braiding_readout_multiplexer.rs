#![forbid(unsafe_code)]

//! Stage 319 (`SNQR` — ADR-550 / CONF-301 / Chapter 303):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Quantum Readout Resonator Multiplexing & Josephson Parametric Gain
//! Calibration Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across readout resonator channels, a fixed 240-byte zero-padding
//! `#[repr(C)]` wire descriptor (`SNQR`), keyed BLAKE3 authentication bound to
//! `HYPERII-V3-SNQR-READOUT-MULTIPLEXER-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 319 (`SNQR`).
pub const SNQR_MAGIC: [u8; 4] = [0x53, 0x4E, 0x51, 0x52];
/// Wire protocol version for Stage 319 descriptors.
pub const SNQR_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnqrDescriptor`].
pub const SNQR_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 319 descriptors.
pub const SNQR_FLAG_RESONATOR_LOCKED: u8 = 0x01;
pub const SNQR_FLAG_TWPA_GAIN_CALIBRATED: u8 = 0x02;
pub const SNQR_FLAG_SYNDROME_DISCRIMINATED: u8 = 0x04;
pub const SNQR_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNQR_DEFAULT_FLAGS: u8 = SNQR_FLAG_RESONATOR_LOCKED
    | SNQR_FLAG_TWPA_GAIN_CALIBRATED
    | SNQR_FLAG_SYNDROME_DISCRIMINATED
    | SNQR_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic readout resonator multiplexing & parametric gain profiles.
pub const PROFILE_CRYO_FREQUENCY_MULTIPLEXED_READOUT: u16 = 0x0101;
pub const PROFILE_TWPA_QUANTUM_LIMITED_AMPLIFICATION: u16 = 0x0102;
pub const PROFILE_FAST_DISPERSIVE_SYNDROME_DISCRIMINATION: u16 = 0x0103;

/// Maximum permitted readout multiplexer execution latency (10.00 ms).
pub const MAX_SNQR_LATENCY_NS: u64 = 10_000_000;
/// Minimum required resonator readout assignment fidelity (0.995000 = 995,000 ppm).
pub const MIN_SNQR_READOUT_FIDELITY_PPM: u32 = 995_000;
/// Minimum required Josephson parametric gain margin (20.00 dB = 2,000 x100).
pub const MIN_SNQR_PARAMETRIC_GAIN_DB_X100: u32 = 2_000;
/// Minimum required frequency-multiplexed channel isolation (28.00 dB = 2,800 x100).
pub const MIN_SNQR_MUX_ISOLATION_DB_X100: u32 = 2_800;
/// Minimum required readout chain quantum efficiency (0.940000 = 940,000 ppm).
pub const MIN_SNQR_QUANTUM_EFFICIENCY_PPM: u32 = 940_000;

/// Cryptographic domain separation string for Stage 319 keyed MACs.
pub const SNQR_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNQR-READOUT-MULTIPLEXER-V1";

/// Error variants surfaced by Stage 319 readout multiplexer synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnqrError {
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
    EmptyReadoutResonatorSet,
    ResonatorOutOfBounds {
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

impl fmt::Display for SnqrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNQR byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNQR magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNQR wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNQR flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNQR readout profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNQR epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyReadoutResonatorSet => {
                write!(f, "SNQR readout resonator set cannot be empty")
            }
            Self::ResonatorOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNQR resonator[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNQR resonator[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNQR execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNQR resonator Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNQR telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNQR latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNQR keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for SnqrError {}

/// Per-channel readout resonator & Josephson parametric amplification telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnqrReadoutNode {
    pub resonator_channel_id: u32,
    pub resonator_readout_fidelity_ppm: u32,
    pub parametric_gain_margin_db_x100: u32,
    pub frequency_mux_isolation_db_x100: u32,
    pub quantum_efficiency_ppm: u32,
    pub dispersive_shift_khz: u32,
    pub snspd_readout_jitter_ps: u32,
    pub resonator_calibration_digest: [u8; 32],
}

impl SnqrReadoutNode {
    /// Deterministic BLAKE3 leaf hash representing this readout resonator channel.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNQRLEAF");
        buf[8..12].copy_from_slice(&self.resonator_channel_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.resonator_readout_fidelity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.parametric_gain_margin_db_x100.to_le_bytes());
        buf[20..24].copy_from_slice(&self.frequency_mux_isolation_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.quantum_efficiency_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.dispersive_shift_khz.to_le_bytes());
        buf[32..36].copy_from_slice(&self.snspd_readout_jitter_ps.to_le_bytes());
        buf[36..68].copy_from_slice(&self.resonator_calibration_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 319 (`SNQR`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnqrDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_resonators_count: u32,
    pub mean_resonator_readout_fidelity_ppm: u32,
    pub mean_parametric_gain_margin_db_x100: u32,
    pub mean_frequency_mux_isolation_db_x100: u32,
    pub mean_quantum_efficiency_ppm: u32,
    pub mean_dispersive_shift_khz: u32,
    pub mean_snspd_readout_jitter_ps: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub resonator_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnqrDescriptor>() == SNQR_DESCRIPTOR_BYTES);

/// Validated readout resonator batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnqrValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_resonators_count: u32,
    pub mean_resonator_readout_fidelity_ppm: u32,
    pub mean_parametric_gain_margin_db_x100: u32,
    pub mean_frequency_mux_isolation_db_x100: u32,
    pub mean_quantum_efficiency_ppm: u32,
    pub mean_dispersive_shift_khz: u32,
    pub mean_snspd_readout_jitter_ps: u32,
    pub resonator_merkle_root: [u8; 32],
}

/// Validates whether a Stage 319 readout multiplexer profile identifier is supported.
#[must_use]
pub const fn is_valid_snqr_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_CRYO_FREQUENCY_MULTIPLEXED_READOUT
            | PROFILE_TWPA_QUANTUM_LIMITED_AMPLIFICATION
            | PROFILE_FAST_DISPERSIVE_SYNDROME_DISCRIMINATION
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over readout resonators.
#[must_use]
pub fn derive_merkle_root_snqr(resonators: &[SnqrReadoutNode]) -> [u8; 32] {
    if resonators.is_empty() {
        return blake3_hash(b"SNQR-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = resonators.iter().map(SnqrReadoutNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNQR");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over readout resonator means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snqr(
    profile_id: u16,
    epoch: u32,
    evaluated_resonators_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    resonator_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNQR-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_resonators_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(resonator_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snqr(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    resonator_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNQR-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(resonator_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNQR_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snqr_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(SNQR_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(SNQR_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

fn check_snqr_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_bound: u32,
) -> Result<(), SnqrError> {
    if value > max_bound {
        return Err(SnqrError::ResonatorOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnqrError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnqrDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNQR_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNQR_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_resonators_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_resonator_readout_fidelity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_parametric_gain_margin_db_x100.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_frequency_mux_isolation_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_quantum_efficiency_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_dispersive_shift_khz.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_snspd_readout_jitter_ps.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.resonator_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnqrError> {
        if bytes.len() != SNQR_DESCRIPTOR_BYTES {
            return Err(SnqrError::InvalidLength {
                expected: SNQR_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_resonators_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_resonator_readout_fidelity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_parametric_gain_margin_db_x100 =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_frequency_mux_isolation_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_quantum_efficiency_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_dispersive_shift_khz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_snspd_readout_jitter_ps =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut resonator_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        resonator_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_resonators_count,
            mean_resonator_readout_fidelity_ppm,
            mean_parametric_gain_margin_db_x100,
            mean_frequency_mux_isolation_db_x100,
            mean_quantum_efficiency_ppm,
            mean_dispersive_shift_khz,
            mean_snspd_readout_jitter_ps,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            resonator_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 319 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_resonators: Option<&[SnqrReadoutNode]>,
    ) -> Result<Self, SnqrError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNQR_MAGIC {
            return Err(SnqrError::InvalidMagic(desc.magic));
        }
        if desc.version != SNQR_WIRE_VERSION {
            return Err(SnqrError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNQR_DEFAULT_FLAGS {
            return Err(SnqrError::InvalidFlags(desc.flags));
        }
        if !is_valid_snqr_profile(desc.profile_id) {
            return Err(SnqrError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_resonators_count == 0 {
            return Err(SnqrError::EmptyReadoutResonatorSet);
        }
        if desc.execution_latency_ns > MAX_SNQR_LATENCY_NS {
            return Err(SnqrError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNQR_LATENCY_NS,
            });
        }

        if let Some(resonators) = expected_resonators {
            if resonators.len() != desc.evaluated_resonators_count as usize {
                return Err(SnqrError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snqr(resonators);
            if desc.resonator_merkle_root != expected_merkle {
                return Err(SnqrError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snqr(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_resonators_count,
            [
                desc.mean_resonator_readout_fidelity_ppm,
                desc.mean_parametric_gain_margin_db_x100,
                desc.mean_frequency_mux_isolation_db_x100,
                desc.mean_quantum_efficiency_ppm,
                desc.mean_dispersive_shift_khz,
                desc.mean_snspd_readout_jitter_ps,
            ],
            desc.execution_latency_ns,
            &desc.resonator_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnqrError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snqr(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.resonator_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnqrError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snqr_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnqrError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 319 Quantum Readout Multiplexer & Parametric Gain Engine.
#[derive(Debug, Clone)]
pub struct SnqrReadoutMultiplexerEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnqrReadoutMultiplexerEngine {
    /// Initializes a new readout multiplexer engine with genesis root `SNQR-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNQR-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, readout bounds, and aggregates means.
    pub fn step1_validate_resonators(
        &self,
        profile_id: u16,
        epoch: u32,
        resonators: &[SnqrReadoutNode],
    ) -> Result<SnqrValidatedBatch, SnqrError> {
        if !is_valid_snqr_profile(profile_id) {
            return Err(SnqrError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnqrError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if resonators.is_empty() {
            return Err(SnqrError::EmptyReadoutResonatorSet);
        }

        let mut sum_fidelity: u64 = 0;
        let mut sum_gain: u64 = 0;
        let mut sum_isolation: u64 = 0;
        let mut sum_efficiency: u64 = 0;
        let mut sum_shift: u64 = 0;
        let mut sum_jitter: u64 = 0;

        for (index, res) in resonators.iter().enumerate() {
            check_snqr_min_bound(
                index,
                "resonator_readout_fidelity_ppm",
                res.resonator_readout_fidelity_ppm,
                MIN_SNQR_READOUT_FIDELITY_PPM,
                1_000_000,
            )?;
            check_snqr_min_bound(
                index,
                "parametric_gain_margin_db_x100",
                res.parametric_gain_margin_db_x100,
                MIN_SNQR_PARAMETRIC_GAIN_DB_X100,
                4_500,
            )?;
            check_snqr_min_bound(
                index,
                "frequency_mux_isolation_db_x100",
                res.frequency_mux_isolation_db_x100,
                MIN_SNQR_MUX_ISOLATION_DB_X100,
                6_000,
            )?;
            check_snqr_min_bound(
                index,
                "quantum_efficiency_ppm",
                res.quantum_efficiency_ppm,
                MIN_SNQR_QUANTUM_EFFICIENCY_PPM,
                1_000_000,
            )?;
            if !(500..=15_000).contains(&res.dispersive_shift_khz) {
                return Err(SnqrError::ResonatorOutOfBounds {
                    index,
                    field: "dispersive_shift_khz",
                    value: res.dispersive_shift_khz,
                });
            }
            if !(5..=250).contains(&res.snspd_readout_jitter_ps) {
                return Err(SnqrError::ResonatorOutOfBounds {
                    index,
                    field: "snspd_readout_jitter_ps",
                    value: res.snspd_readout_jitter_ps,
                });
            }

            sum_fidelity += u64::from(res.resonator_readout_fidelity_ppm);
            sum_gain += u64::from(res.parametric_gain_margin_db_x100);
            sum_isolation += u64::from(res.frequency_mux_isolation_db_x100);
            sum_efficiency += u64::from(res.quantum_efficiency_ppm);
            sum_shift += u64::from(res.dispersive_shift_khz);
            sum_jitter += u64::from(res.snspd_readout_jitter_ps);
        }

        let count = resonators.len() as u64;
        Ok(SnqrValidatedBatch {
            profile_id,
            epoch,
            evaluated_resonators_count: resonators.len() as u32,
            mean_resonator_readout_fidelity_ppm: (sum_fidelity / count) as u32,
            mean_parametric_gain_margin_db_x100: (sum_gain / count) as u32,
            mean_frequency_mux_isolation_db_x100: (sum_isolation / count) as u32,
            mean_quantum_efficiency_ppm: (sum_efficiency / count) as u32,
            mean_dispersive_shift_khz: (sum_shift / count) as u32,
            mean_snspd_readout_jitter_ps: (sum_jitter / count) as u32,
            resonator_merkle_root: derive_merkle_root_snqr(resonators),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnqrDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnqrValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnqrDescriptor, SnqrError> {
        if execution_latency_ns > MAX_SNQR_LATENCY_NS {
            return Err(SnqrError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNQR_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snqr(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_resonators_count,
            [
                batch.mean_resonator_readout_fidelity_ppm,
                batch.mean_parametric_gain_margin_db_x100,
                batch.mean_frequency_mux_isolation_db_x100,
                batch.mean_quantum_efficiency_ppm,
                batch.mean_dispersive_shift_khz,
                batch.mean_snspd_readout_jitter_ps,
            ],
            execution_latency_ns,
            &batch.resonator_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snqr(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.resonator_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnqrDescriptor {
            magic: SNQR_MAGIC,
            version: SNQR_WIRE_VERSION,
            flags: SNQR_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_resonators_count: batch.evaluated_resonators_count,
            mean_resonator_readout_fidelity_ppm: batch.mean_resonator_readout_fidelity_ppm,
            mean_parametric_gain_margin_db_x100: batch.mean_parametric_gain_margin_db_x100,
            mean_frequency_mux_isolation_db_x100: batch.mean_frequency_mux_isolation_db_x100,
            mean_quantum_efficiency_ppm: batch.mean_quantum_efficiency_ppm,
            mean_dispersive_shift_khz: batch.mean_dispersive_shift_khz,
            mean_snspd_readout_jitter_ps: batch.mean_snspd_readout_jitter_ps,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            resonator_merkle_root: batch.resonator_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snqr_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnqrDescriptor,
        resonators: &[SnqrReadoutNode],
    ) -> Result<[u8; SNQR_DESCRIPTOR_BYTES], SnqrError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnqrError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified = SnqrDescriptor::verify_bytes(
            &wire,
            &self.mac_key,
            &self.last_state_root,
            Some(resonators),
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
        resonators: &[SnqrReadoutNode],
        execution_latency_ns: u64,
    ) -> Result<(SnqrDescriptor, [u8; SNQR_DESCRIPTOR_BYTES]), SnqrError> {
        let batch = self.step1_validate_resonators(profile_id, epoch, resonators)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, resonators)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a readout resonator node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snqr_node(index: u32, epoch: u32) -> SnqrReadoutNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNQRNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnqrReadoutNode {
        resonator_channel_id: index + 1,
        resonator_readout_fidelity_ppm: 997_800 + (index * 17 + epoch * 7) % 2_000,
        parametric_gain_margin_db_x100: 2_450 + (index * 43 + epoch * 19) % 850,
        frequency_mux_isolation_db_x100: 3_420 + (index * 61 + epoch * 23) % 980,
        quantum_efficiency_ppm: 968_000 + (index * 29 + epoch * 11) % 28_000,
        dispersive_shift_khz: 2_800 + (index * 145 + epoch * 65) % 3_200,
        snspd_readout_jitter_ps: 18 + (index * 5 + epoch * 3) % 45,
        resonator_calibration_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnqrReadoutMultiplexerEngine {
        SnqrReadoutMultiplexerEngine::new(
            blake3_hash(b"SNQR-UNIT-MAC-KEY"),
            blake3_hash(b"SNQR-UNIT-TX-HGEI"),
            blake3_hash(b"SNQR-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snqr_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnqrDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_CRYO_FREQUENCY_MULTIPLEXED_READOUT,
            PROFILE_TWPA_QUANTUM_LIMITED_AMPLIFICATION,
            PROFILE_FAST_DISPERSIVE_SYNDROME_DISCRIMINATION,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let resonators: Vec<SnqrReadoutNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snqr_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNQR_LATENCY_NS
            } else {
                295_000 + (step as u64) * 35_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &resonators, latency)
                .expect("valid Stage 319 SNQR latch must succeed");
            assert_eq!(desc.magic, SNQR_MAGIC);
            assert_eq!(desc.version, SNQR_WIRE_VERSION);
            assert_eq!(desc.flags, SNQR_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed = SnqrDescriptor::verify_bytes(
                &wire,
                &engine.mac_key(),
                &prev_root,
                Some(&resonators),
            )
            .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snqr_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_resonators(0xAAAA, 1, &[make_test_snqr_node(0, 1)]),
            Err(SnqrError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_resonators(PROFILE_CRYO_FREQUENCY_MULTIPLEXED_READOUT, 1, &[]),
            Err(SnqrError::EmptyReadoutResonatorSet)
        ));

        let mut low_fid = vec![make_test_snqr_node(0, 1), make_test_snqr_node(1, 1)];
        low_fid[1].resonator_readout_fidelity_ppm = MIN_SNQR_READOUT_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_TWPA_QUANTUM_LIMITED_AMPLIFICATION,
                1,
                &low_fid,
                140_000
            ),
            Err(SnqrError::ThresholdBelowMinimum {
                index: 1,
                field: "resonator_readout_fidelity_ppm",
                ..
            })
        ));

        let mut low_gain = vec![make_test_snqr_node(0, 1)];
        low_gain[0].parametric_gain_margin_db_x100 = MIN_SNQR_PARAMETRIC_GAIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_FAST_DISPERSIVE_SYNDROME_DISCRIMINATION,
                1,
                &low_gain,
                140_000
            ),
            Err(SnqrError::ThresholdBelowMinimum {
                field: "parametric_gain_margin_db_x100",
                ..
            })
        ));

        let mut high_jitter = vec![make_test_snqr_node(0, 1)];
        high_jitter[0].snspd_readout_jitter_ps = 251;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_FAST_DISPERSIVE_SYNDROME_DISCRIMINATION,
                1,
                &high_jitter,
                140_000
            ),
            Err(SnqrError::ResonatorOutOfBounds {
                field: "snspd_readout_jitter_ps",
                ..
            })
        ));

        let good = vec![make_test_snqr_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_CRYO_FREQUENCY_MULTIPLEXED_READOUT,
                1,
                &good,
                MAX_SNQR_LATENCY_NS + 1
            ),
            Err(SnqrError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnqrDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnqrError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snqr_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snqr_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snqr(&single),
            derive_merkle_root_snqr(&single)
        );
        let five: Vec<SnqrReadoutNode> = (0..5).map(|idx| make_test_snqr_node(idx, 3)).collect();
        let eight: Vec<SnqrReadoutNode> = (0..8).map(|idx| make_test_snqr_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snqr(&five);
        let r8 = derive_merkle_root_snqr(&eight);
        assert_ne!(r5, derive_merkle_root_snqr(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(
            derive_merkle_root_snqr(&reversed),
            r5,
            "SNQR Merkle root must be order-sensitive"
        );
        assert_eq!(
            derive_merkle_root_snqr(&[]),
            blake3_hash(b"SNQR-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snqr_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        // Check every single field's lower & upper bounds
        let mut n = make_test_snqr_node(0, 1);
        n.resonator_readout_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_resonators(PROFILE_CRYO_FREQUENCY_MULTIPLEXED_READOUT, 1, &[n]),
            Err(SnqrError::ResonatorOutOfBounds {
                field: "resonator_readout_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_snqr_node(0, 1);
        n.parametric_gain_margin_db_x100 = 4_501;
        assert!(matches!(
            engine.step1_validate_resonators(PROFILE_CRYO_FREQUENCY_MULTIPLEXED_READOUT, 1, &[n]),
            Err(SnqrError::ResonatorOutOfBounds {
                field: "parametric_gain_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_snqr_node(0, 1);
        n.frequency_mux_isolation_db_x100 = MIN_SNQR_MUX_ISOLATION_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_resonators(
                PROFILE_CRYO_FREQUENCY_MULTIPLEXED_READOUT,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnqrError::ThresholdBelowMinimum {
                field: "frequency_mux_isolation_db_x100",
                ..
            })
        ));
        n.frequency_mux_isolation_db_x100 = 6_001;
        assert!(matches!(
            engine.step1_validate_resonators(
                PROFILE_CRYO_FREQUENCY_MULTIPLEXED_READOUT,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnqrError::ResonatorOutOfBounds {
                field: "frequency_mux_isolation_db_x100",
                ..
            })
        ));

        let mut n = make_test_snqr_node(0, 1);
        n.quantum_efficiency_ppm = MIN_SNQR_QUANTUM_EFFICIENCY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_resonators(
                PROFILE_CRYO_FREQUENCY_MULTIPLEXED_READOUT,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnqrError::ThresholdBelowMinimum {
                field: "quantum_efficiency_ppm",
                ..
            })
        ));
        n.quantum_efficiency_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_resonators(
                PROFILE_CRYO_FREQUENCY_MULTIPLEXED_READOUT,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnqrError::ResonatorOutOfBounds {
                field: "quantum_efficiency_ppm",
                ..
            })
        ));

        let mut n = make_test_snqr_node(0, 1);
        n.dispersive_shift_khz = 499;
        assert!(matches!(
            engine.step1_validate_resonators(
                PROFILE_CRYO_FREQUENCY_MULTIPLEXED_READOUT,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnqrError::ResonatorOutOfBounds {
                field: "dispersive_shift_khz",
                ..
            })
        ));
        n.dispersive_shift_khz = 15_001;
        assert!(matches!(
            engine.step1_validate_resonators(
                PROFILE_CRYO_FREQUENCY_MULTIPLEXED_READOUT,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnqrError::ResonatorOutOfBounds {
                field: "dispersive_shift_khz",
                ..
            })
        ));

        let mut n = make_test_snqr_node(0, 1);
        n.snspd_readout_jitter_ps = 4;
        assert!(matches!(
            engine.step1_validate_resonators(PROFILE_CRYO_FREQUENCY_MULTIPLEXED_READOUT, 1, &[n]),
            Err(SnqrError::ResonatorOutOfBounds {
                field: "snspd_readout_jitter_ps",
                ..
            })
        ));

        // Exact 240-byte wire layout check
        let nodes = vec![make_test_snqr_node(0, 1), make_test_snqr_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_TWPA_QUANTUM_LIMITED_AMPLIFICATION,
                1,
                &nodes,
                250_000,
            )
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNQR");
        assert_eq!(wire[4], SNQR_WIRE_VERSION);
        assert_eq!(wire[5], SNQR_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_TWPA_QUANTUM_LIMITED_AMPLIFICATION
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
            250_000
        );
        assert_eq!(&wire[112..144], &desc.resonator_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnqrDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_resonators must succeed"),
            desc
        );
    }
}
