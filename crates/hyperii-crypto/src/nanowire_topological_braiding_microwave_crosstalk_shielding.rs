#![forbid(unsafe_code)]

//! Stage 307 (`SNMZ` — ADR-538 / CONF-289 / Chapter 291):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Coplanar Microwave Crosstalk Shielding & RF Pulse Envelope Shaping Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across cryogenic RF control lines, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`SNMZ`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-SNMZ-MICROWAVE-CROSSTALK-SHIELDING-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 307 (`SNMZ`).
pub const SNMZ_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4D, 0x5A];
/// Wire protocol version for Stage 307 descriptors.
pub const SNMZ_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnmzDescriptor`].
pub const SNMZ_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 307 descriptors.
pub const SNMZ_FLAG_RF_SHIELDED: u8 = 0x01;
pub const SNMZ_FLAG_DRAG_SHAPED: u8 = 0x02;
pub const SNMZ_FLAG_IQ_CALIBRATED: u8 = 0x04;
pub const SNMZ_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNMZ_DEFAULT_FLAGS: u8 = SNMZ_FLAG_RF_SHIELDED
    | SNMZ_FLAG_DRAG_SHAPED
    | SNMZ_FLAG_IQ_CALIBRATED
    | SNMZ_FLAG_PQ_AUTHENTICATED;

/// Supported coplanar microwave shielding & RF pulse shaping profiles.
pub const PROFILE_COPLANAR_RF_DRIVE_SHIELDING: u16 = 0x0101;
pub const PROFILE_DRAG_PULSE_ENVELOPE_SHAPER: u16 = 0x0102;
pub const PROFILE_IQ_MUX_LEAKAGE_SUPPRESSION: u16 = 0x0103;

/// Maximum permitted stabilization execution latency (10.00 ms).
pub const MAX_SNMZ_LATENCY_NS: u64 = 10_000_000;
/// Minimum required microwave drive crosstalk suppression (38.00 dB = 3,800 x100).
pub const MIN_SNMZ_CROSSTALK_DB_X100: u32 = 3_800;
/// Minimum required DRAG pulse shaping fidelity (0.994000 = 994,000 ppm).
pub const MIN_SNMZ_DRAG_FIDELITY_PPM: u32 = 994_000;
/// Minimum required harmonic spurious rejection (42.00 dB = 4,200 x100).
pub const MIN_SNMZ_SPURIOUS_REJECTION_DB_X100: u32 = 4_200;
/// Minimum required microwave gate fidelity preservation (0.995000 = 995,000 ppm).
pub const MIN_SNMZ_GATE_FIDELITY_PPM: u32 = 995_000;

/// Cryptographic domain separation string for Stage 307 keyed MACs.
pub const SNMZ_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNMZ-MICROWAVE-CROSSTALK-SHIELDING-V1";

/// Error variants surfaced by Stage 307 RF shielding, serialization, and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmzError {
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
    EmptyMicrowaveLineSet,
    MicrowaveLineOutOfBounds {
        index: usize,
        field: &'static str,
        value: u32,
    },
    ShieldingBelowThreshold {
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

impl fmt::Display for SnmzError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNMZ byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNMZ magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNMZ wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNMZ flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNMZ microwave profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNMZ epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyMicrowaveLineSet => write!(f, "SNMZ microwave line set cannot be empty"),
            Self::MicrowaveLineOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNMZ line[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ShieldingBelowThreshold {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNMZ line[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNMZ execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNMZ microwave Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNMZ telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNMZ latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNMZ keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for SnmzError {}

/// Per-line cryogenic coplanar RF drive shielding & DRAG shaping telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmzMicrowaveLineNode {
    pub line_id: u32,
    pub drive_crosstalk_suppression_db_x100: u32,
    pub pulse_shaping_drag_fidelity_ppm: u32,
    pub iq_quadrature_imbalance_ppm: u32,
    pub harmonic_spurious_rejection_db_x100: u32,
    pub mux_filter_isolation_db_x100: u32,
    pub gate_infidelity_suppression_ppm: u32,
    pub line_spectrum_digest: [u8; 32],
}

impl SnmzMicrowaveLineNode {
    /// Deterministic BLAKE3 leaf hash representing this microwave control line.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNMZLEAF");
        buf[8..12].copy_from_slice(&self.line_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.drive_crosstalk_suppression_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.pulse_shaping_drag_fidelity_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.iq_quadrature_imbalance_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.harmonic_spurious_rejection_db_x100.to_le_bytes());
        buf[28..32].copy_from_slice(&self.mux_filter_isolation_db_x100.to_le_bytes());
        buf[32..36].copy_from_slice(&self.gate_infidelity_suppression_ppm.to_le_bytes());
        buf[36..68].copy_from_slice(&self.line_spectrum_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 307 (`SNMZ`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmzDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_lines_count: u32,
    pub mean_drive_crosstalk_suppression_db_x100: u32,
    pub mean_pulse_shaping_drag_fidelity_ppm: u32,
    pub mean_iq_quadrature_imbalance_ppm: u32,
    pub mean_harmonic_spurious_rejection_db_x100: u32,
    pub mean_mux_filter_isolation_db_x100: u32,
    pub mean_gate_infidelity_suppression_ppm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub microwave_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnmzDescriptor>() == SNMZ_DESCRIPTOR_BYTES);

/// Validated microwave shielding summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmzValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_lines_count: u32,
    pub mean_drive_crosstalk_suppression_db_x100: u32,
    pub mean_pulse_shaping_drag_fidelity_ppm: u32,
    pub mean_iq_quadrature_imbalance_ppm: u32,
    pub mean_harmonic_spurious_rejection_db_x100: u32,
    pub mean_mux_filter_isolation_db_x100: u32,
    pub mean_gate_infidelity_suppression_ppm: u32,
    pub microwave_merkle_root: [u8; 32],
}

/// Validates whether a microwave crosstalk shielding profile identifier is supported.
#[must_use]
pub const fn is_valid_snmz_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_COPLANAR_RF_DRIVE_SHIELDING
            | PROFILE_DRAG_PULSE_ENVELOPE_SHAPER
            | PROFILE_IQ_MUX_LEAKAGE_SUPPRESSION
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over RF line leaves.
#[must_use]
pub fn derive_merkle_root_snmz(lines: &[SnmzMicrowaveLineNode]) -> [u8; 32] {
    if lines.is_empty() {
        return blake3_hash(b"SNMZ-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = lines.iter().map(SnmzMicrowaveLineNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNMZ");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over microwave shielding means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snmz(
    profile_id: u16,
    epoch: u32,
    evaluated_lines_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    microwave_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNMZ-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_lines_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(microwave_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snmz(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    microwave_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNMZ-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(microwave_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNMZ_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snmz_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(SNMZ_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(SNMZ_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

impl SnmzDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNMZ_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNMZ_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_lines_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_drive_crosstalk_suppression_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_pulse_shaping_drag_fidelity_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_iq_quadrature_imbalance_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_harmonic_spurious_rejection_db_x100.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_mux_filter_isolation_db_x100.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_gate_infidelity_suppression_ppm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.microwave_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnmzError> {
        if bytes.len() != SNMZ_DESCRIPTOR_BYTES {
            return Err(SnmzError::InvalidLength {
                expected: SNMZ_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_lines_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_drive_crosstalk_suppression_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_pulse_shaping_drag_fidelity_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_iq_quadrature_imbalance_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_harmonic_spurious_rejection_db_x100 =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_mux_filter_isolation_db_x100 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_gate_infidelity_suppression_ppm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut microwave_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        microwave_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_lines_count,
            mean_drive_crosstalk_suppression_db_x100,
            mean_pulse_shaping_drag_fidelity_ppm,
            mean_iq_quadrature_imbalance_ppm,
            mean_harmonic_spurious_rejection_db_x100,
            mean_mux_filter_isolation_db_x100,
            mean_gate_infidelity_suppression_ppm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            microwave_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 307 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_lines: Option<&[SnmzMicrowaveLineNode]>,
    ) -> Result<Self, SnmzError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNMZ_MAGIC {
            return Err(SnmzError::InvalidMagic(desc.magic));
        }
        if desc.version != SNMZ_WIRE_VERSION {
            return Err(SnmzError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNMZ_DEFAULT_FLAGS {
            return Err(SnmzError::InvalidFlags(desc.flags));
        }
        if !is_valid_snmz_profile(desc.profile_id) {
            return Err(SnmzError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_lines_count == 0 {
            return Err(SnmzError::EmptyMicrowaveLineSet);
        }
        if desc.execution_latency_ns > MAX_SNMZ_LATENCY_NS {
            return Err(SnmzError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNMZ_LATENCY_NS,
            });
        }

        if let Some(lines) = expected_lines {
            if lines.len() != desc.evaluated_lines_count as usize {
                return Err(SnmzError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snmz(lines);
            if desc.microwave_merkle_root != expected_merkle {
                return Err(SnmzError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snmz(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_lines_count,
            [
                desc.mean_drive_crosstalk_suppression_db_x100,
                desc.mean_pulse_shaping_drag_fidelity_ppm,
                desc.mean_iq_quadrature_imbalance_ppm,
                desc.mean_harmonic_spurious_rejection_db_x100,
                desc.mean_mux_filter_isolation_db_x100,
                desc.mean_gate_infidelity_suppression_ppm,
            ],
            desc.execution_latency_ns,
            &desc.microwave_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnmzError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snmz(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.microwave_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnmzError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snmz_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnmzError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 307 Microwave Crosstalk Shielding & RF Shaping.
#[derive(Debug, Clone)]
pub struct SnmzMicrowaveShieldingEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnmzMicrowaveShieldingEngine {
    /// Initializes a new microwave shielding engine with genesis state root `SNMZ-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNMZ-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, RF shielding thresholds, and aggregates means.
    pub fn step1_validate_lines(
        &self,
        profile_id: u16,
        epoch: u32,
        lines: &[SnmzMicrowaveLineNode],
    ) -> Result<SnmzValidatedBatch, SnmzError> {
        if !is_valid_snmz_profile(profile_id) {
            return Err(SnmzError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnmzError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if lines.is_empty() {
            return Err(SnmzError::EmptyMicrowaveLineSet);
        }

        let mut sum_xtalk: u64 = 0;
        let mut sum_drag: u64 = 0;
        let mut sum_iq: u64 = 0;
        let mut sum_spurious: u64 = 0;
        let mut sum_mux: u64 = 0;
        let mut sum_gate: u64 = 0;

        for (index, line) in lines.iter().enumerate() {
            if line.drive_crosstalk_suppression_db_x100 > 12_000 {
                return Err(SnmzError::MicrowaveLineOutOfBounds {
                    index,
                    field: "drive_crosstalk_suppression_db_x100",
                    value: line.drive_crosstalk_suppression_db_x100,
                });
            }
            if line.drive_crosstalk_suppression_db_x100 < MIN_SNMZ_CROSSTALK_DB_X100 {
                return Err(SnmzError::ShieldingBelowThreshold {
                    index,
                    field: "drive_crosstalk_suppression_db_x100",
                    value: line.drive_crosstalk_suppression_db_x100,
                    minimum: MIN_SNMZ_CROSSTALK_DB_X100,
                });
            }
            if line.pulse_shaping_drag_fidelity_ppm > 1_000_000 {
                return Err(SnmzError::MicrowaveLineOutOfBounds {
                    index,
                    field: "pulse_shaping_drag_fidelity_ppm",
                    value: line.pulse_shaping_drag_fidelity_ppm,
                });
            }
            if line.pulse_shaping_drag_fidelity_ppm < MIN_SNMZ_DRAG_FIDELITY_PPM {
                return Err(SnmzError::ShieldingBelowThreshold {
                    index,
                    field: "pulse_shaping_drag_fidelity_ppm",
                    value: line.pulse_shaping_drag_fidelity_ppm,
                    minimum: MIN_SNMZ_DRAG_FIDELITY_PPM,
                });
            }
            if !(1..=5_000).contains(&line.iq_quadrature_imbalance_ppm) {
                return Err(SnmzError::MicrowaveLineOutOfBounds {
                    index,
                    field: "iq_quadrature_imbalance_ppm",
                    value: line.iq_quadrature_imbalance_ppm,
                });
            }
            if line.harmonic_spurious_rejection_db_x100 > 12_000 {
                return Err(SnmzError::MicrowaveLineOutOfBounds {
                    index,
                    field: "harmonic_spurious_rejection_db_x100",
                    value: line.harmonic_spurious_rejection_db_x100,
                });
            }
            if line.harmonic_spurious_rejection_db_x100 < MIN_SNMZ_SPURIOUS_REJECTION_DB_X100 {
                return Err(SnmzError::ShieldingBelowThreshold {
                    index,
                    field: "harmonic_spurious_rejection_db_x100",
                    value: line.harmonic_spurious_rejection_db_x100,
                    minimum: MIN_SNMZ_SPURIOUS_REJECTION_DB_X100,
                });
            }
            if !(3_000..=12_000).contains(&line.mux_filter_isolation_db_x100) {
                return Err(SnmzError::MicrowaveLineOutOfBounds {
                    index,
                    field: "mux_filter_isolation_db_x100",
                    value: line.mux_filter_isolation_db_x100,
                });
            }
            if line.gate_infidelity_suppression_ppm > 1_000_000 {
                return Err(SnmzError::MicrowaveLineOutOfBounds {
                    index,
                    field: "gate_infidelity_suppression_ppm",
                    value: line.gate_infidelity_suppression_ppm,
                });
            }
            if line.gate_infidelity_suppression_ppm < MIN_SNMZ_GATE_FIDELITY_PPM {
                return Err(SnmzError::ShieldingBelowThreshold {
                    index,
                    field: "gate_infidelity_suppression_ppm",
                    value: line.gate_infidelity_suppression_ppm,
                    minimum: MIN_SNMZ_GATE_FIDELITY_PPM,
                });
            }

            sum_xtalk += u64::from(line.drive_crosstalk_suppression_db_x100);
            sum_drag += u64::from(line.pulse_shaping_drag_fidelity_ppm);
            sum_iq += u64::from(line.iq_quadrature_imbalance_ppm);
            sum_spurious += u64::from(line.harmonic_spurious_rejection_db_x100);
            sum_mux += u64::from(line.mux_filter_isolation_db_x100);
            sum_gate += u64::from(line.gate_infidelity_suppression_ppm);
        }

        let count = lines.len() as u64;
        Ok(SnmzValidatedBatch {
            profile_id,
            epoch,
            evaluated_lines_count: lines.len() as u32,
            mean_drive_crosstalk_suppression_db_x100: (sum_xtalk / count) as u32,
            mean_pulse_shaping_drag_fidelity_ppm: (sum_drag / count) as u32,
            mean_iq_quadrature_imbalance_ppm: (sum_iq / count) as u32,
            mean_harmonic_spurious_rejection_db_x100: (sum_spurious / count) as u32,
            mean_mux_filter_isolation_db_x100: (sum_mux / count) as u32,
            mean_gate_infidelity_suppression_ppm: (sum_gate / count) as u32,
            microwave_merkle_root: derive_merkle_root_snmz(lines),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnmzDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnmzValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnmzDescriptor, SnmzError> {
        if execution_latency_ns > MAX_SNMZ_LATENCY_NS {
            return Err(SnmzError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNMZ_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snmz(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_lines_count,
            [
                batch.mean_drive_crosstalk_suppression_db_x100,
                batch.mean_pulse_shaping_drag_fidelity_ppm,
                batch.mean_iq_quadrature_imbalance_ppm,
                batch.mean_harmonic_spurious_rejection_db_x100,
                batch.mean_mux_filter_isolation_db_x100,
                batch.mean_gate_infidelity_suppression_ppm,
            ],
            execution_latency_ns,
            &batch.microwave_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snmz(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.microwave_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnmzDescriptor {
            magic: SNMZ_MAGIC,
            version: SNMZ_WIRE_VERSION,
            flags: SNMZ_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_lines_count: batch.evaluated_lines_count,
            mean_drive_crosstalk_suppression_db_x100: batch
                .mean_drive_crosstalk_suppression_db_x100,
            mean_pulse_shaping_drag_fidelity_ppm: batch.mean_pulse_shaping_drag_fidelity_ppm,
            mean_iq_quadrature_imbalance_ppm: batch.mean_iq_quadrature_imbalance_ppm,
            mean_harmonic_spurious_rejection_db_x100: batch
                .mean_harmonic_spurious_rejection_db_x100,
            mean_mux_filter_isolation_db_x100: batch.mean_mux_filter_isolation_db_x100,
            mean_gate_infidelity_suppression_ppm: batch.mean_gate_infidelity_suppression_ppm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            microwave_merkle_root: batch.microwave_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snmz_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnmzDescriptor,
        lines: &[SnmzMicrowaveLineNode],
    ) -> Result<[u8; SNMZ_DESCRIPTOR_BYTES], SnmzError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnmzError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnmzDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(lines))?;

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
        lines: &[SnmzMicrowaveLineNode],
        execution_latency_ns: u64,
    ) -> Result<(SnmzDescriptor, [u8; SNMZ_DESCRIPTOR_BYTES]), SnmzError> {
        let batch = self.step1_validate_lines(profile_id, epoch, lines)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, lines)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a microwave RF line node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snmz_node(index: u32, epoch: u32) -> SnmzMicrowaveLineNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNMZNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnmzMicrowaveLineNode {
        line_id: index + 1,
        drive_crosstalk_suppression_db_x100: 5_480 + (index * 29 + epoch * 11) % 1_100,
        pulse_shaping_drag_fidelity_ppm: 998_100 + (index * 17 + epoch * 7) % 1_750,
        iq_quadrature_imbalance_ppm: 180 + (index * 19 + epoch * 5) % 450,
        harmonic_spurious_rejection_db_x100: 6_150 + (index * 37 + epoch * 13) % 1_300,
        mux_filter_isolation_db_x100: 4_920 + (index * 31 + epoch * 9) % 1_200,
        gate_infidelity_suppression_ppm: 998_500 + (index * 13 + epoch * 5) % 1_400,
        line_spectrum_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnmzMicrowaveShieldingEngine {
        SnmzMicrowaveShieldingEngine::new(
            blake3_hash(b"SNMZ-UNIT-MAC-KEY"),
            blake3_hash(b"SNMZ-UNIT-TX-HGEI"),
            blake3_hash(b"SNMZ-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snmz_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnmzDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_COPLANAR_RF_DRIVE_SHIELDING,
            PROFILE_DRAG_PULSE_ENVELOPE_SHAPER,
            PROFILE_IQ_MUX_LEAKAGE_SUPPRESSION,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let lines: Vec<SnmzMicrowaveLineNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snmz_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNMZ_LATENCY_NS
            } else {
                365_000 + (step as u64) * 40_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &lines, latency)
                .expect("valid Stage 307 SNMZ latch must succeed");
            assert_eq!(desc.magic, SNMZ_MAGIC);
            assert_eq!(desc.version, SNMZ_WIRE_VERSION);
            assert_eq!(desc.flags, SNMZ_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnmzDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&lines))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snmz_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_lines(0x5555, 1, &[make_test_snmz_node(0, 1)]),
            Err(SnmzError::UnknownProfile(0x5555))
        ));
        assert!(matches!(
            engine.step1_validate_lines(PROFILE_COPLANAR_RF_DRIVE_SHIELDING, 1, &[]),
            Err(SnmzError::EmptyMicrowaveLineSet)
        ));

        let mut low_xtalk = vec![make_test_snmz_node(0, 1), make_test_snmz_node(1, 1)];
        low_xtalk[1].drive_crosstalk_suppression_db_x100 = MIN_SNMZ_CROSSTALK_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_DRAG_PULSE_ENVELOPE_SHAPER, 1, &low_xtalk, 140_000),
            Err(SnmzError::ShieldingBelowThreshold {
                index: 1,
                field: "drive_crosstalk_suppression_db_x100",
                ..
            })
        ));

        let mut low_drag = vec![make_test_snmz_node(0, 1)];
        low_drag[0].pulse_shaping_drag_fidelity_ppm = MIN_SNMZ_DRAG_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_IQ_MUX_LEAKAGE_SUPPRESSION, 1, &low_drag, 140_000),
            Err(SnmzError::ShieldingBelowThreshold {
                field: "pulse_shaping_drag_fidelity_ppm",
                ..
            })
        ));

        let mut high_iq = vec![make_test_snmz_node(0, 1)];
        high_iq[0].iq_quadrature_imbalance_ppm = 5_001;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_IQ_MUX_LEAKAGE_SUPPRESSION, 1, &high_iq, 140_000),
            Err(SnmzError::MicrowaveLineOutOfBounds {
                field: "iq_quadrature_imbalance_ppm",
                ..
            })
        ));

        let good = vec![make_test_snmz_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_COPLANAR_RF_DRIVE_SHIELDING,
                1,
                &good,
                MAX_SNMZ_LATENCY_NS + 1
            ),
            Err(SnmzError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnmzDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnmzError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snmz_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snmz_node(0, 6)];
        assert_eq!(
            derive_merkle_root_snmz(&single),
            derive_merkle_root_snmz(&single)
        );
        let five: Vec<SnmzMicrowaveLineNode> =
            (0..5).map(|idx| make_test_snmz_node(idx, 6)).collect();
        let eight: Vec<SnmzMicrowaveLineNode> =
            (0..8).map(|idx| make_test_snmz_node(idx, 6)).collect();
        let r5 = derive_merkle_root_snmz(&five);
        let r8 = derive_merkle_root_snmz(&eight);
        assert_ne!(r5, derive_merkle_root_snmz(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);
    }
}
