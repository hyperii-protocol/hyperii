#![forbid(unsafe_code)]

//! Stage 316 (`HANE` — ADR-547 / CONF-298 / Chapter 300):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Autonomous Planetary Occultation Radiation-Hardened ECC Scrubbing
//! & Key-Zeroization Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across radiation-hardened memory banks, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`HANE`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-HANE-RADIATION-SCRUBBING-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 316 (`HANE`).
pub const HANE_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x45];
/// Wire protocol version for Stage 316 descriptors.
pub const HANE_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaneDescriptor`].
pub const HANE_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 316 descriptors.
pub const HANE_FLAG_TMR_SCRUBBED: u8 = 0x01;
pub const HANE_FLAG_SEU_CORRECTED: u8 = 0x02;
pub const HANE_FLAG_KEY_ROTATED: u8 = 0x04;
pub const HANE_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANE_DEFAULT_FLAGS: u8 = HANE_FLAG_TMR_SCRUBBED
    | HANE_FLAG_SEU_CORRECTED
    | HANE_FLAG_KEY_ROTATED
    | HANE_FLAG_PQ_AUTHENTICATED;

/// Supported radiation-hardened ECC scrubbing & ephemeral key-rotation profiles.
pub const PROFILE_TMR_OCCULTATION_MEMORY_SCRUB: u16 = 0x0201;
pub const PROFILE_SEU_REED_SOLOMON_RECOVERY: u16 = 0x0202;
pub const PROFILE_RADIATION_STORM_KEY_ZEROIZATION: u16 = 0x0203;

/// Maximum permitted radiation scrubbing orchestration latency (10.00 ms).
pub const MAX_HANE_LATENCY_NS: u64 = 10_000_000;
/// Minimum required TMR memory scrub integrity (0.996000 = 996,000 ppm).
pub const MIN_HANE_SCRUB_INTEGRITY_PPM: u32 = 996_000;
/// Minimum required single-event upset bit-rot correction (0.995000 = 995,000 ppm).
pub const MIN_HANE_SEU_CORRECTION_PPM: u32 = 995_000;
/// Minimum required ephemeral key ratchet continuity (0.994000 = 994,000 ppm).
pub const MIN_HANE_RATCHET_CONTINUITY_PPM: u32 = 994_000;
/// Minimum required occultation buffer headroom (0.820000 = 820,000 ppm).
pub const MIN_HANE_BUFFER_HEADROOM_PPM: u32 = 820_000;
/// Minimum required radiation storm hardening margin (12.00 dB = 1,200 x100).
pub const MIN_HANE_RADIATION_MARGIN_DB_X100: u32 = 1_200;

/// Cryptographic domain separation string for Stage 316 keyed MACs.
pub const HANE_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANE-RADIATION-SCRUBBING-V1";

/// Error variants surfaced by Stage 316 radiation scrubbing and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaneError {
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
    EmptyScrubbingBankSet,
    BankOutOfBounds {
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

impl fmt::Display for HaneError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANE byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HANE magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANE wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANE flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HANE scrubbing profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HANE epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyScrubbingBankSet => write!(f, "HANE memory bank set cannot be empty"),
            Self::BankOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HANE bank[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HANE bank[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANE execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HANE scrubbing Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HANE telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HANE latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HANE keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for HaneError {}

/// Per-bank radiation-hardened TMR memory scrubbing & key-zeroization telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaneScrubbingBankNode {
    pub bank_id: u32,
    pub tmr_scrub_integrity_ppm: u32,
    pub seu_bit_rot_correction_ppm: u32,
    pub ecc_syndromes_cleared_per_sec: u32,
    pub ephemeral_ratchet_continuity_ppm: u32,
    pub occultation_buffer_headroom_ppm: u32,
    pub radiation_margin_db_x100: u32,
    pub scrub_digest: [u8; 32],
}

impl HaneScrubbingBankNode {
    /// Deterministic BLAKE3 leaf hash representing this radiation-hardened memory bank.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANELEAF");
        buf[8..12].copy_from_slice(&self.bank_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.tmr_scrub_integrity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.seu_bit_rot_correction_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.ecc_syndromes_cleared_per_sec.to_le_bytes());
        buf[24..28].copy_from_slice(&self.ephemeral_ratchet_continuity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.occultation_buffer_headroom_ppm.to_le_bytes());
        buf[32..36].copy_from_slice(&self.radiation_margin_db_x100.to_le_bytes());
        buf[36..68].copy_from_slice(&self.scrub_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 316 (`HANE`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaneDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_banks_count: u32,
    pub mean_tmr_scrub_integrity_ppm: u32,
    pub mean_seu_bit_rot_correction_ppm: u32,
    pub mean_ecc_syndromes_cleared_per_sec: u32,
    pub mean_ephemeral_ratchet_continuity_ppm: u32,
    pub mean_occultation_buffer_headroom_ppm: u32,
    pub mean_radiation_margin_db_x100: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub scrub_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaneDescriptor>() == HANE_DESCRIPTOR_BYTES);

/// Validated radiation scrubbing batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaneValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_banks_count: u32,
    pub mean_tmr_scrub_integrity_ppm: u32,
    pub mean_seu_bit_rot_correction_ppm: u32,
    pub mean_ecc_syndromes_cleared_per_sec: u32,
    pub mean_ephemeral_ratchet_continuity_ppm: u32,
    pub mean_occultation_buffer_headroom_ppm: u32,
    pub mean_radiation_margin_db_x100: u32,
    pub scrub_merkle_root: [u8; 32],
}

/// Validates whether a Stage 316 radiation scrubbing profile identifier is supported.
#[must_use]
pub const fn is_valid_hane_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_TMR_OCCULTATION_MEMORY_SCRUB
            | PROFILE_SEU_REED_SOLOMON_RECOVERY
            | PROFILE_RADIATION_STORM_KEY_ZEROIZATION
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over memory banks.
#[must_use]
pub fn derive_merkle_root_hane(banks: &[HaneScrubbingBankNode]) -> [u8; 32] {
    if banks.is_empty() {
        return blake3_hash(b"HANE-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = banks.iter().map(HaneScrubbingBankNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HANE");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over scrubbing bank means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hane(
    profile_id: u16,
    epoch: u32,
    evaluated_banks_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    scrub_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HANE-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_banks_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(scrub_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hane(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    scrub_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HANE-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(scrub_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HANE_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hane_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(HANE_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(HANE_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

fn check_hane_threshold_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_bound: u32,
) -> Result<(), HaneError> {
    if value > max_bound {
        return Err(HaneError::BankOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaneError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HaneDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANE_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANE_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_banks_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_tmr_scrub_integrity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_seu_bit_rot_correction_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_ecc_syndromes_cleared_per_sec.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_ephemeral_ratchet_continuity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_occultation_buffer_headroom_ppm.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_radiation_margin_db_x100.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.scrub_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HaneError> {
        if bytes.len() != HANE_DESCRIPTOR_BYTES {
            return Err(HaneError::InvalidLength {
                expected: HANE_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_banks_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_tmr_scrub_integrity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_seu_bit_rot_correction_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_ecc_syndromes_cleared_per_sec =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_ephemeral_ratchet_continuity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_occultation_buffer_headroom_ppm =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_radiation_margin_db_x100 =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut scrub_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        scrub_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_banks_count,
            mean_tmr_scrub_integrity_ppm,
            mean_seu_bit_rot_correction_ppm,
            mean_ecc_syndromes_cleared_per_sec,
            mean_ephemeral_ratchet_continuity_ppm,
            mean_occultation_buffer_headroom_ppm,
            mean_radiation_margin_db_x100,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            scrub_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 316 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_banks: Option<&[HaneScrubbingBankNode]>,
    ) -> Result<Self, HaneError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANE_MAGIC {
            return Err(HaneError::InvalidMagic(desc.magic));
        }
        if desc.version != HANE_WIRE_VERSION {
            return Err(HaneError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANE_DEFAULT_FLAGS {
            return Err(HaneError::InvalidFlags(desc.flags));
        }
        if !is_valid_hane_profile(desc.profile_id) {
            return Err(HaneError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_banks_count == 0 {
            return Err(HaneError::EmptyScrubbingBankSet);
        }
        if desc.execution_latency_ns > MAX_HANE_LATENCY_NS {
            return Err(HaneError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANE_LATENCY_NS,
            });
        }

        if let Some(banks) = expected_banks {
            if banks.len() != desc.evaluated_banks_count as usize {
                return Err(HaneError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hane(banks);
            if desc.scrub_merkle_root != expected_merkle {
                return Err(HaneError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hane(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_banks_count,
            [
                desc.mean_tmr_scrub_integrity_ppm,
                desc.mean_seu_bit_rot_correction_ppm,
                desc.mean_ecc_syndromes_cleared_per_sec,
                desc.mean_ephemeral_ratchet_continuity_ppm,
                desc.mean_occultation_buffer_headroom_ppm,
                desc.mean_radiation_margin_db_x100,
            ],
            desc.execution_latency_ns,
            &desc.scrub_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaneError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hane(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.scrub_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaneError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hane_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaneError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 316 Radiation-Hardened ECC Scrubbing & Key Zeroization.
#[derive(Debug, Clone)]
pub struct HaneRadiationScrubbingEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaneRadiationScrubbingEngine {
    /// Initializes a new radiation scrubbing engine with genesis root `HANE-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HANE-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, scrubbing thresholds, and aggregates means.
    pub fn step1_validate_banks(
        &self,
        profile_id: u16,
        epoch: u32,
        banks: &[HaneScrubbingBankNode],
    ) -> Result<HaneValidatedBatch, HaneError> {
        if !is_valid_hane_profile(profile_id) {
            return Err(HaneError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaneError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if banks.is_empty() {
            return Err(HaneError::EmptyScrubbingBankSet);
        }

        let mut sum_tmr: u64 = 0;
        let mut sum_seu: u64 = 0;
        let mut sum_ecc: u64 = 0;
        let mut sum_ratchet: u64 = 0;
        let mut sum_headroom: u64 = 0;
        let mut sum_margin: u64 = 0;

        for (index, bank) in banks.iter().enumerate() {
            check_hane_threshold_bound(
                index,
                "tmr_scrub_integrity_ppm",
                bank.tmr_scrub_integrity_ppm,
                MIN_HANE_SCRUB_INTEGRITY_PPM,
                1_000_000,
            )?;
            check_hane_threshold_bound(
                index,
                "seu_bit_rot_correction_ppm",
                bank.seu_bit_rot_correction_ppm,
                MIN_HANE_SEU_CORRECTION_PPM,
                1_000_000,
            )?;
            if !(100..=50_000).contains(&bank.ecc_syndromes_cleared_per_sec) {
                return Err(HaneError::BankOutOfBounds {
                    index,
                    field: "ecc_syndromes_cleared_per_sec",
                    value: bank.ecc_syndromes_cleared_per_sec,
                });
            }
            check_hane_threshold_bound(
                index,
                "ephemeral_ratchet_continuity_ppm",
                bank.ephemeral_ratchet_continuity_ppm,
                MIN_HANE_RATCHET_CONTINUITY_PPM,
                1_000_000,
            )?;
            check_hane_threshold_bound(
                index,
                "occultation_buffer_headroom_ppm",
                bank.occultation_buffer_headroom_ppm,
                MIN_HANE_BUFFER_HEADROOM_PPM,
                1_000_000,
            )?;
            check_hane_threshold_bound(
                index,
                "radiation_margin_db_x100",
                bank.radiation_margin_db_x100,
                MIN_HANE_RADIATION_MARGIN_DB_X100,
                5_500,
            )?;

            sum_tmr += u64::from(bank.tmr_scrub_integrity_ppm);
            sum_seu += u64::from(bank.seu_bit_rot_correction_ppm);
            sum_ecc += u64::from(bank.ecc_syndromes_cleared_per_sec);
            sum_ratchet += u64::from(bank.ephemeral_ratchet_continuity_ppm);
            sum_headroom += u64::from(bank.occultation_buffer_headroom_ppm);
            sum_margin += u64::from(bank.radiation_margin_db_x100);
        }

        let count = banks.len() as u64;
        Ok(HaneValidatedBatch {
            profile_id,
            epoch,
            evaluated_banks_count: banks.len() as u32,
            mean_tmr_scrub_integrity_ppm: (sum_tmr / count) as u32,
            mean_seu_bit_rot_correction_ppm: (sum_seu / count) as u32,
            mean_ecc_syndromes_cleared_per_sec: (sum_ecc / count) as u32,
            mean_ephemeral_ratchet_continuity_ppm: (sum_ratchet / count) as u32,
            mean_occultation_buffer_headroom_ppm: (sum_headroom / count) as u32,
            mean_radiation_margin_db_x100: (sum_margin / count) as u32,
            scrub_merkle_root: derive_merkle_root_hane(banks),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HaneDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaneValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaneDescriptor, HaneError> {
        if execution_latency_ns > MAX_HANE_LATENCY_NS {
            return Err(HaneError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANE_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hane(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_banks_count,
            [
                batch.mean_tmr_scrub_integrity_ppm,
                batch.mean_seu_bit_rot_correction_ppm,
                batch.mean_ecc_syndromes_cleared_per_sec,
                batch.mean_ephemeral_ratchet_continuity_ppm,
                batch.mean_occultation_buffer_headroom_ppm,
                batch.mean_radiation_margin_db_x100,
            ],
            execution_latency_ns,
            &batch.scrub_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hane(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.scrub_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaneDescriptor {
            magic: HANE_MAGIC,
            version: HANE_WIRE_VERSION,
            flags: HANE_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_banks_count: batch.evaluated_banks_count,
            mean_tmr_scrub_integrity_ppm: batch.mean_tmr_scrub_integrity_ppm,
            mean_seu_bit_rot_correction_ppm: batch.mean_seu_bit_rot_correction_ppm,
            mean_ecc_syndromes_cleared_per_sec: batch.mean_ecc_syndromes_cleared_per_sec,
            mean_ephemeral_ratchet_continuity_ppm: batch.mean_ephemeral_ratchet_continuity_ppm,
            mean_occultation_buffer_headroom_ppm: batch.mean_occultation_buffer_headroom_ppm,
            mean_radiation_margin_db_x100: batch.mean_radiation_margin_db_x100,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            scrub_merkle_root: batch.scrub_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hane_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HaneDescriptor,
        banks: &[HaneScrubbingBankNode],
    ) -> Result<[u8; HANE_DESCRIPTOR_BYTES], HaneError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HaneError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HaneDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(banks))?;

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
        banks: &[HaneScrubbingBankNode],
        execution_latency_ns: u64,
    ) -> Result<(HaneDescriptor, [u8; HANE_DESCRIPTOR_BYTES]), HaneError> {
        let batch = self.step1_validate_banks(profile_id, epoch, banks)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, banks)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a radiation scrubbing bank node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hane_node(index: u32, epoch: u32) -> HaneScrubbingBankNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANENODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HaneScrubbingBankNode {
        bank_id: index + 1,
        tmr_scrub_integrity_ppm: 998_300 + (index * 17 + epoch * 7) % 1_600,
        seu_bit_rot_correction_ppm: 997_800 + (index * 19 + epoch * 7) % 2_000,
        ecc_syndromes_cleared_per_sec: 1_250 + (index * 79 + epoch * 31) % 1_800,
        ephemeral_ratchet_continuity_ppm: 997_400 + (index * 13 + epoch * 5) % 2_400,
        occultation_buffer_headroom_ppm: 918_000 + (index * 420 + epoch * 180) % 72_000,
        radiation_margin_db_x100: 2_150 + (index * 49 + epoch * 21) % 900,
        scrub_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaneRadiationScrubbingEngine {
        HaneRadiationScrubbingEngine::new(
            blake3_hash(b"HANE-UNIT-MAC-KEY"),
            blake3_hash(b"HANE-UNIT-TX-HGEI"),
            blake3_hash(b"HANE-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hane_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HaneDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_TMR_OCCULTATION_MEMORY_SCRUB,
            PROFILE_SEU_REED_SOLOMON_RECOVERY,
            PROFILE_RADIATION_STORM_KEY_ZEROIZATION,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let banks: Vec<HaneScrubbingBankNode> = (0..(3 + step as u32))
                .map(|idx| make_test_hane_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HANE_LATENCY_NS
            } else {
                375_000 + (step as u64) * 45_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &banks, latency)
                .expect("valid Stage 316 HANE latch must succeed");
            assert_eq!(desc.magic, HANE_MAGIC);
            assert_eq!(desc.version, HANE_WIRE_VERSION);
            assert_eq!(desc.flags, HANE_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HaneDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&banks))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hane_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_banks(0x9999, 1, &[make_test_hane_node(0, 1)]),
            Err(HaneError::UnknownProfile(0x9999))
        ));
        assert!(matches!(
            engine.step1_validate_banks(PROFILE_TMR_OCCULTATION_MEMORY_SCRUB, 1, &[]),
            Err(HaneError::EmptyScrubbingBankSet)
        ));

        let mut low_scrub = vec![make_test_hane_node(0, 1), make_test_hane_node(1, 1)];
        low_scrub[1].tmr_scrub_integrity_ppm = MIN_HANE_SCRUB_INTEGRITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_SEU_REED_SOLOMON_RECOVERY, 1, &low_scrub, 155_000),
            Err(HaneError::ThresholdBelowMinimum {
                index: 1,
                field: "tmr_scrub_integrity_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_hane_node(0, 1)];
        low_margin[0].radiation_margin_db_x100 = MIN_HANE_RADIATION_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_RADIATION_STORM_KEY_ZEROIZATION,
                1,
                &low_margin,
                155_000
            ),
            Err(HaneError::ThresholdBelowMinimum {
                field: "radiation_margin_db_x100",
                ..
            })
        ));

        let mut bad_ecc = vec![make_test_hane_node(0, 1)];
        bad_ecc[0].ecc_syndromes_cleared_per_sec = 50_001;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_RADIATION_STORM_KEY_ZEROIZATION,
                1,
                &bad_ecc,
                155_000
            ),
            Err(HaneError::BankOutOfBounds {
                field: "ecc_syndromes_cleared_per_sec",
                ..
            })
        ));

        let good = vec![make_test_hane_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_TMR_OCCULTATION_MEMORY_SCRUB,
                1,
                &good,
                MAX_HANE_LATENCY_NS + 1
            ),
            Err(HaneError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HaneDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HaneError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hane_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hane_node(0, 3)];
        assert_eq!(
            derive_merkle_root_hane(&single),
            derive_merkle_root_hane(&single)
        );
        let five: Vec<HaneScrubbingBankNode> =
            (0..5).map(|idx| make_test_hane_node(idx, 3)).collect();
        let eight: Vec<HaneScrubbingBankNode> =
            (0..8).map(|idx| make_test_hane_node(idx, 3)).collect();
        let r5 = derive_merkle_root_hane(&five);
        let r8 = derive_merkle_root_hane(&eight);
        assert_ne!(r5, derive_merkle_root_hane(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);
    }
}
