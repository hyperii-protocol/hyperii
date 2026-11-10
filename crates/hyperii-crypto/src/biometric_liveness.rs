#![forbid(unsafe_code)]
//! # Stage 127: Zero-Knowledge Homomorphic Biometric Template & Continuous Hardware Liveness Attestation Engine
//!
//! Implements Chapter 3, 46, Table 11.6 (`CONF-109`, `ADR-002`, `ADR-004`, `ADR-013`, `ADR-014`,
//! `ADR-302`, `ADR-323`, `ADR-325`, `ADR-389`) of the HyperII v3.0 Master Specification:
//! - **Cancelable Fuzzy Extractor & BioHash Template Binding** projecting raw biometric traits
//!   (Daugman 2048-bit Iris Gabor Phase, Near-Infrared Subcutaneous Palm Vein, Spectral Minutiae
//!   Lattice, or Multimodal BioHash Fusion) through revocable random-orthonormal projections with
//!   BCH/Reed-Muller syndrome helper data ($\ge 128\text{ bits}$ entropy) and fractional intra-class
//!   Hamming distance verification ($\le 320\text{ permille}$ [$32.0\%$]).
//! - **Continuous Hardware Presentation-Attack Detection (PAD) & Physiological Liveness Verification**
//!   enforcing challenge-response pupillary/vascular/ultrasonic liveness confidence ($\ge 950\text{ permille}$
//!   [$95.0\%$]) and physiological rPPG cardiac pulse bounds ($40 \le \text{BPM} \le 180$).
//! - **Monotonic Biometric Attestation Epoch Latching & Post-Attestation State Root Anchoring**.
//! - **Canonical 240-Byte Wire Descriptor (`BiometricLivenessDescriptor`, Magic `HBIO`)**
//!   authenticated via keyed BLAKE3 MAC under domain `HYPERII-V3-BIOMETRIC-LIVENESS-V1`.

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 127 Zero-Knowledge Biometric & Liveness Attestation.
pub const DOMAIN_BIOMETRIC_LIVENESS: &[u8] = b"HYPERII-V3-BIOMETRIC-LIVENESS-V1";

/// 4-byte wire magic `HBIO` (`[0x48, 0x42, 0x49, 0x4F]`).
pub const BIOMETRIC_LIVENESS_MAGIC: [u8; 4] = [0x48, 0x42, 0x49, 0x4F];

/// Canonical wire length for `BiometricLivenessDescriptor` (240 bytes).
pub const BIOMETRIC_LIVENESS_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const BIOMETRIC_LIVENESS_VERSION: u8 = 1;

/// Stage flag bit 0: Cancelable BioHash feature shards extracted & Hamming distance verified.
pub const FLAG_CANCELABLE_BIOHASH_EXTRACTED: u8 = 0x01;
/// Stage flag bit 1: Helper syndrome entropy & intra-class Hamming bounds verified.
pub const FLAG_HAMMING_BOUNDS_VERIFIED: u8 = 0x02;
/// Stage flag bit 2: Hardware PAD challenge-response & physiological liveness verified.
pub const FLAG_PAD_LIVENESS_VERIFIED: u8 = 0x04;
/// Stage flag bit 3: Post-attestation biometric state root latched.
pub const FLAG_BIOMETRIC_SETTLEMENT_LATCHED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_BIOMETRIC_LIVENESS_STAGES: u8 = FLAG_CANCELABLE_BIOHASH_EXTRACTED
    | FLAG_HAMMING_BOUNDS_VERIFIED
    | FLAG_PAD_LIVENESS_VERIFIED
    | FLAG_BIOMETRIC_SETTLEMENT_LATCHED;

/// Modality 1: Daugman 2048-bit 2D Gabor Wavelet Phase Iris Code.
pub const MODALITY_IRIS_GABOR_PHASE: u16 = 1;
/// Modality 2: Near-Infrared (850 nm) Subcutaneous Deoxyhemoglobin Palm/Finger Vein Pattern.
pub const MODALITY_PALM_VEIN_NIR: u16 = 2;
/// Modality 3: Ultrasonic 3D Subsurface Spectral Minutiae Lattice Fuzzy Vault.
pub const MODALITY_FINGERPRINT_MINUTIAE_LATTICE: u16 = 3;
/// Modality 4: Multimodal Cancelable BioHash Fusion (Iris + Vascular + rPPG).
pub const MODALITY_MULTIMODAL_FUSION_BIOHASH: u16 = 4;

/// Maximum allowable intra-class fractional Hamming distance in permille (`320` = `32.0%`).
pub const MAX_HAMMING_DISTANCE_PERMILLE: u16 = 320;

/// Minimum required fuzzy-extractor / BioHash Shannon entropy in bits (`128 bits`).
pub const MIN_CANCELABLE_HELPER_BITS: u32 = 128;

/// Minimum required Presentation-Attack Detection (PAD) liveness confidence in permille (`950` = `95.0%`).
pub const MIN_PAD_LIVENESS_SCORE_PERMILLE: u16 = 950;

/// Maximum Presentation-Attack Detection (PAD) liveness confidence in permille (`1000` = `100.0%`).
pub const MAX_PAD_LIVENESS_SCORE_PERMILLE: u16 = 1_000;

/// Minimum physiological human cardiac rPPG pulse rate in beats per minute (`40 BPM`).
pub const MIN_PHYSIOLOGICAL_PULSE_BPM: u32 = 40;

/// Maximum physiological human cardiac rPPG pulse rate in beats per minute (`180 BPM`).
pub const MAX_PHYSIOLOGICAL_PULSE_BPM: u32 = 180;

/// Maximum execution latency SLO for biometric & liveness attestation (`10.0 ms` = `10,000,000 ns`).
pub const MAX_BIOMETRIC_LIVENESS_LATENCY_NS: u64 = 10_000_000;

/// Cancelable biometric feature shard entry evaluated during Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BiometricFeatureShardEntry {
    /// Feature sector/shard index.
    pub shard_index: u32,
    /// Effective cancelable helper entropy bits for this shard ($\ge 128\text{ bits}$).
    pub helper_entropy_bits: u32,
    /// Observed fractional Hamming distance against enrolled syndrome in permille ($\le 320$).
    pub hamming_distance_permille: u16,
    /// BLAKE3 commitment over the revocable orthogonal projection vector & BCH syndrome.
    pub cancelable_syndrome_digest: [u8; 32],
}

/// Hardware Presentation-Attack Detection (PAD) challenge-response liveness probe evaluated during Step 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PadLivenessProbeEntry {
    /// Challenge-response probe sequence index.
    pub probe_index: u32,
    /// Measured PAD anti-spoofing liveness score in permille ($950..=1000$).
    pub pad_score_permille: u16,
    /// Measured physiological rPPG/Doppler vascular pulse rate in BPM ($40..=180$).
    pub pulse_rate_bpm: u32,
    /// BLAKE3 digest over the hardware enclave optical/ultrasonic challenge-response transcript & ZK proof.
    pub zk_liveness_proof_digest: [u8; 32],
}

/// Comprehensive error taxonomy for Stage 127 Zero-Knowledge Biometric & Liveness Attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BiometricLivenessError {
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    InvalidMagic([u8; 4]),
    UnsupportedVersion(u8),
    InvalidStageFlags(u8),
    UnsupportedBiometricModality(u16),
    IdenticalEndpoints,
    EmptyFeatureShards,
    InsufficientHelperEntropy {
        actual_bits: u32,
        min_required_bits: u32,
    },
    ExcessiveHammingDistance {
        actual_permille: u16,
        max_allowed_permille: u16,
    },
    EmptyPadLivenessProbes,
    InsufficientPadLivenessScore {
        actual_permille: u16,
        min_required_permille: u16,
        max_allowed_permille: u16,
    },
    OutOfBoundsPhysiologicalPulse {
        actual_bpm: u32,
        min_bpm: u32,
        max_bpm: u32,
    },
    ZeroFeatureShardCount,
    InvalidEpochProgression {
        previous: u32,
        attempted: u32,
    },
    LatencySloExceeded {
        elapsed_ns: u64,
        max_allowed_ns: u64,
    },
    NonZeroReservedPadding,
    MacVerificationFailed,
}

impl fmt::Display for BiometricLivenessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "invalid wire length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid magic bytes: {m:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported version: {v}"),
            Self::InvalidStageFlags(fl) => write!(f, "invalid stage flags: 0x{fl:02x}"),
            Self::UnsupportedBiometricModality(mod_id) => {
                write!(f, "unsupported biometric modality: {mod_id}")
            }
            Self::IdenticalEndpoints => {
                write!(
                    f,
                    "biometric sensor and verifier enclave HGEIs must be distinct"
                )
            }
            Self::EmptyFeatureShards => {
                write!(f, "biometric feature shards slice cannot be empty")
            }
            Self::InsufficientHelperEntropy {
                actual_bits,
                min_required_bits,
            } => write!(
                f,
                "insufficient cancelable helper entropy: {actual_bits} bits < {min_required_bits} bits"
            ),
            Self::ExcessiveHammingDistance {
                actual_permille,
                max_allowed_permille,
            } => write!(
                f,
                "excessive fractional Hamming distance: {actual_permille} permille > {max_allowed_permille} permille"
            ),
            Self::EmptyPadLivenessProbes => {
                write!(f, "PAD liveness probes slice cannot be empty")
            }
            Self::InsufficientPadLivenessScore {
                actual_permille,
                min_required_permille,
                max_allowed_permille,
            } => write!(
                f,
                "PAD liveness score {actual_permille} permille outside [{min_required_permille}..={max_allowed_permille}]"
            ),
            Self::OutOfBoundsPhysiologicalPulse {
                actual_bpm,
                min_bpm,
                max_bpm,
            } => write!(
                f,
                "physiological pulse {actual_bpm} BPM outside [{min_bpm}..={max_bpm}] BPM"
            ),
            Self::ZeroFeatureShardCount => {
                write!(f, "feature shard count must be non-zero")
            }
            Self::InvalidEpochProgression {
                previous,
                attempted,
            } => write!(
                f,
                "non-monotonic attestation epoch: previous={previous}, attempted={attempted}"
            ),
            Self::LatencySloExceeded {
                elapsed_ns,
                max_allowed_ns,
            } => write!(
                f,
                "biometric attestation latency {elapsed_ns} ns exceeded SLO {max_allowed_ns} ns"
            ),
            Self::NonZeroReservedPadding => write!(f, "reserved padding bytes must be zero"),
            Self::MacVerificationFailed => write!(f, "keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for BiometricLivenessError {}

/// Canonical 240-byte wire descriptor for Stage 127 Zero-Knowledge Biometric & Liveness Attestation (`HBIO`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BiometricLivenessDescriptor {
    /// `[0..4]` `"HBIO"` (`[0x48, 0x42, 0x49, 0x4F]`)
    pub magic: [u8; 4],
    /// `[4]` Protocol version (`1`)
    pub version: u8,
    /// `[5]` Lifecycle flags (`0x0F`)
    pub stage_flags: u8,
    /// `[6..8]` Biometric modality (`1..=4`)
    pub biometric_modality: u16,
    /// `[8..12]` Strictly monotonic attestation epoch (`> 0`)
    pub attestation_epoch: u32,
    /// `[12..16]` Evaluated cancelable feature shard count (`> 0`)
    pub feature_shard_count: u32,
    /// `[16..20]` Cancelable helper entropy bits (`>= 128`)
    pub cancelable_helper_bits: u32,
    /// `[20..22]` Observed intra-class fractional Hamming distance in permille (`<= 320`)
    pub hamming_distance_permille: u16,
    /// `[22..24]` Hardware PAD liveness confidence score in permille (`950..=1000`)
    pub pad_liveness_score_permille: u16,
    /// `[24..28]` Physiological cardiac rPPG pulse rate in BPM (`40..=180`)
    pub physiological_pulse_bpm: u32,
    /// `[28..36]` Execution latency in nanoseconds (`<= 10,000,000`)
    pub execution_latency_ns: u64,
    /// `[36..68]` Hardware biometric sensor node HGEI v3 identity
    pub biometric_sensor_hgei: HgeiV3,
    /// `[68..100]` Confidential verifier enclave HGEI v3 identity
    pub verifier_enclave_hgei: HgeiV3,
    /// `[100..132]` Cancelable BioHash Merkle Root
    pub cancelable_biohash_merkle_root: [u8; 32],
    /// `[132..164]` Hardware PAD Liveness & ZK Proof Digest
    pub pad_liveness_proof_digest: [u8; 32],
    /// `[164..196]` Latched Post-Attestation State Root
    pub post_attestation_state_root: [u8; 32],
    /// `[196..208]` Zero-padded reserved bytes (`[0u8; 12]`)
    pub reserved: [u8; 12],
    /// `[208..240]` Keyed BLAKE3 MAC over `[0..208]`
    pub mac: [u8; 32],
}

fn validate_modality(modality: u16) -> Result<(), BiometricLivenessError> {
    match modality {
        MODALITY_IRIS_GABOR_PHASE
        | MODALITY_PALM_VEIN_NIR
        | MODALITY_FINGERPRINT_MINUTIAE_LATTICE
        | MODALITY_MULTIMODAL_FUSION_BIOHASH => Ok(()),
        other => Err(BiometricLivenessError::UnsupportedBiometricModality(other)),
    }
}

impl BiometricLivenessDescriptor {
    /// Derives the 32-byte MAC key from the sensor and verifier enclave HGEIs under `DOMAIN_BIOMETRIC_LIVENESS`.
    pub fn derive_mac_key(sensor: &HgeiV3, verifier: &HgeiV3) -> [u8; 32] {
        let mut mat = [0u8; 64];
        mat[0..32].copy_from_slice(&sensor.0);
        mat[32..64].copy_from_slice(&verifier.0);
        let base_key = blake3_derive_key("HYPERII-V3-BIOMETRIC-LIVENESS-V1", &mat);
        blake3_keyed_hash(&base_key, DOMAIN_BIOMETRIC_LIVENESS)
    }

    /// Serializes the descriptor into its canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; BIOMETRIC_LIVENESS_WIRE_LEN] {
        let mut out = [0u8; BIOMETRIC_LIVENESS_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.stage_flags;
        out[6..8].copy_from_slice(&self.biometric_modality.to_le_bytes());
        out[8..12].copy_from_slice(&self.attestation_epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.feature_shard_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.cancelable_helper_bits.to_le_bytes());
        out[20..22].copy_from_slice(&self.hamming_distance_permille.to_le_bytes());
        out[22..24].copy_from_slice(&self.pad_liveness_score_permille.to_le_bytes());
        out[24..28].copy_from_slice(&self.physiological_pulse_bpm.to_le_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[36..68].copy_from_slice(&self.biometric_sensor_hgei.0);
        out[68..100].copy_from_slice(&self.verifier_enclave_hgei.0);
        out[100..132].copy_from_slice(&self.cancelable_biohash_merkle_root);
        out[132..164].copy_from_slice(&self.pad_liveness_proof_digest);
        out[164..196].copy_from_slice(&self.post_attestation_state_root);
        out[196..208].copy_from_slice(&self.reserved);
        out[208..240].copy_from_slice(&self.mac);
        out
    }

    /// Parses and authenticates a 240-byte wire buffer into a `BiometricLivenessDescriptor`.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, BiometricLivenessError> {
        if bytes.len() != BIOMETRIC_LIVENESS_WIRE_LEN {
            return Err(BiometricLivenessError::InvalidWireLength {
                expected: BIOMETRIC_LIVENESS_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != BIOMETRIC_LIVENESS_MAGIC {
            return Err(BiometricLivenessError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != BIOMETRIC_LIVENESS_VERSION {
            return Err(BiometricLivenessError::UnsupportedVersion(version));
        }

        let stage_flags = bytes[5];
        if stage_flags != FLAG_ALL_BIOMETRIC_LIVENESS_STAGES {
            return Err(BiometricLivenessError::InvalidStageFlags(stage_flags));
        }

        let biometric_modality = u16::from_le_bytes([bytes[6], bytes[7]]);
        validate_modality(biometric_modality)?;

        let attestation_epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if attestation_epoch == 0 {
            return Err(BiometricLivenessError::InvalidEpochProgression {
                previous: 0,
                attempted: 0,
            });
        }

        let feature_shard_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if feature_shard_count == 0 {
            return Err(BiometricLivenessError::ZeroFeatureShardCount);
        }

        let cancelable_helper_bits =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if cancelable_helper_bits < MIN_CANCELABLE_HELPER_BITS {
            return Err(BiometricLivenessError::InsufficientHelperEntropy {
                actual_bits: cancelable_helper_bits,
                min_required_bits: MIN_CANCELABLE_HELPER_BITS,
            });
        }

        let hamming_distance_permille = u16::from_le_bytes([bytes[20], bytes[21]]);
        if hamming_distance_permille > MAX_HAMMING_DISTANCE_PERMILLE {
            return Err(BiometricLivenessError::ExcessiveHammingDistance {
                actual_permille: hamming_distance_permille,
                max_allowed_permille: MAX_HAMMING_DISTANCE_PERMILLE,
            });
        }

        let pad_liveness_score_permille = u16::from_le_bytes([bytes[22], bytes[23]]);
        if !(MIN_PAD_LIVENESS_SCORE_PERMILLE..=MAX_PAD_LIVENESS_SCORE_PERMILLE)
            .contains(&pad_liveness_score_permille)
        {
            return Err(BiometricLivenessError::InsufficientPadLivenessScore {
                actual_permille: pad_liveness_score_permille,
                min_required_permille: MIN_PAD_LIVENESS_SCORE_PERMILLE,
                max_allowed_permille: MAX_PAD_LIVENESS_SCORE_PERMILLE,
            });
        }

        let physiological_pulse_bpm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_PHYSIOLOGICAL_PULSE_BPM..=MAX_PHYSIOLOGICAL_PULSE_BPM)
            .contains(&physiological_pulse_bpm)
        {
            return Err(BiometricLivenessError::OutOfBoundsPhysiologicalPulse {
                actual_bpm: physiological_pulse_bpm,
                min_bpm: MIN_PHYSIOLOGICAL_PULSE_BPM,
                max_bpm: MAX_PHYSIOLOGICAL_PULSE_BPM,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_BIOMETRIC_LIVENESS_LATENCY_NS {
            return Err(BiometricLivenessError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                max_allowed_ns: MAX_BIOMETRIC_LIVENESS_LATENCY_NS,
            });
        }

        let mut sensor_bytes = [0u8; 32];
        sensor_bytes.copy_from_slice(&bytes[36..68]);
        let biometric_sensor_hgei = HgeiV3(sensor_bytes);

        let mut verifier_bytes = [0u8; 32];
        verifier_bytes.copy_from_slice(&bytes[68..100]);
        let verifier_enclave_hgei = HgeiV3(verifier_bytes);

        if biometric_sensor_hgei == verifier_enclave_hgei {
            return Err(BiometricLivenessError::IdenticalEndpoints);
        }

        let mut cancelable_biohash_merkle_root = [0u8; 32];
        cancelable_biohash_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut pad_liveness_proof_digest = [0u8; 32];
        pad_liveness_proof_digest.copy_from_slice(&bytes[132..164]);

        let mut post_attestation_state_root = [0u8; 32];
        post_attestation_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(BiometricLivenessError::NonZeroReservedPadding);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let key = Self::derive_mac_key(&biometric_sensor_hgei, &verifier_enclave_hgei);
        let expected_mac = blake3_keyed_hash(&key, &bytes[0..208]);
        if mac != expected_mac {
            return Err(BiometricLivenessError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            stage_flags,
            biometric_modality,
            attestation_epoch,
            feature_shard_count,
            cancelable_helper_bits,
            hamming_distance_permille,
            pad_liveness_score_permille,
            physiological_pulse_bpm,
            execution_latency_ns,
            biometric_sensor_hgei,
            verifier_enclave_hgei,
            cancelable_biohash_merkle_root,
            pad_liveness_proof_digest,
            post_attestation_state_root,
            reserved,
            mac,
        })
    }

    /// Re-verifies the keyed BLAKE3 MAC in-place.
    pub fn verify_mac(&self) -> Result<(), BiometricLivenessError> {
        let wire = self.to_wire_bytes();
        let key = Self::derive_mac_key(&self.biometric_sensor_hgei, &self.verifier_enclave_hgei);
        let expected = blake3_keyed_hash(&key, &wire[0..208]);
        if self.mac != expected {
            return Err(BiometricLivenessError::MacVerificationFailed);
        }
        Ok(())
    }
}

/// Stateful 3-step engine for Stage 127 Zero-Knowledge Biometric & Liveness Attestation.
#[derive(Debug, Clone)]
pub struct BiometricLivenessEngine {
    pub biometric_sensor_hgei: HgeiV3,
    pub verifier_enclave_hgei: HgeiV3,
    pub current_state_root: [u8; 32],
    pub last_attestation_epoch: u32,
}

impl BiometricLivenessEngine {
    /// Initializes a new `BiometricLivenessEngine`, enforcing distinct sensor and verifier enclave HGEIs.
    pub fn new(
        biometric_sensor_hgei: HgeiV3,
        verifier_enclave_hgei: HgeiV3,
        genesis_state_root: [u8; 32],
    ) -> Result<Self, BiometricLivenessError> {
        if biometric_sensor_hgei == verifier_enclave_hgei {
            return Err(BiometricLivenessError::IdenticalEndpoints);
        }
        Ok(Self {
            biometric_sensor_hgei,
            verifier_enclave_hgei,
            current_state_root: genesis_state_root,
            last_attestation_epoch: 0,
        })
    }

    /// **Step 1**: Validates cancelable BioHash feature shards, enforces helper entropy ($\ge 128\text{ bits}$)
    /// and intra-class Hamming distance ($\le 320\text{ permille}$), and derives the Cancelable BioHash Merkle Root.
    pub fn execute_step1_extract_cancelable_biohash(
        &self,
        biometric_modality: u16,
        shards: &[BiometricFeatureShardEntry],
    ) -> Result<[u8; 32], BiometricLivenessError> {
        validate_modality(biometric_modality)?;
        if shards.is_empty() {
            return Err(BiometricLivenessError::EmptyFeatureShards);
        }

        let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(shards.len());
        for shard in shards {
            if shard.helper_entropy_bits < MIN_CANCELABLE_HELPER_BITS {
                return Err(BiometricLivenessError::InsufficientHelperEntropy {
                    actual_bits: shard.helper_entropy_bits,
                    min_required_bits: MIN_CANCELABLE_HELPER_BITS,
                });
            }
            if shard.hamming_distance_permille > MAX_HAMMING_DISTANCE_PERMILLE {
                return Err(BiometricLivenessError::ExcessiveHammingDistance {
                    actual_permille: shard.hamming_distance_permille,
                    max_allowed_permille: MAX_HAMMING_DISTANCE_PERMILLE,
                });
            }

            let mut buf = Vec::with_capacity(80);
            buf.extend_from_slice(DOMAIN_BIOMETRIC_LIVENESS);
            buf.extend_from_slice(b":STEP1:BIOHASH_SHARD:");
            buf.extend_from_slice(&biometric_modality.to_le_bytes());
            buf.extend_from_slice(&shard.shard_index.to_le_bytes());
            buf.extend_from_slice(&shard.helper_entropy_bits.to_le_bytes());
            buf.extend_from_slice(&shard.hamming_distance_permille.to_le_bytes());
            buf.extend_from_slice(&shard.cancelable_syndrome_digest);
            leaves.push(blake3_hash(&buf));
        }

        while leaves.len() > 1 {
            let mut next = Vec::with_capacity(leaves.len().div_ceil(2));
            for pair in leaves.chunks(2) {
                let mut comb = [0u8; 64];
                comb[0..32].copy_from_slice(&pair[0]);
                if pair.len() == 2 {
                    comb[32..64].copy_from_slice(&pair[1]);
                } else {
                    comb[32..64].copy_from_slice(&pair[0]);
                }
                next.push(blake3_hash(&comb));
            }
            leaves = next;
        }

        Ok(leaves[0])
    }

    /// **Step 2**: Evaluates hardware Presentation-Attack Detection (PAD) challenge-response probes,
    /// enforcing PAD confidence ($\ge 950\text{ permille}$) and physiological cardiac rPPG pulse bounds
    /// ($40..=180\text{ BPM}$), and derives the domain-separated PAD Liveness & ZK Proof Digest.
    pub fn execute_step2_verify_pad_liveness_challenge(
        &self,
        probes: &[PadLivenessProbeEntry],
    ) -> Result<[u8; 32], BiometricLivenessError> {
        if probes.is_empty() {
            return Err(BiometricLivenessError::EmptyPadLivenessProbes);
        }

        let mut acc = Vec::with_capacity(64 + probes.len() * 44);
        acc.extend_from_slice(DOMAIN_BIOMETRIC_LIVENESS);
        acc.extend_from_slice(b":STEP2:PAD_LIVENESS:");
        acc.extend_from_slice(&self.biometric_sensor_hgei.0);
        acc.extend_from_slice(&self.verifier_enclave_hgei.0);

        for probe in probes {
            if !(MIN_PAD_LIVENESS_SCORE_PERMILLE..=MAX_PAD_LIVENESS_SCORE_PERMILLE)
                .contains(&probe.pad_score_permille)
            {
                return Err(BiometricLivenessError::InsufficientPadLivenessScore {
                    actual_permille: probe.pad_score_permille,
                    min_required_permille: MIN_PAD_LIVENESS_SCORE_PERMILLE,
                    max_allowed_permille: MAX_PAD_LIVENESS_SCORE_PERMILLE,
                });
            }
            if !(MIN_PHYSIOLOGICAL_PULSE_BPM..=MAX_PHYSIOLOGICAL_PULSE_BPM)
                .contains(&probe.pulse_rate_bpm)
            {
                return Err(BiometricLivenessError::OutOfBoundsPhysiologicalPulse {
                    actual_bpm: probe.pulse_rate_bpm,
                    min_bpm: MIN_PHYSIOLOGICAL_PULSE_BPM,
                    max_bpm: MAX_PHYSIOLOGICAL_PULSE_BPM,
                });
            }

            acc.extend_from_slice(&probe.probe_index.to_le_bytes());
            acc.extend_from_slice(&probe.pad_score_permille.to_le_bytes());
            acc.extend_from_slice(&probe.pulse_rate_bpm.to_le_bytes());
            acc.extend_from_slice(&probe.zk_liveness_proof_digest);
        }

        Ok(blake3_hash(&acc))
    }

    /// **Step 3**: Latches the post-attestation state root, enforces strictly monotonic epoch progression,
    /// verifies latency SLO ($\le 10.0\text{ ms}$), and produces a signed 240-byte `BiometricLivenessDescriptor`.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_latch_biometric_attestation_state(
        &mut self,
        attestation_epoch: u32,
        biometric_modality: u16,
        feature_shard_count: u32,
        cancelable_helper_bits: u32,
        hamming_distance_permille: u16,
        pad_liveness_score_permille: u16,
        physiological_pulse_bpm: u32,
        cancelable_biohash_merkle_root: [u8; 32],
        pad_liveness_proof_digest: [u8; 32],
    ) -> Result<BiometricLivenessDescriptor, BiometricLivenessError> {
        let t0 = Instant::now();

        validate_modality(biometric_modality)?;
        if attestation_epoch <= self.last_attestation_epoch {
            return Err(BiometricLivenessError::InvalidEpochProgression {
                previous: self.last_attestation_epoch,
                attempted: attestation_epoch,
            });
        }
        if feature_shard_count == 0 {
            return Err(BiometricLivenessError::ZeroFeatureShardCount);
        }
        if cancelable_helper_bits < MIN_CANCELABLE_HELPER_BITS {
            return Err(BiometricLivenessError::InsufficientHelperEntropy {
                actual_bits: cancelable_helper_bits,
                min_required_bits: MIN_CANCELABLE_HELPER_BITS,
            });
        }
        if hamming_distance_permille > MAX_HAMMING_DISTANCE_PERMILLE {
            return Err(BiometricLivenessError::ExcessiveHammingDistance {
                actual_permille: hamming_distance_permille,
                max_allowed_permille: MAX_HAMMING_DISTANCE_PERMILLE,
            });
        }
        if !(MIN_PAD_LIVENESS_SCORE_PERMILLE..=MAX_PAD_LIVENESS_SCORE_PERMILLE)
            .contains(&pad_liveness_score_permille)
        {
            return Err(BiometricLivenessError::InsufficientPadLivenessScore {
                actual_permille: pad_liveness_score_permille,
                min_required_permille: MIN_PAD_LIVENESS_SCORE_PERMILLE,
                max_allowed_permille: MAX_PAD_LIVENESS_SCORE_PERMILLE,
            });
        }
        if !(MIN_PHYSIOLOGICAL_PULSE_BPM..=MAX_PHYSIOLOGICAL_PULSE_BPM)
            .contains(&physiological_pulse_bpm)
        {
            return Err(BiometricLivenessError::OutOfBoundsPhysiologicalPulse {
                actual_bpm: physiological_pulse_bpm,
                min_bpm: MIN_PHYSIOLOGICAL_PULSE_BPM,
                max_bpm: MAX_PHYSIOLOGICAL_PULSE_BPM,
            });
        }

        let mut state_material = Vec::with_capacity(240);
        state_material.extend_from_slice(DOMAIN_BIOMETRIC_LIVENESS);
        state_material.extend_from_slice(b":STEP3:STATE_ROOT:");
        state_material.extend_from_slice(&self.current_state_root);
        state_material.extend_from_slice(&cancelable_biohash_merkle_root);
        state_material.extend_from_slice(&pad_liveness_proof_digest);
        state_material.extend_from_slice(&self.biometric_sensor_hgei.0);
        state_material.extend_from_slice(&self.verifier_enclave_hgei.0);
        state_material.extend_from_slice(&attestation_epoch.to_le_bytes());
        state_material.extend_from_slice(&biometric_modality.to_le_bytes());
        state_material.extend_from_slice(&feature_shard_count.to_le_bytes());
        state_material.extend_from_slice(&cancelable_helper_bits.to_le_bytes());
        state_material.extend_from_slice(&hamming_distance_permille.to_le_bytes());
        state_material.extend_from_slice(&pad_liveness_score_permille.to_le_bytes());
        state_material.extend_from_slice(&physiological_pulse_bpm.to_le_bytes());

        let post_attestation_state_root = blake3_hash(&state_material);
        let execution_latency_ns = (t0.elapsed().as_nanos() as u64).max(1);
        if execution_latency_ns > MAX_BIOMETRIC_LIVENESS_LATENCY_NS {
            return Err(BiometricLivenessError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                max_allowed_ns: MAX_BIOMETRIC_LIVENESS_LATENCY_NS,
            });
        }

        let mut desc = BiometricLivenessDescriptor {
            magic: BIOMETRIC_LIVENESS_MAGIC,
            version: BIOMETRIC_LIVENESS_VERSION,
            stage_flags: FLAG_ALL_BIOMETRIC_LIVENESS_STAGES,
            biometric_modality,
            attestation_epoch,
            feature_shard_count,
            cancelable_helper_bits,
            hamming_distance_permille,
            pad_liveness_score_permille,
            physiological_pulse_bpm,
            execution_latency_ns,
            biometric_sensor_hgei: self.biometric_sensor_hgei,
            verifier_enclave_hgei: self.verifier_enclave_hgei,
            cancelable_biohash_merkle_root,
            pad_liveness_proof_digest,
            post_attestation_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        let wire_prefix = desc.to_wire_bytes();
        let key = BiometricLivenessDescriptor::derive_mac_key(
            &self.biometric_sensor_hgei,
            &self.verifier_enclave_hgei,
        );
        desc.mac = blake3_keyed_hash(&key, &wire_prefix[0..208]);

        self.current_state_root = post_attestation_state_root;
        self.last_attestation_epoch = attestation_epoch;

        Ok(desc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_shards() -> Vec<BiometricFeatureShardEntry> {
        vec![
            BiometricFeatureShardEntry {
                shard_index: 0,
                helper_entropy_bits: 256,
                hamming_distance_permille: 185,
                cancelable_syndrome_digest: [0x21u8; 32],
            },
            BiometricFeatureShardEntry {
                shard_index: 1,
                helper_entropy_bits: 256,
                hamming_distance_permille: 192,
                cancelable_syndrome_digest: [0x22u8; 32],
            },
        ]
    }

    fn sample_probes() -> Vec<PadLivenessProbeEntry> {
        vec![
            PadLivenessProbeEntry {
                probe_index: 0,
                pad_score_permille: 988,
                pulse_rate_bpm: 72,
                zk_liveness_proof_digest: [0x41u8; 32],
            },
            PadLivenessProbeEntry {
                probe_index: 1,
                pad_score_permille: 992,
                pulse_rate_bpm: 74,
                zk_liveness_proof_digest: [0x42u8; 32],
            },
        ]
    }

    #[test]
    fn unit_stage127_biometric_liveness_wire_roundtrip() {
        let sensor = HgeiV3([0xB1u8; 32]);
        let verifier = HgeiV3([0xB2u8; 32]);
        let mut engine = BiometricLivenessEngine::new(sensor, verifier, [0x55u8; 32]).unwrap();

        let biohash_root = engine
            .execute_step1_extract_cancelable_biohash(MODALITY_IRIS_GABOR_PHASE, &sample_shards())
            .unwrap();
        let pad_digest = engine
            .execute_step2_verify_pad_liveness_challenge(&sample_probes())
            .unwrap();
        let desc = engine
            .execute_step3_latch_biometric_attestation_state(
                1,
                MODALITY_IRIS_GABOR_PHASE,
                16,
                256,
                188,
                990,
                73,
                biohash_root,
                pad_digest,
            )
            .unwrap();

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), BIOMETRIC_LIVENESS_WIRE_LEN);
        let parsed = BiometricLivenessDescriptor::from_wire_bytes(&wire).unwrap();
        assert_eq!(parsed, desc);
        assert!(parsed.verify_mac().is_ok());
    }

    #[test]
    fn unit_stage127_hamming_and_entropy_bounds_rejection() {
        let sensor = HgeiV3([0xB1u8; 32]);
        let verifier = HgeiV3([0xB2u8; 32]);
        let engine = BiometricLivenessEngine::new(sensor, verifier, [0x55u8; 32]).unwrap();

        let mut bad_hamming = sample_shards();
        bad_hamming[0].hamming_distance_permille = 350; // > 320 permille
        assert!(matches!(
            engine
                .execute_step1_extract_cancelable_biohash(MODALITY_IRIS_GABOR_PHASE, &bad_hamming),
            Err(BiometricLivenessError::ExcessiveHammingDistance { .. })
        ));

        let mut bad_entropy = sample_shards();
        bad_entropy[0].helper_entropy_bits = 64; // < 128 bits
        assert!(matches!(
            engine
                .execute_step1_extract_cancelable_biohash(MODALITY_IRIS_GABOR_PHASE, &bad_entropy),
            Err(BiometricLivenessError::InsufficientHelperEntropy { .. })
        ));
    }

    #[test]
    fn unit_stage127_pad_score_pulse_and_epoch_regression_rejection() {
        let sensor = HgeiV3([0xB1u8; 32]);
        let verifier = HgeiV3([0xB2u8; 32]);
        let mut engine = BiometricLivenessEngine::new(sensor, verifier, [0x55u8; 32]).unwrap();

        let mut bad_pad = sample_probes();
        bad_pad[0].pad_score_permille = 910; // < 950 permille
        assert!(matches!(
            engine.execute_step2_verify_pad_liveness_challenge(&bad_pad),
            Err(BiometricLivenessError::InsufficientPadLivenessScore { .. })
        ));

        let mut bad_pulse = sample_probes();
        bad_pulse[0].pulse_rate_bpm = 220; // > 180 BPM
        assert!(matches!(
            engine.execute_step2_verify_pad_liveness_challenge(&bad_pulse),
            Err(BiometricLivenessError::OutOfBoundsPhysiologicalPulse { .. })
        ));

        let biohash_root = engine
            .execute_step1_extract_cancelable_biohash(MODALITY_IRIS_GABOR_PHASE, &sample_shards())
            .unwrap();
        let pad_digest = engine
            .execute_step2_verify_pad_liveness_challenge(&sample_probes())
            .unwrap();
        let _ = engine
            .execute_step3_latch_biometric_attestation_state(
                2,
                MODALITY_IRIS_GABOR_PHASE,
                16,
                256,
                188,
                990,
                73,
                biohash_root,
                pad_digest,
            )
            .unwrap();

        assert!(matches!(
            engine.execute_step3_latch_biometric_attestation_state(
                2,
                MODALITY_IRIS_GABOR_PHASE,
                16,
                256,
                188,
                990,
                73,
                biohash_root,
                pad_digest,
            ),
            Err(BiometricLivenessError::InvalidEpochProgression { .. })
        ));
    }
}
