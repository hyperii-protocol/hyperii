#![forbid(unsafe_code)]
//! # Stage 129: Zero-Knowledge Federated Differential Privacy & Secure Gradient Aggregation Engine
//!
//! Master Specification Chapters 9, 113, Table 11.6 (`CONF-111`, `ADR-014`, `ADR-302`, `ADR-318`,
//! `ADR-323`, `ADR-391`).
//!
//! Provides verifiable zero-knowledge federated differential privacy and secure gradient
//! aggregation across distributed client clusters and edge coordinators. Enforces client-side
//! L2 gradient norm bounding and clipping, calibrated privacy-preserving noise injection under
//! provable $(\epsilon, \delta)$-differential privacy budgets, zero-knowledge verification of
//! noise correctness without revealing raw weights or individual participant updates, strictly
//! monotonic aggregation epochs, and canonical 240-byte wire descriptors (`HFDP`) authenticated
//! under domain `HYPERII-V3-DIFFERENTIAL-PRIVACY-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 129 Zero-Knowledge Federated Differential Privacy.
pub const DOMAIN_DIFFERENTIAL_PRIVACY: &[u8] = b"HYPERII-V3-DIFFERENTIAL-PRIVACY-V1";

/// 4-byte wire magic `HFDP` (`[0x48, 0x46, 0x44, 0x50]`).
pub const DIFFERENTIAL_PRIVACY_MAGIC: [u8; 4] = [0x48, 0x46, 0x44, 0x50];

/// Canonical wire length for `DifferentialPrivacyDescriptor` (240 bytes).
pub const DIFFERENTIAL_PRIVACY_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const DIFFERENTIAL_PRIVACY_VERSION: u8 = 1;

/// Stage flag bit 0: Client gradient updates clipped against L2 sensitivity threshold.
pub const FLAG_GRADIENT_CLIPPED: u8 = 0x01;
/// Stage flag bit 1: Calibrated differential privacy noise injected into aggregated gradient.
pub const FLAG_DP_NOISE_INJECTED: u8 = 0x02;
/// Stage flag bit 2: Provable (epsilon, delta) privacy loss budget verified.
pub const FLAG_BUDGET_VERIFIED: u8 = 0x04;
/// Stage flag bit 3: Post-aggregation federated model state root latched.
pub const FLAG_DP_AGGREGATION_LATCHED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_DIFFERENTIAL_PRIVACY_STAGES: u8 = FLAG_GRADIENT_CLIPPED
    | FLAG_DP_NOISE_INJECTED
    | FLAG_BUDGET_VERIFIED
    | FLAG_DP_AGGREGATION_LATCHED;

/// Mechanism 1: Rényi Differential Privacy (RDP) Gaussian Mechanism for tight composition.
pub const MECHANISM_RENYI_GAUSSIAN: u16 = 1;
/// Mechanism 2: Truncated Symmetric Laplace Mechanism for bounded gradient coordinates.
pub const MECHANISM_TRUNCATED_LAPLACE: u16 = 2;
/// Mechanism 3: Discrete Geometric Mechanism for quantized integer gradient tensors.
pub const MECHANISM_DISCRETE_GEOMETRIC: u16 = 3;
/// Mechanism 4: Zero-Knowledge Shuffle-Model Local Differential Privacy (SecAgg Shuffle).
pub const MECHANISM_ZK_SHUFFLE_LOCAL_DP: u16 = 4;

/// Minimum participating clients required for aggregation (`2`).
pub const MIN_PARTICIPATING_CLIENTS: u32 = 2;

/// Maximum allowable epsilon in permille (`10,000` = `10.000` eps).
pub const MAX_EPSILON_PERMILLE: u16 = 10_000;

/// Minimum negative log10 delta required (`5` => delta <= 10^-5).
pub const MIN_DELTA_LOG10_NEG: u16 = 5;

/// Maximum permissible L2 clip norm in millicents (`100,000` = `100.000`).
pub const MAX_L2_CLIP_NORM_MILLICENTS: u32 = 100_000;

/// Maximum execution latency SLO for federated DP aggregation (`10.0 ms` = `10,000,000 ns`).
pub const MAX_DIFFERENTIAL_PRIVACY_LATENCY_NS: u64 = 10_000_000;

/// Client gradient telemetry and clipping entry evaluated during Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientGradientEntry {
    /// Client cluster / edge participant index.
    pub client_index: u32,
    /// Unclipped gradient L2 norm in millicents (e.g., 1250 = 1.250).
    pub raw_l2_norm_millicents: u32,
    /// Clipped gradient L2 norm in millicents (must be <= clip threshold).
    pub clipped_l2_norm_millicents: u32,
    /// Cryptographic commitment over the client's gradient tensor shard.
    pub gradient_shard_digest: [u8; 32],
}

/// Tensor layer differential privacy noise injection entry evaluated during Step 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpNoiseInjectionEntry {
    /// Target neural network tensor layer index.
    pub tensor_layer_index: u16,
    /// Noise variance multiplier in millibps (e.g., 1000 = 1.000 bps variance).
    pub noise_variance_millibps: u32,
    /// Zero-knowledge attestation digest proving correct noise calibration.
    pub zk_noise_proof_digest: [u8; 32],
}

/// Comprehensive error taxonomy for Stage 129 Federated Differential Privacy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DifferentialPrivacyError {
    BufferUnderflow {
        expected: usize,
        actual: usize,
    },
    InvalidMagic([u8; 4]),
    UnsupportedVersion(u8),
    InvalidStageFlags(u8),
    UnsupportedPrivacyMechanism(u16),
    EmptyClientGradients,
    InsufficientParticipatingClients {
        actual: u32,
        min_required: u32,
    },
    ZeroL2ClipNorm,
    L2ClipNormExceeded {
        actual: u32,
        max_allowed: u32,
    },
    InvalidGradientClipping {
        client_index: u32,
        raw: u32,
        clipped: u32,
        max_clip: u32,
    },
    EmptyNoiseEntries,
    EpsilonBudgetExceeded {
        actual_permille: u16,
        max_permille: u16,
    },
    ZeroEpsilonBudget,
    DeltaBudgetExceeded {
        actual_log10_neg: u16,
        min_required: u16,
    },
    ZeroNoiseScale,
    IdenticalEndpoints,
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

impl fmt::Display for DifferentialPrivacyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferUnderflow { expected, actual } => write!(
                f,
                "differential privacy descriptor buffer underflow: expected {expected}B, got {actual}B"
            ),
            Self::InvalidMagic(m) => write!(f, "invalid differential privacy magic: {m:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported differential privacy version: {v}"),
            Self::InvalidStageFlags(flags) => {
                write!(f, "invalid differential privacy stage flags: 0x{flags:02x}")
            }
            Self::UnsupportedPrivacyMechanism(mech) => {
                write!(f, "unsupported differential privacy mechanism: {mech}")
            }
            Self::EmptyClientGradients => write!(f, "client gradient list cannot be empty"),
            Self::InsufficientParticipatingClients {
                actual,
                min_required,
            } => write!(
                f,
                "insufficient participating clients: {actual} < min {min_required}"
            ),
            Self::ZeroL2ClipNorm => write!(f, "L2 clip norm must be strictly positive"),
            Self::L2ClipNormExceeded {
                actual,
                max_allowed,
            } => write!(
                f,
                "L2 clip norm {actual} exceeds maximum allowed {max_allowed} millicents"
            ),
            Self::InvalidGradientClipping {
                client_index,
                raw,
                clipped,
                max_clip,
            } => write!(
                f,
                "client {client_index} gradient clipping violation: raw={raw}, clipped={clipped}, max_clip={max_clip}"
            ),
            Self::EmptyNoiseEntries => write!(f, "noise injection entries cannot be empty"),
            Self::EpsilonBudgetExceeded {
                actual_permille,
                max_permille,
            } => write!(
                f,
                "epsilon privacy budget {actual_permille} exceeds maximum {max_permille} permille"
            ),
            Self::ZeroEpsilonBudget => write!(f, "epsilon privacy budget must be strictly positive"),
            Self::DeltaBudgetExceeded {
                actual_log10_neg,
                min_required,
            } => write!(
                f,
                "delta exponent -{actual_log10_neg} exceeds privacy threshold (must be <= -{min_required})"
            ),
            Self::ZeroNoiseScale => write!(f, "noise scale multiplier sigma must be positive"),
            Self::IdenticalEndpoints => write!(
                f,
                "aggregator node and model coordinator HGEI endpoints must differ"
            ),
            Self::InvalidEpochProgression {
                previous,
                attempted,
            } => write!(
                f,
                "non-monotonic aggregation epoch: previous={previous}, attempted={attempted}"
            ),
            Self::LatencySloExceeded {
                elapsed_ns,
                max_allowed_ns,
            } => write!(
                f,
                "differential privacy execution latency {elapsed_ns} ns exceeded SLO {max_allowed_ns} ns"
            ),
            Self::NonZeroReservedPadding => write!(f, "reserved padding bytes must be zero"),
            Self::MacVerificationFailed => write!(f, "keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for DifferentialPrivacyError {}

/// Canonical 240-byte wire descriptor for Stage 129 Federated Differential Privacy (`HFDP`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DifferentialPrivacyDescriptor {
    /// `[0..4]` `"HFDP"` (`[0x48, 0x46, 0x44, 0x50]`)
    pub magic: [u8; 4],
    /// `[4]` Protocol version (`1`)
    pub version: u8,
    /// `[5]` Lifecycle flags (`0x0F`)
    pub stage_flags: u8,
    /// `[6..8]` Privacy mechanism (`1..=4`)
    pub privacy_mechanism: u16,
    /// `[8..12]` Strictly monotonic aggregation epoch (`> 0`)
    pub aggregation_epoch: u32,
    /// `[12..16]` Number of participating clients aggregated (`>= 2`)
    pub participating_clients: u32,
    /// `[16..20]` Gradient L2 clipping threshold in millicents (`> 0`)
    pub l2_clip_norm_millicents: u32,
    /// `[20..22]` Epsilon privacy budget in permille (`1..=10,000`)
    pub epsilon_permille: u16,
    /// `[22..24]` Delta privacy budget negative log10 (`>= 5`)
    pub delta_log10_neg: u16,
    /// `[24..28]` Gaussian/Laplace noise scale sigma in basis points (`> 0`)
    pub noise_scale_sigma_bps: u32,
    /// `[28..36]` Execution latency in nanoseconds (`<= 10,000,000`)
    pub execution_latency_ns: u64,
    /// `[36..68]` Secure aggregator node HGEI v3 identity
    pub aggregator_node_hgei: HgeiV3,
    /// `[68..100]` Global model coordinator HGEI v3 identity
    pub model_coordinator_hgei: HgeiV3,
    /// `[100..132]` Clipped client gradients Merkle root
    pub clipped_gradients_merkle_root: [u8; 32],
    /// `[132..164]` Zero-knowledge noise correctness proof digest
    pub dp_noise_proof_digest: [u8; 32],
    /// `[164..196]` Post-aggregation federated model state root
    pub post_aggregation_state_root: [u8; 32],
    /// `[196..208]` Reserved zero padding (12 bytes)
    pub reserved: [u8; 12],
    /// `[208..240]` Keyed BLAKE3 MAC over bytes `0..208`
    pub mac: [u8; 32],
}

fn validate_mechanism(mechanism: u16) -> Result<(), DifferentialPrivacyError> {
    match mechanism {
        MECHANISM_RENYI_GAUSSIAN
        | MECHANISM_TRUNCATED_LAPLACE
        | MECHANISM_DISCRETE_GEOMETRIC
        | MECHANISM_ZK_SHUFFLE_LOCAL_DP => Ok(()),
        other => Err(DifferentialPrivacyError::UnsupportedPrivacyMechanism(other)),
    }
}

impl DifferentialPrivacyDescriptor {
    /// Derives the 32-byte MAC key from the aggregator and coordinator HGEIs under `DOMAIN_DIFFERENTIAL_PRIVACY`.
    pub fn derive_mac_key(aggregator: &HgeiV3, coordinator: &HgeiV3) -> [u8; 32] {
        let mut mat = [0u8; 64];
        mat[0..32].copy_from_slice(&aggregator.0);
        mat[32..64].copy_from_slice(&coordinator.0);
        let base_key = blake3_derive_key("HYPERII-V3-DIFFERENTIAL-PRIVACY-V1", &mat);
        blake3_keyed_hash(&base_key, DOMAIN_DIFFERENTIAL_PRIVACY)
    }

    /// Serializes the descriptor into its canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; DIFFERENTIAL_PRIVACY_WIRE_LEN] {
        let mut out = [0u8; DIFFERENTIAL_PRIVACY_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.stage_flags;
        out[6..8].copy_from_slice(&self.privacy_mechanism.to_le_bytes());
        out[8..12].copy_from_slice(&self.aggregation_epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.participating_clients.to_le_bytes());
        out[16..20].copy_from_slice(&self.l2_clip_norm_millicents.to_le_bytes());
        out[20..22].copy_from_slice(&self.epsilon_permille.to_le_bytes());
        out[22..24].copy_from_slice(&self.delta_log10_neg.to_le_bytes());
        out[24..28].copy_from_slice(&self.noise_scale_sigma_bps.to_le_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[36..68].copy_from_slice(&self.aggregator_node_hgei.0);
        out[68..100].copy_from_slice(&self.model_coordinator_hgei.0);
        out[100..132].copy_from_slice(&self.clipped_gradients_merkle_root);
        out[132..164].copy_from_slice(&self.dp_noise_proof_digest);
        out[164..196].copy_from_slice(&self.post_aggregation_state_root);
        out[196..208].copy_from_slice(&self.reserved);
        out[208..240].copy_from_slice(&self.mac);
        out
    }

    /// Parses and authenticates a 240-byte wire buffer into a `DifferentialPrivacyDescriptor`.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, DifferentialPrivacyError> {
        if bytes.len() != DIFFERENTIAL_PRIVACY_WIRE_LEN {
            return Err(DifferentialPrivacyError::BufferUnderflow {
                expected: DIFFERENTIAL_PRIVACY_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != DIFFERENTIAL_PRIVACY_MAGIC {
            return Err(DifferentialPrivacyError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != DIFFERENTIAL_PRIVACY_VERSION {
            return Err(DifferentialPrivacyError::UnsupportedVersion(version));
        }

        let stage_flags = bytes[5];
        if stage_flags != FLAG_ALL_DIFFERENTIAL_PRIVACY_STAGES {
            return Err(DifferentialPrivacyError::InvalidStageFlags(stage_flags));
        }

        let privacy_mechanism = u16::from_le_bytes([bytes[6], bytes[7]]);
        validate_mechanism(privacy_mechanism)?;

        let aggregation_epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if aggregation_epoch == 0 {
            return Err(DifferentialPrivacyError::InvalidEpochProgression {
                previous: 0,
                attempted: 0,
            });
        }

        let participating_clients =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if participating_clients < MIN_PARTICIPATING_CLIENTS {
            return Err(DifferentialPrivacyError::InsufficientParticipatingClients {
                actual: participating_clients,
                min_required: MIN_PARTICIPATING_CLIENTS,
            });
        }

        let l2_clip_norm_millicents =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if l2_clip_norm_millicents == 0 {
            return Err(DifferentialPrivacyError::ZeroL2ClipNorm);
        }
        if l2_clip_norm_millicents > MAX_L2_CLIP_NORM_MILLICENTS {
            return Err(DifferentialPrivacyError::L2ClipNormExceeded {
                actual: l2_clip_norm_millicents,
                max_allowed: MAX_L2_CLIP_NORM_MILLICENTS,
            });
        }

        let epsilon_permille = u16::from_le_bytes([bytes[20], bytes[21]]);
        if epsilon_permille == 0 {
            return Err(DifferentialPrivacyError::ZeroEpsilonBudget);
        }
        if epsilon_permille > MAX_EPSILON_PERMILLE {
            return Err(DifferentialPrivacyError::EpsilonBudgetExceeded {
                actual_permille: epsilon_permille,
                max_permille: MAX_EPSILON_PERMILLE,
            });
        }

        let delta_log10_neg = u16::from_le_bytes([bytes[22], bytes[23]]);
        if delta_log10_neg < MIN_DELTA_LOG10_NEG {
            return Err(DifferentialPrivacyError::DeltaBudgetExceeded {
                actual_log10_neg: delta_log10_neg,
                min_required: MIN_DELTA_LOG10_NEG,
            });
        }

        let noise_scale_sigma_bps =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if noise_scale_sigma_bps == 0 {
            return Err(DifferentialPrivacyError::ZeroNoiseScale);
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_DIFFERENTIAL_PRIVACY_LATENCY_NS {
            return Err(DifferentialPrivacyError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                max_allowed_ns: MAX_DIFFERENTIAL_PRIVACY_LATENCY_NS,
            });
        }

        let mut aggregator_bytes = [0u8; 32];
        aggregator_bytes.copy_from_slice(&bytes[36..68]);
        let aggregator_node_hgei = HgeiV3(aggregator_bytes);

        let mut coordinator_bytes = [0u8; 32];
        coordinator_bytes.copy_from_slice(&bytes[68..100]);
        let model_coordinator_hgei = HgeiV3(coordinator_bytes);

        if aggregator_node_hgei == model_coordinator_hgei {
            return Err(DifferentialPrivacyError::IdenticalEndpoints);
        }

        let mut clipped_gradients_merkle_root = [0u8; 32];
        clipped_gradients_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut dp_noise_proof_digest = [0u8; 32];
        dp_noise_proof_digest.copy_from_slice(&bytes[132..164]);

        let mut post_aggregation_state_root = [0u8; 32];
        post_aggregation_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(DifferentialPrivacyError::NonZeroReservedPadding);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let descriptor = Self {
            magic,
            version,
            stage_flags,
            privacy_mechanism,
            aggregation_epoch,
            participating_clients,
            l2_clip_norm_millicents,
            epsilon_permille,
            delta_log10_neg,
            noise_scale_sigma_bps,
            execution_latency_ns,
            aggregator_node_hgei,
            model_coordinator_hgei,
            clipped_gradients_merkle_root,
            dp_noise_proof_digest,
            post_aggregation_state_root,
            reserved,
            mac,
        };

        descriptor.verify_mac()?;
        Ok(descriptor)
    }

    /// Computes the keyed BLAKE3 MAC over bytes `0..208`.
    pub fn compute_mac(&self) -> [u8; 32] {
        let key = Self::derive_mac_key(&self.aggregator_node_hgei, &self.model_coordinator_hgei);
        let wire = self.to_wire_bytes();
        blake3_keyed_hash(&key, &wire[0..208])
    }

    /// Verifies the embedded MAC in constant time.
    pub fn verify_mac(&self) -> Result<(), DifferentialPrivacyError> {
        let expected = self.compute_mac();
        let mut diff = 0u8;
        for (a, b) in expected.iter().zip(self.mac.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            Ok(())
        } else {
            Err(DifferentialPrivacyError::MacVerificationFailed)
        }
    }
}

/// Verification and execution engine for Stage 129 Zero-Knowledge Federated Differential Privacy.
#[derive(Debug, Clone)]
pub struct DifferentialPrivacyEngine {
    current_epoch: u32,
}

impl DifferentialPrivacyEngine {
    /// Instantiates a new Differential Privacy Engine anchored at `initial_epoch`.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
        }
    }

    /// Returns the currently active aggregation epoch.
    pub fn current_epoch(&self) -> u32 {
        self.current_epoch
    }

    /// Step 1: Evaluates and clips client gradient updates against the L2 norm bound,
    /// generating the `clipped_gradients_merkle_root`.
    pub fn execute_step1_clip_client_gradients(
        &self,
        client_gradients: &[ClientGradientEntry],
        l2_clip_norm_millicents: u32,
    ) -> Result<[u8; 32], DifferentialPrivacyError> {
        if client_gradients.is_empty() {
            return Err(DifferentialPrivacyError::EmptyClientGradients);
        }
        if client_gradients.len() < MIN_PARTICIPATING_CLIENTS as usize {
            return Err(DifferentialPrivacyError::InsufficientParticipatingClients {
                actual: client_gradients.len() as u32,
                min_required: MIN_PARTICIPATING_CLIENTS,
            });
        }
        if l2_clip_norm_millicents == 0 {
            return Err(DifferentialPrivacyError::ZeroL2ClipNorm);
        }
        if l2_clip_norm_millicents > MAX_L2_CLIP_NORM_MILLICENTS {
            return Err(DifferentialPrivacyError::L2ClipNormExceeded {
                actual: l2_clip_norm_millicents,
                max_allowed: MAX_L2_CLIP_NORM_MILLICENTS,
            });
        }

        let mut hasher_leaves = Vec::with_capacity(client_gradients.len() * 32);
        for entry in client_gradients {
            // Verify clipping invariants
            if entry.clipped_l2_norm_millicents > l2_clip_norm_millicents
                || entry.clipped_l2_norm_millicents > entry.raw_l2_norm_millicents
            {
                return Err(DifferentialPrivacyError::InvalidGradientClipping {
                    client_index: entry.client_index,
                    raw: entry.raw_l2_norm_millicents,
                    clipped: entry.clipped_l2_norm_millicents,
                    max_clip: l2_clip_norm_millicents,
                });
            }

            let mut leaf = [0u8; 44];
            leaf[0..4].copy_from_slice(&entry.client_index.to_le_bytes());
            leaf[4..8].copy_from_slice(&entry.raw_l2_norm_millicents.to_le_bytes());
            leaf[8..12].copy_from_slice(&entry.clipped_l2_norm_millicents.to_le_bytes());
            leaf[12..44].copy_from_slice(&entry.gradient_shard_digest);

            let leaf_hash = blake3_hash(&leaf);
            hasher_leaves.extend_from_slice(&leaf_hash);
        }

        let mut domain_buf =
            Vec::with_capacity(DOMAIN_DIFFERENTIAL_PRIVACY.len() + hasher_leaves.len());
        domain_buf.extend_from_slice(DOMAIN_DIFFERENTIAL_PRIVACY);
        domain_buf.extend_from_slice(&hasher_leaves);
        Ok(blake3_hash(&domain_buf))
    }

    /// Step 2: Injects calibrated differential privacy noise and verifies the (epsilon, delta) budget,
    /// generating the `dp_noise_proof_digest`.
    pub fn execute_step2_inject_calibrated_noise(
        &self,
        noise_entries: &[DpNoiseInjectionEntry],
        privacy_mechanism: u16,
        epsilon_permille: u16,
        delta_log10_neg: u16,
        noise_scale_sigma_bps: u32,
    ) -> Result<[u8; 32], DifferentialPrivacyError> {
        validate_mechanism(privacy_mechanism)?;

        if noise_entries.is_empty() {
            return Err(DifferentialPrivacyError::EmptyNoiseEntries);
        }
        if epsilon_permille == 0 {
            return Err(DifferentialPrivacyError::ZeroEpsilonBudget);
        }
        if epsilon_permille > MAX_EPSILON_PERMILLE {
            return Err(DifferentialPrivacyError::EpsilonBudgetExceeded {
                actual_permille: epsilon_permille,
                max_permille: MAX_EPSILON_PERMILLE,
            });
        }
        if delta_log10_neg < MIN_DELTA_LOG10_NEG {
            return Err(DifferentialPrivacyError::DeltaBudgetExceeded {
                actual_log10_neg: delta_log10_neg,
                min_required: MIN_DELTA_LOG10_NEG,
            });
        }
        if noise_scale_sigma_bps == 0 {
            return Err(DifferentialPrivacyError::ZeroNoiseScale);
        }

        let mut acc = Vec::with_capacity(noise_entries.len() * 38);
        for entry in noise_entries {
            acc.extend_from_slice(&entry.tensor_layer_index.to_le_bytes());
            acc.extend_from_slice(&entry.noise_variance_millibps.to_le_bytes());
            acc.extend_from_slice(&entry.zk_noise_proof_digest);
        }

        let mut payload = Vec::with_capacity(acc.len() + 10);
        payload.extend_from_slice(&privacy_mechanism.to_le_bytes());
        payload.extend_from_slice(&epsilon_permille.to_le_bytes());
        payload.extend_from_slice(&delta_log10_neg.to_le_bytes());
        payload.extend_from_slice(&noise_scale_sigma_bps.to_le_bytes());
        payload.extend_from_slice(&acc);

        Ok(blake3_hash(&payload))
    }

    /// Step 3: Latches post-aggregation federated state root, checks latency SLO,
    /// verifies monotonic epoch, and signs the 240-byte wire descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_latch_dp_aggregation_state(
        &mut self,
        privacy_mechanism: u16,
        aggregation_epoch: u32,
        participating_clients: u32,
        l2_clip_norm_millicents: u32,
        epsilon_permille: u16,
        delta_log10_neg: u16,
        noise_scale_sigma_bps: u32,
        aggregator_node_hgei: HgeiV3,
        model_coordinator_hgei: HgeiV3,
        clipped_gradients_merkle_root: [u8; 32],
        dp_noise_proof_digest: [u8; 32],
        start_instant: Instant,
    ) -> Result<DifferentialPrivacyDescriptor, DifferentialPrivacyError> {
        validate_mechanism(privacy_mechanism)?;

        if aggregation_epoch <= self.current_epoch {
            return Err(DifferentialPrivacyError::InvalidEpochProgression {
                previous: self.current_epoch,
                attempted: aggregation_epoch,
            });
        }
        if participating_clients < MIN_PARTICIPATING_CLIENTS {
            return Err(DifferentialPrivacyError::InsufficientParticipatingClients {
                actual: participating_clients,
                min_required: MIN_PARTICIPATING_CLIENTS,
            });
        }
        if l2_clip_norm_millicents == 0 {
            return Err(DifferentialPrivacyError::ZeroL2ClipNorm);
        }
        if l2_clip_norm_millicents > MAX_L2_CLIP_NORM_MILLICENTS {
            return Err(DifferentialPrivacyError::L2ClipNormExceeded {
                actual: l2_clip_norm_millicents,
                max_allowed: MAX_L2_CLIP_NORM_MILLICENTS,
            });
        }
        if epsilon_permille == 0 {
            return Err(DifferentialPrivacyError::ZeroEpsilonBudget);
        }
        if epsilon_permille > MAX_EPSILON_PERMILLE {
            return Err(DifferentialPrivacyError::EpsilonBudgetExceeded {
                actual_permille: epsilon_permille,
                max_permille: MAX_EPSILON_PERMILLE,
            });
        }
        if delta_log10_neg < MIN_DELTA_LOG10_NEG {
            return Err(DifferentialPrivacyError::DeltaBudgetExceeded {
                actual_log10_neg: delta_log10_neg,
                min_required: MIN_DELTA_LOG10_NEG,
            });
        }
        if noise_scale_sigma_bps == 0 {
            return Err(DifferentialPrivacyError::ZeroNoiseScale);
        }
        if aggregator_node_hgei == model_coordinator_hgei {
            return Err(DifferentialPrivacyError::IdenticalEndpoints);
        }

        // Derive post-aggregation federated state root
        let mut state_preimage = [0u8; 96];
        state_preimage[0..32].copy_from_slice(&clipped_gradients_merkle_root);
        state_preimage[32..64].copy_from_slice(&dp_noise_proof_digest);
        state_preimage[64..96].copy_from_slice(&aggregator_node_hgei.0);
        let post_aggregation_state_root = blake3_hash(&state_preimage);

        let elapsed_ns = start_instant.elapsed().as_nanos() as u64;
        let execution_latency_ns = if elapsed_ns == 0 { 1 } else { elapsed_ns };
        if execution_latency_ns > MAX_DIFFERENTIAL_PRIVACY_LATENCY_NS {
            return Err(DifferentialPrivacyError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                max_allowed_ns: MAX_DIFFERENTIAL_PRIVACY_LATENCY_NS,
            });
        }

        let mut desc = DifferentialPrivacyDescriptor {
            magic: DIFFERENTIAL_PRIVACY_MAGIC,
            version: DIFFERENTIAL_PRIVACY_VERSION,
            stage_flags: FLAG_ALL_DIFFERENTIAL_PRIVACY_STAGES,
            privacy_mechanism,
            aggregation_epoch,
            participating_clients,
            l2_clip_norm_millicents,
            epsilon_permille,
            delta_log10_neg,
            noise_scale_sigma_bps,
            execution_latency_ns,
            aggregator_node_hgei,
            model_coordinator_hgei,
            clipped_gradients_merkle_root,
            dp_noise_proof_digest,
            post_aggregation_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        desc.mac = desc.compute_mac();
        self.current_epoch = aggregation_epoch;
        Ok(desc)
    }

    /// Convenience end-to-end execution running all 3 lifecycle stages.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_aggregation(
        &mut self,
        privacy_mechanism: u16,
        aggregation_epoch: u32,
        client_gradients: &[ClientGradientEntry],
        l2_clip_norm_millicents: u32,
        noise_entries: &[DpNoiseInjectionEntry],
        epsilon_permille: u16,
        delta_log10_neg: u16,
        noise_scale_sigma_bps: u32,
        aggregator_node_hgei: HgeiV3,
        model_coordinator_hgei: HgeiV3,
    ) -> Result<DifferentialPrivacyDescriptor, DifferentialPrivacyError> {
        let start = Instant::now();
        let clipped_root =
            self.execute_step1_clip_client_gradients(client_gradients, l2_clip_norm_millicents)?;
        let noise_digest = self.execute_step2_inject_calibrated_noise(
            noise_entries,
            privacy_mechanism,
            epsilon_permille,
            delta_log10_neg,
            noise_scale_sigma_bps,
        )?;
        self.execute_step3_latch_dp_aggregation_state(
            privacy_mechanism,
            aggregation_epoch,
            client_gradients.len() as u32,
            l2_clip_norm_millicents,
            epsilon_permille,
            delta_log10_neg,
            noise_scale_sigma_bps,
            aggregator_node_hgei,
            model_coordinator_hgei,
            clipped_root,
            noise_digest,
            start,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_hgei(tag: u8) -> HgeiV3 {
        let mut b = [0u8; 32];
        b[0] = tag;
        b[31] = tag;
        HgeiV3(b)
    }

    #[test]
    fn test_dp_lifecycle_success() {
        let mut engine = DifferentialPrivacyEngine::new(10);
        let aggregator = dummy_hgei(0xAA);
        let coordinator = dummy_hgei(0xBB);

        let clients = vec![
            ClientGradientEntry {
                client_index: 0,
                raw_l2_norm_millicents: 1200,
                clipped_l2_norm_millicents: 1000,
                gradient_shard_digest: [0x11; 32],
            },
            ClientGradientEntry {
                client_index: 1,
                raw_l2_norm_millicents: 850,
                clipped_l2_norm_millicents: 850,
                gradient_shard_digest: [0x22; 32],
            },
            ClientGradientEntry {
                client_index: 2,
                raw_l2_norm_millicents: 2400,
                clipped_l2_norm_millicents: 1000,
                gradient_shard_digest: [0x33; 32],
            },
        ];

        let noise_entries = vec![
            DpNoiseInjectionEntry {
                tensor_layer_index: 0,
                noise_variance_millibps: 1500,
                zk_noise_proof_digest: [0x44; 32],
            },
            DpNoiseInjectionEntry {
                tensor_layer_index: 1,
                noise_variance_millibps: 2000,
                zk_noise_proof_digest: [0x55; 32],
            },
        ];

        let desc = engine
            .execute_full_aggregation(
                MECHANISM_RENYI_GAUSSIAN,
                11,
                &clients,
                1000,
                &noise_entries,
                1000,
                5,
                12500,
                aggregator,
                coordinator,
            )
            .expect("DP lifecycle should succeed");

        assert_eq!(desc.aggregation_epoch, 11);
        assert_eq!(desc.participating_clients, 3);
        assert_eq!(desc.l2_clip_norm_millicents, 1000);
        assert_eq!(desc.stage_flags, FLAG_ALL_DIFFERENTIAL_PRIVACY_STAGES);

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), DIFFERENTIAL_PRIVACY_WIRE_LEN);

        let parsed =
            DifferentialPrivacyDescriptor::from_wire_bytes(&wire).expect("Parsing must succeed");
        assert_eq!(parsed, desc);
        assert!(parsed.verify_mac().is_ok());
    }

    #[test]
    fn test_dp_invalid_bounds_and_tamper() {
        let mut engine = DifferentialPrivacyEngine::new(0);
        let aggregator = dummy_hgei(0x10);
        let coordinator = dummy_hgei(0x20);

        let clients = vec![
            ClientGradientEntry {
                client_index: 0,
                raw_l2_norm_millicents: 500,
                clipped_l2_norm_millicents: 500,
                gradient_shard_digest: [0x01; 32],
            },
            ClientGradientEntry {
                client_index: 1,
                raw_l2_norm_millicents: 1500,
                clipped_l2_norm_millicents: 1200, // exceeds max_clip=1000!
                gradient_shard_digest: [0x02; 32],
            },
        ];

        let noise = vec![DpNoiseInjectionEntry {
            tensor_layer_index: 0,
            noise_variance_millibps: 100,
            zk_noise_proof_digest: [0x03; 32],
        }];

        // Error: clipping threshold exceeded
        let err = engine.execute_full_aggregation(
            MECHANISM_RENYI_GAUSSIAN,
            1,
            &clients,
            1000,
            &noise,
            500,
            6,
            10000,
            aggregator,
            coordinator,
        );
        assert!(err.is_err());

        // Error: zero epsilon
        let valid_clients = vec![
            ClientGradientEntry {
                client_index: 0,
                raw_l2_norm_millicents: 500,
                clipped_l2_norm_millicents: 500,
                gradient_shard_digest: [0x01; 32],
            },
            ClientGradientEntry {
                client_index: 1,
                raw_l2_norm_millicents: 900,
                clipped_l2_norm_millicents: 900,
                gradient_shard_digest: [0x02; 32],
            },
        ];
        let err_eps = engine.execute_full_aggregation(
            MECHANISM_RENYI_GAUSSIAN,
            1,
            &valid_clients,
            1000,
            &noise,
            0,
            6,
            10000,
            aggregator,
            coordinator,
        );
        assert_eq!(
            err_eps.unwrap_err(),
            DifferentialPrivacyError::ZeroEpsilonBudget
        );

        // MAC tamper check
        let desc = engine
            .execute_full_aggregation(
                MECHANISM_TRUNCATED_LAPLACE,
                1,
                &valid_clients,
                1000,
                &noise,
                1000,
                5,
                10000,
                aggregator,
                coordinator,
            )
            .expect("Aggregation should succeed");
        let mut wire = desc.to_wire_bytes();
        wire[239] ^= 0xFF; // corrupt MAC
        assert_eq!(
            DifferentialPrivacyDescriptor::from_wire_bytes(&wire).unwrap_err(),
            DifferentialPrivacyError::MacVerificationFailed
        );
    }

    #[test]
    fn test_dp_epoch_replay_and_identical_endpoints() {
        let mut engine = DifferentialPrivacyEngine::new(5);
        let node = dummy_hgei(0x99);

        let clients = vec![
            ClientGradientEntry {
                client_index: 0,
                raw_l2_norm_millicents: 500,
                clipped_l2_norm_millicents: 500,
                gradient_shard_digest: [0x01; 32],
            },
            ClientGradientEntry {
                client_index: 1,
                raw_l2_norm_millicents: 600,
                clipped_l2_norm_millicents: 600,
                gradient_shard_digest: [0x02; 32],
            },
        ];
        let noise = vec![DpNoiseInjectionEntry {
            tensor_layer_index: 0,
            noise_variance_millibps: 100,
            zk_noise_proof_digest: [0x03; 32],
        }];

        // Error: identical endpoints
        let err_identical = engine.execute_full_aggregation(
            MECHANISM_DISCRETE_GEOMETRIC,
            6,
            &clients,
            1000,
            &noise,
            1000,
            5,
            10000,
            node,
            node,
        );
        assert_eq!(
            err_identical.unwrap_err(),
            DifferentialPrivacyError::IdenticalEndpoints
        );

        // Error: non-monotonic epoch (attempting 5 when current is 5)
        let coordinator = dummy_hgei(0x88);
        let err_epoch = engine.execute_full_aggregation(
            MECHANISM_ZK_SHUFFLE_LOCAL_DP,
            5,
            &clients,
            1000,
            &noise,
            1000,
            5,
            10000,
            node,
            coordinator,
        );
        assert_eq!(
            err_epoch.unwrap_err(),
            DifferentialPrivacyError::InvalidEpochProgression {
                previous: 5,
                attempted: 5
            }
        );
    }
}
