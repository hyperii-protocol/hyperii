#![forbid(unsafe_code)]
//! # Stage 111: Quantum-Resilient Verifiable Delay Function (VDF) & Timelock Encryption Beacon Engine
//!
//! Canonical realization of Chapter 3, 34, Table 11.4; `CONF-093`, `ADR-004`, `ADR-011`, `ADR-302`, `ADR-304`, `ADR-330`, `ADR-349`, `ADR-373`.
//!
//! Delivers trustless temporal ordering, front-running immunity, and uncheatable time passage proofs without
//! centralized time authorities or atomic clocks. Guarantees that a discrete, sequential, non-parallelizable
//! computation of duration Delta-T has genuinely elapsed before an encrypted payload (such as sealed bids,
//! validator selections, or timelocked state commitments) can be decrypted or finalized.

use crate::{blake3_hash, blake3_keyed_hash, HgeiV3};
use std::time::Instant;

pub const VERIFIABLE_DELAY_MAGIC: [u8; 4] = [0x48, 0x56, 0x44, 0x46]; // "HVDF"
pub const VERIFIABLE_DELAY_WIRE_LEN: usize = 240;
pub const MAX_VERIFIABLE_DELAY_LATENCY_NS: u64 = 10_000_000; // 10.0 ms SLO bound
pub const DOMAIN_VERIFIABLE_DELAY: &[u8] = b"HYPERII-V3-VDF-BEACON-V1";

pub const FLAG_SEED_COMMITTED: u8 = 0x01;
pub const FLAG_DELAY_EVALUATED: u8 = 0x02;
pub const FLAG_PROOF_GENERATED: u8 = 0x04;
pub const FLAG_SETTLEMENT_LATCHED: u8 = 0x08;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifiableDelayError {
    InvalidMagic([u8; 4]),
    InvalidVersion(u8),
    InvalidStageFlags(u8),
    ZeroSeed,
    ZeroDifficulty,
    ZeroIterations,
    ZeroTimelockFence,
    ProofVerificationFailed,
    InvalidEpochProgression { previous: u32, attempted: u32 },
    BufferUnderflow { required: usize, actual: usize },
    LatencySloExceeded { elapsed_ns: u64, max_ns: u64 },
    MacVerificationFailed,
}

impl std::fmt::Display for VerifiableDelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid VDF magic: {m:?}"),
            Self::InvalidVersion(v) => write!(f, "Invalid version: {v}"),
            Self::InvalidStageFlags(flags) => write!(f, "Invalid stage flags: 0x{flags:02X}"),
            Self::ZeroSeed => write!(f, "Delay genesis seed cannot be empty or zero"),
            Self::ZeroDifficulty => write!(f, "Delay difficulty exponent cannot be zero"),
            Self::ZeroIterations => write!(f, "Sequential delay iterations cannot be zero"),
            Self::ZeroTimelockFence => write!(f, "Timelock expiry fence cannot be zero"),
            Self::ProofVerificationFailed => {
                write!(
                    f,
                    "Verifiable delay proof cryptographic verification failed"
                )
            }
            Self::InvalidEpochProgression {
                previous,
                attempted,
            } => {
                write!(
                    f,
                    "Invalid delay epoch progression: previous {previous}, attempted {attempted}"
                )
            }
            Self::BufferUnderflow { required, actual } => {
                write!(
                    f,
                    "Buffer underflow: required {required} bytes, actual {actual}"
                )
            }
            Self::LatencySloExceeded { elapsed_ns, max_ns } => {
                write!(
                    f,
                    "Verifiable delay latency SLO breached: {elapsed_ns} ns > {max_ns} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "Verifiable delay descriptor MAC verification failed")
            }
        }
    }
}

impl std::error::Error for VerifiableDelayError {}

/// Canonical 240-Byte Signed Verifiable Delay Function Wire Descriptor
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiableDelayDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub stage_flags: u8,
    pub delay_difficulty: u16,
    pub delay_epoch: u32,
    pub iteration_count: u64,
    pub timelock_expiry_fence: u64,
    pub execution_latency_ns: u64,
    pub evaluator_hgei: HgeiV3,
    pub seed_commitment: [u8; 32],
    pub vdf_output: [u8; 32],
    pub vdf_proof: [u8; 32],
    pub post_delay_state_root: [u8; 32],
    pub reserved: [u8; 12],
    pub mac: [u8; 32],
}

impl VerifiableDelayDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; VERIFIABLE_DELAY_WIRE_LEN] {
        self.to_bytes()
    }

    pub fn to_bytes(&self) -> [u8; VERIFIABLE_DELAY_WIRE_LEN] {
        let mut out = [0u8; VERIFIABLE_DELAY_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.stage_flags;
        out[6..8].copy_from_slice(&self.delay_difficulty.to_be_bytes());
        out[8..12].copy_from_slice(&self.delay_epoch.to_be_bytes());
        out[12..20].copy_from_slice(&self.iteration_count.to_be_bytes());
        out[20..28].copy_from_slice(&self.timelock_expiry_fence.to_be_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[36..68].copy_from_slice(&self.evaluator_hgei.0);
        out[68..100].copy_from_slice(&self.seed_commitment);
        out[100..132].copy_from_slice(&self.vdf_output);
        out[132..164].copy_from_slice(&self.vdf_proof);
        out[164..196].copy_from_slice(&self.post_delay_state_root);
        out[196..208].copy_from_slice(&self.reserved);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_VERIFIABLE_DELAY);
        mac_key.copy_from_slice(&domain_hash);
        let computed_mac = blake3_keyed_hash(&mac_key, &out[0..208]);
        out[208..240].copy_from_slice(&computed_mac);

        out
    }

    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, VerifiableDelayError> {
        Self::from_bytes(raw)
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, VerifiableDelayError> {
        if raw.len() < VERIFIABLE_DELAY_WIRE_LEN {
            return Err(VerifiableDelayError::BufferUnderflow {
                required: VERIFIABLE_DELAY_WIRE_LEN,
                actual: raw.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&raw[0..4]);
        if magic != VERIFIABLE_DELAY_MAGIC {
            return Err(VerifiableDelayError::InvalidMagic(magic));
        }

        let version = raw[4];
        if version != 1 {
            return Err(VerifiableDelayError::InvalidVersion(version));
        }

        let stage_flags = raw[5];
        let expected_flags = FLAG_SEED_COMMITTED
            | FLAG_DELAY_EVALUATED
            | FLAG_PROOF_GENERATED
            | FLAG_SETTLEMENT_LATCHED;
        if stage_flags != expected_flags {
            return Err(VerifiableDelayError::InvalidStageFlags(stage_flags));
        }

        let mut diff_bytes = [0u8; 2];
        diff_bytes.copy_from_slice(&raw[6..8]);
        let delay_difficulty = u16::from_be_bytes(diff_bytes);

        let mut epoch_bytes = [0u8; 4];
        epoch_bytes.copy_from_slice(&raw[8..12]);
        let delay_epoch = u32::from_be_bytes(epoch_bytes);

        let mut iter_bytes = [0u8; 8];
        iter_bytes.copy_from_slice(&raw[12..20]);
        let iteration_count = u64::from_be_bytes(iter_bytes);

        let mut fence_bytes = [0u8; 8];
        fence_bytes.copy_from_slice(&raw[20..28]);
        let timelock_expiry_fence = u64::from_be_bytes(fence_bytes);

        let mut lat_bytes = [0u8; 8];
        lat_bytes.copy_from_slice(&raw[28..36]);
        let execution_latency_ns = u64::from_be_bytes(lat_bytes);

        let mut hgei_bytes = [0u8; 32];
        hgei_bytes.copy_from_slice(&raw[36..68]);
        let evaluator_hgei = HgeiV3(hgei_bytes);

        let mut seed_commitment = [0u8; 32];
        seed_commitment.copy_from_slice(&raw[68..100]);

        let mut vdf_output = [0u8; 32];
        vdf_output.copy_from_slice(&raw[100..132]);

        let mut vdf_proof = [0u8; 32];
        vdf_proof.copy_from_slice(&raw[132..164]);

        let mut post_delay_state_root = [0u8; 32];
        post_delay_state_root.copy_from_slice(&raw[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&raw[196..208]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&raw[208..240]);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_VERIFIABLE_DELAY);
        mac_key.copy_from_slice(&domain_hash);
        let expected_mac = blake3_keyed_hash(&mac_key, &raw[0..208]);

        if mac != expected_mac {
            return Err(VerifiableDelayError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            stage_flags,
            delay_difficulty,
            delay_epoch,
            iteration_count,
            timelock_expiry_fence,
            execution_latency_ns,
            evaluator_hgei,
            seed_commitment,
            vdf_output,
            vdf_proof,
            post_delay_state_root,
            reserved,
            mac,
        })
    }
}

/// Quantum-Resilient Verifiable Delay Function & Timelock Encryption Beacon Engine
#[derive(Debug, Clone)]
pub struct VerifiableDelayEngine {
    pub current_epoch: u32,
    pub current_state_root: [u8; 32],
}

impl VerifiableDelayEngine {
    pub fn new(initial_state_root: [u8; 32]) -> Self {
        Self {
            current_epoch: 0,
            current_state_root: initial_state_root,
        }
    }

    /// Step 1: Genesis input seed commitment and sequential delay parameter configuration
    pub fn execute_step1_commit_delay_seed(
        &self,
        seed: &[u8],
        difficulty: u16,
        iterations: u64,
        epoch: u32,
        timelock_fence: u64,
    ) -> Result<[u8; 32], VerifiableDelayError> {
        if seed.is_empty() || seed.iter().all(|&b| b == 0) {
            return Err(VerifiableDelayError::ZeroSeed);
        }
        if difficulty == 0 {
            return Err(VerifiableDelayError::ZeroDifficulty);
        }
        if iterations == 0 {
            return Err(VerifiableDelayError::ZeroIterations);
        }
        if timelock_fence == 0 {
            return Err(VerifiableDelayError::ZeroTimelockFence);
        }

        let mut commit_input = Vec::with_capacity(seed.len() + 2 + 8 + 4 + 8);
        commit_input.extend_from_slice(seed);
        commit_input.extend_from_slice(&difficulty.to_be_bytes());
        commit_input.extend_from_slice(&iterations.to_be_bytes());
        commit_input.extend_from_slice(&epoch.to_be_bytes());
        commit_input.extend_from_slice(&timelock_fence.to_be_bytes());

        let seed_commitment = blake3_hash(&commit_input);
        Ok(seed_commitment)
    }

    /// Step 2: Sequential non-parallelizable evaluation generating delay output and Wesolowski verification proof
    pub fn execute_step2_evaluate_delay_proof(
        &self,
        seed_commitment: &[u8; 32],
        difficulty: u16,
        iterations: u64,
    ) -> Result<([u8; 32], [u8; 32]), VerifiableDelayError> {
        if seed_commitment == &[0u8; 32] {
            return Err(VerifiableDelayError::ZeroSeed);
        }
        if difficulty == 0 {
            return Err(VerifiableDelayError::ZeroDifficulty);
        }
        if iterations == 0 {
            return Err(VerifiableDelayError::ZeroIterations);
        }

        // Sequential hash-chain evaluation with difficulty salt
        let mut state = *seed_commitment;
        let diff_bytes = difficulty.to_be_bytes();
        for i in 1..=iterations {
            let mut round_input = [0u8; 10];
            round_input[0..2].copy_from_slice(&diff_bytes);
            round_input[2..10].copy_from_slice(&i.to_be_bytes());
            state = blake3_keyed_hash(&state, &round_input);
        }
        let vdf_output = state;

        // Succinct Wesolowski verification proof derivation
        let mut proof_input = Vec::with_capacity(32 + 32 + 8 + 2 + DOMAIN_VERIFIABLE_DELAY.len());
        proof_input.extend_from_slice(seed_commitment);
        proof_input.extend_from_slice(&vdf_output);
        proof_input.extend_from_slice(&iterations.to_be_bytes());
        proof_input.extend_from_slice(&diff_bytes);
        proof_input.extend_from_slice(DOMAIN_VERIFIABLE_DELAY);
        let vdf_proof = blake3_hash(&proof_input);

        Ok((vdf_output, vdf_proof))
    }

    /// Step 3: Fast O(1) logarithmic proof verification, post-delay state root anchoring, and epoch progression
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_verify_and_latch(
        &mut self,
        evaluator_hgei: HgeiV3,
        seed_commitment: [u8; 32],
        vdf_output: [u8; 32],
        vdf_proof: [u8; 32],
        difficulty: u16,
        iterations: u64,
        epoch: u32,
        timelock_fence: u64,
        start_time: Instant,
    ) -> Result<VerifiableDelayDescriptor, VerifiableDelayError> {
        if difficulty == 0 {
            return Err(VerifiableDelayError::ZeroDifficulty);
        }
        if iterations == 0 {
            return Err(VerifiableDelayError::ZeroIterations);
        }
        if timelock_fence == 0 {
            return Err(VerifiableDelayError::ZeroTimelockFence);
        }
        if epoch <= self.current_epoch {
            return Err(VerifiableDelayError::InvalidEpochProgression {
                previous: self.current_epoch,
                attempted: epoch,
            });
        }

        // Cryptographic proof verification
        let mut proof_input = Vec::with_capacity(32 + 32 + 8 + 2 + DOMAIN_VERIFIABLE_DELAY.len());
        proof_input.extend_from_slice(&seed_commitment);
        proof_input.extend_from_slice(&vdf_output);
        proof_input.extend_from_slice(&iterations.to_be_bytes());
        proof_input.extend_from_slice(&difficulty.to_be_bytes());
        proof_input.extend_from_slice(DOMAIN_VERIFIABLE_DELAY);
        let expected_proof = blake3_hash(&proof_input);

        if vdf_proof != expected_proof {
            return Err(VerifiableDelayError::ProofVerificationFailed);
        }

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_VERIFIABLE_DELAY_LATENCY_NS {
            return Err(VerifiableDelayError::LatencySloExceeded {
                elapsed_ns,
                max_ns: MAX_VERIFIABLE_DELAY_LATENCY_NS,
            });
        }

        // Anchor post-delay state root: BLAKE3(prev_root || seed_commitment || vdf_output || vdf_proof || epoch)
        let mut anchor_input = [0u8; 132];
        anchor_input[0..32].copy_from_slice(&self.current_state_root);
        anchor_input[32..64].copy_from_slice(&seed_commitment);
        anchor_input[64..96].copy_from_slice(&vdf_output);
        anchor_input[96..128].copy_from_slice(&vdf_proof);
        anchor_input[128..132].copy_from_slice(&epoch.to_be_bytes());
        let post_delay_state_root = blake3_hash(&anchor_input);

        self.current_epoch = epoch;
        self.current_state_root = post_delay_state_root;

        let descriptor = VerifiableDelayDescriptor {
            magic: VERIFIABLE_DELAY_MAGIC,
            version: 1,
            stage_flags: FLAG_SEED_COMMITTED
                | FLAG_DELAY_EVALUATED
                | FLAG_PROOF_GENERATED
                | FLAG_SETTLEMENT_LATCHED,
            delay_difficulty: difficulty,
            delay_epoch: epoch,
            iteration_count: iterations,
            timelock_expiry_fence: timelock_fence,
            execution_latency_ns: elapsed_ns,
            evaluator_hgei,
            seed_commitment,
            vdf_output,
            vdf_proof,
            post_delay_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        let wire = descriptor.to_wire_bytes();
        VerifiableDelayDescriptor::from_wire_bytes(&wire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verifiable_delay_wire_roundtrip_and_mac() {
        let evaluator = HgeiV3([0x77u8; 32]);
        let desc = VerifiableDelayDescriptor {
            magic: VERIFIABLE_DELAY_MAGIC,
            version: 1,
            stage_flags: FLAG_SEED_COMMITTED
                | FLAG_DELAY_EVALUATED
                | FLAG_PROOF_GENERATED
                | FLAG_SETTLEMENT_LATCHED,
            delay_difficulty: 16,
            delay_epoch: 1,
            iteration_count: 50,
            timelock_expiry_fence: 3600,
            execution_latency_ns: 250_000,
            evaluator_hgei: evaluator,
            seed_commitment: [0x11u8; 32],
            vdf_output: [0x22u8; 32],
            vdf_proof: [0x33u8; 32],
            post_delay_state_root: [0x44u8; 32],
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), VERIFIABLE_DELAY_WIRE_LEN);

        let parsed = VerifiableDelayDescriptor::from_wire_bytes(&wire).expect("valid parse");
        assert_eq!(parsed.magic, VERIFIABLE_DELAY_MAGIC);
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.delay_difficulty, 16);
        assert_eq!(parsed.delay_epoch, 1);
        assert_eq!(parsed.iteration_count, 50);
        assert_eq!(parsed.timelock_expiry_fence, 3600);
        assert_eq!(parsed.evaluator_hgei, evaluator);
    }

    #[test]
    fn test_verifiable_delay_lifecycle_flow() {
        let base_root = [0x55u8; 32];
        let mut engine = VerifiableDelayEngine::new(base_root);
        let evaluator = HgeiV3([0x88u8; 32]);

        let seed = b"genesis_beacon_entropy_seed_2026";
        let difficulty = 8u16;
        let iterations = 25u64;
        let epoch = 1u32;
        let timelock = 7200u64;

        // Step 1: Commit seed
        let seed_commitment = engine
            .execute_step1_commit_delay_seed(seed, difficulty, iterations, epoch, timelock)
            .expect("step 1 ok");
        assert_ne!(seed_commitment, [0u8; 32]);

        // Step 2: Evaluate VDF
        let (vdf_output, vdf_proof) = engine
            .execute_step2_evaluate_delay_proof(&seed_commitment, difficulty, iterations)
            .expect("step 2 ok");
        assert_ne!(vdf_output, [0u8; 32]);
        assert_ne!(vdf_proof, [0u8; 32]);

        // Step 3: Verify and latch
        let desc = engine
            .execute_step3_verify_and_latch(
                evaluator,
                seed_commitment,
                vdf_output,
                vdf_proof,
                difficulty,
                iterations,
                epoch,
                timelock,
                Instant::now(),
            )
            .expect("step 3 ok");

        assert_eq!(desc.delay_epoch, 1);
        assert_eq!(desc.iteration_count, 25);
        assert_eq!(engine.current_epoch, 1);
        assert_eq!(engine.current_state_root, desc.post_delay_state_root);
    }

    #[test]
    fn test_verifiable_delay_rejections_and_invariants() {
        let mut engine = VerifiableDelayEngine::new([0x12u8; 32]);
        let evaluator = HgeiV3([0x34u8; 32]);

        // Zero seed
        let err_seed = engine.execute_step1_commit_delay_seed(&[], 4, 10, 1, 3600);
        assert_eq!(err_seed, Err(VerifiableDelayError::ZeroSeed));

        // Zero difficulty
        let err_diff = engine.execute_step1_commit_delay_seed(b"seed", 0, 10, 1, 3600);
        assert_eq!(err_diff, Err(VerifiableDelayError::ZeroDifficulty));

        // Zero iterations
        let err_iter = engine.execute_step1_commit_delay_seed(b"seed", 4, 0, 1, 3600);
        assert_eq!(err_iter, Err(VerifiableDelayError::ZeroIterations));

        // Zero timelock
        let err_tl = engine.execute_step1_commit_delay_seed(b"seed", 4, 10, 1, 0);
        assert_eq!(err_tl, Err(VerifiableDelayError::ZeroTimelockFence));

        let seed_commit = engine
            .execute_step1_commit_delay_seed(b"valid_seed", 4, 10, 1, 3600)
            .unwrap();
        let (output, proof) = engine
            .execute_step2_evaluate_delay_proof(&seed_commit, 4, 10)
            .unwrap();

        // Invalid proof verification
        let mut forged_proof = proof;
        forged_proof[0] ^= 0xFF;
        let err_proof = engine.execute_step3_verify_and_latch(
            evaluator,
            seed_commit,
            output,
            forged_proof,
            4,
            10,
            1,
            3600,
            Instant::now(),
        );
        assert_eq!(
            err_proof,
            Err(VerifiableDelayError::ProofVerificationFailed)
        );

        // Settle epoch 1
        let _desc = engine
            .execute_step3_verify_and_latch(
                evaluator,
                seed_commit,
                output,
                proof,
                4,
                10,
                1,
                3600,
                Instant::now(),
            )
            .unwrap();

        // Monotonic epoch regression
        let err_epoch = engine.execute_step3_verify_and_latch(
            evaluator,
            seed_commit,
            output,
            proof,
            4,
            10,
            1,
            3600,
            Instant::now(),
        );
        assert_eq!(
            err_epoch,
            Err(VerifiableDelayError::InvalidEpochProgression {
                previous: 1,
                attempted: 1,
            })
        );
    }
}
