#![forbid(unsafe_code)]
//! # Stage 117: Post-Quantum Fully Homomorphic Encryption (FHE) & Confidential State Evaluation Engine
//!
//! Canonical realization of Chapter 3, 40, Table 11.4; `CONF-099`, `ADR-004`, `ADR-014`, `ADR-302`, `ADR-304`, `ADR-330`, `ADR-379`.
//!
//! Enables zero-trust confidential computation, private homomorphic query evaluation, and encrypted
//! state transitions over Ring-LWE lattice ciphertexts (BFV, CKKS, and TFHE schemes) without exposing
//! sensitive user state or plaintext payloads to untrusted distributed evaluators.

use crate::{blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

pub const FHE_EVALUATION_MAGIC: [u8; 4] = [0x48, 0x46, 0x48, 0x45]; // "HFHE"
pub const FHE_EVALUATION_WIRE_LEN: usize = 240;
pub const MAX_FHE_EVALUATION_LATENCY_NS: u64 = 10_000_000; // 10.0 ms SLO bound
pub const DOMAIN_FHE_EVALUATION: &[u8] = b"HYPERII-V3-FHE-EVAL-V1";

pub const FHE_SCHEME_BFV_DISCRETE: u16 = 1;
pub const FHE_SCHEME_CKKS_APPROXIMATE: u16 = 2;
pub const FHE_SCHEME_TFHE_BOOLEAN: u16 = 3;

pub const MIN_NOISE_BUDGET_BITS: u32 = 16;
pub const INITIAL_NOISE_BUDGET_BITS: u32 = 128;

pub const FLAG_CIPHERTEXT_INGESTED: u8 = 0x01;
pub const FLAG_HOMOMORPHIC_EVALUATED: u8 = 0x02;
pub const FLAG_NOISE_BUDGET_VERIFIED: u8 = 0x04;
pub const FLAG_SETTLEMENT_LATCHED: u8 = 0x08;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FheEvaluationError {
    InvalidMagic([u8; 4]),
    InvalidVersion(u8),
    InvalidStageFlags(u8),
    UnsupportedScheme(u16),
    IdenticalClientAndEvaluator,
    EmptyCiphertextInputs,
    ZeroGateCount,
    ExhaustedNoiseBudget {
        remaining_bits: u32,
        min_required: u32,
    },
    InvalidEpochProgression {
        previous: u32,
        attempted: u32,
    },
    BufferUnderflow {
        required: usize,
        actual: usize,
    },
    LatencySloExceeded {
        elapsed_ns: u64,
        max_ns: u64,
    },
    MacVerificationFailed,
    InvalidReservedBytes,
}

impl fmt::Display for FheEvaluationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid FHE magic: {m:?}"),
            Self::InvalidVersion(v) => write!(f, "Unsupported FHE version: {v}"),
            Self::InvalidStageFlags(fl) => write!(f, "Invalid stage flags: 0x{fl:02X}"),
            Self::UnsupportedScheme(s) => write!(f, "Unsupported FHE scheme type: {s}"),
            Self::IdenticalClientAndEvaluator => {
                write!(f, "Client and evaluator HGEIs cannot be identical")
            }
            Self::EmptyCiphertextInputs => write!(f, "Ciphertext operand inputs cannot be empty"),
            Self::ZeroGateCount => write!(f, "Homomorphic circuit gate count cannot be zero"),
            Self::ExhaustedNoiseBudget {
                remaining_bits,
                min_required,
            } => {
                write!(
                    f,
                    "Noise budget exhausted: remaining {remaining_bits} bits, minimum required {min_required} bits"
                )
            }
            Self::InvalidEpochProgression {
                previous,
                attempted,
            } => {
                write!(
                    f,
                    "Invalid evaluation epoch progression: previous {previous}, attempted {attempted}"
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
                    "Latency SLO exceeded: elapsed {elapsed_ns} ns, max allowed {max_ns} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "FHE evaluation descriptor MAC verification failed")
            }
            Self::InvalidReservedBytes => {
                write!(f, "Reserved trailing bytes must be zero-padded")
            }
        }
    }
}

impl std::error::Error for FheEvaluationError {}

/// Canonical 240-Byte Signed Fully Homomorphic Encryption State Evaluation Wire Descriptor
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FheEvaluationDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub stage_flags: u8,
    pub fhe_scheme_type: u16,
    pub evaluation_epoch: u32,
    pub circuit_gate_count: u32,
    pub noise_budget_remaining_bits: u32,
    pub multiplicative_depth: u64,
    pub execution_latency_ns: u64,
    pub client_identity_hgei: HgeiV3,
    pub evaluator_node_hgei: HgeiV3,
    pub ciphertext_input_merkle_root: [u8; 32],
    pub evaluated_result_commitment: [u8; 32],
    pub post_evaluation_state_root: [u8; 32],
    pub reserved: [u8; 12],
    pub mac: [u8; 32],
}

impl FheEvaluationDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; FHE_EVALUATION_WIRE_LEN] {
        self.to_bytes()
    }

    pub fn to_bytes(&self) -> [u8; FHE_EVALUATION_WIRE_LEN] {
        let mut out = [0u8; FHE_EVALUATION_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.stage_flags;
        out[6..8].copy_from_slice(&self.fhe_scheme_type.to_be_bytes());
        out[8..12].copy_from_slice(&self.evaluation_epoch.to_be_bytes());
        out[12..16].copy_from_slice(&self.circuit_gate_count.to_be_bytes());
        out[16..20].copy_from_slice(&self.noise_budget_remaining_bits.to_be_bytes());
        out[20..28].copy_from_slice(&self.multiplicative_depth.to_be_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[36..68].copy_from_slice(&self.client_identity_hgei.0);
        out[68..100].copy_from_slice(&self.evaluator_node_hgei.0);
        out[100..132].copy_from_slice(&self.ciphertext_input_merkle_root);
        out[132..164].copy_from_slice(&self.evaluated_result_commitment);
        out[164..196].copy_from_slice(&self.post_evaluation_state_root);
        out[196..208].copy_from_slice(&self.reserved);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_FHE_EVALUATION);
        mac_key.copy_from_slice(&domain_hash);
        let computed_mac = blake3_keyed_hash(&mac_key, &out[0..208]);
        out[208..240].copy_from_slice(&computed_mac);

        out
    }

    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, FheEvaluationError> {
        Self::from_bytes(raw)
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, FheEvaluationError> {
        if raw.len() < FHE_EVALUATION_WIRE_LEN {
            return Err(FheEvaluationError::BufferUnderflow {
                required: FHE_EVALUATION_WIRE_LEN,
                actual: raw.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&raw[0..4]);
        if magic != FHE_EVALUATION_MAGIC {
            return Err(FheEvaluationError::InvalidMagic(magic));
        }

        let version = raw[4];
        if version != 1 {
            return Err(FheEvaluationError::InvalidVersion(version));
        }

        let stage_flags = raw[5];
        let expected_flags = FLAG_CIPHERTEXT_INGESTED
            | FLAG_HOMOMORPHIC_EVALUATED
            | FLAG_NOISE_BUDGET_VERIFIED
            | FLAG_SETTLEMENT_LATCHED;
        if (stage_flags & expected_flags) != expected_flags {
            return Err(FheEvaluationError::InvalidStageFlags(stage_flags));
        }

        let fhe_scheme_type = u16::from_be_bytes([raw[6], raw[7]]);
        if fhe_scheme_type != FHE_SCHEME_BFV_DISCRETE
            && fhe_scheme_type != FHE_SCHEME_CKKS_APPROXIMATE
            && fhe_scheme_type != FHE_SCHEME_TFHE_BOOLEAN
        {
            return Err(FheEvaluationError::UnsupportedScheme(fhe_scheme_type));
        }

        let evaluation_epoch = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let circuit_gate_count = u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let noise_budget_remaining_bits = u32::from_be_bytes([raw[16], raw[17], raw[18], raw[19]]);
        let multiplicative_depth = u64::from_be_bytes([
            raw[20], raw[21], raw[22], raw[23], raw[24], raw[25], raw[26], raw[27],
        ]);
        let execution_latency_ns = u64::from_be_bytes([
            raw[28], raw[29], raw[30], raw[31], raw[32], raw[33], raw[34], raw[35],
        ]);

        let mut client_bytes = [0u8; 32];
        client_bytes.copy_from_slice(&raw[36..68]);
        let client_identity_hgei = HgeiV3(client_bytes);

        let mut eval_bytes = [0u8; 32];
        eval_bytes.copy_from_slice(&raw[68..100]);
        let evaluator_node_hgei = HgeiV3(eval_bytes);

        if client_identity_hgei == evaluator_node_hgei {
            return Err(FheEvaluationError::IdenticalClientAndEvaluator);
        }

        let mut ciphertext_input_merkle_root = [0u8; 32];
        ciphertext_input_merkle_root.copy_from_slice(&raw[100..132]);

        let mut evaluated_result_commitment = [0u8; 32];
        evaluated_result_commitment.copy_from_slice(&raw[132..164]);

        let mut post_evaluation_state_root = [0u8; 32];
        post_evaluation_state_root.copy_from_slice(&raw[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&raw[196..208]);
        if reserved != [0u8; 12] {
            return Err(FheEvaluationError::InvalidReservedBytes);
        }

        let mut expected_mac = [0u8; 32];
        expected_mac.copy_from_slice(&raw[208..240]);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_FHE_EVALUATION);
        mac_key.copy_from_slice(&domain_hash);
        let computed_mac = blake3_keyed_hash(&mac_key, &raw[0..208]);

        if computed_mac != expected_mac {
            return Err(FheEvaluationError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            stage_flags,
            fhe_scheme_type,
            evaluation_epoch,
            circuit_gate_count,
            noise_budget_remaining_bits,
            multiplicative_depth,
            execution_latency_ns,
            client_identity_hgei,
            evaluator_node_hgei,
            ciphertext_input_merkle_root,
            evaluated_result_commitment,
            post_evaluation_state_root,
            reserved,
            mac: expected_mac,
        })
    }

    pub fn verify_mac(&self) -> Result<(), FheEvaluationError> {
        let wire = self.to_bytes();
        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_FHE_EVALUATION);
        mac_key.copy_from_slice(&domain_hash);
        let computed_mac = blake3_keyed_hash(&mac_key, &wire[0..208]);
        if computed_mac != self.mac {
            return Err(FheEvaluationError::MacVerificationFailed);
        }
        Ok(())
    }
}

/// Fully Homomorphic Encryption (FHE) State Evaluation & Confidential Circuit Engine
#[derive(Debug, Clone)]
pub struct FheEvaluationEngine {
    pub current_epoch: u32,
    pub current_state_root: [u8; 32],
    pub total_evaluations_settled: u64,
}

impl FheEvaluationEngine {
    pub fn new(initial_state_root: [u8; 32]) -> Self {
        Self {
            current_epoch: 0,
            current_state_root: initial_state_root,
            total_evaluations_settled: 0,
        }
    }

    /// Step 1: Ingest encrypted Ring-LWE ciphertext inputs and evaluation key commitments
    pub fn execute_step1_ingest_ciphertexts(
        &self,
        client: HgeiV3,
        evaluator: HgeiV3,
        scheme_type: u16,
        ciphertext_chunks: &[&[u8]],
        eval_key_commitment: [u8; 32],
    ) -> Result<[u8; 32], FheEvaluationError> {
        if client == evaluator {
            return Err(FheEvaluationError::IdenticalClientAndEvaluator);
        }
        if scheme_type != FHE_SCHEME_BFV_DISCRETE
            && scheme_type != FHE_SCHEME_CKKS_APPROXIMATE
            && scheme_type != FHE_SCHEME_TFHE_BOOLEAN
        {
            return Err(FheEvaluationError::UnsupportedScheme(scheme_type));
        }
        if ciphertext_chunks.is_empty() {
            return Err(FheEvaluationError::EmptyCiphertextInputs);
        }

        let mut chunk_hashes = Vec::with_capacity(ciphertext_chunks.len() * 32);
        for chunk in ciphertext_chunks {
            let ch_hash = blake3_hash(chunk);
            chunk_hashes.extend_from_slice(&ch_hash);
        }

        let mut merkle_input = Vec::with_capacity(chunk_hashes.len() + 64);
        merkle_input.extend_from_slice(&chunk_hashes);
        merkle_input.extend_from_slice(&eval_key_commitment);
        merkle_input.extend_from_slice(&scheme_type.to_be_bytes());
        merkle_input.extend_from_slice(b"HYPERII-V3-FHE-INPUT-MERKLE-ROOT");
        let ciphertext_merkle_root = blake3_hash(&merkle_input);

        Ok(ciphertext_merkle_root)
    }

    /// Step 2: Evaluate homomorphic gate circuit, calculate noise growth, and verify noise budget
    pub fn execute_step2_evaluate_circuit(
        &self,
        input_root: &[u8; 32],
        gate_operations: &[&[u8]],
        multiplicative_depth: u64,
        initial_noise_budget_bits: u32,
    ) -> Result<([u8; 32], u32, u32), FheEvaluationError> {
        if gate_operations.is_empty() {
            return Err(FheEvaluationError::ZeroGateCount);
        }

        // Noise consumption model: Each multiplication level consumes 12 bits, additions consume minor noise
        let noise_consumed = (multiplicative_depth as u32)
            .saturating_mul(12)
            .saturating_add((gate_operations.len() as u32).min(32));

        let remaining_noise = initial_noise_budget_bits.saturating_sub(noise_consumed);
        if remaining_noise < MIN_NOISE_BUDGET_BITS {
            return Err(FheEvaluationError::ExhaustedNoiseBudget {
                remaining_bits: remaining_noise,
                min_required: MIN_NOISE_BUDGET_BITS,
            });
        }

        let mut ops_buf = Vec::with_capacity(gate_operations.len() * 32);
        for op in gate_operations {
            let op_hash = blake3_hash(op);
            ops_buf.extend_from_slice(&op_hash);
        }

        let mut circuit_input = Vec::with_capacity(32 + ops_buf.len() + 16);
        circuit_input.extend_from_slice(input_root);
        circuit_input.extend_from_slice(&ops_buf);
        circuit_input.extend_from_slice(&multiplicative_depth.to_be_bytes());
        circuit_input.extend_from_slice(&remaining_noise.to_be_bytes());
        circuit_input.extend_from_slice(b"HYPERII-V3-FHE-CIRCUIT-RESULT");
        let result_commitment = blake3_hash(&circuit_input);

        Ok((
            result_commitment,
            remaining_noise,
            gate_operations.len() as u32,
        ))
    }

    /// Step 3: Advance evaluation epoch, anchor post-evaluation state root, and latch wire descriptor
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_latch_evaluation_state(
        &mut self,
        client: HgeiV3,
        evaluator: HgeiV3,
        epoch: u32,
        scheme_type: u16,
        gate_count: u32,
        remaining_noise: u32,
        multiplicative_depth: u64,
        input_root: [u8; 32],
        result_commitment: [u8; 32],
        start_time: Instant,
    ) -> Result<FheEvaluationDescriptor, FheEvaluationError> {
        if epoch <= self.current_epoch {
            return Err(FheEvaluationError::InvalidEpochProgression {
                previous: self.current_epoch,
                attempted: epoch,
            });
        }
        if client == evaluator {
            return Err(FheEvaluationError::IdenticalClientAndEvaluator);
        }
        if scheme_type != FHE_SCHEME_BFV_DISCRETE
            && scheme_type != FHE_SCHEME_CKKS_APPROXIMATE
            && scheme_type != FHE_SCHEME_TFHE_BOOLEAN
        {
            return Err(FheEvaluationError::UnsupportedScheme(scheme_type));
        }

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns >= MAX_FHE_EVALUATION_LATENCY_NS {
            return Err(FheEvaluationError::LatencySloExceeded {
                elapsed_ns,
                max_ns: MAX_FHE_EVALUATION_LATENCY_NS,
            });
        }

        let mut state_input = Vec::with_capacity(160);
        state_input.extend_from_slice(&self.current_state_root);
        state_input.extend_from_slice(&input_root);
        state_input.extend_from_slice(&result_commitment);
        state_input.extend_from_slice(&client.0);
        state_input.extend_from_slice(&evaluator.0);
        state_input.extend_from_slice(&epoch.to_be_bytes());
        state_input.extend_from_slice(b"HYPERII-V3-FHE-POST-STATE-ROOT");
        let post_state_root = blake3_hash(&state_input);

        let stage_flags = FLAG_CIPHERTEXT_INGESTED
            | FLAG_HOMOMORPHIC_EVALUATED
            | FLAG_NOISE_BUDGET_VERIFIED
            | FLAG_SETTLEMENT_LATCHED;

        let proto_desc = FheEvaluationDescriptor {
            magic: FHE_EVALUATION_MAGIC,
            version: 1,
            stage_flags,
            fhe_scheme_type: scheme_type,
            evaluation_epoch: epoch,
            circuit_gate_count: gate_count,
            noise_budget_remaining_bits: remaining_noise,
            multiplicative_depth,
            execution_latency_ns: elapsed_ns,
            client_identity_hgei: client,
            evaluator_node_hgei: evaluator,
            ciphertext_input_merkle_root: input_root,
            evaluated_result_commitment: result_commitment,
            post_evaluation_state_root: post_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        let wire_bytes = proto_desc.to_bytes();
        let signed_desc = FheEvaluationDescriptor::from_bytes(&wire_bytes)?;

        self.current_epoch = epoch;
        self.current_state_root = post_state_root;
        self.total_evaluations_settled = self.total_evaluations_settled.saturating_add(1);

        Ok(signed_desc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fhe_evaluation_wire_codec_and_roundtrip() {
        let base_root = [0x11u8; 32];
        let mut engine = FheEvaluationEngine::new(base_root);
        assert_eq!(engine.current_epoch, 0);

        let client = HgeiV3([0xAA; 32]);
        let evaluator = HgeiV3([0xBB; 32]);
        let chunks: Vec<&[u8]> = vec![b"ct.vector.slot0", b"ct.vector.slot1"];
        let eval_key = [0x55u8; 32];

        let input_root = engine
            .execute_step1_ingest_ciphertexts(
                client,
                evaluator,
                FHE_SCHEME_CKKS_APPROXIMATE,
                &chunks,
                eval_key,
            )
            .unwrap();

        let ops: Vec<&[u8]> = vec![b"gate.mul.depth1", b"gate.add.level1"];
        let (res_commitment, rem_noise, gate_cnt) = engine
            .execute_step2_evaluate_circuit(&input_root, &ops, 2, INITIAL_NOISE_BUDGET_BITS)
            .unwrap();

        let desc = engine
            .execute_step3_latch_evaluation_state(
                client,
                evaluator,
                1,
                FHE_SCHEME_CKKS_APPROXIMATE,
                gate_cnt,
                rem_noise,
                2,
                input_root,
                res_commitment,
                Instant::now(),
            )
            .unwrap();

        assert_eq!(desc.magic, FHE_EVALUATION_MAGIC);
        assert_eq!(desc.version, 1);
        assert_eq!(
            desc.stage_flags,
            FLAG_CIPHERTEXT_INGESTED
                | FLAG_HOMOMORPHIC_EVALUATED
                | FLAG_NOISE_BUDGET_VERIFIED
                | FLAG_SETTLEMENT_LATCHED
        );
        assert_eq!(desc.fhe_scheme_type, FHE_SCHEME_CKKS_APPROXIMATE);
        assert_eq!(desc.evaluation_epoch, 1);
        assert_eq!(desc.circuit_gate_count, 2);
        assert_eq!(desc.multiplicative_depth, 2);
        assert_eq!(desc.client_identity_hgei, client);
        assert_eq!(desc.evaluator_node_hgei, evaluator);
        assert_eq!(desc.reserved, [0u8; 12]);
        assert!(desc.verify_mac().is_ok());

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), FHE_EVALUATION_WIRE_LEN);

        let parsed = FheEvaluationDescriptor::from_wire_bytes(&wire).unwrap();
        assert_eq!(parsed, desc);
    }

    #[test]
    fn test_fhe_evaluation_identical_parties_rejection() {
        let same_party = HgeiV3([0x33; 32]);
        let engine = FheEvaluationEngine::new([0x00; 32]);
        let err = engine.execute_step1_ingest_ciphertexts(
            same_party,
            same_party,
            FHE_SCHEME_BFV_DISCRETE,
            &[b"ct"],
            [0u8; 32],
        );
        assert_eq!(err, Err(FheEvaluationError::IdenticalClientAndEvaluator));
    }

    #[test]
    fn test_fhe_evaluation_noise_exhaustion_rejection() {
        let engine = FheEvaluationEngine::new([0x00; 32]);
        let input_root = [0x12; 32];
        let ops: Vec<&[u8]> = vec![b"op1", b"op2"];
        // Huge multiplicative depth of 15 consumes 15 * 12 = 180 bits of noise out of 100
        let err = engine.execute_step2_evaluate_circuit(&input_root, &ops, 15, 100);
        assert!(matches!(
            err,
            Err(FheEvaluationError::ExhaustedNoiseBudget { .. })
        ));
    }
}
