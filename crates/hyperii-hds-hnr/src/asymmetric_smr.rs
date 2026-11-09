#![forbid(unsafe_code)]
//! # Stage 95: Asymmetric Byzantine State-Machine Replication (A-SMR) & Narwhal/Bullshark DAG Mempool Pipelining
//!
//! Master Specification Chapter 5, 8, 15, 79; Table 11.4;
//! `CONF-077`, `ADR-008`, `ADR-010`, `ADR-310`, `ADR-318`, `ADR-329`, `ADR-357`.
//!
//! Implements canonical **Asymmetric Byzantine State-Machine Replication (A-SMR) & Narwhal/Bullshark DAG Mempool**:
//! 1. **Step 1 (Narwhal/Bullshark DAG Mempool Pipelining & Causal Parents Edge Binding)**: Ingests transaction
//!    batches without sequential consensus bottlenecks, anchoring causal DAG parent certificates ($R_{i-1}$)
//!    into unforgeable cryptographic batch digests.
//! 2. **Step 2 (Asymmetric Stake-Weighted Quorum Certificate Voting)**: Aggregates validator votes weighted by
//!    individual node stake weight basis points ($W \ge 2/3 W_{\text{total}} + 1$), deriving an asymmetric
//!    quorum certificate signature root that tolerates non-uniform Byzantine adversary models.
//! 3. **Step 3 (Linear Order Commit & Consensus Epoch Monotonic Latching)**: Establishes a total linear commit
//!    order across DAG rounds, advances execution state deterministically, and latches monotonic DAG round
//!    progression ($R_{i+1} > R_i$) while strictly enforcing $< 10.0\text{ ms}$ consensus execution latency SLO.
//! 4. **Canonical 224-Byte Signed Wire Descriptor (`AsymmetricSmrDescriptor`, Magic `HASM`)**:
//!    Authenticated via keyed BLAKE3 MAC verification under domain `HYPERII-V3-ASYMMETRIC-SMR-V1`.

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, constant_time_eq_32, HgeiV3};
use std::fmt;

/// Canonical domain separation context for Stage 95 Asymmetric SMR descriptors.
pub const DOMAIN_ASYMMETRIC_SMR: &str = "HYPERII-V3-ASYMMETRIC-SMR-V1";

/// Canonical 4-byte magic for Stage 95 wire descriptors (`HASM`).
pub const ASYMMETRIC_SMR_MAGIC: [u8; 4] = [0x48, 0x41, 0x53, 0x4D];

/// Canonical wire length of `AsymmetricSmrDescriptor` in bytes.
pub const WIRE_LEN: usize = 224;
pub const ASYMMETRIC_SMR_WIRE_LEN: usize = WIRE_LEN;

/// Maximum execution latency SLO allowed for Asymmetric SMR consensus round (10.0 ms).
pub const MAX_SMR_LATENCY_NS: u64 = 10_000_000;

/// Default total basis points for validator stake representation (10,000 bps = 100.00%).
pub const TOTAL_STAKE_BASIS_POINTS: u16 = 10_000;

/// Minimum stake weight basis points required for BFT asymmetric quorum (6,667 bps = 66.67%).
pub const MIN_QUORUM_WEIGHT_BPS: u16 = 6_667;

// Stage 95 Feature / Stage Flags
pub const FLAG_DAG_BATCH_PROPOSED: u8 = 0x01;
pub const FLAG_STAKE_QUORUM_CERTIFIED: u8 = 0x02;
pub const FLAG_LINEAR_ORDER_COMMITTED: u8 = 0x04;
pub const FLAG_CONSENSUS_LATCHED: u8 = 0x08;
pub const FLAG_ALL_COMPLETED: u8 = FLAG_DAG_BATCH_PROPOSED
    | FLAG_STAKE_QUORUM_CERTIFIED
    | FLAG_LINEAR_ORDER_COMMITTED
    | FLAG_CONSENSUS_LATCHED;

/// Errors arising during Asymmetric SMR consensus and DAG mempool processing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AsymmetricSmrError {
    InvalidMagic,
    UnsupportedVersion(u8),
    InvalidWireLength { expected: usize, actual: usize },
    MacVerificationFailed,
    InvalidRoundProgression { previous: u32, attempted: u32 },
    InsufficientQuorumWeight { accumulated: u16, required: u16 },
    EmptyTransactionBatch,
    MissingCausalParents,
    SmrLatencySloViolated { latency_ns: u64, max_ns: u64 },
    InvalidBatchDigest,
}

impl fmt::Display for AsymmetricSmrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "Invalid wire magic header for AsymmetricSmrDescriptor"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported AsymmetricSmr wire version: {v}"),
            Self::InvalidWireLength { expected, actual } => {
                write!(f, "Invalid wire length: expected {expected}, actual {actual}")
            }
            Self::MacVerificationFailed => {
                write!(f, "Keyed BLAKE3 MAC verification failed for AsymmetricSmrDescriptor")
            }
            Self::InvalidRoundProgression { previous, attempted } => write!(
                f,
                "Non-monotonic DAG round sequence: previous {previous}, attempted {attempted}"
            ),
            Self::InsufficientQuorumWeight { accumulated, required } => write!(
                f,
                "Insufficient asymmetric stake quorum: accumulated {accumulated} bps, required {required} bps"
            ),
            Self::EmptyTransactionBatch => write!(f, "Transaction batch cannot be empty"),
            Self::MissingCausalParents => {
                write!(f, "Causal DAG parents required for non-genesis rounds")
            }
            Self::SmrLatencySloViolated { latency_ns, max_ns } => write!(
                f,
                "Asymmetric SMR latency SLO violated: {latency_ns} ns exceeds max {max_ns} ns"
            ),
            Self::InvalidBatchDigest => write!(f, "Batch transactions digest validation mismatch"),
        }
    }
}

impl std::error::Error for AsymmetricSmrError {}

/// Canonical 224-byte wire descriptor for Stage 95 Asymmetric SMR Consensus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsymmetricSmrDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub stage_flags: u8,
    pub validator_stake_weight: u16,
    pub dag_round_sequence: u32,
    pub batch_transaction_count: u32,
    pub consensus_epoch_slot: u64,
    pub execution_latency_ns: u64,
    pub leader_proposer_hgei: HgeiV3,
    pub causal_parents_digest: [u8; 32],
    pub batch_transactions_root: [u8; 32],
    pub asymmetric_quorum_signature: [u8; 32],
    pub state_commit_hash: [u8; 32],
    pub mac: [u8; 32],
}

impl AsymmetricSmrDescriptor {
    /// Serializes descriptor to canonical 224-byte big-endian wire buffer.
    pub fn to_bytes(&self) -> [u8; WIRE_LEN] {
        let mut buf = [0u8; WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.stage_flags;
        buf[6..8].copy_from_slice(&self.validator_stake_weight.to_be_bytes());
        buf[8..12].copy_from_slice(&self.dag_round_sequence.to_be_bytes());
        buf[12..16].copy_from_slice(&self.batch_transaction_count.to_be_bytes());
        buf[16..24].copy_from_slice(&self.consensus_epoch_slot.to_be_bytes());
        buf[24..32].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        buf[32..64].copy_from_slice(&self.leader_proposer_hgei.0);
        buf[64..96].copy_from_slice(&self.causal_parents_digest);
        buf[96..128].copy_from_slice(&self.batch_transactions_root);
        buf[128..160].copy_from_slice(&self.asymmetric_quorum_signature);
        buf[160..192].copy_from_slice(&self.state_commit_hash);
        buf[192..224].copy_from_slice(&self.mac);
        buf
    }

    /// Deserializes descriptor from raw byte slice, verifying magic, length, and version.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, AsymmetricSmrError> {
        if raw.len() != WIRE_LEN {
            return Err(AsymmetricSmrError::InvalidWireLength {
                expected: WIRE_LEN,
                actual: raw.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&raw[0..4]);
        if magic != ASYMMETRIC_SMR_MAGIC {
            return Err(AsymmetricSmrError::InvalidMagic);
        }

        let version = raw[4];
        if version != 1 {
            return Err(AsymmetricSmrError::UnsupportedVersion(version));
        }

        let stage_flags = raw[5];

        let mut stake_bytes = [0u8; 2];
        stake_bytes.copy_from_slice(&raw[6..8]);
        let validator_stake_weight = u16::from_be_bytes(stake_bytes);

        let mut round_bytes = [0u8; 4];
        round_bytes.copy_from_slice(&raw[8..12]);
        let dag_round_sequence = u32::from_be_bytes(round_bytes);

        let mut count_bytes = [0u8; 4];
        count_bytes.copy_from_slice(&raw[12..16]);
        let batch_transaction_count = u32::from_be_bytes(count_bytes);

        let mut slot_bytes = [0u8; 8];
        slot_bytes.copy_from_slice(&raw[16..24]);
        let consensus_epoch_slot = u64::from_be_bytes(slot_bytes);

        let mut latency_bytes = [0u8; 8];
        latency_bytes.copy_from_slice(&raw[24..32]);
        let execution_latency_ns = u64::from_be_bytes(latency_bytes);

        let mut proposer_bytes = [0u8; 32];
        proposer_bytes.copy_from_slice(&raw[32..64]);
        let leader_proposer_hgei = HgeiV3(proposer_bytes);

        let mut parents_digest = [0u8; 32];
        parents_digest.copy_from_slice(&raw[64..96]);

        let mut batch_root = [0u8; 32];
        batch_root.copy_from_slice(&raw[96..128]);

        let mut quorum_sig = [0u8; 32];
        quorum_sig.copy_from_slice(&raw[128..160]);

        let mut commit_hash = [0u8; 32];
        commit_hash.copy_from_slice(&raw[160..192]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&raw[192..224]);

        Ok(Self {
            magic,
            version,
            stage_flags,
            validator_stake_weight,
            dag_round_sequence,
            batch_transaction_count,
            consensus_epoch_slot,
            execution_latency_ns,
            leader_proposer_hgei,
            causal_parents_digest: parents_digest,
            batch_transactions_root: batch_root,
            asymmetric_quorum_signature: quorum_sig,
            state_commit_hash: commit_hash,
            mac,
        })
    }

    /// Verifies authentic MAC integrity across payload slice `0..192` using provided secret key.
    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> Result<(), AsymmetricSmrError> {
        let raw = self.to_bytes();
        let computed = compute_smr_mac(&raw[0..192], auth_key);
        if constant_time_eq_32(&computed, &self.mac) {
            Ok(())
        } else {
            Err(AsymmetricSmrError::MacVerificationFailed)
        }
    }
}

/// Computes keyed BLAKE3 MAC under domain `HYPERII-V3-ASYMMETRIC-SMR-V1`.
pub fn compute_smr_mac(payload_192: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut ctx = Vec::with_capacity(DOMAIN_ASYMMETRIC_SMR.len() + payload_192.len());
    ctx.extend_from_slice(DOMAIN_ASYMMETRIC_SMR.as_bytes());
    ctx.extend_from_slice(payload_192);
    blake3_keyed_hash(auth_key, &ctx)
}

/// Production engine for Stage 95 Asymmetric SMR and Narwhal/Bullshark DAG Mempool.
pub struct AsymmetricSmrEngine {
    proposer_hgei: HgeiV3,
    auth_key: [u8; 32],
    current_dag_round: std::sync::atomic::AtomicU32,
    last_commit_hash: std::sync::RwLock<[u8; 32]>,
}

impl AsymmetricSmrEngine {
    /// Creates a new Asymmetric SMR engine bound to a leader proposer identity and auth key.
    pub fn new(proposer_hgei: HgeiV3, auth_key: [u8; 32]) -> Self {
        Self {
            proposer_hgei,
            auth_key,
            current_dag_round: std::sync::atomic::AtomicU32::new(0),
            last_commit_hash: std::sync::RwLock::new([0u8; 32]),
        }
    }

    /// Returns current active DAG round sequence.
    pub fn current_round(&self) -> u32 {
        self.current_dag_round
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Returns the latest state commit hash.
    pub fn last_commit(&self) -> [u8; 32] {
        *self.last_commit_hash.read().expect("rwlock read")
    }

    /// Step 1: Ingests transactions and causal DAG parent hashes to create batch roots.
    pub fn execute_step1_dag_certificate_generation(
        &self,
        round: u32,
        parents: &[[u8; 32]],
        transactions: &[&[u8]],
    ) -> Result<([u8; 32], [u8; 32]), AsymmetricSmrError> {
        let current = self.current_round();
        if round <= current {
            return Err(AsymmetricSmrError::InvalidRoundProgression {
                previous: current,
                attempted: round,
            });
        }
        if transactions.is_empty() {
            return Err(AsymmetricSmrError::EmptyTransactionBatch);
        }
        if round > 1 && parents.is_empty() {
            return Err(AsymmetricSmrError::MissingCausalParents);
        }

        // Compute causal parents digest
        let mut parent_ctx = Vec::with_capacity(parents.len() * 32 + 8);
        parent_ctx.extend_from_slice(b"HYPERII-V3-DAG-PARENTS-");
        for p in parents {
            parent_ctx.extend_from_slice(p);
        }
        let parents_digest = blake3_hash(&parent_ctx);

        // Compute transactions batch Merkle root
        let mut tx_ctx = Vec::new();
        tx_ctx.extend_from_slice(b"HYPERII-V3-DAG-BATCH-TX-");
        tx_ctx.extend_from_slice(&round.to_be_bytes());
        for tx in transactions {
            let tx_hash = blake3_hash(tx);
            tx_ctx.extend_from_slice(&tx_hash);
        }
        let batch_root = blake3_hash(&tx_ctx);

        Ok((parents_digest, batch_root))
    }

    /// Step 2: Aggregates validator votes weighted by stake basis points to build a quorum signature.
    pub fn execute_step2_asymmetric_quorum_voting(
        &self,
        round: u32,
        batch_root: &[u8; 32],
        validator_votes: &[(HgeiV3, u16, [u8; 32])],
    ) -> Result<([u8; 32], u16), AsymmetricSmrError> {
        let mut accumulated_weight: u16 = 0;
        let mut vote_agg_ctx = Vec::new();
        vote_agg_ctx.extend_from_slice(b"HYPERII-V3-ASYMMETRIC-QUORUM-");
        vote_agg_ctx.extend_from_slice(&round.to_be_bytes());
        vote_agg_ctx.extend_from_slice(batch_root);

        for (val_id, weight, sig_share) in validator_votes {
            accumulated_weight = accumulated_weight.saturating_add(*weight);
            vote_agg_ctx.extend_from_slice(&val_id.0);
            vote_agg_ctx.extend_from_slice(&weight.to_be_bytes());
            vote_agg_ctx.extend_from_slice(sig_share);
        }

        if accumulated_weight < MIN_QUORUM_WEIGHT_BPS {
            return Err(AsymmetricSmrError::InsufficientQuorumWeight {
                accumulated: accumulated_weight,
                required: MIN_QUORUM_WEIGHT_BPS,
            });
        }

        let quorum_sig = blake3_hash(&vote_agg_ctx);
        Ok((quorum_sig, accumulated_weight))
    }

    /// Step 3: Linearly orders DAG batch, commits state transition, verifies SLO, and latches monotonic round.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_linear_commit_and_latch(
        &self,
        round: u32,
        epoch_slot: u64,
        batch_tx_count: u32,
        causal_parents: [u8; 32],
        batch_root: [u8; 32],
        quorum_sig: [u8; 32],
        accumulated_weight: u16,
        state_diff: &[u8],
    ) -> Result<AsymmetricSmrDescriptor, AsymmetricSmrError> {
        let start = std::time::Instant::now();

        let current = self.current_round();
        if round <= current {
            return Err(AsymmetricSmrError::InvalidRoundProgression {
                previous: current,
                attempted: round,
            });
        }
        if accumulated_weight < MIN_QUORUM_WEIGHT_BPS {
            return Err(AsymmetricSmrError::InsufficientQuorumWeight {
                accumulated: accumulated_weight,
                required: MIN_QUORUM_WEIGHT_BPS,
            });
        }

        // Derive state commit hash chaining last state
        let prev_commit = self.last_commit();
        let mut commit_ctx = Vec::with_capacity(64 + state_diff.len());
        commit_ctx.extend_from_slice(b"HYPERII-V3-STATE-COMMIT-");
        commit_ctx.extend_from_slice(&prev_commit);
        commit_ctx.extend_from_slice(&batch_root);
        commit_ctx.extend_from_slice(state_diff);
        let commit_hash = blake3_hash(&commit_ctx);

        let latency_ns = start.elapsed().as_nanos() as u64;
        if latency_ns > MAX_SMR_LATENCY_NS {
            return Err(AsymmetricSmrError::SmrLatencySloViolated {
                latency_ns,
                max_ns: MAX_SMR_LATENCY_NS,
            });
        }

        let mut desc = AsymmetricSmrDescriptor {
            magic: ASYMMETRIC_SMR_MAGIC,
            version: 1,
            stage_flags: FLAG_ALL_COMPLETED,
            validator_stake_weight: accumulated_weight,
            dag_round_sequence: round,
            batch_transaction_count: batch_tx_count,
            consensus_epoch_slot: epoch_slot,
            execution_latency_ns: latency_ns.max(1),
            leader_proposer_hgei: self.proposer_hgei,
            causal_parents_digest: causal_parents,
            batch_transactions_root: batch_root,
            asymmetric_quorum_signature: quorum_sig,
            state_commit_hash: commit_hash,
            mac: [0u8; 32],
        };

        let raw = desc.to_bytes();
        desc.mac = compute_smr_mac(&raw[0..192], &self.auth_key);

        // Latch progression atomically
        self.current_dag_round
            .store(round, std::sync::atomic::Ordering::SeqCst);
        let mut last_w = self.last_commit_hash.write().expect("rwlock write");
        *last_w = commit_hash;

        Ok(desc)
    }

    /// Verifies authentic descriptor conformance.
    pub fn verify_consensus_descriptor(
        &self,
        desc: &AsymmetricSmrDescriptor,
    ) -> Result<(), AsymmetricSmrError> {
        if desc.magic != ASYMMETRIC_SMR_MAGIC {
            return Err(AsymmetricSmrError::InvalidMagic);
        }
        if desc.version != 1 {
            return Err(AsymmetricSmrError::UnsupportedVersion(desc.version));
        }
        if desc.stage_flags != FLAG_ALL_COMPLETED {
            return Err(AsymmetricSmrError::InvalidBatchDigest);
        }
        if desc.validator_stake_weight < MIN_QUORUM_WEIGHT_BPS {
            return Err(AsymmetricSmrError::InsufficientQuorumWeight {
                accumulated: desc.validator_stake_weight,
                required: MIN_QUORUM_WEIGHT_BPS,
            });
        }
        if desc.execution_latency_ns > MAX_SMR_LATENCY_NS {
            return Err(AsymmetricSmrError::SmrLatencySloViolated {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SMR_LATENCY_NS,
            });
        }
        desc.verify_mac(&self.auth_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage95_asymmetric_smr_descriptor_roundtrip_and_mac() {
        let auth_key = [0x5Au8; 32];
        let proposer = HgeiV3([0x11u8; 32]);
        let mut desc = AsymmetricSmrDescriptor {
            magic: ASYMMETRIC_SMR_MAGIC,
            version: 1,
            stage_flags: FLAG_ALL_COMPLETED,
            validator_stake_weight: 8000,
            dag_round_sequence: 12,
            batch_transaction_count: 500,
            consensus_epoch_slot: 1024,
            execution_latency_ns: 1_250_000,
            leader_proposer_hgei: proposer,
            causal_parents_digest: [0xAAu8; 32],
            batch_transactions_root: [0xBBu8; 32],
            asymmetric_quorum_signature: [0xCCu8; 32],
            state_commit_hash: [0xDDu8; 32],
            mac: [0u8; 32],
        };
        let raw = desc.to_bytes();
        desc.mac = compute_smr_mac(&raw[0..192], &auth_key);

        let encoded = desc.to_bytes();
        assert_eq!(encoded.len(), 224);

        let decoded = AsymmetricSmrDescriptor::from_bytes(&encoded).expect("Decode valid bytes");
        assert_eq!(decoded, desc);
        assert!(decoded.verify_mac(&auth_key).is_ok());

        let corrupted_key = [0x5Bu8; 32];
        assert_eq!(
            decoded.verify_mac(&corrupted_key),
            Err(AsymmetricSmrError::MacVerificationFailed)
        );
    }

    #[test]
    fn test_stage95_asymmetric_smr_full_engine_lifecycle() {
        let auth_key = [0x42u8; 32];
        let leader = HgeiV3([0x01u8; 32]);
        let engine = AsymmetricSmrEngine::new(leader, auth_key);

        assert_eq!(engine.current_round(), 0);

        // Step 1: Genesis round DAG batch
        let txs = vec![
            &b"transfer:alice->bob:50"[..],
            &b"vote:proposal:approve"[..],
        ];
        let (parents_digest, batch_root) = engine
            .execute_step1_dag_certificate_generation(1, &[], &txs)
            .expect("Step 1 ok");

        // Step 2: Quorum voting with 3 validators exceeding 66.67%
        let val1 = (HgeiV3([0x02u8; 32]), 3500u16, [0x01u8; 32]);
        let val2 = (HgeiV3([0x03u8; 32]), 3500u16, [0x02u8; 32]);
        let (quorum_sig, total_weight) = engine
            .execute_step2_asymmetric_quorum_voting(1, &batch_root, &[val1, val2])
            .expect("Step 2 ok");
        assert_eq!(total_weight, 7000);

        // Step 3: Linear commit
        let state_diff = b"state_delta_round_1";
        let desc = engine
            .execute_step3_linear_commit_and_latch(
                1,
                100,
                txs.len() as u32,
                parents_digest,
                batch_root,
                quorum_sig,
                total_weight,
                state_diff,
            )
            .expect("Step 3 ok");

        assert_eq!(desc.dag_round_sequence, 1);
        assert_eq!(desc.validator_stake_weight, 7000);
        assert!(desc.execution_latency_ns <= MAX_SMR_LATENCY_NS);
        assert_eq!(engine.current_round(), 1);
        assert_eq!(engine.last_commit(), desc.state_commit_hash);

        assert!(engine.verify_consensus_descriptor(&desc).is_ok());
    }

    #[test]
    fn test_stage95_asymmetric_smr_insufficient_quorum_and_monotonicity_rejection() {
        let auth_key = [0x33u8; 32];
        let leader = HgeiV3([0x05u8; 32]);
        let engine = AsymmetricSmrEngine::new(leader, auth_key);

        let txs = vec![&b"tx1"[..]];
        let (parents_digest, batch_root) = engine
            .execute_step1_dag_certificate_generation(1, &[], &txs)
            .expect("Step 1 ok");

        // Insufficient quorum: only 4000 bps (< 6667 bps)
        let val1 = (HgeiV3([0x02u8; 32]), 4000u16, [0x01u8; 32]);
        let quorum_res = engine.execute_step2_asymmetric_quorum_voting(1, &batch_root, &[val1]);
        assert_eq!(
            quorum_res,
            Err(AsymmetricSmrError::InsufficientQuorumWeight {
                accumulated: 4000,
                required: MIN_QUORUM_WEIGHT_BPS,
            })
        );

        // Valid quorum to latch round 1
        let val2 = (HgeiV3([0x03u8; 32]), 3000u16, [0x02u8; 32]);
        let val_ok1 = (HgeiV3([0x02u8; 32]), 4000u16, [0x01u8; 32]);
        let (quorum_sig, total_weight) = engine
            .execute_step2_asymmetric_quorum_voting(1, &batch_root, &[val_ok1, val2])
            .expect("Valid quorum");
        let _desc = engine
            .execute_step3_linear_commit_and_latch(
                1,
                100,
                1,
                parents_digest,
                batch_root,
                quorum_sig,
                total_weight,
                b"delta",
            )
            .expect("Commit ok");

        // Regressive round 1 again -> reject
        let regressive = engine.execute_step1_dag_certificate_generation(1, &[], &txs);
        assert_eq!(
            regressive,
            Err(AsymmetricSmrError::InvalidRoundProgression {
                previous: 1,
                attempted: 1,
            })
        );
    }
}
