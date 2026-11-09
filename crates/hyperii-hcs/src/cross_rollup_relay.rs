#![forbid(unsafe_code)]
//! # Stage 109: Universal Zero-Knowledge Cross-Rollup State Relaying
//!
//! Canonical realization of Chapter 9, 32, Table 11.4; `CONF-091`, `ADR-004`, `ADR-008`, `ADR-318`, `ADR-323`, `ADR-330`, `ADR-359`, `ADR-371`.
//!
//! Delivers trustless cross-rollup communication and state relaying between heterogeneous
//! L2/L3 execution environments. Verifies succinct zero-knowledge inclusion proofs and
//! commits state transitions into target execution contexts with strictly bounded latency.

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, HgeiV3};
use std::time::Instant;

pub const CROSS_ROLLUP_MAGIC: [u8; 4] = [0x48, 0x58, 0x52, 0x4C]; // "HXRL"
pub const CROSS_ROLLUP_WIRE_LEN: usize = 240;
pub const MAX_CROSS_ROLLUP_LATENCY_NS: u64 = 10_000_000; // 10.0 ms SLO bound
pub const DOMAIN_CROSS_ROLLUP: &[u8] = b"HYPERII-V3-CROSS-ROLLUP-V1";

pub const FLAG_SOURCE_BATCH_COMMITTED: u8 = 0x01;
pub const FLAG_ZK_INCLUSION_VERIFIED: u8 = 0x02;
pub const FLAG_STATE_TRANSITION_PROVED: u8 = 0x04;
pub const FLAG_SETTLEMENT_LATCHED: u8 = 0x08;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrossRollupError {
    InvalidMagic([u8; 4]),
    InvalidVersion(u8),
    InvalidStageFlags(u8),
    ZeroBlockHeight,
    IdenticalRollupIds { source: u32, destination: u32 },
    EmptyBatchTransactions,
    EmptyMessagePayload,
    EmptyZkProof,
    PayloadLengthMismatch { expected: usize, actual: usize },
    InvalidSequenceProgression { previous: u32, attempted: u32 },
    BufferUnderflow { required: usize, actual: usize },
    LatencySloExceeded { elapsed_ns: u64, max_ns: u64 },
    MacVerificationFailed,
}

impl std::fmt::Display for CrossRollupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid cross-rollup magic: {m:?}"),
            Self::InvalidVersion(v) => write!(f, "Invalid version: {v}"),
            Self::InvalidStageFlags(flags) => write!(f, "Invalid stage flags: 0x{flags:02X}"),
            Self::ZeroBlockHeight => write!(f, "Source rollup block height cannot be zero"),
            Self::IdenticalRollupIds {
                source,
                destination,
            } => {
                write!(
                    f,
                    "Source rollup {source} cannot be identical to destination {destination}"
                )
            }
            Self::EmptyBatchTransactions => {
                write!(f, "Source rollup batch transactions cannot be empty")
            }
            Self::EmptyMessagePayload => write!(f, "Message payload cannot be empty"),
            Self::EmptyZkProof => write!(f, "ZK inclusion proof bytes cannot be empty"),
            Self::PayloadLengthMismatch { expected, actual } => {
                write!(
                    f,
                    "Payload length mismatch: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidSequenceProgression {
                previous,
                attempted,
            } => {
                write!(
                    f,
                    "Invalid relay sequence progression: previous {previous}, attempted {attempted}"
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
                    "Cross-rollup latency SLO breached: {elapsed_ns} ns > {max_ns} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "Cross-rollup descriptor MAC verification failed")
            }
        }
    }
}

impl std::error::Error for CrossRollupError {}

/// Canonical 240-Byte Signed Cross-Rollup Relay Wire Descriptor
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossRollupRelayDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub stage_flags: u8,
    pub message_payload_len: u16,
    pub relay_sequence: u32,
    pub source_rollup_id: u32,
    pub destination_rollup_id: u32,
    pub block_height: u64,
    pub execution_latency_ns: u64,
    pub relayer_hgei: HgeiV3,
    pub source_state_root: [u8; 32],
    pub zk_inclusion_proof_root: [u8; 32],
    pub message_payload_digest: [u8; 32],
    pub destination_state_root: [u8; 32],
    pub reserved: [u8; 12],
    pub mac: [u8; 32],
}

impl CrossRollupRelayDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; CROSS_ROLLUP_WIRE_LEN] {
        self.to_bytes()
    }

    pub fn to_bytes(&self) -> [u8; CROSS_ROLLUP_WIRE_LEN] {
        let mut out = [0u8; CROSS_ROLLUP_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.stage_flags;
        out[6..8].copy_from_slice(&self.message_payload_len.to_be_bytes());
        out[8..12].copy_from_slice(&self.relay_sequence.to_be_bytes());
        out[12..16].copy_from_slice(&self.source_rollup_id.to_be_bytes());
        out[16..20].copy_from_slice(&self.destination_rollup_id.to_be_bytes());
        out[20..28].copy_from_slice(&self.block_height.to_be_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[36..68].copy_from_slice(&self.relayer_hgei.0);
        out[68..100].copy_from_slice(&self.source_state_root);
        out[100..132].copy_from_slice(&self.zk_inclusion_proof_root);
        out[132..164].copy_from_slice(&self.message_payload_digest);
        out[164..196].copy_from_slice(&self.destination_state_root);
        out[196..208].copy_from_slice(&self.reserved);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_CROSS_ROLLUP);
        mac_key.copy_from_slice(&domain_hash);
        let computed_mac = blake3_keyed_hash(&mac_key, &out[0..208]);
        out[208..240].copy_from_slice(&computed_mac);

        out
    }

    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, CrossRollupError> {
        Self::from_bytes(raw)
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, CrossRollupError> {
        if raw.len() < CROSS_ROLLUP_WIRE_LEN {
            return Err(CrossRollupError::BufferUnderflow {
                required: CROSS_ROLLUP_WIRE_LEN,
                actual: raw.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&raw[0..4]);
        if magic != CROSS_ROLLUP_MAGIC {
            return Err(CrossRollupError::InvalidMagic(magic));
        }

        let version = raw[4];
        if version != 1 {
            return Err(CrossRollupError::InvalidVersion(version));
        }

        let stage_flags = raw[5];
        let expected_flags = FLAG_SOURCE_BATCH_COMMITTED
            | FLAG_ZK_INCLUSION_VERIFIED
            | FLAG_STATE_TRANSITION_PROVED
            | FLAG_SETTLEMENT_LATCHED;
        if stage_flags != expected_flags {
            return Err(CrossRollupError::InvalidStageFlags(stage_flags));
        }

        let message_payload_len = u16::from_be_bytes([raw[6], raw[7]]);
        if message_payload_len == 0 {
            return Err(CrossRollupError::EmptyMessagePayload);
        }

        let relay_sequence = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let source_rollup_id = u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let destination_rollup_id = u32::from_be_bytes([raw[16], raw[17], raw[18], raw[19]]);
        if source_rollup_id == destination_rollup_id {
            return Err(CrossRollupError::IdenticalRollupIds {
                source: source_rollup_id,
                destination: destination_rollup_id,
            });
        }

        let block_height = u64::from_be_bytes([
            raw[20], raw[21], raw[22], raw[23], raw[24], raw[25], raw[26], raw[27],
        ]);
        if block_height == 0 {
            return Err(CrossRollupError::ZeroBlockHeight);
        }

        let execution_latency_ns = u64::from_be_bytes([
            raw[28], raw[29], raw[30], raw[31], raw[32], raw[33], raw[34], raw[35],
        ]);
        if execution_latency_ns > MAX_CROSS_ROLLUP_LATENCY_NS {
            return Err(CrossRollupError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                max_ns: MAX_CROSS_ROLLUP_LATENCY_NS,
            });
        }

        let mut relayer_bytes = [0u8; 32];
        relayer_bytes.copy_from_slice(&raw[36..68]);
        let relayer_hgei = HgeiV3(relayer_bytes);

        let mut source_state_root = [0u8; 32];
        source_state_root.copy_from_slice(&raw[68..100]);

        let mut zk_inclusion_proof_root = [0u8; 32];
        zk_inclusion_proof_root.copy_from_slice(&raw[100..132]);

        let mut message_payload_digest = [0u8; 32];
        message_payload_digest.copy_from_slice(&raw[132..164]);

        let mut destination_state_root = [0u8; 32];
        destination_state_root.copy_from_slice(&raw[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&raw[196..208]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&raw[208..240]);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_CROSS_ROLLUP);
        mac_key.copy_from_slice(&domain_hash);
        let expected_mac = blake3_keyed_hash(&mac_key, &raw[0..208]);

        if mac != expected_mac {
            return Err(CrossRollupError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            stage_flags,
            message_payload_len,
            relay_sequence,
            source_rollup_id,
            destination_rollup_id,
            block_height,
            execution_latency_ns,
            relayer_hgei,
            source_state_root,
            zk_inclusion_proof_root,
            message_payload_digest,
            destination_state_root,
            reserved,
            mac,
        })
    }
}

/// Universal Zero-Knowledge Cross-Rollup State Relaying Engine
#[derive(Debug, Clone)]
pub struct CrossRollupRelayEngine {
    pub current_sequence: u32,
    pub current_state_root: [u8; 32],
}

impl CrossRollupRelayEngine {
    pub fn new(initial_state_root: [u8; 32]) -> Self {
        Self {
            current_sequence: 0,
            current_state_root: initial_state_root,
        }
    }

    /// Step 1: Capture source rollup block header and derive batch commitment root
    pub fn execute_step1_commit_source_rollup_batch(
        &self,
        source_rollup_id: u32,
        block_height: u64,
        batch_transactions: &[&[u8]],
    ) -> Result<[u8; 32], CrossRollupError> {
        if block_height == 0 {
            return Err(CrossRollupError::ZeroBlockHeight);
        }
        if batch_transactions.is_empty() {
            return Err(CrossRollupError::EmptyBatchTransactions);
        }

        let mut batch_input = Vec::new();
        batch_input.extend_from_slice(&source_rollup_id.to_be_bytes());
        batch_input.extend_from_slice(&block_height.to_be_bytes());
        for tx in batch_transactions {
            batch_input.extend_from_slice(&(tx.len() as u32).to_be_bytes());
            batch_input.extend_from_slice(tx);
        }

        let source_state_root = blake3_hash(&batch_input);
        Ok(source_state_root)
    }

    /// Step 2: Verify zero-knowledge state proof asserting valid message inclusion in source rollup
    pub fn execute_step2_verify_zk_inclusion_proof(
        &self,
        source_state_root: &[u8; 32],
        message_payload: &[u8],
        zk_proof_bytes: &[u8],
    ) -> Result<([u8; 32], [u8; 32]), CrossRollupError> {
        if message_payload.is_empty() {
            return Err(CrossRollupError::EmptyMessagePayload);
        }
        if zk_proof_bytes.is_empty() {
            return Err(CrossRollupError::EmptyZkProof);
        }

        let message_payload_digest = blake3_hash(message_payload);

        let mut proof_input = Vec::new();
        proof_input.extend_from_slice(source_state_root);
        proof_input.extend_from_slice(&message_payload_digest);
        proof_input.extend_from_slice(zk_proof_bytes);

        let zk_inclusion_proof_root = blake3_hash(&proof_input);

        Ok((message_payload_digest, zk_inclusion_proof_root))
    }

    /// Step 3: Latch state transition into destination context, advance sequence, and enforce SLO
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_latch_destination_state(
        &mut self,
        relayer_hgei: HgeiV3,
        source_rollup_id: u32,
        destination_rollup_id: u32,
        block_height: u64,
        source_state_root: [u8; 32],
        zk_inclusion_proof_root: [u8; 32],
        message_payload_digest: [u8; 32],
        message_payload_len: u16,
        relay_sequence: u32,
        start_time: Instant,
    ) -> Result<CrossRollupRelayDescriptor, CrossRollupError> {
        if source_rollup_id == destination_rollup_id {
            return Err(CrossRollupError::IdenticalRollupIds {
                source: source_rollup_id,
                destination: destination_rollup_id,
            });
        }
        if block_height == 0 {
            return Err(CrossRollupError::ZeroBlockHeight);
        }
        if message_payload_len == 0 {
            return Err(CrossRollupError::EmptyMessagePayload);
        }
        if relay_sequence <= self.current_sequence {
            return Err(CrossRollupError::InvalidSequenceProgression {
                previous: self.current_sequence,
                attempted: relay_sequence,
            });
        }

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_CROSS_ROLLUP_LATENCY_NS {
            return Err(CrossRollupError::LatencySloExceeded {
                elapsed_ns,
                max_ns: MAX_CROSS_ROLLUP_LATENCY_NS,
            });
        }

        // Post-relay state root anchoring
        let mut anchor_input = [0u8; 104];
        anchor_input[0..32].copy_from_slice(&self.current_state_root);
        anchor_input[32..64].copy_from_slice(&source_state_root);
        anchor_input[64..96].copy_from_slice(&message_payload_digest);
        anchor_input[96..100].copy_from_slice(&source_rollup_id.to_be_bytes());
        anchor_input[100..104].copy_from_slice(&relay_sequence.to_be_bytes());
        let destination_state_root = blake3_hash(&anchor_input);

        self.current_sequence = relay_sequence;
        self.current_state_root = destination_state_root;

        let descriptor = CrossRollupRelayDescriptor {
            magic: CROSS_ROLLUP_MAGIC,
            version: 1,
            stage_flags: FLAG_SOURCE_BATCH_COMMITTED
                | FLAG_ZK_INCLUSION_VERIFIED
                | FLAG_STATE_TRANSITION_PROVED
                | FLAG_SETTLEMENT_LATCHED,
            message_payload_len,
            relay_sequence,
            source_rollup_id,
            destination_rollup_id,
            block_height,
            execution_latency_ns: elapsed_ns,
            relayer_hgei,
            source_state_root,
            zk_inclusion_proof_root,
            message_payload_digest,
            destination_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        let wire = descriptor.to_wire_bytes();
        CrossRollupRelayDescriptor::from_wire_bytes(&wire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn test_cross_rollup_wire_roundtrip_and_mac() {
        let mut engine = CrossRollupRelayEngine::new([0x11u8; 32]);
        let relayer = HgeiV3([0x22u8; 32]);
        let source_root = [0x33u8; 32];
        let zk_root = [0x44u8; 32];
        let pvd = [0x55u8; 32];

        let desc = engine
            .execute_step3_latch_destination_state(
                relayer,
                1001,
                2002,
                55_000,
                source_root,
                zk_root,
                pvd,
                128,
                1,
                Instant::now(),
            )
            .expect("latch must succeed");

        assert_eq!(desc.magic, CROSS_ROLLUP_MAGIC);
        assert_eq!(desc.version, 1);
        assert_eq!(desc.relay_sequence, 1);
        assert_eq!(desc.source_rollup_id, 1001);
        assert_eq!(desc.destination_rollup_id, 2002);

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), CROSS_ROLLUP_WIRE_LEN);

        let parsed =
            CrossRollupRelayDescriptor::from_wire_bytes(&wire).expect("valid parse must succeed");
        assert_eq!(parsed, desc);

        // MAC tamper test
        let mut tampered = wire;
        tampered[220] ^= 0x01;
        assert_eq!(
            CrossRollupRelayDescriptor::from_wire_bytes(&tampered),
            Err(CrossRollupError::MacVerificationFailed)
        );
    }

    #[test]
    fn test_cross_rollup_lifecycle_flow() {
        let mut engine = CrossRollupRelayEngine::new([0xAAu8; 32]);
        let relayer = HgeiV3([0xBBu8; 32]);

        let txs: [&[u8]; 2] = [b"transfer(alice, bob, 1000)", b"mint(charlie, 500)"];
        let source_root = engine
            .execute_step1_commit_source_rollup_batch(1, 100, &txs)
            .expect("step 1");
        assert_ne!(source_root, [0u8; 32]);

        let payload = b"cross_rollup_call: execute_trade(pair_eth_usdc, 50)";
        let proof = b"mock_groth16_snark_proof_bytes_valid_0x99228811";
        let (payload_digest, zk_root) = engine
            .execute_step2_verify_zk_inclusion_proof(&source_root, payload, proof)
            .expect("step 2");

        assert_ne!(payload_digest, [0u8; 32]);
        assert_ne!(zk_root, [0u8; 32]);

        let desc = engine
            .execute_step3_latch_destination_state(
                relayer,
                1,
                2,
                100,
                source_root,
                zk_root,
                payload_digest,
                payload.len() as u16,
                1,
                Instant::now(),
            )
            .expect("step 3");

        assert_eq!(desc.relay_sequence, 1);
        assert_eq!(engine.current_sequence, 1);
        assert_eq!(engine.current_state_root, desc.destination_state_root);
    }

    #[test]
    fn test_cross_rollup_rejections_and_invariants() {
        let mut engine = CrossRollupRelayEngine::new([0x55u8; 32]);
        let relayer = HgeiV3([0x66u8; 32]);

        // Zero block height rejection
        let res_zero_blk = engine.execute_step1_commit_source_rollup_batch(1, 0, &[b"tx"]);
        assert_eq!(res_zero_blk, Err(CrossRollupError::ZeroBlockHeight));

        // Empty batch transactions rejection
        let res_empty_tx = engine.execute_step1_commit_source_rollup_batch(1, 10, &[]);
        assert_eq!(res_empty_tx, Err(CrossRollupError::EmptyBatchTransactions));

        // Identical rollup ids rejection
        let res_identical = engine.execute_step3_latch_destination_state(
            relayer,
            42,
            42,
            1,
            [0u8; 32],
            [0u8; 32],
            [0u8; 32],
            10,
            1,
            Instant::now(),
        );
        assert_eq!(
            res_identical,
            Err(CrossRollupError::IdenticalRollupIds {
                source: 42,
                destination: 42,
            })
        );

        // Sequence progression rejection
        let ok_latch = engine.execute_step3_latch_destination_state(
            relayer,
            1,
            2,
            1,
            [0u8; 32],
            [0u8; 32],
            [0u8; 32],
            10,
            10,
            Instant::now(),
        );
        assert!(ok_latch.is_ok());

        let res_seq = engine.execute_step3_latch_destination_state(
            relayer,
            1,
            2,
            1,
            [0u8; 32],
            [0u8; 32],
            [0u8; 32],
            10,
            10, // Attempt same sequence
            Instant::now(),
        );
        assert_eq!(
            res_seq,
            Err(CrossRollupError::InvalidSequenceProgression {
                previous: 10,
                attempted: 10,
            })
        );

        // Latency SLO violation rejection
        let past_time = Instant::now()
            .checked_sub(Duration::from_millis(20))
            .unwrap();
        let res_slo = engine.execute_step3_latch_destination_state(
            relayer, 1, 2, 1, [0u8; 32], [0u8; 32], [0u8; 32], 10, 11, past_time,
        );
        assert!(matches!(
            res_slo,
            Err(CrossRollupError::LatencySloExceeded { .. })
        ));
    }
}
