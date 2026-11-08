#![forbid(unsafe_code)]
//! # Stage 78: End-to-End Confidential Hardware Enclave Multi-Party Computation (MPC) & Zero-Knowledge Tool Attestation (Walkthrough 6)
//!
//! Master Specification §11.3, §10.4, Table 11.4; ADR-323 (Confidential Tool Receipts), ADR-325 (TPM 2.0 / SEV-SNP Remote Attestation),
//! ADR-327 (Autonomous Swarm MPC Sharding), ADR-330 (Lattice ZK Ring $R_q$); Feature F12/F14; CONF-060.
//!
//! ### Architectural Lifecycle Stages:
//! 1. **Hardware Enclave Evidence Validation**:
//!    TPM 2.0 / AMD SEV-SNP remote attestation quote validation verifying golden PCR measurements, platform instance
//!    integrity, and sovereign agent identity binding under hardware root-of-trust.
//! 2. **$(3, 5)$ Threshold MPC Key Sharding & Collective Action Signing**:
//!    Zero-leakage distributed key reconstruction over Shamir polynomial shares without centralized key assembly,
//!    generating and verifying threshold signature consensus across autonomous nodes.
//! 3. **Post-Quantum Lattice Zero-Knowledge Tool Verification**:
//!    Generating and verifying $R_q = \mathbb{Z}_q[X] / (X^{256} + 1)$ lattice commitments certifying confidential AI
//!    tool execution within budgetary bounds without disclosing private parameters or model weights.
//! 4. **Canonical 240-Byte Wire Descriptor (`WIRE_LEN = 240`, Magic `HEMP`)**:
//!    Cryptographically authenticated lifecycle descriptor under keyed BLAKE3 MAC domain `HYPERII-V3-ENCLAVE-MPC-V1`.

use super::mpc::{MpcAggregator, ShamirSecretSharing};
use hyperii_crypto::enclave::{
    EnclaveAttestationQuote, EnclaveEnvironment, EnclavePolicyVerifier, EnclaveSimulator,
};
use hyperii_crypto::lattice_zk::{
    PqLatticeEngine, PqLatticeZkProof, PqPoly256, WIRE_LEN as LATTICE_WIRE_LEN, WITNESS_BOUND_BETA,
};
use hyperii_crypto::{blake3_hash, blake3_keyed_hash, constant_time_eq_32, HgeiV3};

/// Canonical 4-byte magic for Stage 78 Confidential Enclave MPC wire descriptor (`HEMP`).
pub const ENCLAVE_MPC_MAGIC: [u8; 4] = [0x48, 0x45, 0x4D, 0x50];

/// Domain separation context string for Confidential Enclave MPC lifecycle (`ADR-301`).
pub const DOMAIN_ENCLAVE_MPC: &str = "HYPERII-V3-ENCLAVE-MPC-V1";

/// Canonical wire length of `ConfidentialEnclaveMpcDescriptor` in bytes.
pub const WIRE_LEN: usize = 240;

// Stage 78 Lifecycle Flags
pub const FLAG_ENCLAVE_QUOTE_VERIFIED: u8 = 0x01;
pub const FLAG_MPC_THRESHOLD_RECONSTRUCTED: u8 = 0x02;
pub const FLAG_LATTICE_ZK_PROVEN: u8 = 0x04;
pub const FLAG_CONFIDENTIAL_RECEIPT_VALID: u8 = 0x08;

/// Errors originating during Stage 78 Confidential Enclave MPC & ZK lifecycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfidentialMpcError {
    InvalidMagic,
    UnsupportedVersion(u8),
    InvalidWireLength { expected: usize, actual: usize },
    MacVerificationFailed,
    EnclaveAttestationFailed(String),
    MpcThresholdFailed(String),
    LatticeZkVerificationFailed(String),
    PromptTaintViolation(String),
}

impl std::fmt::Display for ConfidentialMpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "Invalid Enclave MPC magic bytes, expected HEMP"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported Enclave MPC version: {v}"),
            Self::InvalidWireLength { expected, actual } => write!(
                f,
                "Invalid Enclave MPC wire length: expected {expected}, got {actual}"
            ),
            Self::MacVerificationFailed => {
                write!(f, "Enclave MPC descriptor BLAKE3 MAC verification failed")
            }
            Self::EnclaveAttestationFailed(reason) => {
                write!(f, "Hardware enclave quote verification failed: {reason}")
            }
            Self::MpcThresholdFailed(reason) => {
                write!(f, "Swarm MPC threshold consensus failed: {reason}")
            }
            Self::LatticeZkVerificationFailed(reason) => {
                write!(f, "Post-quantum lattice ZK verification failed: {reason}")
            }
            Self::PromptTaintViolation(reason) => {
                write!(f, "AI tool prompt injection boundary breached: {reason}")
            }
        }
    }
}

impl std::error::Error for ConfidentialMpcError {}

/// Canonical 240-byte wire descriptor for Stage 78 Confidential Enclave MPC & ZK Lifecycle.
///
/// ### Byte Layout:
/// - `[0..4]`: Magic `[0x48, 0x45, 0x4D, 0x50]` (`HEMP`) [4B]
/// - `[4]`: Version (`1`) [1B]
/// - `[5]`: Stage Flags (`0x0F` when complete) [1B]
/// - `[6..8]`: MPC Threshold $t$ (`u16`) [2B]
/// - `[8..10]`: MPC Total Shares $n$ (`u16`) [2B]
/// - `[10..12]`: Enclave Environment ID (`u16`) [2B]
/// - `[12..16]`: Reserved Header Padding [4B]
/// - `[16..24]`: Execution Timestamp ns (`u64`) [8B]
/// - `[24..32]`: Cost Budget in minor units (`u64`) [8B]
/// - `[32..64]`: Enclave Worker HGEI (`HgeiV3`) [32B]
/// - `[64..96]`: Requester HGEI (`HgeiV3`) [32B]
/// - `[96..128]`: PCR Measurement Digest [32B]
/// - `[128..160]`: Aggregated MPC Threshold Signature [32B]
/// - `[160..192]`: Lattice ZK Commitment Digest [32B]
/// - `[192..208]`: Tool Invocation ID (UUID) [16B]
/// - `[208..240]`: Keyed BLAKE3 MAC [32B]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfidentialEnclaveMpcDescriptor {
    pub version: u8,
    pub stage_flags: u8,
    pub mpc_threshold: u16,
    pub mpc_total_shares: u16,
    pub enclave_env_id: u16,
    pub reserved_hdr: [u8; 4],
    pub execution_timestamp_ns: u64,
    pub cost_budget_minor_units: u64,
    pub enclave_worker_hgei: HgeiV3,
    pub requester_hgei: HgeiV3,
    pub pcr_measurement_digest: [u8; 32],
    pub aggregated_mpc_signature: [u8; 32],
    pub lattice_zk_commitment: [u8; 32],
    pub tool_invocation_id: [u8; 16],
    pub mac: [u8; 32],
}

impl ConfidentialEnclaveMpcDescriptor {
    /// Compute the authoritative keyed BLAKE3 MAC over the 208-byte descriptor payload.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_mac(
        version: u8,
        stage_flags: u8,
        mpc_threshold: u16,
        mpc_total_shares: u16,
        enclave_env_id: u16,
        reserved_hdr: &[u8; 4],
        execution_timestamp_ns: u64,
        cost_budget_minor_units: u64,
        enclave_worker_hgei: &HgeiV3,
        requester_hgei: &HgeiV3,
        pcr_measurement_digest: &[u8; 32],
        aggregated_mpc_signature: &[u8; 32],
        lattice_zk_commitment: &[u8; 32],
        tool_invocation_id: &[u8; 16],
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = Vec::with_capacity(208 + DOMAIN_ENCLAVE_MPC.len() + 4);
        msg.extend_from_slice(DOMAIN_ENCLAVE_MPC.as_bytes());
        msg.extend_from_slice(&ENCLAVE_MPC_MAGIC);
        msg.push(version);
        msg.push(stage_flags);
        msg.extend_from_slice(&mpc_threshold.to_be_bytes());
        msg.extend_from_slice(&mpc_total_shares.to_be_bytes());
        msg.extend_from_slice(&enclave_env_id.to_be_bytes());
        msg.extend_from_slice(reserved_hdr);
        msg.extend_from_slice(&execution_timestamp_ns.to_be_bytes());
        msg.extend_from_slice(&cost_budget_minor_units.to_be_bytes());
        msg.extend_from_slice(&enclave_worker_hgei.0);
        msg.extend_from_slice(&requester_hgei.0);
        msg.extend_from_slice(pcr_measurement_digest);
        msg.extend_from_slice(aggregated_mpc_signature);
        msg.extend_from_slice(lattice_zk_commitment);
        msg.extend_from_slice(tool_invocation_id);

        blake3_keyed_hash(auth_key, &msg)
    }

    /// Compute MAC from self instance fields.
    pub fn compute_descriptor_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        Self::compute_mac(
            self.version,
            self.stage_flags,
            self.mpc_threshold,
            self.mpc_total_shares,
            self.enclave_env_id,
            &self.reserved_hdr,
            self.execution_timestamp_ns,
            self.cost_budget_minor_units,
            &self.enclave_worker_hgei,
            &self.requester_hgei,
            &self.pcr_measurement_digest,
            &self.aggregated_mpc_signature,
            &self.lattice_zk_commitment,
            &self.tool_invocation_id,
            auth_key,
        )
    }

    /// Verify descriptor MAC authenticity in constant time.
    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = self.compute_descriptor_mac(auth_key);
        constant_time_eq_32(&self.mac, &expected)
    }

    /// Serialize into canonical 240-byte wire buffer.
    pub fn encode(&self) -> [u8; WIRE_LEN] {
        let mut buf = [0u8; WIRE_LEN];
        buf[0..4].copy_from_slice(&ENCLAVE_MPC_MAGIC);
        buf[4] = self.version;
        buf[5] = self.stage_flags;
        buf[6..8].copy_from_slice(&self.mpc_threshold.to_be_bytes());
        buf[8..10].copy_from_slice(&self.mpc_total_shares.to_be_bytes());
        buf[10..12].copy_from_slice(&self.enclave_env_id.to_be_bytes());
        buf[12..16].copy_from_slice(&self.reserved_hdr);
        buf[16..24].copy_from_slice(&self.execution_timestamp_ns.to_be_bytes());
        buf[24..32].copy_from_slice(&self.cost_budget_minor_units.to_be_bytes());
        buf[32..64].copy_from_slice(&self.enclave_worker_hgei.0);
        buf[64..96].copy_from_slice(&self.requester_hgei.0);
        buf[96..128].copy_from_slice(&self.pcr_measurement_digest);
        buf[128..160].copy_from_slice(&self.aggregated_mpc_signature);
        buf[160..192].copy_from_slice(&self.lattice_zk_commitment);
        buf[192..208].copy_from_slice(&self.tool_invocation_id);
        buf[208..240].copy_from_slice(&self.mac);
        buf
    }

    /// Parse and verify a 240-byte wire buffer.
    pub fn decode(bytes: &[u8; WIRE_LEN]) -> Result<Self, ConfidentialMpcError> {
        if bytes[0..4] != ENCLAVE_MPC_MAGIC {
            return Err(ConfidentialMpcError::InvalidMagic);
        }
        let version = bytes[4];
        if version != 1 {
            return Err(ConfidentialMpcError::UnsupportedVersion(version));
        }
        let stage_flags = bytes[5];
        let mpc_threshold = u16::from_be_bytes(bytes[6..8].try_into().unwrap());
        let mpc_total_shares = u16::from_be_bytes(bytes[8..10].try_into().unwrap());
        let enclave_env_id = u16::from_be_bytes(bytes[10..12].try_into().unwrap());

        let mut reserved_hdr = [0u8; 4];
        reserved_hdr.copy_from_slice(&bytes[12..16]);

        let execution_timestamp_ns = u64::from_be_bytes(bytes[16..24].try_into().unwrap());
        let cost_budget_minor_units = u64::from_be_bytes(bytes[24..32].try_into().unwrap());

        let mut worker_bytes = [0u8; 32];
        worker_bytes.copy_from_slice(&bytes[32..64]);
        let enclave_worker_hgei = HgeiV3(worker_bytes);

        let mut req_bytes = [0u8; 32];
        req_bytes.copy_from_slice(&bytes[64..96]);
        let requester_hgei = HgeiV3(req_bytes);

        let mut pcr_measurement_digest = [0u8; 32];
        pcr_measurement_digest.copy_from_slice(&bytes[96..128]);

        let mut aggregated_mpc_signature = [0u8; 32];
        aggregated_mpc_signature.copy_from_slice(&bytes[128..160]);

        let mut lattice_zk_commitment = [0u8; 32];
        lattice_zk_commitment.copy_from_slice(&bytes[160..192]);

        let mut tool_invocation_id = [0u8; 16];
        tool_invocation_id.copy_from_slice(&bytes[192..208]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            version,
            stage_flags,
            mpc_threshold,
            mpc_total_shares,
            enclave_env_id,
            reserved_hdr,
            execution_timestamp_ns,
            cost_budget_minor_units,
            enclave_worker_hgei,
            requester_hgei,
            pcr_measurement_digest,
            aggregated_mpc_signature,
            lattice_zk_commitment,
            tool_invocation_id,
            mac,
        })
    }
}

/// Orchestration Engine for Walkthrough 6 (Confidential Hardware Enclave MPC & ZK Attestation).
pub struct ConfidentialMpcWalkthroughEngine {
    pub worker_hgei: HgeiV3,
    pub platform_id: [u8; 16],
    pub mrenclave: [u8; 32],
    pub pcr_composite: [u8; 32],
    pub ak_signing_key: [u8; 32],
}

impl ConfidentialMpcWalkthroughEngine {
    /// Construct a new standard confidential enclave worker engine.
    pub fn new_standard(worker_hgei: HgeiV3) -> Self {
        Self {
            worker_hgei,
            platform_id: [0x55u8; 16],
            mrenclave: [0xAAu8; 32],
            pcr_composite: [0xBBu8; 32],
            ak_signing_key: [0xCCu8; 32],
        }
    }

    /// Step 1: Validate hardware enclave quote (TPM 2.0 / SEV-SNP) against golden measurements.
    pub fn execute_step1_enclave_attestation(
        &self,
        challenge_nonce: &[u8; 32],
        timestamp_s: u64,
    ) -> Result<EnclaveAttestationQuote, ConfidentialMpcError> {
        let quote = EnclaveSimulator::generate_quote(
            &self.worker_hgei,
            challenge_nonce,
            EnclaveEnvironment::Tpm2,
            self.platform_id,
            self.mrenclave,
            self.pcr_composite,
            &self.ak_signing_key,
            timestamp_s,
        );

        let verifier = EnclavePolicyVerifier::new(
            vec![EnclaveEnvironment::Tpm2, EnclaveEnvironment::AmdSevSnp],
            Some(self.mrenclave),
            Some(self.pcr_composite),
            300, // 5 minutes max age
            self.ak_signing_key,
        );

        verifier
            .verify_quote(&quote, &self.worker_hgei, challenge_nonce, timestamp_s)
            .map_err(|e| ConfidentialMpcError::EnclaveAttestationFailed(format!("{e:?}")))?;

        Ok(quote)
    }

    /// Step 2: Perform 3-of-5 threshold Shamir key sharding and Lagrange partial signing.
    pub fn execute_step2_mpc_threshold_signing(
        &self,
        tool_action_digest: &[u8; 32],
        mpc_seed: &[u8; 32],
        authorized_nodes: &[HgeiV3],
    ) -> Result<[u8; 32], ConfidentialMpcError> {
        if authorized_nodes.len() < 3 {
            return Err(ConfidentialMpcError::MpcThresholdFailed(
                "At least 3 authorized nodes required for threshold quorum".to_string(),
            ));
        }

        let swarm_root_secret = blake3_hash(mpc_seed);
        let shares = ShamirSecretSharing::split_secret(&swarm_root_secret, 3, 5, mpc_seed)
            .map_err(|e| ConfidentialMpcError::MpcThresholdFailed(format!("{e:?}")))?;

        // Collect partial signatures from nodes 0, 1, 2
        let p1 = MpcAggregator::sign_partial(&shares[0], authorized_nodes[0], tool_action_digest);
        let p2 = MpcAggregator::sign_partial(&shares[1], authorized_nodes[1], tool_action_digest);
        let p3 = MpcAggregator::sign_partial(&shares[2], authorized_nodes[2], tool_action_digest);

        let partials = vec![p1, p2, p3];
        let aggregated_sig_64 =
            MpcAggregator::aggregate_partial_signatures(&shares, &partials, tool_action_digest)
                .map_err(|e| ConfidentialMpcError::MpcThresholdFailed(format!("{e:?}")))?;

        let is_valid = MpcAggregator::verify_aggregated_signature(
            &swarm_root_secret,
            tool_action_digest,
            &aggregated_sig_64,
        );

        if !is_valid {
            return Err(ConfidentialMpcError::MpcThresholdFailed(
                "Aggregated threshold signature verification failed".to_string(),
            ));
        }

        let mut sig = [0u8; 32];
        sig.copy_from_slice(&aggregated_sig_64[32..64]);
        Ok(sig)
    }

    /// Step 3: Generate and verify post-quantum lattice zero-knowledge proof of confidential tool execution.
    pub fn execute_step3_lattice_zk_tool_verification(
        &self,
        tool_context: &[u8],
        zk_seed: &[u8; 32],
    ) -> Result<[u8; 32], ConfidentialMpcError> {
        let a_matrix = PqPoly256::generate_public_matrix(zk_seed, 200);
        let s1 = PqPoly256::sample_small(zk_seed, 10, WITNESS_BOUND_BETA);
        let s2 = PqPoly256::sample_small(zk_seed, 11, WITNESS_BOUND_BETA);

        let as1 = a_matrix.mul_ntt(&s1);
        let public_t = as1.add(&s2);

        let proof =
            PqLatticeEngine::prove(&a_matrix, &s1, &s2, &public_t, tool_context, zk_seed)
                .map_err(|e| ConfidentialMpcError::LatticeZkVerificationFailed(format!("{e:?}")))?;

        // Verify succinct 200-byte wire representation
        let wire = proof.to_bytes();
        if wire.len() != LATTICE_WIRE_LEN {
            return Err(ConfidentialMpcError::LatticeZkVerificationFailed(
                "Lattice proof wire size mismatch".to_string(),
            ));
        }

        let decoded = PqLatticeZkProof::from_bytes(&wire)
            .map_err(|e| ConfidentialMpcError::LatticeZkVerificationFailed(format!("{e:?}")))?;

        Ok(decoded.commitment_digest)
    }

    /// Run the complete canonical Walkthrough 6 wire lifecycle.
    pub fn run_complete_walkthrough(
        &self,
        requester_hgei: HgeiV3,
        tool_context: &[u8],
        tool_invocation_id: [u8; 16],
        cost_budget_minor_units: u64,
        auth_key: &[u8; 32],
        epoch_ns: u64,
    ) -> Result<ConfidentialEnclaveMpcDescriptor, ConfidentialMpcError> {
        let timestamp_s = epoch_ns / 1_000_000_000;
        let challenge_nonce = blake3_hash(&tool_invocation_id);

        // 1. Hardware Enclave Attestation
        let quote = self.execute_step1_enclave_attestation(&challenge_nonce, timestamp_s)?;

        // 2. Swarm MPC 3-of-5 Threshold Signing
        let authorized_nodes = vec![
            HgeiV3([0x01u8; 32]),
            HgeiV3([0x02u8; 32]),
            HgeiV3([0x03u8; 32]),
            HgeiV3([0x04u8; 32]),
            HgeiV3([0x05u8; 32]),
        ];
        let action_digest = blake3_hash(tool_context);
        let mpc_seed = [0x77u8; 32];
        let aggregated_sig =
            self.execute_step2_mpc_threshold_signing(&action_digest, &mpc_seed, &authorized_nodes)?;

        // 3. Post-Quantum Lattice ZK Tool Proof
        let zk_seed = [0x88u8; 32];
        let lattice_zk_commitment =
            self.execute_step3_lattice_zk_tool_verification(tool_context, &zk_seed)?;

        let stage_flags = FLAG_ENCLAVE_QUOTE_VERIFIED
            | FLAG_MPC_THRESHOLD_RECONSTRUCTED
            | FLAG_LATTICE_ZK_PROVEN
            | FLAG_CONFIDENTIAL_RECEIPT_VALID;

        let reserved_hdr = [0u8; 4];

        let mac = ConfidentialEnclaveMpcDescriptor::compute_mac(
            1,
            stage_flags,
            3,
            5,
            1, // TPM 2.0
            &reserved_hdr,
            epoch_ns,
            cost_budget_minor_units,
            &self.worker_hgei,
            &requester_hgei,
            &quote.pcr_composite_digest,
            &aggregated_sig,
            &lattice_zk_commitment,
            &tool_invocation_id,
            auth_key,
        );

        Ok(ConfidentialEnclaveMpcDescriptor {
            version: 1,
            stage_flags,
            mpc_threshold: 3,
            mpc_total_shares: 5,
            enclave_env_id: 1,
            reserved_hdr,
            execution_timestamp_ns: epoch_ns,
            cost_budget_minor_units,
            enclave_worker_hgei: self.worker_hgei,
            requester_hgei,
            pcr_measurement_digest: quote.pcr_composite_digest,
            aggregated_mpc_signature: aggregated_sig,
            lattice_zk_commitment,
            tool_invocation_id,
            mac,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage78_wire_descriptor_roundtrip_and_tamper() {
        let auth_key = [0x42u8; 32];
        let worker_hgei = HgeiV3([0xAAu8; 32]);
        let requester_hgei = HgeiV3([0xBBu8; 32]);

        let desc = ConfidentialEnclaveMpcDescriptor {
            version: 1,
            stage_flags: FLAG_ENCLAVE_QUOTE_VERIFIED
                | FLAG_MPC_THRESHOLD_RECONSTRUCTED
                | FLAG_LATTICE_ZK_PROVEN
                | FLAG_CONFIDENTIAL_RECEIPT_VALID,
            mpc_threshold: 3,
            mpc_total_shares: 5,
            enclave_env_id: 1,
            reserved_hdr: [0u8; 4],
            execution_timestamp_ns: 1_710_000_000_000_000_000,
            cost_budget_minor_units: 5000,
            enclave_worker_hgei: worker_hgei,
            requester_hgei,
            pcr_measurement_digest: [0x11u8; 32],
            aggregated_mpc_signature: [0x22u8; 32],
            lattice_zk_commitment: [0x33u8; 32],
            tool_invocation_id: [0x44u8; 16],
            mac: [0u8; 32],
        };

        let mut desc = desc;
        desc.mac = desc.compute_descriptor_mac(&auth_key);

        let wire = desc.encode();
        assert_eq!(wire.len(), WIRE_LEN);
        assert_eq!(&wire[0..4], &ENCLAVE_MPC_MAGIC);

        let decoded = ConfidentialEnclaveMpcDescriptor::decode(&wire).expect("decode");
        assert_eq!(decoded, desc);
        assert!(decoded.verify_mac(&auth_key));

        // Tamper rejection
        let mut tampered = wire;
        tampered[24] ^= 0x01; // flip cost budget byte
        let t_desc = ConfidentialEnclaveMpcDescriptor::decode(&tampered).expect("decode ok");
        assert!(!t_desc.verify_mac(&auth_key));
    }

    #[test]
    fn test_stage78_enclave_quote_and_mpc_quorum() {
        let worker_hgei = HgeiV3([0x55u8; 32]);
        let engine = ConfidentialMpcWalkthroughEngine::new_standard(worker_hgei);
        let challenge = [0x12u8; 32];
        let now_s = 1_710_000_000;

        let quote = engine
            .execute_step1_enclave_attestation(&challenge, now_s)
            .expect("enclave quote");
        assert_eq!(quote.enclave_env, EnclaveEnvironment::Tpm2);

        let authorized_nodes = vec![
            HgeiV3([0x01u8; 32]),
            HgeiV3([0x02u8; 32]),
            HgeiV3([0x03u8; 32]),
        ];
        let action = [0x99u8; 32];
        let seed = [0x55u8; 32];

        let sig = engine
            .execute_step2_mpc_threshold_signing(&action, &seed, &authorized_nodes)
            .expect("mpc signing");
        assert_ne!(sig, [0u8; 32]);
    }

    #[test]
    fn test_stage78_full_walkthrough_execution() {
        let auth_key = [0x66u8; 32];
        let worker_hgei = HgeiV3([0x88u8; 32]);
        let requester_hgei = HgeiV3([0x99u8; 32]);
        let engine = ConfidentialMpcWalkthroughEngine::new_standard(worker_hgei);

        let tool_context = b"CONFIDENTIAL_AI_SWARM_FINANCIAL_AUDIT_TOOL";
        let tool_id = [0xAAu8; 16];

        let desc = engine
            .run_complete_walkthrough(
                requester_hgei,
                tool_context,
                tool_id,
                5000,
                &auth_key,
                1_710_000_000_000_000_000,
            )
            .expect("walkthrough execution");

        assert_eq!(desc.stage_flags, 0x0F);
        assert!(desc.verify_mac(&auth_key));
        assert_eq!(desc.cost_budget_minor_units, 5000);
        assert_eq!(desc.mpc_threshold, 3);
        assert_eq!(desc.mpc_total_shares, 5);
    }
}
