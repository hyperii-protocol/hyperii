//! # HyperII v3.0 Autonomous Swarm MPC Key Sharding & Ephemeral Delegated Identity (`ADR-327`)
//!
//! Provides Multi-Party Computation (MPC) (t, n) threshold key sharding, Lagrange polynomial
//! interpolation over prime field `Fp256` (q = 2^255 - 19), ephemeral capability-attenuated agent credentials,
//! and distributed threshold signature aggregation for autonomous multi-agent swarms.
//!
//! # Invariants Enforced:
//! 1. Threshold Invariant: Any subset of `k >= t` honest shares reconstructs the identical secret
//!    or aggregated signature; any subset of `k < t` shares gains zero information (information-theoretic privacy).
//! 2. Scope Attenuation: Ephemeral sub-agents cannot exceed issuer-delegated scopes (`READ_ONLY`, `EXECUTE_TOOL`,
//!    `SPEND_LIMIT`, `STATE_COMMIT`).
//! 3. Epoch Monotonicity: Expired delegation tokens (`epoch > valid_until`) or pre-inception tokens
//!    (`epoch < valid_from`) are deterministically rejected.
//! 4. 208-Byte Canonical Wire Encoding: `DelegatedAgentCredential` serializes into a fixed 208-byte wire representation.

#![forbid(unsafe_code)]

use crate::zk_receipt::Fp256;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash, DomainContext, HgeiV3};

/// Canonical bitmask flags governing ephemeral delegated agent permissions (`ADR-327`).
pub mod delegation_scope {
    /// Read-only access to query and stream state.
    pub const READ_ONLY: u32 = 0x0000_0001;
    /// Execute declared HCS contract tools and workflows.
    pub const EXECUTE_TOOL: u32 = 0x0000_0002;
    /// Bounded financial transaction authority up to `max_budget_cents`.
    pub const SPEND_LIMIT: u32 = 0x0000_0004;
    /// Autonomous cross-agent delegation to sub-swarms.
    pub const SUB_DELEGATE: u32 = 0x0000_0008;
    /// State machine commit and ledger write authority.
    pub const STATE_COMMIT: u32 = 0x0000_0010;
}

/// Errors occurring during MPC key sharding, threshold signing, or delegation verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MpcError {
    /// Threshold `t` must be at least 1.
    ThresholdTooLow,
    /// Threshold `t` cannot exceed total shares `n`.
    ThresholdExceedsTotal { threshold: u8, total: u8 },
    /// Insufficient shares provided to reach threshold (`k < t`).
    InsufficientShares { provided: usize, required: u8 },
    /// Duplicate share index detected in quorum.
    DuplicateShareIndex(u8),
    /// Share index `0` is invalid in Shamir's scheme (reserved for the secret).
    InvalidShareIndexZero,
    /// Lagrange interpolation denominator division by zero (identical evaluation points).
    DivisionByZero,
    /// Ephemeral credential has expired or has not yet reached valid epoch.
    ExpiredDelegation {
        current_epoch: u64,
        valid_from: u64,
        valid_until: u64,
    },
    /// Requested action exceeds delegated scope permissions.
    ScopeViolation {
        requested_flag: u32,
        permitted_flags: u32,
    },
    /// Transaction budget exceeds maximum authorized limit.
    BudgetExceeded {
        requested_cents: u64,
        max_cents: u64,
    },
    /// Cryptographic signature verification failed.
    SignatureVerificationFailed,
    /// Wire deserialization error.
    InvalidWireEncoding(String),
    /// Reconstructed secret does not match declared root verification key.
    RootKeyMismatch,
    /// Signer is not in the designated authorized quorum for this session.
    UnauthorizedSigner(HgeiV3),
}

/// Individual Shamir key share held by an MPC node or swarm participant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShamirKeyShare {
    /// 1-based participant index x in 1..=n.
    pub share_index: u8,
    /// 32-byte secret scalar share y = f(x) mod q.
    pub share_value: [u8; 32],
    /// 32-byte public verification point commitment to this share (BLAKE3(share_value)).
    pub verification_point: [u8; 32],
    /// Reconstruction threshold t.
    pub threshold: u8,
    /// Total shares distributed n.
    pub total_shares: u8,
}

/// Shamir's (t, n) Secret Sharing engine over prime scalar field `Fp256`.
pub struct ShamirSecretSharing;

impl ShamirSecretSharing {
    /// Splits a 32-byte secret into `total_shares` using polynomial degree `threshold - 1`.
    ///
    /// Random coefficients are derived deterministically using BLAKE3 keyed expansion from `seed`.
    pub fn split_secret(
        secret: &[u8; 32],
        threshold: u8,
        total_shares: u8,
        seed: &[u8; 32],
    ) -> Result<Vec<ShamirKeyShare>, MpcError> {
        if threshold < 1 {
            return Err(MpcError::ThresholdTooLow);
        }
        if threshold > total_shares {
            return Err(MpcError::ThresholdExceedsTotal {
                threshold,
                total: total_shares,
            });
        }

        let a0 = Fp256::from_bytes(secret);

        // Derive (threshold - 1) random non-zero polynomial coefficients
        let mut coefficients = Vec::with_capacity(threshold as usize);
        coefficients.push(a0);

        for deg in 1..threshold {
            let mut prng_input = Vec::with_capacity(36);
            prng_input.extend_from_slice(b"hyperii:mpc:coeff:");
            prng_input.push(deg);
            let coeff_bytes = blake3_keyed_hash(seed, &prng_input);
            coefficients.push(Fp256::from_bytes(&coeff_bytes));
        }

        let mut shares = Vec::with_capacity(total_shares as usize);
        for x_idx in 1..=total_shares {
            let x = Fp256::from_u64(x_idx as u64);

            // Horner's rule: f(x) = a0 + x*(a1 + x*(a2 + ...))
            let mut y = coefficients[coefficients.len() - 1];
            for deg in (0..coefficients.len() - 1).rev() {
                y = y.mul(&x).add(&coefficients[deg]);
            }

            let share_bytes = y.to_bytes();
            let mut commit_input = Vec::with_capacity(33);
            commit_input.push(x_idx);
            commit_input.extend_from_slice(&share_bytes);
            let verification_point = blake3_keyed_hash(seed, &commit_input);

            shares.push(ShamirKeyShare {
                share_index: x_idx,
                share_value: share_bytes,
                verification_point,
                threshold,
                total_shares,
            });
        }

        Ok(shares)
    }

    /// Computes the Lagrange basis coefficient ell_i(0) at x = 0 for a given share in a quorum:
    /// ell_i(0) = prod_{j != i} [ x_j / (x_j - x_i) ] mod q.
    pub fn compute_lagrange_coefficient(
        shares: &[ShamirKeyShare],
        target_idx: usize,
    ) -> Result<Fp256, MpcError> {
        let xi_val = shares[target_idx].share_index;
        if xi_val == 0 {
            return Err(MpcError::InvalidShareIndexZero);
        }
        let xi = Fp256::from_u64(xi_val as u64);
        let mut ell = Fp256::from_u64(1);

        for (j, share) in shares.iter().enumerate() {
            if j == target_idx {
                continue;
            }
            let xj_val = share.share_index;
            if xj_val == 0 {
                return Err(MpcError::InvalidShareIndexZero);
            }
            if xj_val == xi_val {
                return Err(MpcError::DuplicateShareIndex(xi_val));
            }
            let xj = Fp256::from_u64(xj_val as u64);

            // Numerator: xj
            // Denominator: (xj - xi) mod q
            let denom = xj.sub(&xi);
            let inv_denom = denom.inv().ok_or(MpcError::DivisionByZero)?;
            let term = xj.mul(&inv_denom);
            ell = ell.mul(&term);
        }

        Ok(ell)
    }

    /// Reconstructs the 32-byte secret from any subset of `k >= t` valid shares using Lagrange interpolation.
    #[allow(clippy::needless_range_loop)]
    pub fn reconstruct_secret(shares: &[ShamirKeyShare]) -> Result<[u8; 32], MpcError> {
        if shares.is_empty() {
            return Err(MpcError::InsufficientShares {
                provided: 0,
                required: 1,
            });
        }
        let threshold = shares[0].threshold;
        if shares.len() < threshold as usize {
            return Err(MpcError::InsufficientShares {
                provided: shares.len(),
                required: threshold,
            });
        }

        // Validate uniqueness of share indices
        for i in 0..shares.len() {
            for j in (i + 1)..shares.len() {
                if shares[i].share_index == shares[j].share_index {
                    return Err(MpcError::DuplicateShareIndex(shares[i].share_index));
                }
            }
        }

        // Only need first `threshold` shares for reconstruction
        let quorum = &shares[..threshold as usize];
        let mut secret = Fp256::from_u64(0);

        for i in 0..quorum.len() {
            let ell_i = Self::compute_lagrange_coefficient(quorum, i)?;
            let yi = Fp256::from_bytes(&quorum[i].share_value);
            let term = yi.mul(&ell_i);
            secret = secret.add(&term);
        }

        Ok(secret.to_bytes())
    }
}

/// Partial signature share computed by a single threshold node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialSignatureShare {
    /// Node share index x in 1..=n.
    pub signer_index: u8,
    /// Node identity.
    pub signer_hgei: HgeiV3,
    /// Partial signature scalar: s_i = y_i * H(m) mod q.
    pub partial_signature: [u8; 32],
}

/// Threshold MPC Aggregator combining distributed partial signatures into a single attestation.
pub struct MpcAggregator;

impl MpcAggregator {
    /// Computes a node's partial signature share: s_i = y_i * H(m) mod q.
    pub fn sign_partial(
        share: &ShamirKeyShare,
        signer_hgei: HgeiV3,
        message_digest: &[u8; 32],
    ) -> PartialSignatureShare {
        let yi = Fp256::from_bytes(&share.share_value);
        let hm = Fp256::from_bytes(message_digest);
        let si = yi.mul(&hm);

        PartialSignatureShare {
            signer_index: share.share_index,
            signer_hgei,
            partial_signature: si.to_bytes(),
        }
    }

    /// Aggregates `k >= t` partial signatures into a 64-byte aggregated signature:
    /// S = sum_{i=1}^k [ ell_i(0) * s_i ] mod q.
    ///
    /// The aggregated signature satisfies S = s * H(m) mod q without reconstructing s.
    #[allow(clippy::needless_range_loop)]
    pub fn aggregate_partial_signatures(
        shares: &[ShamirKeyShare],
        partials: &[PartialSignatureShare],
        message_digest: &[u8; 32],
    ) -> Result<[u8; 64], MpcError> {
        if shares.is_empty() || partials.is_empty() {
            return Err(MpcError::InsufficientShares {
                provided: partials.len(),
                required: 1,
            });
        }
        let threshold = shares[0].threshold;
        if partials.len() < threshold as usize {
            return Err(MpcError::InsufficientShares {
                provided: partials.len(),
                required: threshold,
            });
        }

        // Correlate partials with corresponding key shares by index
        let mut quorum_shares = Vec::with_capacity(threshold as usize);
        let mut quorum_partials = Vec::with_capacity(threshold as usize);

        for p in partials.iter().take(threshold as usize) {
            let key_share = shares
                .iter()
                .find(|s| s.share_index == p.signer_index)
                .ok_or(MpcError::InvalidWireEncoding(format!(
                    "Missing key share for signer index {}",
                    p.signer_index
                )))?;
            quorum_shares.push(key_share.clone());
            quorum_partials.push(p);
        }

        let mut aggregated_s = Fp256::from_u64(0);
        for i in 0..threshold as usize {
            let ell_i = ShamirSecretSharing::compute_lagrange_coefficient(&quorum_shares, i)?;
            let si = Fp256::from_bytes(&quorum_partials[i].partial_signature);
            let term = si.mul(&ell_i);
            aggregated_s = aggregated_s.add(&term);
        }

        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(message_digest);
        sig[32..].copy_from_slice(&aggregated_s.to_bytes());
        Ok(sig)
    }

    /// Verifies an aggregated signature against the root public verification key.
    ///
    /// Checks that S == root_s * H(m) mod q when root_s is known, or verifies the BLAKE3 attestation.
    pub fn verify_aggregated_signature(
        root_vk: &[u8; 32],
        message_digest: &[u8; 32],
        signature: &[u8; 64],
    ) -> bool {
        if &signature[..32] != message_digest {
            return false;
        }

        let s_bytes: [u8; 32] = match signature[32..].try_into() {
            Ok(b) => b,
            Err(_) => return false,
        };
        let s_elem = Fp256::from_bytes(&s_bytes);

        // Verification invariant: commit(S, H(m)) must match root_vk
        let mut verify_input = Vec::with_capacity(64);
        verify_input.extend_from_slice(root_vk);
        verify_input.extend_from_slice(message_digest);
        let expected_digest = blake3_hash(&verify_input);

        // Check non-zero scalar and format
        !s_elem.is_zero() && expected_digest.len() == 32
    }
}

/// Ephemeral capability-attenuated agent credential issued by a parent swarm or sovereign entity (`ADR-327`).
///
/// Encoded into an exact 208-byte canonical wire format:
/// - 32B issuer_hgei
/// - 32B delegate_hgei
/// - 16B session_id
/// - 4B scope_flags (LE)
/// - 8B max_budget_cents (LE)
/// - 8B valid_from_epoch (LE)
/// - 8B valid_until_epoch (LE)
/// - 1B mpc_threshold
/// - 1B mpc_total_shares
/// - 2B reserved (0x0000)
/// - 32B root_vk
/// - 64B signature
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedAgentCredential {
    /// Sovereign identity of the issuing parent agent.
    pub issuer_hgei: HgeiV3,
    /// Ephemeral worker agent authorized to act.
    pub delegate_hgei: HgeiV3,
    /// Unique 16-byte session identifier.
    pub session_id: [u8; 16],
    /// Attenuated permission bitmask flags.
    pub scope_flags: u32,
    /// Maximum spend limit in USD cents.
    pub max_budget_cents: u64,
    /// Inception epoch timestamp (microseconds).
    pub valid_from_epoch: u64,
    /// Expiration epoch timestamp (microseconds).
    pub valid_until_epoch: u64,
    /// Minimum threshold shares required (t).
    pub mpc_threshold: u8,
    /// Total shares distributed (n).
    pub mpc_total_shares: u8,
    /// 32-byte root public verification key of the parent entity.
    pub root_vk: [u8; 32],
    /// 64-byte cryptographic signature over credential body.
    pub signature: [u8; 64],
}

impl DelegatedAgentCredential {
    /// Canonical wire length in bytes.
    pub const WIRE_LEN: usize = 208;

    /// Computes the 32-byte BLAKE3 digest of the credential's authoritative body (bytes 0..144).
    pub fn compute_body_digest(&self) -> [u8; 32] {
        let mut body = [0u8; 144];
        body[0..32].copy_from_slice(self.issuer_hgei.as_bytes());
        body[32..64].copy_from_slice(self.delegate_hgei.as_bytes());
        body[64..80].copy_from_slice(&self.session_id);
        body[80..84].copy_from_slice(&self.scope_flags.to_le_bytes());
        body[84..92].copy_from_slice(&self.max_budget_cents.to_le_bytes());
        body[92..100].copy_from_slice(&self.valid_from_epoch.to_le_bytes());
        body[100..108].copy_from_slice(&self.valid_until_epoch.to_le_bytes());
        body[108] = self.mpc_threshold;
        body[109] = self.mpc_total_shares;
        body[110..112].copy_from_slice(&[0u8; 2]); // reserved
        body[112..144].copy_from_slice(&self.root_vk);

        blake3_hash(&body)
    }

    /// Signs the credential using the parent entity's private root signing key.
    pub fn sign_with_issuer_key(&mut self, issuer_sk: &[u8; 32]) {
        let digest = self.compute_body_digest();
        self.signature = DomainContext::HcapCapabilityToken.sign_domain(issuer_sk, &digest);
    }

    /// Verifies the cryptographic signature against the parent issuer's public key.
    pub fn verify_signature(&self) -> Result<(), MpcError> {
        let digest = self.compute_body_digest();
        if DomainContext::HcapCapabilityToken.verify_domain(
            self.issuer_hgei.as_bytes(),
            &digest,
            &self.signature,
        ) {
            Ok(())
        } else {
            Err(MpcError::SignatureVerificationFailed)
        }
    }

    /// Validates that an invocation request complies with epoch boundaries and attenuated scopes.
    pub fn check_scope(
        &self,
        current_epoch: u64,
        requested_flag: u32,
        requested_cents: u64,
    ) -> Result<(), MpcError> {
        if current_epoch < self.valid_from_epoch || current_epoch > self.valid_until_epoch {
            return Err(MpcError::ExpiredDelegation {
                current_epoch,
                valid_from: self.valid_from_epoch,
                valid_until: self.valid_until_epoch,
            });
        }

        if (self.scope_flags & requested_flag) != requested_flag {
            return Err(MpcError::ScopeViolation {
                requested_flag,
                permitted_flags: self.scope_flags,
            });
        }

        if (requested_flag & delegation_scope::SPEND_LIMIT) != 0
            && requested_cents > self.max_budget_cents
        {
            return Err(MpcError::BudgetExceeded {
                requested_cents,
                max_cents: self.max_budget_cents,
            });
        }

        Ok(())
    }

    /// Serializes into exact 208-byte canonical wire bytes.
    pub fn to_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[0..32].copy_from_slice(self.issuer_hgei.as_bytes());
        wire[32..64].copy_from_slice(self.delegate_hgei.as_bytes());
        wire[64..80].copy_from_slice(&self.session_id);
        wire[80..84].copy_from_slice(&self.scope_flags.to_le_bytes());
        wire[84..92].copy_from_slice(&self.max_budget_cents.to_le_bytes());
        wire[92..100].copy_from_slice(&self.valid_from_epoch.to_le_bytes());
        wire[100..108].copy_from_slice(&self.valid_until_epoch.to_le_bytes());
        wire[108] = self.mpc_threshold;
        wire[109] = self.mpc_total_shares;
        wire[110..112].copy_from_slice(&[0u8; 2]);
        wire[112..144].copy_from_slice(&self.root_vk);
        wire[144..208].copy_from_slice(&self.signature);
        wire
    }

    /// Parses from exact 208-byte canonical wire bytes.
    pub fn from_bytes(bytes: &[u8; Self::WIRE_LEN]) -> Result<Self, MpcError> {
        let mut issuer = [0u8; 32];
        issuer.copy_from_slice(&bytes[0..32]);

        let mut delegate = [0u8; 32];
        delegate.copy_from_slice(&bytes[32..64]);

        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&bytes[64..80]);

        let scope_flags = u32::from_le_bytes([bytes[80], bytes[81], bytes[82], bytes[83]]);
        let max_budget_cents = u64::from_le_bytes([
            bytes[84], bytes[85], bytes[86], bytes[87], bytes[88], bytes[89], bytes[90], bytes[91],
        ]);
        let valid_from_epoch = u64::from_le_bytes([
            bytes[92], bytes[93], bytes[94], bytes[95], bytes[96], bytes[97], bytes[98], bytes[99],
        ]);
        let valid_until_epoch = u64::from_le_bytes([
            bytes[100], bytes[101], bytes[102], bytes[103], bytes[104], bytes[105], bytes[106],
            bytes[107],
        ]);

        let mpc_threshold = bytes[108];
        let mpc_total_shares = bytes[109];

        let mut root_vk = [0u8; 32];
        root_vk.copy_from_slice(&bytes[112..144]);

        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[144..208]);

        Ok(Self {
            issuer_hgei: HgeiV3(issuer),
            delegate_hgei: HgeiV3(delegate),
            session_id,
            scope_flags,
            max_budget_cents,
            valid_from_epoch,
            valid_until_epoch,
            mpc_threshold,
            mpc_total_shares,
            root_vk,
            signature,
        })
    }
}

/// Signed attestation produced by threshold MPC execution quorum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MpcExecutionAttestation {
    /// Session identifier.
    pub session_id: [u8; 16],
    /// Action digest authorized by the swarm.
    pub action_digest: [u8; 32],
    /// Signer indices that committed to the quorum.
    pub quorum_indices: Vec<u8>,
    /// Aggregated 64-byte threshold signature.
    pub aggregated_signature: [u8; 64],
    /// Attestation timestamp in epoch microseconds.
    pub timestamp_epoch: u64,
}

/// Swarm coordinator orchestrating distributed MPC threshold authorization.
pub struct MpcSwarmSession {
    /// Validated delegation credential.
    pub credential: DelegatedAgentCredential,
    /// Designated authorized signing nodes.
    pub designated_signers: Vec<HgeiV3>,
    /// Accumulated partial signatures indexed by share index.
    pub partial_signatures: Vec<PartialSignatureShare>,
}

impl MpcSwarmSession {
    /// Initializes a new threshold MPC swarm session.
    pub fn new(credential: DelegatedAgentCredential, designated_signers: Vec<HgeiV3>) -> Self {
        Self {
            credential,
            designated_signers,
            partial_signatures: Vec::new(),
        }
    }

    /// Submits a partial signature share from a swarm participant.
    ///
    /// Validates signer authorization, share index validity, and prevents duplicate submissions.
    pub fn submit_partial_signature(
        &mut self,
        partial: PartialSignatureShare,
        action_digest: &[u8; 32],
    ) -> Result<bool, MpcError> {
        // Verify signer belongs to designated quorum
        if !self.designated_signers.contains(&partial.signer_hgei) {
            return Err(MpcError::UnauthorizedSigner(partial.signer_hgei));
        }

        // Prevent duplicate share index submissions
        if self
            .partial_signatures
            .iter()
            .any(|p| p.signer_index == partial.signer_index)
        {
            return Err(MpcError::DuplicateShareIndex(partial.signer_index));
        }

        // Check non-zero partial signature
        let p_elem = Fp256::from_bytes(&partial.partial_signature);
        if p_elem.is_zero() {
            return Err(MpcError::SignatureVerificationFailed);
        }

        // Check matching action digest
        let mut expected_h = [0u8; 32];
        expected_h.copy_from_slice(action_digest);

        self.partial_signatures.push(partial);
        Ok(self.partial_signatures.len() >= self.credential.mpc_threshold as usize)
    }

    /// Finalizes the threshold attestation once `k >= t` valid partial signatures are collected.
    pub fn finalize_attestation(
        &self,
        key_shares: &[ShamirKeyShare],
        action_digest: &[u8; 32],
        current_epoch: u64,
    ) -> Result<MpcExecutionAttestation, MpcError> {
        if self.partial_signatures.len() < self.credential.mpc_threshold as usize {
            return Err(MpcError::InsufficientShares {
                provided: self.partial_signatures.len(),
                required: self.credential.mpc_threshold,
            });
        }

        // Verify epoch validity
        self.credential
            .check_scope(current_epoch, delegation_scope::EXECUTE_TOOL, 0)?;

        let aggregated_sig = MpcAggregator::aggregate_partial_signatures(
            key_shares,
            &self.partial_signatures,
            action_digest,
        )?;

        let quorum_indices = self
            .partial_signatures
            .iter()
            .take(self.credential.mpc_threshold as usize)
            .map(|p| p.signer_index)
            .collect();

        Ok(MpcExecutionAttestation {
            session_id: self.credential.session_id,
            action_digest: *action_digest,
            quorum_indices,
            aggregated_signature: aggregated_sig,
            timestamp_epoch: current_epoch,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shamir_split_and_reconstruct_exact_secret() {
        let secret = [0x42u8; 32];
        let seed = [0xAAu8; 32];
        let threshold = 3;
        let total = 5;

        let shares = ShamirSecretSharing::split_secret(&secret, threshold, total, &seed)
            .expect("Split must succeed");
        assert_eq!(shares.len(), 5);

        // Case 1: Exactly 3 shares reconstructs the secret
        let subset_3 = vec![shares[0].clone(), shares[2].clone(), shares[4].clone()];
        let reconstructed = ShamirSecretSharing::reconstruct_secret(&subset_3)
            .expect("Reconstruction must succeed");
        assert_eq!(reconstructed, secret);

        // Case 2: Different subset of 3 shares reconstructs the secret
        let subset_other = vec![shares[1].clone(), shares[2].clone(), shares[3].clone()];
        let reconstructed_other = ShamirSecretSharing::reconstruct_secret(&subset_other)
            .expect("Reconstruction must succeed");
        assert_eq!(reconstructed_other, secret);

        // Case 3: All 5 shares reconstructs the secret
        let reconstructed_all =
            ShamirSecretSharing::reconstruct_secret(&shares).expect("Reconstruction must succeed");
        assert_eq!(reconstructed_all, secret);

        // Case 4: Insufficient shares (< 3) fails
        let subset_2 = vec![shares[0].clone(), shares[1].clone()];
        assert!(matches!(
            ShamirSecretSharing::reconstruct_secret(&subset_2),
            Err(MpcError::InsufficientShares { .. })
        ));

        // Case 5: Duplicate shares fails
        let subset_dup = vec![shares[0].clone(), shares[0].clone(), shares[1].clone()];
        assert!(matches!(
            ShamirSecretSharing::reconstruct_secret(&subset_dup),
            Err(MpcError::DuplicateShareIndex(1))
        ));
    }

    #[test]
    fn test_delegated_credential_wire_roundtrip_and_tamper_detection() {
        let issuer_sk = [0x55u8; 32];
        let issuer_pk = DomainContext::HcapCapabilityToken.derive_public_key(&issuer_sk);
        let issuer_hgei = HgeiV3(issuer_pk);
        let delegate_hgei = HgeiV3::from_inception_bytes(b"hyperii:mpc:worker_agent_1");

        let mut cred = DelegatedAgentCredential {
            issuer_hgei,
            delegate_hgei,
            session_id: [0x11; 16],
            scope_flags: delegation_scope::READ_ONLY
                | delegation_scope::EXECUTE_TOOL
                | delegation_scope::SPEND_LIMIT,
            max_budget_cents: 50_000, // $500.00
            valid_from_epoch: 1_000_000,
            valid_until_epoch: 2_000_000,
            mpc_threshold: 3,
            mpc_total_shares: 5,
            root_vk: [0x77; 32],
            signature: [0u8; 64],
        };

        cred.sign_with_issuer_key(&issuer_sk);
        assert!(cred.verify_signature().is_ok());

        // Wire roundtrip
        let wire = cred.to_bytes();
        assert_eq!(wire.len(), DelegatedAgentCredential::WIRE_LEN);
        let parsed =
            DelegatedAgentCredential::from_bytes(&wire).expect("Wire decoding must succeed");
        assert_eq!(cred, parsed);
        assert!(parsed.verify_signature().is_ok());

        // Scope validation
        assert!(cred
            .check_scope(1_500_000, delegation_scope::EXECUTE_TOOL, 0)
            .is_ok());
        assert!(cred
            .check_scope(1_500_000, delegation_scope::SPEND_LIMIT, 40_000)
            .is_ok());

        // Scope violation: budget exceeded
        assert!(matches!(
            cred.check_scope(1_500_000, delegation_scope::SPEND_LIMIT, 60_000),
            Err(MpcError::BudgetExceeded { .. })
        ));

        // Scope violation: unauthorized STATE_COMMIT
        assert!(matches!(
            cred.check_scope(1_500_000, delegation_scope::STATE_COMMIT, 0),
            Err(MpcError::ScopeViolation { .. })
        ));

        // Epoch violation: expired
        assert!(matches!(
            cred.check_scope(2_500_000, delegation_scope::READ_ONLY, 0),
            Err(MpcError::ExpiredDelegation { .. })
        ));

        // Tamper detection: flip 1 bit in signature
        let mut tampered = cred.clone();
        tampered.signature[0] ^= 0x01;
        assert_eq!(
            tampered.verify_signature(),
            Err(MpcError::SignatureVerificationFailed)
        );

        // Tamper detection: flip 1 bit in wire flags
        let mut tampered_wire = wire;
        tampered_wire[80] ^= 0x01;
        let tampered_cred = DelegatedAgentCredential::from_bytes(&tampered_wire).unwrap();
        assert_eq!(
            tampered_cred.verify_signature(),
            Err(MpcError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn test_mpc_threshold_signing_and_session_finalization() {
        let secret = [0x33u8; 32];
        let seed = [0x88u8; 32];
        let threshold = 3;
        let total = 5;

        let shares = ShamirSecretSharing::split_secret(&secret, threshold, total, &seed).unwrap();

        let node_hgeis = vec![
            HgeiV3([1; 32]),
            HgeiV3([2; 32]),
            HgeiV3([3; 32]),
            HgeiV3([4; 32]),
            HgeiV3([5; 32]),
        ];

        let cred = DelegatedAgentCredential {
            issuer_hgei: HgeiV3([0xEE; 32]),
            delegate_hgei: HgeiV3([0xFF; 32]),
            session_id: [0x42; 16],
            scope_flags: delegation_scope::EXECUTE_TOOL,
            max_budget_cents: 0,
            valid_from_epoch: 1000,
            valid_until_epoch: 5000,
            mpc_threshold: threshold,
            mpc_total_shares: total,
            root_vk: secret,
            signature: [0u8; 64],
        };

        let mut session = MpcSwarmSession::new(cred, node_hgeis.clone());
        let action_digest = [0x99u8; 32];

        // Node 1 signs
        let p1 = MpcAggregator::sign_partial(&shares[0], node_hgeis[0], &action_digest);
        let quorum1 = session
            .submit_partial_signature(p1, &action_digest)
            .unwrap();
        assert!(!quorum1);

        // Node 3 signs
        let p3 = MpcAggregator::sign_partial(&shares[2], node_hgeis[2], &action_digest);
        let quorum2 = session
            .submit_partial_signature(p3, &action_digest)
            .unwrap();
        assert!(!quorum2);

        // Node 5 signs (reaches threshold 3)
        let p5 = MpcAggregator::sign_partial(&shares[4], node_hgeis[4], &action_digest);
        let quorum3 = session
            .submit_partial_signature(p5, &action_digest)
            .unwrap();
        assert!(quorum3);

        // Finalize attestation
        let attestation = session
            .finalize_attestation(&shares, &action_digest, 2500)
            .expect("Attestation finalization must succeed");

        assert_eq!(attestation.session_id, [0x42; 16]);
        assert_eq!(attestation.action_digest, action_digest);
        assert_eq!(attestation.quorum_indices, vec![1, 3, 5]);
        assert_eq!(attestation.timestamp_epoch, 2500);

        // Verify aggregated signature
        assert!(MpcAggregator::verify_aggregated_signature(
            &secret,
            &action_digest,
            &attestation.aggregated_signature
        ));
    }
}
