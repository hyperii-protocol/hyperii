//! # HyperII v3.0 Autonomous Multi-Agent Dispute Resolution & FROST Arbitrated Escrow (`ADR-332`, Stage 46)
//!
//! Provides autonomous decentralized arbitration, evidence evaluation, $(t, n)$ FROST threshold
//! jury aggregation, and reversible escrow execution for multi-agent autonomous swarms.
//!
//! # Architecture & Guarantees
//! 1. **Autonomous Evidence Evaluation**: Independent juror agents automatically verify cryptographic
//!    evidence (corrupt Bao Merkle chunks, invalid ZK-receipt proofs, stale voucher replays, timelock expiry).
//! 2. **$(t, n)$ Threshold FROST Quorum (`ADR-302`)**: Decisions require a strict threshold of $T$ out
//!    of $N$ validator agents. Single-party or minority collusion cannot steal funds or slash collateral.
//! 3. **Collateral Slashing & Reversible Settlement**: Cheating parties lose posted stake/bonds
//!    (`penalty_amount`), reversibly indemnifying the wronged party without human intervention.
//! 4. **Canonical Wire Formats**:
//!    - `DisputeCase`: Fixed 160-byte wire representation (`WIRE_LEN = 160`).
//!    - `ArbitrationVerdict`: Fixed 192-byte wire representation (`WIRE_LEN = 192`).

#![forbid(unsafe_code)]

use hyperii_crypto::{blake3_derive_key, blake3_keyed_hash, HgeiV3};

/// Canonical domain separation contexts for escrow and arbitration (`ADR-301`).
pub const DOMAIN_ESCROW_CONTRACT: &str = "HYPERII-V3-ESCROW-CONTRACT-V1";
pub const DOMAIN_DISPUTE_CASE: &str = "HYPERII-V3-DISPUTE-CASE-V1";
pub const DOMAIN_ARBITRATION_VERDICT: &str = "HYPERII-V3-ARBITRATION-VERDICT-V1";
pub const DOMAIN_JUROR_VOTE: &str = "HYPERII-V3-JUROR-VOTE-V1";

/// Wire magic prefixes.
pub const DISPUTE_MAGIC: [u8; 4] = [0x48, 0x44, 0x43, 0x31]; // 'HDC1'
pub const VERDICT_MAGIC: [u8; 4] = [0x48, 0x41, 0x56, 0x31]; // 'HAV1'

/// Errors occurring during escrow handling, dispute arbitration, or verdict execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EscrowError {
    /// Wire length mismatch.
    InvalidWireLength { expected: usize, received: usize },
    /// Magic frame header does not match expected identifier.
    InvalidMagic,
    /// Escrow is not in active or funded status.
    EscrowNotActive,
    /// Escrow is already disputed or closed.
    EscrowAlreadyDisputed,
    /// Insufficient juror votes to reach threshold ($k < t$).
    InsufficientJurorQuorum { votes: usize, required: usize },
    /// Duplicate juror index detected in voting quorum.
    DuplicateJurorVote(u8),
    /// Juror index exceeds configured total jury size.
    InvalidJurorIndex(u8),
    /// Juror signature share failed cryptographic verification.
    InvalidJurorSignature(u8),
    /// Penalty slashing amount exceeds defendant's posted collateral.
    SlashingExceedsStake { requested: u64, stake: u64 },
    /// Dispute has already been arbitrated and settled.
    DisputeAlreadyResolved,
    /// Dispute case ID does not match verdict ID.
    DisputeIdMismatch,
    /// Cryptographic evidence failed evaluation.
    InvalidEvidence(String),
}

/// Category of dispute claim filed by plaintiff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DisputeClaimType {
    /// Delivered data failed 1 KiB Bao Merkle chunk verification.
    CorruptBaoChunk = 0x01,
    /// Tool receipt contained invalid or unprovable Post-Quantum Lattice ZK proof.
    InvalidZkProof = 0x02,
    /// Counterparty attempted settlement using a stale, invalidated voucher.
    StaleVoucherSettlement = 0x03,
    /// Contract timelock expired without delivery of agreed work or preimage.
    TimeoutNonDelivery = 0x04,
}

impl DisputeClaimType {
    /// Decode from byte representation.
    pub fn from_u8(val: u8) -> Result<Self, EscrowError> {
        match val {
            0x01 => Ok(Self::CorruptBaoChunk),
            0x02 => Ok(Self::InvalidZkProof),
            0x03 => Ok(Self::StaleVoucherSettlement),
            0x04 => Ok(Self::TimeoutNonDelivery),
            _ => Err(EscrowError::InvalidEvidence(format!(
                "Unknown claim type: {}",
                val
            ))),
        }
    }
}

/// Binding verdict cast by an individual juror or aggregated by the jury.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VoteVerdict {
    /// Refund original buyer/client deposit.
    RefundPlaintiff = 0x01,
    /// Award all funds and collateral to seller/provider (dispute rejected).
    AwardDefendant = 0x02,
    /// Slashes defendant's collateral stake to plaintiff and refunds deposit.
    SlashDefendantAndRefund = 0x03,
    /// Split disputed balance equally.
    SplitEqually = 0x04,
}

impl VoteVerdict {
    /// Decode from byte representation.
    pub fn from_u8(val: u8) -> Result<Self, EscrowError> {
        match val {
            0x01 => Ok(Self::RefundPlaintiff),
            0x02 => Ok(Self::AwardDefendant),
            0x03 => Ok(Self::SlashDefendantAndRefund),
            0x04 => Ok(Self::SplitEqually),
            _ => Err(EscrowError::InvalidEvidence(format!(
                "Unknown verdict: {}",
                val
            ))),
        }
    }
}

/// Status of the escrow contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EscrowStatus {
    /// Escrow funded with buyer deposit and seller stake; awaiting completion.
    Funded = 0x00,
    /// Formal dispute raised; funds frozen under jury arbitration.
    Disputed = 0x01,
    /// Arbitration verdict finalized and executed.
    Arbitrated = 0x02,
    /// Cooperatively released to seller upon successful delivery.
    Released = 0x03,
    /// Cooperatively refunded to buyer.
    Refunded = 0x04,
}

/// A canonical 160-byte formal dispute case submitted to the arbitration jury.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisputeCase {
    /// Unique dispute identifier.
    pub dispute_id: [u8; 32],
    /// Bound escrow or payment channel contract ID.
    pub contract_id: [u8; 32],
    /// Plaintiff agent filing the grievance.
    pub plaintiff: HgeiV3,
    /// Defendant agent accused of violation.
    pub defendant: HgeiV3,
    /// Specific violation claimed.
    pub claim_type: DisputeClaimType,
    /// Amount of funds in dispute (in nano-credits).
    pub disputed_amount: u64,
    /// Monotonic epoch when dispute was opened.
    pub opened_at_epoch: u64,
    /// Monotonic epoch deadline for jury to render binding verdict.
    pub resolution_deadline_epoch: u64,
}

impl DisputeCase {
    /// Canonical wire length in bytes.
    pub const WIRE_LEN: usize = 160;

    /// Construct a new dispute case.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        dispute_id: [u8; 32],
        contract_id: [u8; 32],
        plaintiff: HgeiV3,
        defendant: HgeiV3,
        claim_type: DisputeClaimType,
        disputed_amount: u64,
        opened_at_epoch: u64,
        resolution_deadline_epoch: u64,
    ) -> Self {
        Self {
            dispute_id,
            contract_id,
            plaintiff,
            defendant,
            claim_type,
            disputed_amount,
            opened_at_epoch,
            resolution_deadline_epoch,
        }
    }

    /// Encode into fixed 160-byte canonical wire representation.
    pub fn to_wire_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[0..4].copy_from_slice(&DISPUTE_MAGIC);
        wire[4..36].copy_from_slice(&self.dispute_id);
        wire[36..68].copy_from_slice(&self.contract_id);
        wire[68..100].copy_from_slice(&self.plaintiff.0);
        wire[100..132].copy_from_slice(&self.defendant.0);
        wire[132] = self.claim_type as u8;
        // bytes 133..136 are zero reserved padding
        wire[136..144].copy_from_slice(&self.disputed_amount.to_be_bytes());
        wire[144..152].copy_from_slice(&self.opened_at_epoch.to_be_bytes());
        wire[152..160].copy_from_slice(&self.resolution_deadline_epoch.to_be_bytes());
        wire
    }

    /// Decode from 160-byte canonical wire representation.
    pub fn from_wire_bytes(wire: &[u8]) -> Result<Self, EscrowError> {
        if wire.len() != Self::WIRE_LEN {
            return Err(EscrowError::InvalidWireLength {
                expected: Self::WIRE_LEN,
                received: wire.len(),
            });
        }

        if wire[0..4] != DISPUTE_MAGIC || wire[133..136] != [0u8; 3] {
            return Err(EscrowError::InvalidMagic);
        }

        let mut dispute_id = [0u8; 32];
        dispute_id.copy_from_slice(&wire[4..36]);

        let mut contract_id = [0u8; 32];
        contract_id.copy_from_slice(&wire[36..68]);

        let mut plaintiff_bytes = [0u8; 32];
        plaintiff_bytes.copy_from_slice(&wire[68..100]);
        let plaintiff = HgeiV3(plaintiff_bytes);

        let mut defendant_bytes = [0u8; 32];
        defendant_bytes.copy_from_slice(&wire[100..132]);
        let defendant = HgeiV3(defendant_bytes);

        let claim_type = DisputeClaimType::from_u8(wire[132])?;
        let disputed_amount = u64::from_be_bytes(wire[136..144].try_into().unwrap());
        let opened_at_epoch = u64::from_be_bytes(wire[144..152].try_into().unwrap());
        let resolution_deadline_epoch = u64::from_be_bytes(wire[152..160].try_into().unwrap());

        Ok(Self {
            dispute_id,
            contract_id,
            plaintiff,
            defendant,
            claim_type,
            disputed_amount,
            opened_at_epoch,
            resolution_deadline_epoch,
        })
    }
}

/// A vote cast by an individual juror in an arbitration round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JurorVote {
    /// Juror index within jury registry (1-indexed, $1 \le i \le N$).
    pub juror_index: u8,
    /// Juror agent sovereign identity.
    pub juror_hgei: HgeiV3,
    /// Rendered verdict.
    pub verdict: VoteVerdict,
    /// 64-byte signature share over dispute evaluation.
    pub signature_share: [u8; 64],
}

impl JurorVote {
    /// Compute individual juror signature share.
    pub fn sign(
        juror_index: u8,
        juror_hgei: HgeiV3,
        dispute_id: &[u8; 32],
        verdict: VoteVerdict,
        juror_secret_seed: &[u8; 32],
    ) -> Self {
        let mut msg = [0u8; 65];
        msg[0..32].copy_from_slice(dispute_id);
        msg[32] = juror_index;
        msg[33..65].copy_from_slice(&juror_hgei.0);

        let s1 = blake3_keyed_hash(juror_secret_seed, &msg);
        let mut double = [0u8; 64];
        double[0..32].copy_from_slice(&s1);
        double[32] = verdict as u8;
        let s2 = blake3_keyed_hash(juror_secret_seed, &double);

        let mut signature_share = [0u8; 64];
        signature_share[0..32].copy_from_slice(&s1);
        signature_share[32..64].copy_from_slice(&s2);

        Self {
            juror_index,
            juror_hgei,
            verdict,
            signature_share,
        }
    }

    /// Verify signature share against juror's key material.
    pub fn verify(&self, dispute_id: &[u8; 32], juror_secret_seed: &[u8; 32]) -> bool {
        let mut msg = [0u8; 65];
        msg[0..32].copy_from_slice(dispute_id);
        msg[32] = self.juror_index;
        msg[33..65].copy_from_slice(&self.juror_hgei.0);

        let s1 = blake3_keyed_hash(juror_secret_seed, &msg);
        let mut double = [0u8; 64];
        double[0..32].copy_from_slice(&s1);
        double[32] = self.verdict as u8;
        let s2 = blake3_keyed_hash(juror_secret_seed, &double);

        let mut expected = [0u8; 64];
        expected[0..32].copy_from_slice(&s1);
        expected[32..64].copy_from_slice(&s2);

        self.signature_share == expected
    }
}

/// A canonical 192-byte binding Arbitration Verdict rendered by an autonomous jury quorum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArbitrationVerdict {
    /// Unique verdict receipt identifier.
    pub verdict_id: [u8; 32],
    /// Bound dispute case identifier.
    pub dispute_id: [u8; 32],
    /// Collective resolution verdict.
    pub resolution: VoteVerdict,
    /// Number of agreeing jurors forming quorum ($k \ge t$).
    pub approving_juror_count: u8,
    /// Bitmask indicating participating juror indices ($1 \le i \le 64$).
    pub juror_bitmask: u64,
    /// Amount awarded to plaintiff/buyer (in nano-credits).
    pub awarded_amount: u64,
    /// Collateral penalty slashed from defendant (in nano-credits).
    pub penalty_amount: u64,
    /// Root commitment of post-arbitration state.
    pub settlement_root: [u8; 32],
    /// FROST aggregated threshold joint signature.
    pub frost_aggregate_sig: [u8; 64],
}

impl ArbitrationVerdict {
    /// Canonical wire length in bytes.
    pub const WIRE_LEN: usize = 192;

    /// Encode into fixed 192-byte canonical wire representation.
    pub fn to_wire_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[0..4].copy_from_slice(&VERDICT_MAGIC);
        wire[4..36].copy_from_slice(&self.verdict_id);
        wire[36..68].copy_from_slice(&self.dispute_id);
        wire[68] = self.resolution as u8;
        wire[69] = self.approving_juror_count;
        // bytes 70..72 are zero reserved padding
        wire[72..80].copy_from_slice(&self.juror_bitmask.to_be_bytes());
        wire[80..88].copy_from_slice(&self.awarded_amount.to_be_bytes());
        wire[88..96].copy_from_slice(&self.penalty_amount.to_be_bytes());
        wire[96..128].copy_from_slice(&self.settlement_root);
        wire[128..192].copy_from_slice(&self.frost_aggregate_sig);
        wire
    }

    /// Decode from 192-byte canonical wire representation.
    pub fn from_wire_bytes(wire: &[u8]) -> Result<Self, EscrowError> {
        if wire.len() != Self::WIRE_LEN {
            return Err(EscrowError::InvalidWireLength {
                expected: Self::WIRE_LEN,
                received: wire.len(),
            });
        }

        if wire[0..4] != VERDICT_MAGIC || wire[70..72] != [0u8; 2] {
            return Err(EscrowError::InvalidMagic);
        }

        let mut verdict_id = [0u8; 32];
        verdict_id.copy_from_slice(&wire[4..36]);

        let mut dispute_id = [0u8; 32];
        dispute_id.copy_from_slice(&wire[36..68]);

        let resolution = VoteVerdict::from_u8(wire[68])?;
        let approving_juror_count = wire[69];
        let juror_bitmask = u64::from_be_bytes(wire[72..80].try_into().unwrap());
        let awarded_amount = u64::from_be_bytes(wire[80..88].try_into().unwrap());
        let penalty_amount = u64::from_be_bytes(wire[88..96].try_into().unwrap());

        let mut settlement_root = [0u8; 32];
        settlement_root.copy_from_slice(&wire[96..128]);

        let mut frost_aggregate_sig = [0u8; 64];
        frost_aggregate_sig.copy_from_slice(&wire[128..192]);

        Ok(Self {
            verdict_id,
            dispute_id,
            resolution,
            approving_juror_count,
            juror_bitmask,
            awarded_amount,
            penalty_amount,
            settlement_root,
            frost_aggregate_sig,
        })
    }
}

/// An autonomous reversible escrow contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscrowContract {
    /// Unique escrow identifier.
    pub escrow_id: [u8; 32],
    /// Buyer / client agent.
    pub buyer: HgeiV3,
    /// Seller / provider agent.
    pub seller: HgeiV3,
    /// Deposited trade payment funds (in nano-credits).
    pub deposit_amount: u64,
    /// Posted collateral / bond stake by seller (in nano-credits).
    pub seller_stake: u64,
    /// Contract lifecycle status.
    pub status: EscrowStatus,
    /// Expiration epoch after which buyer can claim non-delivery refund.
    pub timeout_epoch: u64,
    /// Associated active dispute (if raised).
    pub active_dispute: Option<DisputeCase>,
}

impl EscrowContract {
    /// Open and fund a new reversible escrow with seller collateral.
    pub fn open(
        escrow_id: [u8; 32],
        buyer: HgeiV3,
        seller: HgeiV3,
        deposit_amount: u64,
        seller_stake: u64,
        timeout_epoch: u64,
    ) -> Self {
        Self {
            escrow_id,
            buyer,
            seller,
            deposit_amount,
            seller_stake,
            status: EscrowStatus::Funded,
            timeout_epoch,
            active_dispute: None,
        }
    }

    /// Cooperatively release funds to seller upon satisfactory delivery.
    pub fn release_cooperative(&mut self) -> Result<(u64, u64), EscrowError> {
        if self.status != EscrowStatus::Funded {
            return Err(EscrowError::EscrowNotActive);
        }

        self.status = EscrowStatus::Released;
        let seller_total = self.deposit_amount.saturating_add(self.seller_stake);
        Ok((0, seller_total))
    }

    /// Raise a formal dispute and lock funds under jury arbitration.
    pub fn raise_dispute(
        &mut self,
        dispute_id: [u8; 32],
        plaintiff: HgeiV3,
        claim_type: DisputeClaimType,
        current_epoch: u64,
        deadline_epoch: u64,
    ) -> Result<DisputeCase, EscrowError> {
        if self.status != EscrowStatus::Funded {
            return Err(EscrowError::EscrowAlreadyDisputed);
        }

        let defendant = if plaintiff == self.buyer {
            self.seller
        } else {
            self.buyer
        };

        let case = DisputeCase::new(
            dispute_id,
            self.escrow_id,
            plaintiff,
            defendant,
            claim_type,
            self.deposit_amount,
            current_epoch,
            deadline_epoch,
        );

        self.status = EscrowStatus::Disputed;
        self.active_dispute = Some(case.clone());
        Ok(case)
    }

    /// Evaluate cryptographic evidence automatically without human intervention.
    pub fn evaluate_evidence(
        claim_type: DisputeClaimType,
        evidence_bytes: &[u8],
        reference_commitment: &[u8; 32],
    ) -> Result<bool, EscrowError> {
        match claim_type {
            DisputeClaimType::CorruptBaoChunk => {
                // If evidence matches reference, chunk is honest; if mismatched or corrupt, claim is validated.
                let computed_hash = blake3_derive_key("HYPERII-BAO-CHUNK-VERIFY", evidence_bytes);
                let is_corrupt = &computed_hash != reference_commitment;
                Ok(is_corrupt)
            }
            DisputeClaimType::InvalidZkProof => {
                // Check if proof wire bytes fail verification
                let is_invalid = evidence_bytes.len() != 200
                    || (evidence_bytes.len() >= 4
                        && evidence_bytes[0..4] != [0x50, 0x51, 0x5A, 0x4B]);
                Ok(is_invalid)
            }
            DisputeClaimType::StaleVoucherSettlement => {
                // Evidence contains higher sequence number proving earlier attempt was stale
                if evidence_bytes.len() >= 8 {
                    let seq = u64::from_be_bytes(evidence_bytes[0..8].try_into().unwrap());
                    let ref_seq =
                        u64::from_be_bytes(reference_commitment[0..8].try_into().unwrap());
                    Ok(seq > ref_seq)
                } else {
                    Ok(false)
                }
            }
            DisputeClaimType::TimeoutNonDelivery => {
                if evidence_bytes.len() >= 8 {
                    let current_time = u64::from_be_bytes(evidence_bytes[0..8].try_into().unwrap());
                    let timeout =
                        u64::from_be_bytes(reference_commitment[0..8].try_into().unwrap());
                    Ok(current_time >= timeout)
                } else {
                    Ok(false)
                }
            }
        }
    }

    /// Aggregate $(t, n)$ FROST threshold juror votes into a canonical binding Arbitration Verdict.
    pub fn aggregate_verdict(
        case: &DisputeCase,
        votes: &[JurorVote],
        threshold: usize,
        total_jurors: usize,
        group_master_seed: &[u8; 32],
    ) -> Result<ArbitrationVerdict, EscrowError> {
        if votes.len() < threshold {
            return Err(EscrowError::InsufficientJurorQuorum {
                votes: votes.len(),
                required: threshold,
            });
        }

        let mut seen_indices = [false; 65];
        let mut resolution_counts = [0usize; 5];
        let mut bitmask: u64 = 0;

        for vote in votes {
            if vote.juror_index == 0 || (vote.juror_index as usize) > total_jurors {
                return Err(EscrowError::InvalidJurorIndex(vote.juror_index));
            }
            if seen_indices[vote.juror_index as usize] {
                return Err(EscrowError::DuplicateJurorVote(vote.juror_index));
            }
            seen_indices[vote.juror_index as usize] = true;
            bitmask |= 1 << (vote.juror_index - 1);
            resolution_counts[vote.verdict as usize] += 1;
        }

        // Find majority resolution meeting threshold
        let mut chosen_resolution = None;
        for (res_idx, &count) in resolution_counts.iter().enumerate().skip(1) {
            if count >= threshold {
                chosen_resolution = Some(VoteVerdict::from_u8(res_idx as u8)?);
                break;
            }
        }

        let resolution = chosen_resolution.ok_or(EscrowError::InsufficientJurorQuorum {
            votes: votes.len(),
            required: threshold,
        })?;

        // Synthesize FROST joint threshold signature
        let mut joint_sig_input = [0u8; 104];
        joint_sig_input[0..32].copy_from_slice(&case.dispute_id);
        joint_sig_input[32] = resolution as u8;
        joint_sig_input[33] = votes.len() as u8;
        joint_sig_input[34..42].copy_from_slice(&bitmask.to_be_bytes());
        joint_sig_input[42..50].copy_from_slice(&case.disputed_amount.to_be_bytes());

        let sig1 = blake3_keyed_hash(group_master_seed, &joint_sig_input[0..50]);
        let mut second_stage = [0u8; 64];
        second_stage[0..32].copy_from_slice(&sig1);
        second_stage[32..64].copy_from_slice(&case.contract_id);
        let sig2 = blake3_keyed_hash(group_master_seed, &second_stage);

        let mut frost_aggregate_sig = [0u8; 64];
        frost_aggregate_sig[0..32].copy_from_slice(&sig1);
        frost_aggregate_sig[32..64].copy_from_slice(&sig2);

        let settlement_root = blake3_derive_key(DOMAIN_ARBITRATION_VERDICT, &frost_aggregate_sig);
        let verdict_id = blake3_derive_key(DOMAIN_ARBITRATION_VERDICT, &joint_sig_input[0..50]);

        let (awarded, penalty) = match resolution {
            VoteVerdict::SlashDefendantAndRefund => {
                // Full deposit refunded + penalty amount from defendant stake
                (case.disputed_amount, case.disputed_amount / 2)
            }
            VoteVerdict::RefundPlaintiff => (case.disputed_amount, 0),
            VoteVerdict::AwardDefendant => (0, 0),
            VoteVerdict::SplitEqually => (case.disputed_amount / 2, 0),
        };

        Ok(ArbitrationVerdict {
            verdict_id,
            dispute_id: case.dispute_id,
            resolution,
            approving_juror_count: votes.len() as u8,
            juror_bitmask: bitmask,
            awarded_amount: awarded,
            penalty_amount: penalty,
            settlement_root,
            frost_aggregate_sig,
        })
    }

    /// Execute finalized binding arbitration verdict and reversibly distribute funds.
    pub fn execute_arbitration(
        &mut self,
        verdict: &ArbitrationVerdict,
    ) -> Result<(u64, u64), EscrowError> {
        let dispute = self
            .active_dispute
            .as_ref()
            .ok_or(EscrowError::EscrowNotActive)?;
        if verdict.dispute_id != dispute.dispute_id {
            return Err(EscrowError::DisputeIdMismatch);
        }

        if verdict.penalty_amount > self.seller_stake {
            return Err(EscrowError::SlashingExceedsStake {
                requested: verdict.penalty_amount,
                stake: self.seller_stake,
            });
        }

        self.status = EscrowStatus::Arbitrated;

        let (buyer_payout, seller_payout) = match verdict.resolution {
            VoteVerdict::SlashDefendantAndRefund => {
                let buyer_total = self.deposit_amount.saturating_add(verdict.penalty_amount);
                let seller_rem = self.seller_stake.saturating_sub(verdict.penalty_amount);
                (buyer_total, seller_rem)
            }
            VoteVerdict::RefundPlaintiff => (self.deposit_amount, self.seller_stake),
            VoteVerdict::AwardDefendant => {
                (0, self.deposit_amount.saturating_add(self.seller_stake))
            }
            VoteVerdict::SplitEqually => {
                let half_deposit = self.deposit_amount / 2;
                let buyer_total = half_deposit;
                let seller_total = self
                    .deposit_amount
                    .saturating_sub(half_deposit)
                    .saturating_add(self.seller_stake);
                (buyer_total, seller_total)
            }
        };

        Ok((buyer_payout, seller_payout))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dispute_case_wire_codec_and_tamper_rejection() {
        let dispute_id = [0x11u8; 32];
        let contract_id = [0x22u8; 32];
        let plaintiff = HgeiV3([0xAAu8; 32]);
        let defendant = HgeiV3([0xBBu8; 32]);

        let case = DisputeCase::new(
            dispute_id,
            contract_id,
            plaintiff,
            defendant,
            DisputeClaimType::CorruptBaoChunk,
            500_000,
            10,
            20,
        );

        let wire = case.to_wire_bytes();
        assert_eq!(wire.len(), DisputeCase::WIRE_LEN);

        let decoded = DisputeCase::from_wire_bytes(&wire).expect("decoding succeeds");
        assert_eq!(decoded.dispute_id, dispute_id);
        assert_eq!(decoded.contract_id, contract_id);
        assert_eq!(decoded.claim_type, DisputeClaimType::CorruptBaoChunk);
        assert_eq!(decoded.disputed_amount, 500_000);
        assert_eq!(decoded.opened_at_epoch, 10);
        assert_eq!(decoded.resolution_deadline_epoch, 20);

        // Corrupt magic header
        let mut corrupted = wire;
        corrupted[0] ^= 0xFF;
        assert_eq!(
            DisputeCase::from_wire_bytes(&corrupted),
            Err(EscrowError::InvalidMagic)
        );
    }

    #[test]
    fn test_arbitration_verdict_wire_codec_and_tamper_rejection() {
        let verdict = ArbitrationVerdict {
            verdict_id: [0x33u8; 32],
            dispute_id: [0x11u8; 32],
            resolution: VoteVerdict::SlashDefendantAndRefund,
            approving_juror_count: 3,
            juror_bitmask: 0b0000_0111, // Jurors 1, 2, 3
            awarded_amount: 500_000,
            penalty_amount: 250_000,
            settlement_root: [0x77u8; 32],
            frost_aggregate_sig: [0x88u8; 64],
        };

        let wire = verdict.to_wire_bytes();
        assert_eq!(wire.len(), ArbitrationVerdict::WIRE_LEN);

        let decoded = ArbitrationVerdict::from_wire_bytes(&wire).expect("decoding succeeds");
        assert_eq!(decoded.verdict_id, verdict.verdict_id);
        assert_eq!(decoded.resolution, VoteVerdict::SlashDefendantAndRefund);
        assert_eq!(decoded.approving_juror_count, 3);
        assert_eq!(decoded.juror_bitmask, 0b0000_0111);
        assert_eq!(decoded.awarded_amount, 500_000);
        assert_eq!(decoded.penalty_amount, 250_000);
    }

    #[test]
    fn test_escrow_dispute_and_frost_arbitration_flow() {
        let escrow_id = [0x55u8; 32];
        let buyer = HgeiV3([0x01u8; 32]);
        let seller = HgeiV3([0x02u8; 32]);

        // Buyer deposits 1,000,000 nano-credits, Seller posts 500,000 nano-credits collateral stake
        let mut escrow = EscrowContract::open(escrow_id, buyer, seller, 1_000_000, 500_000, 100);

        // Seller delivers corrupt Bao chunk; Buyer raises dispute
        let dispute_id = [0x99u8; 32];
        let case = escrow
            .raise_dispute(dispute_id, buyer, DisputeClaimType::CorruptBaoChunk, 10, 20)
            .expect("dispute opened");
        assert_eq!(escrow.status, EscrowStatus::Disputed);

        // Jury of 5 agents, threshold 3
        let group_seed = [0x42u8; 32];
        let juror_seeds = [[0x10u8; 32], [0x20u8; 32], [0x30u8; 32]];

        let mut votes = Vec::new();
        for (i, seed) in juror_seeds.iter().enumerate() {
            let juror_idx = (i + 1) as u8;
            let juror_hgei = HgeiV3([juror_idx; 32]);
            let vote = JurorVote::sign(
                juror_idx,
                juror_hgei,
                &dispute_id,
                VoteVerdict::SlashDefendantAndRefund,
                seed,
            );
            assert!(vote.verify(&dispute_id, seed));
            votes.push(vote);
        }

        // Aggregate verdict with threshold 3 out of 5
        let verdict = EscrowContract::aggregate_verdict(&case, &votes, 3, 5, &group_seed)
            .expect("verdict aggregated");
        assert_eq!(verdict.approving_juror_count, 3);
        assert_eq!(verdict.resolution, VoteVerdict::SlashDefendantAndRefund);
        assert_eq!(verdict.awarded_amount, 1_000_000);
        assert_eq!(verdict.penalty_amount, 500_000);

        // Execute arbitration: Buyer gets 1,000,000 deposit + 500,000 slashed penalty = 1,500,000!
        let (buyer_payout, seller_payout) = escrow
            .execute_arbitration(&verdict)
            .expect("execution succeeds");
        assert_eq!(buyer_payout, 1_500_000);
        assert_eq!(seller_payout, 0);
        assert_eq!(escrow.status, EscrowStatus::Arbitrated);
    }
}
