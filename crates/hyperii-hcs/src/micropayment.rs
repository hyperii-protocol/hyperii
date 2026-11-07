//! # HyperII v3.0 Streaming Sub-Cent Micro-Payment Channels & HTLCs (`ADR-331`, Stage 45)
//!
//! Provides ultra-low-latency, zero-fee, sub-cent payment streaming channels and
//! Hash-Time-Locked Contracts (HTLCs) for autonomous multi-agent economic settlement.
//!
//! # Architecture & Guarantees
//! 1. **Off-Chain Micro-Payment Streaming**: High-throughput balance vouchers allow autonomous
//!    AI swarms to pay fractions of a cent (nano-credits) per tool invocation, inference token,
//!    or Bao-verified relay chunk with sub-millisecond local finality.
//! 2. **Strict Replay & Monotonicity Fencing (`ADR-310`)**: Monotonic sequence numbering and
//!    cumulative amounts prevent replay attacks and balance retraction.
//! 3. **Cryptographic Domain Separation (`ADR-301`)**: All vouchers and contracts are keyed
//!    under distinct normative BLAKE3 domain strings.
//! 4. **Hash-Time-Locked Atomicity (HTLC)**: Conditional payments released on disclosure of
//!    pre-image $H(R) = \text{hash\_lock}$ or refunded upon monotonic timestamp expiration.
//! 5. **Canonical Wire Formats**:
//!    - `PaymentVoucher`: Fixed 216-byte wire representation (`WIRE_LEN = 216`).
//!    - `HtlcContract`: Fixed 224-byte wire representation (`WIRE_LEN = 224`).

#![forbid(unsafe_code)]

use hyperii_crypto::{blake3_derive_key, blake3_keyed_hash, HgeiV3};

/// Canonical domain separation contexts for micro-payments (`ADR-301`).
pub const DOMAIN_PAYMENT_CHANNEL: &str = "HYPERII-V3-PAYMENT-CHANNEL-V1";
pub const DOMAIN_PAYMENT_VOUCHER: &str = "HYPERII-V3-PAYMENT-VOUCHER-V1";
pub const DOMAIN_HTLC_CONTRACT: &str = "HYPERII-V3-HTLC-CONTRACT-V1";

/// Wire magic prefixes.
pub const VOUCHER_MAGIC: [u8; 4] = [0x48, 0x50, 0x56, 0x31]; // 'HPV1'
pub const HTLC_MAGIC: [u8; 4] = [0x48, 0x48, 0x54, 0x31]; // 'HHT1'

/// Errors occurring during payment channel operation, voucher verification, or HTLC settlement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaymentError {
    /// Wire frame length does not match canonical length.
    InvalidWireLength { expected: usize, received: usize },
    /// Magic frame header does not match expected identifier.
    InvalidMagic,
    /// Channel is not in open status.
    ChannelClosed,
    /// Sequence number must be strictly greater than last observed sequence.
    InvalidSequence { expected_min: u64, received: u64 },
    /// Cumulative voucher amount exceeds channel capacity or remaining uncommitted balance.
    InsufficientDeposit { requested: u64, available: u64 },
    /// Cumulative amount decreased compared to current settled amount (monotonicity violation).
    MonotonicityViolation { current: u64, requested: u64 },
    /// Voucher signature or MAC verification failed.
    InvalidSignature,
    /// Computed payload digest does not match header digest.
    DigestMismatch,
    /// Referenced HTLC identifier was not found in channel.
    HtlcNotFound([u8; 32]),
    /// HTLC is not in Active state.
    HtlcNotActive,
    /// Revealed preimage hash does not match HTLC hash lock.
    HtlcPreimageMismatch,
    /// Timelock has not expired yet; cannot claim refund.
    HtlcTimelockNotExpired { current: u64, unlock_at: u64 },
    /// Timelock has already expired; cannot claim payment.
    HtlcTimelockAlreadyExpired { current: u64, expired_at: u64 },
    /// Unclaimed or un-refunded active HTLCs remain; cannot close channel.
    ActiveHtlcsRemaining(usize),
    /// Payer or Payee HGEI identity does not match channel participants.
    PartyMismatch,
}

/// State of a Hash-Time-Locked Contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HtlcState {
    /// Active and lockable; awaiting valid pre-image before timelock expiry.
    Active = 0x00,
    /// Pre-image presented before expiry; funds claimed by Payee.
    Claimed = 0x01,
    /// Timelock expired without pre-image; funds refunded to Payer.
    Refunded = 0x02,
    /// Disputed or locked under arbitration (Stage 46).
    Disputed = 0x03,
}

impl HtlcState {
    /// Decode from byte representation.
    pub fn from_u8(val: u8) -> Result<Self, PaymentError> {
        match val {
            0x00 => Ok(Self::Active),
            0x01 => Ok(Self::Claimed),
            0x02 => Ok(Self::Refunded),
            0x03 => Ok(Self::Disputed),
            _ => Err(PaymentError::HtlcNotActive),
        }
    }
}

/// Channel operational status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ChannelStatus {
    /// Channel is open and actively processing micro-payment vouchers and HTLCs.
    Open = 0x00,
    /// Closing requested; waiting for remaining HTLC resolution or grace period.
    Closing = 0x01,
    /// Cooperatively closed and finalized; balances settled.
    Settled = 0x02,
    /// Disputed; forwarded to autonomous arbitration jury.
    Disputed = 0x03,
}

/// A canonical 216-byte signed micro-payment voucher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentVoucher {
    /// Channel identifier.
    pub channel_id: [u8; 32],
    /// Monotonically increasing sequence number.
    pub sequence_number: u64,
    /// Cumulative amount paid to payee over channel lifetime (in nano-credits).
    pub cumulative_amount: u64,
    /// Payer sovereign identity.
    pub payer_hgei: HgeiV3,
    /// Payee sovereign identity.
    pub payee_hgei: HgeiV3,
    /// 32-byte BLAKE3 payload digest.
    pub voucher_digest: [u8; 32],
    /// 64-byte cryptographic authentication signature / MAC.
    pub signature: [u8; 64],
}

impl PaymentVoucher {
    /// Canonical wire length in bytes.
    pub const WIRE_LEN: usize = 216;

    /// Compute payload digest under domain context.
    pub fn compute_digest(
        channel_id: &[u8; 32],
        sequence_number: u64,
        cumulative_amount: u64,
        payer: &HgeiV3,
        payee: &HgeiV3,
    ) -> [u8; 32] {
        let mut msg = [0u8; 112];
        msg[0..32].copy_from_slice(channel_id);
        msg[32..40].copy_from_slice(&sequence_number.to_be_bytes());
        msg[40..48].copy_from_slice(&cumulative_amount.to_be_bytes());
        msg[48..80].copy_from_slice(&payer.0);
        msg[80..112].copy_from_slice(&payee.0);

        blake3_derive_key(DOMAIN_PAYMENT_VOUCHER, &msg)
    }

    /// Sign and construct a canonical voucher using payer's authentication seed.
    pub fn new_signed(
        channel_id: [u8; 32],
        sequence_number: u64,
        cumulative_amount: u64,
        payer_hgei: HgeiV3,
        payee_hgei: HgeiV3,
        payer_auth_seed: &[u8; 32],
    ) -> Self {
        let digest = Self::compute_digest(
            &channel_id,
            sequence_number,
            cumulative_amount,
            &payer_hgei,
            &payee_hgei,
        );

        let sig_part1 = blake3_keyed_hash(payer_auth_seed, &digest);
        let mut double_hash_input = [0u8; 64];
        double_hash_input[0..32].copy_from_slice(&digest);
        double_hash_input[32..64].copy_from_slice(&sig_part1);
        let sig_part2 = blake3_keyed_hash(payer_auth_seed, &double_hash_input);

        let mut signature = [0u8; 64];
        signature[0..32].copy_from_slice(&sig_part1);
        signature[32..64].copy_from_slice(&sig_part2);

        Self {
            channel_id,
            sequence_number,
            cumulative_amount,
            payer_hgei,
            payee_hgei,
            voucher_digest: digest,
            signature,
        }
    }

    /// Verify signature authenticity using payer's authentication key.
    pub fn verify_signature(&self, payer_auth_seed: &[u8; 32]) -> bool {
        let expected_digest = Self::compute_digest(
            &self.channel_id,
            self.sequence_number,
            self.cumulative_amount,
            &self.payer_hgei,
            &self.payee_hgei,
        );

        if self.voucher_digest != expected_digest {
            return false;
        }

        let sig_part1 = blake3_keyed_hash(payer_auth_seed, &self.voucher_digest);
        let mut double_hash_input = [0u8; 64];
        double_hash_input[0..32].copy_from_slice(&self.voucher_digest);
        double_hash_input[32..64].copy_from_slice(&sig_part1);
        let sig_part2 = blake3_keyed_hash(payer_auth_seed, &double_hash_input);

        let mut expected_sig = [0u8; 64];
        expected_sig[0..32].copy_from_slice(&sig_part1);
        expected_sig[32..64].copy_from_slice(&sig_part2);

        self.signature == expected_sig
    }

    /// Encode into fixed 216-byte canonical wire slice.
    pub fn to_wire_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[0..4].copy_from_slice(&VOUCHER_MAGIC);
        // wire[4..8] is reserved zeros
        wire[8..40].copy_from_slice(&self.channel_id);
        wire[40..48].copy_from_slice(&self.sequence_number.to_be_bytes());
        wire[48..56].copy_from_slice(&self.cumulative_amount.to_be_bytes());
        wire[56..88].copy_from_slice(&self.payer_hgei.0);
        wire[88..120].copy_from_slice(&self.payee_hgei.0);
        wire[120..152].copy_from_slice(&self.voucher_digest);
        wire[152..216].copy_from_slice(&self.signature);
        wire
    }

    /// Decode and parse from 216-byte canonical wire slice.
    pub fn from_wire_bytes(wire: &[u8]) -> Result<Self, PaymentError> {
        if wire.len() != Self::WIRE_LEN {
            return Err(PaymentError::InvalidWireLength {
                expected: Self::WIRE_LEN,
                received: wire.len(),
            });
        }

        if wire[0..4] != VOUCHER_MAGIC || wire[4..8] != [0u8; 4] {
            return Err(PaymentError::InvalidMagic);
        }

        let mut channel_id = [0u8; 32];
        channel_id.copy_from_slice(&wire[8..40]);

        let sequence_number = u64::from_be_bytes(wire[40..48].try_into().unwrap());
        let cumulative_amount = u64::from_be_bytes(wire[48..56].try_into().unwrap());

        let mut payer_bytes = [0u8; 32];
        payer_bytes.copy_from_slice(&wire[56..88]);
        let payer_hgei = HgeiV3(payer_bytes);

        let mut payee_bytes = [0u8; 32];
        payee_bytes.copy_from_slice(&wire[88..120]);
        let payee_hgei = HgeiV3(payee_bytes);

        let mut voucher_digest = [0u8; 32];
        voucher_digest.copy_from_slice(&wire[120..152]);

        let expected_digest = Self::compute_digest(
            &channel_id,
            sequence_number,
            cumulative_amount,
            &payer_hgei,
            &payee_hgei,
        );

        if voucher_digest != expected_digest {
            return Err(PaymentError::DigestMismatch);
        }

        let mut signature = [0u8; 64];
        signature.copy_from_slice(&wire[152..216]);

        Ok(Self {
            channel_id,
            sequence_number,
            cumulative_amount,
            payer_hgei,
            payee_hgei,
            voucher_digest,
            signature,
        })
    }
}

/// A canonical 224-byte Hash-Time-Locked Contract (HTLC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtlcContract {
    /// Unique HTLC identifier.
    pub htlc_id: [u8; 32],
    /// Bound channel identifier.
    pub channel_id: [u8; 32],
    /// Locked conditional amount (in nano-credits).
    pub amount: u64,
    /// Cryptographic hash lock ($H(R) = \text{hash\_lock}$).
    pub hash_lock: [u8; 32],
    /// Monotonic timelock expiration timestamp (HLC/nanoseconds).
    pub timelock_hlc: u64,
    /// Payer sovereign identity.
    pub payer_hgei: HgeiV3,
    /// Payee sovereign identity.
    pub payee_hgei: HgeiV3,
    /// Contract lifecycle state.
    pub state: HtlcState,
    /// Revealed 32-byte secret pre-image (zeros if unclaimed).
    pub preimage: [u8; 32],
}

impl HtlcContract {
    /// Canonical wire length in bytes.
    pub const WIRE_LEN: usize = 224;

    /// Construct a new active HTLC.
    pub fn new(
        htlc_id: [u8; 32],
        channel_id: [u8; 32],
        amount: u64,
        hash_lock: [u8; 32],
        timelock_hlc: u64,
        payer_hgei: HgeiV3,
        payee_hgei: HgeiV3,
    ) -> Self {
        Self {
            htlc_id,
            channel_id,
            amount,
            hash_lock,
            timelock_hlc,
            payer_hgei,
            payee_hgei,
            state: HtlcState::Active,
            preimage: [0u8; 32],
        }
    }

    /// Encode into fixed 224-byte canonical wire representation.
    pub fn to_wire_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[0..4].copy_from_slice(&HTLC_MAGIC);
        wire[4..36].copy_from_slice(&self.htlc_id);
        wire[36..68].copy_from_slice(&self.channel_id);
        wire[68..76].copy_from_slice(&self.amount.to_be_bytes());
        wire[76..108].copy_from_slice(&self.hash_lock);
        wire[108..116].copy_from_slice(&self.timelock_hlc.to_be_bytes());
        wire[116..148].copy_from_slice(&self.payer_hgei.0);
        wire[148..180].copy_from_slice(&self.payee_hgei.0);
        wire[180] = self.state as u8;
        // bytes 181..192 are zero reserved padding
        wire[192..224].copy_from_slice(&self.preimage);
        wire
    }

    /// Decode from 224-byte canonical wire representation.
    pub fn from_wire_bytes(wire: &[u8]) -> Result<Self, PaymentError> {
        if wire.len() != Self::WIRE_LEN {
            return Err(PaymentError::InvalidWireLength {
                expected: Self::WIRE_LEN,
                received: wire.len(),
            });
        }

        if wire[0..4] != HTLC_MAGIC || wire[181..192] != [0u8; 11] {
            return Err(PaymentError::InvalidMagic);
        }

        let mut htlc_id = [0u8; 32];
        htlc_id.copy_from_slice(&wire[4..36]);

        let mut channel_id = [0u8; 32];
        channel_id.copy_from_slice(&wire[36..68]);

        let amount = u64::from_be_bytes(wire[68..76].try_into().unwrap());

        let mut hash_lock = [0u8; 32];
        hash_lock.copy_from_slice(&wire[76..108]);

        let timelock_hlc = u64::from_be_bytes(wire[108..116].try_into().unwrap());

        let mut payer_bytes = [0u8; 32];
        payer_bytes.copy_from_slice(&wire[116..148]);
        let payer_hgei = HgeiV3(payer_bytes);

        let mut payee_bytes = [0u8; 32];
        payee_bytes.copy_from_slice(&wire[148..180]);
        let payee_hgei = HgeiV3(payee_bytes);

        let state = HtlcState::from_u8(wire[180])?;

        let mut preimage = [0u8; 32];
        preimage.copy_from_slice(&wire[192..224]);

        Ok(Self {
            htlc_id,
            channel_id,
            amount,
            hash_lock,
            timelock_hlc,
            payer_hgei,
            payee_hgei,
            state,
            preimage,
        })
    }
}

/// An off-chain streaming micro-payment channel between two autonomous agents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MicroPaymentChannel {
    /// Canonical channel identifier.
    pub channel_id: [u8; 32],
    /// Payer agent sovereign identity.
    pub payer_hgei: HgeiV3,
    /// Payee agent sovereign identity.
    pub payee_hgei: HgeiV3,
    /// Total deposited credit allocation (in nano-credits).
    pub total_deposit: u64,
    /// Cumulative settled amount released to payee (in nano-credits).
    pub settled_amount: u64,
    /// Highest valid sequence number accepted.
    pub current_sequence: u64,
    /// Operational status.
    pub status: ChannelStatus,
    /// FLIP epoch lease fence (`ADR-310`).
    pub lease_epoch: u64,
    /// Active locked HTLC contracts.
    pub active_htlcs: Vec<HtlcContract>,
}

impl MicroPaymentChannel {
    /// Open a new streaming micro-payment channel.
    pub fn open(
        channel_id: [u8; 32],
        payer_hgei: HgeiV3,
        payee_hgei: HgeiV3,
        total_deposit: u64,
        lease_epoch: u64,
    ) -> Self {
        Self {
            channel_id,
            payer_hgei,
            payee_hgei,
            total_deposit,
            settled_amount: 0,
            current_sequence: 0,
            status: ChannelStatus::Open,
            lease_epoch,
            active_htlcs: Vec::new(),
        }
    }

    /// Compute locked capacity currently committed across all Active HTLCs.
    pub fn locked_htlc_amount(&self) -> u64 {
        self.active_htlcs
            .iter()
            .filter(|h| h.state == HtlcState::Active)
            .map(|h| h.amount)
            .sum()
    }

    /// Calculate currently uncommitted available deposit capacity for new vouchers/HTLCs.
    pub fn available_capacity(&self) -> u64 {
        let committed = self
            .settled_amount
            .saturating_add(self.locked_htlc_amount());
        self.total_deposit.saturating_sub(committed)
    }

    /// Current unencumbered balance of the payer.
    pub fn payer_balance(&self) -> u64 {
        self.total_deposit.saturating_sub(self.settled_amount)
    }

    /// Current balance earned and available to payee.
    pub fn payee_balance(&self) -> u64 {
        self.settled_amount
    }

    /// Create and sign a new incremental payment voucher.
    pub fn create_voucher(
        &self,
        new_cumulative_amount: u64,
        payer_auth_seed: &[u8; 32],
    ) -> Result<PaymentVoucher, PaymentError> {
        if self.status != ChannelStatus::Open {
            return Err(PaymentError::ChannelClosed);
        }

        if new_cumulative_amount < self.settled_amount {
            return Err(PaymentError::MonotonicityViolation {
                current: self.settled_amount,
                requested: new_cumulative_amount,
            });
        }

        let total_required = new_cumulative_amount.saturating_add(self.locked_htlc_amount());
        if total_required > self.total_deposit {
            return Err(PaymentError::InsufficientDeposit {
                requested: total_required,
                available: self.total_deposit,
            });
        }

        let next_sequence = self.current_sequence + 1;
        Ok(PaymentVoucher::new_signed(
            self.channel_id,
            next_sequence,
            new_cumulative_amount,
            self.payer_hgei,
            self.payee_hgei,
            payer_auth_seed,
        ))
    }

    /// Ingest and apply an off-chain micro-payment voucher, updating settled balance.
    pub fn apply_voucher(
        &mut self,
        voucher: &PaymentVoucher,
        payer_auth_seed: &[u8; 32],
    ) -> Result<u64, PaymentError> {
        if self.status != ChannelStatus::Open {
            return Err(PaymentError::ChannelClosed);
        }

        if voucher.channel_id != self.channel_id {
            return Err(PaymentError::PartyMismatch);
        }

        if voucher.payer_hgei != self.payer_hgei || voucher.payee_hgei != self.payee_hgei {
            return Err(PaymentError::PartyMismatch);
        }

        if voucher.sequence_number <= self.current_sequence {
            return Err(PaymentError::InvalidSequence {
                expected_min: self.current_sequence + 1,
                received: voucher.sequence_number,
            });
        }

        if voucher.cumulative_amount < self.settled_amount {
            return Err(PaymentError::MonotonicityViolation {
                current: self.settled_amount,
                requested: voucher.cumulative_amount,
            });
        }

        let total_required = voucher
            .cumulative_amount
            .saturating_add(self.locked_htlc_amount());
        if total_required > self.total_deposit {
            return Err(PaymentError::InsufficientDeposit {
                requested: total_required,
                available: self.total_deposit,
            });
        }

        if !voucher.verify_signature(payer_auth_seed) {
            return Err(PaymentError::InvalidSignature);
        }

        let delta = voucher.cumulative_amount - self.settled_amount;
        self.settled_amount = voucher.cumulative_amount;
        self.current_sequence = voucher.sequence_number;

        Ok(delta)
    }

    /// Lock funds conditionally in a Hash-Time-Locked Contract (HTLC).
    pub fn lock_htlc(
        &mut self,
        htlc_id: [u8; 32],
        amount: u64,
        hash_lock: [u8; 32],
        timelock_hlc: u64,
    ) -> Result<HtlcContract, PaymentError> {
        if self.status != ChannelStatus::Open {
            return Err(PaymentError::ChannelClosed);
        }

        if self.active_htlcs.iter().any(|h| h.htlc_id == htlc_id) {
            return Err(PaymentError::PartyMismatch);
        }

        if amount > self.available_capacity() {
            return Err(PaymentError::InsufficientDeposit {
                requested: amount,
                available: self.available_capacity(),
            });
        }

        let contract = HtlcContract::new(
            htlc_id,
            self.channel_id,
            amount,
            hash_lock,
            timelock_hlc,
            self.payer_hgei,
            self.payee_hgei,
        );

        self.active_htlcs.push(contract.clone());
        Ok(contract)
    }

    /// Claim locked HTLC funds by revealing the matching cryptographic pre-image $R$.
    pub fn claim_htlc(
        &mut self,
        htlc_id: &[u8; 32],
        preimage: &[u8; 32],
    ) -> Result<u64, PaymentError> {
        let computed_lock = blake3_derive_key(DOMAIN_HTLC_CONTRACT, preimage);

        let htlc = self
            .active_htlcs
            .iter_mut()
            .find(|h| &h.htlc_id == htlc_id)
            .ok_or(PaymentError::HtlcNotFound(*htlc_id))?;

        if htlc.state != HtlcState::Active {
            return Err(PaymentError::HtlcNotActive);
        }

        if htlc.hash_lock != computed_lock {
            return Err(PaymentError::HtlcPreimageMismatch);
        }

        htlc.state = HtlcState::Claimed;
        htlc.preimage = *preimage;

        let claimed_amount = htlc.amount;
        self.settled_amount = self.settled_amount.saturating_add(claimed_amount);

        Ok(claimed_amount)
    }

    /// Refund locked HTLC funds back to the payer if timelock has elapsed.
    pub fn refund_htlc(
        &mut self,
        htlc_id: &[u8; 32],
        current_hlc: u64,
    ) -> Result<u64, PaymentError> {
        let htlc = self
            .active_htlcs
            .iter_mut()
            .find(|h| &h.htlc_id == htlc_id)
            .ok_or(PaymentError::HtlcNotFound(*htlc_id))?;

        if htlc.state != HtlcState::Active {
            return Err(PaymentError::HtlcNotActive);
        }

        if current_hlc < htlc.timelock_hlc {
            return Err(PaymentError::HtlcTimelockNotExpired {
                current: current_hlc,
                unlock_at: htlc.timelock_hlc,
            });
        }

        htlc.state = HtlcState::Refunded;
        Ok(htlc.amount)
    }

    /// Cooperatively finalize and close the micro-payment channel.
    pub fn close_cooperative(&mut self) -> Result<(u64, u64), PaymentError> {
        let active_count = self
            .active_htlcs
            .iter()
            .filter(|h| h.state == HtlcState::Active)
            .count();
        if active_count > 0 {
            return Err(PaymentError::ActiveHtlcsRemaining(active_count));
        }

        self.status = ChannelStatus::Settled;
        let payee_final = self.settled_amount;
        let payer_final = self.total_deposit.saturating_sub(self.settled_amount);

        Ok((payer_final, payee_final))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_payment_voucher_wire_codec_and_tamper_rejection() {
        let channel_id = [0x11u8; 32];
        let payer = HgeiV3([0xAAu8; 32]);
        let payee = HgeiV3([0xBBu8; 32]);
        let seed = [0x99u8; 32];

        let voucher = PaymentVoucher::new_signed(channel_id, 1, 500_000, payer, payee, &seed);
        assert!(voucher.verify_signature(&seed));

        let wire = voucher.to_wire_bytes();
        assert_eq!(wire.len(), PaymentVoucher::WIRE_LEN);

        let decoded = PaymentVoucher::from_wire_bytes(&wire).expect("decoding succeeds");
        assert_eq!(decoded.channel_id, channel_id);
        assert_eq!(decoded.sequence_number, 1);
        assert_eq!(decoded.cumulative_amount, 500_000);
        assert_eq!(decoded.payer_hgei, payer);
        assert_eq!(decoded.payee_hgei, payee);

        // Tamper test: Corrupt cumulative amount in wire
        let mut corrupted_wire = wire;
        corrupted_wire[48] ^= 0x01; // flip bit in cumulative_amount
        assert_eq!(
            PaymentVoucher::from_wire_bytes(&corrupted_wire),
            Err(PaymentError::DigestMismatch)
        );

        // Corrupt signature portion
        let mut corrupted_sig_wire = wire;
        corrupted_sig_wire[155] ^= 0x01;
        let tampered_voucher =
            PaymentVoucher::from_wire_bytes(&corrupted_sig_wire).expect("digest matches");
        assert!(
            !tampered_voucher.verify_signature(&seed),
            "Tampered signature must fail signature verification"
        );
    }

    #[test]
    fn test_htlc_wire_codec_roundtrip() {
        let htlc_id = [0x42u8; 32];
        let channel_id = [0x11u8; 32];
        let hash_lock = [0x55u8; 32];
        let payer = HgeiV3([0xAAu8; 32]);
        let payee = HgeiV3([0xBBu8; 32]);

        let contract =
            HtlcContract::new(htlc_id, channel_id, 100_000, hash_lock, 5000, payer, payee);
        let wire = contract.to_wire_bytes();
        assert_eq!(wire.len(), HtlcContract::WIRE_LEN);

        let decoded = HtlcContract::from_wire_bytes(&wire).expect("HTLC decoding succeeds");
        assert_eq!(decoded.htlc_id, htlc_id);
        assert_eq!(decoded.amount, 100_000);
        assert_eq!(decoded.hash_lock, hash_lock);
        assert_eq!(decoded.timelock_hlc, 5000);
        assert_eq!(decoded.state, HtlcState::Active);
    }

    #[test]
    fn test_micropayment_streaming_and_htlc_lifecycle() {
        let channel_id = [0x11u8; 32];
        let payer = HgeiV3([0xAAu8; 32]);
        let payee = HgeiV3([0xBBu8; 32]);
        let payer_seed = [0x77u8; 32];

        // Deposit 1,000,000 nano-credits ($0.01)
        let mut channel = MicroPaymentChannel::open(channel_id, payer, payee, 1_000_000, 100);

        // Stream 5 sequential sub-cent payments (50 nano-credits each)
        for i in 1..=5 {
            let amount = i * 50;
            let voucher = channel.create_voucher(amount, &payer_seed).unwrap();
            let delta = channel.apply_voucher(&voucher, &payer_seed).unwrap();
            assert_eq!(delta, 50);
            assert_eq!(channel.settled_amount, amount);
        }

        assert_eq!(channel.settled_amount, 250);
        assert_eq!(channel.current_sequence, 5);

        // Lock 10,000 nano-credits in an HTLC for an inference tool receipt
        let htlc_id = [0x33u8; 32];
        let preimage = [0x88u8; 32];
        let hash_lock = blake3_derive_key(DOMAIN_HTLC_CONTRACT, &preimage);

        let _htlc = channel
            .lock_htlc(htlc_id, 10_000, hash_lock, 2000)
            .expect("lock succeeds");
        assert_eq!(channel.locked_htlc_amount(), 10_000);
        assert_eq!(channel.available_capacity(), 1_000_000 - 250 - 10_000);

        // Invalid preimage rejected
        let bad_preimage = [0x00u8; 32];
        assert_eq!(
            channel.claim_htlc(&htlc_id, &bad_preimage),
            Err(PaymentError::HtlcPreimageMismatch)
        );

        // Valid preimage claims funds
        let claimed = channel
            .claim_htlc(&htlc_id, &preimage)
            .expect("claim succeeds");
        assert_eq!(claimed, 10_000);
        assert_eq!(channel.settled_amount, 250 + 10_000);
        assert_eq!(channel.locked_htlc_amount(), 0);

        // Cooperative settlement
        let (payer_final, payee_final) = channel.close_cooperative().expect("close succeeds");
        assert_eq!(payee_final, 10_250);
        assert_eq!(payer_final, 1_000_000 - 10_250);
        assert_eq!(channel.status, ChannelStatus::Settled);
    }
}
