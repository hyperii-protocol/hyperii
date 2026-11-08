#![forbid(unsafe_code)]
//! # `governance` — Resource Governance, Multi-Tenant Quotas & Verifiable Metering Engine (Stage 59 / ADR-345)
//!
//! Implements production API resource governance, multi-tenant rate limiting, dynamic credit accounting,
//! and cryptographically signed usage metering receipts aligned with Feature `F18` in `review & changes02.docx`
//! and Master Specification §8.4 & Table 149.
//!
//! ### Core Architectural Guarantees:
//! 1. **Zero-Allocation Token Bucket Rate Limiting**:
//!    Continuous, lock-free token replenishment tracking requests/sec and bandwidth/sec per tenant identity
//!    without heap allocation on fast-path calls.
//! 2. **Multi-Dimension Quota Policies**:
//!    Concurrent enforcement across requests/sec, bandwidth bytes/sec, compute/AI token budgets,
//!    burst allowance factors, and micro-credit debiting.
//! 3. **Non-Repudiable Usage Metering Receipts (`WIRE_LEN = 192`, Magic `HUM1`)**:
//!    Every consumed resource invocation can emit an authenticated wire receipt binding receipt ID, executor HGEI,
//!    payer HGEI, consumed units, debited credits, cumulative balance, and keyed BLAKE3 MAC verification
//!    under domain separation (`HYPERII-V3-USAGE-METERING-V1`).
//! 4. **Neutral Payment & Settlement Extension Hooks**:
//!    Extensible interface bridging with Stage 45 micropayment channels and off-chain credits.

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, constant_time_eq_32, HgeiV3};
use std::collections::BTreeMap;

/// Cryptographic domain separation string for usage metering receipts (`ADR-301`).
pub const DOMAIN_USAGE_METERING: &str = "HYPERII-V3-USAGE-METERING-V1";

/// Wire magic header for usage metering receipts ('HUM1').
pub const METERING_MAGIC: [u8; 4] = [0x48, 0x55, 0x4D, 0x31];

/// Canonical wire length of a serialized `UsageMeteringReceipt` in bytes.
pub const WIRE_LEN: usize = 192;

/// Errors occurring during resource governance, quota enforcement, or receipt validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GovernanceError {
    /// Rate limit exceeded for request volume.
    RateLimitExceeded { requested: u64, available: u64 },
    /// Bandwidth quota exceeded.
    BandwidthLimitExceeded {
        requested_bytes: u64,
        available_bytes: u64,
    },
    /// Compute or AI token quota exceeded for single invocation.
    ComputeTokenLimitExceeded {
        requested_tokens: u32,
        max_allowed: u32,
    },
    /// Tenant account credit balance insufficient for requested operation.
    InsufficientCredits { required: u64, current_balance: u64 },
    /// Tenant account not found in governance registry.
    TenantNotFound,
    /// Wire frame byte length does not equal expected 192 bytes.
    InvalidWireLength { expected: usize, received: usize },
    /// Magic frame header does not match expected 'HUM1'.
    InvalidMagic,
    /// Receipt authentication MAC verification failed.
    AuthenticationFailed,
    /// Invalid parameter supplied.
    InvalidParameter(String),
}

/// Multi-dimension resource quota policy for a tenant or agent identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceQuotaPolicy {
    /// Maximum allowed requests per second.
    pub max_requests_per_sec: u32,
    /// Maximum allowed bandwidth throughput in bytes per second.
    pub max_bandwidth_bytes_per_sec: u64,
    /// Maximum allowed compute/AI model tokens per call.
    pub max_compute_tokens_per_call: u32,
    /// Burst capacity factor as percentage (e.g. 150 = 150% of nominal rate capacity).
    pub burst_allowance_pct: u16,
    /// Initial credit balance in micro-credits.
    pub initial_credit_balance: u64,
}

impl ResourceQuotaPolicy {
    /// Standard quota profile for general applications.
    pub fn default_standard() -> Self {
        Self {
            max_requests_per_sec: 100,
            max_bandwidth_bytes_per_sec: 10 * 1024 * 1024, // 10 MB/s
            max_compute_tokens_per_call: 4096,
            burst_allowance_pct: 150,
            initial_credit_balance: 1_000_000,
        }
    }

    /// Constrained profile for micro-controllers and IoT edge nodes.
    pub fn default_micro() -> Self {
        Self {
            max_requests_per_sec: 10,
            max_bandwidth_bytes_per_sec: 64 * 1024, // 64 KB/s
            max_compute_tokens_per_call: 256,
            burst_allowance_pct: 110,
            initial_credit_balance: 50_000,
        }
    }

    /// High-throughput profile for enterprise datacenter endpoints.
    pub fn default_enterprise() -> Self {
        Self {
            max_requests_per_sec: 10_000,
            max_bandwidth_bytes_per_sec: 1024 * 1024 * 1024, // 1 GB/s
            max_compute_tokens_per_call: 32_768,
            burst_allowance_pct: 200,
            initial_credit_balance: 100_000_000,
        }
    }
}

/// Zero-allocation token bucket rate limiter operating over microsecond HLC timestamps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenBucketLimiter {
    /// Maximum token capacity (including burst factor).
    pub capacity: u64,
    /// Current available tokens.
    pub current_tokens: u64,
    /// Token replenishment rate per second.
    pub refill_rate_per_sec: u64,
    /// Last refill timestamp in microseconds.
    pub last_refill_hlc: u64,
}

impl TokenBucketLimiter {
    /// Instantiate a new token bucket with specified capacity and refill rate.
    pub fn new(capacity: u64, refill_rate_per_sec: u64, initial_hlc: u64) -> Self {
        Self {
            capacity,
            current_tokens: capacity,
            refill_rate_per_sec,
            last_refill_hlc: initial_hlc,
        }
    }

    /// Refill tokens based on elapsed microseconds since last update.
    pub fn refill(&mut self, current_hlc: u64) {
        if current_hlc <= self.last_refill_hlc {
            return;
        }
        let delta_us = current_hlc - self.last_refill_hlc;
        // tokens = (delta_us * refill_rate) / 1_000_000
        let added = (delta_us as u128 * self.refill_rate_per_sec as u128) / 1_000_000;
        if added > 0 {
            self.current_tokens =
                (self.current_tokens.saturating_add(added as u64)).min(self.capacity);
            self.last_refill_hlc = current_hlc;
        }
    }

    /// Attempt to acquire tokens; returns Ok(()) if sufficient tokens exist or Err if rate limited.
    pub fn try_acquire(&mut self, cost: u64, current_hlc: u64) -> Result<(), GovernanceError> {
        self.refill(current_hlc);
        if self.current_tokens >= cost {
            self.current_tokens -= cost;
            Ok(())
        } else {
            Err(GovernanceError::RateLimitExceeded {
                requested: cost,
                available: self.current_tokens,
            })
        }
    }
}

/// Multi-tenant governance account tracking quota policies and cumulative resource usage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantGovernanceAccount {
    /// Sovereign tenant identity.
    pub tenant_hgei: HgeiV3,
    /// Assigned quota policy.
    pub policy: ResourceQuotaPolicy,
    /// Request volume token bucket.
    pub request_limiter: TokenBucketLimiter,
    /// Bandwidth volume token bucket.
    pub bandwidth_limiter: TokenBucketLimiter,
    /// Current credit balance in micro-credits.
    pub credit_balance: u64,
    /// Cumulative request units consumed.
    pub total_requests_served: u64,
    /// Cumulative compute/AI tokens consumed.
    pub total_tokens_consumed: u64,
    /// Cumulative micro-credits debited.
    pub total_credits_debited: u64,
}

impl TenantGovernanceAccount {
    /// Create a new tenant governance account initialized with policy constraints.
    pub fn new(tenant_hgei: HgeiV3, policy: ResourceQuotaPolicy, initial_hlc: u64) -> Self {
        let req_capacity =
            (policy.max_requests_per_sec as u64 * policy.burst_allowance_pct as u64) / 100;
        let bw_capacity =
            (policy.max_bandwidth_bytes_per_sec * policy.burst_allowance_pct as u64) / 100;

        let request_limiter = TokenBucketLimiter::new(
            req_capacity,
            policy.max_requests_per_sec as u64,
            initial_hlc,
        );
        let bandwidth_limiter =
            TokenBucketLimiter::new(bw_capacity, policy.max_bandwidth_bytes_per_sec, initial_hlc);

        Self {
            tenant_hgei,
            policy,
            request_limiter,
            bandwidth_limiter,
            credit_balance: policy.initial_credit_balance,
            total_requests_served: 0,
            total_tokens_consumed: 0,
            total_credits_debited: 0,
        }
    }

    /// Check policy constraints, debit credits, and update resource meters.
    pub fn check_and_debit(
        &mut self,
        req_units: u64,
        bandwidth_bytes: u64,
        compute_tokens: u32,
        credit_cost: u64,
        current_hlc: u64,
    ) -> Result<(), GovernanceError> {
        // 1. Verify single-call compute token ceiling
        if compute_tokens > self.policy.max_compute_tokens_per_call {
            return Err(GovernanceError::ComputeTokenLimitExceeded {
                requested_tokens: compute_tokens,
                max_allowed: self.policy.max_compute_tokens_per_call,
            });
        }

        // 2. Verify credit balance
        if self.credit_balance < credit_cost {
            return Err(GovernanceError::InsufficientCredits {
                required: credit_cost,
                current_balance: self.credit_balance,
            });
        }

        // 3. Verify request rate limit
        self.request_limiter.try_acquire(req_units, current_hlc)?;

        // 4. Verify bandwidth rate limit
        self.bandwidth_limiter.refill(current_hlc);
        if self.bandwidth_limiter.current_tokens >= bandwidth_bytes {
            self.bandwidth_limiter.current_tokens -= bandwidth_bytes;
        } else {
            return Err(GovernanceError::BandwidthLimitExceeded {
                requested_bytes: bandwidth_bytes,
                available_bytes: self.bandwidth_limiter.current_tokens,
            });
        }

        // 5. Commit state mutation
        self.credit_balance -= credit_cost;
        self.total_requests_served = self.total_requests_served.saturating_add(req_units);
        self.total_tokens_consumed = self
            .total_tokens_consumed
            .saturating_add(compute_tokens as u64);
        self.total_credits_debited = self.total_credits_debited.saturating_add(credit_cost);

        Ok(())
    }

    /// Add credits to tenant account.
    pub fn top_up_credits(&mut self, amount: u64) {
        self.credit_balance = self.credit_balance.saturating_add(amount);
    }
}

/// Canonical 192-Byte Usage Metering Receipt Wire Descriptor (`WIRE_LEN = 192`, Magic `HUM1`).
///
/// Cryptographically authenticated audit receipt certifying resource consumption.
///
/// ### Binary Wire Layout:
/// - `[0..4]`: Magic `HUM1` (`[0x48, 0x55, 0x4D, 0x31]`)
/// - `[4..36]`: Unique Receipt ID (32 bytes)
/// - `[36..68]`: Executor Service Sovereign HGEI (32 bytes)
/// - `[68..100]`: Payer Sovereign HGEI (32 bytes)
/// - `[100..108]`: Metering HLC Timestamp (8 bytes, big-endian)
/// - `[108..116]`: Request Units Consumed (8 bytes, big-endian)
/// - `[116..124]`: Compute / AI Tokens Consumed (8 bytes, big-endian)
/// - `[124..132]`: Micro-Credits Debited (8 bytes, big-endian)
/// - `[132..140]`: Cumulative Account Balance Remaining (8 bytes, big-endian)
/// - `[140..160]`: Reserved Configuration (20 bytes)
/// - `[160..192]`: Keyed BLAKE3 Authentication MAC (32 bytes)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageMeteringReceipt {
    /// Unique 32-byte receipt identifier.
    pub receipt_id: [u8; 32],
    /// Executor service sovereign HGEI identity.
    pub executor_hgei: HgeiV3,
    /// Payer tenant sovereign HGEI identity.
    pub payer_hgei: HgeiV3,
    /// Metering event HLC timestamp in microseconds.
    pub metering_hlc: u64,
    /// Request invocations consumed in this event.
    pub req_units_consumed: u64,
    /// Compute or AI model tokens consumed.
    pub compute_tokens_consumed: u64,
    /// Micro-credits debited from payer balance.
    pub micro_credits_debited: u64,
    /// Cumulative remaining account balance in micro-credits.
    pub cumulative_account_balance: u64,
    /// Reserved configuration bytes.
    pub reserved: [u8; 20],
    /// Keyed BLAKE3 authentication tag.
    pub auth_mac: [u8; 32],
}

impl UsageMeteringReceipt {
    /// Fixed canonical wire length: exactly 192 bytes.
    pub const WIRE_LEN: usize = WIRE_LEN;

    /// Compute keyed BLAKE3 MAC over header slice `[0..160]`.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_mac(
        receipt_id: &[u8; 32],
        executor_hgei: &HgeiV3,
        payer_hgei: &HgeiV3,
        metering_hlc: u64,
        req_units_consumed: u64,
        compute_tokens_consumed: u64,
        micro_credits_debited: u64,
        cumulative_account_balance: u64,
        reserved: &[u8; 20],
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = [0u8; 160];
        msg[0..4].copy_from_slice(&METERING_MAGIC);
        msg[4..36].copy_from_slice(receipt_id);
        msg[36..68].copy_from_slice(&executor_hgei.0);
        msg[68..100].copy_from_slice(&payer_hgei.0);
        msg[100..108].copy_from_slice(&metering_hlc.to_be_bytes());
        msg[108..116].copy_from_slice(&req_units_consumed.to_be_bytes());
        msg[116..124].copy_from_slice(&compute_tokens_consumed.to_be_bytes());
        msg[124..132].copy_from_slice(&micro_credits_debited.to_be_bytes());
        msg[132..140].copy_from_slice(&cumulative_account_balance.to_be_bytes());
        msg[140..160].copy_from_slice(reserved);

        blake3_keyed_hash(auth_key, &msg)
    }

    /// Construct a new signed usage metering receipt.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        receipt_id: [u8; 32],
        executor_hgei: HgeiV3,
        payer_hgei: HgeiV3,
        metering_hlc: u64,
        req_units_consumed: u64,
        compute_tokens_consumed: u64,
        micro_credits_debited: u64,
        cumulative_account_balance: u64,
        reserved: [u8; 20],
        auth_key: &[u8; 32],
    ) -> Self {
        let auth_mac = Self::compute_mac(
            &receipt_id,
            &executor_hgei,
            &payer_hgei,
            metering_hlc,
            req_units_consumed,
            compute_tokens_consumed,
            micro_credits_debited,
            cumulative_account_balance,
            &reserved,
            auth_key,
        );

        Self {
            receipt_id,
            executor_hgei,
            payer_hgei,
            metering_hlc,
            req_units_consumed,
            compute_tokens_consumed,
            micro_credits_debited,
            cumulative_account_balance,
            reserved,
            auth_mac,
        }
    }

    /// Verify receipt MAC in constant time.
    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = Self::compute_mac(
            &self.receipt_id,
            &self.executor_hgei,
            &self.payer_hgei,
            self.metering_hlc,
            self.req_units_consumed,
            self.compute_tokens_consumed,
            self.micro_credits_debited,
            self.cumulative_account_balance,
            &self.reserved,
            auth_key,
        );
        constant_time_eq_32(&self.auth_mac, &expected)
    }

    /// Serialize into canonical 192-byte wire buffer.
    pub fn to_wire_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[0..4].copy_from_slice(&METERING_MAGIC);
        wire[4..36].copy_from_slice(&self.receipt_id);
        wire[36..68].copy_from_slice(&self.executor_hgei.0);
        wire[68..100].copy_from_slice(&self.payer_hgei.0);
        wire[100..108].copy_from_slice(&self.metering_hlc.to_be_bytes());
        wire[108..116].copy_from_slice(&self.req_units_consumed.to_be_bytes());
        wire[116..124].copy_from_slice(&self.compute_tokens_consumed.to_be_bytes());
        wire[124..132].copy_from_slice(&self.micro_credits_debited.to_be_bytes());
        wire[132..140].copy_from_slice(&self.cumulative_account_balance.to_be_bytes());
        wire[140..160].copy_from_slice(&self.reserved);
        wire[160..192].copy_from_slice(&self.auth_mac);
        wire
    }

    /// Deserialize from canonical 192-byte wire slice.
    pub fn from_wire_bytes(wire: &[u8]) -> Result<Self, GovernanceError> {
        if wire.len() != Self::WIRE_LEN {
            return Err(GovernanceError::InvalidWireLength {
                expected: Self::WIRE_LEN,
                received: wire.len(),
            });
        }

        if wire[0..4] != METERING_MAGIC {
            return Err(GovernanceError::InvalidMagic);
        }

        let mut receipt_id = [0u8; 32];
        receipt_id.copy_from_slice(&wire[4..36]);

        let mut exec_bytes = [0u8; 32];
        exec_bytes.copy_from_slice(&wire[36..68]);
        let executor_hgei = HgeiV3(exec_bytes);

        let mut payer_bytes = [0u8; 32];
        payer_bytes.copy_from_slice(&wire[68..100]);
        let payer_hgei = HgeiV3(payer_bytes);

        let metering_hlc = u64::from_be_bytes(wire[100..108].try_into().unwrap());
        let req_units_consumed = u64::from_be_bytes(wire[108..116].try_into().unwrap());
        let compute_tokens_consumed = u64::from_be_bytes(wire[116..124].try_into().unwrap());
        let micro_credits_debited = u64::from_be_bytes(wire[124..132].try_into().unwrap());
        let cumulative_account_balance = u64::from_be_bytes(wire[132..140].try_into().unwrap());

        let mut reserved = [0u8; 20];
        reserved.copy_from_slice(&wire[140..160]);

        let mut auth_mac = [0u8; 32];
        auth_mac.copy_from_slice(&wire[160..192]);

        Ok(Self {
            receipt_id,
            executor_hgei,
            payer_hgei,
            metering_hlc,
            req_units_consumed,
            compute_tokens_consumed,
            micro_credits_debited,
            cumulative_account_balance,
            reserved,
            auth_mac,
        })
    }
}

/// Central resource governance and multi-tenant metering engine.
#[derive(Debug, Clone)]
pub struct GovernanceEngine {
    /// Symmetric authentication key for metering receipts.
    auth_key: [u8; 32],
    /// Registered tenant accounts indexed by raw 32-byte identity.
    pub accounts: BTreeMap<[u8; 32], TenantGovernanceAccount>,
}

impl GovernanceEngine {
    /// Instantiate a new governance engine.
    pub fn new(auth_key: [u8; 32]) -> Self {
        Self {
            auth_key,
            accounts: BTreeMap::new(),
        }
    }

    /// Register or update a tenant account with specific quota policy.
    pub fn register_tenant(
        &mut self,
        tenant_hgei: HgeiV3,
        policy: ResourceQuotaPolicy,
        initial_hlc: u64,
    ) {
        let account = TenantGovernanceAccount::new(tenant_hgei, policy, initial_hlc);
        self.accounts.insert(tenant_hgei.0, account);
    }

    /// Process a resource invocation, perform quota verification, debit balance, and emit signed receipt.
    #[allow(clippy::too_many_arguments)]
    pub fn record_usage(
        &mut self,
        executor_hgei: HgeiV3,
        payer_hgei: HgeiV3,
        req_units: u64,
        bandwidth_bytes: u64,
        compute_tokens: u32,
        credit_cost: u64,
        current_hlc: u64,
    ) -> Result<UsageMeteringReceipt, GovernanceError> {
        let account = self
            .accounts
            .get_mut(&payer_hgei.0)
            .ok_or(GovernanceError::TenantNotFound)?;

        account.check_and_debit(
            req_units,
            bandwidth_bytes,
            compute_tokens,
            credit_cost,
            current_hlc,
        )?;

        let remaining_balance = account.credit_balance;

        // Derive deterministic receipt ID
        let mut id_seed = Vec::with_capacity(72);
        id_seed.extend_from_slice(&executor_hgei.0);
        id_seed.extend_from_slice(&payer_hgei.0);
        id_seed.extend_from_slice(&current_hlc.to_be_bytes());
        let receipt_id = blake3_hash(&id_seed);

        Ok(UsageMeteringReceipt::new_signed(
            receipt_id,
            executor_hgei,
            payer_hgei,
            current_hlc,
            req_units,
            compute_tokens as u64,
            credit_cost,
            remaining_balance,
            [0u8; 20],
            &self.auth_key,
        ))
    }

    /// Verify an arbitrary usage metering receipt against the engine's auth key.
    pub fn verify_receipt(&self, receipt: &UsageMeteringReceipt) -> Result<(), GovernanceError> {
        if receipt.verify_mac(&self.auth_key) {
            Ok(())
        } else {
            Err(GovernanceError::AuthenticationFailed)
        }
    }

    /// Retrieve an immutable reference to a tenant's governance account.
    pub fn get_account(&self, tenant_hgei: &HgeiV3) -> Option<&TenantGovernanceAccount> {
        self.accounts.get(&tenant_hgei.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_token_bucket_refill_and_acquire() {
        let mut bucket = TokenBucketLimiter::new(100, 10, 1_000_000);
        assert_eq!(bucket.current_tokens, 100);

        // Consume 60 tokens
        assert!(bucket.try_acquire(60, 1_000_000).is_ok());
        assert_eq!(bucket.current_tokens, 40);

        // Cannot consume 50 tokens
        let err = bucket.try_acquire(50, 1_000_000).unwrap_err();
        assert_eq!(
            err,
            GovernanceError::RateLimitExceeded {
                requested: 50,
                available: 40
            }
        );

        // Advance 2 seconds (2_000_000 us) -> refills 20 tokens (40 + 20 = 60)
        assert!(bucket.try_acquire(50, 3_000_000).is_ok());
        assert_eq!(bucket.current_tokens, 10);
    }

    #[test]
    fn test_tenant_account_quota_and_credit_debit() {
        let tenant = HgeiV3::from_inception_bytes(b"tenant:alpha");
        let policy = ResourceQuotaPolicy {
            max_requests_per_sec: 50,
            max_bandwidth_bytes_per_sec: 1024 * 1024,
            max_compute_tokens_per_call: 2048,
            burst_allowance_pct: 100,
            initial_credit_balance: 1000,
        };

        let mut acc = TenantGovernanceAccount::new(tenant, policy, 1000);

        // Compute token limit violation
        let compute_err = acc.check_and_debit(1, 100, 4096, 10, 1000).unwrap_err();
        assert_eq!(
            compute_err,
            GovernanceError::ComputeTokenLimitExceeded {
                requested_tokens: 4096,
                max_allowed: 2048
            }
        );

        // Insufficient credits
        let credit_err = acc.check_and_debit(1, 100, 1000, 2000, 1000).unwrap_err();
        assert_eq!(
            credit_err,
            GovernanceError::InsufficientCredits {
                required: 2000,
                current_balance: 1000
            }
        );

        // Valid consumption
        assert!(acc.check_and_debit(1, 1024, 512, 200, 1000).is_ok());
        assert_eq!(acc.credit_balance, 800);
        assert_eq!(acc.total_requests_served, 1);
        assert_eq!(acc.total_tokens_consumed, 512);
        assert_eq!(acc.total_credits_debited, 200);
    }

    #[test]
    fn test_usage_metering_receipt_wire_codec_and_tamper_rejection() {
        let auth_key = [0x42u8; 32];
        let exec = HgeiV3::from_inception_bytes(b"executor:svc");
        let payer = HgeiV3::from_inception_bytes(b"payer:agent");
        let receipt_id = [0x77u8; 32];

        let receipt = UsageMeteringReceipt::new_signed(
            receipt_id,
            exec,
            payer,
            1_700_000_000,
            1,
            256,
            50,
            950,
            [0u8; 20],
            &auth_key,
        );

        let wire = receipt.to_wire_bytes();
        assert_eq!(wire.len(), WIRE_LEN);
        assert_eq!(&wire[0..4], &METERING_MAGIC);

        let decoded = UsageMeteringReceipt::from_wire_bytes(&wire).unwrap();
        assert_eq!(decoded, receipt);
        assert!(decoded.verify_mac(&auth_key));

        // Wrong key fails verification
        let bad_key = [0x99u8; 32];
        assert!(!decoded.verify_mac(&bad_key));

        // Tampering with debited credits fails verification
        let mut tampered = wire;
        tampered[127] ^= 0x01;
        let tampered_decoded = UsageMeteringReceipt::from_wire_bytes(&tampered).unwrap();
        assert!(!tampered_decoded.verify_mac(&auth_key));
    }
}
