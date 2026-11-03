#![forbid(unsafe_code)]
//! # `hyperii-hnx` — HyperII v3 Native Exchange, Multiplexing, Reliability & Edge Cache
//!
//! 100% `#![forbid(unsafe_code)]` implementation of Chapters 6, 9.4, and 11.2 of the HyperII v3.0 Spec:
//! - **16-Byte `HnxShortHeaderV3`** (+ 16B AEAD Tag = 32B total wire overhead, `Section 6.1`, `ADR-005`)
//! - **Per-Path Packet Number Spaces (`Path_ID: u8`) & $\pm 2^w$ Trial Window (`ADR-309`)**
//! - **4-Pool Class-Partitioned Credit Pools (`CPCP`, `ADR-311`)**
//! - **Fenced Lease-Idempotency Protocol (`FLIP`, `ADR-310`)**
//! - **Dual-Clock Envelope (`remaining_budget_us: u32` & `causal_hlc: u64`, `ADR-320`)**
//! - **`HCache` Zero-Trust Blind Edge Caching (`CacheManifest` + `Bao` slice verification, `ADR-012`)**
//! - **Post-Partition Reconnect Herd Suppression (`ADR-321`)**

use hyperii_crypto::{blake3_hash, DomainContext, HgeiV3};
use std::collections::HashMap;

// ============================================================================
// 1. TRAFFIC CLASSES & 16-BYTE HNX v3 SHORT HEADER (ADR-005 & ADR-309)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TrafficClass {
    P0Control = 0, // POOL_0_CONTROL: ACK, PING, CRYPTO_MAHE, OP_CANCEL, OP_RECEIPT, EPOCH_DESYNC
    P1RealtimeRpc = 1, // POOL_1_REALTIME_RPC: Unary GET / ACT (OP_REQUEST, OP_RESPONSE, TASK_HANDLE)
    P2Interactive = 2, // POOL_2_INTERACTIVE: WATCH_DELTA, OP_PROGRESS, BADP PipelineBatch, FLOW_DEADLINE
    P3Bulk = 3,        // POOL_3_BULK_FLOW: FLOW_DATA, BLOB_BAO_SLICE, SYNC_CRDT_DELTA
}

impl TrafficClass {
    #[inline]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            0 => Self::P0Control,
            1 => Self::P1RealtimeRpc,
            2 => Self::P2Interactive,
            _ => Self::P3Bulk,
        }
    }
}

/// 16-Byte HNX v3 Short Header (+ 16B AEAD Tag = 32B Total Overhead — Section 6.1, ADR-005 & ADR-309).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HnxShortHeaderV3 {
    pub key_phase: bool,
    pub spin_bit: bool,
    pub pn_byte_len: u8, // 1, 2, or 4 bytes
    pub traffic_class: TrafficClass,
    pub path_id: u8, // Independent Per-Path PN Space Identifier (0..=255)
    pub key_epoch_lo: u16,
    pub dcid: u64,
    pub truncated_pn: u32,
}

impl HnxShortHeaderV3 {
    pub const WIRE_SIZE: usize = 16;
    pub const AEAD_TAG_SIZE: usize = 16;
    pub const TOTAL_OVERHEAD: usize = 32;

    pub fn encode(&self, out: &mut [u8; 16]) {
        let pn_code = match self.pn_byte_len {
            1 => 0b00,
            2 => 0b01,
            _ => 0b10,
        };
        let flags = 0b0100_0000u8
            | ((self.key_phase as u8) << 5)
            | ((self.spin_bit as u8) << 4)
            | (pn_code << 2)
            | (self.traffic_class as u8);
        out[0] = flags;
        out[1] = self.path_id;
        out[2..4].copy_from_slice(&self.key_epoch_lo.to_be_bytes());
        out[4..12].copy_from_slice(&self.dcid.to_be_bytes());
        out[12..16].copy_from_slice(&self.truncated_pn.to_be_bytes());
    }

    pub fn decode(buf: &[u8; 16]) -> Result<Self, &'static str> {
        let flags = buf[0];
        if (flags >> 6) != 0b01 {
            return Err("Not an HNX v3 Short Header (expected Form=0, Fixed=1)");
        }
        let pn_byte_len = match (flags >> 2) & 0x03 {
            0 => 1,
            1 => 2,
            2 => 4,
            _ => return Err("Reserved PN length encoding 0b11"),
        };
        Ok(Self {
            key_phase: ((flags >> 5) & 1) != 0,
            spin_bit: ((flags >> 4) & 1) != 0,
            pn_byte_len,
            traffic_class: TrafficClass::from_bits(flags & 0x03),
            path_id: buf[1],
            key_epoch_lo: u16::from_be_bytes([buf[2], buf[3]]),
            dcid: u64::from_be_bytes([
                buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
            ]),
            truncated_pn: u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]),
        })
    }

    /// Reconstruct full 62-bit Packet Number within `path_id`'s dedicated space (`ADR-309`).
    #[inline]
    pub fn reconstruct_full_pn(&self, largest_acked_on_path: u64) -> u64 {
        let expected = largest_acked_on_path.wrapping_add(1);
        let win = 1u64 << (self.pn_byte_len as u32 * 8);
        let half = win >> 1;
        let mask = win - 1;
        let candidate = (expected & !mask) | ((self.truncated_pn as u64) & mask);
        if candidate + half <= expected && candidate < (1u64 << 62) - win {
            candidate + win
        } else if candidate > expected + half && candidate >= win {
            candidate - win
        } else {
            candidate
        }
    }

    /// Return the 3 candidate Packet Numbers `(cand_0, cand_minus, cand_plus)` for trial-window recovery (`ADR-309`).
    #[inline]
    pub fn trial_window_candidates(&self, largest_acked_on_path: u64) -> [u64; 3] {
        let c0 = self.reconstruct_full_pn(largest_acked_on_path);
        let win = 1u64 << (self.pn_byte_len as u32 * 8);
        [c0, c0.saturating_sub(win), c0.saturating_add(win)]
    }

    /// Construct 96-bit AEAD nonce bound to `path_id` to prevent cross-path nonce reuse (`ADR-309`).
    #[inline]
    pub fn build_aead_nonce(&self, iv_96: &[u8; 12], full_pn: u64) -> [u8; 12] {
        let mut nonce = *iv_96;
        nonce[0] ^= self.path_id;
        let pn_bytes = full_pn.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn_bytes[i];
        }
        nonce
    }
}

// ============================================================================
// 2. 4-POOL CLASS-PARTITIONED CREDIT POOLS (CPCP — ADR-311)
// ============================================================================

pub struct ClassCreditPools {
    pub max_credits: [u64; 4],
    pub consumed: [u64; 4],
}

impl ClassCreditPools {
    pub fn new_standard() -> Self {
        Self {
            // P0: 256 KiB, P1: 4 MiB, P2: 8 MiB, P3: 16 MiB
            max_credits: [262_144, 4_194_304, 8_388_608, 16_777_216],
            consumed: [0; 4],
        }
    }

    pub fn new_micro() -> Self {
        Self {
            // HyperII-Micro MCU profile (<= 48 KiB total RAM budget)
            max_credits: [8_192, 16_384, 16_384, 8_192],
            consumed: [0; 4],
        }
    }

    /// P3 Bulk traffic can never consume P0/P1/P2 reserved credits (Zero L7 Priority Inversion).
    pub fn try_acquire(&mut self, class: TrafficClass, bytes: u64) -> bool {
        let idx = class as usize;
        let next = self.consumed[idx].saturating_add(bytes);
        if next <= self.max_credits[idx] {
            self.consumed[idx] = next;
            true
        } else {
            false
        }
    }

    pub fn release(&mut self, class: TrafficClass, bytes: u64) {
        let idx = class as usize;
        self.consumed[idx] = self.consumed[idx].saturating_sub(bytes);
    }

    pub fn grant_cpcp_credit(&mut self, class: TrafficClass, new_max: u64) {
        let idx = class as usize;
        if new_max > self.max_credits[idx] {
            self.max_credits[idx] = new_max;
        }
    }
}

// ============================================================================
// 3. FENCED LEASE-IDEMPOTENCY PROTOCOL (FLIP — ADR-310)
// ============================================================================

#[derive(Debug, Clone)]
pub struct FlipRecord {
    pub params_digest: [u8; 32],
    pub highest_fencing_token: u64,
    pub lease_active: bool,
    pub completed_response_hash: Option<[u8; 32]>,
}

pub struct FlipGatekeeper {
    highest_authority_fence: u64,
    records: HashMap<u128, FlipRecord>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FlipDecision {
    ExecuteFirstTime { fencing_token: u64 },
    CoalesceInFlightLease { fencing_token: u64 },
    ReplayCachedResult([u8; 32]),
    RejectParameterMismatch,
    RejectStaleZombieFence { offered: u64, required_min: u64 },
}

impl FlipGatekeeper {
    pub fn new() -> Self {
        Self {
            highest_authority_fence: 0,
            records: HashMap::new(),
        }
    }

    pub fn check_and_fence(
        &mut self,
        idempotency_key: u128,
        params_digest: [u8; 32],
        fencing_token: u64,
    ) -> FlipDecision {
        if fencing_token < self.highest_authority_fence {
            return FlipDecision::RejectStaleZombieFence {
                offered: fencing_token,
                required_min: self.highest_authority_fence,
            };
        }
        self.highest_authority_fence = fencing_token;
        if let Some(rec) = self.records.get_mut(&idempotency_key) {
            if rec.params_digest != params_digest {
                return FlipDecision::RejectParameterMismatch;
            }
            if fencing_token < rec.highest_fencing_token {
                return FlipDecision::RejectStaleZombieFence {
                    offered: fencing_token,
                    required_min: rec.highest_fencing_token,
                };
            }
            rec.highest_fencing_token = fencing_token;
            if let Some(hash) = rec.completed_response_hash {
                return FlipDecision::ReplayCachedResult(hash);
            }
            if rec.lease_active {
                return FlipDecision::CoalesceInFlightLease { fencing_token };
            }
            rec.lease_active = true;
        } else {
            self.records.insert(
                idempotency_key,
                FlipRecord {
                    params_digest,
                    highest_fencing_token: fencing_token,
                    lease_active: true,
                    completed_response_hash: None,
                },
            );
        }
        FlipDecision::ExecuteFirstTime { fencing_token }
    }

    pub fn complete_execution(
        &mut self,
        idempotency_key: u128,
        fencing_token: u64,
        response_hash: [u8; 32],
    ) -> Result<(), &'static str> {
        let rec = self
            .records
            .get_mut(&idempotency_key)
            .ok_or("Unknown FLIP lease")?;
        if fencing_token < rec.highest_fencing_token {
            return Err("FENCE_REJECTED: Zombie replica attempted commit with stale fencing_token");
        }
        rec.lease_active = false;
        rec.completed_response_hash = Some(response_hash);
        Ok(())
    }
}

impl Default for FlipGatekeeper {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// 4. DUAL-CLOCK ENVELOPE (ADR-320)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DualClockEnvelope {
    pub remaining_budget_us: u32, // Relative monotonic microsecond budget (MessageEnvelopeV3 field 4)
    pub causal_hlc: u64, // Drift-bounded HLC: upper 48b wall_ms, lower 16b logical (field 5)
}

impl DualClockEnvelope {
    pub const MAX_HLC_DRIFT_MS: u64 = 500; // ±500 ms hard drift rejection bound

    pub fn new(budget_us: u32, wall_ms: u64) -> Self {
        Self {
            remaining_budget_us: budget_us,
            causal_hlc: wall_ms << 16,
        }
    }

    /// Deduct one-way network delay + local dwell time on CLOCK_MONOTONIC; immune to NTP skew.
    pub fn deduct_local_dwell_us(
        &mut self,
        elapsed_local_us: u32,
        one_way_net_us: u32,
    ) -> Result<(), &'static str> {
        let total = elapsed_local_us.saturating_add(one_way_net_us);
        if self.remaining_budget_us <= total {
            self.remaining_budget_us = 0;
            return Err("DEADLINE_BUDGET_EXPIRED");
        }
        self.remaining_budget_us -= total;
        Ok(())
    }

    /// Validate and advance `causal_hlc` with strict 500 ms drift rejection (`ADR-320`).
    pub fn observe_causal_hlc(&self, local_wall_ms: u64) -> Result<u64, &'static str> {
        let peer_wall_ms = self.causal_hlc >> 16;
        let peer_logical = self.causal_hlc & 0xFFFF;
        if peer_wall_ms > local_wall_ms + Self::MAX_HLC_DRIFT_MS {
            return Err("CLOCK_DRIFT_TOO_LARGE");
        }
        if local_wall_ms > peer_wall_ms {
            Ok(local_wall_ms << 16)
        } else {
            Ok((peer_wall_ms << 16) | ((peer_logical + 1) & 0xFFFF))
        }
    }
}

// ============================================================================
// 5. HCACHE ZERO-TRUST BLIND EDGE CACHE (Section 9.4 & ADR-012)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HCacheManifest {
    pub service_hgei: HgeiV3,
    pub op_id: u32,
    pub params_hash: [u8; 32],
    pub content_id: [u8; 32], // BLAKE3 root of payload
    pub expires_utc_s: u64,
    pub origin_sig: [u8; 64],
}

impl HCacheManifest {
    pub fn canonical_bytes(&self) -> [u8; 108] {
        let mut out = [0u8; 108];
        out[0..32].copy_from_slice(&self.service_hgei.0);
        out[32..36].copy_from_slice(&self.op_id.to_le_bytes());
        out[36..68].copy_from_slice(&self.params_hash);
        out[68..100].copy_from_slice(&self.content_id);
        out[100..108].copy_from_slice(&self.expires_utc_s.to_le_bytes());
        out
    }

    pub fn sign_origin(
        service_hgei: HgeiV3,
        origin_sk: &[u8; 32],
        op_id: u32,
        params_hash: [u8; 32],
        payload: &[u8],
        expires_utc_s: u64,
    ) -> Self {
        let content_id = blake3_hash(payload);
        let mut m = Self {
            service_hgei,
            op_id,
            params_hash,
            content_id,
            expires_utc_s,
            origin_sig: [0u8; 64],
        };
        let body = m.canonical_bytes();
        m.origin_sig = DomainContext::HcacheBlindManifest.sign_domain(origin_sk, &body);
        m
    }

    /// Verified by untrusted Edge Relay (`Mode B`) or End Client without needing private keys.
    pub fn verify(&self, origin_pk: &[u8; 32], payload: &[u8], now_utc_s: u64) -> bool {
        if now_utc_s > self.expires_utc_s {
            return false;
        }
        let body = self.canonical_bytes();
        if !DomainContext::HcacheBlindManifest.verify_domain(origin_pk, &body, &self.origin_sig) {
            return false;
        }
        blake3_hash(payload) == self.content_id
    }
}

// ============================================================================
// 6. POST-PARTITION RECONNECT HERD SUPPRESSION (ADR-321)
// ============================================================================

/// Compute AWS-style decorrelated exponential reconnect jitter (`ADR-321`).
pub fn compute_decorrelated_jitter_ms(
    prev_sleep_ms: u32,
    server_load_factor: u8,
    deterministic_rand_u32: u32,
) -> u32 {
    let t_base = 25u32;
    let t_cap = 30_000u32;
    let upper = prev_sleep_ms.saturating_mul(3).max(t_base + 1);
    let span = upper - t_base;
    let mut sleep = t_base + (deterministic_rand_u32 % span);
    if server_load_factor > 180 {
        let mult_num = 16 + (server_load_factor as u32 - 180);
        sleep = sleep.saturating_mul(mult_num) / 16;
    }
    sleep.min(t_cap)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tv2_hnx_short_header_16b_and_aead_nonce() {
        let hdr = HnxShortHeaderV3 {
            key_phase: false,
            spin_bit: false,
            pn_byte_len: 4,
            traffic_class: TrafficClass::P1RealtimeRpc,
            path_id: 0x02,
            key_epoch_lo: 0x0007,
            dcid: 0xa1b2c3d4e5f60718,
            truncated_pn: 0x000186a0,
        };
        let mut wire = [0u8; 16];
        hdr.encode(&mut wire);
        assert_eq!(
            wire,
            [
                0x49, 0x02, 0x00, 0x07, 0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x00, 0x01,
                0x86, 0xa0
            ]
        );
        let decoded = HnxShortHeaderV3::decode(&wire).unwrap();
        assert_eq!(decoded, hdr);

        let full_pn = decoded.reconstruct_full_pn(99_999);
        assert_eq!(full_pn, 100_000);

        let iv_96 = [
            0x5f, 0x4e, 0x3d, 0x2c, 0x1b, 0x0a, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44,
        ];
        let nonce = decoded.build_aead_nonce(&iv_96, full_pn);
        assert_eq!(
            nonce,
            [0x5d, 0x4e, 0x3d, 0x2c, 0x1b, 0x0a, 0x99, 0x88, 0x77, 0x67, 0xd3, 0xe4]
        );
    }

    #[test]
    fn test_cpcp_4_pool_isolation_prevents_p1_starvation() {
        let mut pools = ClassCreditPools::new_standard();
        // Exhaust 100% of P3 Bulk pool (16 MiB)
        assert!(pools.try_acquire(TrafficClass::P3Bulk, 16_777_216));
        assert!(!pools.try_acquire(TrafficClass::P3Bulk, 1));
        // P0 Control and P1 Realtime RPC still succeed immediately!
        assert!(pools.try_acquire(TrafficClass::P0Control, 1024));
        assert!(pools.try_acquire(TrafficClass::P1RealtimeRpc, 65_536));
    }

    #[test]
    fn test_flip_fencing_blocks_zombie_writes_and_coalesces_retries() {
        let mut flip = FlipGatekeeper::new();
        let key = 0x1234_5678u128;
        let params = [0xAAu8; 32];

        assert_eq!(
            flip.check_and_fence(key, params, 10),
            FlipDecision::ExecuteFirstTime { fencing_token: 10 }
        );
        // Concurrent retry while lease is active coalesces instead of double-executing
        assert_eq!(
            flip.check_and_fence(key, params, 10),
            FlipDecision::CoalesceInFlightLease { fencing_token: 10 }
        );
        // New leader takes over with fence = 11 and completes
        assert_eq!(
            flip.check_and_fence(key, params, 11),
            FlipDecision::CoalesceInFlightLease { fencing_token: 11 }
        );
        flip.complete_execution(key, 11, [0x77u8; 32]).unwrap();

        // Zombie replica with stale fence = 10 is rejected!
        assert_eq!(
            flip.check_and_fence(key, params, 10),
            FlipDecision::RejectStaleZombieFence {
                offered: 10,
                required_min: 11
            }
        );
        // Retry with valid fence = 11 replays cached result hash
        assert_eq!(
            flip.check_and_fence(key, params, 11),
            FlipDecision::ReplayCachedResult([0x77u8; 32])
        );
    }

    #[test]
    fn test_dual_clock_rejects_viral_hlc_drift_without_killing_deadlines() {
        let mut env = DualClockEnvelope::new(500_000, 1_000_000);
        // Deduct 120ms local + 15ms network -> 365ms left on monotonic clock
        env.deduct_local_dwell_us(120_000, 15_000).unwrap();
        assert_eq!(env.remaining_budget_us, 365_000);

        // Peer with +2000ms poisoned clock is rejected by HLC drift guard (> 500ms)
        let poisoned_env = DualClockEnvelope::new(500_000, 1_002_000);
        assert!(poisoned_env.observe_causal_hlc(1_000_000).is_err());
    }
}
