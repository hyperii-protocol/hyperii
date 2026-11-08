#![forbid(unsafe_code)]
//! # Deterministic Network Time Protocol (DNTP), Monotonic Epoch Fencing & Nano-Jitter Synchronization (ADR-349, Feature F21)
//!
//! Sub-microsecond clock synchronization and drift compensation for distributed consensus
//! without relying on unauthenticated NTP servers.
//!
//! Provides:
//! - IEEE 1588 PTP-style symmetric 4-timestamp exchange (`t1`, `t2`, `t3`, `t4`).
//! - Round-trip delay filtering and signed clock offset estimation.
//! - Outlier rejection using statistical dispersion filtering.
//! - Monotonic epoch fencing (`MonotonicEpochFence`) enforcing zero backward time drift.
//! - Rogue clock-skew isolation (>500 µs threshold guard).
//! - Deterministic nano-jitter smoothing for multi-agent swarm dispatch.
//! - Canonical 192-byte wire descriptor (`DntpSyncDescriptor`, Magic `HDN1`) with keyed BLAKE3 MAC verification.

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, constant_time_eq_32, HgeiV3};

/// Domain separation context for DNTP synchronization descriptors.
pub const DOMAIN_DNTP_SYNC: &str = "HYPERII-V3-DNTP-SYNC-V1";

/// Canonical 4-byte magic for Stage 63 DNTP wire descriptors (`HDN1`).
pub const DNTP_SYNC_MAGIC: [u8; 4] = [0x48, 0x44, 0x4e, 0x31];

/// Canonical wire length of `DntpSyncDescriptor` in bytes.
pub const WIRE_LEN: usize = 192;

/// Maximum allowable clock skew in nanoseconds (500 microseconds).
pub const MAX_ALLOWABLE_SKEW_NS: i64 = 500_000;

// Flags bitmask constants
pub const FLAG_PTP_HARDWARE_TIMESTAMP: u8 = 1 << 0; // 0x01
pub const FLAG_OUTLIER_REJECTED: u8 = 1 << 1; // 0x02
pub const FLAG_EPOCH_FENCE_ADVANCED: u8 = 1 << 2; // 0x04
pub const FLAG_JITTER_SMOOTHED: u8 = 1 << 3; // 0x08

/// Errors originating from DNTP synchronization and monotonic fencing operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DntpError {
    InvalidMagic,
    UnsupportedVersion(u8),
    InvalidWireLength { expected: usize, actual: usize },
    MacVerificationFailed,
    NonMonotonicTimeDrift { current_ns: u64, requested_ns: u64 },
    ClockSkewExceeded { offset_ns: i64, threshold_ns: i64 },
    InsufficientSamples { provided: usize, required: usize },
    AsymmetricRouteAnomaly { rtd_ns: u64, min_delay_ns: u64 },
}

impl std::fmt::Display for DntpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "Invalid DNTP magic bytes, expected HDN1"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported DNTP version: {v}"),
            Self::InvalidWireLength { expected, actual } => {
                write!(f, "Invalid DNTP wire length: expected {expected}, got {actual}")
            }
            Self::MacVerificationFailed => write!(f, "DNTP descriptor BLAKE3 MAC verification failed"),
            Self::NonMonotonicTimeDrift { current_ns, requested_ns } => write!(
                f,
                "Non-monotonic backward time drift rejected: current={current_ns}ns, requested={requested_ns}ns"
            ),
            Self::ClockSkewExceeded { offset_ns, threshold_ns } => write!(
                f,
                "Clock skew exceeded threshold: offset={offset_ns}ns, threshold={threshold_ns}ns"
            ),
            Self::InsufficientSamples { provided, required } => write!(
                f,
                "Insufficient timestamp samples for outlier filter: provided={provided}, required={required}"
            ),
            Self::AsymmetricRouteAnomaly { rtd_ns, min_delay_ns } => write!(
                f,
                "Asymmetric route anomaly detected: rtd={rtd_ns}ns, min_delay={min_delay_ns}ns"
            ),
        }
    }
}

impl std::error::Error for DntpError {}

/// PTP-style 4-timestamp measurement record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PtpTimestampRecord {
    pub t1_egress: u64,
    pub t2_ingress: u64,
    pub t3_egress: u64,
    pub t4_ingress: u64,
}

impl PtpTimestampRecord {
    /// Computes signed clock offset (theta) and round-trip delay (delta) in nanoseconds.
    ///
    /// Offset: `((t2 - t1) + (t3 - t4)) / 2`
    /// Round-trip delay: `(t4 - t1) - (t3 - t2)`
    pub fn compute_offset_and_delay(&self) -> (i64, u64) {
        let t1 = self.t1_egress as i128;
        let t2 = self.t2_ingress as i128;
        let t3 = self.t3_egress as i128;
        let t4 = self.t4_ingress as i128;

        let offset = ((t2 - t1) + (t3 - t4)) / 2;
        let rtd_raw = (t4 - t1) - (t3 - t2);
        let rtd = if rtd_raw < 0 { 0 } else { rtd_raw as u64 };

        (offset as i64, rtd)
    }
}

/// Canonical 192-byte wire descriptor for Stage 63 DNTP synchronization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DntpSyncDescriptor {
    pub version: u8,
    pub flags: u8,
    pub reserved_pad2: [u8; 2],
    pub epoch_id: u64,
    pub sequence_num: u64,
    pub client_hgei: HgeiV3,
    pub server_hgei: HgeiV3,
    pub t1_client_egress_ns: u64,
    pub t2_server_ingress_ns: u64,
    pub t3_server_egress_ns: u64,
    pub t4_client_ingress_ns: u64,
    pub calculated_offset_ns: i64,
    pub round_trip_delay_ns: u64,
    pub jitter_bound_ns: u64,
    pub reserved: [u8; 16],
    pub mac: [u8; 32],
}

impl DntpSyncDescriptor {
    /// Compute the authoritative BLAKE3 keyed MAC over the 160-byte payload.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_mac(
        version: u8,
        flags: u8,
        reserved_pad2: &[u8; 2],
        epoch_id: u64,
        sequence_num: u64,
        client_hgei: &HgeiV3,
        server_hgei: &HgeiV3,
        t1: u64,
        t2: u64,
        t3: u64,
        t4: u64,
        offset: i64,
        rtd: u64,
        jitter: u64,
        reserved: &[u8; 16],
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = Vec::with_capacity(192);
        msg.extend_from_slice(DOMAIN_DNTP_SYNC.as_bytes());
        msg.extend_from_slice(&DNTP_SYNC_MAGIC);
        msg.push(version);
        msg.push(flags);
        msg.extend_from_slice(reserved_pad2);
        msg.extend_from_slice(&epoch_id.to_be_bytes());
        msg.extend_from_slice(&sequence_num.to_be_bytes());
        msg.extend_from_slice(&client_hgei.0);
        msg.extend_from_slice(&server_hgei.0);
        msg.extend_from_slice(&t1.to_be_bytes());
        msg.extend_from_slice(&t2.to_be_bytes());
        msg.extend_from_slice(&t3.to_be_bytes());
        msg.extend_from_slice(&t4.to_be_bytes());
        msg.extend_from_slice(&offset.to_be_bytes());
        msg.extend_from_slice(&rtd.to_be_bytes());
        msg.extend_from_slice(&jitter.to_be_bytes());
        msg.extend_from_slice(reserved);

        blake3_keyed_hash(auth_key, &msg)
    }

    /// Construct a newly signed `DntpSyncDescriptor`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        flags: u8,
        epoch_id: u64,
        sequence_num: u64,
        client_hgei: HgeiV3,
        server_hgei: HgeiV3,
        t1: u64,
        t2: u64,
        t3: u64,
        t4: u64,
        offset: i64,
        rtd: u64,
        jitter: u64,
        auth_key: &[u8; 32],
    ) -> Self {
        let version = 1u8;
        let reserved_pad2 = [0u8; 2];
        let reserved = [0u8; 16];
        let mac = Self::compute_mac(
            version,
            flags,
            &reserved_pad2,
            epoch_id,
            sequence_num,
            &client_hgei,
            &server_hgei,
            t1,
            t2,
            t3,
            t4,
            offset,
            rtd,
            jitter,
            &reserved,
            auth_key,
        );

        Self {
            version,
            flags,
            reserved_pad2,
            epoch_id,
            sequence_num,
            client_hgei,
            server_hgei,
            t1_client_egress_ns: t1,
            t2_server_ingress_ns: t2,
            t3_server_egress_ns: t3,
            t4_client_ingress_ns: t4,
            calculated_offset_ns: offset,
            round_trip_delay_ns: rtd,
            jitter_bound_ns: jitter,
            reserved,
            mac,
        }
    }

    /// Serialize the descriptor to an exact 192-byte wire representation.
    pub fn to_bytes(&self) -> [u8; WIRE_LEN] {
        let mut buf = [0u8; WIRE_LEN];
        buf[0..4].copy_from_slice(&DNTP_SYNC_MAGIC);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.reserved_pad2);
        buf[8..16].copy_from_slice(&self.epoch_id.to_be_bytes());
        buf[16..24].copy_from_slice(&self.sequence_num.to_be_bytes());
        buf[24..56].copy_from_slice(&self.client_hgei.0);
        buf[56..88].copy_from_slice(&self.server_hgei.0);
        buf[88..96].copy_from_slice(&self.t1_client_egress_ns.to_be_bytes());
        buf[96..104].copy_from_slice(&self.t2_server_ingress_ns.to_be_bytes());
        buf[104..112].copy_from_slice(&self.t3_server_egress_ns.to_be_bytes());
        buf[112..120].copy_from_slice(&self.t4_client_ingress_ns.to_be_bytes());
        buf[120..128].copy_from_slice(&self.calculated_offset_ns.to_be_bytes());
        buf[128..136].copy_from_slice(&self.round_trip_delay_ns.to_be_bytes());
        buf[136..144].copy_from_slice(&self.jitter_bound_ns.to_be_bytes());
        buf[144..160].copy_from_slice(&self.reserved);
        buf[160..192].copy_from_slice(&self.mac);
        buf
    }

    /// Parse and verify a 192-byte wire representation.
    pub fn from_bytes(bytes: &[u8; WIRE_LEN], auth_key: &[u8; 32]) -> Result<Self, DntpError> {
        if bytes[0..4] != DNTP_SYNC_MAGIC {
            return Err(DntpError::InvalidMagic);
        }
        let version = bytes[4];
        if version != 1 {
            return Err(DntpError::UnsupportedVersion(version));
        }
        let flags = bytes[5];
        let mut reserved_pad2 = [0u8; 2];
        reserved_pad2.copy_from_slice(&bytes[6..8]);

        let epoch_id = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
        let sequence_num = u64::from_be_bytes(bytes[16..24].try_into().unwrap());

        let mut client_bytes = [0u8; 32];
        client_bytes.copy_from_slice(&bytes[24..56]);
        let client_hgei = HgeiV3(client_bytes);

        let mut server_bytes = [0u8; 32];
        server_bytes.copy_from_slice(&bytes[56..88]);
        let server_hgei = HgeiV3(server_bytes);

        let t1 = u64::from_be_bytes(bytes[88..96].try_into().unwrap());
        let t2 = u64::from_be_bytes(bytes[96..104].try_into().unwrap());
        let t3 = u64::from_be_bytes(bytes[104..112].try_into().unwrap());
        let t4 = u64::from_be_bytes(bytes[112..120].try_into().unwrap());

        let offset = i64::from_be_bytes(bytes[120..128].try_into().unwrap());
        let rtd = u64::from_be_bytes(bytes[128..136].try_into().unwrap());
        let jitter = u64::from_be_bytes(bytes[136..144].try_into().unwrap());

        let mut reserved = [0u8; 16];
        reserved.copy_from_slice(&bytes[144..160]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[160..192]);

        let expected_mac = Self::compute_mac(
            version,
            flags,
            &reserved_pad2,
            epoch_id,
            sequence_num,
            &client_hgei,
            &server_hgei,
            t1,
            t2,
            t3,
            t4,
            offset,
            rtd,
            jitter,
            &reserved,
            auth_key,
        );

        if !constant_time_eq_32(&mac, &expected_mac) {
            return Err(DntpError::MacVerificationFailed);
        }

        Ok(Self {
            version,
            flags,
            reserved_pad2,
            epoch_id,
            sequence_num,
            client_hgei,
            server_hgei,
            t1_client_egress_ns: t1,
            t2_server_ingress_ns: t2,
            t3_server_egress_ns: t3,
            t4_client_ingress_ns: t4,
            calculated_offset_ns: offset,
            round_trip_delay_ns: rtd,
            jitter_bound_ns: jitter,
            reserved,
            mac,
        })
    }
}

/// Monotonic epoch fencing manager preventing backward time jumps and zombie leases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonotonicEpochFence {
    current_epoch: u64,
    fence_token: u64,
    last_synced_time_ns: u64,
    max_skew_ns: i64,
}

impl MonotonicEpochFence {
    /// Construct a new monotonic epoch fence tracker.
    pub fn new(initial_epoch: u64, initial_time_ns: u64) -> Self {
        Self {
            current_epoch: initial_epoch,
            fence_token: initial_epoch
                .wrapping_mul(0x517c_c1b7_2722_0a95)
                .wrapping_add(1),
            last_synced_time_ns: initial_time_ns,
            max_skew_ns: MAX_ALLOWABLE_SKEW_NS,
        }
    }

    /// Advance epoch and sync time, enforcing non-monotonic rejection and skew bounds.
    pub fn advance_epoch(
        &mut self,
        next_epoch: u64,
        synced_time_ns: u64,
        offset_ns: i64,
    ) -> Result<u64, DntpError> {
        if next_epoch < self.current_epoch {
            return Err(DntpError::NonMonotonicTimeDrift {
                current_ns: self.current_epoch,
                requested_ns: next_epoch,
            });
        }

        if synced_time_ns < self.last_synced_time_ns {
            return Err(DntpError::NonMonotonicTimeDrift {
                current_ns: self.last_synced_time_ns,
                requested_ns: synced_time_ns,
            });
        }

        if offset_ns.abs() > self.max_skew_ns {
            return Err(DntpError::ClockSkewExceeded {
                offset_ns,
                threshold_ns: self.max_skew_ns,
            });
        }

        self.current_epoch = next_epoch;
        self.last_synced_time_ns = synced_time_ns;
        self.fence_token = self.fence_token.wrapping_add(1);

        Ok(self.fence_token)
    }

    /// Inspect current fence token.
    pub fn current_fence_token(&self) -> u64 {
        self.fence_token
    }

    /// Inspect current epoch.
    pub fn current_epoch(&self) -> u64 {
        self.current_epoch
    }

    /// Inspect last synced time in nanoseconds.
    pub fn last_synced_time_ns(&self) -> u64 {
        self.last_synced_time_ns
    }

    /// Validate whether a lease epoch and expiry timestamp remain valid under current fence.
    pub fn validate_lease(
        &self,
        lease_epoch: u64,
        lease_expiry_ns: u64,
        current_time_ns: u64,
    ) -> bool {
        if lease_epoch != self.current_epoch {
            return false;
        }
        current_time_ns < lease_expiry_ns
    }
}

/// DNTP synchronization engine providing outlier filtering and nano-jitter smoothing.
#[derive(Debug, Clone, Default)]
pub struct DntpClockEngine;

impl DntpClockEngine {
    /// Rejects outlier timestamp measurements using dispersion filter.
    pub fn filter_outliers(
        samples: &[PtpTimestampRecord],
    ) -> Result<Vec<PtpTimestampRecord>, DntpError> {
        if samples.len() < 3 {
            return Err(DntpError::InsufficientSamples {
                provided: samples.len(),
                required: 3,
            });
        }

        // Calculate median round-trip delay
        let mut delays: Vec<u64> = samples
            .iter()
            .map(|s| s.compute_offset_and_delay().1)
            .collect();
        delays.sort_unstable();
        let median_delay = delays[delays.len() / 2];

        // Rejection threshold: delay must not exceed 2.5x the median delay (or minimum 100ns)
        let max_tolerable_delay = (median_delay.saturating_mul(5) / 2).max(100);

        let filtered: Vec<PtpTimestampRecord> = samples
            .iter()
            .copied()
            .filter(|s| {
                let (_, rtd) = s.compute_offset_and_delay();
                rtd <= max_tolerable_delay
            })
            .collect();

        if filtered.is_empty() {
            return Err(DntpError::AsymmetricRouteAnomaly {
                rtd_ns: delays[delays.len() - 1],
                min_delay_ns: delays[0],
            });
        }

        Ok(filtered)
    }

    /// Computes deterministic nano-jitter for spreading synchronization requests in swarms.
    pub fn compute_decorrelated_nano_jitter(hgei: &HgeiV3, epoch: u64, max_jitter_ns: u64) -> u64 {
        if max_jitter_ns == 0 {
            return 0;
        }

        let mut seed = Vec::with_capacity(40);
        seed.extend_from_slice(&hgei.0);
        seed.extend_from_slice(&epoch.to_be_bytes());

        let hash = blake3_hash(&seed);
        let raw_val = u64::from_be_bytes(hash[0..8].try_into().unwrap());
        raw_val % max_jitter_ns
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ptp_offset_and_delay_computation() {
        // Ideal symmetric route: delay = 20ns, offset = 0
        let record = PtpTimestampRecord {
            t1_egress: 1000,
            t2_ingress: 1010,
            t3_egress: 2000,
            t4_ingress: 2010,
        };
        let (offset, rtd) = record.compute_offset_and_delay();
        assert_eq!(offset, 0);
        assert_eq!(rtd, 20);

        // Client is 50ns behind server: t2 should be +50 relative to t1
        let record2 = PtpTimestampRecord {
            t1_egress: 1000,
            t2_ingress: 1060, // 1000 + 10ns prop + 50ns clock diff = 1060
            t3_egress: 2000,
            t4_ingress: 1960, // 2000 + 10ns prop - 50ns clock diff = 1960
        };
        let (offset2, rtd2) = record2.compute_offset_and_delay();
        assert_eq!(offset2, 50);
        assert_eq!(rtd2, 20);
    }

    #[test]
    fn test_monotonic_epoch_fence_advancement_and_skew_rejection() {
        let mut fence = MonotonicEpochFence::new(100, 50_000_000);
        assert_eq!(fence.current_epoch(), 100);

        // Honest advancement within skew threshold
        let token1 = fence
            .advance_epoch(101, 50_100_000, 25_000)
            .expect("advancement should succeed");
        assert!(token1 > 0);
        assert_eq!(fence.current_epoch(), 101);

        // Backward time drift rejected
        let backward_err = fence
            .advance_epoch(102, 50_050_000, 10_000)
            .expect_err("backward time drift must be rejected");
        match backward_err {
            DntpError::NonMonotonicTimeDrift { .. } => (),
            other => panic!("expected NonMonotonicTimeDrift, got {other:?}"),
        }

        // Rogue clock skew exceeding threshold rejected
        let skew_err = fence
            .advance_epoch(102, 50_200_000, 600_000)
            .expect_err("excessive skew must be rejected");
        match skew_err {
            DntpError::ClockSkewExceeded { .. } => (),
            other => panic!("expected ClockSkewExceeded, got {other:?}"),
        }
    }

    #[test]
    fn test_dntp_wire_descriptor_roundtrip_and_tamper_rejection() {
        let auth_key = [0x5au8; 32];
        let client = HgeiV3([0x11; 32]);
        let server = HgeiV3([0x22; 32]);

        let desc = DntpSyncDescriptor::new_signed(
            FLAG_PTP_HARDWARE_TIMESTAMP | FLAG_EPOCH_FENCE_ADVANCED,
            42,
            1001,
            client,
            server,
            1_000_000,
            1_000_015,
            1_005_000,
            1_005_015,
            0,
            30,
            500,
            &auth_key,
        );

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), WIRE_LEN);
        assert_eq!(&wire[0..4], &DNTP_SYNC_MAGIC);

        // Honest verification
        let parsed =
            DntpSyncDescriptor::from_bytes(&wire, &auth_key).expect("honest descriptor must parse");
        assert_eq!(parsed.epoch_id, 42);
        assert_eq!(parsed.sequence_num, 1001);
        assert_eq!(parsed.calculated_offset_ns, 0);
        assert_eq!(parsed.round_trip_delay_ns, 30);

        // Tamper verification
        let mut tampered = wire;
        tampered[88] ^= 0x01; // flip bit in t1
        let err = DntpSyncDescriptor::from_bytes(&tampered, &auth_key)
            .expect_err("tampered descriptor must be rejected");
        assert_eq!(err, DntpError::MacVerificationFailed);
    }
}
